// SPDX-License-Identifier: Apache-2.0
//! Stateful Azure SNP recorder registration for authorized tenant attempts.

pub mod signing;
use signing::SigningKey;

use crate::{
    reserve_bootstrap,
    store::{SnpArtifact, Store},
    Error, IssuerClock, StoreError,
};
use execution_proof_contract::{
    azure_snp::{
        key_release::{verify_authorization, PreparationCapture, Proof},
        BootstrapCapture, BootstrapReceipt, PROFILE,
    },
    bootstrap::BootstrapChallenge,
    gcp_snp::key_release::{KeyReleaseAuthorization, KeyReleaseProfile},
    Signed,
};
use execution_proof_verifier::{
    azure_snp::{appraise, appraise_preparation, Trust},
    worker::TrustedWorker,
    VerificationError,
};
use ring::digest::{digest, SHA384};
#[cfg(test)]
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub trust: Trust,
    pub worker_path: PathBuf,
    pub worker_sha384: String,
    pub capacity: usize,
    pub ttl_seconds: u64,
}

#[derive(Debug)]
pub enum RegistrationError {
    Authority(Error),
    Appraisal(VerificationError),
}

impl std::fmt::Display for RegistrationError {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Authority(error) => error.fmt(output),
            Self::Appraisal(error) => error.fmt(output),
        }
    }
}

impl std::error::Error for RegistrationError {}

impl From<Error> for RegistrationError {
    fn from(error: Error) -> Self {
        Self::Authority(error)
    }
}

impl From<StoreError> for RegistrationError {
    fn from(error: StoreError) -> Self {
        Error::from(error).into()
    }
}

impl From<execution_proof_contract::Error> for RegistrationError {
    fn from(error: execution_proof_contract::Error) -> Self {
        Error::from(error).into()
    }
}

pub struct Authority<'a> {
    config: Config,
    producer_sha384: String,
    signer: SigningKey,
    worker: TrustedWorker,
    store: Store,
    clock: &'a dyn IssuerClock,
}

impl<'a> Authority<'a> {
    pub fn open(
        path: &Path,
        initialize: bool,
        config: Config,
        signer: impl Into<SigningKey>,
        clock: &'a dyn IssuerClock,
    ) -> Result<Self, RegistrationError> {
        let signer = signer.into();
        let trust = &config.trust;
        let producer_sha384 = trust.hardware.producer_sha384()?;
        if signer.public_key() != trust.authority_public_key
            || !(1..=crate::MAX_AUTHORIZATION_TTL_SECS).contains(&config.ttl_seconds)
        {
            return Err(Error::InvalidConfiguration.into());
        }
        let mut identity = PROFILE.as_bytes().to_vec();
        identity.push(0);
        identity.extend(serde_json::to_vec(&config).map_err(|_| Error::InvalidConfiguration)?);
        let worker =
            TrustedWorker::open(&config.worker_path, &config.worker_sha384).map_err(|_| {
                RegistrationError::Appraisal(VerificationError::BackendUnavailable(
                    "azure_snp_worker",
                ))
            })?;
        let store = Store::snp_hardware(
            path,
            &crate::hash(&identity),
            config.capacity,
            clock,
            initialize,
            config.trust.key_release.is_some(),
            false,
        )?;
        Ok(Self {
            config,
            producer_sha384,
            signer,
            worker,
            store,
            clock,
        })
    }

    fn challenge(
        &self,
        statement: BootstrapChallenge,
    ) -> Result<Signed<BootstrapChallenge>, Error> {
        let signature = crate::hex(&self.signer.sign(&statement.signing_bytes()?)?);
        Ok(Signed {
            statement,
            signature,
        })
    }

    pub fn begin(
        &self,
        signed_intent: &[u8],
    ) -> Result<Signed<BootstrapChallenge>, RegistrationError> {
        let trust = &self.config.trust;
        let intent = trust
            .verify_intent(signed_intent)
            .map_err(RegistrationError::Appraisal)?;
        let saved = reserve_bootstrap(
            &self.store,
            &intent,
            signed_intent,
            &trust.profile_sha384,
            &self.producer_sha384,
            self.clock,
            self.config.ttl_seconds,
        )?;
        Ok(self.challenge(saved.challenge)?)
    }

    pub fn authorize_key_release(
        &self,
        id: &str,
        capture: &PreparationCapture,
    ) -> Result<Signed<KeyReleaseAuthorization>, RegistrationError> {
        let reservation = self.store.challenge(id)?;
        let challenge = self.challenge(reservation.challenge)?;
        let appraised_at = self.store.with_live_clock(self.clock, |now| {
            challenge.statement.validity.check_at(now)?;
            Ok(now)
        })?;
        let candidate = appraise_preparation(
            &self.config.trust,
            &reservation.signed_intent_json,
            &challenge,
            capture,
            appraised_at,
            &self.worker,
        )
        .map_err(RegistrationError::Appraisal)?;
        let profile = KeyReleaseProfile::Azure;
        let signature = crate::hex(
            self.signer
                .sign(&candidate.signing_bytes_for(profile)?)?
                .as_ref(),
        );
        let bytes = serde_json::to_vec(&Signed {
            statement: &candidate,
            signature,
        })
        .map_err(|_| Error::InvalidRequest)?;
        let stored = self.store.accept_snp_artifact(
            SnpArtifact::KeyRelease,
            id,
            &candidate.preparation_context_sha384,
            &bytes,
            self.clock,
        )?;
        let signed: Signed<KeyReleaseAuthorization> =
            serde_json::from_slice(&stored).map_err(|_| StoreError::Corrupt)?;
        let trust = &self.config.trust;
        let intent = trust
            .verify_intent(&reservation.signed_intent_json)
            .map_err(RegistrationError::Appraisal)?;
        let now = self.store.with_live_clock(self.clock, Ok)?;
        verify_authorization(
            &signed,
            &trust.authority_public_key,
            &candidate.policy,
            &intent,
            &challenge.statement,
            now,
        )
        .map_err(|_| StoreError::Corrupt)?;
        if (KeyReleaseAuthorization {
            appraised_at: signed.statement.appraised_at,
            ..candidate
        }) != signed.statement
        {
            return Err(StoreError::Corrupt.into());
        }
        Ok(signed)
    }

    pub fn accept(
        &self,
        challenge_id: &str,
        capture: &BootstrapCapture,
    ) -> Result<Signed<BootstrapReceipt>, RegistrationError> {
        self.accept_with_release(challenge_id, capture, None)
    }

    pub fn accept_with_release(
        &self,
        challenge_id: &str,
        capture: &BootstrapCapture,
        proof: Option<&Proof>,
    ) -> Result<Signed<BootstrapReceipt>, RegistrationError> {
        let reservation = self.store.challenge(challenge_id)?;
        let challenge = self.challenge(reservation.challenge)?;
        let appraised_at = self.store.with_live_clock(self.clock, |now| {
            challenge.statement.validity.check_at(now)?;
            Ok(now)
        })?;
        let trust = &self.config.trust;
        let invalid_release =
            || RegistrationError::Appraisal(VerificationError::Invalid("azure_snp_release_proof"));
        let release = match (&trust.key_release, proof) {
            (None, None) => None,
            (Some(policy), Some(proof)) => {
                let retained: Signed<KeyReleaseAuthorization> = serde_json::from_slice(
                    &self
                        .store
                        .snp_artifact(SnpArtifact::KeyRelease, challenge_id)?,
                )
                .map_err(|_| StoreError::Corrupt)?;
                if retained.statement != proof.authorization.statement
                    || retained.signature != proof.authorization.signature
                {
                    return Err(invalid_release());
                }
                let intent = trust
                    .verify_intent(&reservation.signed_intent_json)
                    .map_err(RegistrationError::Appraisal)?;
                let binding = proof
                    .verify(
                        &trust.authority_public_key,
                        policy,
                        &intent,
                        &challenge.statement,
                        appraised_at,
                    )
                    .map_err(|_| invalid_release())?;
                Some((proof, binding))
            }
            _ => return Err(invalid_release()),
        };
        match self
            .store
            .snp_artifact(SnpArtifact::Bootstrap, challenge_id)
        {
            Ok(bytes) => {
                let saved = self.retained_receipt(&bytes, &challenge, capture, appraised_at)?;
                if let Some((proof, binding)) = release {
                    proof
                        .verify_recorder(&binding, capture, &saved.statement.report_id)
                        .map_err(|_| invalid_release())?;
                }
                return Ok(saved);
            }
            Err(StoreError::NotFound) => {}
            Err(error) => return Err(error.into()),
        }
        let statement = appraise(
            trust,
            &reservation.signed_intent_json,
            &challenge,
            capture,
            appraised_at,
            &self.worker,
        )
        .map_err(RegistrationError::Appraisal)?;
        if let Some((proof, binding)) = release {
            proof
                .verify_recorder(&binding, capture, &statement.report_id)
                .map_err(|_| invalid_release())?;
        }
        let mut binding = statement.clone();
        binding.appraised_at = challenge.statement.validity.not_before;
        let digest = digest(&SHA384, &binding.signing_bytes()?);
        let signature = crate::hex(&self.signer.sign(&statement.signing_bytes()?)?);
        let bytes = serde_json::to_vec(&Signed {
            statement,
            signature,
        })
        .map_err(|_| Error::InvalidRequest)?;
        let stored = self.store.accept_snp_artifact(
            SnpArtifact::Bootstrap,
            challenge_id,
            digest
                .as_ref()
                .try_into()
                .map_err(|_| StoreError::Corrupt)?,
            &bytes,
            self.clock,
        )?;
        let now = self.store.with_live_clock(self.clock, |now| {
            challenge.statement.validity.check_at(now)?;
            Ok(now)
        })?;
        self.retained_receipt(&stored, &challenge, capture, now)
    }

    fn retained_receipt(
        &self,
        bytes: &[u8],
        challenge: &Signed<BootstrapChallenge>,
        capture: &BootstrapCapture,
        now: u64,
    ) -> Result<Signed<BootstrapReceipt>, RegistrationError> {
        let receipt: Signed<BootstrapReceipt> =
            serde_json::from_slice(bytes).map_err(|_| StoreError::Corrupt)?;
        BootstrapReceipt::verify(&receipt, &self.config.trust.authority_public_key)
            .map_err(|_| StoreError::Corrupt)?;
        if receipt.statement.appraised_at > now {
            return Err(StoreError::Corrupt.into());
        }
        let challenge = &challenge.statement;
        capture.verify(challenge).map_err(|_| {
            RegistrationError::Appraisal(VerificationError::Invalid("azure_snp_possession"))
        })?;
        if BootstrapReceipt::new(
            challenge,
            capture,
            receipt.statement.report_id,
            receipt.statement.appraised_at,
        )? != receipt.statement
        {
            return Err(StoreError::Conflict.into());
        }
        Ok(receipt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ClockError;
    use execution_proof_contract::{
        azure_snp::{HardwarePolicy, VmIdentity},
        bootstrap::{TenantIntent, TENANT_INTENT_PURPOSE, TENANT_INTENT_VERSION},
        ValidityWindow,
    };
    use std::sync::atomic::{AtomicU64, Ordering};

    struct Clock(AtomicU64);

    impl IssuerClock for Clock {
        fn now_unix_seconds(&self) -> Result<u64, ClockError> {
            Ok(self.0.load(Ordering::SeqCst))
        }
    }

    fn signer(seed: u8) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
    }

    #[test]
    fn returns_same_receipt_and_rejects_new_capture_and_expired_retry() {
        let clock = Clock(AtomicU64::new(100));
        let authority_key = signer(1);
        let tenant_key = signer(2);
        let recorder_key = signer(3);
        let directory = tempfile::tempdir().unwrap();
        let worker_path = std::fs::canonicalize("/bin/false").unwrap();
        let trust = Trust {
            authority_public_key: authority_key.public_key().as_ref().try_into().unwrap(),
            tenant_public_key: tenant_key.public_key().as_ref().try_into().unwrap(),
            audience: "verifier".into(),
            authority: "authority".into(),
            tenant: "tenant".into(),
            profile_sha384: "aa".repeat(48),
            launch_policy_sha384: "bb".repeat(48),
            image_policy_sha384: "cc".repeat(48),
            hardware: HardwarePolicy {
                vm: VmIdentity {
                    resource_id: "/subscriptions/00000000-0000-0000-0000-000000000001/resourcegroups/rg/providers/microsoft.compute/virtualmachines/one".into(),
                    vm_id: "00000000-0000-0000-0000-000000000002".into(),
                },
                cpu: "Milan".into(),
                launch_measurement_hex: "ee".repeat(48),
                launch_policy: 0x30000,
                minimum_tcb: [1; 4],
                firmware_event_log_sha256: "dd".repeat(32),
                uki_pe_sha256: "ee".repeat(32),
                boot_pcrs_hex: std::array::from_fn(|_| "ff".repeat(32)),
                secure_boot_db_signer_sha256: None,
                maa: None,
            },
            amd_crl_der: vec![1],
            key_release: None,
        };
        let intent = TenantIntent {
            version: TENANT_INTENT_VERSION,
            purpose: TENANT_INTENT_PURPOSE.into(),
            authority: trust.authority.clone(),
            tenant: trust.tenant.clone(),
            audience: trust.audience.clone(),
            workload_id: "workload".into(),
            container_role: "application-init".into(),
            attempt_id: "attempt".into(),
            selected_manifest_sha256: "dd".repeat(32),
            effective_launch_sha384: "ee".repeat(48),
            profile_sha384: trust.profile_sha384.clone(),
            launch_policy_sha384: trust.launch_policy_sha384.clone(),
            image_policy_sha384: trust.image_policy_sha384.clone(),
            validity: ValidityWindow {
                not_before: 99,
                expires: 200,
            },
        };
        let intent_signature =
            crate::hex(tenant_key.sign(&intent.signing_bytes().unwrap()).as_ref());
        let intent = serde_json::to_vec(&Signed {
            statement: intent,
            signature: intent_signature,
        })
        .unwrap();
        let config = Config {
            trust,
            capacity: 2,
            ttl_seconds: 25,
            worker_sha384: crate::hash(&std::fs::read(&worker_path).unwrap()),
            worker_path,
        };
        let store_path = directory.path().join("authority.sqlite");
        let authority = Authority::open(&store_path, true, config, authority_key, &clock).unwrap();
        let challenge = authority.begin(&intent).unwrap();
        let saved = authority.begin(&intent).unwrap();
        assert_eq!(saved.statement, challenge.statement);
        assert_eq!(saved.signature, challenge.signature);

        let mut capture = BootstrapCapture {
            recorder_public_key: recorder_key.public_key().as_ref().try_into().unwrap(),
            evidence_json: "{}".into(),
            possession_signature: String::new(),
            key_release: None,
        };
        let sign_capture = |capture: &mut BootstrapCapture| {
            capture.possession_signature = crate::hex(
                recorder_key
                    .sign(&capture.signing_bytes(&challenge.statement).unwrap())
                    .as_ref(),
            );
        };
        sign_capture(&mut capture);
        let id = &challenge.statement.challenge_id;
        assert!(matches!(
            authority.accept(id, &capture),
            Err(RegistrationError::Appraisal(
                VerificationError::BackendUnavailable(_)
            ))
        ));
        assert!(matches!(
            authority.store.snp_artifact(SnpArtifact::Bootstrap, id),
            Err(StoreError::NotFound)
        ));

        // Insert a signed fixture in the retained-result store to check retries.
        let statement =
            BootstrapReceipt::new(&challenge.statement, &capture, [7; 32], 100).unwrap();
        let signature = crate::hex(
            authority
                .signer
                .sign(&statement.signing_bytes().unwrap())
                .unwrap()
                .as_ref(),
        );
        let receipt = Signed {
            statement,
            signature,
        };
        let bytes = serde_json::to_vec(&receipt).unwrap();
        authority
            .store
            .accept_snp_artifact(SnpArtifact::Bootstrap, id, &[8; 48], &bytes, &clock)
            .unwrap();
        clock.0.store(101, Ordering::SeqCst);
        let retry = authority.accept(id, &capture).unwrap();
        assert_eq!(serde_json::to_vec(&retry).unwrap(), bytes);
        capture.evidence_json = "{\"modified\":true}".into();
        sign_capture(&mut capture);
        assert!(matches!(
            authority.accept(id, &capture),
            Err(RegistrationError::Authority(Error::Store(
                StoreError::Conflict
            )))
        ));
        clock
            .0
            .store(challenge.statement.validity.expires, Ordering::SeqCst);
        assert!(matches!(
            authority.accept(id, &capture),
            Err(RegistrationError::Authority(Error::Contract(
                execution_proof_contract::Error::Expired
            )))
        ));
    }
}
