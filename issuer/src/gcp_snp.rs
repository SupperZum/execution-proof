//! Stateful GCP SNP hardware appraisal under an authenticated tenant attempt.
use crate::{
    gcp::GcpIssuerError,
    reserve_bootstrap,
    store::{SnpArtifact, Store},
    Error, IssuerClock, StoreError,
};
use execution_proof_contract::{
    admission::snp::{Authorization, Scope},
    bootstrap::{BootstrapChallenge, VerifiedTenantIntent},
    gcp_snp::{
        key_release::{KeyReleaseAuthorization, KeyReleaseDelivery},
        session::{BootstrapCapture, BootstrapReceipt, ExecutionCapture, Trust},
    },
    Signed,
};
use execution_proof_verifier::{
    gcp_snp::{appraise_bootstrap, appraise_execution, appraise_preparation, HardwareReplay},
    worker::TrustedWorker,
    VerificationError,
};
use ring::{
    rand::{SecureRandom, SystemRandom},
    signature::{Ed25519KeyPair, KeyPair},
};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub trust: Trust,
    pub worker_path: PathBuf,
    pub worker_sha384: String,
    pub capacity: usize,
    pub ttl_seconds: u64,
}

pub struct HardwareAuthority<'a> {
    config: Config,
    signer: Ed25519KeyPair,
    worker: TrustedWorker,
    store: Store,
    clock: &'a dyn IssuerClock,
}
fn hardware_error(e: VerificationError) -> GcpIssuerError {
    match e {
        VerificationError::Invalid(_) => GcpIssuerError::HardwareRejected,
        _ => GcpIssuerError::HardwareUnavailable,
    }
}
impl<'a> HardwareAuthority<'a> {
    pub fn open(
        path: &Path,
        initialize: bool,
        config: Config,
        signer: Ed25519KeyPair,
        clock: &'a dyn IssuerClock,
    ) -> Result<Self, GcpIssuerError> {
        config.trust.digest()?;
        if signer.public_key().as_ref() != config.trust.authority_public_key
            || !(1..=crate::MAX_AUTHORIZATION_TTL_SECS).contains(&config.ttl_seconds)
        {
            return Err(Error::InvalidConfiguration.into());
        }
        let identity =
            crate::hash(&serde_json::to_vec(&config).map_err(|_| Error::InvalidConfiguration)?);
        let worker = TrustedWorker::open(&config.worker_path, &config.worker_sha384)
            .map_err(|_| GcpIssuerError::HardwareUnavailable)?;
        let store = Store::snp_hardware(
            path,
            &identity,
            config.capacity,
            clock,
            initialize,
            config.trust.key_release.is_some(),
            config.trust.pod_admission.is_some(),
        )?;
        Ok(Self {
            config,
            signer,
            worker,
            store,
            clock,
        })
    }
    pub fn begin(
        &self,
        signed_intent: &[u8],
    ) -> Result<Signed<BootstrapChallenge>, GcpIssuerError> {
        let trust = &self.config.trust;
        let intent = trust.intent(signed_intent)?;
        let challenge = reserve_bootstrap(
            &self.store,
            &intent,
            signed_intent,
            &trust.profile_sha384,
            &trust.digest()?,
            self.clock,
            self.config.ttl_seconds,
        )?
        .challenge;
        let signature = crate::hex(self.signer.sign(&challenge.signing_bytes()?).as_ref());
        Ok(Signed {
            statement: challenge,
            signature,
        })
    }
    fn attempt(
        &self,
        challenge_id: &str,
    ) -> Result<(VerifiedTenantIntent, BootstrapChallenge, u64), GcpIssuerError> {
        let reservation = self.store.challenge(challenge_id)?;
        let intent = self.config.trust.intent(&reservation.signed_intent_json)?;
        let at = self.store.with_live_clock(self.clock, |now| {
            reservation.challenge.validity.check_at(now)?;
            Ok(now)
        })?;
        Ok((intent, reservation.challenge, at))
    }

    pub fn authorize_key_release(
        &self,
        id: &str,
        capture: &BootstrapCapture,
    ) -> Result<Signed<KeyReleaseAuthorization>, GcpIssuerError> {
        let (intent, challenge, at) = self.attempt(id)?;
        let trust = &self.config.trust;
        let policy = trust
            .key_release
            .as_ref()
            .ok_or(Error::InvalidConfiguration)?;
        let boot = appraise_preparation(trust, &intent, &challenge, capture, at, &self.worker)
            .map_err(hardware_error)?;
        let context = capture.context(&boot.report_id)?;
        let candidate = KeyReleaseAuthorization {
            policy: policy.clone(),
            authority: trust.authority.clone(),
            tenant: trust.tenant.clone(),
            attempt_id: challenge.attempt_id.clone(),
            intent_sha384: intent.digest_sha384().into(),
            challenge_sha384: challenge.digest_sha384()?,
            keywrap_sha384: capture.binding.keywrap_key_sha384.clone(),
            boot_id: capture.binding.boot_id.clone(),
            report_id: boot.report_id,
            preparation_context_sha384: context,
            validity: challenge.validity,
            appraised_at: at,
        };
        let signature = crate::hex(self.signer.sign(&candidate.signing_bytes()?).as_ref());
        let bytes = serde_json::to_vec(&Signed {
            statement: candidate.clone(),
            signature,
        })
        .map_err(|_| Error::InvalidRequest)?;
        let stored = self.store.accept_snp_artifact(
            SnpArtifact::KeyRelease,
            id,
            &context,
            &bytes,
            self.clock,
        )?;
        let signed: Signed<KeyReleaseAuthorization> =
            serde_json::from_slice(&stored).map_err(|_| StoreError::Corrupt)?;
        let now = self.store.with_live_clock(self.clock, Ok)?;
        KeyReleaseAuthorization::verify(
            &signed,
            &trust.authority_public_key,
            &trust.authority,
            &trust.tenant,
            policy,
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

    pub fn admit_pod(
        &self,
        id: &str,
        container_id: &str,
        guest_nonce: &str,
        delivery: &Signed<KeyReleaseDelivery>,
    ) -> Result<Signed<Authorization>, GcpIssuerError> {
        let (intent, challenge, at) = self.attempt(id)?;
        let permit: Signed<KeyReleaseAuthorization> =
            serde_json::from_slice(&self.store.snp_artifact(SnpArtifact::KeyRelease, id)?)
                .map_err(|_| StoreError::Corrupt)?;
        let scope = Scope::new(
            &self.config.trust,
            &intent,
            &challenge,
            &permit,
            delivery,
            container_id,
            at,
        )?;
        let statement = scope.statement(guest_nonce, at)?;
        let signature = crate::hex(self.signer.sign(&statement.signing_bytes()?).as_ref());
        let stable = scope.statement(guest_nonce, permit.statement.appraised_at)?;
        let context = ring::digest::digest(&ring::digest::SHA384, &stable.signing_bytes()?);
        let context = context
            .as_ref()
            .try_into()
            .map_err(|_| StoreError::Corrupt)?;
        let wire = serde_json::to_vec(&Signed {
            statement,
            signature,
        })
        .map_err(|_| Error::InvalidRequest)?;
        let committed = self.store.accept_snp_artifact(
            SnpArtifact::Admission,
            id,
            context,
            &wire,
            self.clock,
        )?;
        let signed = serde_json::from_slice(&committed).map_err(|_| StoreError::Corrupt)?;
        scope.verify(&signed, guest_nonce, at)?;
        Ok(signed)
    }

    fn pod_admission(&self, id: &str) -> Result<Option<Signed<Authorization>>, GcpIssuerError> {
        if self.config.trust.pod_admission.is_none() {
            return Ok(None);
        }
        let bytes = self.store.snp_artifact(SnpArtifact::Admission, id)?;
        let receipt = serde_json::from_slice(&bytes).map_err(|_| StoreError::Corrupt)?;
        Authorization::verify_signature(&receipt, &self.config.trust.authority_public_key)
            .map_err(|_| StoreError::Corrupt)?;
        Ok(Some(receipt))
    }

    pub fn accept_bootstrap(
        &self,
        id: &str,
        capture: &BootstrapCapture,
        delivery: Option<&Signed<KeyReleaseDelivery>>,
    ) -> Result<Signed<BootstrapReceipt>, GcpIssuerError> {
        let (intent, challenge, at) = self.attempt(id)?;
        let trust = &self.config.trust;
        let boot = appraise_bootstrap(trust, &intent, &challenge, capture, at, &self.worker)
            .map_err(hardware_error)?;
        let delivery_digest = match (&trust.key_release, delivery) {
            (None, None) => None,
            (Some(policy), Some(delivery)) => {
                let bytes = self.store.snp_artifact(SnpArtifact::KeyRelease, id)?;
                let signed: Signed<KeyReleaseAuthorization> =
                    serde_json::from_slice(&bytes).map_err(|_| StoreError::Corrupt)?;
                KeyReleaseAuthorization::verify(
                    &signed,
                    &trust.authority_public_key,
                    &trust.authority,
                    &trust.tenant,
                    policy,
                    at,
                )?;
                signed.statement.check_task_binding(
                    &intent,
                    &challenge,
                    capture,
                    &boot.report_id,
                )?;
                KeyReleaseDelivery::verify(
                    delivery,
                    &signed.statement,
                    &policy.kbs_proof_public_key,
                )?;
                Some(delivery.statement.digest_sha384()?)
            }
            _ => return Err(GcpIssuerError::HardwareRejected),
        };
        if let Some(admission) = self.pod_admission(id)? {
            let authorization = &admission.statement;
            if Some(&authorization.delivery_sha384) != delivery_digest.as_ref()
                || authorization.appraised_at > at
                || authorization.binding.challenge_sha384 != challenge.digest_sha384()?
            {
                return Err(GcpIssuerError::HardwareRejected);
            }
        }
        let context = capture.context(&boot.report_id)?;
        let mut execution_nonce = [0; 32];
        SystemRandom::new()
            .fill(&mut execution_nonce)
            .map_err(|_| Error::EntropyUnavailable)?;
        let challenge_sha384 = challenge.digest_sha384()?;
        let candidate = BootstrapReceipt {
            recorder_public_key: capture.recorder_public_key,
            challenge_sha384: challenge_sha384.clone(),
            bootstrap_context_sha384: context,
            report_id: boot.report_id,
            execution_nonce,
            appraised_at: at,
            key_release_delivery_sha384: delivery_digest.clone(),
        };
        let signature = crate::hex(self.signer.sign(&candidate.signing_bytes()?).as_ref());
        let bytes = serde_json::to_vec(&Signed {
            statement: candidate,
            signature,
        })
        .map_err(|_| Error::InvalidRequest)?;
        let stored = self.store.accept_snp_artifact(
            SnpArtifact::Bootstrap,
            id,
            &context,
            &bytes,
            self.clock,
        )?;
        let signed: Signed<BootstrapReceipt> =
            serde_json::from_slice(&stored).map_err(|_| StoreError::Corrupt)?;
        BootstrapReceipt::verify(&signed, &trust.authority_public_key)
            .map_err(|_| StoreError::Corrupt)?;
        let r = &signed.statement;
        if r.recorder_public_key != capture.recorder_public_key
            || r.challenge_sha384 != challenge_sha384
            || r.report_id != boot.report_id
            || r.bootstrap_context_sha384 != context
        {
            return Err(StoreError::Corrupt.into());
        }
        if r.key_release_delivery_sha384 != delivery_digest {
            return Err(GcpIssuerError::HardwareRejected);
        }
        Ok(signed)
    }
    pub fn execution(
        &self,
        id: &str,
        capture: &ExecutionCapture,
    ) -> Result<HardwareReplay, GcpIssuerError> {
        let (intent, challenge, at) = self.attempt(id)?;
        let receipt = serde_json::from_slice(&self.store.snp_artifact(SnpArtifact::Bootstrap, id)?)
            .map_err(|_| StoreError::Corrupt)?;
        if let Some(admission) = self.pod_admission(id)? {
            admission.statement.check_record(&capture.record)?;
        }
        let appraisal = appraise_execution(
            &self.config.trust,
            &intent,
            &challenge,
            &receipt,
            capture,
            at,
            &self.worker,
        )
        .map_err(hardware_error)?;
        self.store
            .with_live_clock(self.clock, |now| Ok(challenge.validity.check_at(now)?))?;
        Ok(appraisal)
    }
}
