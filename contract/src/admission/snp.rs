//! Authorization of a Pod-bound SNP preparation after actual KBS delivery.
use super::{AdmissionAuthorizationV1, VerifiedAdmissionAuthorization};
use crate::{
    binding_frames,
    bootstrap::{BootstrapChallenge, VerifiedTenantIntent},
    execution::ExecutionRecord,
    frame,
    gcp_snp::{
        key_release::{KeyReleaseAuthorization, KeyReleaseDelivery},
        session::Trust,
    },
    hex_bytes, identifier, sha384, transcript, validate_binding, verify_signature, Error,
    LaunchBinding, Signed, ValidityWindow,
};
use serde::{Deserialize, Serialize};

const PURPOSE: &str = "qlad.execution-proof.gcp-snp-pod-admission.v1";
const VERSION: u16 = 1;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub audience: String,
    pub admission_policy_sha384: String,
}

impl Policy {
    pub(crate) fn validate(&self) -> Result<(), Error> {
        identifier(&self.audience)?;
        hex_bytes(&self.admission_policy_sha384, 48)?;
        Ok(())
    }
}

/// Exactly one attempt ID is available per Kubernetes UID in this profile.
pub fn pod_uid(attempt_id: &str) -> Result<&str, Error> {
    let uid = attempt_id.strip_prefix("pod-").ok_or(Error::InvalidField)?;
    let bytes = uid.as_bytes();
    if bytes.len() != 36
        || bytes.iter().enumerate().any(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                *byte != b'-'
            } else {
                !(byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
            }
        })
    {
        return Err(Error::InvalidField);
    }
    Ok(uid)
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Authorization {
    pub version: u16,
    pub purpose: String,
    pub admission_policy_sha384: String,
    pub audience: String,
    pub pod_uid: String,
    pub container_id: String,
    pub guest_nonce: String,
    pub permit_sha384: String,
    pub delivery_sha384: String,
    pub binding: LaunchBinding,
    pub appraised_at: u64,
    pub validity: ValidityWindow,
}

impl Authorization {
    pub fn signing_bytes(&self) -> Result<Vec<u8>, Error> {
        if self.version != VERSION || self.purpose != PURPOSE {
            return Err(Error::WrongPurpose);
        }
        validate_binding(&self.binding)?;
        self.validity.check_at(self.appraised_at)?;
        identifier(&self.audience)?;
        if pod_uid(&self.binding.attempt_id)? != self.pod_uid {
            return Err(Error::BindingMismatch);
        }
        let mut out = transcript(b"gcp-snp-pod-admission", VERSION);
        for field in [&self.purpose, &self.audience, &self.pod_uid] {
            frame(&mut out, field.as_bytes());
        }
        for (field, length) in [
            (&self.admission_policy_sha384, 48),
            (&self.container_id, 32),
            (&self.guest_nonce, 32),
            (&self.permit_sha384, 48),
            (&self.delivery_sha384, 48),
        ] {
            let value = hex_bytes(field, length)?;
            if value.iter().all(|byte| *byte == 0) {
                return Err(Error::InvalidField);
            }
            frame(&mut out, &value);
        }
        binding_frames(&mut out, &self.binding);
        frame(&mut out, &self.appraised_at.to_be_bytes());
        self.validity.append_to(&mut out)?;
        Ok(out)
    }

    pub fn check_record(&self, record: &ExecutionRecord) -> Result<(), Error> {
        if record.grant_sha384 != self.permit_sha384
            || record.admission_context_sha384 != sha384(&self.signing_bytes()?)
            || record.candidate_spec_sha384 != self.binding.effective_launch_sha384
            || record.task.container_id != self.container_id
        {
            return Err(Error::BindingMismatch);
        }
        Ok(())
    }

    pub fn verify_signature(signed: &Signed<Self>, authority: &[u8; 32]) -> Result<(), Error> {
        verify_signature(
            authority,
            &signed.statement.signing_bytes()?,
            &signed.signature,
        )
    }
}

/// Facts available to the Authority and both measured roles after key delivery.
/// Construction authenticates the same release and delivery independently.
pub struct Scope {
    authorization: Authorization,
    authority: [u8; 32],
    kbs: [u8; 32],
}

impl Scope {
    pub fn new(
        trust: &Trust,
        intent: &VerifiedTenantIntent,
        challenge: &BootstrapChallenge,
        authorization: &Signed<KeyReleaseAuthorization>,
        delivery: &Signed<KeyReleaseDelivery>,
        container_id: &str,
        at: u64,
    ) -> Result<Self, Error> {
        let policy = trust.pod_admission.as_ref().ok_or(Error::InvalidField)?;
        let release = trust.key_release.as_ref().ok_or(Error::InvalidField)?;
        let permit = &authorization.statement;
        let tenant = intent.statement();
        policy.validate()?;
        release.check_intent(intent)?;
        KeyReleaseAuthorization::verify(
            authorization,
            &trust.authority_public_key,
            &trust.authority,
            &trust.tenant,
            release,
            at,
        )?;
        KeyReleaseDelivery::verify(delivery, permit, &release.kbs_proof_public_key)?;
        if challenge.producer_profile_sha384 != trust.digest()?
            || challenge.intent_sha384 != intent.digest_sha384()
            || intent.tenant_key_sha384() != sha384(&trust.tenant_public_key)
            || permit.intent_sha384 != intent.digest_sha384()
            || permit.challenge_sha384 != challenge.digest_sha384()?
            || permit.attempt_id != tenant.attempt_id
            || permit.attempt_id != challenge.attempt_id
            || permit.validity != challenge.validity
        {
            return Err(Error::BindingMismatch);
        }
        let binding = LaunchBinding {
            authority: tenant.authority.clone(),
            tenant: tenant.tenant.clone(),
            workload_id: tenant.workload_id.clone(),
            container_role: tenant.container_role.clone(),
            attempt_id: tenant.attempt_id.clone(),
            boot_id: permit.boot_id.clone(),
            channel_key_sha384: permit.keywrap_sha384.clone(),
            bootstrap_context_sha384: crate::hex(&permit.preparation_context_sha384),
            selected_manifest_sha256: tenant.selected_manifest_sha256.clone(),
            effective_launch_sha384: tenant.effective_launch_sha384.clone(),
            profile_sha384: tenant.profile_sha384.clone(),
            launch_policy_sha384: tenant.launch_policy_sha384.clone(),
            image_policy_sha384: tenant.image_policy_sha384.clone(),
            challenge_sha384: permit.challenge_sha384.clone(),
        };
        hex_bytes(container_id, 32)?;
        validate_binding(&binding)?;
        Ok(Self {
            authorization: Authorization {
                version: VERSION,
                purpose: PURPOSE.into(),
                admission_policy_sha384: policy.admission_policy_sha384.clone(),
                audience: policy.audience.clone(),
                pod_uid: pod_uid(&tenant.attempt_id)?.into(),
                container_id: container_id.into(),
                guest_nonce: String::new(),
                permit_sha384: permit.digest_sha384()?,
                delivery_sha384: delivery.statement.digest_sha384()?,
                binding,
                appraised_at: permit.appraised_at,
                validity: permit.validity,
            },
            authority: trust.authority_public_key,
            kbs: release.kbs_proof_public_key,
        })
    }

    pub fn binding(&self) -> &LaunchBinding {
        &self.authorization.binding
    }

    pub fn permit_sha384(&self) -> &str {
        &self.authorization.permit_sha384
    }

    pub fn statement(&self, guest_nonce: &str, at: u64) -> Result<Authorization, Error> {
        if at < self.authorization.appraised_at {
            return Err(Error::InvalidTime);
        }
        let candidate = Authorization {
            guest_nonce: guest_nonce.into(),
            appraised_at: at,
            ..self.authorization.clone()
        };
        candidate.signing_bytes()?;
        Ok(candidate)
    }

    pub fn verify(
        &self,
        signed: &Signed<Authorization>,
        guest_nonce: &str,
        at: u64,
    ) -> Result<VerifiedAdmissionAuthorization, Error> {
        let statement = &signed.statement;
        if statement.appraised_at > at
            || self.statement(guest_nonce, statement.appraised_at)? != *statement
        {
            return Err(Error::BindingMismatch);
        }
        let bytes = statement.signing_bytes()?;
        verify_signature(&self.authority, &bytes, &signed.signature)?;
        Ok(VerifiedAdmissionAuthorization {
            authority_key_digest: sha384(&self.authority),
            authorization: AdmissionAuthorizationV1 {
                version: VERSION,
                purpose: PURPOSE.into(),
                audience: statement.audience.clone(),
                issuer: statement.binding.authority.clone(),
                profile: crate::gcp_snp::PROFILE.into(),
                grant_id: format!("snp-{}", statement.permit_sha384),
                grant_sha384: statement.permit_sha384.clone(),
                aggregate_sha384: statement.delivery_sha384.clone(),
                aggregate_key_sha384: sha384(&self.kbs),
                context_sha384: sha384(&bytes),
                guest_nonce: statement.guest_nonce.clone(),
                admission_policy_sha384: statement.admission_policy_sha384.clone(),
                validity: statement.validity,
                binding: statement.binding.clone(),
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        bootstrap::{
            TenantIntent, BOOTSTRAP_VERSION, CHALLENGE_PURPOSE, TENANT_INTENT_PURPOSE,
            TENANT_INTENT_VERSION,
        },
        gcp_snp::{
            key_release::KeyReleasePolicy,
            wire::{MinimumTcb, Platform, QualifiedBoot},
        },
    };
    use ring::signature::{Ed25519KeyPair, KeyPair};

    fn signed<T>(key: &Ed25519KeyPair, value: T, bytes: &[u8]) -> Signed<T> {
        Signed {
            statement: value,
            signature: crate::hex(key.sign(bytes).as_ref()),
        }
    }

    #[test]
    fn verifies_exact_pod_recipient_delivery_and_live_guest_nonce() {
        let authority = Ed25519KeyPair::from_seed_unchecked(&[1; 32]).unwrap();
        let tenant = Ed25519KeyPair::from_seed_unchecked(&[2; 32]).unwrap();
        let kbs = Ed25519KeyPair::from_seed_unchecked(&[3; 32]).unwrap();
        let key = |kp: &Ed25519KeyPair| kp.public_key().as_ref().try_into().unwrap();
        let release = KeyReleasePolicy {
            kbs_audience: "kbs".into(),
            kbs_proof_public_key: key(&kbs),
            workload_id: "workload".into(),
            manifest_sha256: "ab".repeat(32),
            rootfs_sha384: "aa".repeat(48),
            resource_path: ["app".into(), "key".into(), "data".into()],
        };
        let trust = Trust {
            authority_public_key: key(&authority),
            tenant_public_key: key(&tenant),
            audience: "audience".into(),
            authority: "authority".into(),
            tenant: "tenant".into(),
            profile_sha384: "33".repeat(48),
            launch_policy_sha384: "44".repeat(48),
            image_policy_sha384: "55".repeat(48),
            platform: Platform {
                project_id: "project".into(),
                project_number: 1.try_into().unwrap(),
                zone: "us-central1-a".into(),
                instance_id: 2.try_into().unwrap(),
                ak_sha256: [1; 32],
                google_root_der: vec![2],
                launch_measurement: [3; 48],
                minimum_tcb: MinimumTcb {
                    bootloader: 1,
                    tee: 1,
                    snp: 1,
                    microcode: 1,
                },
                boot: QualifiedBoot {
                    pcr_digest: [4; 32],
                    uki_pe_sha256: [5; 32],
                    cmdline_sha256: [6; 32],
                    initrd_sha256: [7; 32],
                },
            },
            amd_crl_der: vec![8],
            key_release: Some(release.clone()),
            pod_admission: Some(Policy {
                audience: "admission".into(),
                admission_policy_sha384: "66".repeat(48),
            }),
        };
        let validity = ValidityWindow {
            not_before: 100,
            expires: 200,
        };
        let attempt_id = "pod-aabbbbaa-aaaa-bbbb-cccc-abab12345678";
        let intent = TenantIntent {
            version: TENANT_INTENT_VERSION,
            purpose: TENANT_INTENT_PURPOSE.into(),
            audience: trust.audience.clone(),
            authority: trust.authority.clone(),
            tenant: trust.tenant.clone(),
            workload_id: release.workload_id.clone(),
            container_role: "application-init".into(),
            attempt_id: attempt_id.into(),
            selected_manifest_sha256: release.manifest_sha256.clone(),
            effective_launch_sha384: "77".repeat(48),
            profile_sha384: trust.profile_sha384.clone(),
            launch_policy_sha384: trust.launch_policy_sha384.clone(),
            image_policy_sha384: trust.image_policy_sha384.clone(),
            validity,
        };
        let bytes = intent.signing_bytes().unwrap();
        let wire = serde_json::to_vec(&signed(&tenant, intent, &bytes)).unwrap();
        let intent = trust.intent(&wire).unwrap();
        let challenge = BootstrapChallenge {
            version: BOOTSTRAP_VERSION,
            purpose: CHALLENGE_PURPOSE.into(),
            audience: trust.audience.clone(),
            authority: trust.authority.clone(),
            tenant: trust.tenant.clone(),
            workload_id: release.workload_id.clone(),
            attempt_id: attempt_id.into(),
            challenge_id: "challenge".into(),
            nonce_hex: "88".repeat(32),
            intent_sha384: intent.digest_sha384().into(),
            boot_profile_sha384: trust.profile_sha384.clone(),
            producer_profile_sha384: trust.digest().unwrap(),
            validity,
        };
        let permit = KeyReleaseAuthorization {
            policy: release,
            authority: trust.authority.clone(),
            tenant: trust.tenant.clone(),
            attempt_id: attempt_id.into(),
            intent_sha384: intent.digest_sha384().into(),
            challenge_sha384: challenge.digest_sha384().unwrap(),
            keywrap_sha384: "99".repeat(48),
            boot_id: "boot".into(),
            report_id: [7; 32],
            preparation_context_sha384: [6; 48],
            validity,
            appraised_at: 120,
        };
        let bytes = permit.signing_bytes().unwrap();
        let permit = signed(&authority, permit, &bytes);
        let delivery = |cipher: &str| {
            let value = KeyReleaseDelivery {
                authorization_sha384: permit.statement.digest_sha384().unwrap(),
                ciphertext_sha384: cipher.repeat(48),
            };
            let bytes = value.signing_bytes().unwrap();
            signed(&kbs, value, &bytes)
        };
        let select = |delivery: &Signed<KeyReleaseDelivery>, cid: &str| {
            Scope::new(&trust, &intent, &challenge, &permit, delivery, cid, 130).unwrap()
        };
        let scope = select(&delivery("aa"), &"ab".repeat(32));
        let nonce = "cc".repeat(32);
        let authorized = scope.statement(&nonce, 131).unwrap();
        let bytes = authorized.signing_bytes().unwrap();
        let receipt = signed(&authority, authorized, &bytes);
        let verified = scope.verify(&receipt, &nonce, 132).unwrap();
        assert_eq!(verified.binding().attempt_id, attempt_id);
        assert_eq!(verified.context_digest(), sha384(&bytes));
        assert!(scope.verify(&receipt, &"dd".repeat(32), 132).is_err());
        assert!(scope.verify(&receipt, &nonce, 130).is_err());
        assert!(select(&delivery("bc"), &"ab".repeat(32))
            .verify(&receipt, &nonce, 132)
            .is_err());
        assert!(select(&delivery("aa"), &"ac".repeat(32))
            .verify(&receipt, &nonce, 132)
            .is_err());
        let mut foreign = receipt;
        foreign.statement.pod_uid = "abbabba0-aaaa-bbbb-cccc-abab12345678".into();
        assert!(scope.verify(&foreign, &nonce, 132).is_err());
        assert!(pod_uid(&attempt_id.to_uppercase()).is_err());
    }
}
