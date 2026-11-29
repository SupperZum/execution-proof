//! Separate preparation authorization for delivery of an encrypted OCI layer key.
use super::{wire::wire_hex, PROFILE, VERSION};
use crate::{
    bootstrap::{BootstrapChallenge, VerifiedTenantIntent},
    frame, hex_bytes, identifier, sha384, transcript, verify_signature, Error, Signed,
    ValidityWindow,
};
use ring::digest::{digest, SHA256};
use serde::{Deserialize, Serialize};

pub const KEY_RELEASE_HTTP_PATH: &str = "/kbs/launch/gcp-snp/v1/key-release";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct KeyReleaseRequest<R> {
    pub authorization: Signed<KeyReleaseAuthorization>,
    pub recipient: R,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct KeyReleaseResponse {
    pub receipt: Signed<KeyReleaseDelivery>,
    #[serde(with = "wire_hex")]
    pub jwe: Vec<u8>,
}

/// Trusted Authority and KBS configuration for one workload and key resource.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct KeyReleasePolicy {
    pub kbs_audience: String,
    pub kbs_proof_public_key: [u8; 32],
    pub workload_id: String,
    pub manifest_sha256: String,
    pub rootfs_sha384: String,
    pub resource_path: [String; 3],
}

impl KeyReleasePolicy {
    pub fn validate(&self) -> Result<(), Error> {
        self.append_to(&mut Vec::new())
    }

    fn append_to(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        for id in [&self.kbs_audience, &self.workload_id] {
            identifier(id)?;
            frame(out, id.as_bytes());
        }
        if self.kbs_proof_public_key == [0; 32] {
            return Err(Error::InvalidField);
        }
        frame(out, &self.kbs_proof_public_key);
        frame(out, &nonzero_hex(&self.manifest_sha256, 32)?);
        frame(out, &nonzero_hex(&self.rootfs_sha384, 48)?);
        for part in &self.resource_path {
            let mut bytes = part.bytes();
            if part.len() > crate::MAX_ID_BYTES
                || !bytes
                    .next()
                    .is_some_and(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
                || !bytes.all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
            {
                return Err(Error::InvalidField);
            }
            frame(out, part.as_bytes());
        }
        Ok(())
    }

    pub fn check_intent(&self, intent: &VerifiedTenantIntent) -> Result<(), Error> {
        let intent = intent.statement();
        if self.workload_id != intent.workload_id
            || self.manifest_sha256 != intent.selected_manifest_sha256
        {
            return Err(Error::BindingMismatch);
        }
        Ok(())
    }

    /// Use this nonce with the SNP bootstrap report format for preparation
    /// evidence. Such evidence cannot satisfy the ordinary Kata bootstrap,
    /// which uses the original challenge nonce.
    pub fn preparation_nonce(
        &self,
        challenge: &BootstrapChallenge,
        keywrap_sha384: &str,
    ) -> Result<[u8; 32], Error> {
        let mut out = transcript(b"gcp-snp-key-release-preparation", VERSION);
        frame(&mut out, PROFILE.as_bytes());
        frame(&mut out, &hex_bytes(&challenge.digest_sha384()?, 48)?);
        self.append_to(&mut out)?;
        frame(&mut out, &nonzero_hex(keywrap_sha384, 48)?);
        Ok(digest(&SHA256, &out)
            .as_ref()
            .try_into()
            .expect("SHA-256 output is 32 bytes"))
    }
}

/// Public permission to wrap one resource to the attested preparation key.
/// It also commits to the guest boot that the Kata recorder must join.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct KeyReleaseAuthorization {
    pub policy: KeyReleasePolicy,
    pub authority: String,
    pub tenant: String,
    pub attempt_id: String,
    pub intent_sha384: String,
    pub challenge_sha384: String,
    pub keywrap_sha384: String,
    pub boot_id: String,
    #[serde(with = "wire_hex")]
    pub report_id: [u8; 32],
    #[serde(with = "wire_hex")]
    pub preparation_context_sha384: [u8; 48],
    pub validity: ValidityWindow,
    pub appraised_at: u64,
}

impl KeyReleaseAuthorization {
    pub fn signing_bytes(&self) -> Result<Vec<u8>, Error> {
        self.validity.check_at(self.appraised_at)?;
        if self.report_id == [0; 32] || self.preparation_context_sha384 == [0; 48] {
            return Err(Error::InvalidField);
        }
        let mut out = transcript(b"gcp-snp-key-release-authorization", VERSION);
        frame(&mut out, PROFILE.as_bytes());
        self.policy.append_to(&mut out)?;
        for id in [
            &self.authority,
            &self.tenant,
            &self.attempt_id,
            &self.boot_id,
        ] {
            identifier(id)?;
            frame(&mut out, id.as_bytes());
        }
        for commitment in [
            &self.intent_sha384,
            &self.challenge_sha384,
            &self.keywrap_sha384,
        ] {
            frame(&mut out, &nonzero_hex(commitment, 48)?);
        }
        frame(&mut out, &self.report_id);
        frame(&mut out, &self.preparation_context_sha384);
        self.validity.append_to(&mut out)?;
        frame(&mut out, &self.appraised_at.to_be_bytes());
        Ok(out)
    }

    pub fn digest_sha384(&self) -> Result<String, Error> {
        Ok(sha384(&self.signing_bytes()?))
    }

    pub fn check_task_binding(
        &self,
        intent: &VerifiedTenantIntent,
        challenge: &BootstrapChallenge,
        capture: &super::session::BootstrapCapture,
        report_id: &[u8; 32],
    ) -> Result<(), Error> {
        if &self.report_id != report_id
            || self.boot_id != capture.binding.boot_id
            || self.keywrap_sha384 != capture.binding.keywrap_key_sha384
            || self.intent_sha384 != intent.digest_sha384()
            || self.challenge_sha384 != challenge.digest_sha384()?
            || self.attempt_id != challenge.attempt_id
            || self.validity != challenge.validity
        {
            return Err(Error::BindingMismatch);
        }
        Ok(())
    }

    pub fn verify(
        signed: &Signed<Self>,
        authority_key: &[u8; 32],
        authority: &str,
        tenant: &str,
        policy: &KeyReleasePolicy,
        now: u64,
    ) -> Result<(), Error> {
        let release = &signed.statement;
        if release.authority != authority || release.tenant != tenant || &release.policy != policy {
            return Err(Error::BindingMismatch);
        }
        release.validity.check_at(now)?;
        if release.appraised_at > now {
            return Err(Error::NotYetValid);
        }
        verify_signature(authority_key, &release.signing_bytes()?, &signed.signature)
    }
}

/// KBS commits to the exact ciphertext it wrapped for the authorized recipient.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct KeyReleaseDelivery {
    pub authorization_sha384: String,
    pub ciphertext_sha384: String,
}

impl KeyReleaseDelivery {
    pub fn signing_bytes(&self) -> Result<Vec<u8>, Error> {
        let mut out = transcript(b"gcp-snp-key-release-delivery", VERSION);
        frame(&mut out, PROFILE.as_bytes());
        frame(&mut out, &nonzero_hex(&self.authorization_sha384, 48)?);
        frame(&mut out, &nonzero_hex(&self.ciphertext_sha384, 48)?);
        Ok(out)
    }

    pub fn digest_sha384(&self) -> Result<String, Error> {
        Ok(sha384(&self.signing_bytes()?))
    }

    pub fn verify(
        signed: &Signed<Self>,
        expected: &KeyReleaseAuthorization,
        kbs_key: &[u8; 32],
    ) -> Result<(), Error> {
        let delivery = &signed.statement;
        if delivery.authorization_sha384 != expected.digest_sha384()? || *kbs_key == [0; 32] {
            return Err(Error::BindingMismatch);
        }
        verify_signature(kbs_key, &delivery.signing_bytes()?, &signed.signature)
    }
}

impl KeyReleaseResponse {
    pub fn verify(
        &self,
        expected: &KeyReleaseAuthorization,
        kbs_key: &[u8; 32],
    ) -> Result<(), Error> {
        if self.jwe.is_empty() || self.jwe.len() > crate::credential::MAX_CREDENTIAL_JWE_BYTES {
            return Err(Error::TooLarge);
        }
        KeyReleaseDelivery::verify(&self.receipt, expected, kbs_key)?;
        if sha384(&self.jwe) != self.receipt.statement.ciphertext_sha384 {
            return Err(Error::BindingMismatch);
        }
        Ok(())
    }
}

fn nonzero_hex(value: &str, bytes: usize) -> Result<Vec<u8>, Error> {
    let decoded = hex_bytes(value, bytes)?;
    if decoded.iter().all(|b| *b == 0) {
        return Err(Error::InvalidField);
    }
    Ok(decoded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bootstrap::{BOOTSTRAP_VERSION, CHALLENGE_PURPOSE};
    use ring::signature::{Ed25519KeyPair, KeyPair};

    fn policy() -> KeyReleasePolicy {
        KeyReleasePolicy {
            kbs_audience: "snp-kbs".into(),
            kbs_proof_public_key: [1; 32],
            workload_id: "workload".into(),
            manifest_sha256: "11".repeat(32),
            rootfs_sha384: "15".repeat(48),
            resource_path: ["workloads".into(), "oci-key".into(), "key-a".into()],
        }
    }

    #[test]
    fn preparation_nonce_pins_attempt_resource_and_recipient_in_its_own_domain() {
        let mut challenge = BootstrapChallenge {
            version: BOOTSTRAP_VERSION,
            purpose: CHALLENGE_PURPOSE.into(),
            audience: "snp".into(),
            authority: "authority".into(),
            tenant: "tenant".into(),
            workload_id: "workload".into(),
            attempt_id: "attempt".into(),
            challenge_id: "11".repeat(32),
            nonce_hex: "22".repeat(32),
            intent_sha384: "33".repeat(48),
            boot_profile_sha384: "44".repeat(48),
            producer_profile_sha384: "55".repeat(48),
            validity: ValidityWindow {
                not_before: 100,
                expires: 200,
            },
        };
        let mut policy = policy();
        let key = "66".repeat(48);
        let nonce = policy.preparation_nonce(&challenge, &key).unwrap();
        assert_ne!(nonce, [0x22; 32]);
        assert_ne!(
            nonce,
            policy
                .preparation_nonce(&challenge, &"77".repeat(48))
                .unwrap()
        );
        policy.resource_path[2] = "key-b".into();
        assert_ne!(nonce, policy.preparation_nonce(&challenge, &key).unwrap());
        policy.resource_path[2] = "key-a".into();
        challenge.attempt_id = "other-attempt".into();
        assert_ne!(nonce, policy.preparation_nonce(&challenge, &key).unwrap());
    }

    #[test]
    fn release_signature_rejects_substitution_and_expiry() {
        let key = Ed25519KeyPair::from_seed_unchecked(&[9; 32]).unwrap();
        let policy = policy();
        let auth = KeyReleaseAuthorization {
            policy: policy.clone(),
            authority: "authority".into(),
            tenant: "tenant".into(),
            attempt_id: "attempt".into(),
            intent_sha384: "22".repeat(48),
            challenge_sha384: "33".repeat(48),
            keywrap_sha384: "44".repeat(48),
            boot_id: "boot-id".into(),
            report_id: [5; 32],
            preparation_context_sha384: [6; 48],
            validity: ValidityWindow {
                not_before: 100,
                expires: 200,
            },
            appraised_at: 110,
        };
        let sig = key.sign(&auth.signing_bytes().unwrap());
        let mut signed = Signed {
            statement: auth,
            signature: sig
                .as_ref()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
        };
        let public = key.public_key().as_ref().try_into().unwrap();
        let verify = |signed: &Signed<KeyReleaseAuthorization>,
                      tenant: &str,
                      policy: &KeyReleasePolicy,
                      now| {
            KeyReleaseAuthorization::verify(signed, public, "authority", tenant, policy, now)
        };
        assert!(verify(&signed, "tenant", &policy, 120).is_ok());
        assert!(verify(&signed, "tenant", &policy, 200).is_err());
        assert!(verify(&signed, "tenant", &policy, 109).is_err());
        assert!(verify(&signed, "other-tenant", &policy, 120).is_err());
        let mut wrong = policy.clone();
        wrong.manifest_sha256 = "77".repeat(32);
        assert!(verify(&signed, "tenant", &wrong, 120).is_err());
        wrong = policy.clone();
        wrong.resource_path[2] = "other-key".into();
        assert!(verify(&signed, "tenant", &wrong, 120).is_err());
        signed.statement.keywrap_sha384 = "77".repeat(48);
        assert!(verify(&signed, "tenant", &policy, 120).is_err());
    }
}
