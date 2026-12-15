//! Signed inputs and receipts for GCP SNP hardware appraisal.
use super::{
    key_release::{KeyReleaseAuthorization, KeyReleaseDelivery, KeyReleasePolicy},
    wire::{wire_hex, Evidence, Platform},
    PROFILE, VERSION,
};
use crate::{
    bootstrap::{
        verify_tenant_intent, BootstrapChallenge, TenantIntentExpectations, VerifiedTenantIntent,
    },
    execution::ExecutionRecord,
    frame,
    gcp_bootstrap::GcpBootstrapBinding,
    hex_bytes, sha384, transcript, verify_signature, Error, Signed,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Trust {
    pub authority_public_key: [u8; 32],
    pub tenant_public_key: [u8; 32],
    pub audience: String,
    pub authority: String,
    pub tenant: String,
    pub profile_sha384: String,
    pub launch_policy_sha384: String,
    pub image_policy_sha384: String,
    pub platform: Platform,
    #[serde(with = "wire_hex")]
    pub amd_crl_der: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_release: Option<KeyReleasePolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod_admission: Option<crate::admission::snp::Policy>,
}

impl Trust {
    /// Pins the operator's platform, policy, principals and collateral snapshot.
    pub fn digest(&self) -> Result<String, Error> {
        if self.authority_public_key == self.tenant_public_key
            || self.authority_public_key == [0; 32]
            || self.tenant_public_key == [0; 32]
            || self.amd_crl_der.is_empty()
            || self.platform.google_root_der.is_empty()
        {
            return Err(Error::InvalidField);
        }
        if let Some(policy) = &self.key_release {
            policy.validate()?;
            if [self.authority_public_key, self.tenant_public_key]
                .contains(&policy.kbs_proof_public_key)
            {
                return Err(Error::ConfusedKeys);
            }
        }
        if let Some(policy) = &self.pod_admission {
            policy.validate()?;
            if self.key_release.is_none() {
                return Err(Error::InvalidField);
            }
        }
        let mut out = transcript(b"gcp-snp-trust", VERSION);
        frame(&mut out, PROFILE.as_bytes());
        frame(
            &mut out,
            &serde_json::to_vec(self).map_err(|_| Error::Malformed)?,
        );
        Ok(sha384(&out))
    }
    pub fn intent(&self, signed: &[u8]) -> Result<VerifiedTenantIntent, Error> {
        let intent = verify_tenant_intent(
            signed,
            &TenantIntentExpectations {
                tenant_public_key: self.tenant_public_key,
                audience: self.audience.clone(),
                authority: self.authority.clone(),
                tenant: self.tenant.clone(),
                profile_sha384: self.profile_sha384.clone(),
            },
        )?;
        let s = intent.statement();
        if self.pod_admission.is_some() {
            crate::admission::snp::pod_uid(&s.attempt_id)?;
        } else if s.attempt_id.starts_with("pod-") {
            return Err(Error::BindingMismatch);
        }
        if s.launch_policy_sha384 != self.launch_policy_sha384
            || s.image_policy_sha384 != self.image_policy_sha384
        {
            return Err(Error::BindingMismatch);
        }
        if let Some(policy) = &self.key_release {
            policy.check_intent(&intent)?;
        }
        Ok(intent)
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapCapture {
    pub binding: GcpBootstrapBinding,
    pub recorder_public_key: [u8; 32],
    pub possession_signature: String,
    pub evidence: Evidence,
}

impl BootstrapCapture {
    pub fn possession_bytes(&self) -> Result<Vec<u8>, Error> {
        let mut out = transcript(b"gcp-snp-recorder-possession", VERSION);
        frame(&mut out, &self.binding.canonical_bytes()?);
        frame(&mut out, &self.recorder_public_key);
        frame(&mut out, &self.evidence.digest());
        Ok(out)
    }
    pub fn verify(&self, challenge: &BootstrapChallenge, trust: &Trust) -> Result<(), Error> {
        if self.binding.challenge_sha384 != challenge.digest_sha384()?
            || self.binding.boot_binding_sha384 != challenge.producer_profile_sha384
            || self.binding.recorder_key_sha384 != sha384(&self.recorder_public_key)
            || [trust.authority_public_key, trust.tenant_public_key]
                .contains(&self.recorder_public_key)
        {
            return Err(Error::BindingMismatch);
        }
        verify_signature(
            &self.recorder_public_key,
            &self.possession_bytes()?,
            &self.possession_signature,
        )
    }
    pub fn context(&self, report_id: &[u8; 32]) -> Result<[u8; 48], Error> {
        let mut out = transcript(b"gcp-snp-accepted-bootstrap", VERSION);
        frame(&mut out, &self.possession_bytes()?);
        frame(&mut out, report_id);
        Ok(ring::digest::digest(&ring::digest::SHA384, &out)
            .as_ref()
            .try_into()
            .unwrap())
    }
}

impl Evidence {
    fn digest(&self) -> [u8; 48] {
        let mut out = transcript(b"gcp-snp-evidence", VERSION);
        for field in [
            &self.report,
            &self.vcek_der,
            &self.ak_der,
            &self.ak_intermediate_der,
            &self.quote,
            &self.signature,
            &self.event_log,
        ] {
            frame(
                &mut out,
                ring::digest::digest(&ring::digest::SHA384, field).as_ref(),
            );
        }
        ring::digest::digest(&ring::digest::SHA384, &out)
            .as_ref()
            .try_into()
            .unwrap()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapReceipt {
    pub recorder_public_key: [u8; 32],
    pub challenge_sha384: String,
    #[serde(with = "wire_hex")]
    pub bootstrap_context_sha384: [u8; 48],
    #[serde(with = "wire_hex")]
    pub report_id: [u8; 32],
    #[serde(with = "wire_hex")]
    pub execution_nonce: [u8; 32],
    pub appraised_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_release_delivery_sha384: Option<String>,
}

impl BootstrapReceipt {
    pub fn signing_bytes(&self) -> Result<Vec<u8>, Error> {
        let mut out = transcript(b"gcp-snp-hardware-bootstrap-receipt", VERSION);
        frame(&mut out, &hex_bytes(&self.challenge_sha384, 48)?);
        frame(&mut out, &self.recorder_public_key);
        frame(&mut out, &self.bootstrap_context_sha384);
        frame(&mut out, &self.report_id);
        frame(&mut out, &self.execution_nonce);
        frame(&mut out, &self.appraised_at.to_be_bytes());
        if let Some(delivery) = &self.key_release_delivery_sha384 {
            frame(&mut out, &hex_bytes(delivery, 48)?);
        }
        Ok(out)
    }
    pub fn verify(signed: &Signed<Self>, authority: &[u8; 32]) -> Result<(), Error> {
        verify_signature(
            authority,
            &signed.statement.signing_bytes()?,
            &signed.signature,
        )
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionCapture {
    pub record: ExecutionRecord,
    pub capture_signature: String,
    pub evidence: Evidence,
}

impl ExecutionCapture {
    pub fn signing_bytes(
        record: &ExecutionRecord,
        receipt: &BootstrapReceipt,
    ) -> Result<Vec<u8>, Error> {
        let mut out = transcript(b"gcp-snp-recorder-execution", VERSION);
        frame(&mut out, &receipt.execution_nonce);
        frame(&mut out, &receipt.bootstrap_context_sha384);
        frame(&mut out, &record.canonical_bytes()?);
        if let Some(delivery) = &receipt.key_release_delivery_sha384 {
            frame(&mut out, &hex_bytes(delivery, 48)?);
        }
        Ok(out)
    }
    pub fn verify_signature(
        &self,
        key: &[u8; 32],
        receipt: &BootstrapReceipt,
    ) -> Result<(), Error> {
        verify_signature(
            key,
            &Self::signing_bytes(&self.record, receipt)?,
            &self.capture_signature,
        )
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HardwarePack {
    pub profile: String,
    pub signed_intent: Signed<crate::bootstrap::TenantIntent>,
    pub challenge: Signed<BootstrapChallenge>,
    pub bootstrap: BootstrapCapture,
    pub receipt: Signed<BootstrapReceipt>,
    pub execution: ExecutionCapture,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_release: Option<KeyReleaseEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod_admission: Option<Signed<crate::admission::snp::Authorization>>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyReleaseEvidence {
    pub preparation: BootstrapCapture,
    pub authorization: Signed<KeyReleaseAuthorization>,
    pub delivery: Signed<KeyReleaseDelivery>,
}
