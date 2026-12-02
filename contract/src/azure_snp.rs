// SPDX-License-Identifier: Apache-2.0
//! Azure SNP recorder bootstrap bindings shared by the guest and the verifier.

use crate::{
    bootstrap::{verify_bootstrap_challenge, BootstrapChallenge, VerifiedTenantIntent},
    execution::ExecutionRecord,
    frame, hex_bytes, sha384, transcript, verify_signature, Error, Signed,
};
use ring::digest::{digest, SHA384};
use serde::{Deserialize, Serialize};

pub mod key_release;

const VERSION: u16 = 1;
pub const PROFILE: &str = "qlad.execution-proof.azure-snp-vtpm.v1";

/// Independently obtained from an authenticated Azure Resource Manager readback.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VmIdentity {
    pub resource_id: String,
    pub vm_id: String,
}

impl VmIdentity {
    pub fn validate(&self) -> Result<(), Error> {
        let parts: Vec<_> = self.resource_id.split('/').collect();
        let ["", "subscriptions", subscription, "resourcegroups", group, "providers", "microsoft.compute", "virtualmachines", name] =
            parts.as_slice()
        else {
            return Err(Error::InvalidField);
        };
        if !valid_uuid(subscription)
            || !valid_uuid(&self.vm_id)
            || ![group, name].into_iter().all(|part| {
                (1..=90).contains(&part.len())
                    && part.bytes().all(|b| {
                        b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_.".contains(&b)
                    })
                    && !part.ends_with('.')
            })
        {
            return Err(Error::InvalidField);
        }
        Ok(())
    }

    /// Compare UUID text without changing its byte order.
    pub fn matches_hcl_id(&self, hcl_vm_id: &str) -> bool {
        self.validate().is_ok() && self.vm_id.eq_ignore_ascii_case(hcl_vm_id)
    }
}

fn valid_uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_digit() || (b'a'..=b'f').contains(&b),
        })
        && value != "00000000-0000-0000-0000-000000000000"
}

/// Commit the shared challenge to an ARM VM incarnation and an independently
/// qualified Azure policy. The policy digest must come from trusted inputs.
pub fn producer_profile_sha384(
    vm: &VmIdentity,
    azure_policy_sha384: &str,
) -> Result<String, Error> {
    vm.validate()?;
    let policy = hex_bytes(azure_policy_sha384, 48)?;
    let mut bytes = transcript(b"azure-snp-producer-profile", VERSION);
    frame(&mut bytes, PROFILE.as_bytes());
    frame(&mut bytes, vm.resource_id.as_bytes());
    frame(&mut bytes, vm.vm_id.as_bytes());
    frame(&mut bytes, &policy);
    Ok(sha384(&bytes))
}

/// Authenticate the challenge and its binding to the independently verified
/// tenant intent and the expected Azure producer.
pub fn verify_challenge(
    challenge: &Signed<BootstrapChallenge>,
    authority_key: &[u8; 32],
    intent: &VerifiedTenantIntent,
    expected_producer_sha384: &str,
    now: u64,
) -> Result<(), Error> {
    let c = &challenge.statement;
    let t = intent.statement();
    if c.intent_sha384 != intent.digest_sha384()
        || c.attempt_id != t.attempt_id
        || c.authority != t.authority
        || c.tenant != t.tenant
        || c.workload_id != t.workload_id
        || c.audience != t.audience
        || c.boot_profile_sha384 != t.profile_sha384
        || c.producer_profile_sha384 != expected_producer_sha384
        || c.validity.not_before < t.validity.not_before
        || c.validity.expires > t.validity.expires
    {
        return Err(Error::BindingMismatch);
    }
    let wire = serde_json::to_vec(challenge).map_err(|_| Error::Malformed)?;
    verify_bootstrap_challenge(&wire, authority_key, c, now)?;
    Ok(())
}

/// The exact 48 bytes supplied both as vTPM qualifying data and HCL user data.
/// The challenge digest commits to nonce, attempt, tenant intent and VM scope.
pub fn bootstrap_report_data(
    challenge: &BootstrapChallenge,
    recorder_public_key: &[u8; 32],
) -> Result<[u8; 48], Error> {
    recorder_report_data(challenge, recorder_public_key, None)
}

pub fn recorder_report_data(
    challenge: &BootstrapChallenge,
    recorder_public_key: &[u8; 32],
    release: Option<&key_release::RecorderBinding>,
) -> Result<[u8; 48], Error> {
    if *recorder_public_key == [0; 32] {
        return Err(Error::InvalidField);
    }
    let purpose: &[u8] = if release.is_some() {
        b"azure-snp-encrypted-bootstrap-quote"
    } else {
        b"azure-snp-bootstrap-quote"
    };
    let mut bytes = transcript(purpose, VERSION);
    frame(&mut bytes, PROFILE.as_bytes());
    frame(&mut bytes, &hex_bytes(&challenge.digest_sha384()?, 48)?);
    frame(&mut bytes, recorder_public_key);
    if let Some(release) = release {
        release.append_to(&mut bytes)?;
    }
    let data = digest(&SHA384, &bytes);
    let mut result = [0; 48];
    result.copy_from_slice(data.as_ref());
    Ok(result)
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HardwarePolicy {
    pub vm: VmIdentity,
    pub cpu: String,
    pub launch_measurement_hex: String,
    pub launch_policy: u64,
    /// Bootloader, TEE, SNP and microcode SVN floors.
    pub minimum_tcb: [u8; 4],
    /// Exact qualified log digest. An empty digest requires a pinned db signer
    /// and independently computed boot PCRs.
    pub firmware_event_log_sha256: String,
    /// SHA-256 PE/COFF measurement of the qualified direct-boot UKI.
    pub uki_pe_sha256: String,
    /// Qualified PCRs 0, 4, 7, 9, 11, 12 and 13 in that order.
    pub boot_pcrs_hex: [String; 7],
    /// SHA-256 of the DER certificate that the firmware records as the UKI authority.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secure_boot_db_signer_sha256: Option<String>,
    /// Relying-party MAA policy and public signing keys.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maa: Option<MaaPolicy>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MaaPolicy {
    pub issuer: String,
    /// Microsoft Azure Attestation's base64url-encoded SHA-256 policy claim.
    pub policy_hash: String,
    pub signing_keys: Vec<MaaSigningKey>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MaaSigningKey {
    pub kid: String,
    pub n: String,
    pub e: String,
}

impl HardwarePolicy {
    pub fn producer_sha384(&self) -> Result<String, Error> {
        let policy = serde_json::to_vec(self).map_err(|_| Error::Malformed)?;
        producer_profile_sha384(&self.vm, &sha384(&policy))
    }
}

pub const WORKER_PURPOSE: &str = "qlad.execution-proof.azure-snp-hardware.v1";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerRequest<P = HardwarePolicy, E = String, C = Vec<u8>> {
    pub purpose: String,
    pub policy: P,
    pub appraisal_at: u64,
    pub report_data_hex: String,
    pub evidence_json: E,
    pub amd_crl_der: C,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum WorkerResult {
    Checked {
        report_id: [u8; 32],
        report_data_hex: String,
    },
    Rejected,
    Unavailable,
}

pub const MAX_BOOT_LOG_BYTES: usize = 1024 * 1024;
pub const MAX_EVIDENCE_JSON_BYTES: usize = 2 * MAX_BOOT_LOG_BYTES;

pub const CONTROL_TLS_EXPORTER: &[u8] = b"EXPORTER-ONB17-AZURE-SNP-CONTROL-v1";

/// Bind preparation evidence to the verifier's challenge on the live TLS connection.
pub fn control_report_data(nonce: &[u8; 32], exporter: &[u8; 32]) -> Result<[u8; 48], Error> {
    if *nonce == [0; 32] || *exporter == [0; 32] {
        return Err(Error::InvalidField);
    }
    let mut bytes = transcript(b"azure-snp-preparation-control", VERSION);
    frame(&mut bytes, nonce);
    frame(&mut bytes, exporter);
    let mut result = [0u8; 48];
    result.copy_from_slice(digest(&SHA384, &bytes).as_ref());
    Ok(result)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapCapture {
    pub recorder_public_key: [u8; 32],
    /// The original evidence JSON bytes are hashed without reserialization.
    pub evidence_json: String,
    pub possession_signature: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_release: Option<key_release::RecorderBinding>,
}

impl BootstrapCapture {
    pub fn signing_bytes(&self, challenge: &BootstrapChallenge) -> Result<Vec<u8>, Error> {
        if !(1..=MAX_EVIDENCE_JSON_BYTES).contains(&self.evidence_json.len()) {
            return Err(Error::InvalidField);
        }
        let data = recorder_report_data(
            challenge,
            &self.recorder_public_key,
            self.key_release.as_ref(),
        )?;
        let hash = digest(&SHA384, self.evidence_json.as_bytes());
        let mut evidence_sha384 = [0; 48];
        evidence_sha384.copy_from_slice(hash.as_ref());
        Ok(possession_bytes(&data, &evidence_sha384))
    }

    pub fn verify(&self, challenge: &BootstrapChallenge) -> Result<[u8; 48], Error> {
        verify_signature(
            &self.recorder_public_key,
            &self.signing_bytes(challenge)?,
            &self.possession_signature,
        )?;
        recorder_report_data(
            challenge,
            &self.recorder_public_key,
            self.key_release.as_ref(),
        )
    }
}

/// Sign the appraisal inputs under a separate domain from both report data
/// and the final exec record. The caller hashes the original evidence bytes.
fn possession_bytes(report_data: &[u8; 48], evidence_sha384: &[u8; 48]) -> Vec<u8> {
    let mut bytes = transcript(b"azure-snp-recorder-possession", VERSION);
    frame(&mut bytes, report_data);
    frame(&mut bytes, evidence_sha384);
    bytes
}

/// The Authority commits this receipt once per saved challenge.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapReceipt {
    pub challenge_sha384: String,
    pub capture_sha384: String,
    pub recorder_public_key: [u8; 32],
    pub report_id: [u8; 32],
    pub appraised_at: u64,
}

impl BootstrapReceipt {
    pub fn new(
        challenge: &BootstrapChallenge,
        capture: &BootstrapCapture,
        report_id: [u8; 32],
        appraised_at: u64,
    ) -> Result<Self, Error> {
        challenge.validity.check_at(appraised_at)?;
        Ok(Self {
            challenge_sha384: challenge.digest_sha384()?,
            capture_sha384: sha384(&capture.signing_bytes(challenge)?),
            recorder_public_key: capture.recorder_public_key,
            report_id,
            appraised_at,
        })
    }

    pub fn signing_bytes(&self) -> Result<Vec<u8>, Error> {
        if self.recorder_public_key == [0; 32] || self.report_id == [0; 32] {
            return Err(Error::InvalidField);
        }
        let mut bytes = transcript(b"azure-snp-bootstrap-receipt", VERSION);
        frame(&mut bytes, &hex_bytes(&self.challenge_sha384, 48)?);
        frame(&mut bytes, &hex_bytes(&self.capture_sha384, 48)?);
        frame(&mut bytes, &self.recorder_public_key);
        frame(&mut bytes, &self.report_id);
        frame(&mut bytes, &self.appraised_at.to_be_bytes());
        Ok(bytes)
    }

    pub fn verify(signed: &Signed<Self>, authority_key: &[u8; 32]) -> Result<(), Error> {
        verify_signature(
            authority_key,
            &signed.statement.signing_bytes()?,
            &signed.signature,
        )
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionCapture {
    pub record: ExecutionRecord,
    pub record_signature: String,
    pub evidence_json: String,
}

impl ExecutionCapture {
    pub fn signing_bytes(
        receipt: &BootstrapReceipt,
        record: &ExecutionRecord,
    ) -> Result<Vec<u8>, Error> {
        let mut bytes = transcript(b"azure-snp-recorder-execution", VERSION);
        frame(&mut bytes, &receipt.signing_bytes()?);
        frame(&mut bytes, &record.canonical_bytes()?);
        Ok(bytes)
    }

    pub fn report_data(
        receipt: &BootstrapReceipt,
        record: &ExecutionRecord,
        record_signature: &str,
    ) -> Result<[u8; 48], Error> {
        let mut bytes = transcript(b"azure-snp-execution-quote", VERSION);
        frame(&mut bytes, &Self::signing_bytes(receipt, record)?);
        frame(&mut bytes, &hex_bytes(record_signature, 64)?);
        let mut data = [0; 48];
        data.copy_from_slice(digest(&SHA384, &bytes).as_ref());
        Ok(data)
    }

    pub fn verify(&self, receipt: &BootstrapReceipt) -> Result<[u8; 48], Error> {
        if !(1..=MAX_EVIDENCE_JSON_BYTES).contains(&self.evidence_json.len()) {
            return Err(Error::InvalidField);
        }
        verify_signature(
            &receipt.recorder_public_key,
            &Self::signing_bytes(receipt, &self.record)?,
            &self.record_signature,
        )?;
        Self::report_data(receipt, &self.record, &self.record_signature)
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HardwarePack {
    pub profile: String,
    pub signed_intent: Signed<crate::bootstrap::TenantIntent>,
    pub challenge: Signed<BootstrapChallenge>,
    pub bootstrap: BootstrapCapture,
    pub receipt: Signed<BootstrapReceipt>,
    pub execution: ExecutionCapture,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_release: Option<key_release::Evidence>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::execution::{
        ExecutionTask, EXECUTION_RECORD_CLAIM, EXECUTION_RECORD_PROFILE, EXECUTION_RECORD_PURPOSE,
        EXECUTION_RECORD_VERSION,
    };
    use crate::{
        bootstrap::{BOOTSTRAP_VERSION, CHALLENGE_PURPOSE},
        hex, ValidityWindow,
    };
    use ring::signature::{Ed25519KeyPair, KeyPair};

    #[test]
    fn control_binding_rejects_zero_and_changes_across_sessions() {
        let first = control_report_data(&[1; 32], &[2; 32]).unwrap();
        assert_ne!(first, control_report_data(&[2; 32], &[2; 32]).unwrap());
        assert_ne!(first, control_report_data(&[1; 32], &[3; 32]).unwrap());
        assert_ne!(first, control_report_data(&[2; 32], &[1; 32]).unwrap());
        assert!(control_report_data(&[0; 32], &[2; 32]).is_err());
        assert!(control_report_data(&[1; 32], &[0; 32]).is_err());
    }

    fn vm() -> VmIdentity {
        VmIdentity {
            resource_id: "/subscriptions/00000000-0000-0000-0000-000000000001/resourcegroups/rg/providers/microsoft.compute/virtualmachines/vm-a".into(),
            vm_id: "abcdef00-0000-0000-0000-000000000002".into(),
        }
    }

    fn challenge() -> BootstrapChallenge {
        BootstrapChallenge {
            version: BOOTSTRAP_VERSION,
            purpose: CHALLENGE_PURPOSE.into(),
            audience: "verifier".into(),
            authority: "authority".into(),
            tenant: "tenant".into(),
            workload_id: "workload".into(),
            attempt_id: "attempt-a".into(),
            challenge_id: "challenge-a".into(),
            nonce_hex: "12".repeat(32),
            intent_sha384: "34".repeat(48),
            boot_profile_sha384: "56".repeat(48),
            producer_profile_sha384: producer_profile_sha384(&vm(), &"78".repeat(48)).unwrap(),
            validity: ValidityWindow {
                not_before: 10,
                expires: 20,
            },
        }
    }

    #[test]
    fn arm_scope_and_vm_incarnation_change_the_producer_binding() {
        let vm = vm();
        assert!(vm.matches_hcl_id(&vm.vm_id.to_uppercase()));
        assert!(!vm.matches_hcl_id("00000000-0000-0000-0000-000000000000"));
        let other_vm = VmIdentity {
            vm_id: "abcdef00-0000-0000-0000-000000000003".into(),
            ..vm.clone()
        };
        let other_group = VmIdentity {
            resource_id: vm.resource_id.replace("/rg/", "/other/"),
            ..vm.clone()
        };
        let policy = "78".repeat(48);
        let baseline = producer_profile_sha384(&vm, &policy).unwrap();
        for changed in [other_vm, other_group] {
            assert_ne!(
                baseline,
                producer_profile_sha384(&changed, &policy).unwrap()
            );
        }
        assert!(producer_profile_sha384(&vm, "invalid").is_err());
    }

    #[test]
    fn possession_binds_attempt_nonce_intent_vm_key_and_evidence() {
        let challenge = challenge();
        let key = Ed25519KeyPair::from_seed_unchecked(&[9; 32]).unwrap();
        let public = key.public_key().as_ref().try_into().unwrap();
        let mut capture = BootstrapCapture {
            recorder_public_key: public,
            evidence_json: "{}".into(),
            possession_signature: String::new(),
            key_release: None,
        };
        capture.possession_signature = hex(key
            .sign(&capture.signing_bytes(&challenge).unwrap())
            .as_ref());
        let data = capture.verify(&challenge).unwrap();
        for changed in [
            BootstrapChallenge {
                attempt_id: "attempt-b".into(),
                ..challenge.clone()
            },
            BootstrapChallenge {
                nonce_hex: "32".repeat(32),
                ..challenge.clone()
            },
            BootstrapChallenge {
                intent_sha384: "43".repeat(48),
                ..challenge.clone()
            },
            BootstrapChallenge {
                producer_profile_sha384: "87".repeat(48),
                ..challenge.clone()
            },
        ] {
            let changed_data = bootstrap_report_data(&changed, &public).unwrap();
            assert_ne!(data, changed_data);
            assert!(capture.verify(&changed).is_err());
        }
        let other = Ed25519KeyPair::from_seed_unchecked(&[10; 32]).unwrap();
        let foreign = BootstrapCapture {
            recorder_public_key: other.public_key().as_ref().try_into().unwrap(),
            ..capture.clone()
        };
        assert!(foreign.verify(&challenge).is_err());
        capture.evidence_json.push(' ');
        assert!(capture.verify(&challenge).is_err());
        assert!(bootstrap_report_data(&challenge, &[0; 32]).is_err());
    }

    #[test]
    fn execution_signature_binds_the_kernel_record_and_original_receipt() {
        let challenge = challenge();
        let key = Ed25519KeyPair::from_seed_unchecked(&[9; 32]).unwrap();
        let capture = BootstrapCapture {
            recorder_public_key: key.public_key().as_ref().try_into().unwrap(),
            evidence_json: "{}".into(),
            possession_signature: String::new(),
            key_release: None,
        };
        let receipt = BootstrapReceipt::new(&challenge, &capture, [8; 32], 12).unwrap();
        let mut execution = ExecutionCapture {
            record: ExecutionRecord {
                version: EXECUTION_RECORD_VERSION,
                purpose: EXECUTION_RECORD_PURPOSE.into(),
                profile: EXECUTION_RECORD_PROFILE.into(),
                claim: EXECUTION_RECORD_CLAIM.into(),
                event_id: "10".repeat(32),
                grant_sha384: "11".repeat(48),
                admission_context_sha384: "22".repeat(48),
                preparation_record_sha384: "33".repeat(48),
                startup_binding_sha384: "44".repeat(48),
                candidate_spec_sha384: "55".repeat(48),
                final_spec_sha384: "66".repeat(48),
                image_sha384: "77".repeat(48),
                executable_sha384: "88".repeat(48),
                mount_id: 1,
                task: ExecutionTask {
                    container_id: "application".into(),
                    generation: 42,
                    pid: 1234,
                    process_start_time_ticks: 200,
                },
            },
            record_signature: String::new(),
            evidence_json: "{}".into(),
        };
        let transcript = ExecutionCapture::signing_bytes(&receipt, &execution.record).unwrap();
        execution.record_signature = hex(key.sign(&transcript).as_ref());
        let execution_data = execution.verify(&receipt).unwrap();
        assert_ne!(
            execution_data,
            bootstrap_report_data(&challenge, &receipt.recorder_public_key).unwrap()
        );
        let another_vm = BootstrapReceipt {
            report_id: [7; 32],
            ..receipt.clone()
        };
        assert!(execution.verify(&another_vm).is_err());
        let another_attempt = BootstrapReceipt {
            challenge_sha384: "99".repeat(48),
            ..receipt.clone()
        };
        assert!(execution.verify(&another_attempt).is_err());
        execution.record.task.pid += 1;
        assert!(execution.verify(&receipt).is_err());
    }
}
