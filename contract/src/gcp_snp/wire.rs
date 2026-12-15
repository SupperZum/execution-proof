//! Data exchanged with the separately pinned GCP SNP hardware worker.
use super::{ReportContext, PROFILE};
use crate::{execution::ExecutionRecord, gcp_bootstrap::GcpBootstrapBinding, Error};
use serde::{Deserialize, Serialize};
use std::num::NonZeroU64;

pub const WORKER_PURPOSE: &str = "qlad.execution-proof.gcp-snp-hardware.v1";

pub fn fixed_hex<const N: usize>(text: &str) -> Result<[u8; N], Error> {
    crate::hex_bytes(text, N)?
        .try_into()
        .map_err(|_| Error::InvalidField)
}

pub mod wire_hex {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<T: AsRef<[u8]>, S: Serializer>(value: &T, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&crate::hex(value.as_ref()))
    }
    pub fn deserialize<'de, T: TryFrom<Vec<u8>>, D: Deserializer<'de>>(
        d: D,
    ) -> Result<T, D::Error> {
        let mut text = String::deserialize(d)?;
        text.make_ascii_lowercase();
        crate::hex_bytes(&text, text.len() / 2)
            .ok()
            .and_then(|v| T::try_from(v).ok())
            .ok_or_else(|| serde::de::Error::custom("invalid hex field or length"))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Platform {
    pub project_id: String,
    pub project_number: NonZeroU64,
    pub zone: String,
    pub instance_id: NonZeroU64,
    /// SHA-256 of the AK certificate returned for the selected Compute instance.
    #[serde(with = "wire_hex")]
    pub ak_sha256: [u8; 32],
    #[serde(with = "wire_hex")]
    pub google_root_der: Vec<u8>,
    #[serde(with = "wire_hex")]
    pub launch_measurement: [u8; 48],
    pub minimum_tcb: MinimumTcb,
    pub boot: QualifiedBoot,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QualifiedBoot {
    /// SHA-256 over the ordered six PCRs. PCR7 commits to PK, KEK, db and dbx.
    #[serde(with = "wire_hex")]
    pub pcr_digest: [u8; 32],
    #[serde(with = "wire_hex")]
    pub uki_pe_sha256: [u8; 32],
    #[serde(with = "wire_hex")]
    pub cmdline_sha256: [u8; 32],
    #[serde(with = "wire_hex")]
    pub initrd_sha256: [u8; 32],
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MinimumTcb {
    pub bootloader: u8,
    pub tee: u8,
    pub snp: u8,
    pub microcode: u8,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub profile: String,
    #[serde(flatten)]
    pub platform: Platform,
    #[serde(with = "wire_hex")]
    pub amd_crl_der: Vec<u8>,
    pub appraisal_unix_seconds: i64,
    #[serde(with = "wire_hex")]
    pub intent_sha384: [u8; 48],
    #[serde(with = "wire_hex")]
    pub challenge: [u8; 32],
    pub phase: Phase,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Phase {
    Bootstrap {
        binding: GcpBootstrapBinding,
    },
    Execution {
        #[serde(with = "wire_hex")]
        bootstrap_context_sha384: [u8; 48],
        #[serde(with = "wire_hex")]
        recorder_public_key: [u8; 32],
        record: Box<ExecutionRecord>,
        /// Signed AMD report ID saved during bootstrap for this attempt.
        #[serde(with = "wire_hex")]
        bootstrap_report_id: [u8; 32],
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    #[serde(with = "wire_hex")]
    pub report: Vec<u8>,
    #[serde(with = "wire_hex")]
    pub vcek_der: Vec<u8>,
    #[serde(with = "wire_hex")]
    pub ak_der: Vec<u8>,
    #[serde(with = "wire_hex")]
    pub ak_intermediate_der: Vec<u8>,
    #[serde(with = "wire_hex")]
    pub quote: Vec<u8>,
    #[serde(with = "wire_hex")]
    pub signature: Vec<u8>,
    #[serde(with = "wire_hex")]
    pub event_log: Vec<u8>,
}

impl Policy {
    pub fn report_data(&self) -> Result<[u8; 64], Error> {
        if self.profile != PROFILE {
            return Err(Error::WrongPurpose);
        }
        let ctx = ReportContext {
            intent_sha384: self.intent_sha384,
            project_number: self.platform.project_number,
            zone: &self.platform.zone,
            instance_id: self.platform.instance_id,
            nonce: self.challenge,
        };
        match &self.phase {
            Phase::Bootstrap { binding } => ctx.bootstrap_report_data(binding),
            Phase::Execution {
                bootstrap_context_sha384,
                recorder_public_key,
                record,
                ..
            } => ctx.execution_report_data(bootstrap_context_sha384, recorder_public_key, record),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HardwareAppraisal {
    pub profile: String,
    #[serde(with = "wire_hex")]
    pub report_id: [u8; 32],
    #[serde(with = "wire_hex")]
    pub report_data: [u8; 64],
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerRequest<E = Evidence> {
    pub purpose: String,
    pub policy: Policy,
    pub evidence: E,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum WorkerResult {
    Checked { appraisal: HardwareAppraisal },
    Rejected,
    Unavailable,
}
