//! Transcript inputs for the GCP SEV-SNP profile with Google Shielded vTPM.
//! The issuer and verifier supply the expected attempt, Compute identity and
//! challenge from trusted state. Computing a commitment grants no authority.
use crate::{
    execution::ExecutionRecord, frame, gcp_bootstrap::GcpBootstrapBinding, identifier, transcript,
    Error,
};
use ring::digest;
use std::num::NonZeroU64;

pub mod key_release;
pub mod session;
pub mod wire;

pub const PROFILE: &str = "onb17.gcp-snp-shielded.v1";
const VERSION: u16 = 1;

/// `intent_sha384` is the contract digest from `VerifiedTenantIntent`. It
/// commits to the tenant, attempt, selected manifest, profile and policy.
/// The nonce is independently selected for the phase being appraised.
pub struct ReportContext<'a> {
    pub intent_sha384: [u8; 48],
    pub project_number: NonZeroU64,
    pub zone: &'a str,
    pub instance_id: NonZeroU64,
    pub nonce: [u8; 32],
}

impl ReportContext<'_> {
    fn transcript(&self, phase: &[u8]) -> Result<Vec<u8>, Error> {
        identifier(self.zone)?;
        if self.intent_sha384 == [0; 48] || self.nonce == [0; 32] {
            return Err(Error::InvalidField);
        }
        let mut out = transcript(phase, VERSION);
        frame(&mut out, PROFILE.as_bytes());
        frame(&mut out, &self.intent_sha384);
        frame(&mut out, &self.project_number.get().to_be_bytes());
        frame(&mut out, self.zone.as_bytes());
        frame(&mut out, &self.instance_id.get().to_be_bytes());
        frame(&mut out, &self.nonce);
        Ok(out)
    }

    /// Commits to the challenge, measured boot policy, boot identity and
    /// session keys through the canonical bootstrap binding.
    pub fn bootstrap_report_data(&self, binding: &GcpBootstrapBinding) -> Result<[u8; 64], Error> {
        let mut out = self.transcript(b"gcp-snp-bootstrap-report")?;
        frame(&mut out, &binding.canonical_bytes()?);
        Ok(sha512(&out))
    }

    /// `bootstrap_context_sha384` refers to the appraised bootstrap context
    /// in the authenticated grant. The verifier checks that grant against the
    /// record and verifies the capture signature with `recorder_public_key`.
    pub fn execution_report_data(
        &self,
        bootstrap_context_sha384: &[u8; 48],
        recorder_public_key: &[u8; 32],
        record: &ExecutionRecord,
    ) -> Result<[u8; 64], Error> {
        if *bootstrap_context_sha384 == [0; 48] || *recorder_public_key == [0; 32] {
            return Err(Error::InvalidField);
        }
        let mut out = self.transcript(b"gcp-snp-execution-report")?;
        frame(&mut out, bootstrap_context_sha384);
        frame(&mut out, recorder_public_key);
        frame(&mut out, &record.sha384()?);
        Ok(sha512(&out))
    }
}

fn sha512(bytes: &[u8]) -> [u8; 64] {
    digest::digest(&digest::SHA512, bytes)
        .as_ref()
        .try_into()
        .expect("SHA-512 output is 64 bytes")
}

/// TPM quote qualifyingData for either phase. Hash the original AMD report
/// bytes from the guest ABI and the original TCG log before parsing either.
pub fn shielded_quote_nonce(
    report_data: &[u8; 64],
    snp_report: &[u8; 1184],
    event_log: &[u8],
) -> [u8; 32] {
    let mut out = transcript(b"gcp-snp-shielded-quote", VERSION);
    frame(&mut out, PROFILE.as_bytes());
    frame(&mut out, report_data);
    frame(
        &mut out,
        digest::digest(&digest::SHA384, snp_report).as_ref(),
    );
    frame(
        &mut out,
        digest::digest(&digest::SHA384, event_log).as_ref(),
    );
    digest::digest(&digest::SHA256, &out)
        .as_ref()
        .try_into()
        .expect("SHA-256 output is 32 bytes")
}

#[cfg(test)]
mod tests;
