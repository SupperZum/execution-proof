// SPDX-License-Identifier: Apache-2.0
//! Independent appraisal of Azure SNP recorder registration.

use crate::{
    worker::{run_azure_snp_worker, TrustedWorker, WorkerError},
    VerificationError as Error,
};
use execution_proof_contract::{
    azure_snp::{
        control_report_data, verify_challenge, BootstrapCapture, BootstrapReceipt,
        ExecutionCapture, HardwarePolicy, WorkerRequest, WorkerResult, WORKER_PURPOSE,
    },
    bootstrap::{
        verify_tenant_intent, BootstrapChallenge, TenantIntentExpectations, VerifiedTenantIntent,
    },
    Signed,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Serialize)]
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
    pub hardware: HardwarePolicy,
    pub amd_crl_der: Vec<u8>,
}

impl Trust {
    pub fn verify_intent(&self, signed: &[u8]) -> Result<VerifiedTenantIntent, Error> {
        if self.authority_public_key == self.tenant_public_key
            || self.authority_public_key == [0; 32]
            || self.tenant_public_key == [0; 32]
            || !(1..=64 * 1024).contains(&self.amd_crl_der.len())
        {
            return Err(Error::BackendUnavailable("azure_snp_trust"));
        }
        let intent = verify_tenant_intent(
            signed,
            &TenantIntentExpectations {
                tenant_public_key: self.tenant_public_key,
                audience: self.audience.clone(),
                authority: self.authority.clone(),
                tenant: self.tenant.clone(),
                profile_sha384: self.profile_sha384.clone(),
            },
        )
        .map_err(|_| Error::Invalid("azure_snp_intent"))?;
        let statement = intent.statement();
        if statement.launch_policy_sha384 != self.launch_policy_sha384
            || statement.image_policy_sha384 != self.image_policy_sha384
        {
            return Err(Error::Invalid("azure_snp_intent_policy"));
        }
        Ok(intent)
    }
}

/// The expected challenge is loaded from Authority state for online appraisal.
/// Historical callers authenticate it and provide the original appraisal time.
pub fn appraise(
    trust: &Trust,
    signed_intent: &[u8],
    challenge: &Signed<BootstrapChallenge>,
    capture: &BootstrapCapture,
    appraisal_at: u64,
    worker: &TrustedWorker,
) -> Result<BootstrapReceipt, Error> {
    let intent = trust.verify_intent(signed_intent)?;
    let producer = trust
        .hardware
        .producer_sha384()
        .map_err(|_| Error::BackendUnavailable("azure_snp_hardware_policy"))?;
    verify_challenge(
        challenge,
        &trust.authority_public_key,
        &intent,
        &producer,
        appraisal_at,
    )
    .map_err(|_| Error::Invalid("azure_snp_challenge"))?;
    if [trust.authority_public_key, trust.tenant_public_key].contains(&capture.recorder_public_key)
    {
        return Err(Error::Invalid("azure_snp_recorder_key"));
    }
    let data = capture
        .verify(&challenge.statement)
        .map_err(|_| Error::Invalid("azure_snp_possession"))?;
    let report_id = appraise_hardware(trust, &capture.evidence_json, data, appraisal_at, worker)?;
    BootstrapReceipt::new(&challenge.statement, capture, report_id, appraisal_at)
        .map_err(|_| Error::Invalid("azure_snp_receipt"))
}

fn appraise_hardware(
    trust: &Trust,
    evidence_json: &str,
    data: [u8; 48],
    appraisal_at: u64,
    worker: &TrustedWorker,
) -> Result<[u8; 32], Error> {
    let report_data_hex = data.iter().map(|byte| format!("{byte:02x}")).collect();
    let request = WorkerRequest {
        purpose: WORKER_PURPOSE.into(),
        policy: &trust.hardware,
        appraisal_at,
        report_data_hex,
        evidence_json,
        amd_crl_der: trust.amd_crl_der.as_slice(),
    };
    let result = run_azure_snp_worker(worker, &request).map_err(|err| match err {
        WorkerError::TooLarge | WorkerError::ResourceLimit => {
            Error::ResourceLimit("azure_snp_worker_limit")
        }
        _ => Error::BackendUnavailable("azure_snp_worker"),
    })?;
    match result {
        WorkerResult::Checked {
            report_id,
            report_data_hex,
        } if report_id != [0; 32] && report_data_hex == request.report_data_hex => Ok(report_id),
        WorkerResult::Rejected => Err(Error::Invalid("azure_snp_hardware_rejected")),
        WorkerResult::Unavailable => Err(Error::BackendUnavailable("azure_snp_collateral")),
        _ => Err(Error::BackendUnavailable("azure_snp_worker_response")),
    }
}

/// Replay authenticates the accepted receipt and recomputes it with the
/// independently selected trust, original time and pinned worker.
pub fn replay(
    trust: &Trust,
    signed_intent: &[u8],
    challenge: &Signed<BootstrapChallenge>,
    capture: &BootstrapCapture,
    receipt: &Signed<BootstrapReceipt>,
    worker: &TrustedWorker,
) -> Result<(), Error> {
    BootstrapReceipt::verify(receipt, &trust.authority_public_key)
        .map_err(|_| Error::Invalid("azure_snp_receipt_signature"))?;
    let reconstructed = appraise(
        trust,
        signed_intent,
        challenge,
        capture,
        receipt.statement.appraised_at,
        worker,
    )?;
    if reconstructed != receipt.statement {
        return Err(Error::Invalid("azure_snp_receipt_binding"));
    }
    Ok(())
}

/// Verify the measured preparation recipient of a live management TLS key.
/// An accepted preparation quote does not grant admission or register the Kata recorder.
pub fn appraise_control_peer(
    trust: &Trust,
    nonce: &[u8; 32],
    exporter: &[u8; 32],
    evidence_json: &str,
    appraisal_at: u64,
    worker: &TrustedWorker,
) -> Result<(), Error> {
    let data = control_report_data(nonce, exporter)
        .map_err(|_| Error::Invalid("azure_snp_control_binding"))?;
    appraise_hardware(trust, evidence_json, data, appraisal_at, worker)?;
    Ok(())
}

/// The relying party pins the admitted task and its grant independently of
/// both Azure packages.
pub struct ExecutionExpectations<'a> {
    pub appraisal_at: u64,
    pub container_id: &'a str,
    pub grant_sha384: &'a str,
    pub admission_context_sha384: &'a str,
}

pub struct ExecutionReplay<'a> {
    pub signed_intent: &'a [u8],
    pub challenge: &'a Signed<BootstrapChallenge>,
    pub bootstrap: &'a BootstrapCapture,
    pub receipt: &'a Signed<BootstrapReceipt>,
    pub execution: &'a ExecutionCapture,
}

/// Replay the registration, the signed kernel record, and a second quote
/// bound to the record from the same SNP guest.
pub fn replay_execution(
    trust: &Trust,
    pack: &ExecutionReplay<'_>,
    expected: &ExecutionExpectations<'_>,
    worker: &TrustedWorker,
) -> Result<(), Error> {
    replay(
        trust,
        pack.signed_intent,
        pack.challenge,
        pack.bootstrap,
        pack.receipt,
        worker,
    )?;
    let intent = trust.verify_intent(pack.signed_intent)?;
    let receipt = &pack.receipt.statement;
    let record = &pack.execution.record;
    if expected.appraisal_at < receipt.appraised_at
        || pack
            .challenge
            .statement
            .validity
            .check_at(expected.appraisal_at)
            .is_err()
        || record.task.container_id != expected.container_id
        || record.grant_sha384 != expected.grant_sha384
        || record.admission_context_sha384 != expected.admission_context_sha384
        || record.candidate_spec_sha384 != intent.statement().effective_launch_sha384
    {
        return Err(Error::Invalid("azure_snp_execution_binding"));
    }
    let data = pack
        .execution
        .verify(receipt)
        .map_err(|_| Error::Invalid("azure_snp_execution_signature"))?;
    let report_id = appraise_hardware(
        trust,
        &pack.execution.evidence_json,
        data,
        expected.appraisal_at,
        worker,
    )?;
    if report_id != receipt.report_id {
        return Err(Error::Invalid("azure_snp_execution_report_id"));
    }
    Ok(())
}
