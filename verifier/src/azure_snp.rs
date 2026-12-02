// SPDX-License-Identifier: Apache-2.0
//! Independent appraisal of Azure SNP recorder registration.

use crate::{
    worker::{run_azure_snp_worker, TrustedWorker, WorkerError},
    VerificationError as Error,
};
use execution_proof_contract::{
    azure_snp::{
        control_report_data,
        key_release::{Evidence, PreparationCapture},
        verify_challenge, BootstrapCapture, BootstrapReceipt, ExecutionCapture, HardwarePolicy,
        WorkerRequest, WorkerResult, WORKER_PURPOSE,
    },
    bootstrap::{
        verify_tenant_intent, BootstrapChallenge, TenantIntentExpectations, VerifiedTenantIntent,
    },
    gcp_snp::key_release::{KeyReleaseAuthorization, KeyReleasePolicy},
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_release: Option<KeyReleasePolicy>,
}

impl Trust {
    pub fn verify_intent(&self, signed: &[u8]) -> Result<VerifiedTenantIntent, Error> {
        if self.authority_public_key == self.tenant_public_key
            || self.authority_public_key == [0; 32]
            || self.tenant_public_key == [0; 32]
            || !(1..=64 * 1024).contains(&self.amd_crl_der.len())
            || self.key_release.as_ref().is_some_and(|policy| {
                policy.validate().is_err()
                    || [self.authority_public_key, self.tenant_public_key]
                        .contains(&policy.kbs_proof_public_key)
            })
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
        if let Some(policy) = &self.key_release {
            policy
                .check_intent(&intent)
                .map_err(|_| Error::Invalid("azure_snp_release_intent"))?;
        }
        Ok(intent)
    }

    fn verify_attempt(
        &self,
        signed_intent: &[u8],
        challenge: &Signed<BootstrapChallenge>,
        appraisal_at: u64,
    ) -> Result<VerifiedTenantIntent, Error> {
        let intent = self.verify_intent(signed_intent)?;
        let producer = self
            .hardware
            .producer_sha384()
            .map_err(|_| Error::BackendUnavailable("azure_snp_hardware_policy"))?;
        verify_challenge(
            challenge,
            &self.authority_public_key,
            &intent,
            &producer,
            appraisal_at,
        )
        .map_err(|_| Error::Invalid("azure_snp_challenge"))?;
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
    trust.verify_attempt(signed_intent, challenge, appraisal_at)?;
    if trust.key_release.is_some() != capture.key_release.is_some() {
        return Err(Error::Invalid("azure_snp_recorder_profile"));
    }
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

/// Reconstruct an authorization from independently appraised preparation evidence.
pub fn appraise_preparation(
    trust: &Trust,
    signed_intent: &[u8],
    challenge: &Signed<BootstrapChallenge>,
    capture: &PreparationCapture,
    appraisal_at: u64,
    worker: &TrustedWorker,
) -> Result<KeyReleaseAuthorization, Error> {
    let intent = trust.verify_attempt(signed_intent, challenge, appraisal_at)?;
    let challenge = &challenge.statement;
    let policy = trust
        .key_release
        .as_ref()
        .ok_or(Error::Invalid("azure_snp_release_disabled"))?;
    if !(1..=execution_proof_contract::azure_snp::MAX_EVIDENCE_JSON_BYTES)
        .contains(&capture.evidence_json.len())
    {
        return Err(Error::Invalid("azure_snp_preparation_evidence"));
    }
    let data = capture
        .report_data(challenge, policy)
        .map_err(|_| Error::Invalid("azure_snp_preparation_binding"))?;
    let report_id = appraise_hardware(trust, &capture.evidence_json, data, appraisal_at, worker)?;
    let context = capture
        .context(challenge, policy, &report_id)
        .map_err(|_| Error::Invalid("azure_snp_preparation_context"))?;
    Ok(KeyReleaseAuthorization {
        policy: policy.clone(),
        authority: trust.authority.clone(),
        tenant: trust.tenant.clone(),
        attempt_id: challenge.attempt_id.clone(),
        intent_sha384: intent.digest_sha384().into(),
        challenge_sha384: challenge
            .digest_sha384()
            .map_err(|_| Error::Invalid("azure_snp_challenge"))?,
        keywrap_sha384: capture.keywrap_sha384.clone(),
        boot_id: capture.boot_id.clone(),
        report_id,
        preparation_context_sha384: context,
        validity: challenge.validity,
        appraised_at: appraisal_at,
    })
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
    pub key_release: Option<&'a Evidence>,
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
    match (&trust.key_release, pack.key_release) {
        (None, None) => {}
        (Some(policy), Some(evidence)) => {
            let proof = &evidence.proof;
            let binding = proof
                .verify(
                    &trust.authority_public_key,
                    policy,
                    &intent,
                    &pack.challenge.statement,
                    receipt.appraised_at,
                )
                .map_err(|_| Error::Invalid("azure_snp_release_proof"))?;
            proof
                .verify_recorder(&binding, pack.bootstrap, &receipt.report_id)
                .map_err(|_| Error::Invalid("azure_snp_release_recorder"))?;
            let prepared = appraise_preparation(
                trust,
                pack.signed_intent,
                pack.challenge,
                &evidence.preparation,
                proof.authorization.statement.appraised_at,
                worker,
            )?;
            if prepared != proof.authorization.statement
                || record.image_sha384 != policy.rootfs_sha384
            {
                return Err(Error::Invalid("azure_snp_encrypted_rootfs"));
            }
        }
        _ => return Err(Error::Invalid("azure_snp_release_profile")),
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
