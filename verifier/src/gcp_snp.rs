//! Independent replay of SNP hardware and recorder evidence.
use crate::{
    worker::{run_snp_worker, TrustedWorker, WorkerError},
    VerificationError as Error,
};
use execution_proof_contract::{
    bootstrap::{verify_bootstrap_challenge, BootstrapChallenge, VerifiedTenantIntent},
    gcp_snp::{
        key_release::{KeyReleaseAuthorization, KeyReleaseDelivery},
        session::{BootstrapCapture, BootstrapReceipt, ExecutionCapture, HardwarePack, Trust},
        wire::{
            Evidence, HardwareAppraisal, Phase, Policy, WorkerRequest, WorkerResult, WORKER_PURPOSE,
        },
        PROFILE,
    },
};
use serde::Serialize;

fn bytes<const N: usize>(s: &str) -> Result<[u8; N], Error> {
    execution_proof_contract::gcp_snp::wire::fixed_hex(s).map_err(|_| Error::Invalid("snp_hex"))
}

fn appraise(
    trust: &Trust,
    intent: &VerifiedTenantIntent,
    nonce: [u8; 32],
    at: u64,
    phase: Phase,
    evidence: &Evidence,
    worker: &TrustedWorker,
) -> Result<HardwareAppraisal, Error> {
    let policy = Policy {
        profile: PROFILE.into(),
        platform: trust.platform.clone(),
        amd_crl_der: trust.amd_crl_der.clone(),
        appraisal_unix_seconds: i64::try_from(at)
            .map_err(|_| Error::Invalid("snp_appraisal_time"))?,
        intent_sha384: bytes(intent.digest_sha384())?,
        challenge: nonce,
        phase,
    };
    let data = policy
        .report_data()
        .map_err(|_| Error::Invalid("snp_transcript"))?;
    let request = WorkerRequest {
        purpose: WORKER_PURPOSE.into(),
        policy,
        evidence,
    };
    let result = run_snp_worker(worker, &request).map_err(|err| match err {
        WorkerError::TooLarge | WorkerError::ResourceLimit => {
            Error::ResourceLimit("snp_worker_limit")
        }
        _ => Error::BackendUnavailable("snp_worker_unavailable"),
    })?;
    match result {
        WorkerResult::Checked { appraisal }
            if appraisal.profile == PROFILE
                && appraisal.report_data == data
                && appraisal.report_id != [0; 32]
                && evidence.report.get(0x140..0x160) == Some(&appraisal.report_id)
                && evidence.report.get(0x50..0x90) == Some(&data) =>
        {
            Ok(appraisal)
        }
        WorkerResult::Rejected => Err(Error::Invalid("snp_hardware_rejected")),
        WorkerResult::Unavailable => Err(Error::BackendUnavailable("snp_collateral_unavailable")),
        _ => Err(Error::BackendUnavailable("snp_worker_response")),
    }
}

/// Live callers load the challenge from their attempt store. Replay callers
/// authenticate its signature and the original appraisal time before calling.
pub fn appraise_bootstrap(
    trust: &Trust,
    intent: &VerifiedTenantIntent,
    challenge: &BootstrapChallenge,
    capture: &BootstrapCapture,
    at: u64,
    worker: &TrustedWorker,
) -> Result<HardwareAppraisal, Error> {
    appraise_bootstrap_for(
        trust,
        intent,
        challenge,
        capture,
        at,
        worker,
        bytes(&challenge.nonce_hex)?,
    )
}

/// Appraise the preparation role before any key is available to the guest.
pub fn appraise_preparation(
    trust: &Trust,
    intent: &VerifiedTenantIntent,
    challenge: &BootstrapChallenge,
    capture: &BootstrapCapture,
    at: u64,
    worker: &TrustedWorker,
) -> Result<HardwareAppraisal, Error> {
    let policy = trust
        .key_release
        .as_ref()
        .ok_or(Error::Invalid("snp_key_release_disabled"))?;
    policy
        .check_intent(intent)
        .map_err(|_| Error::Invalid("snp_key_release_scope"))?;
    let nonce = policy
        .preparation_nonce(challenge, &capture.binding.keywrap_key_sha384)
        .map_err(|_| Error::Invalid("snp_preparation_nonce"))?;
    appraise_bootstrap_for(trust, intent, challenge, capture, at, worker, nonce)
}

fn appraise_bootstrap_for(
    trust: &Trust,
    intent: &VerifiedTenantIntent,
    challenge: &BootstrapChallenge,
    capture: &BootstrapCapture,
    at: u64,
    worker: &TrustedWorker,
    nonce: [u8; 32],
) -> Result<HardwareAppraisal, Error> {
    let t = intent.statement();
    if challenge.intent_sha384 != intent.digest_sha384()
        || challenge.authority != t.authority
        || challenge.tenant != t.tenant
        || challenge.workload_id != t.workload_id
        || challenge.attempt_id != t.attempt_id
        || challenge.audience != t.audience
        || challenge.boot_profile_sha384 != t.profile_sha384
        || challenge.producer_profile_sha384
            != trust.digest().map_err(|_| Error::Invalid("snp_trust"))?
        || challenge.validity.not_before < t.validity.not_before
        || challenge.validity.expires > t.validity.expires
    {
        return Err(Error::Invalid("snp_challenge_scope"));
    }
    challenge
        .validity
        .check_at(at)
        .map_err(|_| Error::Invalid("snp_challenge_expired"))?;
    capture
        .verify(challenge, trust)
        .map_err(|_| Error::Invalid("snp_bootstrap_possession"))?;
    appraise(
        trust,
        intent,
        nonce,
        at,
        Phase::Bootstrap {
            binding: capture.binding.clone(),
        },
        &capture.evidence,
        worker,
    )
}

#[derive(Serialize)]
pub struct HardwareReplay {
    pub status: &'static str,
    pub attempt_id: String,
    pub record_sha384: String,
    pub execution: HardwareAppraisal,
    pub bootstrap_appraised_at: u64,
    pub execution_appraised_at: u64,
}

pub fn replay(
    pack: &HardwarePack,
    trust: &Trust,
    expected_intent_sha384: &str,
    at: u64,
    worker: &TrustedWorker,
) -> Result<HardwareReplay, Error> {
    if pack.profile != PROFILE {
        return Err(Error::Invalid("snp_pack_profile"));
    }
    let intent = trust
        .intent(&serde_json::to_vec(&pack.signed_intent).map_err(|_| Error::Invalid("snp_intent"))?)
        .map_err(|_| Error::Invalid("snp_intent"))?;
    if intent.digest_sha384() != expected_intent_sha384 {
        return Err(Error::Invalid("snp_unexpected_intent"));
    }
    let challenge = &pack.challenge.statement;
    let receipt = checked_receipt(trust, &intent, challenge, &pack.receipt, at)?;
    verify_bootstrap_challenge(
        &serde_json::to_vec(&pack.challenge).map_err(|_| Error::Invalid("snp_challenge"))?,
        &trust.authority_public_key,
        challenge,
        receipt.appraised_at,
    )
    .map_err(|_| Error::Invalid("snp_challenge_signature"))?;
    let boot = appraise_bootstrap(
        trust,
        &intent,
        challenge,
        &pack.bootstrap,
        receipt.appraised_at,
        worker,
    )?;
    let context = pack
        .bootstrap
        .context(&boot.report_id)
        .map_err(|_| Error::Invalid("snp_bootstrap_context"))?;
    if receipt.report_id != boot.report_id
        || receipt.bootstrap_context_sha384 != context
        || receipt.recorder_public_key != pack.bootstrap.recorder_public_key
    {
        return Err(Error::Invalid("snp_bootstrap_receipt"));
    }
    match (&trust.key_release, &pack.key_release) {
        (None, None) => {}
        (Some(policy), Some(release)) => {
            let auth = &release.authorization.statement;
            KeyReleaseAuthorization::verify(
                &release.authorization,
                &trust.authority_public_key,
                &trust.authority,
                &trust.tenant,
                policy,
                receipt.appraised_at,
            )
            .and_then(|_| {
                auth.check_task_binding(&intent, challenge, &pack.bootstrap, &boot.report_id)
            })
            .and_then(|_| {
                KeyReleaseDelivery::verify(&release.delivery, auth, &policy.kbs_proof_public_key)
            })
            .map_err(|_| Error::Invalid("snp_key_release_binding"))?;
            let delivery_digest = release
                .delivery
                .statement
                .digest_sha384()
                .map_err(|_| Error::Invalid("snp_key_release_binding"))?;
            if receipt.key_release_delivery_sha384.as_deref() != Some(&delivery_digest) {
                return Err(Error::Invalid("snp_key_release_binding"));
            }
            let preparation = appraise_preparation(
                trust,
                &intent,
                challenge,
                &release.preparation,
                auth.appraised_at,
                worker,
            )?;
            let context = release
                .preparation
                .context(&preparation.report_id)
                .map_err(|_| Error::Invalid("snp_preparation_context"))?;
            if context != auth.preparation_context_sha384
                || preparation.report_id != auth.report_id
                || release.preparation.binding.boot_id != auth.boot_id
                || release.preparation.binding.keywrap_key_sha384 != auth.keywrap_sha384
            {
                return Err(Error::Invalid("snp_preparation_context"));
            }
        }
        _ => return Err(Error::Invalid("snp_key_release_evidence")),
    }
    match (&trust.pod_admission, &pack.pod_admission, &pack.key_release) {
        (None, None, _) => {}
        (Some(_), Some(admission), Some(release)) => {
            let scope = execution_proof_contract::admission::snp::Scope::new(
                trust,
                &intent,
                challenge,
                &release.authorization,
                &release.delivery,
                &pack.execution.record.task.container_id,
                receipt.appraised_at,
            )
            .map_err(|_| Error::Invalid("snp_pod_admission_scope"))?;
            scope
                .verify(
                    admission,
                    &admission.statement.guest_nonce,
                    receipt.appraised_at,
                )
                .and_then(|_| admission.statement.check_record(&pack.execution.record))
                .map_err(|_| Error::Invalid("snp_pod_admission"))?;
        }
        _ => return Err(Error::Invalid("snp_pod_admission_evidence")),
    }
    execution_with_receipt(trust, &intent, receipt, &pack.execution, at, worker)
}

/// The Authority supplies its persisted receipt. Offline replay additionally
/// reconstructs that receipt's context from the original bootstrap capture.
pub fn appraise_execution(
    trust: &Trust,
    intent: &VerifiedTenantIntent,
    challenge: &BootstrapChallenge,
    signed: &execution_proof_contract::Signed<BootstrapReceipt>,
    capture: &ExecutionCapture,
    at: u64,
    worker: &TrustedWorker,
) -> Result<HardwareReplay, Error> {
    let receipt = checked_receipt(trust, intent, challenge, signed, at)?;
    execution_with_receipt(trust, intent, receipt, capture, at, worker)
}

fn checked_receipt<'a>(
    trust: &Trust,
    intent: &VerifiedTenantIntent,
    challenge: &BootstrapChallenge,
    signed: &'a execution_proof_contract::Signed<BootstrapReceipt>,
    at: u64,
) -> Result<&'a BootstrapReceipt, Error> {
    let receipt = &signed.statement;
    BootstrapReceipt::verify(signed, &trust.authority_public_key)
        .map_err(|_| Error::Invalid("snp_receipt_signature"))?;
    if receipt.appraised_at > at
        || receipt.key_release_delivery_sha384.is_some() != trust.key_release.is_some()
        || receipt.execution_nonce == [0; 32]
        || challenge.intent_sha384 != intent.digest_sha384()
        || receipt.challenge_sha384
            != challenge
                .digest_sha384()
                .map_err(|_| Error::Invalid("snp_challenge"))?
        || challenge.producer_profile_sha384
            != trust.digest().map_err(|_| Error::Invalid("snp_trust"))?
    {
        return Err(Error::Invalid("snp_bootstrap_receipt"));
    }
    Ok(receipt)
}

fn execution_with_receipt(
    trust: &Trust,
    intent: &VerifiedTenantIntent,
    receipt: &BootstrapReceipt,
    capture: &ExecutionCapture,
    at: u64,
    worker: &TrustedWorker,
) -> Result<HardwareReplay, Error> {
    let key = receipt.recorder_public_key;
    if trust
        .key_release
        .as_ref()
        .is_some_and(|policy| capture.record.image_sha384 != policy.rootfs_sha384)
    {
        return Err(Error::Invalid("snp_encrypted_rootfs_digest"));
    }
    capture
        .verify_signature(&key, receipt)
        .map_err(|_| Error::Invalid("snp_execution_signature"))?;
    let execution = appraise(
        trust,
        intent,
        receipt.execution_nonce,
        at,
        Phase::Execution {
            bootstrap_context_sha384: receipt.bootstrap_context_sha384,
            recorder_public_key: key,
            record: Box::new(capture.record.clone()),
            bootstrap_report_id: receipt.report_id,
        },
        &capture.evidence,
        worker,
    )?;
    if execution.report_id != receipt.report_id {
        return Err(Error::Invalid("snp_execution_report_id"));
    }
    let record_sha384 = crate::hash(
        &capture
            .record
            .canonical_bytes()
            .map_err(|_| Error::Invalid("snp_record"))?,
    );
    Ok(HardwareReplay {
        status: "hardware_verified",
        attempt_id: intent.statement().attempt_id.clone(),
        record_sha384,
        execution,
        execution_appraised_at: at,
        bootstrap_appraised_at: receipt.appraised_at,
    })
}
