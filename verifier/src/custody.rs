use crate::{hex, require, EvidencePack, VerificationError};
use execution_proof_contract::{
    admission::VerifiedAdmissionAuthorization, execution::ExecutionRecord, VerifiedLaunchGrant,
};
use execution_proof_handoff::rootfs_custody::{
    CustodyAnnouncement, CustodyError, PCommit, PreparationProvenance, PreparationRecord,
    ValidatedReceipt, MAX_PROVENANCE_BYTES,
};

pub(crate) fn verify_prepared_execution(
    pack: &EvidencePack,
    record: &ExecutionRecord,
    grant: &VerifiedLaunchGrant,
    admission: &VerifiedAdmissionAuthorization,
    credential_receipt_sha384: &str,
    custody_error: fn(CustodyError) -> VerificationError,
) -> Result<PreparationProvenance, VerificationError> {
    let preparation = PreparationRecord::decode(&pack.preparation, MAX_PROVENANCE_BYTES)
        .map_err(custody_error)?;
    let provenance = PreparationProvenance::decode(&pack.provenance, MAX_PROVENANCE_BYTES)
        .map_err(custody_error)?;
    let announcement =
        CustodyAnnouncement::decode(&pack.announcement, i64::MAX as u64, MAX_PROVENANCE_BYTES)
            .map_err(custody_error)?;
    let receipt = ValidatedReceipt::decode(&pack.validated_receipt).map_err(custody_error)?;
    PCommit {
        record: preparation.clone(),
        record_sha384: preparation.sha384().map_err(custody_error)?,
    }
    .validate_for(&announcement, &receipt)
    .map_err(custody_error)?;
    provenance
        .validate_for(&announcement)
        .map_err(custody_error)?;
    require(record.grant_sha384 == grant.grant_digest(), "record_grant")?;
    require(
        record.admission_context_sha384 == admission.context_digest(),
        "record_context",
    )?;
    require(
        record.preparation_record_sha384 == hex(&preparation.sha384().map_err(custody_error)?),
        "record_preparation",
    )?;
    require(
        record.admission_context_sha384 == preparation.context_sha384
            && record.admission_context_sha384 == provenance.context_sha384,
        "preparation_context",
    )?;
    require(
        preparation.provenance_sha384
            == hex(&provenance
                .sha384(MAX_PROVENANCE_BYTES)
                .map_err(custody_error)?),
        "preparation_provenance",
    )?;
    require(
        record.image_sha384 == preparation.image_sha384
            && record.image_sha384 == provenance.builder.image_sha384,
        "image_binding",
    )?;
    require(
        record.executable_sha384 == preparation.executable_sha384,
        "executable_binding",
    )?;
    require(
        record.candidate_spec_sha384 == preparation.candidate_spec_sha384
            && record.candidate_spec_sha384 == provenance.candidate_spec_sha384
            && record.candidate_spec_sha384 == grant.binding().effective_launch_sha384,
        "candidate_binding",
    )?;
    require(
        record.startup_binding_sha384 == preparation.startup_binding_sha384
            && record.mount_id == preparation.mount_id,
        "startup_mount_binding",
    )?;
    require(
        provenance.manifest_sha256 == grant.binding().selected_manifest_sha256,
        "manifest_binding",
    )?;
    require(
        provenance.signature.policy_sha384 == grant.binding().image_policy_sha384,
        "image_policy_binding",
    )?;
    require(
        provenance.credential_delivery_sha384 == credential_receipt_sha384,
        "credential_binding",
    )?;
    Ok(provenance)
}
