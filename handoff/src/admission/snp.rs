//! Measured producer and receiver view of a previously delivered SNP resource.
use super::*;
use execution_proof_contract::{
    admission::snp::{Authorization, Scope},
    gcp_snp::session::KeyReleaseEvidence,
    Signed,
};

pub struct SnpGuestAdmissionConfig {
    scope: Scope,
    permit: Vec<u8>,
    delivery: Vec<u8>,
    workflow: String,
    resource: [String; 3],
}

impl SnpGuestAdmissionConfig {
    pub(crate) fn new(
        scope: Scope,
        release: &KeyReleaseEvidence,
        workflow: String,
    ) -> Result<Self, GuestAdmissionError> {
        let encode = |_| GuestAdmissionError::InvalidConfiguration;
        Ok(Self {
            scope,
            permit: serde_json::to_vec(&release.authorization).map_err(encode)?,
            delivery: serde_json::to_vec(&release.delivery).map_err(encode)?,
            workflow,
            resource: release.authorization.statement.policy.resource_path.clone(),
        })
    }

    pub fn permit(&self) -> &[u8] {
        &self.permit
    }

    pub fn delivery(&self) -> &[u8] {
        &self.delivery
    }

    pub fn binding(&self) -> &LaunchBinding {
        self.scope.binding()
    }

    pub fn permit_sha384(&self) -> &str {
        self.scope.permit_sha384()
    }

    pub(super) fn verify(
        &self,
        guest_nonce: &str,
        permit: &[u8],
        delivery: &[u8],
        receipt: &[u8],
    ) -> Result<AcceptedAttemptContext, GuestAdmissionError> {
        if permit != self.permit || delivery != self.delivery {
            return Err(GuestAdmissionError::BindingMismatch);
        }
        let receipt: Signed<Authorization> =
            serde_json::from_slice(receipt).map_err(|_| GuestAdmissionError::BindingMismatch)?;
        let authorization =
            self.scope
                .verify(&receipt, guest_nonce, receipt.statement.appraised_at)?;
        Ok(AcceptedAttemptContext {
            authorization,
            workflow_id: self.workflow.clone(),
            resource_path: self.resource.clone(),
            snp_authorization: Some(receipt),
        })
    }
}
