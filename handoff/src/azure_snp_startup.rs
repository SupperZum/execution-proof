// SPDX-License-Identifier: Apache-2.0
//! Authenticated inputs for the measured Azure SNP guest roles.

use crate::{
    admission::GuestAdmissionConfig,
    gcp_snp_startup::{measured_admission, RolePolicy},
    gcp_startup::{EmbeddedRole, StartupRejected},
    startup::{PinnedRoleExecutable, RoleCommand, StartupError},
};
use execution_proof_contract::{
    azure_snp::{verify_challenge, HardwarePolicy, PROFILE},
    bootstrap::{
        verify_tenant_intent, BootstrapChallenge, TenantIntent, TenantIntentExpectations,
        VerifiedTenantIntent,
    },
    policy_receipt::LaunchPolicyAggregateV1,
    GrantExpectations, LaunchGrant, Signed,
};
use serde::{Deserialize, Serialize};

pub const ARGUMENT: &str = "--azure-snp";

pub fn configured(role: &EmbeddedRole) -> bool {
    RolePolicy::load_profile(role, PROFILE).is_ok()
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Launch {
    pub profile: String,
    pub container_id: String,
    pub effective_spec: Vec<u8>,
    pub expected_grant: LaunchGrant,
    pub expected_aggregate: LaunchPolicyAggregateV1,
    pub hardware: HardwarePolicy,
    pub signed_intent: Signed<TenantIntent>,
    pub challenge: Signed<BootstrapChallenge>,
}

impl Launch {
    pub fn command(&self, executable: PinnedRoleExecutable) -> Result<RoleCommand, StartupError> {
        let bytes = serde_json::to_vec(self).map_err(|_| StartupError::InvalidArguments)?;
        RoleCommand::new(executable, vec![ARGUMENT.into()])?.with_gcp_capsule(&bytes)
    }

    pub fn authenticate(
        &self,
        role: &EmbeddedRole,
        now: u64,
    ) -> Result<(VerifiedTenantIntent, GuestAdmissionConfig, RolePolicy), StartupRejected> {
        self.authenticate_with_stage(role, now)
            .map_err(|_| StartupRejected)
    }

    pub fn authenticate_with_stage(
        &self,
        role: &EmbeddedRole,
        now: u64,
    ) -> Result<(VerifiedTenantIntent, GuestAdmissionConfig, RolePolicy), &'static str> {
        let policy = RolePolicy::load_profile(role, PROFILE).map_err(|_| "capsule_role_policy")?;
        let config = role.config();
        if self.profile != PROFILE
            || policy.encrypted.is_some()
            || role.sandbox_gateway_enabled()
            || self.effective_spec.is_empty()
            || self.effective_spec.len() > execution_proof_contract::gcp_startup::MAX_SPEC_BYTES
        {
            return Err("capsule_profile");
        }
        let intent = verify_tenant_intent(
            &serde_json::to_vec(&self.signed_intent).map_err(|_| "capsule_intent")?,
            &TenantIntentExpectations {
                tenant_public_key: policy.tenant_public_key,
                audience: policy.intent_audience.clone(),
                authority: config.authority.clone(),
                tenant: config.tenant.clone(),
                profile_sha384: self.challenge.statement.boot_profile_sha384.clone(),
            },
        )
        .map_err(|_| "capsule_intent")?;
        // The boot-pinned authority selects the instance and policy for this
        // attempt in its signature. The separate verifier uses ARM readback.
        self.challenge
            .statement
            .validity
            .check_at(now)
            .map_err(|_| "capsule_challenge_time")?;
        verify_challenge(
            &self.challenge,
            &config.roots.authority_public_key,
            &intent,
            &self
                .hardware
                .producer_sha384()
                .map_err(|_| "capsule_hardware_policy")?,
            now,
        )
        .map_err(|_| "capsule_challenge")?;
        if intent.statement().launch_policy_sha384 != config.launch_policy_sha384
            || intent.statement().image_policy_sha384 != config.image_policy_sha384
        {
            return Err("capsule_intent_policy");
        }
        let admission = measured_admission(
            role,
            &policy,
            &intent,
            &self.challenge.statement,
            &self.effective_spec,
            &self.expected_grant,
            &self.expected_aggregate,
            GrantExpectations {
                authority_public_key: config.roots.authority_public_key,
                audience: config.grant_audience.clone(),
                authority: config.authority.clone(),
                tenant: config.tenant.clone(),
                profile_sha384: intent.statement().profile_sha384.clone(),
                launch_policy_sha384: config.launch_policy_sha384.clone(),
                image_policy_sha384: config.image_policy_sha384.clone(),
            },
        )
        .map_err(|_| "capsule_admission_binding")?;
        Ok((intent, admission, policy))
    }
}
