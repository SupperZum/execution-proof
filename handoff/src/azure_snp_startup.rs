// SPDX-License-Identifier: Apache-2.0
//! Authenticated inputs for the measured Azure SNP guest roles.

use crate::{
    admission::GuestAdmissionConfig,
    gcp_snp_startup::{measured_admission, measured_boot_id, MeasuredRootfs, RolePolicy},
    gcp_startup::{EmbeddedRole, StartupRejected},
    startup::{PinnedRoleExecutable, RoleCommand, StartupError},
};
use execution_proof_contract::{
    azure_snp::{
        key_release::{Proof, RecorderBinding},
        verify_challenge, HardwarePolicy, PROFILE,
    },
    bootstrap::{
        verify_tenant_intent, BootstrapChallenge, TenantIntent, TenantIntentExpectations,
        VerifiedTenantIntent,
    },
    policy_receipt::LaunchPolicyAggregateV1,
    GrantExpectations, LaunchGrant, Signed,
};
use serde::{Deserialize, Serialize};

#[path = "azure_pod_network.rs"]
mod pod_network;
pub use pod_network::PodEnrollment;

pub const ARGUMENT: &str = "--azure-snp";

pub fn pod_gateway(role: &EmbeddedRole) -> Result<bool, StartupRejected> {
    Ok(RolePolicy::load_profile(role, PROFILE)?.azure_pod_network == Some(true))
}

pub fn configured(role: &EmbeddedRole) -> bool {
    RolePolicy::load_profile(role, PROFILE).is_ok()
}

/// Canonical Azure wire ID derived from the boot seed protected by measured PID 1.
pub fn measured_azure_boot_id() -> Result<String, StartupRejected> {
    Ok(azure_boot_uuid(&measured_boot_id()?))
}

fn azure_boot_uuid(seed: &str) -> String {
    let mut hash = ring::digest::Context::new(&ring::digest::SHA256);
    hash.update(b"onb17.azure-snp.boot-id.v1\0");
    hash.update(seed.as_bytes());
    let digest = hash.finish();
    let mut uuid = [0; 16];
    uuid.copy_from_slice(&digest.as_ref()[..16]);
    uuid[6] = (uuid[6] & 0x0f) | 0x80;
    uuid[8] = (uuid[8] & 0x3f) | 0x80;
    let hex = format!("{:032x}", u128::from_be_bytes(uuid));
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_release: Option<Proof>,
    /// Exact ASCII bytes committed by the authorized Pod attempt identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod_enrollment: Option<String>,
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
    ) -> Result<
        (
            VerifiedTenantIntent,
            GuestAdmissionConfig,
            MeasuredRootfs,
            Option<RecorderBinding>,
        ),
        StartupRejected,
    > {
        let (intent, admission, policy) = self
            .authenticate_with_stage(role, now)
            .map_err(|_| StartupRejected)?;
        let binding = match (&policy.encrypted, &self.key_release) {
            (None, None) => None,
            (Some(encrypted), Some(proof)) => {
                let binding = proof
                    .verify(
                        &role.config().roots.authority_public_key,
                        &encrypted.release,
                        &intent,
                        &self.challenge.statement,
                        now,
                    )
                    .map_err(|_| StartupRejected)?;
                if binding.boot_id != measured_azure_boot_id()? {
                    return Err(StartupRejected);
                }
                Some(binding)
            }
            _ => return Err(StartupRejected),
        };
        let rootfs = policy.rootfs_with_delivery(
            role,
            binding
                .as_ref()
                .map(|binding| binding.delivery_sha384.clone()),
        )?;
        Ok((intent, admission, rootfs, binding))
    }

    pub fn authenticate_with_stage(
        &self,
        role: &EmbeddedRole,
        now: u64,
    ) -> Result<(VerifiedTenantIntent, GuestAdmissionConfig, RolePolicy), &'static str> {
        let policy = RolePolicy::load_profile(role, PROFILE).map_err(|_| "capsule_role_policy")?;
        let config = role.config();
        if self.profile != PROFILE
            || role.sandbox_gateway_enabled() != (policy.azure_pod_network == Some(true))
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
        match (&self.pod_enrollment, policy.azure_pod_network) {
            (None, None) => {}
            (Some(bytes), Some(true)) => {
                PodEnrollment::verify(
                    bytes,
                    intent.statement(),
                    &self.hardware.vm,
                    &self.container_id,
                )
                .ok_or("capsule_pod_enrollment")?;
            }
            _ => return Err("capsule_pod_network_mode"),
        }
        if let Some(encrypted) = &policy.encrypted {
            encrypted
                .release
                .check_intent(&intent)
                .map_err(|_| "capsule_release_policy")?;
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

#[cfg(test)]
mod tests {
    use super::azure_boot_uuid;

    #[test]
    fn azure_boot_uuid_is_canonical_and_depends_on_the_full_seed() {
        let seed = "35".repeat(32);
        let uuid = azure_boot_uuid(&seed);
        assert_eq!(uuid, "0a990d5b-199f-8400-aeb3-ec8c85338a26");
        let second_half_changed = format!("{}{}", "35".repeat(16), "a4".repeat(16));
        assert_ne!(uuid, azure_boot_uuid(&second_half_changed));
    }
}
