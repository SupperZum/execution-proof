//! Public inputs for the measured SNP Kata role and its private preparation peer.
use crate::{
    admission::{snp::SnpGuestAdmissionConfig, GuestAdmissionConfig},
    gcp_startup::{EmbeddedRole, StartupRejected},
    rootfs_custody::CustodyAnnouncement,
    rootfs_offer::BackingDescriptor,
    startup::{PinnedRoleExecutable, RoleCommand, StartupError},
};
use execution_proof_contract::{
    admission::snp::{pod_uid, Scope},
    bootstrap::{
        verify_bootstrap_challenge, BootstrapChallenge, TenantIntent, VerifiedTenantIntent,
    },
    gcp_artifact::{
        ProducerLeafKind, MAX_SNP_ROLE_POLICY_BYTES, SNP_ROLE_POLICY_PATH, SNP_ROOTFS_PATH,
        SNP_WORKLOAD_MANIFEST_PATH,
    },
    gcp_snp::{
        key_release::{KeyReleaseAuthorization, KeyReleaseDelivery, KeyReleasePolicy},
        session::{KeyReleaseEvidence, Trust},
        PROFILE,
    },
    policy_receipt::{AggregateExpectations, LaunchPolicyAggregateV1},
    GrantExpectations, LaunchGrant, Signed,
};
use ring::digest::{digest, SHA256, SHA384};
use serde::{Deserialize, Serialize};
use std::{
    fs::OpenOptions,
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
};

pub const ARGUMENT: &str = "--gcp-snp";

/// This leaf must be in the authenticated, read-only producer inventory.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RolePolicy {
    pub profile: String,
    pub tenant_public_key: [u8; 32],
    pub admission_policy_sha384: String,
    pub intent_audience: String,
    pub manifest_sha256: String,
    pub rootfs_inodes: u64,
    // Absence preserves the original signed Compute and GCP policy leaves.
    pub azure_pod_network: Option<bool>,
    #[serde(default)]
    pub encrypted: Option<EncryptedRootfsPolicy>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptedRootfsPolicy {
    pub release: KeyReleasePolicy,
    pub backing_bytes: u64,
}
impl RolePolicy {
    pub fn load(role: &EmbeddedRole) -> Result<Self, StartupRejected> {
        Self::load_profile(role, PROFILE)
    }

    pub(crate) fn load_profile(
        role: &EmbeddedRole,
        profile: &str,
    ) -> Result<Self, StartupRejected> {
        if role.config().snp_role_policy_sha384.is_none() {
            return Err(StartupRejected);
        }
        let policy: Self = serde_json::from_slice(
            &role.read_leaf(SNP_ROLE_POLICY_PATH, MAX_SNP_ROLE_POLICY_BYTES as usize)?,
        )
        .map_err(|_| StartupRejected)?;
        if policy.azure_pod_network.is_some()
            && (profile != execution_proof_contract::azure_snp::PROFILE
                || policy.azure_pod_network != Some(true))
        {
            return Err(StartupRejected);
        }
        if policy.profile != profile
            || policy.tenant_public_key == [0; 32]
            || policy.tenant_public_key == role.config().roots.authority_public_key
            || policy.intent_audience.is_empty()
            || !valid_digest(&policy.admission_policy_sha384, 48)
            || !valid_digest(&policy.manifest_sha256, 32)
            || !(1..=crate::gcp_startup::MAX_IMAGE_INODES).contains(&policy.rootfs_inodes)
        {
            return Err(StartupRejected);
        }
        match (&policy.encrypted, role.config().snp_encrypted_rootfs) {
            (None, false) => {}
            (Some(encrypted), true)
                if encrypted.release.validate().is_ok()
                    && encrypted.release.manifest_sha256 == policy.manifest_sha256
                    && valid_release_key(
                        policy.azure_pod_network,
                        encrypted.release.kbs_proof_public_key,
                        role.config().roots.kbs_proof_public_key,
                        role.config().roots.authority_public_key,
                        policy.tenant_public_key,
                    )
                    && encrypted.release.resource_path == role.config().resource_path
                    && (1..=crate::gcp_startup::MAX_IMAGE_BYTES)
                        .contains(&encrypted.backing_bytes) => {}
            _ => return Err(StartupRejected),
        }
        Ok(policy)
    }

    pub fn rootfs(
        &self,
        role: &EmbeddedRole,
        delivery: Option<&Signed<KeyReleaseDelivery>>,
    ) -> Result<MeasuredRootfs, StartupRejected> {
        let delivery = delivery
            .map(|delivery| delivery.statement.digest_sha384())
            .transpose()
            .map_err(|_| StartupRejected)?;
        self.rootfs_with_delivery(role, delivery)
    }

    pub(crate) fn rootfs_with_delivery(
        &self,
        role: &EmbeddedRole,
        delivery: Option<String>,
    ) -> Result<MeasuredRootfs, StartupRejected> {
        match (&self.encrypted, delivery) {
            (Some(encrypted), Some(delivery)) => {
                return Ok(MeasuredRootfs {
                    backing: BackingDescriptor {
                        sha384: decode_hash(&encrypted.release.rootfs_sha384)?,
                        byte_len: encrypted.backing_bytes,
                    },
                    manifest_sha256: self.manifest_sha256.clone(),
                    inodes: self.rootfs_inodes,
                    delivery_sha384: Some(delivery),
                });
            }
            (None, None) => {}
            _ => return Err(StartupRejected),
        }
        let manifest = role.read_leaf(SNP_WORKLOAD_MANIFEST_PATH, 4096)?;
        if hex(digest(&SHA256, &manifest).as_ref()) != self.manifest_sha256 {
            return Err(StartupRejected);
        }
        let leaf = role
            .core()
            .leaves
            .iter()
            .find(|leaf| leaf.path == SNP_ROOTFS_PATH)
            .ok_or(StartupRejected)?;
        if leaf.kind != ProducerLeafKind::Data
            || leaf.size_bytes > crate::gcp_startup::MAX_IMAGE_BYTES
        {
            return Err(StartupRejected);
        }
        Ok(MeasuredRootfs {
            backing: BackingDescriptor {
                sha384: decode_hash(&leaf.sha384)?,
                byte_len: leaf.size_bytes,
            },
            manifest_sha256: self.manifest_sha256.clone(),
            inodes: self.rootfs_inodes,
            delivery_sha384: None,
        })
    }
}

fn decode_hash(value: &str) -> Result<[u8; 48], StartupRejected> {
    if !valid_digest(value, 48) {
        return Err(StartupRejected);
    }
    let mut bytes = [0; 48];
    for (byte, pair) in bytes.iter_mut().zip(value.as_bytes().as_chunks::<2>().0) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).map_err(|_| StartupRejected)?, 16)
            .map_err(|_| StartupRejected)?;
    }
    Ok(bytes)
}

fn valid_digest(value: &str, bytes: usize) -> bool {
    value.len() == bytes * 2
        && value
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        && value.bytes().any(|c| c != b'0')
}

fn sha384(bytes: &[u8]) -> String {
    hex(digest(&SHA384, bytes).as_ref())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Expected EROFS bytes and provenance from the measured launch policy.
pub struct MeasuredRootfs {
    backing: BackingDescriptor,
    manifest_sha256: String,
    inodes: u64,
    delivery_sha384: Option<String>,
}

impl MeasuredRootfs {
    pub fn backing(&self) -> BackingDescriptor {
        self.backing
    }

    pub fn inodes(&self) -> u64 {
        self.inodes
    }

    pub fn read(&self, role: &EmbeddedRole) -> Result<Vec<u8>, StartupRejected> {
        if self.delivery_sha384.is_some() {
            return Err(StartupRejected);
        }
        role.read_leaf(SNP_ROOTFS_PATH, self.backing.byte_len as usize)
    }

    pub fn provenance(
        &self,
        offer: &crate::rootfs_offer::RootfsOfferDraft,
    ) -> Result<Vec<u8>, StartupRejected> {
        if offer.backing() != self.backing {
            return Err(StartupRejected);
        }
        #[derive(Serialize)]
        struct Provenance<'a> {
            purpose: &'static str,
            manifest_sha256: &'a str,
            inodes: u64,
            offer_sha384: String,
            #[serde(skip_serializing_if = "Option::is_none")]
            delivery_sha384: Option<&'a str>,
        }
        serde_json::to_vec(&Provenance {
            purpose: match self.delivery_sha384 {
                Some(_) => "onb17/encrypted-snp-rootfs/v1",
                None => "onb17/measured-snp-rootfs/v1",
            },
            manifest_sha256: &self.manifest_sha256,
            inodes: self.inodes,
            offer_sha384: sha384(&offer.encode()),
            delivery_sha384: self.delivery_sha384.as_deref(),
        })
        .map_err(|_| StartupRejected)
    }

    pub fn verify_provenance(
        &self,
        announcement: &CustodyAnnouncement,
        bytes: &[u8],
    ) -> Result<(), StartupRejected> {
        if self.provenance(&announcement.offer)? != bytes {
            return Err(StartupRejected);
        }
        Ok(())
    }
}

pub fn measured_boot_id() -> Result<String, StartupRejected> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open("/run/onb17/snp-boot-id")
        .map_err(|_| StartupRejected)?;
    let metadata = file.metadata().map_err(|_| StartupRejected)?;
    if !metadata.is_file()
        || metadata.uid() != 0
        || metadata.mode() & 0o777 != 0o400
        || metadata.len() != 32
    {
        return Err(StartupRejected);
    }
    let mut id = [0; 32];
    file.read_exact(&mut id).map_err(|_| StartupRejected)?;
    if id == [0; 32] {
        return Err(StartupRejected);
    }
    Ok(hex(&id))
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Session {
    pub trust: Trust,
    pub signed_intent: Signed<TenantIntent>,
    pub challenge: Signed<BootstrapChallenge>,
    pub keywrap_sha384: String,
    pub ak_intermediate_der: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_release: Option<KeyReleaseEvidence>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Launch {
    pub profile: String,
    pub container_id: String,
    pub effective_spec: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_grant: Option<LaunchGrant>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_aggregate: Option<LaunchPolicyAggregateV1>,
    pub session: Session,
}

#[allow(
    clippy::large_enum_variant,
    reason = "A launch returns one owned configuration directly to the admission gate"
)]
pub enum Admission {
    Legacy(GuestAdmissionConfig),
    Pod(SnpGuestAdmissionConfig),
}

impl Launch {
    pub fn command(&self, executable: PinnedRoleExecutable) -> Result<RoleCommand, StartupError> {
        let bytes = serde_json::to_vec(self).map_err(|_| StartupError::InvalidArguments)?;
        RoleCommand::new(executable, vec![ARGUMENT.into()])?.with_gcp_capsule(&bytes)
    }
    /// The capsule carries public statements. Independent measured roots select
    /// the principals, and the private custody receiver verifies the actual grant.
    pub fn authenticate(
        &self,
        role: &EmbeddedRole,
        policy: &RolePolicy,
        now: u64,
    ) -> Result<(VerifiedTenantIntent, Admission), StartupRejected> {
        let intent = self.authenticate_intent(role, policy, now)?;
        match (&policy.encrypted, &self.session.key_release) {
            (None, None) => {}
            (Some(encrypted), Some(evidence)) => {
                let session = &self.session;
                let trust = &session.trust;
                let permit = &evidence.authorization.statement;
                KeyReleaseAuthorization::verify(
                    &evidence.authorization,
                    &trust.authority_public_key,
                    &trust.authority,
                    &trust.tenant,
                    &encrypted.release,
                    now,
                )
                .map_err(|_| StartupRejected)?;
                KeyReleaseDelivery::verify(
                    &evidence.delivery,
                    permit,
                    &encrypted.release.kbs_proof_public_key,
                )
                .map_err(|_| StartupRejected)?;
                if permit.boot_id != measured_boot_id()?
                    || permit.keywrap_sha384 != session.keywrap_sha384
                    || permit.intent_sha384 != intent.digest_sha384()
                    || permit.challenge_sha384
                        != session
                            .challenge
                            .statement
                            .digest_sha384()
                            .map_err(|_| StartupRejected)?
                    || permit.attempt_id != session.challenge.statement.attempt_id
                    || permit.validity != session.challenge.statement.validity
                {
                    return Err(StartupRejected);
                }
            }
            _ => return Err(StartupRejected),
        }
        let admission = if self.session.trust.pod_admission.is_some() {
            let session = &self.session;
            let release = session.key_release.as_ref().ok_or(StartupRejected)?;
            let scope = Scope::new(
                &session.trust,
                &intent,
                &session.challenge.statement,
                &release.authorization,
                &release.delivery,
                &self.container_id,
                now,
            )
            .map_err(|_| StartupRejected)?;
            Admission::Pod(
                SnpGuestAdmissionConfig::new(scope, release, role.config().workflow_id.clone())
                    .map_err(|_| StartupRejected)?,
            )
        } else {
            Admission::Legacy(self.legacy_admission(role, policy, &intent)?)
        };
        Ok((intent, admission))
    }

    pub fn authenticate_before_key_release(
        &self,
        role: &EmbeddedRole,
        policy: &RolePolicy,
        now: u64,
    ) -> Result<VerifiedTenantIntent, StartupRejected> {
        if policy.encrypted.is_none() || self.session.key_release.is_some() {
            return Err(StartupRejected);
        }
        self.authenticate_intent(role, policy, now)
    }

    pub fn authenticate_intent(
        &self,
        role: &EmbeddedRole,
        policy: &RolePolicy,
        now: u64,
    ) -> Result<VerifiedTenantIntent, StartupRejected> {
        let config = role.config();
        let session = &self.session;
        let trust = &session.trust;
        if self.profile != PROFILE
            || policy.profile != PROFILE
            || trust.key_release.as_ref() != policy.encrypted.as_ref().map(|policy| &policy.release)
            || trust.authority_public_key != config.roots.authority_public_key
            || trust.tenant_public_key != policy.tenant_public_key
            || trust.audience != policy.intent_audience
            || trust.launch_policy_sha384 != config.launch_policy_sha384
            || trust.image_policy_sha384 != config.image_policy_sha384
            || trust.authority != config.authority
            || trust.tenant != config.tenant
            || !(1..=16384).contains(&session.ak_intermediate_der.len())
            || self.effective_spec.is_empty()
            || self.effective_spec.len() > execution_proof_contract::gcp_startup::MAX_SPEC_BYTES
        {
            return Err(StartupRejected);
        }
        let intent = trust
            .intent(&serde_json::to_vec(&session.signed_intent).map_err(|_| StartupRejected)?)
            .map_err(|_| StartupRejected)?;
        let challenge = &session.challenge.statement;
        verify_bootstrap_challenge(
            &serde_json::to_vec(&session.challenge).map_err(|_| StartupRejected)?,
            &config.roots.authority_public_key,
            challenge,
            now,
        )
        .map_err(|_| StartupRejected)?;
        let tenant = intent.statement();
        if challenge.intent_sha384 != intent.digest_sha384()
            || challenge.producer_profile_sha384 != trust.digest().map_err(|_| StartupRejected)?
            || challenge.boot_profile_sha384 != tenant.profile_sha384
            || challenge.authority != tenant.authority
            || challenge.tenant != tenant.tenant
            || challenge.audience != tenant.audience
            || challenge.workload_id != tenant.workload_id
            || challenge.attempt_id != tenant.attempt_id
            || challenge.validity.not_before < tenant.validity.not_before
            || challenge.validity.expires > tenant.validity.expires
        {
            return Err(StartupRejected);
        }
        if let Some(pod) = &trust.pod_admission {
            if !role.sandbox_gateway_enabled()
                || pod.audience != config.admission_receipt_audience
                || pod.admission_policy_sha384 != policy.admission_policy_sha384
                || self.expected_grant.is_some()
                || self.expected_aggregate.is_some()
                || pod_uid(&tenant.attempt_id).is_err()
                || !valid_digest(&self.container_id, 32)
                || sha384(&self.effective_spec) != tenant.effective_launch_sha384
            {
                return Err(StartupRejected);
            }
        } else if role.sandbox_gateway_enabled() {
            return Err(StartupRejected);
        }
        Ok(intent)
    }

    pub fn legacy_admission(
        &self,
        role: &EmbeddedRole,
        policy: &RolePolicy,
        intent: &VerifiedTenantIntent,
    ) -> Result<GuestAdmissionConfig, StartupRejected> {
        if self.session.trust.pod_admission.is_some() {
            return Err(StartupRejected);
        }
        let config = role.config();
        let trust = &self.session.trust;
        measured_admission(
            role,
            policy,
            intent,
            &self.session.challenge.statement,
            &self.effective_spec,
            self.expected_grant.as_ref().ok_or(StartupRejected)?,
            self.expected_aggregate.as_ref().ok_or(StartupRejected)?,
            GrantExpectations {
                authority_public_key: config.roots.authority_public_key,
                audience: config.grant_audience.clone(),
                authority: config.authority.clone(),
                tenant: config.tenant.clone(),
                profile_sha384: trust.profile_sha384.clone(),
                launch_policy_sha384: trust.launch_policy_sha384.clone(),
                image_policy_sha384: trust.image_policy_sha384.clone(),
            },
        )
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn measured_admission(
    role: &EmbeddedRole,
    policy: &RolePolicy,
    intent: &VerifiedTenantIntent,
    challenge: &BootstrapChallenge,
    effective_spec: &[u8],
    grant: &LaunchGrant,
    aggregate: &LaunchPolicyAggregateV1,
    expected: GrantExpectations,
) -> Result<GuestAdmissionConfig, StartupRejected> {
    let config = role.config();
    let tenant = intent.statement();
    let bound = &grant.binding;
    if bound.authority != tenant.authority
        || bound.tenant != tenant.tenant
        || bound.workload_id != tenant.workload_id
        || bound.container_role != tenant.container_role
        || bound.attempt_id != tenant.attempt_id
        || bound.selected_manifest_sha256 != tenant.selected_manifest_sha256
        || bound.selected_manifest_sha256 != policy.manifest_sha256
        || bound.effective_launch_sha384 != tenant.effective_launch_sha384
        || bound.effective_launch_sha384 != sha384(effective_spec)
        || bound.profile_sha384 != tenant.profile_sha384
        || bound.launch_policy_sha384 != tenant.launch_policy_sha384
        || bound.image_policy_sha384 != tenant.image_policy_sha384
        || bound.challenge_sha384 != challenge.digest_sha384().map_err(|_| StartupRejected)?
        || aggregate.audience != config.aggregate_audience
        || aggregate.request.resource_path != config.resource_path
        || aggregate.request.workflow_id != config.workflow_id
    {
        return Err(StartupRejected);
    }
    Ok(GuestAdmissionConfig {
        grant: expected,
        expected_grant: grant.clone(),
        aggregate: AggregateExpectations {
            kbs_proof_public_key: config.roots.kbs_proof_public_key,
            expected: aggregate.clone(),
        },
        audience: config.admission_receipt_audience.clone(),
        issuer: config.authority.clone(),
        admission_policy_sha384: policy.admission_policy_sha384.clone(),
    })
}

// Only the Azure Pod profile has a separate measured delivery key.
// The legacy root authenticates the launch aggregate in every profile.
fn valid_release_key(
    azure_pod: Option<bool>,
    delivery: [u8; 32],
    aggregate: [u8; 32],
    authority: [u8; 32],
    tenant: [u8; 32],
) -> bool {
    if azure_pod != Some(true) {
        return delivery == aggregate;
    }
    ![[0; 32], aggregate, authority, tenant].contains(&delivery)
        && ![[0; 32], authority, tenant].contains(&aggregate)
}

#[test]
fn azure_snp_startup_key_domains() {
    let valid = |pod, key| valid_release_key(pod, [key; 32], [1; 32], [2; 32], [3; 32]);
    assert!(valid(None, 1));
    assert!(!valid(None, 4));
    assert!(valid(Some(true), 4));
    for key in 0..=3 {
        assert!(!valid(Some(true), key));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rootfs_offer::{RootfsOfferDraft, OFFER_WIRE_BYTES};

    #[test]
    fn encrypted_custody_rejects_another_backing_attempt_or_delivery() {
        let backing = BackingDescriptor {
            sha384: [0x33; 48],
            byte_len: 8192,
        };
        let rootfs = MeasuredRootfs {
            backing,
            manifest_sha256: "44".repeat(32),
            inodes: 2,
            delivery_sha384: Some("55".repeat(48)),
        };
        let mut wire = [0; OFFER_WIRE_BYTES];
        wire[..16].copy_from_slice(b"ONB17OFR\0\x01\x01\x01\0\0\0\0");
        wire[16..64].fill(0x11);
        wire[64..96].fill(0x22);
        wire[96..144].copy_from_slice(&backing.sha384);
        wire[144..152].copy_from_slice(&backing.byte_len.to_be_bytes());
        wire[152..].fill(0x44);
        let offer = RootfsOfferDraft::decode(&wire, backing.byte_len).unwrap();
        let bytes = rootfs.provenance(&offer).unwrap();
        let announcement = CustodyAnnouncement {
            offer,
            provenance_sha384: digest(&SHA384, &bytes).as_ref().try_into().unwrap(),
            provenance_bytes: bytes.len() as u64,
        };
        rootfs.verify_provenance(&announcement, &bytes).unwrap();
        for index in [16, 96, 151] {
            let mut substituted = wire;
            substituted[index] ^= 1;
            let mut other = announcement.clone();
            other.offer = RootfsOfferDraft::decode(&substituted, 16384).unwrap();
            assert!(rootfs.verify_provenance(&other, &bytes).is_err());
        }
        let other_delivery = MeasuredRootfs {
            delivery_sha384: Some("66".repeat(48)),
            ..rootfs
        };
        assert!(other_delivery
            .verify_provenance(&announcement, &bytes)
            .is_err());
    }
}
