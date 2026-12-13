// SPDX-License-Identifier: Apache-2.0
use execution_proof_contract::{azure_snp::VmIdentity, bootstrap::TenantIntent};
use ring::digest::{Context, SHA256};
use serde::Deserialize;
use std::fmt::Write;

/// Only these fields are used by guest networking. The tenant's signature also
/// commits to the full enrollment, including the job, Pod UID and CAA nonce.
#[derive(Deserialize)]
pub struct PodEnrollment {
    pub forwarder_sha384: String,
    pub pod: Pod,
    caa: Caa,
}
#[derive(Deserialize)]
pub struct Pod {
    #[serde(flatten)]
    pub alias: crate::sandbox_gateway::PodAlias,
    manifest_sha256: String,
    #[serde(rename = "node")]
    _node: String,
}
#[derive(Deserialize)]
struct Caa {
    sandbox_id: String,
    container_id: String,
    vm_id: String,
    resource_id: String,
}
impl PodEnrollment {
    pub fn verify(wire: &str, intent: &TenantIntent, vm: &VmIdentity, cid: &str) -> Option<Self> {
        if wire.len() > 8192 || !wire.is_ascii() {
            return None;
        }
        let mut hash = Context::new(&SHA256);
        hash.update(b"qlad.azure-snp.pod-attempt.v1\0");
        hash.update(wire.as_bytes());
        let mut attempt = String::from("az-");
        for byte in &hash.finish().as_ref()[..16] {
            write!(attempt, "{byte:02x}").ok()?;
        }
        let value: Self = serde_json::from_str(wire).ok()?;
        (attempt == intent.attempt_id
            && value.pod.manifest_sha256 == intent.selected_manifest_sha256
            && !value.pod.alias.uid.is_empty()
            && !value.pod.alias.sandbox_id.is_empty()
            && value.pod.alias.sandbox_id == value.caa.sandbox_id
            && value.caa.container_id == cid
            && value.caa.vm_id == vm.vm_id
            && value.caa.resource_id == vm.resource_id
            && value.forwarder_sha384.len() == 96
            && value
                .forwarder_sha384
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)))
        .then_some(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use execution_proof_contract::ValidityWindow;

    #[test]
    fn binds_python_wire_bytes_and_rejects_a_different_target() {
        // All three identities are checked again after the commitment.
        let wire = r#"{"caa":{"container_id":"cid","resource_id":"arm","sandbox_id":"sid","vm_id":"vm"},"forwarder_sha384":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","job_id":"job","pod":{"container_name":"app","manifest_sha256":"manifest","name":"app","namespace":"jobs","node":"node","sandbox_id":"sid","uid":"pod-uid"}}"#;
        let vm = VmIdentity {
            vm_id: "vm".into(),
            resource_id: "arm".into(),
        };
        let intent = TenantIntent {
            version: 1,
            purpose: String::new(),
            audience: String::new(),
            authority: String::new(),
            tenant: String::new(),
            workload_id: String::new(),
            container_role: String::new(),
            attempt_id: "az-cdc53ff8172ab1ca08a322a8ce1e3fde".into(),
            selected_manifest_sha256: "manifest".into(),
            effective_launch_sha384: String::new(),
            profile_sha384: String::new(),
            launch_policy_sha384: String::new(),
            image_policy_sha384: String::new(),
            validity: ValidityWindow {
                not_before: 10,
                expires: 20,
            },
        };
        assert!(PodEnrollment::verify(wire, &intent, &vm, "cid").is_some());
        let paired = wire.replace(
            r#""manifest_sha256":"manifest""#,
            r#""image":"acr/app@sha256:manifest","internal_image":"registry/app@sha256:manifest","manifest_sha256":"manifest""#,
        );
        let mut hash = Context::new(&SHA256);
        hash.update(b"qlad.azure-snp.pod-attempt.v1\0");
        hash.update(paired.as_bytes());
        let mut selected = intent.clone();
        selected.attempt_id = String::from("az-");
        for byte in &hash.finish().as_ref()[..16] {
            write!(selected.attempt_id, "{byte:02x}").unwrap();
        }
        assert!(PodEnrollment::verify(&paired, &selected, &vm, "cid").is_some());
        for name in ["acr", "registry"] {
            assert!(
                PodEnrollment::verify(&paired.replace(name, "other"), &selected, &vm, "cid")
                    .is_none()
            );
        }
        assert!(PodEnrollment::verify(wire, &intent, &vm, "other").is_none());
        for field in ["pod-uid", "sid", "manifest", "aaaaaaaa", "job"] {
            assert!(
                PodEnrollment::verify(&wire.replace(field, "changed"), &intent, &vm, "cid")
                    .is_none()
            );
        }
        assert!(PodEnrollment::verify(
            wire,
            &intent,
            &VmIdentity {
                vm_id: "other".into(),
                ..vm
            },
            "cid"
        )
        .is_none());
    }
}
