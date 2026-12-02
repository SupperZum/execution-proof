//! Issue launch and admission statements from the Authority enrollment.
use execution_proof_contract::{
    admission::{
        policy_admission_context, verify_admission_authorization, AdmissionAuthorizationV1,
        AdmissionExpectations,
    },
    azure_snp::{verify_challenge, HardwarePolicy, PROFILE},
    bootstrap::{verify_tenant_intent, BootstrapChallenge, TenantIntentExpectations},
    gcp_artifact::ClosedBootConfigV1,
    policy_receipt::{verify_policy_aggregate, AggregateExpectations, LaunchPolicyAggregateV1},
    verify_launch_grant, GrantExpectations, LaunchGrant, Signed,
};
use execution_proof_issuer::azure_snp::signing::{Agent, SigningKey};
use ring::{
    digest::{digest, SHA384},
    signature::Ed25519KeyPair,
};
use serde::Serialize;
use serde_json::{json, Value};
use std::{error::Error, fs, path::Path};
use zeroize::Zeroizing;

fn hex(value: &[u8]) -> String {
    value.iter().map(|byte| format!("{byte:02x}")).collect()
}
fn hash(value: &[u8]) -> String {
    hex(digest(&SHA384, value).as_ref())
}
fn key(work: &Path, name: &str) -> Result<SigningKey, Box<dyn Error>> {
    let keys = work.join("keys");
    let descriptor = keys.join(format!("{name}.agent.json"));
    if descriptor.try_exists()? {
        if keys.join(format!("{name}.pk8")).try_exists()? {
            return Err("ambiguous launch signer selection".into());
        }
        return Ok(SigningKey::Agent(Agent::load(&descriptor)?));
    }
    let bytes = Zeroizing::new(fs::read(work.join("keys").join(format!("{name}.pk8")))?);
    Ed25519KeyPair::from_pkcs8_maybe_unchecked(&bytes)
        .map(SigningKey::Local)
        .map_err(|_| "invalid signing key".into())
}
fn sign<T: Serialize>(value: &T, bytes: &[u8], key: &SigningKey) -> Result<Value, Box<dyn Error>> {
    Ok(serde_json::to_value(Signed {
        statement: value,
        signature: hex(&key.sign(bytes)?),
    })?)
}
fn read(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}
fn main() -> Result<(), Box<dyn Error>> {
    let arguments: Vec<_> = std::env::args_os().skip(1).collect();
    let [operation, work, template, auxiliary @ ..] = arguments.as_slice() else {
        return Err("expected capsule or receipt, work directory and public template".into());
    };
    let work = Path::new(work);
    let template = Path::new(template);
    let config: ClosedBootConfigV1 =
        serde_json::from_value(read(&work.join("inputs/config.json"))).unwrap();
    let policy = read(&work.join("inputs/snp-role.json"));
    let authority = key(work, "authority")?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let value = match operation.to_str().unwrap() {
        "capsule" => {
            let template_capsule = read(&template.join("capsule.json"));
            let old = &template_capsule["launch"];
            let mut grant: LaunchGrant =
                serde_json::from_value(old["expected_grant"].clone()).unwrap();
            let mut aggregate: LaunchPolicyAggregateV1 =
                serde_json::from_value(old["expected_aggregate"].clone()).unwrap();
            let [hardware_file, intent_file, challenge_file] = auxiliary else {
                return Err(
                    "expected hardware policy, signed intent and Authority challenge".into(),
                );
            };
            let hardware: HardwarePolicy = serde_json::from_value(read(Path::new(hardware_file)))?;
            let signed_intent = read(Path::new(intent_file));
            let signed_challenge = read(Path::new(challenge_file));
            let challenge: Signed<BootstrapChallenge> =
                serde_json::from_value(signed_challenge.clone()).unwrap();
            let verified = verify_tenant_intent(
                &serde_json::to_vec(&signed_intent).unwrap(),
                &TenantIntentExpectations {
                    authority: config.authority.clone(),
                    tenant: config.tenant.clone(),
                    audience: policy["intent_audience"].as_str().unwrap().into(),
                    tenant_public_key: serde_json::from_value(policy["tenant_public_key"].clone())
                        .unwrap(),
                    profile_sha384: challenge.statement.boot_profile_sha384.clone(),
                },
            )
            .unwrap();
            verify_challenge(
                &challenge,
                &config.roots.authority_public_key,
                &verified,
                &hardware.producer_sha384().unwrap(),
                now,
            )
            .unwrap();
            let intent = verified.statement();
            grant.validity = challenge.statement.validity.clone();
            grant.grant_id = format!("grant-{}", intent.attempt_id);
            grant.binding.boot_id = format!("boot-{}", intent.attempt_id);
            grant.binding.attempt_id.clone_from(&intent.attempt_id);
            grant.binding.authority.clone_from(&intent.authority);
            grant.binding.tenant.clone_from(&intent.tenant);
            grant.binding.workload_id.clone_from(&intent.workload_id);
            grant
                .binding
                .selected_manifest_sha256
                .clone_from(&intent.selected_manifest_sha256);
            grant
                .binding
                .launch_policy_sha384
                .clone_from(&intent.launch_policy_sha384);
            grant
                .binding
                .image_policy_sha384
                .clone_from(&intent.image_policy_sha384);
            grant.binding.challenge_sha384 = challenge.statement.digest_sha384().unwrap();
            aggregate.grant_sha384 = grant.digest_sha384().unwrap();
            aggregate.authority_key_sha384 = hash(&config.roots.authority_public_key);
            aggregate
                .as_evaluation
                .policy_sha384
                .clone_from(&config.launch_policy_sha384);
            aggregate
                .request
                .resource_path
                .clone_from(&config.resource_path);
            aggregate
                .request
                .workflow_id
                .clone_from(&config.workflow_id);
            json!({
                "launch": {
                    "profile": PROFILE, "container_id": old["container_id"],
                    "effective_spec": old["effective_spec"], "expected_grant": grant,
                    "expected_aggregate": aggregate, "hardware": hardware,
                    "signed_intent": signed_intent,
                    "challenge": signed_challenge,
                },
                "signed_grant": serde_json::to_vec(&sign(&grant, &grant.signing_bytes().unwrap(), &authority)?).unwrap(),
                "signed_aggregate": serde_json::to_vec(&sign(&aggregate, &aggregate.signing_bytes().unwrap(), &key(work, "policy")?)?).unwrap(),
            })
        }
        "receipt" => {
            let [capsule, nonce] = auxiliary else {
                return Err("expected capsule and guest nonce".into());
            };
            let capsule = read(Path::new(capsule));
            let nonce = nonce.to_str().unwrap();
            let typed: LaunchGrant =
                serde_json::from_value(capsule["launch"]["expected_grant"].clone()).unwrap();
            let expected = GrantExpectations {
                authority_public_key: config.roots.authority_public_key,
                audience: config.grant_audience,
                authority: config.authority,
                tenant: config.tenant,
                profile_sha384: typed.binding.profile_sha384.clone(),
                launch_policy_sha384: config.launch_policy_sha384,
                image_policy_sha384: config.image_policy_sha384,
            };
            let signed_grant: Vec<u8> =
                serde_json::from_value(capsule["signed_grant"].clone()).unwrap();
            let signed_aggregate: Vec<u8> =
                serde_json::from_value(capsule["signed_aggregate"].clone()).unwrap();
            let grant = verify_launch_grant(&signed_grant, &expected, now).unwrap();
            let aggregate = verify_policy_aggregate(
                &signed_aggregate,
                &grant,
                &AggregateExpectations {
                    kbs_proof_public_key: config.roots.kbs_proof_public_key,
                    expected: serde_json::from_value(
                        capsule["launch"]["expected_aggregate"].clone(),
                    )
                    .unwrap(),
                },
            )
            .unwrap();
            let old: Vec<u8> = serde_json::from_value(
                read(&template.join("receipt.json"))["signed_authorization"].clone(),
            )
            .unwrap();
            let mut receipt = serde_json::from_slice::<Signed<AdmissionAuthorizationV1>>(&old)
                .unwrap()
                .statement;
            receipt.guest_nonce = nonce.into();
            receipt.issuer = expected.authority.clone();
            receipt.binding = typed.binding;
            receipt.validity = typed.validity;
            receipt.grant_id = typed.grant_id;
            receipt.grant_sha384 = grant.grant_digest().into();
            receipt.aggregate_sha384 = aggregate.digest_sha384().into();
            receipt.aggregate_key_sha384 = aggregate.kbs_proof_key_sha384().into();
            receipt.admission_policy_sha384 =
                policy["admission_policy_sha384"].as_str().unwrap().into();
            receipt.context_sha384 = policy_admission_context(
                &grant,
                &aggregate,
                nonce,
                &receipt.admission_policy_sha384,
            )
            .unwrap();
            let wire = serde_json::to_vec(&sign(
                &receipt,
                &receipt.signing_bytes().unwrap(),
                &authority,
            )?)
            .unwrap();
            let check = AdmissionExpectations {
                authority_public_key: expected.authority_public_key,
                aggregate: AggregateExpectations {
                    kbs_proof_public_key: config.roots.kbs_proof_public_key,
                    expected: aggregate.statement().clone(),
                },
                audience: config.admission_receipt_audience,
                issuer: expected.authority,
                boot_id: grant.binding().boot_id.clone(),
                attempt_id: grant.binding().attempt_id.clone(),
                guest_nonce: nonce.into(),
                admission_policy_sha384: receipt.admission_policy_sha384,
            };
            verify_admission_authorization(&wire, &grant, &aggregate, &check, now)
                .expect("admission authorization failed local verification");
            json!({"signed_authorization": wire})
        }
        _ => return Err("unknown admission operation".into()),
    };
    serde_json::to_writer(std::io::stdout().lock(), &value)?;
    Ok(())
}
