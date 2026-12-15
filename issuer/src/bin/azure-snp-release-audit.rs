// SPDX-License-Identifier: Apache-2.0

//! Offline replay of the last signed checkpoints before a failed launch.
//! Neither checkpoint attests to an exec, an errno, or an HTTP denial.

use execution_proof_contract::{
    azure_snp::{
        key_release::{verify_authorization, PreparationCapture, Proof},
        BootstrapCapture, BootstrapReceipt, MAX_EVIDENCE_JSON_BYTES,
    },
    bootstrap::BootstrapChallenge,
    gcp_snp::key_release::KeyReleaseAuthorization,
    Signed,
};
use execution_proof_issuer::azure_snp::Config;
use execution_proof_verifier::{
    azure_snp::{appraise_preparation, replay},
    worker::TrustedWorker,
    VerificationError,
};
use serde::Deserialize;
use std::{
    error::Error,
    fs::File,
    io::{self, Read},
    path::Path,
    process::ExitCode,
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const CAPTURE_LIMIT: usize = 2 * MAX_EVIDENCE_JSON_BYTES + 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Permit {
    authorization: Signed<KeyReleaseAuthorization>,
}

fn read(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    File::open(path)?
        .take(limit as u64 + 1)
        .read_to_end(&mut data)?;
    if !(1..=limit).contains(&data.len()) {
        return Err("invalid audit input size".into());
    }
    Ok(data)
}

fn audit(mode: &str, config: &Config, case: &Path) -> Result<()> {
    let trust = &config.trust;
    let policy = trust
        .key_release
        .as_ref()
        .ok_or("encrypted trust required")?;
    let worker = TrustedWorker::open(&config.worker_path, &config.worker_sha384)?;
    let raw = read(&case.join("intent.json"), 16 << 10)?;
    let intent = trust.verify_intent(&raw)?;
    let challenge: Signed<BootstrapChallenge> =
        serde_json::from_slice(&read(&case.join("challenge.json"), 16 << 10)?)?;
    let Permit { authorization } =
        serde_json::from_slice(&read(&case.join("key-release.json"), 16 << 10)?)?;
    let at = authorization.statement.appraised_at;
    verify_authorization(
        &authorization,
        &trust.authority_public_key,
        policy,
        &intent,
        &challenge.statement,
        at,
    )?;
    let preparation: PreparationCapture =
        serde_json::from_slice(&read(&case.join("preparation.json"), CAPTURE_LIMIT)?)?;
    let expected = appraise_preparation(trust, &raw, &challenge, &preparation, at, &worker)?;
    if expected != authorization.statement {
        return Err(VerificationError::Invalid("azure_snp_preparation_permit").into());
    }
    if mode == "delivery" {
        let proof: Proof =
            serde_json::from_slice(&read(&case.join("key-delivery.json"), 16 << 10)?)?;
        if proof.authorization.statement != expected
            || proof.authorization.signature != authorization.signature
        {
            return Err(VerificationError::Invalid("azure_snp_delivery_permit").into());
        }
        let capture: BootstrapCapture =
            serde_json::from_slice(&read(&case.join("bootstrap.json"), CAPTURE_LIMIT)?)?;
        let receipt: Signed<BootstrapReceipt> =
            serde_json::from_slice(&read(&case.join("receipt.json"), 16 << 10)?)?;
        replay(trust, &raw, &challenge, &capture, &receipt, &worker)?;
        let binding = proof.verify(
            &trust.authority_public_key,
            policy,
            &intent,
            &challenge.statement,
            receipt.statement.appraised_at,
        )?;
        proof.verify_recorder(&binding, &capture, &receipt.statement.report_id)?;
    }
    let result = serde_json::json!({
        "verified_through": mode,
        "attempt_id": expected.attempt_id,
        "manifest_sha256": policy.manifest_sha256,
        "challenge_id": challenge.statement.challenge_id,
        "appraised_at": at,
    });
    serde_json::to_writer(io::stdout().lock(), &result)?;
    Ok(())
}

fn run() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [mode, config, directory] = args.as_slice() else {
        return Err("expected MODE TRUSTED_CONFIG EVIDENCE_DIRECTORY".into());
    };
    let mode = match mode.to_str() {
        Some(value @ ("authorization" | "delivery")) => value,
        _ => return Err("expected authorization or delivery".into()),
    };
    let config = serde_json::from_slice(&read(Path::new(config), 512 << 10)?)?;
    audit(mode, &config, Path::new(directory))
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // Input parsers can quote evidence. Only return a bounded category.
            let invalid = matches!(
                error.downcast_ref::<VerificationError>(),
                Some(VerificationError::Invalid(_))
            ) || error.is::<execution_proof_contract::Error>();
            if invalid {
                eprintln!("Azure release evidence rejected");
                ExitCode::from(1)
            } else {
                eprintln!("Azure release audit incomplete");
                ExitCode::from(2)
            }
        }
    }
}
