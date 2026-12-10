// SPDX-License-Identifier: Apache-2.0

use execution_proof_contract::{
    azure_snp::{
        BootstrapCapture, BootstrapReceipt, HardwarePack, MAX_EVIDENCE_JSON_BYTES, PROFILE,
    },
    bootstrap::{BootstrapChallenge, TenantIntent},
    Signed,
};
use execution_proof_issuer::{
    azure_snp::{Authority, Config, RegistrationError},
    SystemClock,
};
use execution_proof_verifier::{
    azure_snp::{replay, replay_execution, ExecutionExpectations, ExecutionReplay},
    worker::TrustedWorker,
    VerificationError,
};
use ring::signature::Ed25519KeyPair;
use std::{
    error::Error,
    ffi::OsStr,
    fs::File,
    io::{self, Read},
    path::Path,
    process::ExitCode,
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

#[path = "azure_snp_control/mod.rs"]
mod azure_snp_control;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ExpectedExecution {
    appraisal_at: u64,
    container_id: String,
    grant_sha384: String,
    admission_context_sha384: String,
}

fn read(path: &OsStr, limit: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take((limit + 1) as u64)
        .read_to_end(&mut bytes)?;
    if !(1..=limit).contains(&bytes.len()) {
        return Err("input file size".into());
    }
    Ok(bytes)
}

fn capture(path: &OsStr) -> Result<BootstrapCapture> {
    Ok(serde_json::from_slice(&read(
        path,
        2 * MAX_EVIDENCE_JSON_BYTES + 1024,
    )?)?)
}

fn run() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [operation, config, arguments @ ..] = args.as_slice() else {
        return Err("expected operation and trusted config".into());
    };
    if let (Some("collect-control-reference"), [arm_readback]) = (operation.to_str(), arguments) {
        return azure_snp_control::collect_reference(config, arm_readback);
    }
    let config: Config = serde_json::from_slice(&read(config, 512 * 1024)?)?;
    let clock = SystemClock;
    match (operation.to_str(), arguments) {
        (Some("init"), [store, key]) => {
            Authority::open(Path::new(store), true, config, signer(key)?, &clock)?;
        }
        (Some("begin"), [store, key, intent]) => {
            let authority = Authority::open(Path::new(store), false, config, signer(key)?, &clock)?;
            let challenge = authority.begin(&read(intent, 16 * 1024)?)?;
            serde_json::to_writer(io::stdout().lock(), &challenge)?;
        }
        (Some("accept"), [store, key, challenge_id, candidate]) => {
            let challenge_id = challenge_id.to_str().ok_or("invalid challenge ID")?;
            let authority = Authority::open(Path::new(store), false, config, signer(key)?, &clock)?;
            let receipt = authority.accept(challenge_id, &capture(candidate)?)?;
            serde_json::to_writer(io::stdout().lock(), &receipt)?;
        }
        (Some("control-bridge"), [bridge, arm_readback]) => {
            azure_snp_control::serve(config, bridge, arm_readback)?;
        }
        (Some("replay"), [intent, challenge, candidate, receipt]) => {
            let worker = TrustedWorker::open(&config.worker_path, &config.worker_sha384)?;
            let challenge: Signed<BootstrapChallenge> = serde_json::from_slice(&read(challenge, 16 * 1024)?)?;
            let receipt: Signed<BootstrapReceipt> = serde_json::from_slice(&read(receipt, 16 * 1024)?)?;
            replay(&config.trust, &read(intent, 16 * 1024)?, &challenge, &capture(candidate)?, &receipt, &worker)?;
            serde_json::to_writer(io::stdout().lock(), &receipt.statement)?;
        }
        (Some("replay-execution"), [intent, expected, pack]) => {
            let worker = TrustedWorker::open(&config.worker_path, &config.worker_sha384)?;
            let signed_intent = read(intent, 16 << 10)?;
            let independent: Signed<TenantIntent> = serde_json::from_slice(&signed_intent)?;
            let scope: ExpectedExecution = serde_json::from_slice(&read(expected, 4096)?)?;
            let pack: HardwarePack = serde_json::from_slice(&read(pack, 8 << 20)?)?;
            if pack.profile != PROFILE
                || pack.signed_intent.signature != independent.signature
                || pack.signed_intent.statement != independent.statement
            {
                return Err(VerificationError::Invalid("azure_snp_pack_scope").into());
            }
            replay_execution(
                &config.trust,
                &ExecutionReplay {
                    signed_intent: &signed_intent,
                    challenge: &pack.challenge,
                    bootstrap: &pack.bootstrap,
                    receipt: &pack.receipt,
                    execution: &pack.execution,
                },
                &ExecutionExpectations {
                    appraisal_at: scope.appraisal_at,
                    container_id: &scope.container_id,
                    grant_sha384: &scope.grant_sha384,
                    admission_context_sha384: &scope.admission_context_sha384,
                },
                &worker,
            )?;
            serde_json::to_writer(io::stdout().lock(), &pack.execution.record)?;
        }
        _ => return Err(
            "usage: azure-snp-authority init CONFIG STORE KEY | begin CONFIG STORE KEY INTENT | accept CONFIG STORE KEY CHALLENGE_ID CAPTURE | replay CONFIG INTENT CHALLENGE CAPTURE RECEIPT | replay-execution CONFIG INTENT EXPECTATIONS PACK | control-bridge CONFIG BRIDGE ARM_READBACK | collect-control-reference BRIDGE ARM_READBACK".into()
        ),
    }
    Ok(())
}

fn signer(path: &OsStr) -> Result<Ed25519KeyPair> {
    let bytes = zeroize::Zeroizing::new(read(path, 1024)?);
    // OpenSSL encodes Ed25519 keys without a public-key field. Authority::open
    // checks the derived public key against the enrolled trust root.
    Ed25519KeyPair::from_pkcs8_maybe_unchecked(&bytes).map_err(|_| "invalid signing key".into())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            if matches!(
                error.downcast_ref::<RegistrationError>(),
                Some(RegistrationError::Appraisal(VerificationError::Invalid(_)))
            ) || matches!(
                error.downcast_ref::<VerificationError>(),
                Some(VerificationError::Invalid(_))
            ) {
                ExitCode::from(1)
            } else {
                ExitCode::from(2)
            }
        }
    }
}
