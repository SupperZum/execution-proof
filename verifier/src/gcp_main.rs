mod cli_output;
use execution_proof_contract::gcp_execution_quote::GcpQuoteChallenge;
use execution_proof_verifier::{
    gcp_graph::{verify_gcp_graph, verify_gcp_with_workers},
    gcp_schema::{GcpEvidencePackV2, GcpTrustConfigV2},
    schema::{MAX_PACK_BYTES, MAX_TRUST_BYTES},
    worker::TrustedWorker,
    VerificationError,
};
use std::{
    collections::BTreeMap, fs::OpenOptions, io::Read, os::unix::fs::OpenOptionsExt, path::Path,
};

extern "C" fn resource_limit(_: libc::c_int) {
    // Only async-signal-safe operations run here; no allocation or locks.
    const RESULT: &[u8] = b"{\"version\":2,\"status\":\"unproven\",\"reason\":\"verifier_resource_limit\",\"claim\":\"exec_committed\",\"event_id\":null,\"record_sha384\":null,\"identity_scope\":\"authorized_workload_attempt\",\"time_semantics\":\"current_collateral_evaluation_of_historical_authorization\",\"evaluation_time_unix_seconds\":null}\n";
    cli_output::watchdog(RESULT);
}

fn read(path: &Path, limit: usize) -> Result<Vec<u8>, VerificationError> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| VerificationError::MissingEvidence("input_unavailable"))?;
    let metadata = file
        .metadata()
        .map_err(|_| VerificationError::MissingEvidence("input_metadata"))?;
    if !metadata.is_file() {
        return Err(VerificationError::Invalid("input_not_regular_file"));
    }
    if metadata.len() > limit as u64 {
        return Err(VerificationError::ResourceLimit("input_bytes"));
    }
    let mut bytes = Vec::new();
    file.take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| VerificationError::MissingEvidence("input_read"))?;
    if bytes.len() > limit {
        return Err(VerificationError::ResourceLimit("input_bytes"));
    }
    Ok(bytes)
}

fn run() -> Result<execution_proof_verifier::VerificationVerdict, VerificationError> {
    let arguments: Vec<_> = std::env::args_os().skip(1).collect();
    if arguments.len() != 14 && !(cfg!(feature = "gcp-journal") && arguments.len() == 16) {
        return Err(VerificationError::Invalid(
            "expected_gcp_pack_trust_challenge_and_two_pinned_workers",
        ));
    }
    let mut options = BTreeMap::new();
    for pair in arguments.as_chunks::<2>().0 {
        let key = pair[0]
            .to_str()
            .ok_or(VerificationError::Invalid("argument_encoding"))?;
        if ![
            "--pack",
            "--trust",
            "--challenge",
            "--tdx-worker",
            "--tdx-worker-sha384",
            "--gcp-bootstrap-worker",
            "--gcp-bootstrap-worker-sha384",
            #[cfg(feature = "gcp-journal")]
            "--journal-bucket",
        ]
        .contains(&key)
            || options.insert(key, &pair[1]).is_some()
        {
            return Err(VerificationError::Invalid("unknown_or_duplicate_argument"));
        }
    }
    let get = |key| {
        options
            .get(key)
            .copied()
            .ok_or(VerificationError::Invalid("missing_argument"))
    };
    let pack = GcpEvidencePackV2::decode(&read(Path::new(get("--pack")?), MAX_PACK_BYTES)?)?;
    let trust = GcpTrustConfigV2::decode(&read(Path::new(get("--trust")?), MAX_TRUST_BYTES)?)?;
    let challenge = GcpQuoteChallenge::decode(&read(Path::new(get("--challenge")?), 16 << 10)?)
        .map_err(|_| VerificationError::Invalid("challenge_rejected"))?;
    let graph = verify_gcp_graph(pack, &trust, &challenge)?;
    let worker_hash = get("--tdx-worker-sha384")?
        .to_str()
        .ok_or(VerificationError::Invalid("worker_hash_encoding"))?;
    let worker = TrustedWorker::open(Path::new(get("--tdx-worker")?), worker_hash)
        .map_err(|_| VerificationError::BackendUnavailable("worker_pin_rejected"))?
        .with_process_budget();
    let bootstrap_hash = get("--gcp-bootstrap-worker-sha384")?
        .to_str()
        .ok_or(VerificationError::Invalid("bootstrap_worker_hash_encoding"))?;
    let bootstrap = TrustedWorker::open(Path::new(get("--gcp-bootstrap-worker")?), bootstrap_hash)
        .map_err(|_| VerificationError::BackendUnavailable("bootstrap_worker_pin_rejected"))?
        .with_process_budget();
    let verdict = verify_gcp_with_workers(graph, &bootstrap, &worker)?;
    #[cfg(feature = "gcp-journal")]
    if let Some(bucket) = options.get("--journal-bucket") {
        use execution_proof_gcp_journal::PublicationJournal;
        let (event, digest) = verdict
            .event_binding()
            .ok_or(VerificationError::Invalid("verified_event_binding"))?;
        let bucket = bucket
            .to_str()
            .ok_or(VerificationError::Invalid("argument_encoding"))?;
        let journal = execution_proof_gcp_journal::Journal::connect(bucket)
            .map_err(|_| VerificationError::BackendUnavailable("event_journal_unavailable"))?;
        let entry = journal
            .publish(
                "event",
                event.as_bytes(),
                digest.as_bytes(),
                digest.as_bytes(),
                None,
            )
            .map_err(|error| match error {
                execution_proof_gcp_journal::Error::Unavailable => {
                    VerificationError::BackendUnavailable("event_journal_unavailable")
                }
                execution_proof_gcp_journal::Error::Conflict => {
                    VerificationError::Invalid("event_journal_conflict")
                }
            })?;
        if entry.payload != digest.as_bytes() {
            return Err(VerificationError::Invalid("event_journal_conflict"));
        }
        eprintln!(
            "event_journal_publication={}",
            if entry.first { "first" } else { "existing" }
        );
    }
    Ok(verdict)
}

extern "C" fn snp_resource_limit(_: libc::c_int) {
    cli_output::watchdog(b"{\"status\":\"unproven\",\"reason\":\"snp_resource_limit\"}\n");
}

fn snp_hardware(
    args: &[std::ffi::OsString],
) -> Result<execution_proof_verifier::gcp_snp::HardwareReplay, VerificationError> {
    use execution_proof_contract::gcp_snp::session::{HardwarePack, Trust};
    let (files, evaluation_time) = match args {
        [files @ .., flag, value] if flag == "--at-unix" => (
            files,
            Some(
                value
                    .to_str()
                    .and_then(|v| v.parse::<u64>().ok())
                    .ok_or(VerificationError::Invalid("snp_evaluation_time"))?,
            ),
        ),
        files => (files, None),
    };
    let [pack, trust, expected_intent, worker, digest] = files else {
        return Err(VerificationError::Invalid(
            "expected_snp_pack_trust_intent_worker_digest",
        ));
    };
    cli_output::limits(snp_resource_limit)?;
    let pack: HardwarePack = serde_json::from_slice(&read(Path::new(pack), 8 << 20)?)
        .map_err(|_| VerificationError::Invalid("snp_pack"))?;
    let trust: Trust = serde_json::from_slice(&read(Path::new(trust), 1 << 20)?)
        .map_err(|_| VerificationError::Invalid("snp_trust"))?;
    let worker = TrustedWorker::open(
        Path::new(worker),
        digest
            .to_str()
            .ok_or(VerificationError::Invalid("snp_worker_pin"))?,
    )
    .map_err(|_| VerificationError::BackendUnavailable("snp_worker_unavailable"))?
    .with_process_budget();
    let at = match evaluation_time {
        Some(t) => t,
        None => std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| VerificationError::BackendUnavailable("clock_unavailable"))?
            .as_secs(),
    };
    execution_proof_verifier::gcp_snp::replay(
        &pack,
        &trust,
        expected_intent
            .to_str()
            .ok_or(VerificationError::Invalid("snp_expected_intent"))?,
        at,
        &worker,
    )
}

fn main() {
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("snp-hardware")) {
        match snp_hardware(&std::env::args_os().skip(2).collect::<Vec<_>>()) {
            Ok(facts) => cli_output::finish_json(&facts, 0),
            Err(e) => {
                let invalid = matches!(e, VerificationError::Invalid(_));
                cli_output::finish_json(
                    &serde_json::json!({
                        "status":if invalid{"invalid"}else{"unproven"},"reason":e.to_string()
                    }),
                    if invalid { 1 } else { 2 },
                )
            }
        }
    }
    let verdict = match cli_output::limits(resource_limit).and_then(|_| run()) {
        Ok(value) => value,
        Err(error) => error.gcp_verdict(),
    };
    cli_output::finish(verdict)
}
