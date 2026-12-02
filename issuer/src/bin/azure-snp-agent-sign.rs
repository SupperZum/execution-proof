// SPDX-License-Identifier: Apache-2.0
use execution_proof_contract::{bootstrap::TenantIntent, Signed};
use execution_proof_issuer::azure_snp::signing::{Agent, MAX_MESSAGE};
use std::{
    error::Error,
    fs::{File, OpenOptions},
    io::{Read, Write},
    path::Path,
};

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.as_slice() {
        [op, descriptor] if op == "collector" => {
            let mut bytes = Vec::new();
            std::io::stdin()
                .take(MAX_MESSAGE as u64 + 1)
                .read_to_end(&mut bytes)?;
            if !bytes.starts_with(b"execution-proof.collector.receipt.v1\0") {
                return Err("invalid collector signature domain".into());
            }
            let sig = Agent::load(Path::new(descriptor))?.sign(&bytes)?;
            std::io::stdout().write_all(&sig)?;
        }
        [op, descriptor, input, output] if op == "tenant-intent" => {
            let mut raw = Vec::new();
            File::open(input)?.take(16385).read_to_end(&mut raw)?;
            if raw.len() > 16384 {
                return Err("oversized tenant intent".into());
            }
            let intent: TenantIntent = serde_json::from_slice(&raw)?;
            if intent.version != 2
                || intent.purpose != "qlad.execution-proof.tenant-intent.v2"
                || intent.container_role != "application-init"
            {
                return Err("invalid tenant intent".into());
            }
            let bytes = intent.signing_bytes()?;
            let sig = Agent::load(Path::new(descriptor))?.sign(&bytes)?;
            let signed = Signed {
                statement: intent,
                signature: sig.iter().map(|v| format!("{v:02x}")).collect(),
            };
            let file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(output)?;
            serde_json::to_writer(file, &signed)?;
        }
        _ => {
            return Err(
                "expected collector DESCRIPTOR or tenant-intent DESCRIPTOR INPUT OUTPUT".into(),
            )
        }
    }
    Ok(())
}
