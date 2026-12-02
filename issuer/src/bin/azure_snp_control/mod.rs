// SPDX-License-Identifier: Apache-2.0

use super::{read, Config, Result};
use execution_proof_contract::azure_snp::{
    control_report_data, VmIdentity, CONTROL_TLS_EXPORTER, MAX_EVIDENCE_JSON_BYTES,
};
use execution_proof_verifier::{azure_snp::appraise_control_peer, worker::TrustedWorker};
use ring::rand::{SecureRandom, SystemRandom};
use serde::Deserialize;
use std::{
    ffi::OsStr,
    io::{self, Write},
    net::{Ipv4Addr, SocketAddrV4},
    path::PathBuf,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, UnixStream},
    time::{timeout, Instant},
};
use tokio_rustls::{
    rustls::{
        crypto::ring::default_provider,
        pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer},
        version::TLS13,
        ServerConfig,
    },
    server::TlsStream,
    TlsAcceptor,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bridge {
    listen: SocketAddrV4,
    peer: Ipv4Addr,
    tls_certificate_der: PathBuf,
    tls_key_pkcs8_der: PathBuf,
    controller_socket: Option<PathBuf>,
    controller_uid: Option<u32>,
}

#[derive(Deserialize)]
struct ArmReadback {
    vm: VmIdentity,
    readback_unix: u64,
}

async fn request_evidence<T: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut TlsStream<T>,
    diagnostics: bool,
) -> Result<([u8; 32], [u8; 32], String)> {
    let exporter =
        stream
            .get_ref()
            .1
            .export_keying_material([0; 32], CONTROL_TLS_EXPORTER, None)?;
    let mut nonce = [0u8; 32];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| "control entropy unavailable")?;
    mark(diagnostics, "challenge_sending");
    stream.write_all(&nonce).await?;
    stream.flush().await?;
    mark(diagnostics, "challenge_sent");
    let size = stream.read_u32().await? as usize;
    if !(1..=MAX_EVIDENCE_JSON_BYTES).contains(&size) {
        return Err("Azure bootstrap evidence size".into());
    }
    mark(diagnostics, "evidence_length_received");
    let mut evidence = vec![0; size];
    stream.read_exact(&mut evidence).await?;
    Ok((nonce, exporter, String::from_utf8(evidence)?))
}

fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

fn check_readback(readback: &ArmReadback, expected: &VmIdentity) -> Result<()> {
    let age = now()?.checked_sub(readback.readback_unix);
    if &readback.vm != expected || !matches!(age, Some(0..=120)) {
        return Err("ARM readback is stale or differs from the enrolled VM".into());
    }
    Ok(())
}

pub(super) fn serve(config: Config, bridge: &OsStr, arm_readback: &OsStr) -> Result<()> {
    run(Some(config), bridge, arm_readback)
}

pub(super) fn collect_reference(bridge: &OsStr, arm_readback: &OsStr) -> Result<()> {
    run(None, bridge, arm_readback)
}

fn mark(enabled: bool, phase: &str) {
    if enabled {
        let _ = writeln!(io::stderr().lock(), "AZURE_SNP_CONTROL_STAGE {phase}");
    }
}

fn run(config: Option<Config>, bridge: &OsStr, arm_readback: &OsStr) -> Result<()> {
    let diagnostics = config.is_some();
    mark(diagnostics, "setup");
    let bridge: Bridge = serde_json::from_slice(&read(bridge, 8 << 10)?)?;
    let readback: ArmReadback = serde_json::from_slice(&read(arm_readback, 8 << 10)?)?;
    readback.vm.validate()?;
    let expected = config
        .as_ref()
        .map_or(&readback.vm, |c| &c.trust.hardware.vm)
        .clone();
    check_readback(&readback, &expected)?;
    if bridge.listen.port() != 15151
        || !bridge.listen.ip().is_private()
        || !bridge.peer.is_private()
        || bridge.listen.ip() == &bridge.peer
    {
        return Err("Azure private control bridge configuration rejected".into());
    }
    let recipient = match (
        config.as_ref(),
        bridge.controller_socket,
        bridge.controller_uid,
    ) {
        (Some(_), Some(path), Some(uid)) if path.is_absolute() && uid > 0 => Some((path, uid)),
        (None, None, None) => None,
        _ => return Err("unexpected Azure bridge recipient configuration".into()),
    };
    let certificate = read(bridge.tls_certificate_der.as_os_str(), 16 << 10)?;
    let key = read(bridge.tls_key_pkcs8_der.as_os_str(), 16 << 10)?;
    let mut tls = ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(&[&TLS13])?
        .with_no_client_auth()
        .with_single_cert(
            vec![certificate.into()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)),
        )?;
    tls.send_tls13_tickets = 0;
    let worker = config
        .as_ref()
        .map(|value| TrustedWorker::open(&value.worker_path, &value.worker_sha384))
        .transpose()?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let deadline = Instant::now() + Duration::from_secs(300);
        tokio::time::timeout_at(deadline, async {
            let listener = TcpListener::bind(bridge.listen).await?;
            if recipient.is_some() {
                writeln!(io::stderr().lock(), "AZURE_SNP_CONTROL_LISTENING")?;
            }
            let socket = loop {
                let (socket, address) = listener.accept().await?;
                if address.ip() == bridge.peer {
                    break socket;
                }
            };
            drop(listener);
            mark(diagnostics, "peer_connected");
            let mut tls = timeout(
                Duration::from_secs(10),
                TlsAcceptor::from(Arc::new(tls)).accept(socket),
            )
            .await??;
            mark(diagnostics, "tls_established");
            let before: ArmReadback = serde_json::from_slice(&read(arm_readback, 8 << 10)?)?;
            check_readback(&before, &expected)?;
            mark(diagnostics, "arm_before_evidence");
            let (nonce, exporter, evidence) = timeout(
                Duration::from_secs(45),
                request_evidence(&mut tls, diagnostics),
            )
            .await??;
            mark(diagnostics, "guest_evidence_received");
            let appraisal_at = now()?;
            let after: ArmReadback = serde_json::from_slice(&read(arm_readback, 8 << 10)?)?;
            check_readback(&after, &expected)?;
            if after.readback_unix < before.readback_unix {
                return Err("ARM readback moved backward".into());
            }
            mark(diagnostics, "arm_after_evidence");
            let (Some(config), Some(worker), Some((controller_socket, controller_uid))) =
                (config, worker, recipient)
            else {
                let data = control_report_data(&nonce, &exporter)?;
                let report_data_hex: String =
                    data.iter().map(|byte| format!("{byte:02x}")).collect();
                serde_json::to_writer(
                    io::stdout().lock(),
                    &serde_json::json!({
                        "purpose": "qlad.execution-proof.azure-snp-public-boot-candidate.v1",
                        "status": "unappraised",
                        "arm_vm": readback.vm,
                        "appraised_at": appraisal_at,
                        "report_data_hex": report_data_hex,
                        "evidence_json": evidence,
                    }),
                )?;
                return Ok(());
            };
            tokio::task::spawn_blocking(move || {
                appraise_control_peer(
                    &config.trust,
                    &nonce,
                    &exporter,
                    &evidence,
                    appraisal_at,
                    &worker,
                )
            })
            .await??;
            mark(diagnostics, "attestation_accepted");
            let mut controller = UnixStream::connect(controller_socket).await?;
            if controller.peer_cred()?.uid() != controller_uid {
                return Err("unexpected local controller identity".into());
            }
            mark(diagnostics, "handoff");
            tokio::io::copy_bidirectional(&mut tls, &mut controller).await?;
            Ok(())
        })
        .await?
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use execution_proof_contract::azure_snp::control_report_data;
    use std::process::{Command, Stdio};
    use tokio_rustls::{
        rustls::{pki_types::ServerName, ClientConfig, RootCertStore},
        TlsConnector,
    };

    #[test]
    fn tls13_control_binds_a_fresh_session_and_rejects_empty_evidence() {
        let directory = tempfile::tempdir().unwrap();
        let status = Command::new("openssl")
            .current_dir(directory.path())
            .args([
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-noenc",
                "-subj",
                "/CN=onb17-control",
                "-addext",
                "subjectAltName=DNS:onb17-control",
                "-addext",
                "basicConstraints=critical,CA:FALSE",
                "-outform",
                "DER",
                "-out",
                "server.der",
                "-keyout",
                "key.pem",
            ])
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());
        let key = Command::new("openssl")
            .current_dir(directory.path())
            .args([
                "pkcs8", "-topk8", "-nocrypt", "-in", "key.pem", "-outform", "DER",
            ])
            .output()
            .unwrap();
        assert!(key.status.success());
        let certificate = std::fs::read(directory.path().join("server.der")).unwrap();
        let tls = ServerConfig::builder_with_provider(Arc::new(default_provider()))
            .with_protocol_versions(&[&TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.clone().into()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.stdout)),
            )
            .unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(certificate.into()).unwrap();
        let client = ClientConfig::builder_with_provider(Arc::new(default_provider()))
            .with_protocol_versions(&[&TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let acceptor = TlsAcceptor::from(Arc::new(tls));
        let connector = TlsConnector::from(Arc::new(client));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            timeout(Duration::from_secs(10), async {
                let mut reports = Vec::new();
                for wire in [b"{}".as_slice(), b"{}".as_slice(), b"".as_slice()] {
                    let (server, client) = tokio::io::duplex(4096);
                    let acceptor = acceptor.clone();
                    let task = tokio::spawn(async move {
                        let mut tls = acceptor.accept(server).await.unwrap();
                        request_evidence(&mut tls, false)
                            .await
                            .map_err(|error| error.to_string())
                    });
                    let name = ServerName::try_from("onb17-control").unwrap();
                    let mut client = connector.connect(name, client).await.unwrap();
                    let mut nonce = [0; 32];
                    client.read_exact(&mut nonce).await.unwrap();
                    let exporter = client
                        .get_ref()
                        .1
                        .export_keying_material([0; 32], CONTROL_TLS_EXPORTER, None)
                        .unwrap();
                    client.write_u32(wire.len() as u32).await.unwrap();
                    client.write_all(wire).await.unwrap();
                    client.flush().await.unwrap();
                    let response = task.await.unwrap();
                    if wire.is_empty() {
                        assert_eq!(response.unwrap_err(), "Azure bootstrap evidence size");
                    } else {
                        let (served_nonce, served_exporter, received) = response.unwrap();
                        assert_eq!(received.as_bytes(), wire);
                        assert_eq!(served_nonce, nonce);
                        assert_eq!(served_exporter, exporter);
                        reports.push(control_report_data(&nonce, &exporter).unwrap());
                    }
                }
                assert_ne!(reports[0], reports[1]);
            })
            .await
            .unwrap();
        });
    }
}
