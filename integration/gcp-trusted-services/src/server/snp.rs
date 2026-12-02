use super::{certificates, operator_file, tls_with_key, Deadline, FilePin};
use crate::gcp_snp_key_release;
use actix_web::{web, App, HttpServer};
use anyhow::{anyhow, ensure, Result};
use execution_proof_contract::gcp_snp::key_release::{KeyReleasePolicy, KeyReleaseProfile};
use openssl::ssl::SslAcceptorBuilder;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde::Deserialize;
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    version: u16,
    purpose: String,
    listen: SocketAddr,
    server_name: String,
    authority_key: [u8; 32],
    authority: String,
    tenant: String,
    policy: KeyReleasePolicy,
    kbs_proof_key_path: PathBuf,
    tls_certificate: FilePin,
    tls_private_key_path: PathBuf,
    lifetime_seconds: u64,
}

pub struct Inputs {
    config: Config,
    profile: KeyReleaseProfile,
    signer: Ed25519KeyPair,
    tls: SslAcceptorBuilder,
}

pub fn load(path: &Path) -> Result<Inputs> {
    let c: Config = serde_json::from_slice(&operator_file(path, 64 << 10, false)?)?;
    let profile = match c.purpose.as_str() {
        "qlad.execution-proof.gcp-snp-key-service.v1" => KeyReleaseProfile::Gcp,
        "qlad.execution-proof.azure-snp-key-service.v1" => KeyReleaseProfile::Azure,
        _ => return Err(anyhow!("SNP key service profile rejected")),
    };
    ensure!(
        c.version == 1
            && c.listen.is_ipv4()
            && !c.listen.ip().is_unspecified()
            && !c.listen.ip().is_multicast()
            && c.listen.port() != 0
            && (1..=14400).contains(&c.lifetime_seconds),
        "SNP key service configuration rejected"
    );
    c.policy.validate()?;
    let key = operator_file(&c.kbs_proof_key_path, 16 << 10, true)?;
    let signer = Ed25519KeyPair::from_pkcs8(&key).map_err(|_| anyhow!("KBS proof key rejected"))?;
    ensure!(
        signer.public_key().as_ref() == c.policy.kbs_proof_public_key,
        "KBS proof key mismatch"
    );
    let tls = tls_with_key(
        &c.tls_private_key_path,
        certificates(&c.tls_certificate, &c.server_name)?,
    )?;
    Ok(Inputs {
        config: c,
        profile,
        signer,
        tls,
    })
}

pub async fn serve(inputs: Inputs, secret: Zeroizing<Vec<u8>>) -> Result<()> {
    let c = inputs.config;
    let _deadline = Deadline::new(c.lifetime_seconds);
    let profile = inputs.profile;
    let service = web::Data::new(gcp_snp_key_release::KeyService::new_for(
        profile,
        gcp_snp_key_release::Config {
            authority_key: c.authority_key,
            authority: c.authority,
            tenant: c.tenant,
            policy: c.policy,
        },
        inputs.signer,
        secret,
    )?);
    HttpServer::new(move || {
        App::new()
            .app_data(service.clone())
            .configure(match profile {
                KeyReleaseProfile::Gcp => gcp_snp_key_release::configure,
                KeyReleaseProfile::Azure => gcp_snp_key_release::configure_azure,
            })
    })
    .workers(1)
    .backlog(16)
    .max_connections(16)
    .client_request_timeout(Duration::from_secs(10))
    .client_disconnect_timeout(Duration::from_secs(5))
    .keep_alive(Duration::from_secs(5))
    .shutdown_timeout(5)
    .bind_openssl(c.listen, inputs.tls)?
    .run()
    .await?;
    Ok(())
}
