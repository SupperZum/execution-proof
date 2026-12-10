//! SNP operations on the bounded operator transport.
use super::{
    read_operator_file, read_request, PublicError, Response, ResponseBody, IO_TIMEOUT,
    MAX_CONTROL_BYTES,
};
use crate::{
    gcp_snp::{Config, HardwareAuthority},
    SystemClock,
};
use execution_proof_contract::{
    bootstrap::TenantIntent,
    gcp_snp::{
        key_release::KeyReleaseDelivery,
        session::{BootstrapCapture, ExecutionCapture},
    },
    Signed,
};
use ring::signature::Ed25519KeyPair;
use serde::Deserialize;
use std::{ffi::OsString, path::Path};
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum Operation {
    AdmitPod {
        challenge_id: String,
        container_id: String,
        guest_nonce: String,
        delivery: Signed<KeyReleaseDelivery>,
    },
    AppraiseExecution {
        challenge_id: String,
        capture: Box<ExecutionCapture>,
    },
    Begin {
        signed_intent: Box<Signed<TenantIntent>>,
    },
    AcceptBootstrap {
        challenge_id: String,
        capture: Box<BootstrapCapture>,
        #[serde(default)]
        delivery: Option<Signed<KeyReleaseDelivery>>,
    },
    AuthorizeKeyRelease {
        challenge_id: String,
        capture: Box<BootstrapCapture>,
    },
}
pub(super) fn run(initialize: bool, args: &[OsString]) -> Result<Response, PublicError> {
    let [config_path, signer_path, store_path] = args else {
        return Err(PublicError::Arguments);
    };
    let config: Config =
        serde_json::from_slice(&read_operator_file(Path::new(config_path), 1 << 20, false)?)
            .map_err(|_| PublicError::OperatorConfiguration)?;
    let secret = Zeroizing::new(read_operator_file(
        Path::new(signer_path),
        MAX_CONTROL_BYTES,
        true,
    )?);
    let signer = Ed25519KeyPair::from_pkcs8(&secret).map_err(|_| PublicError::OperatorKey)?;
    let issuer = HardwareAuthority::open(
        Path::new(store_path),
        initialize,
        config,
        signer,
        &SystemClock,
    )?;
    if initialize {
        return Ok(Response::new(ResponseBody::Initialized));
    }
    let op: Operation = serde_json::from_slice(&read_request(libc::STDIN_FILENO, IO_TIMEOUT)?)
        .map_err(|_| PublicError::RequestMalformed)?;
    let result = match op {
        Operation::AdmitPod {
            challenge_id,
            container_id,
            guest_nonce,
            delivery,
        } => ResponseBody::SnpPodAdmitted {
            authorization: issuer.admit_pod(
                &challenge_id,
                &container_id,
                &guest_nonce,
                &delivery,
            )?,
        },
        Operation::Begin { signed_intent } => ResponseBody::SnpChallenge {
            challenge: issuer.begin(
                &serde_json::to_vec(&signed_intent).map_err(|_| PublicError::RequestMalformed)?,
            )?,
        },
        Operation::AcceptBootstrap {
            challenge_id,
            capture,
            delivery,
        } => ResponseBody::SnpBootstrapAccepted {
            receipt: issuer.accept_bootstrap(&challenge_id, &capture, delivery.as_ref())?,
        },
        Operation::AuthorizeKeyRelease {
            challenge_id,
            capture,
        } => ResponseBody::SnpKeyReleaseAuthorized {
            authorization: issuer.authorize_key_release(&challenge_id, &capture)?,
        },
        Operation::AppraiseExecution {
            challenge_id,
            capture,
        } => ResponseBody::SnpExecution {
            appraisal: issuer.execution(&challenge_id, &capture)?,
        },
    };
    Ok(Response::new(result))
}
