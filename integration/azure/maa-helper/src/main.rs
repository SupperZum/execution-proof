// SPDX-License-Identifier: Apache-2.0
//! Requests AzureGuest attestation from the measured SNP guest.

use azure_guest_attestation_sdk::{
    guest_attest::{base64_url_encode, AttestationProvider, MaaProvider},
    report::CvmReportType,
    AttestOptions, AttestationClient,
};
use std::{
    env,
    io::{self, Write},
    process::ExitCode,
};

fn endpoint_is_valid(endpoint: &str) -> bool {
    endpoint
        .strip_prefix("https://")
        .and_then(|name| name.strip_suffix(".attest.azure.net"))
        .is_some_and(|name| {
            name.split('.').all(|label| {
                !label.is_empty()
                    && label
                        .bytes()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
            })
        })
}

fn challenge_is_valid(challenge: &str) -> bool {
    challenge.len() == 96
        && challenge
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn hcl_matches_challenge(runtime_data: &[u8], challenge: &str) -> bool {
    let Ok(runtime) = serde_json::from_slice::<serde_json::Value>(runtime_data) else {
        return false;
    };
    runtime["user-data"].as_str().is_some_and(|data| {
        data.get(..96)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(challenge))
            && (data.len() == 96
                || (data.len() == 128 && data.as_bytes()[96..].iter().all(|&b| b == b'0')))
    })
}

fn jwt_is_valid(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 64 << 10
        && token.split('.').count() == 3
        && token.split('.').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        })
}

fn checkpoint(phase: &str) {
    let _ = writeln!(io::stderr().lock(), "{phase}");
}

fn maa_http_status(error: &str) -> Option<u16> {
    error
        .strip_prefix("MAA status ")?
        .split_ascii_whitespace()
        .next()?
        .parse::<u16>()
        .ok()
        .filter(|status| (400..=599).contains(status))
}

fn maa_error_code(error: &str) -> Option<&'static str> {
    const CODES: &[&str] = &[
        "PolicyEvaluationError",
        "InvalidOperation",
        "InvalidParameter",
        "MissingKey",
        "InvalidAttestationEvidence",
        "BadRequest",
        "Unauthorized",
        "Forbidden",
        "ServiceUnavailable",
    ];
    maa_http_status(error)?;
    let (_, body) = error.split_once(" body: ")?;
    if body.len() > 64 << 10 {
        return None;
    }
    let response = serde_json::from_str::<serde_json::Value>(body).ok()?;
    [
        &response["error"]["innererror"]["code"],
        &response["error"]["code"],
        &response["code"],
    ]
    .into_iter()
    .find_map(|field| {
        let code = field.as_str()?;
        CODES.iter().copied().find(|&known| known == code)
    })
}

fn acquire(endpoint: &str, challenge: &str) -> Result<String, u8> {
    // This helper owns the TPM session and the SDK's blocking I/O. Bound its
    // lifetime below the preparation transport deadline.
    unsafe { libc::alarm(32) };
    checkpoint("SDK_STARTED");
    let client = AttestationClient::new().map_err(|_| 3u8)?;
    // None reads the HCL report already minted by the attester, without
    // writing the user-data NV index. An SNP error cannot downgrade to TVM.
    checkpoint("ISOLATION_INFO");
    let cvm = client.get_cvm_evidence(None).map_err(|_| 4u8)?;
    if cvm.report_type != CvmReportType::SnpVmReport
        || !hcl_matches_challenge(&cvm.runtime_data, challenge)
    {
        return Err(4);
    }
    checkpoint("TPM_INFO");
    let device = client.get_device_evidence(None).map_err(|_| 5u8)?;
    let options = AttestOptions {
        client_payload: Some(serde_json::json!({"nonce": challenge}).to_string()),
        pcr_selection: None,
    };
    let report = client
        .create_attestation_report(&device, Some(&cvm), None, Some(&options))
        .map_err(|_| 6u8)?;
    checkpoint("HTTP_REQUEST");
    let encrypted = MaaProvider::new(endpoint)
        .attest_guest(&base64_url_encode(report.json.as_bytes()))
        .map_err(|error| {
            let error = error.to_string();
            if let Some(status) = maa_http_status(&error) {
                let _ = writeln!(io::stderr().lock(), "HTTP_{status}");
            }
            if let Some(code) = maa_error_code(&error) {
                let _ = writeln!(io::stderr().lock(), "MAA_ERROR_{code}");
            }
            7u8
        })?
        .ok_or(7u8)?;
    checkpoint("RESPONSE_RECEIVED");
    client
        .decrypt_token(&report.pcrs, &encrypted)
        .map_err(|_| 8u8)?
        .filter(|token| jwt_is_valid(token))
        .ok_or(8)
}

fn run() -> Result<(), u8> {
    let mut args = env::args().skip(1);
    let endpoint = args.next().ok_or(2u8)?;
    let challenge = args.next().ok_or(2u8)?;
    if args.next().is_some() || !endpoint_is_valid(&endpoint) || !challenge_is_valid(&challenge) {
        return Err(2);
    }
    let jwt = acquire(&endpoint, &challenge)?;
    io::stdout().lock().write_all(jwt.as_bytes()).map_err(|_| 9)
}

fn main() -> ExitCode {
    ExitCode::from(run().err().unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_only_an_http_failure_status_from_the_sdk_error() {
        assert_eq!(
            maa_http_status("MAA status 400 Bad Request body: opaque"),
            Some(400)
        );
        assert_eq!(maa_http_status("MAA status 200 OK body: opaque"), None);
        assert_eq!(maa_http_status("other failure: MAA status 403"), None);
    }

    #[test]
    fn retains_known_service_codes_without_the_response_message() {
        let fixture = r#"MAA status 400 Bad Request body: {"error":{"code":"PolicyEvaluationError","message":"opaque"}}"#;
        let unknown = r#"MAA status 400 Bad Request body: {"error":{"code":"opaque"}}"#;
        assert_eq!(maa_error_code(fixture), Some("PolicyEvaluationError"));
        let invalid = r#"MAA status 400 Bad Request body: {"error":{"code":"InvalidParameter"}}"#;
        assert_eq!(maa_error_code(invalid), Some("InvalidParameter"));
        assert_eq!(maa_error_code(unknown), None);
        assert_eq!(
            maa_error_code("MAA status 400 Bad Request body: opaque"),
            None
        );
    }

    #[test]
    fn prefers_observed_nested_azureguest_code() {
        let response = r#"MAA status 400 Bad Request body: {"error":{"code":"InvalidParameter","innererror":{"code":"MissingKey"},"message":"opaque"}}"#;
        assert_eq!(maa_error_code(response), Some("MissingKey"));
    }

    #[test]
    fn requires_approved_https_origin_shape_and_compact_token() {
        assert!(endpoint_is_valid("https://sharedeus.eus.attest.azure.net"));
        assert!(!endpoint_is_valid(
            "https://sharedeus.eus.attest.azure.net/other"
        ));
        assert!(!endpoint_is_valid("https://sharedeus..attest.azure.net"));
        assert!(jwt_is_valid("a.b.c"));
        assert!(!jwt_is_valid("a.b.c\n"));
        assert!(!jwt_is_valid("a..c"));
    }

    #[test]
    fn requires_the_already_minted_hcl_challenge() {
        let expected = "12".repeat(48);
        let exact = serde_json::json!({"user-data":expected}).to_string();
        let padded =
            serde_json::json!({"user-data":format!("{expected}{}", "00".repeat(16))}).to_string();
        let other = serde_json::json!({"user-data":"34".repeat(48)}).to_string();
        assert!(challenge_is_valid(&expected));
        assert!(hcl_matches_challenge(exact.as_bytes(), &expected));
        assert!(hcl_matches_challenge(padded.as_bytes(), &expected));
        assert!(!hcl_matches_challenge(other.as_bytes(), &expected));
    }
}
