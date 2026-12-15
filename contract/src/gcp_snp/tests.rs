use super::*;
use crate::{
    execution::test_record,
    gcp_bootstrap::{GCP_BOOTSTRAP_BINDING_PURPOSE, GCP_BOOTSTRAP_VERSION},
    hex,
};

fn context() -> ReportContext<'static> {
    ReportContext {
        intent_sha384: [1; 48],
        project_number: NonZeroU64::new(2).unwrap(),
        zone: "us-central1-a",
        instance_id: NonZeroU64::new(3).unwrap(),
        nonce: [4; 32],
    }
}

fn binding() -> GcpBootstrapBinding {
    GcpBootstrapBinding {
        version: GCP_BOOTSTRAP_VERSION,
        purpose: GCP_BOOTSTRAP_BINDING_PURPOSE.into(),
        challenge_sha384: "05".repeat(48),
        boot_binding_sha384: "06".repeat(48),
        boot_id: "boot-7".into(),
        boot_nonce_hex: "08".repeat(32),
        recorder_key_sha384: "09".repeat(48),
        keywrap_key_sha384: "0a".repeat(48),
    }
}

#[test]
fn independent_transcript_vectors() {
    let c = context();
    let before = c.bootstrap_report_data(&binding()).unwrap();
    let after = c
        .execution_report_data(&[11; 48], &[12; 32], &test_record())
        .unwrap();
    assert_eq!(hex(&before), "33f6572b37abdeb60c9dcbf14c7e3a654791d9cb3b8ea5b7e2c4e60677a977db02a499ed29b026fba4e04600281cac2b35a919959f8267aeb68322d726cffbd8");
    assert_eq!(hex(&after), "864fc3ee2044a0fe2614dc6c9bd0ac4ee16d5711ed971dad50cd98fe0b846c4ec282c670cbee41f55d0f4d0911c1d262ba28ddbec1f2d89020023b86da02e135");
    assert_eq!(
        hex(&shielded_quote_nonce(&after, &[13; 1184], b"event log")),
        "3efef136b631024ca3a92d5ede2000461184f9a1920b8890169ca16b8b13e89a"
    );
    assert_ne!(
        shielded_quote_nonce(&before, &[13; 1184], b"event log"),
        shielded_quote_nonce(&after, &[13; 1184], b"event log")
    );
}

#[test]
fn report_and_quote_commit_to_the_expected_attempt_vm_and_keys() {
    let c = context();
    let record = test_record();
    let binding = binding();
    let before = c.bootstrap_report_data(&binding).unwrap();
    let after = c
        .execution_report_data(&[11; 48], &[12; 32], &record)
        .unwrap();
    for other in [
        ReportContext {
            intent_sha384: [2; 48],
            ..context()
        },
        ReportContext {
            project_number: NonZeroU64::new(9).unwrap(),
            ..context()
        },
        ReportContext {
            zone: "us-central1-b",
            ..context()
        },
        ReportContext {
            instance_id: NonZeroU64::new(8).unwrap(),
            ..context()
        },
        ReportContext {
            nonce: [5; 32],
            ..context()
        },
    ] {
        assert_ne!(other.bootstrap_report_data(&binding).unwrap(), before);
        assert_ne!(
            other
                .execution_report_data(&[11; 48], &[12; 32], &record)
                .unwrap(),
            after
        );
    }
    let mut changed = binding;
    changed.recorder_key_sha384 = "0f".repeat(48);
    assert_ne!(c.bootstrap_report_data(&changed).unwrap(), before);
    assert_ne!(
        c.execution_report_data(&[14; 48], &[12; 32], &record)
            .unwrap(),
        after
    );
    assert_ne!(
        c.execution_report_data(&[11; 48], &[15; 32], &record)
            .unwrap(),
        after
    );
    let mut changed = record;
    changed.task.generation += 1;
    assert_ne!(
        c.execution_report_data(&[11; 48], &[12; 32], &changed)
            .unwrap(),
        after
    );
    let mut report = [13; 1184];
    let original = shielded_quote_nonce(&after, &report, b"event log");
    assert_ne!(
        shielded_quote_nonce(&after, &report, b"other log"),
        original
    );
    report[1183] ^= 1;
    assert_ne!(
        shielded_quote_nonce(&after, &report, b"event log"),
        original
    );
}

#[test]
fn rejects_missing_inputs_before_computing_a_commitment() {
    let c = context();
    let record = test_record();
    for other in [
        ReportContext {
            nonce: [0; 32],
            ..context()
        },
        ReportContext {
            intent_sha384: [0; 48],
            ..context()
        },
        ReportContext {
            zone: "",
            ..context()
        },
    ] {
        assert_eq!(
            other.bootstrap_report_data(&binding()),
            Err(Error::InvalidField)
        );
        assert_eq!(
            other.execution_report_data(&[11; 48], &[12; 32], &record),
            Err(Error::InvalidField)
        );
    }
    assert_eq!(
        c.execution_report_data(&[0; 48], &[12; 32], &record),
        Err(Error::InvalidField)
    );
    assert_eq!(
        c.execution_report_data(&[11; 48], &[0; 32], &record),
        Err(Error::InvalidField)
    );
}

#[test]
fn captured_record_and_bootstrap_receipt_signatures_have_distinct_domains() {
    use super::session::{BootstrapReceipt, ExecutionCapture};
    use super::wire::Evidence;
    use crate::Signed;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    let recorder = Ed25519KeyPair::from_seed_unchecked(&[1; 32]).unwrap();
    let authority = Ed25519KeyPair::from_seed_unchecked(&[2; 32]).unwrap();
    let key = recorder.public_key().as_ref().try_into().unwrap();
    let receipt = BootstrapReceipt {
        recorder_public_key: key,
        challenge_sha384: "03".repeat(48),
        bootstrap_context_sha384: [4; 48],
        report_id: [5; 32],
        execution_nonce: [6; 32],
        appraised_at: 10,
        key_release_delivery_sha384: None,
    };
    let mut signed = Signed {
        signature: hex(authority.sign(&receipt.signing_bytes().unwrap()).as_ref()),
        statement: receipt.clone(),
    };
    let authority_key = authority.public_key().as_ref().try_into().unwrap();
    BootstrapReceipt::verify(&signed, &authority_key).unwrap();
    signed.statement.report_id[0] ^= 1;
    assert!(BootstrapReceipt::verify(&signed, &authority_key).is_err());
    let record = test_record();
    let mut capture = ExecutionCapture {
        capture_signature: hex(recorder
            .sign(&ExecutionCapture::signing_bytes(&record, &receipt).unwrap())
            .as_ref()),
        record,
        evidence: Evidence {
            report: vec![],
            vcek_der: vec![],
            ak_der: vec![],
            ak_intermediate_der: vec![],
            quote: vec![],
            signature: vec![],
            event_log: vec![],
        },
    };
    capture.verify_signature(&key, &receipt).unwrap();
    assert!(capture.verify_signature(&authority_key, &receipt).is_err());
    let mut other = receipt.clone();
    other.execution_nonce[0] ^= 1;
    assert!(capture.verify_signature(&key, &other).is_err());
    other = receipt.clone();
    other.bootstrap_context_sha384[0] ^= 1;
    assert!(capture.verify_signature(&key, &other).is_err());
    other = receipt.clone();
    other.key_release_delivery_sha384 = Some("07".repeat(48));
    assert!(capture.verify_signature(&key, &other).is_err());
    capture.record.task.generation += 1;
    assert!(capture.verify_signature(&key, &receipt).is_err());
}
