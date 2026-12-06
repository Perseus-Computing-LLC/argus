//! The checked-in `ecdsa-p384-sha384` vectors (`tests/vectors/ecdsa_p384_sha384`): a ledger
//! whose records were signed by the Python package, by the default build of this crate and by
//! its `fips` build, and signatures that must not verify. `cargo test` and
//! `cargo test --features fips` both run this file, so each backend checks signatures the other
//! two implementations made. `tests/test_ecdsa_p384.py` reads the same files.

use std::path::PathBuf;

use argus_ledger::{
    try_verify_event_signature_ecdsa_p384, AuditVerifier, EcdsaP384VerifyingKey, FileLedger,
    VerificationPolicy,
};

fn vectors() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/ecdsa_p384_sha384")
}

fn spec() -> serde_json::Value {
    let text = std::fs::read_to_string(vectors().join("vectors.json")).unwrap();
    serde_json::from_str(&text).unwrap()
}

fn public_key() -> EcdsaP384VerifyingKey {
    let pem = std::fs::read_to_string(vectors().join("public_key.pem")).unwrap();
    EcdsaP384VerifyingKey::from_spki_pem(&pem).unwrap()
}

fn records() -> Vec<serde_json::Value> {
    std::fs::read_to_string(vectors().join("ledger.jsonl"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[test]
fn the_key_file_holds_the_point_the_vectors_name() {
    let hex: String = public_key()
        .as_sec1_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(spec()["public_key_sec1_hex"], hex.as_str());
    assert_eq!(spec()["scheme"], argus_ledger::ecdsa_p384::SCHEME);
}

#[test]
fn every_signer_is_represented_and_every_signature_verifies() {
    let spec = spec();
    let key = public_key();
    let records = records();
    assert_eq!(records.len(), 6);
    let mut signers = Vec::new();
    for record in &records {
        let sequence = record["sequence"].as_u64().unwrap();
        let signer = spec["signed_by"][sequence.to_string()].as_str().unwrap();
        signers.push(signer.split(" (").next().unwrap().to_string());
        assert_eq!(record["hash_version"], 2);
        let verified = try_verify_event_signature_ecdsa_p384(
            record["event_hash"].as_str().unwrap(),
            record["signature"].as_str().unwrap(),
            &key,
            2,
        );
        assert_eq!(
            verified.ok(),
            Some(true),
            "record {sequence}, signed by {signer}"
        );
    }
    assert_eq!(
        signers,
        [
            "python",
            "python",
            "rust default build",
            "rust default build",
            "rust fips build",
            "rust fips build"
        ]
    );
}

#[test]
fn the_ledger_verifies_as_a_chain_under_the_key_and_not_under_another() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("argus_p384_vectors_{nanos}"));
    std::fs::create_dir_all(&dir).unwrap();
    // A copy: opening a ledger tightens its file mode, and the checkout is not ours to change.
    let path = dir.join("audit.jsonl");
    std::fs::copy(vectors().join("ledger.jsonl"), &path).unwrap();
    let ledger = FileLedger::new(&path).unwrap();

    let policy = VerificationPolicy {
        verifying_key: Some(public_key().into()),
        ..VerificationPolicy::default()
    };
    let report = ledger.verify_chain_with(&policy).unwrap();
    assert!(report.valid, "{report:?}");
    assert_eq!(report.total_events, 6);

    let other = ed25519_dalek::SigningKey::from_bytes(&[0x42u8; 32]);
    let policy = VerificationPolicy {
        verifying_key: Some(other.verifying_key().into()),
        ..VerificationPolicy::default()
    };
    let broken = match ledger.verify_chain_with(&policy) {
        Ok(report) => !report.valid && report.first_broken_sequence == Some(1),
        Err(_) => true,
    };
    assert!(
        broken,
        "an Ed25519 key must not verify an ecdsa-p384-sha384 ledger"
    );
}

#[test]
fn the_rejected_signatures_do_not_verify() {
    let spec = spec();
    let key = public_key();
    let first = &records()[0];
    let event_hash = first["event_hash"].as_str().unwrap();
    let rejected = spec["rejected_signatures_for_record_1"]
        .as_object()
        .unwrap();
    assert!(rejected.len() >= 18);
    assert!(rejected.contains_key("high_s_twin"));
    for (name, signature) in rejected {
        let verified =
            try_verify_event_signature_ecdsa_p384(event_hash, signature.as_str().unwrap(), &key, 2);
        assert_eq!(verified.ok(), Some(false), "{name}");
    }
    // Control: the stored signature of the same record does verify.
    let good = first["signature"].as_str().unwrap();
    assert_eq!(
        try_verify_event_signature_ecdsa_p384(event_hash, good, &key, 2).ok(),
        Some(true)
    );
}
