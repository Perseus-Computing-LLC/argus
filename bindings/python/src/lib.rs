//! Python extension over the `argus-ledger` verifier (issue #15).
//!
//! `verify_lines` feeds non-blank ledger lines, in file order, through the same
//! [`ChainVerifier`] that `FileLedger::verify_chain` and `argus-verify` use. A line that does
//! not parse fails the chain at the position it would have occupied, exactly as
//! `VerificationPolicy::verify_stream` treats an `Err` record. The Python package owns file
//! access and locking; this module owns the verdict.

use argus_ledger::{
    ecdsa_p384, AuditEvent, ChainAnchor, ChainVerificationReport, ChainVerifier,
    EcdsaP384SigningKey, EcdsaP384VerifyingKey, LedgerError, VerificationPolicy, VerifyingKey,
};
use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyList};

/// Stable, language-neutral name for the failure class, so the Python wrapper can phrase the
/// parse case the way its own loop always has without parsing an error string.
fn failure_kind(parse_failure: bool, failure: Option<&LedgerError>) -> Option<&'static str> {
    if parse_failure {
        return Some("parse");
    }
    failure.map(|error| match error {
        LedgerError::SequenceDiscontinuity(_) => "sequence",
        LedgerError::HashMismatch(_) => "hash",
        LedgerError::InvalidTimestamp(_) => "timestamp",
        LedgerError::InvalidSignature(_) => "signature",
        LedgerError::InvalidInput(_) => "input",
        LedgerError::LockError(_) => "lock",
        _ => "other",
    })
}

fn report_to_dict<'py>(
    py: Python<'py>,
    report: &ChainVerificationReport,
    parse_failure: bool,
) -> PyResult<Bound<'py, PyDict>> {
    let out = PyDict::new(py);
    out.set_item("valid", report.valid)?;
    out.set_item("total_events", report.total_events)?;
    out.set_item("root_hash", &report.root_hash)?;
    out.set_item("head_hash", &report.head_hash)?;
    out.set_item("first_broken_sequence", report.first_broken_sequence)?;
    out.set_item("error_detail", report.error_detail.as_deref())?;
    out.set_item(
        "failure_kind",
        failure_kind(parse_failure, report.failure.as_ref()),
    )?;
    out.set_item("legacy_events", report.legacy_events)?;
    out.set_item(
        "legacy_timestamp_regressions",
        report.legacy_timestamp_regressions,
    )?;
    out.set_item("warnings", PyList::new(py, &report.warnings)?)?;
    Ok(out)
}

/// Compressed Ed25519 identity point (order 1): valid curve encoding accepted by
/// `VerifyingKey::from_bytes`, unconditionally rejected by `verify_strict`. Substituting it
/// when a caller supplies a 32-byte key that is not on the curve keeps native verification
/// aligned with the pure-Python loop: an empty chain still verifies as valid, earlier
/// structural/hash faults at sequence 1 still report first, and any signature check fails with
/// `InvalidSignature` rather than raising `ValueError`.
const INVALID_KEY_SENTINEL: [u8; 32] = [
    1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

/// Verify an iterable of ledger lines (each one JSON record, blanks already removed). A line
/// is a `str` or the stored `bytes`.
///
/// `anchor` is `(sequence, event_hash)`; `verifying_key` is a public key in the form `scheme`
/// calls for: a raw 32-byte Ed25519 key for `"ed25519"` (the default), a 97-byte uncompressed
/// SEC1 P-384 point for `"ecdsa-p384-sha384"`. Signatures in another scheme fail.
/// `legacy_timestamps_before` is the accept-as-historic cutoff (issue #14), already validated
/// by the caller to be `>= 1` or `None`. Returns a dict with the `ChainVerificationReport`
/// fields plus `failure_kind`.
#[pyfunction]
#[pyo3(signature = (lines, *, anchor=None, verifying_key=None, legacy_timestamps_before=None, scheme="ed25519"))]
fn verify_lines<'py>(
    py: Python<'py>,
    lines: &Bound<'py, PyAny>,
    anchor: Option<(u64, String)>,
    verifying_key: Option<Vec<u8>>,
    legacy_timestamps_before: Option<u64>,
    scheme: &str,
) -> PyResult<Bound<'py, PyDict>> {
    if scheme != "ed25519" && scheme != ecdsa_p384::SCHEME {
        return Err(PyValueError::new_err(format!(
            "unknown signature scheme {scheme:?}; expected \"ed25519\" or {:?}",
            ecdsa_p384::SCHEME
        )));
    }
    if legacy_timestamps_before == Some(0) {
        return Err(PyValueError::new_err(
            "legacy_timestamps_before must be >= 1",
        ));
    }
    // Hashing panics when OpenSSL has no SHA-256 to offer (`fips` build); raise instead.
    argus_ledger::backend::self_check().map_err(|e| {
        PyRuntimeError::new_err(format!(
            "the cryptographic backend cannot compute SHA-256: {e}"
        ))
    })?;
    let verifying_key = match verifying_key {
        None => None,
        Some(bytes) if scheme == ecdsa_p384::SCHEME => Some(VerifyingKey::EcdsaP384(
            EcdsaP384VerifyingKey::from_sec1_bytes(&bytes)
                .map_err(|e| PyValueError::new_err(e.to_string()))?,
        )),
        Some(bytes) => {
            let raw: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
                PyValueError::new_err("verifying_key must be a 32-byte Ed25519 public key")
            })?;
            let vk = ed25519_dalek::VerifyingKey::from_bytes(&raw).unwrap_or_else(|_| {
                ed25519_dalek::VerifyingKey::from_bytes(&INVALID_KEY_SENTINEL)
                    .expect("identity point is a valid compressed Edwards point")
            });
            Some(VerifyingKey::Ed25519(vk))
        }
    };
    let policy = VerificationPolicy {
        anchor: anchor.map(|(sequence, event_hash)| ChainAnchor {
            sequence,
            event_hash,
        }),
        anchors: Vec::new(),
        verifying_key,
        legacy_timestamps_before,
    };
    let mut verifier = ChainVerifier::new(&policy);
    for item in lines.try_iter()? {
        let item = item?;
        // A `bytes` line is a record as stored. One that is not UTF-8 is a malformed record at
        // its position, like any other line that does not parse; it must not raise.
        let parsed = if item.is_instance_of::<PyBytes>() {
            let raw: Vec<u8> = item.extract()?;
            match std::str::from_utf8(&raw) {
                Ok(line) => AuditEvent::from_json_line(line),
                Err(error) => Err(LedgerError::InvalidInput(format!(
                    "malformed JSON: record is not valid UTF-8: {error}"
                ))),
            }
        } else {
            let line: String = item.extract()?;
            AuditEvent::from_json_line(&line)
        };
        match parsed {
            Ok(event) => {
                if let Some(report) = verifier.push(&event) {
                    return report_to_dict(py, &report, false);
                }
            }
            Err(error) => {
                let report = verifier.fail_next(error);
                return report_to_dict(py, &report, true);
            }
        }
    }
    report_to_dict(py, &verifier.finish(), false)
}

/// Parse one record with the Rust fail-closed parser and re-serialise it with
/// `AuditEvent::to_json_line`. Raises `ValueError` for a line the verifier would reject.
#[pyfunction]
fn canonical_json_line(line: &str) -> PyResult<String> {
    AuditEvent::from_json_line(line)
        .map(|event| event.to_json_line())
        .map_err(|e| PyValueError::new_err(e.to_string()))
}

/// Version of the Rust crate this extension was built from.
#[pyfunction]
fn crate_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Which cryptographic implementation this extension calls and what it reports: `backend`
/// (`"rustcrypto"`, or `"openssl"` when built with the `fips` feature), `openssl_version`,
/// `fips_enabled` (OpenSSL's default properties require FIPS), `sha256_provider`,
/// `ed25519_available`, `ecdsa_p384_available`, and `fips_provider_active` (the three together: an OpenSSL build, FIPS
/// required, and the provider named `fips` answering for SHA-256).
#[pyfunction]
fn crypto_backend(py: Python<'_>) -> PyResult<Bound<'_, PyDict>> {
    let info = argus_ledger::backend::info();
    let out = PyDict::new(py);
    out.set_item("backend", info.name)?;
    out.set_item("openssl_version", info.openssl_version.as_deref())?;
    out.set_item("fips_enabled", info.fips_enabled)?;
    out.set_item("sha256_provider", info.sha256_provider.as_deref())?;
    out.set_item("ed25519_available", info.ed25519_available)?;
    out.set_item("ecdsa_p384_available", info.ecdsa_p384_available)?;
    out.set_item("fips_provider_active", info.fips_provider_active())?;
    Ok(out)
}

/// The signature schemes `verify_lines` can check.
#[pyfunction]
fn signature_schemes() -> Vec<&'static str> {
    vec!["ed25519", ecdsa_p384::SCHEME]
}

fn pem_text(pem: &[u8]) -> PyResult<&str> {
    std::str::from_utf8(pem).map_err(|_| PyValueError::new_err("a PEM key is ASCII text"))
}

/// `ecdsa-p384-sha384` signature of a format-2 event hash under an unencrypted PEM PKCS#8
/// private key, made by this build's backend.
#[pyfunction]
fn sign_event_hash_ecdsa_p384(event_hash: &str, private_key_pem: &[u8]) -> PyResult<String> {
    let key = EcdsaP384SigningKey::from_pkcs8_pem(pem_text(private_key_pem)?)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    argus_ledger::try_sign_event_hash_ecdsa_p384(&key, event_hash)
        .map_err(|e| PyRuntimeError::new_err(e.to_string()))
}

/// The 97-byte uncompressed SEC1 public point of an unencrypted PEM PKCS#8 P-384 private key.
#[pyfunction]
fn ecdsa_p384_public_key<'py>(
    py: Python<'py>,
    private_key_pem: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let key = EcdsaP384SigningKey::from_pkcs8_pem(pem_text(private_key_pem)?)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok(PyBytes::new(py, key.verifying_key().as_sec1_bytes()))
}

/// The 97-byte uncompressed SEC1 point in a PEM SubjectPublicKeyInfo for a P-384 key.
#[pyfunction]
fn ecdsa_p384_public_key_from_pem<'py>(
    py: Python<'py>,
    public_key_pem: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let key = EcdsaP384VerifyingKey::from_spki_pem(pem_text(public_key_pem)?)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok(PyBytes::new(py, key.as_sec1_bytes()))
}

#[pymodule]
fn argus_ledger_native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(signature_schemes, m)?)?;
    m.add_function(wrap_pyfunction!(sign_event_hash_ecdsa_p384, m)?)?;
    m.add_function(wrap_pyfunction!(ecdsa_p384_public_key, m)?)?;
    m.add_function(wrap_pyfunction!(ecdsa_p384_public_key_from_pem, m)?)?;
    m.add_function(wrap_pyfunction!(crypto_backend, m)?)?;
    m.add_function(wrap_pyfunction!(verify_lines, m)?)?;
    m.add_function(wrap_pyfunction!(canonical_json_line, m)?)?;
    m.add_function(wrap_pyfunction!(crate_version, m)?)?;
    Ok(())
}
