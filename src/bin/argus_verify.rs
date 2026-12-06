//! `argus-verify`: standalone verifier CLI for Argus ledgers.
//!
//! The CLI is a thin front end over the library: every line is parsed by
//! [`argus_ledger::AuditEvent::from_json_line`] and the chain is checked by
//! [`argus_ledger::VerificationPolicy::verify_stream`], so the CLI, `FileLedger::verify_chain` and the
//! Python package apply one set of rules (hash formats 1 and 2, prev_hash links, sequence
//! continuity, strictly increasing timestamps unless `--legacy-timestamps-before` accepts
//! older regressions as historic, anchors). It fails closed: a non-blank line that
//! is not a complete record is an integrity failure at that file position.

use std::fs::{File, OpenOptions};
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::time::Instant;

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
#[cfg(unix)]
use std::os::unix::io::AsRawFd;

use argus_ledger::{
    ChainAnchor, ChainVerificationReport, LedgerError, RecordLines, VerificationPolicy,
    VerifyingKey,
};

fn print_help() {
    println!(
        r#"argus-verify {} - Cryptographic ledger verifier for Argus audit trails

USAGE:
    argus-verify [OPTIONS] [LEDGER_FILE]

ARGS:
    <LEDGER_FILE>    Path to Argus audit.jsonl (or set ARGUS_LEDGER_PATH / ARGUS_AUDIT_PATH)

OPTIONS:
    --verifying-key <PATH>  Require a valid signature on every record, checked with the public
                            key at PATH: an Ed25519 key (32 raw bytes or 64 hex characters), or
                            an ECDSA P-384 key as a PEM SubjectPublicKeyInfo
                            (-----BEGIN PUBLIC KEY-----, what `openssl pkey -pubout` writes)
    --signature-scheme <SCHEME>
                            The scheme --verifying-key is for: ed25519 or ecdsa-p384-sha384.
                            Without it, a PEM public key means ecdsa-p384-sha384 and anything
                            else ed25519. A key file in the other scheme's form is refused.
                            Signatures in any scheme but this one fail verification.
    --anchor <SEQ>:<HASH>   Verify the chain witnesses a known sequence and event hash (repeatable)
    --anchor-file <PATH>    Verify the chain witnesses checkpoints from an external anchor file (non-empty)
    --legacy-timestamps-before <SEQ>
                            Accept-as-historic: below sequence SEQ (>= 1), a timestamp that is
                            not strictly after its predecessor's is counted and warned about
                            instead of failing the chain. Hashes, links, sequence continuity
                            and malformed records stay strict; the strict timestamp rule
                            applies from SEQ onwards. For ledgers written before that rule.
    --benchmark, -b         Run 5 iterations (open, parse and verify) and report the median
    --json                  Output results in structured machine-readable JSON
    --crypto-info           Print, as JSON, which cryptographic implementation this binary calls
                            and what it reports (backend, OpenSSL version, provider), then exit
                            (0, or 2 when --require-fips is given and not satisfied)
    --require-fips          Refuse to run (exit 2) unless this binary was built with the `fips`
                            feature and the system OpenSSL's FIPS provider is the one that
                            answers. Setting ARGUS_REQUIRE_FIPS=1 does the same.
    --help, -h              Print this help text
    --version, -v           Print version information

EXIT CODES:
    0    Chain is cryptographically valid and all invariants hold
    1    Integrity violation (malformed record, broken hash, link, sequence, timestamp, signature or anchor)
    2    Usage error, file not found, --require-fips not satisfied, or (`fips` build) OpenSSL
         has no SHA-256 to offer
"#,
        env!("CARGO_PKG_VERSION")
    );
}

#[cfg(unix)]
fn open_regular_readonly(path: &Path) -> Result<File, (bool, String)> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                (true, format!("file not found: {}", path.display()))
            } else if e.raw_os_error() == Some(libc::ELOOP) {
                (
                    false,
                    format!("path is a symbolic link: {}", path.display()),
                )
            } else {
                (false, format!("failed to open {}: {e}", path.display()))
            }
        })?;
    let meta = file
        .metadata()
        .map_err(|e| (false, format!("failed to stat {}: {e}", path.display())))?;
    if !meta.file_type().is_file() {
        return Err((
            false,
            format!("path is not a regular file: {}", path.display()),
        ));
    }
    let fd = file.as_raw_fd();
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err((
            false,
            format!("fcntl(F_GETFL) failed: {}", std::io::Error::last_os_error()),
        ));
    }
    if flags & libc::O_NONBLOCK != 0 {
        let rc = unsafe { libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) };
        if rc < 0 {
            return Err((
                false,
                format!("fcntl(F_SETFL) failed: {}", std::io::Error::last_os_error()),
            ));
        }
    }
    Ok(file)
}

#[cfg(not(unix))]
fn open_regular_readonly(path: &Path) -> Result<File, (bool, String)> {
    let file = File::open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            (true, format!("file not found: {}", path.display()))
        } else {
            (false, format!("failed to open {}: {e}", path.display()))
        }
    })?;
    let meta = file
        .metadata()
        .map_err(|e| (false, format!("failed to stat {}: {e}", path.display())))?;
    if !meta.file_type().is_file() {
        return Err((
            false,
            format!("path is not a regular file: {}", path.display()),
        ));
    }
    Ok(file)
}

struct SharedLock<'a>(&'a File);

impl<'a> SharedLock<'a> {
    #[cfg(unix)]
    fn acquire(file: &'a File) -> Result<Self, String> {
        loop {
            let ret = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_SH) };
            if ret == 0 {
                return Ok(Self(file));
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("flock LOCK_SH failed: {err}"));
        }
    }

    #[cfg(not(unix))]
    fn acquire(_file: &'a File) -> Result<Self, String> {
        Err("shared file locking is unsupported on this platform".into())
    }
}

impl Drop for SharedLock<'_> {
    fn drop(&mut self) {
        #[cfg(unix)]
        unsafe {
            libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    let nibble = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (byte, pair) in out.iter_mut().zip(bytes.chunks_exact(2)) {
        *byte = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Some(out)
}

/// The signature scheme named by `--signature-scheme`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Scheme {
    Ed25519,
    EcdsaP384,
}

fn parse_scheme(name: &str) -> Option<Scheme> {
    match name {
        "ed25519" => Some(Scheme::Ed25519),
        argus_ledger::ecdsa_p384::SCHEME => Some(Scheme::EcdsaP384),
        _ => None,
    }
}

fn load_verifying_key(path: &Path, scheme: Option<Scheme>) -> Result<VerifyingKey, String> {
    let file = open_regular_readonly(path).map_err(|(_, msg)| msg)?;
    let mut buf = Vec::new();
    file.take(1025)
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read verifying key {}: {e}", path.display()))?;
    if buf.len() > 1024 {
        return Err(format!(
            "verifying key file {} is too large (expected an Ed25519 key as 32 raw bytes or 64 \
             hex chars, or a PEM P-384 public key)",
            path.display()
        ));
    }
    let is_pem = buf.trim_ascii_start().starts_with(b"-----BEGIN");
    // The file's form picks the scheme only when the operator did not name one.
    let scheme = scheme.unwrap_or(if is_pem {
        Scheme::EcdsaP384
    } else {
        Scheme::Ed25519
    });
    if scheme == Scheme::EcdsaP384 {
        let key = std::str::from_utf8(&buf)
            .ok()
            .filter(|_| is_pem)
            .ok_or_else(|| {
                LedgerError::InvalidInput(
                    "expected a PEM SubjectPublicKeyInfo (-----BEGIN PUBLIC KEY-----)".to_string(),
                )
            })
            .and_then(argus_ledger::EcdsaP384VerifyingKey::from_spki_pem)
            .map_err(|e| format!("invalid ECDSA P-384 verifying key {}: {e}", path.display()))?;
        return Ok(VerifyingKey::EcdsaP384(key));
    }
    if is_pem {
        return Err(format!(
            "verifying key {} is a PEM file, but --signature-scheme ed25519 takes 32 raw bytes \
             or 64 hex characters",
            path.display()
        ));
    }
    let raw: [u8; 32] = if buf.len() == 32 {
        buf.try_into().expect("length checked")
    } else if let Ok(text) = std::str::from_utf8(&buf) {
        decode_hex_32(text.trim()).ok_or_else(|| {
            format!(
                "verifying key {} must be 32 raw bytes or 64 hex characters",
                path.display()
            )
        })?
    } else {
        return Err(format!(
            "verifying key {} must be 32 raw bytes or 64 hex characters",
            path.display()
        ));
    };
    let key = ed25519_dalek::VerifyingKey::from_bytes(&raw)
        .map_err(|e| format!("invalid Ed25519 verifying key {}: {e}", path.display()))?;
    if key.is_weak() {
        return Err(format!(
            "verifying key {} is a weak/small-order Ed25519 key",
            path.display()
        ));
    }
    Ok(VerifyingKey::Ed25519(key))
}

/// Why one pass did not end in a valid chain.
enum Failure {
    /// Integrity verdict: exit 1, reported at a chain position, with any warnings collected
    /// before the break (accepted historic regressions are still worth telling the operator).
    Integrity(u64, String, Vec<String>),
    /// The file could not be read: exit 2, no verdict.
    Io(String),
}

/// One end-to-end pass: open (rejecting symlinks/FIFOs), acquire LOCK_SH, parse and verify,
/// one line resident at a time. A non-blank line that does not parse is handed to the verifier
/// as an error, so it fails the chain at the position it would have occupied; a verifier that
/// skipped what it could not read would call a torn or vandalised tail "valid" while the
/// library and Python verifiers reject it.
fn run_once(path: &Path, policy: &VerificationPolicy) -> Result<ChainVerificationReport, Failure> {
    let file = open_regular_readonly(path).map_err(|(_, detail)| Failure::Io(detail))?;
    let _lock = SharedLock::acquire(&file).map_err(Failure::Io)?;
    let mut io_error = None;
    let mut last_line = 0;
    // `RecordLines` is the framing `FileLedger` and the Python package use: LF ends a record,
    // and a line that is not UTF-8 is a malformed record (exit 1), not a read error (exit 2).
    let records = RecordLines::new(BufReader::new(&file))
        .map_while(|record| match record {
            Ok((line_no, parsed)) => {
                last_line = line_no;
                Some((line_no, parsed))
            }
            Err(e) => {
                io_error = Some(format!("read error at line {}: {e}", last_line + 1));
                None
            }
        })
        .map(|(line_no, parsed)| {
            parsed.map_err(|e| {
                LedgerError::InvalidInput(format!("malformed record at line {line_no}: {e}"))
            })
        });
    let outcome = policy.verify_stream(records);
    drop(_lock);
    if let Some(detail) = io_error {
        return Err(Failure::Io(detail));
    }
    match outcome {
        Ok(report) if report.valid => Ok(report),
        Ok(report) => Err(Failure::Integrity(
            report.first_broken_sequence.unwrap_or(0),
            report
                .error_detail
                .unwrap_or_else(|| "verification failed".into()),
            report.warnings,
        )),
        Err(e) => Err(Failure::Io(e.to_string())),
    }
}

fn exit_io(json_mode: bool, detail: &str) -> ! {
    if json_mode {
        let out = serde_json::json!({ "valid": false, "error": detail });
        println!("{out}");
    } else {
        eprintln!("Error: failed to read ledger: {detail}");
    }
    std::process::exit(2);
}

/// Round to two decimals for display; the value is informational.
fn ms(d: std::time::Duration) -> f64 {
    (d.as_secs_f64() * 1000.0 * 100.0).round() / 100.0
}

/// Warnings go to stderr in both modes so a JSON consumer reading stdout sees them in the
/// `warnings` array and a human watching the terminal sees them regardless of the verdict.
fn emit_warnings(warnings: &[String]) {
    for warning in warnings {
        eprintln!("warning: {warning}");
    }
}

/// Record content (hashes, error text) is emitted through serde_json only: hand-built JSON let
/// a crafted `prev_hash` inject `"valid":true` into the machine-readable output.
fn emit_failure(
    json_mode: bool,
    position: u64,
    error: &str,
    warnings: &[String],
    elapsed: std::time::Duration,
) {
    emit_warnings(warnings);
    if json_mode {
        let out = serde_json::json!({
            "valid": false,
            "first_broken_sequence": position,
            "error": error,
            "warnings": warnings,
            "elapsed_ms": ms(elapsed),
        });
        println!("{out}");
    } else {
        eprintln!("Audit Ledger Integrity: FAILED");
        eprintln!("  Broken at seq: {position}");
        eprintln!("  Error detail:  {error}");
        eprintln!("  Time to fail:  {:.2} ms", ms(elapsed));
    }
}

fn emit_success(
    json_mode: bool,
    report: &ChainVerificationReport,
    cli_anchors: &[ChainAnchor],
    elapsed: std::time::Duration,
) {
    let total = report.total_events;
    let v1 = report.legacy_events;
    let v2 = total - v1;
    let rate = if elapsed.as_secs_f64() > 0.0 {
        (total as f64 / elapsed.as_secs_f64()).round()
    } else {
        0.0
    };
    emit_warnings(&report.warnings);
    if json_mode {
        let out = serde_json::json!({
            "valid": true,
            "total_events": total,
            "v1_legacy_events": v1,
            "v2_events": v2,
            "legacy_timestamp_regressions": report.legacy_timestamp_regressions,
            "warnings": report.warnings,
            "root_hash": report.root_hash,
            "head_hash": report.head_hash,
            "elapsed_ms": ms(elapsed),
            "events_per_sec": rate,
        });
        println!("{out}");
    } else {
        println!("Audit Ledger Integrity: VALID");
        println!("  Total events:  {total}");
        println!("  Format v1:     {v1} (legacy pre-20261015)");
        println!("  Format v2:     {v2} (active domain-separated)");
        if report.legacy_timestamp_regressions > 0 {
            println!(
                "  Historic timestamp regressions accepted: {}",
                report.legacy_timestamp_regressions
            );
        }
        println!("  Root hash:     {}", report.root_hash);
        println!("  Head hash:     {}", report.head_hash);
        println!(
            "  Elapsed:       {:.2} ms end to end, open+parse+verify ({rate:.0} events/sec)",
            ms(elapsed)
        );
        for a in cli_anchors {
            println!("  Anchor (seq {}): MATCHED ({})", a.sequence, a.event_hash);
        }
    }
}

fn exit_usage(json_mode: bool, detail: &str) -> ! {
    if json_mode {
        let out = serde_json::json!({ "valid": false, "error": detail });
        println!("{out}");
    } else {
        eprintln!("Error: {detail}");
    }
    std::process::exit(2);
}

fn crypto_info_json() -> serde_json::Value {
    let info = argus_ledger::backend::info();
    serde_json::json!({
        "backend": info.name,
        "openssl_version": info.openssl_version,
        "fips_enabled": info.fips_enabled,
        "sha256_provider": info.sha256_provider,
        "ed25519_available": info.ed25519_available,
        "ecdsa_p384_available": info.ecdsa_p384_available,
        "fips_provider_active": info.fips_provider_active(),
    })
}

/// `ARGUS_REQUIRE_FIPS` asks for the check when it is set to anything but an empty string, `0`,
/// `false`, `no` or `off` (any case). An unrecognised value therefore turns the check on.
fn require_fips_from_env() -> bool {
    // `var_os`, not `var`: a value that is not valid UTF-8 is still a value, and turns the check on.
    std::env::var_os("ARGUS_REQUIRE_FIPS").is_some_and(|value| {
        !matches!(
            value
                .to_string_lossy()
                .trim_matches(python_strips)
                .to_ascii_lowercase()
                .as_str(),
            "" | "0" | "false" | "no" | "off"
        )
    })
}

/// The characters Python's `str.strip()` removes, so this reads a value the way
/// `argus_ledger.fips.required` does: Unicode white space plus the four ASCII separators
/// U+001C to U+001F, which `char::is_whitespace` leaves out.
fn python_strips(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

fn load_anchor_file(file_path: &Path) -> Result<Vec<ChainAnchor>, String> {
    let mut file =
        open_regular_readonly(file_path).map_err(|(_, msg)| format!("anchor file error: {msg}"))?;
    let mut content = String::new();
    file.read_to_string(&mut content)
        .map_err(|e| format!("failed to read anchor file {}: {e}", file_path.display()))?;
    let val: serde_json::Value = serde_json::from_str(&content)
        .map_err(|e| format!("invalid JSON in anchor file {}: {e}", file_path.display()))?;
    let checkpoints_arr = if let Some(arr) = val.get("checkpoints").and_then(|c| c.as_array()) {
        arr.clone()
    } else if let Some(arr) = val.as_array() {
        arr.clone()
    } else if val.is_object() {
        vec![val]
    } else {
        return Err(format!(
            "anchor file {} must contain a checkpoint object or array",
            file_path.display()
        ));
    };
    if checkpoints_arr.is_empty() {
        return Err(format!(
            "anchor file {} contains no checkpoints (empty anchor set)",
            file_path.display()
        ));
    }
    let mut anchors = Vec::with_capacity(checkpoints_arr.len());
    for cp in checkpoints_arr {
        let seq = cp
            .get("sequence")
            .and_then(|s| s.as_u64())
            .or_else(|| cp.get("seq").and_then(|s| s.as_u64()))
            .ok_or_else(|| format!("checkpoint missing sequence in {}", file_path.display()))?;
        let hash = cp
            .get("head_hash")
            .and_then(|h| h.as_str())
            .or_else(|| cp.get("event_hash").and_then(|h| h.as_str()))
            .ok_or_else(|| format!("checkpoint missing head_hash in {}", file_path.display()))?;
        anchors.push(ChainAnchor {
            sequence: seq,
            event_hash: hash.to_string(),
        });
    }
    Ok(anchors)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();

    let mut ledger_path: Option<PathBuf> = None;
    let mut json_mode = false;
    let mut benchmark_mode = false;
    let mut cli_anchors: Vec<ChainAnchor> = Vec::new();
    let mut anchor_file_paths: Vec<PathBuf> = Vec::new();
    let mut verifying_key_path: Option<PathBuf> = None;
    let mut signature_scheme: Option<Scheme> = None;
    let mut legacy_timestamps_before: Option<u64> = None;
    let mut require_fips = require_fips_from_env();
    let mut crypto_info = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                print_help();
                std::process::exit(0);
            }
            "--version" | "-v" => {
                println!("argus-verify {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            "--json" => {
                json_mode = true;
            }
            "--crypto-info" => {
                crypto_info = true;
            }
            "--require-fips" => {
                require_fips = true;
            }
            "--benchmark" | "-b" => {
                benchmark_mode = true;
            }
            "--legacy-timestamps-before" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("Error: --legacy-timestamps-before requires <SEQ>");
                    std::process::exit(2);
                }
                // Sequence numbers start at 1; 0 would silently mean "unset", so refuse it.
                match args[i].parse::<u64>() {
                    Ok(seq) if seq >= 1 => legacy_timestamps_before = Some(seq),
                    _ => {
                        eprintln!("Error: --legacy-timestamps-before must be an integer >= 1");
                        std::process::exit(2);
                    }
                }
            }
            "--verifying-key" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("Error: --verifying-key requires <PATH>");
                    std::process::exit(2);
                }
                if verifying_key_path.is_some() {
                    eprintln!("Error: --verifying-key may only be specified once");
                    std::process::exit(2);
                }
                verifying_key_path = Some(PathBuf::from(&args[i]));
            }
            "--signature-scheme" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("Error: --signature-scheme requires <SCHEME>");
                    std::process::exit(2);
                }
                if signature_scheme.is_some() {
                    eprintln!("Error: --signature-scheme may only be specified once");
                    std::process::exit(2);
                }
                signature_scheme = match parse_scheme(&args[i]) {
                    Some(scheme) => Some(scheme),
                    None => {
                        eprintln!(
                            "Error: unknown signature scheme '{}'; expected ed25519 or {}",
                            args[i],
                            argus_ledger::ecdsa_p384::SCHEME
                        );
                        std::process::exit(2);
                    }
                };
            }
            "--anchor-file" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("Error: --anchor-file requires <PATH>");
                    std::process::exit(2);
                }
                anchor_file_paths.push(PathBuf::from(&args[i]));
            }
            "--anchor" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("Error: --anchor requires <SEQ>:<HASH>");
                    std::process::exit(2);
                }
                let parts: Vec<&str> = args[i].splitn(2, ':').collect();
                if parts.len() != 2 {
                    eprintln!("Error: invalid anchor format. Expected <SEQ>:<HASH>");
                    std::process::exit(2);
                }
                let sequence = match parts[0].parse::<u64>() {
                    Ok(s) => s,
                    Err(_) => {
                        eprintln!("Error: anchor sequence must be an integer");
                        std::process::exit(2);
                    }
                };
                cli_anchors.push(ChainAnchor {
                    sequence,
                    event_hash: parts[1].to_string(),
                });
            }
            other => {
                if other.starts_with('-') {
                    eprintln!("Error: unknown option '{other}'");
                    std::process::exit(2);
                } else {
                    if ledger_path.is_some() {
                        eprintln!(
                            "Error: multiple ledger paths provided; specify only one <LEDGER_FILE>"
                        );
                        std::process::exit(2);
                    }
                    ledger_path = Some(PathBuf::from(other));
                }
            }
        }
        i += 1;
    }

    if require_fips {
        let info = argus_ledger::backend::info();
        if !info.fips_provider_active() {
            let detail = if info.name == "openssl" {
                format!(
                    "FIPS is required, but the OpenSSL FIPS provider is not the one answering \
                     ({}; default properties require FIPS: {}; SHA-256 provider: {})",
                    info.openssl_version.as_deref().unwrap_or("unknown OpenSSL"),
                    info.fips_enabled,
                    info.sha256_provider.as_deref().unwrap_or("none"),
                )
            } else {
                "FIPS is required, but this argus-verify was built without the `fips` feature \
                 and does not call OpenSSL"
                    .to_string()
            };
            // The report still goes out, so the refusal can be read next to its cause.
            if crypto_info {
                println!("{}", crypto_info_json());
            }
            exit_usage(json_mode && !crypto_info, &detail);
        }
    }

    if crypto_info {
        println!("{}", crypto_info_json());
        std::process::exit(0);
    }

    // Hashing panics when OpenSSL has no SHA-256 to offer; find that out here and say so.
    if let Err(error) = argus_ledger::backend::self_check() {
        exit_usage(
            json_mode,
            &format!("the cryptographic backend cannot compute SHA-256: {error}"),
        );
    }

    let path = ledger_path
        .or_else(|| {
            std::env::var("ARGUS_LEDGER_PATH")
                .ok()
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        })
        .or_else(|| {
            std::env::var("ARGUS_AUDIT_PATH")
                .ok()
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        });
    let Some(path) = path else {
        exit_usage(
            json_mode,
            "no ledger file specified: pass <LEDGER_FILE> or set ARGUS_LEDGER_PATH / ARGUS_AUDIT_PATH",
        );
    };

    let verifying_key = match verifying_key_path.as_deref() {
        Some(kp) => match load_verifying_key(kp, signature_scheme) {
            Ok(vk) => Some(vk),
            Err(msg) => exit_usage(json_mode, &msg),
        },
        // A scheme with no key would read as "signatures were checked" when none were.
        None if signature_scheme.is_some() => exit_usage(
            json_mode,
            "--signature-scheme names the scheme of --verifying-key, which was not given",
        ),
        None => None,
    };

    let mut all_anchors = cli_anchors.clone();
    for af in &anchor_file_paths {
        match load_anchor_file(af) {
            Ok(loaded) => all_anchors.extend(loaded),
            Err(msg) => exit_usage(json_mode, &msg),
        }
    }

    let policy = VerificationPolicy {
        anchor: None,
        anchors: all_anchors,
        verifying_key,
        legacy_timestamps_before,
    };

    if benchmark_mode {
        // Each iteration is a complete open+parse+verify pass, which is what an operator pays
        // for; a verify-only loop over pre-parsed events overstated throughput by 3-4x.
        let iterations = 5;
        let mut times = Vec::with_capacity(iterations);
        let mut last = None;
        for _ in 0..iterations {
            let t0 = Instant::now();
            let res = run_once(&path, &policy);
            times.push(t0.elapsed());
            last = Some(res);
        }
        times.sort();
        let p50 = times[times.len() / 2];
        let (total, valid) = match last.as_ref().unwrap() {
            Ok(report) => (report.total_events, true),
            Err(Failure::Integrity(..)) => (0, false),
            Err(Failure::Io(detail)) => exit_io(json_mode, detail),
        };
        let ev_per_sec = if p50.as_secs_f64() > 0.0 {
            (total as f64 / p50.as_secs_f64()).round()
        } else {
            0.0
        };
        if json_mode {
            let out = serde_json::json!({
                "benchmark": true,
                "valid": valid,
                "iterations": iterations,
                "events": total,
                "p50_ms": ms(p50),
                "min_ms": ms(times[0]),
                "max_ms": ms(times[times.len() - 1]),
                "events_per_sec": ev_per_sec,
                "measures": "open+parse+verify",
            });
            println!("{out}");
        } else {
            println!(
                "Benchmark ({iterations} iterations, open+parse+verify, {total} events):\n  p50: {:.2} ms ({ev_per_sec:.0} ev/s)\n  min: {:.2} ms\n  max: {:.2} ms",
                ms(p50),
                ms(times[0]),
                ms(times[times.len() - 1])
            );
        }
        std::process::exit(if valid { 0 } else { 1 });
    }

    let t0 = Instant::now();
    let result = run_once(&path, &policy);
    let elapsed = t0.elapsed();
    match result {
        Ok(report) => {
            emit_success(json_mode, &report, &cli_anchors, elapsed);
            std::process::exit(0);
        }
        Err(Failure::Integrity(position, error, warnings)) => {
            emit_failure(json_mode, position, &error, &warnings, elapsed);
            std::process::exit(1);
        }
        Err(Failure::Io(detail)) => exit_io(json_mode, &detail),
    }
}
