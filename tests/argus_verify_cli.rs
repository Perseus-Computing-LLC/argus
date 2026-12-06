//! End-to-end tests for the `argus-verify` binary: it must fail closed and emit JSON that record
//! content cannot shape.

use std::path::PathBuf;
use std::process::Command;

use argus_ledger::{AuditLedgerWriter, FileLedger};

fn scratch(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("argus_cli_{name}_{nanos}"));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("audit.jsonl")
}

fn run(args: &[&str]) -> (i32, serde_json::Value, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_argus-verify"))
        .args(args)
        .output()
        .expect("spawn argus-verify");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    let json: serde_json::Value = serde_json::from_str(stdout.trim())
        .unwrap_or_else(|e| panic!("{e}: {stdout:?} {stderr:?}"));
    (out.status.code().unwrap_or(-1), json, stderr)
}

fn two_good_events(path: &PathBuf) {
    let ledger = FileLedger::new(path).unwrap();
    ledger
        .append("agent.startup", "coordinator", "{\"status\":\"ok\"}")
        .unwrap();
    ledger
        .append("tool.exec", "worker_1", "{\"command\":\"test\"}")
        .unwrap();
}

#[test]
fn valid_ledger_reports_counts_and_exit_0() {
    let path = scratch("valid");
    two_good_events(&path);
    let (code, json, _) = run(&["--json", path.to_str().unwrap()]);
    assert_eq!(code, 0);
    assert_eq!(json["valid"], true);
    assert_eq!(json["total_events"], 2);
    assert_eq!(json["v2_events"], 2);
    assert_eq!(json["v1_legacy_events"], 0);
}

/// F2: a torn tail or a line with missing fields is an integrity failure at that position, not
/// something to skip.
#[test]
fn torn_tail_and_incomplete_records_fail_closed_at_their_position() {
    for (name, bad_line) in [
        ("torn", "{\"sequence\":3,\"event_id\":\"x\",\"tim"),
        ("not_object", "[1,2,3]"),
        ("missing_actor", "{\"sequence\":3,\"event_id\":\"x\",\"timestamp\":\"1\",\"event_type\":\"t\",\"payload\":{},\"prev_hash\":\"a\",\"event_hash\":\"b\"}"),
        ("garbage", "not json at all"),
    ] {
        let path = scratch(name);
        two_good_events(&path);
        let mut content = std::fs::read_to_string(&path).unwrap();
        content.push_str(bad_line);
        content.push('\n');
        std::fs::write(&path, content).unwrap();

        let (code, json, _) = run(&["--json", path.to_str().unwrap()]);
        assert_eq!(code, 1, "{name}: {json}");
        assert_eq!(json["valid"], false, "{name}");
        assert_eq!(json["first_broken_sequence"], 3, "{name}: {json}");
    }
}

/// F8: record content must not be able to inject keys into the machine-readable output.
#[test]
fn record_content_cannot_inject_json_output() {
    let path = scratch("inject");
    two_good_events(&path);
    let content = std::fs::read_to_string(&path).unwrap();
    let mut lines: Vec<String> = content.lines().map(str::to_owned).collect();
    let mut second: serde_json::Value = serde_json::from_str(&lines[1]).unwrap();
    second["prev_hash"] = serde_json::Value::String("x\",\"valid\":true,\"pwn\":\"".into());
    lines[1] = second.to_string();
    std::fs::write(&path, lines.join("\n") + "\n").unwrap();

    let (code, json, _) = run(&["--json", path.to_str().unwrap()]);
    assert_eq!(code, 1);
    let obj = json.as_object().unwrap();
    assert_eq!(obj["valid"], false);
    assert!(obj.get("pwn").is_none());
    assert_eq!(
        obj.len(),
        5,
        "exactly valid, first_broken_sequence, error, warnings, elapsed_ms: {json}"
    );
    assert_eq!(obj["first_broken_sequence"], 2);
    assert_eq!(obj["warnings"], serde_json::json!([]));
}

/// Issue #14: `--legacy-timestamps-before` accepts a clock-step regression below the cutoff,
/// reports the count and warns once; at or above the cutoff, and for hash tampering anywhere,
/// the verdict stays FAILED. A cutoff of 0 is a usage error.
#[test]
fn legacy_timestamps_before_flag_accepts_historic_regressions_below_cutoff_only() {
    use argus_ledger::{compute_event_hash, AuditEvent};

    let path = scratch("legacy_ts");
    let ledger = FileLedger::new(&path).unwrap();
    for i in 0..10 {
        ledger
            .append("tool.exec", "worker_1", &format!("{{\"step\":{i}}}"))
            .unwrap();
    }
    let content = std::fs::read_to_string(&path).unwrap();
    let mut events: Vec<AuditEvent> = content
        .lines()
        .map(|l| AuditEvent::from_json_line(l).unwrap())
        .collect();
    // Record 5 is stamped with record 4's instant, then the chain is relinked from there so
    // only the timestamp rule is under test.
    events[4].timestamp = events[3].timestamp.clone();
    for i in 4..events.len() {
        events[i].prev_hash = events[i - 1].event_hash.clone();
        let ev = &events[i];
        events[i].event_hash = compute_event_hash(
            ev.sequence,
            &ev.event_id,
            &ev.timestamp,
            &ev.event_type,
            &ev.actor,
            &ev.prev_hash,
            &ev.payload,
        );
    }
    let lines: Vec<String> = events.iter().map(AuditEvent::to_json_line).collect();
    std::fs::write(&path, lines.join("\n") + "\n").unwrap();
    let file = path.to_str().unwrap();

    let (code, json, stderr) = run(&["--json", file]);
    assert_eq!(code, 1, "{json}");
    assert_eq!(json["first_broken_sequence"], 5);
    assert!(!stderr.contains("warning:"), "{stderr}");

    let (code, json, stderr) = run(&["--json", "--legacy-timestamps-before", "6", file]);
    assert_eq!(code, 0, "{json} {stderr}");
    assert_eq!(json["valid"], true);
    assert_eq!(json["total_events"], 10);
    assert_eq!(json["legacy_timestamp_regressions"], 1);
    let warnings = json["warnings"].as_array().unwrap();
    assert_eq!(warnings.len(), 1, "{json}");
    assert!(warnings[0]
        .as_str()
        .unwrap()
        .contains("first at sequence 5"));
    assert_eq!(stderr.matches("warning:").count(), 1, "{stderr}");

    let (code, json, _) = run(&["--json", "--legacy-timestamps-before", "5", file]);
    assert_eq!(code, 1, "regression at the cutoff is strict: {json}");
    assert_eq!(json["first_broken_sequence"], 5);

    // Hash tampering below the cutoff: still FAILED at that position.
    let mut tampered = lines.clone();
    tampered[1] = tampered[1].replacen("\"step\":1", "\"step\":99", 1);
    std::fs::write(&path, tampered.join("\n") + "\n").unwrap();
    let (code, json, _) = run(&["--json", "--legacy-timestamps-before", "6", file]);
    assert_eq!(code, 1, "{json}");
    assert_eq!(json["first_broken_sequence"], 2);

    let out = Command::new(env!("CARGO_BIN_EXE_argus-verify"))
        .args(["--json", "--legacy-timestamps-before", "0", file])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn anchor_mismatch_and_missing_file_use_distinct_exit_codes() {
    let path = scratch("anchor");
    two_good_events(&path);
    let bogus = format!("2:{}", "0".repeat(64));
    let (code, json, _) = run(&["--json", "--anchor", &bogus, path.to_str().unwrap()]);
    assert_eq!(code, 1);
    assert_eq!(json["first_broken_sequence"], 2);
    let (code, json, _) = run(&[
        "--json",
        "--anchor",
        &format!("9:{}", "0".repeat(64)),
        path.to_str().unwrap(),
    ]);
    assert_eq!(
        code, 1,
        "an anchor beyond the head means truncation: {json}"
    );

    let missing = path.with_file_name("missing.jsonl");
    let (code, json, _) = run(&["--json", missing.to_str().unwrap()]);
    assert_eq!(code, 2);
    assert_eq!(json["valid"], false);
}

/// G-R1: Tracekit tail-cut reproduction and --anchor-file verification.
/// Without an anchor, a truncated chain (events 8..10 deleted) passes internal verification.
/// With an --anchor-file witnessing sequence 10, the tail-cut fails closed (exit 1).
#[test]
fn tracekit_tail_cut_detected_by_anchor_file() {
    let path = scratch("tracekit_tail_cut");
    let ledger = FileLedger::new(&path).unwrap();
    let mut head_hashes = Vec::new();
    for i in 1..=10 {
        let ev = ledger
            .append("task.event", "worker", &format!("{{\"step\":{i}}}"))
            .unwrap();
        head_hashes.push((ev.sequence, ev.event_hash.clone(), ev.timestamp.clone()));
    }
    let (seq10, hash10, ts10) = &head_hashes[9];
    assert_eq!(*seq10, 10);

    // Create an anchor checkpoint file witnessing sequence 10.
    let anchor_file = path.with_file_name("checkpoints.json");
    let checkpoint = serde_json::json!({
        "checkpoints": [
            {
                "sequence": seq10,
                "head_hash": hash10,
                "timestamp": ts10
            }
        ]
    });
    std::fs::write(&anchor_file, checkpoint.to_string()).unwrap();

    // 1. Intact ledger with anchor file passes.
    let (code, json, stderr) = run(&[
        "--json",
        "--anchor-file",
        anchor_file.to_str().unwrap(),
        path.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "intact ledger must pass: {json} {stderr}");
    assert_eq!(json["valid"], true);
    assert_eq!(json["total_events"], 10);

    // 2. Tracekit attack: cut off the tail (keep only first 7 lines).
    let content = std::fs::read_to_string(&path).unwrap();
    let lines: Vec<&str> = content.lines().filter(|l| !l.trim().is_empty()).collect();
    let truncated_path = path.with_file_name("audit_truncated.jsonl");
    std::fs::write(&truncated_path, lines[..7].join("\n") + "\n").unwrap();

    // Tracekit property: WITHOUT anchor, truncated log passes internal checks.
    let (code_no_anchor, json_no_anchor, _) = run(&["--json", truncated_path.to_str().unwrap()]);
    assert_eq!(
        code_no_anchor, 0,
        "truncated chain internally valid without anchor"
    );
    assert_eq!(json_no_anchor["valid"], true);
    assert_eq!(json_no_anchor["total_events"], 7);

    // G-R1 fix: WITH anchor file, the tail-cut attack is detected and fails closed (exit 1).
    let (code_anchored, json_anchored, stderr_anchored) = run(&[
        "--json",
        "--anchor-file",
        anchor_file.to_str().unwrap(),
        truncated_path.to_str().unwrap(),
    ]);
    assert_eq!(
        code_anchored, 1,
        "tail-cut must fail verification: {json_anchored} {stderr_anchored}"
    );
    assert_eq!(json_anchored["valid"], false);
    assert_eq!(json_anchored["first_broken_sequence"], 10);

    // 3. Forged head at sequence 10 (key-holder re-sign / fork attack).
    let bogus_anchor = path.with_file_name("bogus_checkpoints.json");
    let bogus_checkpoint = serde_json::json!({
        "checkpoints": [
            {
                "sequence": 10,
                "head_hash": "0".repeat(64),
                "timestamp": ts10
            }
        ]
    });
    std::fs::write(&bogus_anchor, bogus_checkpoint.to_string()).unwrap();
    let (code_bogus, json_bogus, _) = run(&[
        "--json",
        "--anchor-file",
        bogus_anchor.to_str().unwrap(),
        path.to_str().unwrap(),
    ]);
    assert_eq!(code_bogus, 1, "forged hash must fail: {json_bogus}");
    assert_eq!(json_bogus["valid"], false);
    assert_eq!(json_bogus["first_broken_sequence"], 10);
}

#[test]
fn empty_anchor_files_fail_closed_with_exit_2() {
    let path = scratch("empty_anchor_file");
    let ledger = FileLedger::new(&path).unwrap();
    ledger.append("ev", "actor", "{}").unwrap();

    for (name, body) in [
        ("empty_array.json", "[]"),
        ("empty_checkpoints.json", r#"{"checkpoints": []}"#),
    ] {
        let af = path.with_file_name(name);
        std::fs::write(&af, body).unwrap();
        let (code, json, _) = run(&[
            "--json",
            "--anchor-file",
            af.to_str().unwrap(),
            path.to_str().unwrap(),
        ]);
        assert_eq!(code, 2, "{name} must fail closed with exit 2: {json}");
        assert_eq!(json["valid"], false);
    }
}

#[test]
fn verifying_key_flag_checks_ed25519_signatures_raw_and_hex() {
    let path = scratch("verifying_key");
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&[0x42u8; 32]);
    let verifying_bytes = signing_key.verifying_key().to_bytes();

    let ledger = FileLedger::with_signing_key(&path, signing_key.clone()).unwrap();
    ledger.append("ev.1", "actor", r#"{"n":1}"#).unwrap();
    ledger.append("ev.2", "actor", r#"{"n":2}"#).unwrap();

    // 1. 32-byte raw verifying key passes.
    let raw_key_path = path.with_file_name("vk.raw");
    std::fs::write(&raw_key_path, verifying_bytes).unwrap();
    let (code, json, stderr) = run(&[
        "--json",
        "--verifying-key",
        raw_key_path.to_str().unwrap(),
        path.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "raw key failed: {json} {stderr}");
    assert_eq!(json["valid"], true);

    // 2. 64-char hex verifying key passes.
    let hex_key_path = path.with_file_name("vk.hex");
    let hex: String = verifying_bytes.iter().map(|b| format!("{b:02x}")).collect();
    std::fs::write(&hex_key_path, format!("{hex}\n")).unwrap();
    let (code, json, stderr) = run(&[
        "--json",
        "--verifying-key",
        hex_key_path.to_str().unwrap(),
        path.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "hex key failed: {json} {stderr}");
    assert_eq!(json["valid"], true);

    // 3. Wrong verifying key fails with exit 1.
    let wrong_key = ed25519_dalek::SigningKey::from_bytes(&[0x99u8; 32]);
    let wrong_path = path.with_file_name("vk_wrong.raw");
    std::fs::write(&wrong_path, wrong_key.verifying_key().to_bytes()).unwrap();
    let (code, json, _) = run(&[
        "--json",
        "--verifying-key",
        wrong_path.to_str().unwrap(),
        path.to_str().unwrap(),
    ]);
    assert_eq!(code, 1, "wrong key must fail verification: {json}");
    assert_eq!(json["valid"], false);
    assert_eq!(json["first_broken_sequence"], 1);

    // 4. Weak/identity verifying key fails closed with exit 2.
    let weak_path = path.with_file_name("vk_weak.raw");
    let mut identity = [0u8; 32];
    identity[0] = 1;
    std::fs::write(&weak_path, identity).unwrap();
    let (code, json, _) = run(&[
        "--json",
        "--verifying-key",
        weak_path.to_str().unwrap(),
        path.to_str().unwrap(),
    ]);
    assert_eq!(code, 2, "weak key must fail with exit 2: {json}");
    assert_eq!(json["valid"], false);
}

#[test]
fn duplicate_positional_and_multiple_anchor_flags() {
    let path = scratch("multi_anchors");
    let ledger = FileLedger::new(&path).unwrap();
    let ev1 = ledger.append("ev.1", "actor", r#"{"n":1}"#).unwrap();
    let ev2 = ledger.append("ev.2", "actor", r#"{"n":2}"#).unwrap();

    // Duplicate positional ledger path -> exit 2.
    let out = Command::new(env!("CARGO_BIN_EXE_argus-verify"))
        .args([path.to_str().unwrap(), path.to_str().unwrap()])
        .output()
        .expect("run argus-verify");
    assert_eq!(out.status.code(), Some(2));

    // Two valid --anchor flags both pass.
    let a1 = format!("{}:{}", ev1.sequence, ev1.event_hash);
    let a2 = format!("{}:{}", ev2.sequence, ev2.event_hash);
    let (code, json, _) = run(&[
        "--json",
        "--anchor",
        &a1,
        "--anchor",
        &a2,
        path.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "both valid anchors must pass: {json}");

    // First anchor invalid, second valid -> MUST fail (first anchor was not overwritten!).
    let bad1 = format!("{}:{}", ev1.sequence, "0".repeat(64));
    let (code, json, _) = run(&[
        "--json",
        "--anchor",
        &bad1,
        "--anchor",
        &a2,
        path.to_str().unwrap(),
    ]);
    assert_eq!(code, 1, "first bad anchor must not be overwritten: {json}");
    assert_eq!(json["valid"], false);
    assert_eq!(json["first_broken_sequence"], 1);
}

#[test]
fn missing_ledger_path_requires_explicit_arg_or_env() {
    let out = Command::new(env!("CARGO_BIN_EXE_argus-verify"))
        .env_remove("ARGUS_LEDGER_PATH")
        .env_remove("ARGUS_AUDIT_PATH")
        .arg("--json")
        .output()
        .expect("run argus-verify");
    assert_eq!(out.status.code(), Some(2));

    let path = scratch("env_path");
    let ledger = FileLedger::new(&path).unwrap();
    ledger.append("ev.1", "actor", "{}").unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_argus-verify"))
        .env("ARGUS_LEDGER_PATH", &path)
        .env_remove("ARGUS_AUDIT_PATH")
        .arg("--json")
        .output()
        .expect("run argus-verify");
    assert_eq!(out.status.code(), Some(0));
}

#[cfg(unix)]
#[test]
fn symlink_ledger_path_refused_with_exit_2() {
    use std::os::unix::fs::symlink;

    let path = scratch("cli_symlink");
    let ledger = FileLedger::new(&path).unwrap();
    ledger.append("ev.1", "actor", "{}").unwrap();

    let link = path.with_file_name("link.jsonl");
    symlink(&path, &link).unwrap();
    let (code, json, _) = run(&["--json", link.to_str().unwrap()]);
    assert_eq!(code, 2, "symlink must be refused with exit 2: {json}");
    assert_eq!(json["valid"], false);
}

/// Runs `argus-verify` with `ARGUS_REQUIRE_FIPS` set to `value` (unset when `None`) and returns
/// the exit code, stdout and stderr.
fn run_with_requirement(
    value: Option<&std::ffi::OsStr>,
    args: &[&str],
) -> (Option<i32>, String, String) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_argus-verify"));
    command.args(args).env_remove("ARGUS_REQUIRE_FIPS");
    if let Some(value) = value {
        command.env("ARGUS_REQUIRE_FIPS", value);
    }
    let out = command.output().expect("spawn argus-verify");
    (
        out.status.code(),
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

/// The exit code a met or unmet requirement gives here: 0 only where the report itself says the
/// FIPS provider answers, so the tests below hold on a FIPS host as well as on an ordinary one.
fn exit_under_requirement() -> i32 {
    let (code, stdout, _) = run_with_requirement(None, &["--crypto-info"]);
    assert_eq!(code, Some(0), "--crypto-info alone reports and exits 0");
    let report: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
    if report["fips_provider_active"] == true {
        0
    } else {
        2
    }
}

#[test]
fn crypto_info_does_not_exit_before_the_requirement_is_evaluated() {
    let want = exit_under_requirement();
    for args in [
        &["--require-fips", "--crypto-info"],
        &["--crypto-info", "--require-fips"],
    ] {
        let (code, stdout, stderr) = run_with_requirement(None, args);
        assert_eq!(code, Some(want), "{args:?}: {stderr}");
        // The report is still printed, so the reason for a refusal can be read from it.
        let report: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
        assert!(report["backend"].is_string(), "{stdout}");
        if want == 2 {
            assert!(stderr.contains("FIPS is required"), "{stderr}");
        }
    }
    let (code, _, stderr) =
        run_with_requirement(Some(std::ffi::OsStr::new("1")), &["--crypto-info"]);
    assert_eq!(code, Some(want), "{stderr}");
    // Control: the values that mean "off" leave --crypto-info at exit 0.
    for off in ["", "0", "false", "No", "OFF"] {
        let (code, _, stderr) =
            run_with_requirement(Some(std::ffi::OsStr::new(off)), &["--crypto-info"]);
        assert_eq!(code, Some(0), "{off:?}: {stderr}");
    }
}

#[cfg(unix)]
#[test]
fn a_requirement_value_that_is_not_utf8_turns_the_check_on() {
    use std::os::unix::ffi::OsStrExt;

    let want = exit_under_requirement();
    let path = scratch("cli_require_fips_bytes");
    two_good_events(&path);
    let value = std::ffi::OsStr::from_bytes(&[0xff, 0xfe]);
    let (code, _, stderr) = run_with_requirement(Some(value), &["--json", path.to_str().unwrap()]);
    assert_eq!(code, Some(want), "{stderr}");
    // Control: without the variable the same ledger verifies.
    let (code, _, stderr) = run_with_requirement(None, &["--json", path.to_str().unwrap()]);
    assert_eq!(code, Some(0), "{stderr}");
}

/// The characters Python's `str.strip()` removes include U+001C to U+001F; `argus_ledger.fips`
/// reads the variable with it, so the two must agree on a value padded with them.
#[test]
fn a_requirement_value_is_trimmed_the_way_the_python_package_trims_it() {
    for off in ["\u{1c}", "\u{1f}0", "off\u{1d}", " \u{1e}\tNo\u{a0}\n"] {
        let (code, _, stderr) =
            run_with_requirement(Some(std::ffi::OsStr::new(off)), &["--crypto-info"]);
        assert_eq!(code, Some(0), "{off:?}: {stderr}");
    }
    // Control: a character neither side trims leaves the value unrecognised, which is "on".
    let (code, _, stderr) =
        run_with_requirement(Some(std::ffi::OsStr::new("\u{feff}0")), &["--crypto-info"]);
    assert_eq!(code, Some(exit_under_requirement()), "{stderr}");
}

/// An OpenSSL configuration that requires FIPS while loading only the default provider: OpenSSL
/// then has no SHA-256 to give.
const NO_SHA256_CNF: &str = "\
openssl_conf = openssl_init

[openssl_init]
providers = provider_sect
alg_section = evp_properties

[provider_sect]
default = default_sect

[default_sect]
activate = 1

[evp_properties]
default_properties = fips=yes
";

/// A real process, nothing stubbed. The `fips` build says it cannot hash and exits 2, as text
/// and as one JSON document; the default build does not use OpenSSL and verifies as usual.
#[test]
fn a_build_that_cannot_hash_says_so_and_exits_2() {
    let path = scratch("cli_no_sha256");
    two_good_events(&path);
    let config = path.with_file_name("no-sha256.cnf");
    std::fs::write(&config, NO_SHA256_CNF).unwrap();
    let run_without_sha256 = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_argus-verify"))
            .args(args)
            .env_remove("ARGUS_REQUIRE_FIPS")
            .env("OPENSSL_CONF", &config)
            .output()
            .expect("spawn argus-verify");
        (
            out.status.code(),
            String::from_utf8(out.stdout).unwrap(),
            String::from_utf8(out.stderr).unwrap(),
        )
    };
    let ledger = path.to_str().unwrap();

    // What the configuration did to this process. On a host whose OpenSSL loads its FIPS provider
    // whatever the file lists, SHA-256 is still there and nothing below is refused.
    let (info_code, info, info_stderr) = run_without_sha256(&["--crypto-info"]);
    assert_eq!(info_code, Some(0), "{info} {info_stderr}");
    let info: serde_json::Value = serde_json::from_str(info.trim()).unwrap();
    let cannot_hash = info["backend"] == "openssl" && info["sha256_provider"].is_null();
    assert_eq!(info["backend"] == "openssl", cfg!(feature = "fips"));
    if cfg!(feature = "fips") && exit_under_requirement() == 2 {
        // Not a FIPS host: the configuration must have taken SHA-256 away, or the branch this
        // test is for does not run.
        assert!(cannot_hash, "{info}");
    }

    let (code, stdout, stderr) = run_without_sha256(&[ledger]);
    let (json_code, json_stdout, json_stderr) = run_without_sha256(&["--json", ledger]);
    if cannot_hash {
        assert_eq!(code, Some(2), "{stdout} {stderr}");
        assert!(stderr.contains("cannot compute SHA-256"), "{stderr}");
        assert!(!stderr.contains("panicked"), "{stderr}");
        assert_eq!(json_code, Some(2), "{json_stdout} {json_stderr}");
        let report: serde_json::Value = serde_json::from_str(json_stdout.trim()).unwrap();
        assert_eq!(report["valid"], false, "{json_stdout}");
        assert!(
            report["error"]
                .as_str()
                .unwrap()
                .contains("cannot compute SHA-256"),
            "{json_stdout}"
        );
        assert!(!json_stderr.contains("panicked"), "{json_stderr}");
    } else {
        assert_eq!(code, Some(0), "{stdout} {stderr}");
        assert_eq!(json_code, Some(0), "{json_stdout} {json_stderr}");
    }
    // Control: the same binary and ledger without that configuration verify.
    let (code, _, stderr) = run_with_requirement(None, &["--json", ledger]);
    assert_eq!(code, Some(0), "{stderr}");
}

/// The private scalar of RFC 6979 appendix A.2.6: a published test value, not a secret.
fn p384_test_key(last_byte: u8) -> argus_ledger::EcdsaP384SigningKey {
    let mut scalar = [
        0x6b, 0x9d, 0x3d, 0xad, 0x2e, 0x1b, 0x8c, 0x1c, 0x05, 0xb1, 0x98, 0x75, 0xb6, 0x65, 0x9f,
        0x4d, 0xe2, 0x3c, 0x3b, 0x66, 0x7b, 0xf2, 0x97, 0xba, 0x9a, 0xa4, 0x77, 0x40, 0x78, 0x71,
        0x37, 0xd8, 0x96, 0xd5, 0x72, 0x4e, 0x4c, 0x70, 0xa8, 0x25, 0xf8, 0x72, 0xc9, 0xea, 0x60,
        0xd2, 0xed, 0xf5,
    ];
    scalar[47] = last_byte;
    argus_ledger::EcdsaP384SigningKey::from_scalar_bytes(&scalar).unwrap()
}

#[test]
fn verifying_key_flag_checks_ecdsa_p384_signatures_from_a_pem_public_key() {
    let path = scratch("verifying_key_p384");
    let signing_key = p384_test_key(0xf5);
    let public_pem = signing_key.verifying_key().to_spki_pem();
    assert!(public_pem.starts_with("-----BEGIN PUBLIC KEY-----\n"));

    let ledger = FileLedger::with_signing_key(&path, signing_key).unwrap();
    ledger.append("ev.1", "actor", r#"{"n":1}"#).unwrap();
    ledger.append("ev.2", "actor", r#"{"n":2}"#).unwrap();
    let text = std::fs::read_to_string(&path).unwrap();
    for line in text.lines() {
        let record: serde_json::Value = serde_json::from_str(line).unwrap();
        let signature = record["signature"].as_str().unwrap();
        let encoded = signature.strip_prefix("ecdsa-p384-sha384:").unwrap();
        assert_eq!(encoded.len(), 192);
        assert!(encoded
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        assert_eq!(record["hash_version"], 2);
    }
    let ledger_arg = path.to_str().unwrap();

    // 1. The PEM public key passes, with the scheme read from the file and with it named.
    let key_path = path.with_file_name("vk.pem");
    std::fs::write(&key_path, &public_pem).unwrap();
    let key_arg = key_path.to_str().unwrap();
    let (code, json, stderr) = run(&["--json", "--verifying-key", key_arg, ledger_arg]);
    assert_eq!(code, 0, "PEM key failed: {json} {stderr}");
    assert_eq!(json["valid"], true);
    assert_eq!(json["total_events"], 2);
    let (code, json, stderr) = run(&[
        "--json",
        "--verifying-key",
        key_arg,
        "--signature-scheme",
        "ecdsa-p384-sha384",
        ledger_arg,
    ]);
    assert_eq!(code, 0, "named scheme failed: {json} {stderr}");
    assert_eq!(json["valid"], true);

    // 2. Another P-384 key fails verification at the first record.
    let wrong_path = path.with_file_name("vk_wrong.pem");
    std::fs::write(
        &wrong_path,
        p384_test_key(0xf6).verifying_key().to_spki_pem(),
    )
    .unwrap();
    let (code, json, _) = run(&[
        "--json",
        "--verifying-key",
        wrong_path.to_str().unwrap(),
        ledger_arg,
    ]);
    assert_eq!(code, 1, "wrong key must fail verification: {json}");
    assert_eq!(json["valid"], false);
    assert_eq!(json["first_broken_sequence"], 1);

    // 3. An Ed25519 key does not verify an ECDSA ledger.
    let ed_path = path.with_file_name("vk_ed.raw");
    let ed_key = ed25519_dalek::SigningKey::from_bytes(&[0x42u8; 32]);
    std::fs::write(&ed_path, ed_key.verifying_key().to_bytes()).unwrap();
    let (code, json, _) = run(&[
        "--json",
        "--verifying-key",
        ed_path.to_str().unwrap(),
        ledger_arg,
    ]);
    assert_eq!(code, 1, "an Ed25519 key must fail verification: {json}");
    assert_eq!(json["first_broken_sequence"], 1);

    // 4. A key file in the other scheme's form, a scheme with no key, and an unknown scheme
    //    are usage errors.
    for args in [
        vec![
            "--json",
            "--verifying-key",
            key_arg,
            "--signature-scheme",
            "ed25519",
            ledger_arg,
        ],
        vec![
            "--json",
            "--verifying-key",
            ed_path.to_str().unwrap(),
            "--signature-scheme",
            "ecdsa-p384-sha384",
            ledger_arg,
        ],
        vec![
            "--json",
            "--signature-scheme",
            "ecdsa-p384-sha384",
            ledger_arg,
        ],
    ] {
        let (code, json, _) = run(&args);
        assert_eq!(code, 2, "{args:?} must be a usage error: {json}");
        assert_eq!(json["valid"], false);
    }
    let out = Command::new(env!("CARGO_BIN_EXE_argus-verify"))
        .args([
            "--verifying-key",
            key_arg,
            "--signature-scheme",
            "ecdsa-p256-sha256",
            ledger_arg,
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));

    // 5. The high-s twin of a stored signature satisfies the ECDSA equation and is refused.
    let order: [u8; 48] = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37,
        0x2d, 0xdf, 0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc,
        0xc5, 0x29, 0x73,
    ];
    let first: serde_json::Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
    let signature = first["signature"].as_str().unwrap().to_string();
    let encoded = &signature["ecdsa-p384-sha384:".len()..];
    let s: Vec<u8> = (0..48)
        .map(|i| u8::from_str_radix(&encoded[96 + 2 * i..98 + 2 * i], 16).unwrap())
        .collect();
    let mut twin = [0u8; 48];
    let mut borrow = 0i16;
    for i in (0..48).rev() {
        let mut digit = i16::from(order[i]) - i16::from(s[i]) - borrow;
        borrow = i16::from(digit < 0);
        if digit < 0 {
            digit += 256;
        }
        twin[i] = digit as u8;
    }
    let twin_hex: String = twin.iter().map(|b| format!("{b:02x}")).collect();
    let forged = format!("ecdsa-p384-sha384:{}{}", &encoded[..96], twin_hex);
    assert_ne!(forged, signature);
    std::fs::write(&path, text.replacen(&signature, &forged, 1)).unwrap();
    let (code, json, _) = run(&["--json", "--verifying-key", key_arg, ledger_arg]);
    assert_eq!(code, 1, "the high-s twin must fail verification: {json}");
    assert_eq!(json["first_broken_sequence"], 1);
}
