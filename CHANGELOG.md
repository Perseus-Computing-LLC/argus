# Changelog

All notable changes to `argus` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0-alpha.16] - 2026-12-24

### Changed
- **`argus-hook` starts in about 28 ms instead of about 96 ms** (CPython 3.12 with compiled bytecode, one
  `PreToolUse` event, process start to exit; the bare interpreter is 8 to 9 ms of that). The hook runs
  once per tool call, twice with the post event, so this is paid on every call. Nothing on the append
  path imports pydantic or `cryptography` any more:
  - `import argus_ledger` resolves its public names on first use (PEP 562). Every import that worked
    before still works, including `from argus_ledger import *` and `argus_ledger.ledger` without an
    explicit submodule import. `AuditEvent`, `ChainAnchor`, `ChainVerificationReport` and the ProofWeave
    classes load pydantic when first touched.
  - Until a model is first used in the process (an append through `AppendOnlyLedger.append`, a
    verify, or any read of a model name), the three model names are not yet globals of
    `argus_ledger.ledger`, `argus_ledger.hasher` and `argus_ledger.protocols`. In that state a star
    import of one of those modules leaves the three names out, `dir()` and `inspect.getmembers()` on
    it do not list them, and `typing.get_type_hints` on a function annotated with one raises
    `NameError`. All of it works from the first use on, and `import argus_ledger.models` up front
    restores the old behaviour. `from argus_ledger.ledger import AuditEvent` (and the same from
    `hasher` and `protocols`), `hasattr` and attribute access work at any time. A name patched or
    assigned in one of those modules before the models load keeps the assigned value, and
    `unittest.mock.patch` restores the real class when it ends.
  - A tail record with `sequence` 0 is still refused, now with the text `sequence must be at least 1`
    and a `ValueError` cause where it carried pydantic's text and a `ValidationError`.
  - `AppendOnlyLedger.append` is now a wrapper around one internal writer that returns the stored record
    as a dict; `argus-hook` calls that writer directly. There is still one writer and one tail gate.
  - The stored line is produced by the standard library and is byte-identical to what
    `AuditEvent.model_dump_json()` wrote; the tail gate accepts exactly the lines the reader accepts.
    `tests/test_fast_append.py` holds both, and holds the hook to working with pydantic unimportable.
- `docs/claude-code.md` gave about 340 ms per hook call. That was measured in a shell with
  `PYTHONDONTWRITEBYTECODE=1`, where every module is recompiled on every run, and overstated the cost
  of `0.1.0a15` by about 3.5 times. The page now gives both versions measured the same way.

### Added
- **`argus-verify-py`: the chain verifier as a console script of the Python package**, so a ledger can be
  checked wherever `argus-hook` is installed, with no Rust toolchain. Exit codes are those of the Rust
  `argus-verify` binary (0 valid, 1 integrity violation, 2 usage or file error, including FIPS required
  and absent), and `--anchor <SEQ>:<HASH>` (repeatable), `--anchor-file <PATH>` and
  `--legacy-timestamps-before <SEQ>` mean what they mean there, with these differences: a malformed
  anchor hash is a usage error (2) where the Rust binary reports a mismatch (1), `--anchor=VALUE` is
  accepted, and with no ledger named the hook's default is checked where the Rust binary exits 2.
  Exit 1 is given only for a verdict: a pydantic that fails to import, like any other reason no
  verdict was reached, exits 2, and a closed, broken or full stdout or stderr loses text but never
  changes the code. Options cannot be abbreviated. `--json` prints the Python package's
  report with `ledger`, `anchors_checked`, `head_sequence` and `warnings` added; its keys are not the
  Rust binary's. With `--json`, an exit of 2 prints `{"valid": false, "error": ..., "error_detail": ...}`
  with `error` one of `usage`, `io` or `environment`. The ledger is the argument, else `--ledger`, else
  `ARGUS_LEDGER_PATH`, else `ARGUS_AUDIT_PATH` (an empty variable counts as unset), else the hook's
  default; naming it twice or as an empty string is a usage error,
  and the verdict names the file that was checked. On success it prints the head as `SEQ:HASH`, the
  value to keep as the next anchor. It never creates or writes anything and leaves the ledger's mode
  alone, refuses an empty anchor set, and does not check signatures. The name differs from the Rust
  binary so that a PATH or image holding both keeps both. Also `python -m argus_ledger.verify_cli`.
- `AppendOnlyLedger(..., tighten_mode=False)` opens a ledger without making the file owner-only, for
  a reader that must change nothing about it. `argus-verify-py`, `argus-mcp` and `argus-export` use
  it; a writer still tightens the mode. For `argus-mcp` and `argus-export` this is a change: until
  now, opening a ledger to read it cleared the group and other permission bits, which also changed
  the file's `ctime` and could lock out a collector reading through group permission.
- With pydantic unimportable, `head()`, `len()`, `iter_events()` and `get_event()` raise the
  `ImportError`. They reported an intact file as `LedgerCorruptionError: Malformed ... record`.
- `argus-hook --help` and `argus-verify-py --help` print on a terminal whose encoding cannot show the
  default path: the path is written in ASCII with escapes.
- `argus_ledger.constants` holds `GENESIS_PREV_HASH` and `CURRENT_HASH_VERSION`; `argus_ledger.models`
  and the package still export both.

## [0.1.0-alpha.15] - 2026-12-07

### Added
- **SIEM export: `argus-export` (Python, `argus_ledger.siem`).** Reads a ledger through
  `AppendOnlyLedger.iter_events()` and never writes to it. Each record becomes an RFC 5424 syslog
  message (SD-ID `argus@32473`, a documentation enterprise number to replace with your own; payload
  as BOM + canonical JSON), a CEF v0 line, or an OCSF 1.3.0 API Activity (6003) object. Syslog goes
  to a file/stdout, UDP, TCP with RFC 6587 octet counting, or TLS (RFC 5425) with a CA you supply;
  CEF and OCSF go to a file or stdout. Every format carries `sequence`, `event_hash`, `prev_hash`,
  `hash_version` and the signature scheme; full signatures only with `--include-signature`.
  `--verify` refuses to export (exit 1) when the hash chain is broken. Format-1 and format-2
  records export alike, mixed in one ledger. The field mapping, severity mapping, escaping and the
  vendored OCSF 1.3.0 attribute requirements are in `docs/siem-export.md`. Tested against local
  loopback stand-in collectors (UDP, TCP, TLS) in the test suite, not against any SIEM product.
  Standard library only; no new dependencies.

### Fixed
- `AppendOnlyLedger(signing_key=...)` without the ECDSA scheme now refuses any PEM private key
  block, not only the three labels named in 0.1.0-alpha.14. An RSA (`RSA PRIVATE KEY`), DSA or
  OpenSSH private key file was still taken as raw HMAC key material. Found in the independent
  audit of 0.1.0-alpha.14.

## [0.1.0-alpha.14] - 2026-12-07

### Fixed
- **ECDSA P-384 key-parsing and scheme-guard hardening.**
  - `AppendOnlyLedger(signing_key=...)` now refuses PEM private keys (`PRIVATE KEY`,
    `ENCRYPTED PRIVATE KEY`, `EC PRIVATE KEY`) unless `signature_scheme="ecdsa-p384-sha384"` is
    named, preventing callers from accidentally opening an HMAC ledger keyed with PEM bytes.
  - `_ecdsa_p384_private_key_object` now enforces strict single-block PEM framing matching the
    Rust crate (rejecting concatenated PEM blocks and leading/trailing non-whitespace text).
- **Tests: all remaining Ed25519-dependent tests now skip cleanly under OpenSSL providers that do
  not offer Ed25519.** Includes `tests/rv1110_v1_ed25519_verifier_split.py` plus the 19 tests across
  `test_signing.py`, `test_hash_format.py`, `test_native_verifier.py`, `test_code_review_20261201.py`,
  and the `review1_*` regression files, while preserving SHA-256 and HMAC assertions.

## [0.1.0-alpha.13] - 2026-12-06

### Added
- **Signature scheme `ecdsa-p384-sha384`: ECDSA over NIST P-384 with SHA-384.** A third scheme beside
  HMAC-SHA256 and Ed25519, for hosts whose OpenSSL provider does not offer Ed25519 (the RHEL 9 FIPS
  provider is one; see `docs/fips.md`). A signature is `ecdsa-p384-sha384:` and 192 lowercase hex digits,
  `r` then `s` at 48 bytes each (IEEE P1363), with `s` in the lower half of the group order. Signing
  lowers `s`; verification refuses the upper twin, uppercase hex, DER and any other length, so a signed
  record has one valid form. The record format is unchanged (`hash_version` 2) and the signed bytes are
  the ones the other schemes sign.
  - Python: `AppendOnlyLedger(path, signing_key=private_pem, signature_scheme="ecdsa-p384-sha384")` and
    `AppendOnlyLedger(path, verify_key=public_key, signature_scheme="ecdsa-p384-sha384")`; new
    `ecdsa_p384_public_key`, `ecdsa_p384_public_key_bytes`, `ecdsa_p384_public_key_pem`,
    `sign_event_hash_ecdsa_p384`, `verify_signature_ecdsa_p384`, `ECDSA_P384_SCHEME`, and
    `verify_signature(..., scheme="ecdsa-p384-sha384")`. `signature_scheme` also accepts `"hmac"` and
    `"ed25519"`, which mean what `signing_key` alone and `use_ed25519=True` already meant.
  - Rust: `EcdsaP384SigningKey`, `EcdsaP384VerifyingKey`, and the `SigningKey` / `VerifyingKey` enums
    that carry either scheme. The default build signs and verifies with RustCrypto `p384`; the `fips`
    build asks the system OpenSSL. `CryptoBackendInfo` gains `ecdsa_p384_available`.
  - `argus-verify --verifying-key public.pem` reads the scheme from a PEM public key, and
    `--signature-scheme ed25519|ecdsa-p384-sha384` names it. `--crypto-info` reports
    `ecdsa_p384_available`.
  - `argus_ledger_native.verify_lines(..., scheme=...)`; the default stays `"ed25519"`.
  - Keys: an unencrypted PEM PKCS#8 private key and a PEM SubjectPublicKeyInfo public key at a file or
    command line, the 97-byte uncompressed point in memory. Other curves, compressed points, points off
    the curve, encrypted keys and a private key in place of a public one are refused.
  - `require_fips=True` opens an `ecdsa-p384-sha384` ledger where the provider offers the scheme and
    raises `FipsRequiredError` where it does not (`argus_ledger.fips.ecdsa_p384_available()`).
- `tests/vectors/ecdsa_p384_sha384`: a ledger with records signed by the Python package, by the default
  Rust build and by the `fips` Rust build, with signatures that must not verify. The Rust tests (both
  builds) and the Python tests (Python loop, native extension, `argus-verify`) all check it.

### Changed
- **Rust API:** `VerificationPolicy.verifying_key` is `Option<VerifyingKey>` (an enum over Ed25519 and
  ECDSA P-384) where it was `Option<ed25519_dalek::VerifyingKey>`. An existing caller adds `.into()`:
  `verifying_key: Some(key.into())`. `InMemoryLedger::with_signing_key` and
  `FileLedger::with_signing_key` take `impl Into<SigningKey>`, so an `ed25519_dalek::SigningKey` is
  still accepted as it is.
- `AppendOnlyLedger(signing_key=...)` refuses a PEM public key as an HMAC secret. It was accepted
  before, which made a ledger anyone holding the public key could sign.

### Fixed
- `tests/rv1110_signed_record_malleable.py` and `tests/rv1110_v1_ed25519_verifier_split.py` derived an
  Ed25519 public key while being imported. Under a provider without Ed25519 that raised, and pytest
  stopped at collection. The key is now derived only where Ed25519 is offered, and the tests that need
  it are skipped there.

## [0.1.0-alpha.12] - 2026-12-06

### Added
- **Opt-in `fips` Cargo feature and `require_fips`.** With `--features fips` the crate, `argus-verify` and
  `argus_ledger_native` do SHA-256, Ed25519 and random bytes through the system OpenSSL 3 `libcrypto`,
  linked dynamically (never vendored), so on a host in FIPS mode the host's FIPS provider does the work.
  `argus-verify --crypto-info` prints which implementation and provider answer; `argus-verify --require-fips`,
  `AppendOnlyLedger(..., require_fips=True)` and `ARGUS_REQUIRE_FIPS=1` refuse to run unless the process is
  in FIPS mode: `argus-verify` checks that the provider named `fips` answers, and the Python check, which
  cannot see the provider's name, checks that OpenSSL reports FIPS mode and computes SHA-256 under it.
  Where the provider does not offer Ed25519, signing and verifying fail; nothing else signs or verifies
  in its place. `argus-verify` reads `ARGUS_REQUIRE_FIPS` the way the Python package does, including
  the characters trimmed around the value, where Python reads the environment as UTF-8 (with another
  filesystem encoding, a value padded with a non-ASCII space can read as on to one and off to the
  other). The default build is unchanged and links no OpenSSL. Argus
  is not a validated module; [docs/fips.md](docs/fips.md) says what is and is not covered.
- **`argus-hook`: Claude Code hooks.** A console script for Claude Code's `PreToolUse`, `PostToolUse` and
  `PostToolUseFailure` hooks. It appends `tool_authorization` / `tool_execution` events in the shape the Hermes
  plugin writes: tool name, argument names, a keyed argument digest, outcome, duration, session reference,
  a `gateway_ref` pairing the two events of a call, and harness name and version. Argument values and tool output
  are never stored. Fails open by default; `--fail-closed` blocks a tool call whose `PreToolUse` event cannot be
  recorded. The digest key file is created atomically, so concurrent first-use hooks agree on one key.
- **`argus-mcp`: read-only MCP server.** Two tools, `argus_verify` (whole chain, optional anchor, optional
  `legacy_timestamps_before`) and `argus_tail` (last N events). It has no append tool.
- `docs/claude-code.md`: settings and MCP registration, the failure policy, and the measured cost per call.

## [0.1.0-alpha.11] - 2026-12-01

### Added
- **Prebuilt `argus-ledger-native` wheels on PyPI.** Release builds now ship `abi3-py311` wheels for Linux
  `x86_64`, Linux `aarch64`, macOS `universal2`, and Windows `x86_64` alongside the pure-Python `argus-ledger`
  wheel (installable via `pip install "argus-ledger[native]==0.1.0a11"`).
- **`argus-verify` CLI enhancements.** Added `--verifying-key`, repeatable `--anchor`, and `LOCK_SH` read
  coordination.

### Security & Reliability Fixes
- **Rust `FileLedger` durability & safety parity.** Ported naming-chain ancestor directory fsyncs, fd-based
  `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` opens with `S_ISREG` checks, `0o700`/`0o600` creation modes,
  post-`LOCK_EX` `(st_dev, st_ino)` re-verification, foreign non-ledger file refusal in `prepare_tail`, and
  `NAME_MAX` sidecar clamping.
- **`argus-verify` fail-closed defaults.** Removed hardcoded `/opt/data/runtime/argus/audit.jsonl` defaults from
  the CLI and examples; fail closed (exit `2`) on empty `--anchor-file`, duplicate paths, symlinks/FIFOs, or
  missing ledger path/env.
- **Rotation, overflow, and reader-race fixes.** Invalidated Rust `SparseIndex` on file rotation/shrink,
  rejected malformed tail timestamps and `u64::MAX` sequence/timestamp overflow, failed closed on non-Unix lock
  helpers, closed Python `_PrefixReader` torn-tail races under `LOCK_SH`, enforced `O_NOFOLLOW` on reads/verify/
  `load_key`, and aligned native PyO3 off-curve 32-byte `verifying_key` handling with pure Python.
- **Packaging, security advisory, & CI.** Fixed hatchling wheel packaging to include both `argus_ledger` and
  `argus` compatibility shims; updated `curve25519-dalek` `5.0.0 -> 5.1.0` (`RUSTSEC-2026-0620`); fixed
  `RAGTriadBinding` integer basis-point payloads and `_monotonic_utc_iso` integer `divmod`; enabled collection
  of all `review1_*.py` and `rv1110_*.py` regression suites in CI and release workflows.

## [0.1.0-alpha.10] - 2026-11-30

### Changed (two behaviour changes; details in `changes/area_input_validation.md`)

- `AppendOnlyLedger.load_key()` returns the key file's bytes exactly as stored. It used to strip
  leading and trailing whitespace, which corrupted raw random keys. A key file written with a
  trailing newline has to be rewritten without it, or records signed with the stripped key no
  longer verify under the key `load_key` returns.
- `RAGTriadBinding.evaluation_seal` covers `triad_harmonic_mean` and seals every score at full
  precision. The seal is domain-tagged, so seals made by earlier versions do not match.

### Fixed (reviews of 2026-11-17 and 2026-11-27, `review_notes/R1.md`)

Ledger records written by earlier versions verify as before.

- Crash consistency: every `append()` flushes the directories that name the ledger file, from its
  directory up to the root of its filesystem, before it writes a record. The flush used to run only
  in the call that created the file, so a writer stopped between the create and the flush left a
  file whose name was never flushed while later appends still returned success. A flush that is
  attempted and fails now fails the append with the file unchanged.
- Ledger paths: `str`, `bytes` and `os.PathLike` paths are accepted; a symlink at the ledger path
  is not followed; `append()` writes only to a regular file; directories that `append()` creates
  are 0700; a file whose last bytes are not a record or the start of one is refused instead of
  cut; the torn-tail sidecar name is shortened when it would pass 255 bytes; `verify_chain()`
  answers `valid=False` and `head()` / `iter_events()` raise for a path that is not a regular file.
- Identifiers and keys: `event_type` and `actor` must match their grammar exactly (a trailing
  newline no longer passes); a caller-supplied `event_id` must be 1-256 bytes of printable ASCII;
  a payload with integer keys is stored with those keys as strings and verifies; signing and
  verify keys must be bytes-like, and the signature checks return `False` for a key that is not.
- ProofWeave and Praxa: `evaluate_proposal()` rejects an intent with no named action; bindings
  refuse object keys that would hash differently once stored as JSON; `step_index` and
  `timestamp_epoch_ms` must be ints of 0 or more; `create_blinded_commitment()` needs a dict
  payload and a bytes salt of at least 16 bytes.

## [0.1.0-alpha.9] - 2026-11-11

### Fixed (review of 2026-11-10, `review_notes/R3.md`)

Records written by earlier versions verify as before, with one intended difference (R3-8).

- R3-1: `append()` refuses a payload with object keys that are not strings (`PayloadError`).
  Integer keys are still accepted where storing them as text keeps their order (`{7: 1}`); a
  dict such as `{2: .., 10: ..}` used to be written and could never be verified.
- R3-2: both writers refuse a payload nested deeper than 112 levels (`MAX_PAYLOAD_DEPTH`, the
  payload object is level 1) before writing. The Python writer used to store deeper payloads
  that its own reader then could not parse, which blocked every later append.
- R3-3: both verifiers read stored payloads up to 127 levels (`MAX_STORED_PAYLOAD_DEPTH`) and
  reject deeper ones, instead of the Python verifier accepting what the Rust one refused.
- R3-4: an append whose write fails part-way is cut back to the pre-append length under the
  writer lock, in both writers. If that cut fails the error says the tail needs recovery.
- R3-5: both verifiers reject a record with a repeated member, at any depth. The repeated
  value was text that no hash or signature covered.
- R3-6: both verifiers reject a record with an unknown member, a `sequence` or `hash_version`
  that is not an integer token, or a `hash_version` other than 1 or 2.
- R3-7: one timestamp grammar in both verifiers: ASCII digits only, no sign inside a field,
  no trailing newline, no year 0000. A malformed timestamp is reported, not raised.
- R3-8: an Ed25519-signed format-1 record is checked against the bare event hash by the Rust
  verifier as well, so it now verifies there as it does in Python (was: rejected).
- R3-9: an incomplete record after the last newline no longer blocks the ledger. The next
  `append()` copies those bytes to `<ledger>.torn-<offset>-<UTC time>` (0600, fsynced), removes
  them and appends. Verifiers never repair anything and keep reporting the fragment. If the
  copy cannot be written, nothing is removed and the append fails.
- R3-10: a line that is not valid UTF-8 is a malformed record at its position for every reader
  (`argus-verify` exit 1); `verify_chain()` no longer raises `UnicodeDecodeError`.
- R3-11: one line framing for every reader: records end at LF only; spaces, tabs and CRs at the
  ends of a line are dropped; any other line must parse. Bytes such as 0x0C, 0x1C, U+0085 and
  U+00A0 are no longer "blank" to some readers, and a CR or LF inside a record is rejected.
- R3-12: the first append flushes the directory entry of the file it creates, and of any
  directory it creates, in both writers.
- R3-13: the Rust verifier writes a float of a format-1 payload the way Python's `repr` does
  (`1e-05`, `1e+16`), so historic float payloads get the same verdict from both verifiers.
- R3-14: constructing a ledger object no longer creates the file or its directories; the first
  append does. `verify_chain()` on a missing path reports `valid=False` (Python) or returns an
  error (Rust `FileLedger`), instead of creating an empty file and calling it valid.
- R3-15: `MerkleMountainRange.append()` is incremental (about two hashes per append) instead
  of recomputing every peak from all leaves.
- R3-16: `MerkleMountainRange` hashes leaves (`0x00`), interior nodes (`0x01`) and the root
  (`0x02`, with the leaf count) differently, so different leaf sets cannot share a root.
  **Every root and peak this class produces changes.** The module is experimental and nothing
  in the ledger format depends on it.
- R3-17: both verifiers reject the integer token `-0` in a stored payload (no writer emits it).
- R3-18: `verify_chain()` with the native extension no longer raises `OverflowError` for an
  anchor sequence or `legacy_timestamps_before` above 2**64-1; it gives the Python verdict.
- R3-19: an append whose `fsync` fails is cut back as in R3-4, so a reported failure never
  leaves a chained record behind.
- R3-20: both verifiers reject a record whose payload is not a JSON object.

### Added

- `bindings/python`: `argus_ledger_native`, a pyo3 extension over the crate's `ChainVerifier`
  (`verify_lines`), `AuditEvent::to_json_line` (`canonical_json_line`) and `crate_version` (#15).
  Optional; the pure-Python package does not depend on it. It is not on PyPI in this release:
  build it from `bindings/python` with `maturin build --release --locked`.
- `AppendOnlyLedger.verify_chain` runs through the extension when it is importable, for unsigned and
  Ed25519-signed ledgers, and through the Python loop otherwise, for HMAC-signed ledgers (the crate has
  no HMAC scheme), or when `ARGUS_LEDGER_PURE_PYTHON=1` is set. `ChainVerificationReport.verifier`
  (`"python"` | `"native"`) names the path taken. Parse failures keep the Python wording.
- Cross-verifier matrix: a `python_native` column (80 cells + the legacy-cutoff section). CI builds and
  installs the extension before pytest; with `CI=true` a missing extension fails the native tests.

## [0.1.0-alpha.8] - 2026-10-28

Repair set from the 2026-10-28 review. Finding ids refer to that review. Verifiers written for alpha.7 and
earlier accept this release's ledgers; the writer gates (F6/F7) and the strict timestamp rule (F5) are the
behavioural changes to read before upgrading a host that appends to an existing ledger (see #14).

### Added
- **#14:** accept-as-historic timestamp cutoff for ledgers written before the strictly-increasing
  timestamp rule (F5). `argus-verify --legacy-timestamps-before <seq>`, Python
  `verify_chain(legacy_timestamps_before=seq)` and Rust
  `VerificationPolicy::legacy_timestamps_before: Option<u64>` apply one rule: below `seq`, a
  timestamp that is not strictly after its predecessor's is counted in the report's
  `legacy_timestamp_regressions` and reported once (report `warnings`; CLI `warnings` JSON array
  and one stderr line; Python `UserWarning`) instead of failing the chain. Hashes, `prev_hash`
  links, sequence continuity, malformed timestamps and malformed lines stay strict, and the
  strict rule applies from `seq` onwards. `seq` must be at least 1; unset, behaviour is unchanged.
  The cross-language matrix test covers a regression at sequence 5 of 10 under no cutoff, cutoff
  6 and cutoff 5, and hash tampering below the cutoff, across every writer and verifier.
  `argus-verify --json` output now always carries `warnings` (and `legacy_timestamp_regressions`
  on success).

### Fixed
- **F1 (critical):** Rust `AuditEvent::to_json_line` built the record line with `format!`, so an
  actor containing `"` or `\` (both ASCII-graphic, so accepted by `validate_identifiers`) produced
  a line no reader could parse, after which every append and every verifier failed on an honest
  ledger. Every string field is now serialized through serde_json; the payload is spliced in
  verbatim as a `RawValue` (it is already canonical JSON and the hash commits to those bytes).
  Field order and `"signature":null` are unchanged, so existing records and the Python writer stay
  byte-identical. `validate_identifiers` now also rejects `"` and `\` in `actor`.
- **F2 (high):** `argus-verify` skipped any line it could not parse and reported a torn or
  vandalised tail as a valid chain. Every non-blank line must now parse as a complete record, or
  the verdict is FAILED at that file position (exit 1). The position is counted, never read from
  the record.
- **F3 (high):** `verify_chain` (Python) and `FileLedger::verify_chain` (Rust) read the whole
  file into memory before checking the first record. Both now verify in one streaming pass with
  one record resident; `VerificationPolicy::verify_stream` and `ChainVerifier` are the Rust
  entry points and `argus-verify` uses them too.
- **F5 (high):** one timestamp contract across all writers and verifiers: timestamps are
  strictly increasing when compared as instants. Rust parses RFC 3339 with any UTC offset
  (`+05:00`, `Z`, none) via `split_utc_offset`; `parse_timestamp_nanos` is public. The Python
  writer takes `max(now, last + 1 µs)` under the append lock (production showed clock-step
  regressions) and keeps its RFC 3339 `+00:00` format. Python `verify_chain` applies the same
  strictly-increasing check as the Rust library and CLI. A cross-language matrix test runs
  {Python, Rust} writer × {Python verify, Rust library, `argus-verify`} over equal timestamps,
  offsets, torn tails, empty actors and 2^53-1 integers; every cell must agree.
- **F17:** `AuditEvent` carries `hash_version` (absent parses as 1, as in Python); the Rust
  verifier recomputes each record's hash in its own format, so legacy format-1 records verify
  and a relabelled record cannot. `ChainVerificationReport.legacy_events` counts them.
- **F8:** `argus-verify --json` output is built with serde_json; record content can no longer
  inject keys into it.
- **F16:** `FileLedger::all_events` no longer "unlocks" a different file descriptor.
- **F4:** the 0.1.0-alpha.7 entry below no longer claims exponent-form floats verify in Rust.

### Changed
- **F6/F7:** the Python writer applies the Rust identifier grammar (`validate_identifiers`:
  same regex, 256-byte cap, raises `IdentifierError`) and refuses payload integers outside
  ±(2^53-1) (`IntegerRangeError`), non-object payloads and canonical encodings over 1 MiB
  (`PayloadError`). `reject_float_payload` is renamed `validate_payload`; the old name is kept as
  an alias. `FloatPayloadError` now subclasses `PayloadError`.
- **F15:** CI builds the Rust crate (debug and release) in the Python job before pytest; with
  `CI=true` the cross-language tests fail instead of skipping when the artifacts are missing.
- **F14:** README throughput figures are labelled in-memory / verify-phase-only.
- **F11:** `argus_ledger.proofweave` is marked experimental (`RAGTriadBinding` emits floats the
  ledger refuses).
- `argus-verify --benchmark` measures open+parse+verify per iteration and says so.
- Rust sources are `cargo fmt` formatted and clippy-clean, so the Rust CI job can pass.

## [0.1.0-alpha.7] - 2026-10-27

### Security / correctness note — float payloads and the Rust verifier (found 2026-10-27)
On a production ledger of 32,908 events, `argus-verify 0.1.0-alpha.6` reported
`Event hash mismatch at seq 30936` while the Python `verify_chain()` passed. The record's payload held
`"top_score": -9.865914147294541`, written by the Python library (shortest round-trip repr, 16 digits).
serde_json's default float parser is not correctly rounded; it read the value as `-9.86591414729454`,
re-serialized it that way, and the payload digest changed. 41 of the 32,908 events carried floats
(22 `tool_execution` from the Kibisis plugin's `top_score`, 19 `tci.self_improvement_cycle`). The chain
itself was intact: this was a verifier defect, not tampering, but it meant the released Rust verifier
could not independently confirm a ledger the Python library had written.

### Fixed
- `argus-verify` builds `serde_json` with `float_roundtrip`, so float payloads whose shortest
  round-trip repr has 16-17 significant digits (such as `-9.865914147294541` above) parse exactly
  and verify again. Kept permanently: the ledger is append-only.
- **Not fixed by this (corrected 2026-10-28):** `float_roundtrip` changes parsing, not formatting.
  A float that Python printed in exponent notation (`1e-05`, `1e-07`, anything with |x| < 1e-4)
  is re-serialized by serde_json as `1e-5`/`1e-7`, the payload digest differs, and the Rust side
  (`argus-verify` and `FileLedger::verify_chain`) still reports `Event hash mismatch` for that
  record while the Python `verify_chain()` passes. Pre-alpha.7 ledgers holding such values cannot
  be verified by the Rust side; use the Python verifier for them. Values such as `0.5`,
  `0.30000000000000004`, `1e+16` and `-0.0` are unaffected.

### Changed
- **The Python writer now refuses floats** (`FloatPayloadError` from `AppendOnlyLedger.append`), matching the
  Rust writer's `validate_canonical_payload`. Nothing is written when the check fails. Callers pass integers
  (basis points, micro-units, milliseconds) or fixed-format strings (`f"{x:.6f}"`); the two writers then
  produce byte-identical canonical JSON and neither side depends on IEEE-754 formatting (`1e-07` vs `1e-7`,
  16- vs 17-digit shortest repr). `reject_float_payload()` is exported for callers that want to check early.
- CI: every action is pinned to a full commit SHA (the Rust toolchain action followed a branch) and
  runs on Node 24. Dependabot proposes weekly grouped updates for actions, Cargo and Python
  dependencies once a release is 7 days old, and an OpenSSF Scorecard workflow reports to code
  scanning.
- Dependencies: ed25519-dalek 3, sha2 0.11 and getrandom 0.4 (`getrandom::fill` replaces
  `getrandom::getrandom`). The MSRV rises from 1.85 to 1.88, which sha2 0.11 requires.

## [0.1.0-alpha.6] - 2026-10-25

### Added
- Rust: native `FileLedger` supporting persistent append-only storage in JSON-L format with Unix `0600` permissions, POSIX advisory file locking, and `sync_data()` durability.
- Rust: implemented `AuditLedgerWriter`, `AuditLedgerReader`, and `AuditVerifier` traits on `FileLedger`.
- Interoperability: verified byte-for-byte SHA-256 canonical JSON hash parity and cross-language verification between Python `AppendOnlyLedger` and Rust `FileLedger`.

## [0.1.0-alpha.5] - 2026-10-22

### Security
- Python: a ledger verified with only an Ed25519 public key accepted events forged by anyone who
  knew that public key. `verify_signature` let the signature choose its scheme, so it accepted an
  HMAC-SHA256 "signature" keyed with the public key, and for `ed25519:` signatures it also retried
  the key as a private seed, so an Ed25519 signature made with the public key's bytes as the seed
  verified too. Both forgeries rewrote a whole chain that `verify_chain` then reported as valid.
  The verifier now chooses the scheme. The Rust crate was not affected: its `VerificationPolicy`
  takes a typed Ed25519 public key.

### Changed
- Python: `AppendOnlyLedger(path, verify_key=public_key)` checks an Ed25519-signed ledger with its
  32-byte public key. It accepts Ed25519 signatures only and cannot append (`PermissionError`).
- Python: passing an Ed25519 public key as `signing_key`, the way 0.1.0-alpha.4 documented checking
  an Ed25519 ledger, no longer verifies one. `signing_key` is an HMAC secret: the ledger now
  rejects `ed25519:` signatures, with an error that names `verify_key`. Switch to `verify_key=`.
- Python: `verify_signature(event, key, *, scheme="hmac")` takes the scheme from the caller,
  `"hmac"` (the default) or `"ed25519"` with a public key, and no longer derives a public key from
  the key it is given.

## [0.1.0-alpha.4] - 2026-10-19

### Fixed
- `cryptography` is a declared dependency. Ed25519 signing and verification import it, but
  `pip install argus-ledger` did not install it, so Ed25519 failed with `ModuleNotFoundError`.
- Version strings agree: `pyproject.toml` said 0.1.0a3 while `argus_ledger.__version__` said 0.1.0a4.
- README claims checked against the code. Removed: the measured-figures table (kept in
  telarch-benchmarks) and the signed checkpoint note, which this repository does not implement;
  anchors are a sequence number and hash passed to `verify_chain`. The README now says the Python
  package needs `fcntl`, so it does not run on Windows.
- SECURITY.md and the README no longer call the log immutable or describe signed checkpoints.

### Added
- Release workflow: builds and attests the sdist, wheel and crate, installs the wheel with its
  dependencies on Ubuntu and macOS arm64, creates a GitHub release naming the commit, and publishes
  to PyPI and crates.io by trusted publishing from protected environments.
- CI runs the Python tests on macOS arm64 as well as Ubuntu, and installs the built wheel in a clean
  virtual environment.

## [0.1.0-alpha.3] - 2026-10-18

### Added
- Hash format 2: SHA-256 over length-prefixed binary field serialization (`argus.event.v2\0`) preventing adjacent field ambiguity.
- Head anchoring via `ChainAnchor` and `VerificationPolicy` to detect rollback, truncation, and full-chain rewrites.
- Ed25519 signatures on individual events. Correction: this entry also listed C2SP signed
  checkpoint notes, which this repository does not implement.
- Adopted RustCrypto `sha2` and `ed25519-dalek` crates.
- MSRV enforcement for `rust-version = "1.85"` in `Cargo.toml`.

### Changed
- Removed deprecated "merkle-tree" descriptions; Argus is accurately documented as a linear SHA-256 hash chain.
- Standardized clippy warnings with zero warnings under `-D warnings`.

## [0.1.0-alpha.2] - 2026-10-13

### Added
- Initial public release of `argus-ledger` crate and Python package.
- Linear hash chaining and fail-closed positional tamper detection.
