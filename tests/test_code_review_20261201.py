"""Regression tests for the 2026-12-01 Argus code review fixes."""

from __future__ import annotations

import os
import pytest

import argus
import argus_ledger
from argus_ledger import (
    AppendOnlyLedger,
    LedgerCorruptionError,
    RAGTriadBinding,
)
from argus_ledger.ledger import _count_records, _monotonic_utc_iso, _snapshot_lines, _U64_MAX


def test_argus_compat_exports_match_argus_ledger():
    assert argus.__version__ == argus_ledger.__version__
    missing = set(argus_ledger.__all__) - set(argus.__all__)
    assert not missing, f"argus.__all__ missing exports: {sorted(missing)}"
    for name in argus_ledger.__all__:
        assert getattr(argus, name) is getattr(argus_ledger, name)


def test_rag_triad_binding_appends_and_verifies(tmp_path):
    query = "What is the SHA-256 chain invariant?"
    passages = ["Each event hashes its predecessor.", "Canonical JSON sorts keys."]
    answer = "Every event links to prev_hash over canonical JSON."

    binding = RAGTriadBinding.create(
        query=query,
        context_passages=passages,
        answer=answer,
        context_relevance=0.9125,
        groundedness=0.95,
        answer_relevance=0.875,
        triad_harmonic_mean=0.9114,
        passes_threshold=True,
    )
    assert binding.verify(query, passages, answer) is True
    assert binding.verify(query, list(reversed(passages)), answer) is True
    assert binding.verify("tampered query", passages, answer) is False
    assert binding.verify(query, ["other passage"], answer) is False
    assert binding.verify(query, passages, "tampered answer") is False

    tampered = binding.model_copy(update={"groundedness": 0.1})
    assert tampered.verify(query, passages, answer) is False

    payload = binding.to_payload_dict()
    inner = payload["rag_triad_binding"]
    assert inner["context_relevance_bps"] == 9125
    assert inner["groundedness_bps"] == 9500
    assert inner["answer_relevance_bps"] == 8750
    assert inner["triad_harmonic_mean_bps"] == 9114

    ledger = AppendOnlyLedger(str(tmp_path / "rag.jsonl"))
    ev = ledger.append("rag.eval", "evaluator", payload)
    assert ev.sequence == 1
    assert ledger.verify_chain(anchor=ev.anchor()).valid is True


def test_monotonic_utc_iso_exact_integer_and_u64_overflow():
    # Exact microsecond rounding for a nanosecond timestamp far in the future
    # (no float precision loss from floor_us / 1_000_000).
    base_ns = 4_102_444_800_123_456_001  # 2100-01-01T00:00:00.123456001Z
    iso = _monotonic_utc_iso(base_ns)
    assert iso == "2100-01-01T00:00:00.123457+00:00"

    # At u64::MAX, advancing must fail closed with LedgerCorruptionError.
    with pytest.raises(LedgerCorruptionError):
        _monotonic_utc_iso(_U64_MAX)
    with pytest.raises(LedgerCorruptionError):
        _monotonic_utc_iso(_U64_MAX - 500)


def test_python_ledger_refuses_symlinks_on_read_verify_head_and_load_key(tmp_path):
    real = tmp_path / "real.jsonl"
    ledger = AppendOnlyLedger(str(real))
    ledger.append("ev.1", "agent", {"ok": True})

    link = tmp_path / "link.jsonl"
    os.symlink(real, link)
    link_ledger = AppendOnlyLedger(str(link))

    with pytest.raises(LedgerCorruptionError):
        link_ledger.head()
    with pytest.raises(LedgerCorruptionError):
        list(link_ledger.iter_events())
    with pytest.raises(LedgerCorruptionError):
        _count_records(str(link))

    report = link_ledger.verify_chain()
    assert report.valid is False
    assert "symbolic link" in (report.error_detail or "")

    # load_key refuses symlinked key file.
    real_key = tmp_path / "secret.key"
    real_key.write_bytes(b"k" * 32)
    os.chmod(real_key, 0o600)
    link_key = tmp_path / "link.key"
    os.symlink(real_key, link_key)
    with pytest.raises(PermissionError, match="symbolic link"):
        AppendOnlyLedger.load_key(str(link_key))


def test_snapshot_lines_resists_torn_tail_truncate_and_append_race(tmp_path):
    path = tmp_path / "audit.jsonl"
    ledger = AppendOnlyLedger(str(path))
    ledger.append("ev.1", "agent", {"n": 1})
    ledger.append("ev.2", "agent", {"n": 2})

    torn = b'{"sequence":3,"event_id":"truncated-mid-write'
    with open(path, "ab") as fh:
        fh.write(torn)

    # Start iterating: _snapshot_lines captures prefix_size + torn tail under LOCK_SH,
    # then releases LOCK_SH before yielding line 1.
    gen = _snapshot_lines(str(path))
    first = next(gen)
    assert b'"sequence":1' in first

    # While the reader is mid-iteration, a concurrent writer repairs the torn tail
    # (ftruncate + append new event 3).
    with pytest.warns(UserWarning, match="incomplete record"):
        ev3 = ledger.append("ev.3", "agent", {"n": 3})
    assert ev3.sequence == 3

    # The reader must finish with the exact snapshotted lines (line 2 + original torn tail),
    # never seeing a mangled mix of the old tail and the newly appended record.
    rest = list(gen)
    assert len(rest) == 2
    assert b'"sequence":2' in rest[0]
    assert rest[1] == torn


@pytest.mark.skipif(
    not __import__("argus_ledger.fips", fromlist=["ed25519_available"]).ed25519_available(),
    reason="the active OpenSSL provider does not offer Ed25519",
)
def test_invalid_curve_point_verify_key_reports_valid_false_not_value_error(tmp_path):
    # 32 bytes that do not decompress to a valid Ed25519 curve point
    # (for y = 2, (y^2 - 1)/(d*y^2 + 1) is a quadratic non-residue mod 2^255 - 19).
    invalid_point = bytes([2]) + bytes(31)

    empty_path = tmp_path / "empty.jsonl"
    empty_path.write_bytes(b"")
    empty_ledger = AppendOnlyLedger(str(empty_path), verify_key=invalid_point)
    empty_report = empty_ledger.verify_chain()
    assert empty_report.valid is True
    assert empty_report.total_events == 0

    signed_path = tmp_path / "signed.jsonl"
    writer = AppendOnlyLedger(str(signed_path), signing_key=bytes(range(32)), use_ed25519=True)
    writer.append("ev.1", "agent", {"n": 1})

    verifier = AppendOnlyLedger(str(signed_path), verify_key=invalid_point)
    report = verifier.verify_chain()
    assert report.valid is False
    assert report.first_broken_sequence == 1
