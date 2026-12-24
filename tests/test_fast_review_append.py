"""Regression tests from the review of the fast append path (findings FA-02 and FA-14).

Each test asserts the behaviour the review asked for; the ``control`` test beside it uses the same
fixture on the neighbouring case that was never wrong.
"""
from __future__ import annotations

import sys

import pytest

from argus_ledger.ledger import AppendOnlyLedger, LedgerCorruptionError


def _append_twice(path):
    """A caller that retries once when append raises. Returns (appends that returned, records stored)."""
    ledger = AppendOnlyLedger(str(path))
    returned = 0
    for _ in range(2):
        try:
            ledger.append("tool.exec", "writer", {"n": 1})
        except ImportError:
            continue
        returned += 1
        break
    return returned, (path.read_bytes().count(b"\n") if path.exists() else 0)


def test_an_append_that_raises_leaves_no_record(tmp_path, monkeypatch):
    """FA-02.

    ``None`` in ``sys.modules`` makes ``from .models import AuditEvent`` raise ImportError, as a missing or
    broken pydantic does. Before the fast path the model was bound when the module was imported, so append
    could not get here."""
    monkeypatch.setitem(sys.modules, "argus_ledger.models", None)
    returned, stored = _append_twice(tmp_path / "ledger.jsonl")
    assert stored == returned


def test_control_an_append_that_returns_stores_one_record(tmp_path):
    """Control for FA-02: same helper, model importable."""
    assert _append_twice(tmp_path / "ledger.jsonl") == (1, 1)


def _refusal(path, old, new):
    ledger = AppendOnlyLedger(str(path))
    ledger.append("tool.exec", "writer", {})
    path.write_bytes(path.read_bytes().replace(old, new, 1))
    with pytest.raises(LedgerCorruptionError) as refused:
        ledger.append("tool.exec", "writer", {})
    return refused.value


def test_the_refusal_of_a_sequence_zero_tail_names_the_rule(tmp_path):
    """FA-14, kept as a stated change: the tail gate no longer builds the model, so this refusal carries
    the gate's own text and a plain ValueError where it carried pydantic's text and ValidationError."""
    exc = _refusal(tmp_path / "ledger.jsonl", b'"sequence":1', b'"sequence":0')
    assert str(exc) == ("Cannot append to ledger with corrupted tail record at line 1: "
                        "sequence must be at least 1")
    assert type(exc.__cause__) is ValueError


def test_control_the_refusal_of_a_negative_sequence_tail_reads_as_before(tmp_path):
    """Control for FA-14: this tail's message did not change."""
    exc = _refusal(tmp_path / "ledger.jsonl", b'"sequence":1', b'"sequence":-1')
    assert str(exc) == ("Cannot append to ledger with corrupted tail record at line 1: "
                        "sequence must be an unsigned 64-bit integer")
