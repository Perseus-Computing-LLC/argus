"""Shared fixtures for the SIEM exporter tests (``tests/test_siem_*.py``).

Ledgers are generated under pytest's ``tmp_path``; nothing here reads a deployed ledger.
"""
from __future__ import annotations

import hashlib
import json
import os
from typing import Any, Dict, Optional

from argus_ledger import AppendOnlyLedger, AuditEvent, GENESIS_PREV_HASH, compute_event_hash, fips, sign_event_hash

KEY = b"k" * 32
HASH_A = "a" * 64
HASH_B = "b" * 64


def make_event(**overrides: Any) -> AuditEvent:
    """An AuditEvent built directly (not through a writer), so tests can use field text the writers refuse."""
    fields: Dict[str, Any] = {
        "sequence": 7,
        "event_id": "ev-0007",
        "timestamp": "2026-12-07T10:11:12.123456+00:00",
        "event_type": "tool.exec",
        "actor": "agent-1",
        "payload": {"command": "build", "n": 3},
        "prev_hash": HASH_A,
        "event_hash": HASH_B,
        "signature": None,
        "hash_version": 2,
    }
    fields.update(overrides)
    return AuditEvent(**fields)


def legacy_record(sequence: int, prev_hash: str, payload: Dict[str, Any], key: Optional[bytes] = None,
                  timestamp: Optional[str] = None, event_type: str = "tool.exec") -> Dict[str, Any]:
    """A record as written before hash_version existed (format 1: ':'-joined hash, untagged HMAC);
    built the way tests/test_hash_format.py builds its legacy records."""
    record: Dict[str, Any] = {
        "sequence": sequence,
        "event_id": f"legacy-{sequence}",
        "timestamp": timestamp or f"2026-10-01T00:00:0{sequence}+00:00",
        "event_type": event_type,
        "actor": "agent",
        "payload": payload,
        "prev_hash": prev_hash,
    }
    record["event_hash"] = compute_event_hash(
        sequence, record["event_id"], record["timestamp"], event_type, "agent", prev_hash, payload,
        hash_version=1,
    )
    record["signature"] = sign_event_hash(record["event_hash"], key, hash_version=1) if key else None
    return record


def build_mixed_ledger(path: str) -> Dict[str, Any]:
    """Two format-1 records (one HMAC-signed, one unsigned) followed by format-2 records appended by
    the current writer: unsigned, HMAC-signed, an error outcome and, where the provider offers it,
    Ed25519-signed. The chain verifies (signatures are not checked without a key)."""
    first = legacy_record(1, GENESIS_PREV_HASH, {"i": 1, "note": "legacy | = \\ ] \""}, key=KEY)
    second = legacy_record(2, first["event_hash"], {}, event_type="policy.denied")
    with open(path, "w", encoding="utf-8") as fh:
        for record in (first, second):
            fh.write(json.dumps(record) + "\n")
    AppendOnlyLedger(path).append("tool_authorization", "claude-code", {"tool": "Bash", "args": {"cmd": "ls -la"}})
    AppendOnlyLedger(path, signing_key=KEY).append(
        "tool_execution", "claude-code", {"tool": "Bash", "status": "error", "text": "line1\nline2 \u00e9\u4e2d"}
    )
    schemes = ["hmac"]
    if fips.ed25519_available():
        AppendOnlyLedger(path, signing_key=bytes([7]) * 32, use_ed25519=True).append(
            "memory.write", "agent", {"nested": {"a": [1, 2, {"b": None}]}}
        )
        schemes.append("ed25519")
    return {"legacy": 2, "total": 4 + (1 if len(schemes) > 1 else 0), "schemes": schemes}


def file_fingerprint(path: str) -> Dict[str, Any]:
    st = os.stat(path)
    with open(path, "rb") as fh:
        digest = hashlib.sha256(fh.read()).hexdigest()
    return {"sha256": digest, "size": st.st_size, "mtime_ns": st.st_mtime_ns}
