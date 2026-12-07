"""Format-independent pieces of the SIEM exporters: what each Argus record maps to before any wire
format is applied (instant, severity level, outcome, signature scheme, payload text).

Everything here is a pure function of one :class:`~argus_ledger.models.AuditEvent`; nothing reads or
writes a ledger.
"""
from __future__ import annotations

import json
import re
from typing import Any, Dict, Optional

from ..canonical import canonical_json_dumps
from ..hasher import ECDSA_P384_SCHEME
from ..models import AuditEvent
from ..timestamps import timestamp_nanos

#: Severity levels shared by every format (each format maps them to its own scale).
INFO = "info"
WARNING = "warning"
ERROR = "error"

#: Case-insensitive substrings of ``event_type``.
ERROR_WORDS = ("fail", "error")
WARNING_WORDS = ("deny", "denied", "refus", "reject")
#: Case-insensitive values of a top-level ``status`` or ``outcome`` string in the payload
#: (``argus-hook`` writes ``status``/``outcome`` = ``ok`` or ``error``).
ERROR_STATUSES = frozenset({"error", "failure", "failed", "fail"})
WARNING_STATUSES = frozenset({"denied", "deny", "refused", "rejected", "blocked"})
SUCCESS_STATUSES = frozenset({"ok", "success", "succeeded"})

#: Outcomes.
SUCCESS = "success"
FAILURE = "failure"
UNKNOWN = "unknown"

_HMAC_HEX = re.compile(r"[0-9a-f]{64}")
_OFFSET = re.compile(r".*T.*([+-])([0-9]{2}):([0-9]{2})")


class UnexportableEvent(ValueError):
    """A record that cannot be exported faithfully (for example an unparseable timestamp)."""


def _payload_statuses(event: AuditEvent) -> list:
    out = []
    for key in ("status", "outcome"):
        value = event.payload.get(key) if isinstance(event.payload, dict) else None
        if isinstance(value, str):
            out.append(value.strip().lower())
    return out


def severity_level(event: AuditEvent) -> str:
    """``error``, ``warning`` or ``info`` (see docs/siem-export.md, "Severity mapping")."""
    kind = event.event_type.lower()
    statuses = _payload_statuses(event)
    if any(word in kind for word in ERROR_WORDS) or any(s in ERROR_STATUSES for s in statuses):
        return ERROR
    if any(word in kind for word in WARNING_WORDS) or any(s in WARNING_STATUSES for s in statuses):
        return WARNING
    return INFO


def outcome(event: AuditEvent) -> str:
    """``failure`` for error/warning records, ``success`` when the payload says so, else ``unknown``."""
    if severity_level(event) != INFO:
        return FAILURE
    if any(s in SUCCESS_STATUSES for s in _payload_statuses(event)):
        return SUCCESS
    return UNKNOWN


def signature_scheme(signature: Optional[str]) -> Optional[str]:
    """The scheme the stored signature text is written in, or None when the record is unsigned.

    Inferred from the text only (``ed25519:`` / ``ecdsa-p384-sha384:`` prefix, 64 lowercase hex
    characters for HMAC-SHA256, anything else ``unknown``); the exporter never checks a signature.
    """
    if signature is None or signature == "":
        return None
    if signature.startswith("ed25519:"):
        return "ed25519"
    if signature.startswith(ECDSA_P384_SCHEME + ":"):
        return ECDSA_P384_SCHEME
    if _HMAC_HEX.fullmatch(signature):
        return "hmac"
    return "unknown"


def event_nanos(event: AuditEvent) -> int:
    """The record's instant in nanoseconds since the epoch (both stored timestamp forms)."""
    nanos = timestamp_nanos(event.timestamp)
    if nanos is None:
        raise UnexportableEvent(
            f"record at sequence {event.sequence} has an unparseable timestamp {event.timestamp!r}"
        )
    return nanos


def event_millis(event: AuditEvent) -> int:
    return event_nanos(event) // 1_000_000


def utc_offset_minutes(event: AuditEvent) -> int:
    """The UTC offset written in an RFC 3339 timestamp, in minutes (0 for ``Z``, none or epoch nanos)."""
    m = _OFFSET.fullmatch(event.timestamp)
    if not m:
        return 0
    sign = 1 if m.group(1) == "+" else -1
    return sign * (int(m.group(2)) * 60 + int(m.group(3)))


def payload_json(payload: Dict[str, Any]) -> str:
    """Compact canonical JSON of the payload (sorted keys, no whitespace, UTF-8 text kept)."""
    try:
        return canonical_json_dumps(payload)
    except ValueError:
        # A non-finite float cannot occur in a parsed record; keep a total function anyway.
        return json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def argus_fields(event: AuditEvent, include_signature: bool = False) -> Dict[str, Any]:
    """The Argus-specific fields every format carries (chain position, hashes, formats)."""
    fields: Dict[str, Any] = {
        "sequence": event.sequence,
        "event_id": event.event_id,
        "event_hash": event.event_hash,
        "prev_hash": event.prev_hash,
        "hash_version": event.hash_version,
        "signature_scheme": signature_scheme(event.signature),
    }
    if include_signature and event.signature:
        fields["signature"] = event.signature
    return fields
