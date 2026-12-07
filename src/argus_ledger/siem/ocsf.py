"""OCSF 1.3.0 records for Argus events: class API Activity (``class_uid`` 6003, category 6
Application Activity), activity ``99`` Other.

Why API Activity: an Argus record is an agent's call into a tool or service, made by an actor, with
an operation name (``event_type``) and an outcome; API Activity is the OCSF class whose required
attributes (``actor``, ``api.operation``, ``src_endpoint``) describe exactly that. Its activity ids
(Create/Read/Update/Delete) cannot be read off an Argus event type, so every record is ``99`` Other
with ``activity_name`` = the event type. Process Activity (1007) needs a launched/terminated
process, and the IAM classes describe account and authentication changes, neither of which an
Argus record is.

The attribute names, requirement levels, types and enum ids for this class at 1.3.0 are vendored in
``ocsf_1_3_0_api_activity.json`` (from github.com/ocsf/ocsf-schema tag v1.3.0); the test suite
checks every emitted record against it. See docs/siem-export.md.
"""
from __future__ import annotations

import json
import re
from importlib import resources
from typing import Any, Dict, Optional
import socket

from ..models import AuditEvent
from . import common

OCSF_VERSION = "1.3.0"
SPEC_RESOURCE = "ocsf_1_3_0_api_activity.json"
CATEGORY_UID = 6
CATEGORY_NAME = "Application Activity"
CLASS_UID = 6003
CLASS_NAME = "API Activity"
ACTIVITY_OTHER = 99
VENDOR_NAME = "Perseus Computing"
PRODUCT_NAME = "Argus"
LOG_PROVIDER = "argus-ledger"

SEVERITY_ID = {common.INFO: 1, common.WARNING: 2, common.ERROR: 3}
SEVERITY_CAPTION = {1: "Informational", 2: "Low", 3: "Medium"}
STATUS_ID = {common.UNKNOWN: 0, common.SUCCESS: 1, common.FAILURE: 2}
STATUS_CAPTION = {0: "Unknown", 1: "Success", 2: "Failure"}

# OCSF hostname_t (dictionary.json at v1.3.0).
_HOSTNAME = re.compile(
    r"(([a-zA-Z0-9]|[a-zA-Z0-9][a-zA-Z0-9\-]*[a-zA-Z0-9])\.)*([A-Za-z0-9]|[A-Za-z0-9][A-Za-z0-9\-]*[A-Za-z0-9])"
)


def load_vendored_spec() -> Dict[str, Any]:
    """The vendored OCSF 1.3.0 attribute requirements for API Activity (and the objects emitted)."""
    return json.loads(resources.files(__package__).joinpath(SPEC_RESOURCE).read_text(encoding="utf-8"))


def _version() -> str:
    from .. import __version__
    return str(__version__)


class OcsfFormatter:
    """Turns one :class:`AuditEvent` into one OCSF 1.3.0 API Activity object (dict)."""

    def __init__(self, *, hostname: Optional[str] = None, log_name: Optional[str] = None,
                 include_signature: bool = False) -> None:
        host = socket.gethostname() if hostname is None else hostname
        if host and _HOSTNAME.fullmatch(host):
            self.src_endpoint = {"hostname": host}
        else:
            self.src_endpoint = {"name": host or "unknown"}
        self.log_name = log_name
        self.include_signature = include_signature
        self.product = {"name": PRODUCT_NAME, "vendor_name": VENDOR_NAME, "version": _version()}

    def format(self, event: AuditEvent) -> Dict[str, Any]:
        severity_id = SEVERITY_ID[common.severity_level(event)]
        status_id = STATUS_ID[common.outcome(event)]
        metadata: Dict[str, Any] = {
            "version": OCSF_VERSION,
            "product": dict(self.product),
            "uid": event.event_id,
            "log_provider": LOG_PROVIDER,
            "original_time": event.timestamp,
            "sequence": event.sequence,
        }
        if self.log_name:
            metadata["log_name"] = self.log_name
        fields = common.argus_fields(event, self.include_signature)
        unmapped: Dict[str, Any] = {
            "sequence": fields["sequence"],
            "event_id": fields["event_id"],
            "event_hash": fields["event_hash"],
            "prev_hash": fields["prev_hash"],
            "hash_version": fields["hash_version"],
            "signature_scheme": fields["signature_scheme"] or "none",
            "payload": event.payload,
        }
        if "signature" in fields:
            unmapped["signature"] = fields["signature"]
        return {
            "activity_id": ACTIVITY_OTHER,
            "activity_name": event.event_type,
            "category_uid": CATEGORY_UID,
            "category_name": CATEGORY_NAME,
            "class_uid": CLASS_UID,
            "class_name": CLASS_NAME,
            "type_uid": CLASS_UID * 100 + ACTIVITY_OTHER,
            "type_name": f"{CLASS_NAME}: Other",
            "time": common.event_millis(event),
            "timezone_offset": common.utc_offset_minutes(event),
            "severity_id": severity_id,
            "severity": SEVERITY_CAPTION[severity_id],
            "status_id": status_id,
            "status": STATUS_CAPTION[status_id],
            "message": f"{event.event_type} by {event.actor} (Argus sequence {event.sequence})",
            "metadata": metadata,
            "actor": {"user": {"name": event.actor}},
            "api": {"operation": event.event_type},
            "src_endpoint": dict(self.src_endpoint),
            "unmapped": unmapped,
        }

    @staticmethod
    def format_line_from_record(record: Dict[str, Any]) -> bytes:
        """Compact JSON, UTF-8, one object per line (JSON escapes every line break)."""
        return json.dumps(record, ensure_ascii=False, separators=(",", ":"), sort_keys=True,
                          allow_nan=False).encode("utf-8")

    def format_line(self, event: AuditEvent) -> bytes:
        return self.format_line_from_record(self.format(event))
