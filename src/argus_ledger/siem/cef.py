"""ArcSight Common Event Format (CEF) version 0 records for Argus events.

``CEF:0|Perseus Computing|Argus|<version>|<event_type>|<event_type>|<severity>|<extension>``

* Header fields escape ``\\`` and ``|`` with a backslash; a CR or LF becomes a space (a header must
  stay on one line).
* Extension values escape ``\\``, ``=`` and line breaks (``\\n``, ``\\r``); keys are fixed CEF
  dictionary keys or the custom ``cs1``-``cs6`` / ``cn1`` slots with their ``Label`` keys.
* Severity 0-10: info 3, warning 6, error 8.
* ``cs5`` carries the compact canonical payload JSON, cut to ``payload_max_chars`` characters (before
  escaping) ending in ``...[truncated]`` when longer.

See docs/siem-export.md for the full mapping.
"""
from __future__ import annotations

from typing import List, Tuple

from ..models import AuditEvent
from . import common

CEF_VERSION = 0
DEVICE_VENDOR = "Perseus Computing"
DEVICE_PRODUCT = "Argus"
SEVERITY = {common.INFO: 3, common.WARNING: 6, common.ERROR: 8}
DEFAULT_PAYLOAD_MAX_CHARS = 4000
TRUNCATION_MARKER = "...[truncated]"


def _device_version() -> str:
    from .. import __version__
    return str(__version__)


def escape_header(value: str) -> str:
    """Escape a CEF header field: backslash and pipe; CR/LF are replaced by a space."""
    value = value.replace("\\", "\\\\").replace("|", "\\|")
    return value.replace("\r", " ").replace("\n", " ")


def escape_extension_value(value: str) -> str:
    """Escape a CEF extension value: backslash, equals sign, LF as ``\\n`` and CR as ``\\r``."""
    return (
        value.replace("\\", "\\\\").replace("=", "\\=").replace("\n", "\\n").replace("\r", "\\r")
    )


def bounded(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[: limit - len(TRUNCATION_MARKER)] + TRUNCATION_MARKER


class CefFormatter:
    """Turns one :class:`AuditEvent` into one CEF line (str, without a line terminator)."""

    def __init__(self, *, payload_max_chars: int = DEFAULT_PAYLOAD_MAX_CHARS, include_signature: bool = False) -> None:
        if (isinstance(payload_max_chars, bool) or not isinstance(payload_max_chars, int)
                or payload_max_chars <= len(TRUNCATION_MARKER)):
            raise ValueError(f"payload_max_chars must be an integer greater than {len(TRUNCATION_MARKER)}")
        self.payload_max_chars = payload_max_chars
        self.include_signature = include_signature
        self.device_version = _device_version()

    def extension(self, event: AuditEvent) -> List[Tuple[str, str]]:
        fields = common.argus_fields(event, self.include_signature)
        ext = [
            ("rt", str(common.event_millis(event))),
            ("suser", event.actor),
            ("externalId", event.event_id),
            ("cs1Label", "eventHash"), ("cs1", fields["event_hash"]),
            ("cs2Label", "prevHash"), ("cs2", fields["prev_hash"]),
            ("cs3Label", "hashVersion"), ("cs3", str(fields["hash_version"])),
            ("cs4Label", "signatureScheme"), ("cs4", fields["signature_scheme"] or "none"),
            ("cs5Label", "payload"), ("cs5", bounded(common.payload_json(event.payload), self.payload_max_chars)),
            ("cn1Label", "sequence"), ("cn1", str(fields["sequence"])),
        ]
        if "signature" in fields:
            ext += [("cs6Label", "signature"), ("cs6", fields["signature"])]
        return ext

    def format(self, event: AuditEvent) -> str:
        header = [
            f"CEF:{CEF_VERSION}",
            escape_header(DEVICE_VENDOR),
            escape_header(DEVICE_PRODUCT),
            escape_header(self.device_version),
            escape_header(event.event_type),
            escape_header(event.event_type),
            str(SEVERITY[common.severity_level(event)]),
        ]
        ext = " ".join(f"{key}={escape_extension_value(value)}" for key, value in self.extension(event))
        return "|".join(header) + "|" + ext

    def format_line(self, event: AuditEvent) -> bytes:
        return self.format(event).encode("utf-8")
