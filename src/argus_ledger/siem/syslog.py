"""RFC 5424 syslog messages for Argus records.

``<PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID [SD-ID PARAM="VALUE" ...] BOM{payload JSON}``

* PRI = facility * 8 + severity; facility defaults to 13 (log audit), severity follows
  :func:`argus_ledger.siem.common.severity_level` (info 6, warning 4, error 3).
* TIMESTAMP is the record's instant in UTC, ``YYYY-MM-DDTHH:MM:SS.ffffffZ`` (microseconds, truncated).
* HOSTNAME / APP-NAME / PROCID / MSGID are PRINTUSASCII limited to 255 / 48 / 128 / 32 characters;
  other characters become ``_``, and an empty value is the NILVALUE ``-``. MSGID is the event type.
* One SD-ELEMENT with a private SD-ID ``argus@32473``. 32473 is the IANA private enterprise number
  reserved for documentation (RFC 5612); a deployer substitutes their own.
* MSG is UTF-8 with a leading BOM (RFC 5424 section 6.4; ``bom=False`` drops it) holding the compact
  canonical JSON of the payload.

See docs/siem-export.md for the full mapping.
"""
from __future__ import annotations

import datetime
import re
import socket
from typing import List, Optional, Tuple

from ..models import AuditEvent
from . import common

NILVALUE = "-"
BOM = b"\xef\xbb\xbf"
FACILITY_LOG_AUDIT = 13
#: IANA "example" private enterprise number reserved for documentation (RFC 5612).
DEFAULT_ENTERPRISE_NUMBER = 32473
DEFAULT_SD_NAME = "argus"
DEFAULT_APP_NAME = "argus"
SEVERITY = {common.INFO: 6, common.WARNING: 4, common.ERROR: 3}

HOSTNAME_MAX = 255
APP_NAME_MAX = 48
PROCID_MAX = 128
MSGID_MAX = 32
SD_NAME_MAX = 32

_SD_NAME = re.compile(r'[\x21\x23-\x3c\x3e-\x5c\x5e-\x7e]{1,32}')


def header_field(value: Optional[str], limit: int) -> str:
    """PRINTUSASCII (33-126) only, at most ``limit`` characters; ``-`` when empty or absent."""
    if not value:
        return NILVALUE
    cleaned = "".join(ch if 33 <= ord(ch) <= 126 else "_" for ch in value)[:limit]
    return cleaned or NILVALUE


def escape_sd_value(value: str) -> str:
    """RFC 5424 section 6.3.3: escape '"', '\\' and ']' with a backslash."""
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("]", "\\]")


def format_timestamp(nanos: int) -> str:
    """RFC 3339 UTC with exactly six fraction digits (RFC 5424 allows at most six)."""
    seconds, rest = divmod(nanos, 1_000_000_000)
    moment = datetime.datetime.fromtimestamp(seconds, tz=datetime.timezone.utc)
    return f"{moment:%Y-%m-%dT%H:%M:%S}.{rest // 1000:06d}Z"


def octet_counting_frame(message: bytes) -> bytes:
    """RFC 6587 section 3.4.1 octet-counting framing (also RFC 5425 for TLS): ``LEN SP MSG``."""
    return str(len(message)).encode("ascii") + b" " + message


def to_line(message: bytes) -> bytes:
    """One message per line for file/stdout output: CR and LF become the two characters ``\\r``/``\\n``.

    Only SD-PARAM values can hold a raw line break (the header is PRINTUSASCII and the payload JSON
    escapes control characters), and there a literal backslash is always written as ``\\\\``, so the
    substitution is unambiguous.
    """
    return message.replace(b"\r", b"\\r").replace(b"\n", b"\\n")


def _check_sd_name(name: str, what: str) -> str:
    if not isinstance(name, str) or not _SD_NAME.fullmatch(name):
        raise ValueError(f"{what} {name!r} is not an RFC 5424 SD-NAME (1-32 printable ASCII, no '=', ' ', ']', '\"')")
    return name


class SyslogFormatter:
    """Turns one :class:`AuditEvent` into one RFC 5424 message (bytes, UTF-8)."""

    def __init__(
        self,
        *,
        hostname: Optional[str] = None,
        app_name: Optional[str] = DEFAULT_APP_NAME,
        procid: Optional[str] = None,
        facility: int = FACILITY_LOG_AUDIT,
        enterprise_number: int = DEFAULT_ENTERPRISE_NUMBER,
        sd_name: str = DEFAULT_SD_NAME,
        bom: bool = True,
        include_signature: bool = False,
    ) -> None:
        if isinstance(facility, bool) or not isinstance(facility, int) or not 0 <= facility <= 23:
            raise ValueError("facility must be an integer 0-23 (RFC 5424 section 6.2.1)")
        if isinstance(enterprise_number, bool) or not isinstance(enterprise_number, int) or enterprise_number < 1:
            raise ValueError("enterprise_number must be a positive integer (an IANA private enterprise number)")
        _check_sd_name(sd_name, "sd_name")
        if "@" in sd_name:
            raise ValueError("sd_name must not contain '@'; the enterprise number is appended as name@number")
        self.sd_id = _check_sd_name(f"{sd_name}@{enterprise_number}", "SD-ID")
        self.facility = facility
        self.hostname = header_field(socket.gethostname() if hostname is None else hostname, HOSTNAME_MAX)
        self.app_name = header_field(app_name, APP_NAME_MAX)
        self.procid = header_field(procid, PROCID_MAX)
        self.bom = bom
        self.include_signature = include_signature

    def priority(self, event: AuditEvent) -> int:
        return self.facility * 8 + SEVERITY[common.severity_level(event)]

    def sd_params(self, event: AuditEvent) -> List[Tuple[str, str]]:
        fields = common.argus_fields(event, self.include_signature)
        params = [
            ("seq", str(fields["sequence"])),
            ("eventId", event.event_id),
            ("eventType", event.event_type),
            ("actor", event.actor),
            ("eventHash", fields["event_hash"]),
            ("prevHash", fields["prev_hash"]),
            ("hashVersion", str(fields["hash_version"])),
            ("sigScheme", fields["signature_scheme"] or "none"),
        ]
        if "signature" in fields:
            params.append(("signature", fields["signature"]))
        return params

    def format(self, event: AuditEvent) -> bytes:
        timestamp = format_timestamp(common.event_nanos(event))
        header = (
            f"<{self.priority(event)}>1 {timestamp} {self.hostname} {self.app_name} {self.procid} "
            f"{header_field(event.event_type, MSGID_MAX)} "
        )
        sd = "[" + self.sd_id + "".join(f' {name}="{escape_sd_value(value)}"' for name, value in self.sd_params(event)) + "]"
        body = common.payload_json(event.payload).encode("utf-8")
        return (header + sd + " ").encode("utf-8") + (BOM if self.bom else b"") + body

    def format_line(self, event: AuditEvent) -> bytes:
        return to_line(self.format(event))
