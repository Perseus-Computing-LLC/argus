"""SIEM exporters for Argus ledgers (read-only): RFC 5424 syslog, CEF and OCSF 1.3.0.

See docs/siem-export.md for the field mapping, escaping rules, transports and the CLI
(``argus-export``, entry point :func:`main`).
"""
from __future__ import annotations

from .cef import CefFormatter
from .cli import main
from .common import UnexportableEvent, severity_level, signature_scheme
from .ocsf import OCSF_VERSION, OcsfFormatter, load_vendored_spec
from .syslog import SyslogFormatter
from .transport import LineWriter, TcpSender, TlsSender, UdpSender

__all__ = [
    "CefFormatter",
    "LineWriter",
    "OCSF_VERSION",
    "OcsfFormatter",
    "SyslogFormatter",
    "TcpSender",
    "TlsSender",
    "UdpSender",
    "UnexportableEvent",
    "load_vendored_spec",
    "main",
    "severity_level",
    "signature_scheme",
]
