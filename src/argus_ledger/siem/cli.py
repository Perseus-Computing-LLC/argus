"""``argus-export``: export an Argus ledger to RFC 5424 syslog, CEF or OCSF 1.3.0 (read-only).

The ledger is read through :meth:`AppendOnlyLedger.iter_events` (the reader ``argus-mcp`` uses), which
takes a shared lock only while it snapshots the file. Nothing here appends to, truncates, locks for
writing or rewrites the ledger, and the exporter never creates a ledger file or directory.

Exit status: 0 exported; 1 ``--verify`` found the chain broken (nothing exported) or the ledger
changed under a verified export; 2 usage, I/O, transport or unexportable-record error.
"""
from __future__ import annotations

import argparse
import os
import sys
from typing import Callable, List, Optional, Sequence

from ..ledger import AppendOnlyLedger
from ..models import AuditEvent
from ..protocols import LedgerError
from . import cef, common, ocsf, syslog, transport

PROG = "argus-export"
FORMATS = ("syslog", "cef", "ocsf")
TRANSPORTS = ("file", "udp", "tcp", "tls")


class UsageError(Exception):
    """Bad arguments: exit status 2."""


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog=PROG,
        description=(
            "Export an Argus ledger (read-only) as RFC 5424 syslog, CEF or OCSF 1.3.0 API Activity records. "
            "See docs/siem-export.md for the field mapping."
        ),
    )
    p.add_argument("--ledger", help="ledger file (default: $ARGUS_LEDGER_PATH; one of the two is required)")
    p.add_argument("--format", required=True, choices=FORMATS)
    p.add_argument("--output", default=None,
                   help="file to write, or '-' for stdout (default '-'); file transport only")
    p.add_argument("--transport", default="file", choices=TRANSPORTS,
                   help="file/stdout (all formats) or udp, tcp, tls (syslog format only)")
    p.add_argument("--host", help="collector host (udp/tcp/tls)")
    p.add_argument("--port", type=int, help="collector port (udp/tcp/tls)")
    p.add_argument("--timeout", type=float, default=transport.DEFAULT_TIMEOUT,
                   help="socket timeout in seconds (default %(default)s)")
    p.add_argument("--ca-file", help="CA bundle (PEM) that signed the collector certificate (tls, required)")
    p.add_argument("--server-name", help="name the collector certificate must match (tls; default: --host)")
    p.add_argument("--client-cert", help="client certificate (PEM) when the collector requires one (tls)")
    p.add_argument("--client-key", help="key for --client-cert (tls)")
    p.add_argument("--verify", action="store_true",
                   help="verify the hash chain first and export nothing (exit 1) if it is broken")
    p.add_argument("--include-signature", action="store_true",
                   help="include the full signature text (default: the scheme name only)")
    p.add_argument("--start", type=int, default=1, help="first sequence to export (default 1)")
    p.add_argument("--end", type=int, default=None, help="last sequence to export (default: the last record)")
    p.add_argument("--hostname", default=None,
                   help="syslog HOSTNAME / OCSF src_endpoint (default: this host's name)")
    g = p.add_argument_group("syslog")
    g.add_argument("--app-name", default=syslog.DEFAULT_APP_NAME, help="APP-NAME (default %(default)s)")
    g.add_argument("--procid", default=None, help="PROCID (default: NILVALUE '-')")
    g.add_argument("--facility", type=int, default=syslog.FACILITY_LOG_AUDIT,
                   help="facility 0-23 (default %(default)s, log audit)")
    g.add_argument("--enterprise-number", type=int, default=syslog.DEFAULT_ENTERPRISE_NUMBER,
                   help="IANA private enterprise number for the SD-ID (default %(default)s, the documentation "
                        "example number; substitute your own)")
    g.add_argument("--sd-name", default=syslog.DEFAULT_SD_NAME, help="SD-ID name before '@' (default %(default)s)")
    g.add_argument("--no-bom", action="store_true", help="omit the UTF-8 BOM before MSG")
    c = p.add_argument_group("cef")
    c.add_argument("--cef-payload-max", type=int, default=cef.DEFAULT_PAYLOAD_MAX_CHARS,
                   help="maximum characters of payload JSON in cs5 (default %(default)s)")
    return p


def _formatter(opts: argparse.Namespace, ledger_path: str) -> Callable[[AuditEvent], bytes]:
    try:
        if opts.format == "syslog":
            fmt = syslog.SyslogFormatter(
                hostname=opts.hostname, app_name=opts.app_name, procid=opts.procid, facility=opts.facility,
                enterprise_number=opts.enterprise_number, sd_name=opts.sd_name, bom=not opts.no_bom,
                include_signature=opts.include_signature,
            )
            return fmt.format_line if opts.transport == "file" else fmt.format
        if opts.format == "cef":
            return cef.CefFormatter(payload_max_chars=opts.cef_payload_max,
                                    include_signature=opts.include_signature).format_line
        return ocsf.OcsfFormatter(hostname=opts.hostname, log_name=os.path.basename(ledger_path),
                                  include_signature=opts.include_signature).format_line
    except ValueError as exc:
        raise UsageError(str(exc)) from exc


def _check_options(opts: argparse.Namespace) -> None:
    if opts.transport == "file":
        for name in ("host", "port", "ca_file", "server_name", "client_cert", "client_key"):
            if getattr(opts, name) is not None:
                raise UsageError(f"--{name.replace('_', '-')} applies to the udp, tcp and tls transports only")
        return
    if opts.format != "syslog":
        raise UsageError("the udp, tcp and tls transports carry the syslog format only; "
                         "write cef/ocsf to a file or stdout")
    if opts.output is not None:
        raise UsageError("--output applies to the file transport only")
    if not opts.host or opts.port is None:
        raise UsageError(f"--transport {opts.transport} needs --host and --port")
    if not 0 < opts.port < 65536:
        raise UsageError("--port must be 1-65535")
    if opts.transport == "tls" and not opts.ca_file:
        raise UsageError("--transport tls needs --ca-file")
    if opts.transport != "tls" and any((opts.ca_file, opts.server_name, opts.client_cert, opts.client_key)):
        raise UsageError("--ca-file, --server-name, --client-cert and --client-key apply to --transport tls")
    if opts.timeout <= 0:
        raise UsageError("--timeout must be positive")


def _same_file(a: str, b: str) -> bool:
    if os.path.realpath(a) == os.path.realpath(b):
        return True
    try:
        return os.path.samefile(a, b)
    except OSError:
        return False


def export(opts: argparse.Namespace, ledger_path: str, out_binary) -> int:
    """Run one export; returns the exit status. ``out_binary`` is stdout's binary buffer."""
    if opts.start < 1 or (opts.end is not None and opts.end < opts.start):
        raise UsageError("--start must be >= 1 and --end >= --start")
    _check_options(opts)
    if not os.path.isfile(ledger_path):
        raise UsageError(f"ledger file does not exist: {ledger_path}")
    output = opts.output or "-"
    if opts.transport == "file" and output != "-" and _same_file(output, ledger_path):
        raise UsageError("--output names the ledger itself; the exporter never writes to the ledger")
    format_one = _formatter(opts, ledger_path)

    ledger = AppendOnlyLedger(ledger_path, tighten_mode=False)   # a reader: the mode is the owner's to set
    end = opts.end
    verified_head: Optional[str] = None
    verified_total = 0
    if opts.verify:
        report = ledger.verify_chain()
        if not report.valid:
            print(f"{PROG}: chain verification failed at sequence {report.first_broken_sequence}: "
                  f"{report.error_detail}; nothing exported", file=sys.stderr)
            return 1
        # Export only what was verified: records appended after the check are left for the next run.
        verified_total, verified_head = report.total_events, report.head_hash
        end = verified_total if end is None else min(end, verified_total)

    sender: transport._Sender
    stream = None
    if opts.transport == "file":
        if output == "-":
            sender = transport.LineWriter(out_binary)
        else:
            stream = open(output, "wb")
            sender = transport.LineWriter(stream)
        where = "stdout" if output == "-" else output
    elif opts.transport == "udp":
        sender = transport.UdpSender(opts.host, opts.port, timeout=opts.timeout)
        where = f"udp://{opts.host}:{opts.port}"
    elif opts.transport == "tcp":
        sender = transport.TcpSender(opts.host, opts.port, timeout=opts.timeout)
        where = f"tcp://{opts.host}:{opts.port}"
    else:
        sender = transport.TlsSender(opts.host, opts.port, ca_file=opts.ca_file, server_name=opts.server_name,
                                     client_cert=opts.client_cert, client_key=opts.client_key, timeout=opts.timeout)
        where = f"tls://{opts.host}:{opts.port}"

    count = 0
    changed = False
    try:
        with sender:
            for event in ledger.iter_events(start=opts.start, end=end):
                if verified_head is not None and event.sequence == verified_total and event.event_hash != verified_head:
                    changed = True
                    break
                sender.send(format_one(event))
                count += 1
    finally:
        if stream is not None:
            stream.close()
    if changed:
        print(f"{PROG}: the ledger changed after verification (record {verified_total} no longer matches the "
              f"verified head); {count} events were exported before it was detected", file=sys.stderr)
        return 1
    print(f"{PROG}: exported {count} events ({opts.format}) to {where}", file=sys.stderr)
    return 0


def run(argv: Optional[Sequence[str]] = None) -> int:
    parser = _parser()
    try:
        opts = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:  # argparse: --help (0) or a usage error (2)
        return int(exc.code or 0)
    ledger_path = opts.ledger or os.environ.get("ARGUS_LEDGER_PATH")
    try:
        if not ledger_path:
            raise UsageError("name the ledger with --ledger PATH or ARGUS_LEDGER_PATH")
        return export(opts, ledger_path, sys.stdout.buffer)
    except UsageError as exc:
        print(f"{PROG}: {exc}", file=sys.stderr)
        return 2
    except common.UnexportableEvent as exc:
        print(f"{PROG}: {exc}; export stopped", file=sys.stderr)
        return 2
    except (OSError, ValueError, LedgerError) as exc:  # sockets, TLS (ssl.SSLError is an OSError), files, records
        print(f"{PROG}: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2


def main(argv: Optional[List[str]] = None) -> int:
    return run(argv)
