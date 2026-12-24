"""``argus-verify-py``: verify an Argus ledger from the Python package, with no Rust toolchain.

It runs :meth:`AppendOnlyLedger.verify_chain` (the Rust verifier through ``argus_ledger_native`` when
that extension is installed, the pure-Python loop otherwise) and reports the verdict with the exit
codes of the Rust ``argus-verify`` binary:

* ``0``: the chain is valid and every anchor given is in it;
* ``1``: integrity violation (malformed record, broken hash, link, sequence, timestamp or anchor);
* ``2``: usage error, or the ledger or an anchor file is missing or unreadable.

The name differs from the Rust binary on purpose: an image or a PATH that holds both must not have one
replace the other. The options below mean what they mean there; the Rust binary has more (signature
keys, ``--benchmark``, ``--crypto-info``, ``--require-fips``).

A chain that verifies without ``--anchor`` is internally consistent and nothing more: whoever can write
the file can rewrite every record and recompute every hash. ``--anchor`` (a sequence and event hash kept
where the writer cannot change them) is what detects a rewrite, a rollback or a truncation. On success
the command prints the current head as ``SEQ:HASH``, which is the value to keep as the next anchor.

Signatures are not checked by this command. The ledger is ``LEDGER``, else ``--ledger``, else
``ARGUS_LEDGER_PATH``, else the ``argus-hook`` default. Nothing is ever created or written.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
import warnings
from typing import Any, Dict, List, Optional, Sequence, TextIO, Tuple

from .hook import default_ledger_path

EXIT_OK = 0
EXIT_INTEGRITY = 1
EXIT_USAGE = 2
MAX_ANCHOR_FILE_BYTES = 16 << 20
_HASH = re.compile(r"[0-9a-f]{64}")
_SEQUENCE = re.compile(r"[1-9][0-9]{0,19}")
_U64_MAX = 2 ** 64 - 1

Anchor = Tuple[int, str]


class UsageError(Exception):
    """A problem with the command line or a file it names (exit 2), not with the chain."""


def _anchor(sequence: Any, digest: Any, where: str) -> Anchor:
    if isinstance(sequence, bool) or not isinstance(sequence, int) or not 1 <= sequence <= _U64_MAX:
        raise UsageError(f"{where}: sequence must be an integer from 1 to 2**64 - 1")
    if not isinstance(digest, str) or not _HASH.fullmatch(digest):
        raise UsageError(f"{where}: event hash must be 64 lowercase hex digits")
    return sequence, digest


def parse_anchor(text: str) -> Anchor:
    """``SEQ:HASH`` as the Rust binary takes it."""
    sequence, sep, digest = text.partition(":")
    if not sep or not _SEQUENCE.fullmatch(sequence):
        raise UsageError("--anchor: expected <SEQ>:<HASH> with SEQ a positive integer")
    return _anchor(int(sequence), digest, "--anchor")


def load_anchor_file(path: str) -> List[Anchor]:
    """Checkpoints from an anchor file: ``{"checkpoints": [...]}``, an array, or one object; each
    checkpoint names ``sequence`` (or ``seq``) and ``head_hash`` (or ``event_hash``). An empty set is
    refused: a file that anchors nothing would pass every chain."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError as exc:
        raise UsageError(f"anchor file error: {path}: {exc.strerror or exc}") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise UsageError(f"anchor file error: {path} is not a regular file")
        if info.st_size > MAX_ANCHOR_FILE_BYTES:
            raise UsageError(f"anchor file error: {path} is larger than {MAX_ANCHOR_FILE_BYTES} bytes")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw = fh.read(MAX_ANCHOR_FILE_BYTES + 1)
    finally:
        if fd >= 0:
            os.close(fd)
    try:
        value = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError) as exc:
        raise UsageError(f"invalid JSON in anchor file {path}: {type(exc).__name__}") from exc
    if isinstance(value, dict) and isinstance(value.get("checkpoints"), list):
        checkpoints = value["checkpoints"]
    elif isinstance(value, list):
        checkpoints = value
    elif isinstance(value, dict):
        checkpoints = [value]
    else:
        raise UsageError(f"anchor file {path} must contain a checkpoint object or array")
    if not checkpoints:
        raise UsageError(f"anchor file {path} contains no checkpoints (empty anchor set)")
    anchors = []
    for index, checkpoint in enumerate(checkpoints):
        if not isinstance(checkpoint, dict):
            raise UsageError(f"anchor file {path}: checkpoint {index} is not an object")
        sequence = checkpoint["sequence"] if "sequence" in checkpoint else checkpoint.get("seq")
        digest = checkpoint["head_hash"] if "head_hash" in checkpoint else checkpoint.get("event_hash")
        anchors.append(_anchor(sequence, digest, f"anchor file {path}: checkpoint {index}"))
    return anchors


def _require_ledger_file(path: str) -> None:
    try:
        info = os.lstat(path)
    except OSError as exc:
        raise UsageError(f"ledger not found: {path}: {exc.strerror or exc}") from exc
    if not stat.S_ISREG(info.st_mode):
        raise UsageError(f"ledger is not a regular file: {path}")


def verify(path: str, anchors: Sequence[Anchor], legacy_timestamps_before: Optional[int]) -> Dict[str, Any]:
    """Verify ``path`` against every anchor. Returns the report as a dict, with ``anchors_checked``,
    ``head_sequence`` and ``warnings`` added. The first anchor goes through ``verify_chain``; the
    others are compared in one further pass, which is sound because that pass runs only over a chain
    just found valid, where a record's sequence number is its position."""
    from .ledger import AppendOnlyLedger
    from .models import ChainAnchor

    by_sequence: Dict[int, str] = {}
    conflict: Optional[int] = None
    for sequence, digest in anchors:
        if by_sequence.setdefault(sequence, digest) != digest and conflict is None:
            conflict = sequence
    # The highest anchor goes to verify_chain: a truncated chain fails there without a second pass.
    top = max(by_sequence) if by_sequence else None
    first = ChainAnchor(sequence=top, event_hash=by_sequence[top]) if top is not None else None
    ledger = AppendOnlyLedger(path)
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        report = ledger.verify_chain(anchor=first, legacy_timestamps_before=legacy_timestamps_before)
    out = report.model_dump(mode="json")
    out["anchors_checked"] = len(by_sequence)
    out["head_sequence"] = report.total_events if report.valid else None
    out["warnings"] = sorted(set(out.get("warnings") or []) | {str(w.message) for w in caught})

    def broken(at: int, detail: str) -> Dict[str, Any]:
        out.update(valid=False, first_broken_sequence=at, head_sequence=None, error_detail=detail)
        return out

    if not report.valid:
        return out
    if conflict is not None:   # two hashes named for one position: at most one of them can be in the chain
        return broken(conflict, f"Anchor mismatch at sequence {conflict}: two different hashes were given")
    wanted = {sequence: digest for sequence, digest in by_sequence.items() if sequence != top}
    if not wanted:
        return out
    for event in ledger.iter_events(start=min(wanted), end=max(wanted)):
        expected = wanted.pop(event.sequence, None)
        if expected is not None and event.event_hash != expected:
            return broken(event.sequence, f"Anchor mismatch at sequence {event.sequence}: the chain holds "
                                          "a different event hash")
    if wanted:
        return broken(min(wanted), f"Chain does not contain anchored event {min(wanted)}")
    return out


def main(argv: Optional[Sequence[str]] = None, *, stdout: Optional[TextIO] = None,
         stderr: Optional[TextIO] = None) -> int:
    stdout = stdout if stdout is not None else sys.stdout
    stderr = stderr if stderr is not None else sys.stderr
    parser = argparse.ArgumentParser(
        prog="argus-verify-py",
        description="Verify an Argus ledger's hash chain. Exit 0 valid, 1 integrity violation, 2 usage or "
                    "file error. Without --anchor a rewritten chain passes; see the module docstring.",
    )
    parser.add_argument("ledger", nargs="?", help="ledger file")
    parser.add_argument("--ledger", dest="ledger_option", metavar="PATH",
                        help="ledger file (default: $ARGUS_LEDGER_PATH, then %s)" % default_ledger_path())
    parser.add_argument("--anchor", action="append", default=[], metavar="SEQ:HASH",
                        help="the chain must hold this event hash at this sequence (repeatable)")
    parser.add_argument("--anchor-file", action="append", default=[], metavar="PATH",
                        help="JSON checkpoints the chain must hold (repeatable, non-empty)")
    parser.add_argument("--legacy-timestamps-before", type=int, metavar="SEQ",
                        help="below sequence SEQ (>= 1), count timestamp regressions instead of failing")
    parser.add_argument("--json", action="store_true", help="print the report as one JSON object")

    def _usage(message: str) -> None:   # argparse would exit 2 itself, but through SystemExit
        raise UsageError(message)

    parser.error = _usage   # type: ignore[method-assign]
    raw_args = list(argv) if argv is not None else sys.argv[1:]
    try:
        try:
            args = parser.parse_args(raw_args)
        except SystemExit as exc:   # --help
            return int(exc.code or 0)
        if args.ledger and args.ledger_option:
            raise UsageError("give the ledger once: as LEDGER or with --ledger")
        if args.legacy_timestamps_before is not None and args.legacy_timestamps_before < 1:
            raise UsageError("--legacy-timestamps-before must be >= 1")
        path = args.ledger or args.ledger_option or os.environ.get("ARGUS_LEDGER_PATH") or default_ledger_path()
        anchors = [parse_anchor(text) for text in args.anchor]
        for anchor_file in args.anchor_file:
            anchors.extend(load_anchor_file(anchor_file))
        _require_ledger_file(path)
        report = verify(path, anchors, args.legacy_timestamps_before)
    except UsageError as exc:
        if "--json" in raw_args:
            print(json.dumps({"valid": False, "error": "usage", "error_detail": str(exc)}), file=stdout)
        print(f"Error: {exc}", file=stderr)
        return EXIT_USAGE
    except OSError as exc:
        print(f"Error: cannot read the ledger: {exc.strerror or exc}", file=stderr)
        return EXIT_USAGE

    if args.json:
        print(json.dumps(report, sort_keys=True), file=stdout)
    elif report["valid"]:
        count = report["total_events"]
        print(f"OK: {count} event{'' if count == 1 else 's'}, chain valid (verifier: {report['verifier']})",
              file=stdout)
        if count:
            print(f"head: {count}:{report['head_hash']}", file=stdout)
        if report["anchors_checked"]:
            print(f"anchors: {report['anchors_checked']} checked", file=stdout)
        else:
            print("anchors: none given; this shows internal consistency only", file=stdout)
        for text in report["warnings"]:
            print(f"warning: {text}", file=stdout)
    else:
        at = report.get("first_broken_sequence")
        where = f" (first broken sequence {at})" if at is not None else ""
        print(f"FAIL: {report.get('error_detail') or 'chain is not valid'}{where}", file=stdout)
    return EXIT_OK if report["valid"] else EXIT_INTEGRITY


if __name__ == "__main__":
    raise SystemExit(main())
