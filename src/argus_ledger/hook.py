"""``argus-hook``: record Claude Code tool calls in an Argus ledger.

Claude Code runs one ``argus-hook`` process per hook event and passes the event as JSON on stdin. Three
events are recorded, with the same shape the Hermes ``argus-ledger`` plugin writes:

* ``PreToolUse`` -> ``tool_authorization``: the call was about to run.
* ``PostToolUse`` / ``PostToolUseFailure`` -> ``tool_execution``: what came of it.

Each record carries the tool name, the argument names, a keyed digest of the arguments, the outcome, the
duration, an opaque session reference, a ``gateway_ref`` joining the pre and post records of one call, and
the harness name and version. Argument values, tool output and error text are never stored: only the
first-line ``Exit code N`` of a failed shell call is read, as an integer.

The argument digest is HMAC-SHA256 under a key kept in ``ARGUS_HOOK_KEY_FILE`` (default
``~/.config/argus/hook.key``), created owner-only on first use. The key never enters the ledger or any
output. Every hook process uses the same key, so the pre and post records of one call have the same digest
and two calls with the same arguments can be matched by whoever holds the key.

Start-up cost: one process runs per hook event, so this module and everything it imports stay on the
standard library. Records are written through ``AppendOnlyLedger._append_record``, the same writer
``append`` wraps, which returns the stored record without building the pydantic model.

Failure policy: the hook never slows a session on purpose and, by default, never blocks one. If the
ledger cannot be written, it prints one line on stderr and exits 0. With ``--fail-closed`` a
``PreToolUse`` that cannot be recorded exits 2, which makes Claude Code refuse the tool call; post events
always exit 0, because the tool has already run.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
from typing import Any, Dict, List, Optional, Sequence, TextIO

from .ledger import AppendOnlyLedger

HARNESS_NAME = "claude-code"
ACTOR = "claude_code_hook"
EVENTS = {
    "PreToolUse": "tool_authorization",
    "PostToolUse": "tool_execution",
    "PostToolUseFailure": "tool_execution",
}
TOOL_NAME_MAX_CHARS = 128
ARG_KEY_MAX_CHARS = 64
ARG_KEYS_MAX = 64
HARNESS_VERSION_MAX_CHARS = 64
MAX_INT = 2 ** 53 - 1
KEY_BYTES = 32
_PLAIN_ARG_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}\Z")
_EXIT_LINE = re.compile(r"Exit code (-?\d{1,10})\Z")


def default_ledger_path() -> str:
    state = os.environ.get("XDG_STATE_HOME") or os.path.join(os.path.expanduser("~"), ".local", "state")
    return os.path.join(state, "argus", "claude-code.jsonl")


def default_key_path() -> str:
    config = os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    return os.path.join(config, "argus", "hook.key")


def ascii_text(value: Any, max_chars: int) -> str:
    """Any value as capped printable ASCII; what is not printable is escaped, never dropped."""
    try:
        text = value if isinstance(value, str) else str(value)
        text = text.encode("unicode_escape").decode("ascii")
    except Exception:
        text = f"<{type(value).__name__}>"
    return text if len(text) <= max_chars else text[: max_chars - 3] + "..."


def load_or_create_key(path: str) -> bytes:
    """The digest key at ``path``, created (0600, parent 0700) with 32 random bytes if absent."""
    try:
        with open(path, "rb") as fh:
            key = fh.read()
    except FileNotFoundError:
        directory = os.path.dirname(path) or "."
        os.makedirs(directory, mode=0o700, exist_ok=True)
        key = secrets.token_bytes(KEY_BYTES)
        # Written whole to a private temporary name, then linked into place: link() fails if the name exists
        # and never exposes a partly written file, so a concurrent hook reads either no key or the whole key.
        tmp = os.path.join(directory, f".{os.path.basename(path)}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(key)
                fh.flush()
                os.fsync(fh.fileno())
            try:
                os.link(tmp, path)
            except FileExistsError:   # another hook process made it first: use theirs
                with open(path, "rb") as fh:
                    key = fh.read()
        finally:
            os.unlink(tmp)
    if len(key) < 16:
        raise ValueError("hook key file holds fewer than 16 bytes")
    return key


def _keyed(key: bytes, domain: str, text: str, chars: int) -> str:
    return hmac.new(key, f"argus:{domain}:".encode() + text.encode("utf-8", "surrogatepass"),
                    hashlib.sha256).hexdigest()[:chars]


def args_digest(key: bytes, args: Any) -> Optional[str]:
    """Keyed digest of the canonical JSON of the arguments (16 hex chars), as the Hermes plugin writes it."""
    if not isinstance(args, dict) or not args:
        return None
    try:
        canonical = json.dumps(args, sort_keys=True, default=str, separators=(",", ":"), ensure_ascii=True)
    except Exception:
        return None
    return hmac.new(key, canonical.encode("ascii"), hashlib.sha256).hexdigest()[:16]


def session_ref(session_id: Any) -> Optional[str]:
    """Domain-separated SHA-256 prefix of the session id (same rule as the Hermes plugin)."""
    text = str(session_id or "").strip()
    if not text:
        return None
    return hashlib.sha256(f"argus:session:{text}".encode("utf-8", "surrogatepass")).hexdigest()[:16]


def safe_arg_keys(args: Any) -> List[str]:
    """Argument names, sorted. A name outside the identifier grammar was chosen by the model and may be a
    value, so it is stored as ``[redacted]``."""
    if not isinstance(args, dict):
        return []
    names = sorted((k if type(k) is str and _PLAIN_ARG_KEY.match(k) else "[redacted]") for k in args)
    if len(names) > ARG_KEYS_MAX:
        names = names[:ARG_KEYS_MAX] + [f"[+{len(names) - ARG_KEYS_MAX} more]"]
    return names


def harness_version() -> str:
    raw = os.environ.get("ARGUS_HARNESS_VERSION", "").strip()
    return ascii_text(raw, HARNESS_VERSION_MAX_CHARS) if raw else "unknown"


def _int(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0
    try:
        n = int(value)
    except (OverflowError, ValueError):
        return 0
    return n if -MAX_INT <= n <= MAX_INT else 0


def _exit_code(error: Any) -> Optional[int]:
    if not isinstance(error, str):
        return None
    match = _EXIT_LINE.match(error.split("\n", 1)[0].strip())
    return int(match.group(1)) if match else None


def build_payload(event: Dict[str, Any], key: bytes) -> Dict[str, Any]:
    """The full payload for one hook event. May raise on input it cannot handle; the caller then writes the
    minimal record."""
    name = event["hook_event_name"]
    args = event.get("tool_input")
    payload: Dict[str, Any] = {
        "tool": ascii_text(event.get("tool_name"), TOOL_NAME_MAX_CHARS),
        "hook_event": name,
        "arg_keys": safe_arg_keys(args),
        "harness": HARNESS_NAME,
        "harness_version": harness_version(),
    }
    digest = args_digest(key, args)
    if digest:
        payload["args_digest"] = digest
    call_id = event.get("tool_use_id")
    if isinstance(call_id, str) and call_id:
        payload["gateway_ref"] = "gw_" + _keyed(key, "call", call_id, 32)
    ref = session_ref(event.get("session_id"))
    if ref:
        payload["session_ref"] = ref
    if name == "PreToolUse":
        return payload
    failed = name == "PostToolUseFailure"
    payload["model_ref"] = "unknown"   # Claude Code gives tool hooks no model name
    payload["status"] = "error" if failed else "ok"
    payload["outcome"] = "error" if failed else "ok"
    payload["duration_ms"] = _int(event.get("duration_ms"))
    payload["error_type"] = None
    if failed:
        payload["error_type"] = "interrupt" if event.get("is_interrupt") is True else "tool_error"
        code = _exit_code(event.get("error"))
        if code is not None:
            payload["exit_code"] = code
    return payload


def minimal_payload(event: Dict[str, Any], refused: BaseException) -> Dict[str, Any]:
    """The record of last resort: only values this module makes itself or escapes to capped ASCII."""
    payload: Dict[str, Any] = {
        "tool": ascii_text(event.get("tool_name"), TOOL_NAME_MAX_CHARS),
        "hook_event": ascii_text(event.get("hook_event_name"), 32),
        "arg_keys": safe_arg_keys(event.get("tool_input")),
        "harness": HARNESS_NAME,
        "enrichment_refused": ascii_text(type(refused).__name__, 64),
    }
    if event.get("hook_event_name") != "PreToolUse":
        failed = event.get("hook_event_name") == "PostToolUseFailure"
        payload["status"] = "error" if failed else "ok"
        payload["duration_ms"] = _int(event.get("duration_ms"))
    return payload


def record(event: Dict[str, Any], ledger: AppendOnlyLedger, key: bytes) -> Any:
    event_type = EVENTS[event["hook_event_name"]]
    try:
        return ledger._append_record(event_type, ACTOR, build_payload(event, key))
    except (OSError, PermissionError):
        raise   # the ledger itself cannot be written: a smaller record would fail the same way
    except Exception as refused:
        return ledger._append_record(event_type, ACTOR, minimal_payload(event, refused))


def help_text(path: str) -> str:
    """``path`` for an argparse help string: ASCII (``--help`` must print on any terminal encoding)
    and with ``%`` doubled, since argparse formats the string."""
    return path.encode("unicode_escape").decode("ascii").replace("%", "%%")


def main(argv: Optional[Sequence[str]] = None, *, stdin: Optional[TextIO] = None,
         stdout: Optional[TextIO] = None, stderr: Optional[TextIO] = None) -> int:
    del stdout   # nothing is printed on stdout: Claude Code would read it as hook output
    stdin = stdin if stdin is not None else sys.stdin
    stderr = stderr if stderr is not None else sys.stderr
    parser = argparse.ArgumentParser(prog="argus-hook", description="Record Claude Code tool calls in Argus.")
    parser.add_argument("--ledger", help="ledger file (default: $ARGUS_LEDGER_PATH, then %s)"
                                         % help_text(default_ledger_path()))
    parser.add_argument("--key-file", help="digest key file (default: $ARGUS_HOOK_KEY_FILE, then %s)"
                                           % help_text(default_key_path()))
    parser.add_argument("--fail-closed", action="store_true",
                        help="exit 2 (block the tool call) when a PreToolUse event cannot be recorded")
    args = parser.parse_args(list(argv) if argv is not None else None)
    ledger_path = args.ledger or os.environ.get("ARGUS_LEDGER_PATH") or default_ledger_path()
    key_path = args.key_file or os.environ.get("ARGUS_HOOK_KEY_FILE") or default_key_path()

    hook_event = None
    try:
        raw = stdin.read()
        try:
            event = json.loads(raw)
            if not isinstance(event, dict):
                raise ValueError("hook input is not a JSON object")
        except ValueError as refused:
            AppendOnlyLedger(ledger_path)._append_record(
                "hook_input_refused", ACTOR,
                {"reason": ascii_text(type(refused).__name__, 64), "bytes": _int(len(raw)),
                 "harness": HARNESS_NAME})
            return 0
        hook_event = event.get("hook_event_name")
        if hook_event not in EVENTS:
            return 0
        record(event, AppendOnlyLedger(ledger_path), load_or_create_key(key_path))
        return 0
    except Exception as exc:
        print(f"argus-hook: event not recorded ({ascii_text(type(exc).__name__, 64)}: "
              f"{ascii_text(exc, 200)})", file=stderr)
        if args.fail_closed and hook_event == "PreToolUse":
            return 2
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
