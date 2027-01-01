"""argus-hook: Claude Code PreToolUse / PostToolUse / PostToolUseFailure hooks writing an Argus ledger.

Recorded hook input follows the Claude Code hooks reference (common fields plus tool_name, tool_input,
tool_use_id; PostToolUse adds tool_response and duration_ms; PostToolUseFailure adds error,
is_interrupt and duration_ms)."""
from __future__ import annotations

import io
import json
import os
import shutil
import stat
import subprocess
import sys
from datetime import datetime
from pathlib import Path

import pytest

from argus_ledger import AppendOnlyLedger
from argus_ledger import hook

REPO = Path(__file__).resolve().parents[1]
MARKER = "ZZ-ARGUS-MARKER-7f3a9c-DO-NOT-STORE"

PRE = {
    "session_id": "abc123",
    "prompt_id": "550e8400-e29b-41d4-a716-446655440000",
    "transcript_path": "/home/user/.claude/projects/x/transcript.jsonl",
    "cwd": "/home/user/my-project",
    "permission_mode": "default",
    "hook_event_name": "PreToolUse",
    "tool_name": "Bash",
    "tool_input": {"command": "npm test", "description": "Run test suite", "timeout": 120000,
                   "run_in_background": False},
    "tool_use_id": "toolu_01ABC123",
}
POST = {
    "session_id": "abc123",
    "transcript_path": "/home/user/.claude/projects/x/transcript.jsonl",
    "cwd": "/home/user/my-project",
    "permission_mode": "default",
    "hook_event_name": "PostToolUse",
    "tool_name": "Bash",
    "tool_input": dict(PRE["tool_input"]),
    "tool_response": {"stdout": "all tests passed", "stderr": "", "interrupted": False},
    "tool_use_id": "toolu_01ABC123",
    "duration_ms": 4187,
}
FAIL = {
    "session_id": "abc123",
    "transcript_path": "/home/user/.claude/projects/x/transcript.jsonl",
    "cwd": "/home/user/my-project",
    "permission_mode": "default",
    "hook_event_name": "PostToolUseFailure",
    "tool_name": "Bash",
    "tool_input": {"command": "npm test", "description": "Run test suite"},
    "tool_use_id": "toolu_01FAIL",
    "error": "Exit code 1\nError: Cannot find module 'express'",
    "is_interrupt": False,
    "duration_ms": 4187,
}


@pytest.fixture()
def env(tmp_path, monkeypatch):
    ledger = tmp_path / "ledger" / "audit.jsonl"
    key = tmp_path / "cfg" / "hook.key"
    monkeypatch.setenv("ARGUS_LEDGER_PATH", str(ledger))
    monkeypatch.setenv("ARGUS_HOOK_KEY_FILE", str(key))
    monkeypatch.delenv("ARGUS_HARNESS_VERSION", raising=False)
    return ledger, key


def _run(event, argv=()):
    out, err = io.StringIO(), io.StringIO()
    code = hook.main(list(argv), stdin=io.StringIO(json.dumps(event)), stdout=out, stderr=err)
    return code, out.getvalue(), err.getvalue()


def _events(path):
    return list(AppendOnlyLedger(str(path)).iter_events())


def test_pre_event_records_tool_authorization(env):
    ledger, _ = env
    code, out, err = _run(PRE)
    assert (code, out) == (0, "")
    [ev] = _events(ledger)
    assert ev.event_type == "tool_authorization"
    assert ev.actor == "claude_code_hook"
    p = ev.payload
    assert p["tool"] == "Bash"
    assert p["arg_keys"] == ["command", "description", "run_in_background", "timeout"]
    assert len(p["args_digest"]) == 16 and int(p["args_digest"], 16) >= 0
    assert p["gateway_ref"].startswith("gw_")
    assert len(p["session_ref"]) == 16
    import hashlib
    assert p["session_ref"] != hashlib.sha256(b"argus:session:abc123").hexdigest()[:16]
    assert p["harness"] == "claude-code"
    assert p["harness_version"] == "unknown"
    assert p["hook_event"] == "PreToolUse"


def test_post_event_pairs_with_pre_and_records_outcome(env):
    ledger, _ = env
    _run(PRE)
    _run(POST)
    pre, post = _events(ledger)
    assert post.event_type == "tool_execution"
    q = post.payload
    assert q["status"] == "ok" and q["outcome"] == "ok"
    assert q["duration_ms"] == 4187
    assert q["error_type"] is None
    assert q["gateway_ref"] == pre.payload["gateway_ref"]
    assert q["args_digest"] == pre.payload["args_digest"]
    assert q["session_ref"] == pre.payload["session_ref"]
    assert q["arg_keys"] == pre.payload["arg_keys"]
    assert q["harness"] == "claude-code"
    assert q["model_ref"] == "unknown"


def test_failure_event_records_error_and_exit_code(env, monkeypatch):
    ledger, _ = env
    monkeypatch.setenv("ARGUS_HARNESS_VERSION", "2.1.300")
    _run(FAIL)
    [ev] = _events(ledger)
    q = ev.payload
    assert ev.event_type == "tool_execution"
    assert (q["status"], q["outcome"], q["error_type"]) == ("error", "error", "tool_error")
    assert q["exit_code"] == 1
    assert q["harness_version"] == "2.1.300"
    interrupted = dict(FAIL, is_interrupt=True, error="aborted")
    _run(interrupted)
    assert _events(ledger)[-1].payload["error_type"] == "interrupt"
    assert "exit_code" not in _events(ledger)[-1].payload


def test_marker_and_key_never_reach_the_ledger(env):
    ledger, key = env
    pre = dict(PRE, tool_input={"command": f"echo {MARKER}", MARKER: MARKER})
    post = dict(POST, tool_input=pre["tool_input"], tool_response={"stdout": MARKER})
    fail = dict(FAIL, tool_input={"command": MARKER}, error=f"Exit code 2\n{MARKER}")
    for e in (pre, post, fail):
        assert _run(e)[0] == 0
    data = ledger.read_bytes()
    assert MARKER.encode() not in data
    secret = key.read_bytes()
    assert secret not in data and secret.hex().encode() not in data
    assert len(_events(ledger)) == 3
    # A marker used as an argument name is a value the model chose: it is not stored either.
    assert all(MARKER not in json.dumps(ev.payload) for ev in _events(ledger))


def test_key_file_is_created_owner_only_and_keys_the_digest(env, monkeypatch, tmp_path):
    ledger, key = env
    _run(PRE)
    assert stat.S_IMODE(key.stat().st_mode) == 0o600
    assert len(key.read_bytes()) >= 32
    first = _events(ledger)[0].payload["args_digest"]
    _run(PRE)
    assert _events(ledger)[1].payload["args_digest"] == first      # same key, same digest across processes
    monkeypatch.setenv("ARGUS_HOOK_KEY_FILE", str(tmp_path / "other.key"))
    _run(PRE)
    assert _events(ledger)[2].payload["args_digest"] != first      # another key, another digest


def test_unwritable_ledger_fails_open_by_default(env, monkeypatch, tmp_path):
    blocker = tmp_path / "is_a_dir"
    blocker.mkdir()
    monkeypatch.setenv("ARGUS_LEDGER_PATH", str(blocker))
    code, out, err = _run(PRE)
    assert code == 0 and out == ""
    assert "argus-hook: event not recorded" in err
    assert MARKER not in err


def test_fail_closed_blocks_pre_tool_use_only(env, monkeypatch, tmp_path):
    blocker = tmp_path / "is_a_dir"
    blocker.mkdir()
    monkeypatch.setenv("ARGUS_LEDGER_PATH", str(blocker))
    code, _, err = _run(PRE, ["--fail-closed"])
    assert code == 2 and "not recorded" in err
    code, _, _ = _run(POST, ["--fail-closed"])   # the tool already ran: blocking now changes nothing
    assert code == 0


def test_unreadable_input_is_recorded_minimally(env):
    ledger, _ = env
    out, err = io.StringIO(), io.StringIO()
    code = hook.main([], stdin=io.StringIO("{not json " + MARKER), stdout=out, stderr=err)
    assert code == 0
    [ev] = _events(ledger)
    assert ev.event_type == "hook_input_refused"
    assert ev.payload["reason"] == "JSONDecodeError"
    assert MARKER.encode() not in ledger.read_bytes()


def test_odd_tool_input_falls_back_to_minimal_record(env):
    ledger, _ = env
    odd = dict(PRE, tool_name="x" * 5000, tool_input={"a" * 900: 1.5, "b\ud800": 2})
    assert _run(odd)[0] == 0
    [ev] = _events(ledger)
    assert len(ev.payload["tool"]) <= 128
    assert all(len(k) <= 128 for k in ev.payload["arg_keys"])


def test_other_hook_events_are_ignored(env):
    ledger, _ = env
    assert _run({"hook_event_name": "Stop", "session_id": "abc"})[0] == 0
    assert not ledger.exists()


# ---- concurrency: separate processes appending to one ledger -----------------------------------------------
# Children import only argus_ledger (never this test module), so they run the same under `pytest` and
# `python -m pytest` with --import-mode=importlib. Every wait is bounded: a dead child fails the test.

_WRITER = """
import io, json, sys
from argus_ledger import hook
worker, n = int(sys.argv[1]), int(sys.argv[2])
pre, post = json.loads(sys.argv[3]), json.loads(sys.argv[4])
for i in range(n):
    ev = dict(pre if i % 2 == 0 else post, tool_use_id=f"toolu_{worker}_{i // 2}")
    err = io.StringIO()
    if hook.main([], stdin=io.StringIO(json.dumps(ev)), stdout=io.StringIO(), stderr=err) != 0 or err.getvalue():
        sys.exit("hook failed: " + err.getvalue())
"""

_KEY_LOADER = """
import sys
from argus_ledger import hook
sys.stdout.write(hook.load_or_create_key(sys.argv[1]).hex())
"""


def _child_env(**extra):
    path = [str(REPO / "src")] + [p for p in [os.environ.get("PYTHONPATH")] if p]
    return dict(os.environ, PYTHONPATH=os.pathsep.join(path), **extra)


def _run_all(cmds, env, timeout=180):
    procs = [subprocess.Popen(c, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE) for c in cmds]
    outs = []
    for p in procs:
        out, err = p.communicate(timeout=timeout)
        assert p.returncode == 0, err.decode(errors="replace")
        outs.append(out)
    return outs


def _argus_verify():
    for c in (REPO / "target/release/argus-verify", REPO / "target/debug/argus-verify"):
        if c.exists():
            return str(c)
    return shutil.which("argus-verify")


def _check_chain(ledger, expected):
    events = _events(ledger)
    assert [e.sequence for e in events] == list(range(1, expected + 1))
    stamps = [datetime.fromisoformat(e.timestamp.replace("Z", "+00:00")) for e in events]
    assert all(a < b for a, b in zip(stamps, stamps[1:]))
    assert AppendOnlyLedger(str(ledger)).verify_chain().valid
    verifier = _argus_verify()
    if verifier is None:
        if os.environ.get("CI"):
            pytest.fail("argus-verify is not built")
        pytest.skip("argus-verify is not built")
    run = subprocess.run([verifier, "--json", str(ledger)], capture_output=True, text=True)
    assert run.returncode == 0, run.stdout + run.stderr
    assert json.loads(run.stdout)["valid"] is True


def test_concurrent_first_use_agrees_on_one_whole_key(tmp_path):
    """Regression: the key file was created empty and then written, so a racing hook could read 0 bytes."""
    for round_ in range(5):
        path = tmp_path / f"r{round_}" / "hook.key"
        keys = _run_all([[sys.executable, "-c", _KEY_LOADER, str(path)]] * 16, _child_env())
        assert len(set(keys)) == 1 and len(bytes.fromhex(keys[0].decode())) == 32
        assert sorted(os.listdir(path.parent)) == ["hook.key"]   # no temporary left behind


def test_parallel_writers_keep_one_strict_chain(tmp_path):
    ledger = tmp_path / "audit.jsonl"
    workers, per = 8, 200
    env = _child_env(ARGUS_LEDGER_PATH=str(ledger), ARGUS_HOOK_KEY_FILE=str(tmp_path / "hook.key"))
    _run_all([[sys.executable, "-c", _WRITER, str(w), str(per), json.dumps(PRE), json.dumps(POST)]
              for w in range(workers)], env, timeout=300)
    _check_chain(ledger, workers * per)


def test_parallel_cli_processes_keep_one_strict_chain(tmp_path):
    """The console entry point itself, as Claude Code runs it: one process per event."""
    ledger = tmp_path / "audit.jsonl"
    env = dict(os.environ, ARGUS_LEDGER_PATH=str(ledger), ARGUS_HOOK_KEY_FILE=str(tmp_path / "hook.key"),
               PYTHONPATH=os.pathsep.join([str(REPO / "src")] + [p for p in [os.environ.get("PYTHONPATH")] if p]))
    procs = []
    for w in range(8):
        for i in range(4):
            ev = dict(PRE if i % 2 == 0 else POST, tool_use_id=f"toolu_cli_{w}_{i // 2}")
            p = subprocess.Popen([sys.executable, "-m", "argus_ledger.hook"], stdin=subprocess.PIPE, env=env,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            procs.append((p, json.dumps(ev).encode()))
    for p, data in procs:
        out, err = p.communicate(data, timeout=120)
        assert p.returncode == 0, err
        assert out == b""
    _check_chain(ledger, 32)
