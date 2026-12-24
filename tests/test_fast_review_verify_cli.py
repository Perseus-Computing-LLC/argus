"""Regression tests from the review of ``argus-verify-py``: exit codes, output and side effects
(findings FA-01, FA-04, FA-08 to FA-13, FA-15, FA-16).

Each test asserts the behaviour the review asked for; the ``control`` test beside it uses the same
fixture on the neighbouring case that was never wrong, and where it can, on the Rust binary.
"""
from __future__ import annotations

import io
import json
import os
import stat
import subprocess
from pathlib import Path

import pytest

from argus_ledger import verify_cli
from argus_ledger.ledger import AppendOnlyLedger

RUST = Path(__file__).resolve().parents[1] / "target/release/argus-verify"


@pytest.fixture(autouse=True)
def _environment(tmp_path, monkeypatch):
    for name in ("ARGUS_LEDGER_PATH", "ARGUS_AUDIT_PATH", "ARGUS_REQUIRE_FIPS", "ARGUS_LEDGER_PURE_PYTHON"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))


def _ledger(path, tampered=False):
    ledger = AppendOnlyLedger(str(path))
    for n in range(3):
        ledger.append("tool.exec", "writer", {"n": n})
    if tampered:
        path.write_bytes(path.read_bytes().replace(b'"n":1', b'"n":7', 1))
    return path


def _default_ledger(tmp_path):
    return _ledger(tmp_path / "state" / "argus" / "claude-code.jsonl")


def _verify(*argv):
    out, err = io.StringIO(), io.StringIO()
    code = verify_cli.main([str(a) for a in argv], stdout=out, stderr=err)
    return code, out.getvalue(), err.getvalue()


def _rust(*argv):
    if not RUST.is_file():
        pytest.skip("the argus-verify binary is not built")
    return subprocess.run([str(RUST), *map(str, argv)], capture_output=True, timeout=120).returncode


# ---- FA-01: an empty ledger argument ----

@pytest.mark.parametrize("argv", [[""], ["--ledger", ""]])
def test_an_empty_ledger_argument_is_a_usage_error(tmp_path, argv):
    """FA-01.

    This is ``argus-verify-py "$LEDGER"`` with LEDGER unset."""
    _default_ledger(tmp_path)
    assert _verify(*argv)[0] == 2


def test_control_no_argument_uses_the_default_and_rust_refuses_an_empty_one(tmp_path):
    """Control for FA-01."""
    _default_ledger(tmp_path)
    assert _verify()[0] == 0
    assert _verify(tmp_path / "absent.jsonl")[0] == 2
    assert _rust("") == 2


# ---- FA-04: ARGUS_REQUIRE_FIPS ----

def _fips_not_met(monkeypatch):
    from argus_ledger import fips

    monkeypatch.setattr(fips, "failures", lambda **_: ["not a FIPS host"])


def test_an_unmet_fips_requirement_exits_two(tmp_path, monkeypatch):
    """FA-04."""
    path = _ledger(tmp_path / "ledger.jsonl")
    _fips_not_met(monkeypatch)
    monkeypatch.setenv("ARGUS_REQUIRE_FIPS", "1")
    assert _verify(path)[0] == 2


def test_control_without_the_requirement_it_verifies_and_rust_exits_two_with_it(tmp_path, monkeypatch):
    """Control for FA-04."""
    path = _ledger(tmp_path / "ledger.jsonl")
    _fips_not_met(monkeypatch)
    assert _verify(path)[0] == 0
    monkeypatch.setenv("ARGUS_REQUIRE_FIPS", "1")
    assert _rust(path) == 2


# ---- FA-08: permission bits ----

def _mode_after(path, verify):
    path.chmod(0o640)
    assert verify(path) == 0
    return stat.S_IMODE(os.stat(path).st_mode)


def test_verifying_leaves_the_mode_of_the_ledger_alone(tmp_path):
    """FA-08."""
    assert _mode_after(_ledger(tmp_path / "ledger.jsonl"), lambda p: _verify(p)[0]) == 0o640


def test_control_the_rust_binary_leaves_the_mode_alone(tmp_path):
    """Control for FA-08."""
    assert _mode_after(_ledger(tmp_path / "ledger.jsonl"), _rust) == 0o640


# ---- FA-09: ARGUS_AUDIT_PATH ----

def test_a_tampered_ledger_named_by_argus_audit_path_does_not_pass(tmp_path, monkeypatch):
    """FA-09 (any nonzero exit)."""
    _default_ledger(tmp_path)
    monkeypatch.setenv("ARGUS_AUDIT_PATH", str(_ledger(tmp_path / "audit.jsonl", tampered=True)))
    assert _verify()[0] != 0


def test_control_argus_ledger_path_is_read_and_rust_reads_argus_audit_path(tmp_path, monkeypatch):
    """Control for FA-09."""
    _default_ledger(tmp_path)
    tampered = str(_ledger(tmp_path / "audit.jsonl", tampered=True))
    monkeypatch.setenv("ARGUS_AUDIT_PATH", tampered)
    assert _rust() == 1
    monkeypatch.setenv("ARGUS_LEDGER_PATH", tampered)
    assert _verify()[0] == 1


# ---- FA-10: --ledger given twice ----

def test_two_ledger_options_are_a_usage_error(tmp_path):
    """FA-10."""
    bad, good = _ledger(tmp_path / "bad.jsonl", tampered=True), _ledger(tmp_path / "good.jsonl")
    assert _verify("--ledger", bad, "--ledger", good)[0] == 2


def test_control_other_ways_of_naming_two_ledgers_are_refused(tmp_path):
    """Control for FA-10."""
    bad, good = _ledger(tmp_path / "bad.jsonl", tampered=True), _ledger(tmp_path / "good.jsonl")
    assert _verify("--ledger", bad)[0] == 1
    assert _verify(bad, good)[0] == _verify(bad, "--ledger", good)[0] == _rust(bad, good) == 2


# ---- FA-11: record text in the human-readable verdict (pure-Python verifier) ----

def _with_prev_hash(tmp_path, monkeypatch, text):
    monkeypatch.setenv("ARGUS_LEDGER_PURE_PYTHON", "1")   # what runs when argus_ledger_native is not installed
    path = _ledger(tmp_path / "ledger.jsonl")
    records = [json.loads(line) for line in path.read_text().splitlines()]
    records[1]["prev_hash"] = text
    path.write_text("".join(json.dumps(r) + "\n" for r in records))
    return path


def test_a_failed_verdict_cannot_contain_a_forged_success_line(tmp_path, monkeypatch):
    """FA-11."""
    path = _with_prev_hash(tmp_path, monkeypatch, "x\nhead: 3:" + "a" * 64)
    code, out, _ = _verify(path)
    assert code == 1
    assert not any(line.startswith("head: ") for line in out.splitlines())


def test_a_failed_verdict_prints_on_an_ascii_stdout(tmp_path, monkeypatch):
    """FA-11."""
    path = _with_prev_hash(tmp_path, monkeypatch, "\u2192")
    out = io.TextIOWrapper(io.BytesIO(), encoding="ascii")
    assert verify_cli.main([str(path)], stdout=out, stderr=io.StringIO()) == 1


def test_control_plain_record_text_prints_one_fail_line(tmp_path, monkeypatch):
    """Control for FA-11."""
    path = _with_prev_hash(tmp_path, monkeypatch, "x")
    out = io.TextIOWrapper(io.BytesIO(), encoding="ascii")
    assert verify_cli.main([str(path)], stdout=out, stderr=io.StringIO()) == 1
    out.flush()
    lines = out.buffer.getvalue().decode("ascii").splitlines()
    assert len(lines) == 2 and lines[0].startswith("FAIL: Broken prev_hash at sequence 2")
    assert lines[1] == f"ledger: {path}"   # FA-01: the verdict names the file that was checked


# ---- FA-12: --json and an unreadable ledger ----

def _unreadable(monkeypatch):
    def refuse(self, *args, **kwargs):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(AppendOnlyLedger, "verify_chain", refuse)


def test_json_mode_reports_an_unreadable_ledger_as_json(tmp_path, monkeypatch):
    """FA-12. ``verify_chain`` raising
    PermissionError is what a mode-000 ledger does; it is simulated so the test also holds for root."""
    path = _ledger(tmp_path / "ledger.jsonl")
    _unreadable(monkeypatch)
    code, out, _ = _verify(path, "--json")
    assert code == 2
    assert json.loads(out)["valid"] is False


def test_control_json_mode_reports_a_missing_ledger_as_json(tmp_path, monkeypatch):
    """Control for FA-12."""
    code, out, _ = _verify(tmp_path / "absent.jsonl", "--json")
    assert code == 2 and json.loads(out)["valid"] is False
    path = _ledger(tmp_path / "ledger.jsonl")
    _unreadable(monkeypatch)
    code, _, err = _verify(path, "--json")
    assert code == 2 and "Permission denied" in err


# ---- FA-13: --legacy-timestamps-before values ----

@pytest.mark.parametrize("value", ["1_0", " 3", str(2 ** 64)])
def test_a_cutoff_the_rust_binary_refuses_is_refused(tmp_path, value):
    """FA-13."""
    assert _verify(_ledger(tmp_path / "ledger.jsonl"), "--legacy-timestamps-before", value)[0] == 2


def test_control_both_commands_agree_on_other_cutoffs(tmp_path):
    """Control for FA-13."""
    path = _ledger(tmp_path / "ledger.jsonl")
    for value, code in (("3", 0), ("0", 2), ("x", 2)):
        assert _verify(path, "--legacy-timestamps-before", value)[0] == code
        assert _rust(path, "--legacy-timestamps-before", value) == code
    for value in ("1_0", " 3", str(2 ** 64)):
        assert _rust(path, "--legacy-timestamps-before", value) == 2


# ---- FA-15: --help ----

def test_help_works_when_the_state_directory_contains_a_percent_sign(monkeypatch, capsys):
    """FA-15."""
    monkeypatch.setenv("XDG_STATE_HOME", "/srv/50%off")
    assert _verify("--help")[0] == 0


def test_control_help_works_for_an_ordinary_state_directory(capsys):
    """Control for FA-15."""
    assert _verify("--help")[0] == 0
    assert "--anchor-file" in capsys.readouterr().out


# ---- FA-16: a reader that closes the pipe ----

def _verify_into_a_pipe(path, *, reader_open):
    read_end, write_end = os.pipe()
    if not reader_open:
        os.close(read_end)
    out = io.TextIOWrapper(io.FileIO(write_end, "w"), write_through=True)
    try:
        return verify_cli.main([str(path)], stdout=out, stderr=io.StringIO())
    finally:
        out.close()
        if reader_open:
            os.close(read_end)


def test_a_closed_pipe_is_not_reported_as_an_integrity_violation(tmp_path):
    """FA-16."""
    assert _verify_into_a_pipe(_ledger(tmp_path / "ledger.jsonl"), reader_open=False) != 1


def test_control_an_open_pipe_gets_the_verdict(tmp_path):
    """Control for FA-16."""
    assert _verify_into_a_pipe(_ledger(tmp_path / "ledger.jsonl"), reader_open=True) == 0


# ---- what the fixes added, beyond the review's own tests ----

def test_the_mcp_server_leaves_the_mode_of_the_ledger_alone(tmp_path):
    """FA-08 for the other reader: ``argus-mcp`` only reads, so it changes nothing about the file either."""
    from argus_ledger.mcp_server import ArgusMCPServer

    path = _ledger(tmp_path / "ledger.jsonl")
    path.chmod(0o640)
    for tool in ("argus_verify", "argus_tail"):
        reply = ArgusMCPServer(str(path)).handle_request(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": {}}})
        assert not reply["result"].get("isError"), reply
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o640
    AppendOnlyLedger(str(path))                       # a writer still makes the file owner-only
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600


def test_the_verdict_names_the_ledger_and_argus_ledger_path_comes_first(tmp_path, monkeypatch):
    """FA-01 and FA-09: the file checked is in the output, and the lookup order is the Rust binary's."""
    first, second = _ledger(tmp_path / "first.jsonl"), _ledger(tmp_path / "second.jsonl", tampered=True)
    monkeypatch.setenv("ARGUS_LEDGER_PATH", str(first))
    monkeypatch.setenv("ARGUS_AUDIT_PATH", str(second))
    code, out, _ = _verify()
    assert code == 0 and out.splitlines()[-1] == f"ledger: {first}"
    code, out, _ = _verify("--json")
    assert code == 0 and json.loads(out)["ledger"] == str(first)
    monkeypatch.setenv("ARGUS_LEDGER_PATH", "")       # empty is unset, as in the Rust binary
    assert _verify()[0] == _rust() == 1


def test_a_ledger_damaged_between_the_two_passes_fails_without_a_traceback(tmp_path, monkeypatch):
    """The review's unconfirmed item: the second pass (lower anchors) reads the file again."""
    from argus_ledger import LedgerCorruptionError

    path = _ledger(tmp_path / "ledger.jsonl")
    events = list(AppendOnlyLedger(str(path)).iter_events())

    def damaged(self, *args, **kwargs):
        raise LedgerCorruptionError("Malformed record at line 2")

    monkeypatch.setattr(AppendOnlyLedger, "iter_events", damaged)
    code, out, _ = _verify(path, *(f"--anchor={e.sequence}:{e.event_hash}" for e in events))
    assert code == 1 and out.startswith("FAIL: Malformed record at line 2")


@pytest.mark.parametrize("value", ["+3", "007", str(2 ** 64 - 1)])
def test_a_cutoff_the_rust_binary_takes_is_taken(tmp_path, value):
    """FA-13, the other direction: the stricter parser refuses nothing Rust accepts."""
    path = _ledger(tmp_path / "ledger.jsonl")
    assert _verify(path, "--legacy-timestamps-before", value)[0] == 0
    assert _rust(path, "--legacy-timestamps-before", value) == 0


def test_json_mode_says_which_kind_of_error(tmp_path, monkeypatch):
    """FA-12: an unreadable ledger is ``io``, a bad command line is ``usage``."""
    path = _ledger(tmp_path / "ledger.jsonl")
    assert json.loads(_verify(path, "--json", "--anchor", "x")[1])["error"] == "usage"
    _unreadable(monkeypatch)
    assert json.loads(_verify(path, "--json")[1])["error"] == "io"


def test_the_hook_help_works_when_the_state_directory_contains_a_percent_sign(monkeypatch, capsys):
    """FA-15 in ``argus-hook``, which built its help the same way."""
    from argus_ledger import hook

    monkeypatch.setenv("XDG_STATE_HOME", "/srv/50%off")
    with pytest.raises(SystemExit) as done:
        hook.main(["--help"])
    assert done.value.code == 0 and "/srv/50%off" in capsys.readouterr().out


@pytest.mark.parametrize("tampered", [False, True])
def test_the_command_run_into_a_closed_pipe_exits_with_the_verdict_and_says_nothing(tmp_path, tampered):
    """FA-16 for the real process, where the interpreter's flush at exit must not fail either."""
    import sys

    path = _ledger(tmp_path / "ledger.jsonl", tampered=tampered)
    read_end, write_end = os.pipe()
    os.close(read_end)
    try:
        src = str(Path(verify_cli.__file__).resolve().parents[1])
        done = subprocess.run([sys.executable, "-m", "argus_ledger.verify_cli", str(path)], stdout=write_end,
                              stderr=subprocess.PIPE, timeout=120,
                              env=dict(os.environ, PYTHONPATH=os.pathsep.join(
                                  [src] + [p for p in [os.environ.get("PYTHONPATH")] if p])))
    finally:
        os.close(write_end)
    assert (done.returncode, done.stderr) == (int(tampered), b"")
