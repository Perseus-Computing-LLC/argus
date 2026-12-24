"""Regression tests from the second review of ``argus-verify-py`` (findings R2-01 to R2-08 and
R2-12 to R2-15): the exit code is the verdict whatever the state of the two output streams, no
input ends in a traceback, and an error line cannot carry a line of its own.

Each test asserts the behaviour the review asked for; the ``control`` test beside it uses the same
fixture on the neighbouring case that was never wrong, and where it can, on the Rust binary. The
command runs as a real process, because closed and broken descriptors cannot be imitated in one.
"""
from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from argus_ledger.ledger import AppendOnlyLedger

ROOT = Path(__file__).resolve().parents[1]
RUST = ROOT / "target/release/argus-verify"
PYTHON = [sys.executable, "-m", "argus_ledger.verify_cli"]


@pytest.fixture
def ledger(tmp_path):
    path = tmp_path / "ledger.jsonl"
    book = AppendOnlyLedger(str(path))
    for n in range(3):
        book.append("tool.exec", "writer", {"n": n})
    return path


def _env(**extra):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("ARGUS_", "PYTHONIOENCODING"))}
    return {**env, "PYTHONPATH": str(ROOT / "src"), "PYTHONDONTWRITEBYTECODE": "1", **extra}


def _run(*argv, command=PYTHON, stdout=subprocess.PIPE, stderr=subprocess.PIPE, shut=(), **env):
    """``shut``: descriptors closed before the command starts, as ``>&-`` and ``2>&-`` do."""
    def close():
        for fd in shut:
            os.close(fd)
    return subprocess.run([*command, *map(str, argv)], stdout=stdout, stderr=stderr, env=_env(**env),
                          preexec_fn=close if shut else None, timeout=120)


def _rust(*argv, **options):
    if not RUST.is_file():
        pytest.skip("the argus-verify binary is not built")
    return _run(*argv, command=[str(RUST)], **options)


def _run_with_broken_pipe(stream, *argv):
    read_end, write_end = os.pipe()
    os.close(read_end)
    try:
        return _run(*argv, **{stream: write_end})
    finally:
        os.close(write_end)


def _tampered(path):
    path.write_bytes(path.read_bytes().replace(b'"n":1', b'"n":7', 1))
    return path


# ---- R2-01, R2-02: the exit code is the verdict whatever happens to the output ----

@pytest.mark.parametrize("options", [[], ["--json"]])
@pytest.mark.parametrize("shut", [[1], [2], [1, 2]])
def test_the_verdict_is_the_exit_code_with_an_output_stream_closed(ledger, options, shut):
    done = _run(*options, ledger, shut=shut)
    assert done.returncode == 0 and not done.stderr
    assert _run(*options, _tampered(ledger), shut=shut).returncode == 1
    assert _run(*options, ledger.with_name("absent"), shut=shut).returncode == 2


def test_control_both_streams_open_and_the_rust_binary_with_stdout_closed(ledger):
    assert _run(ledger).returncode == 0
    assert _rust(ledger, shut=[1]).returncode == 0


@pytest.mark.parametrize("stream, options", [("stderr", []), ("stderr", ["--json"]), ("stdout", ["--json"])])
def test_a_usage_error_into_a_broken_pipe_still_exits_two(ledger, stream, options):
    done = _run_with_broken_pipe(stream, *options, ledger.with_name("absent"))
    assert done.returncode == 2
    assert b"Traceback" not in (done.stderr or b"")


def test_control_a_verdict_survives_a_broken_pipe(ledger):
    assert _run_with_broken_pipe("stdout", ledger).returncode == 0
    assert _run_with_broken_pipe("stdout", _tampered(ledger)).returncode == 1


@pytest.mark.skipif(not os.path.exists("/dev/full"), reason="needs /dev/full")
@pytest.mark.parametrize("options", [[], ["--json"]])
def test_the_verdict_is_the_exit_code_when_the_output_device_is_full(ledger, options):
    with open("/dev/full", "wb") as full:
        done = _run(*options, ledger, stdout=full)
        assert done.returncode == 0 and b"Traceback" not in done.stderr
        assert _run(*options, _tampered(ledger), stdout=full).returncode == 1
        assert _run(*options, ledger.with_name("absent"), stdout=full, stderr=full).returncode == 2


# ---- R2-03: a number longer than Python's int() takes ----

@pytest.mark.parametrize("value", ["9" * 4301, "+" + "9" * 4301, "1" + "0" * 20])
def test_a_very_long_cutoff_is_a_usage_error(ledger, value):
    done = _run("--legacy-timestamps-before", value, ledger)
    assert done.returncode == 2 and b"Traceback" not in done.stderr
    assert _rust("--legacy-timestamps-before", value, ledger).returncode == 2


@pytest.mark.parametrize("value", ["0" * 4400 + "3", "+" + "0" * 4400 + "3"])
def test_a_cutoff_with_many_leading_zeros_is_read_as_the_rust_binary_reads_it(ledger, value):
    assert _run("--legacy-timestamps-before", value, ledger).returncode == 0
    assert _rust("--legacy-timestamps-before", value, ledger).returncode == 0


def test_control_a_cutoff_just_past_u64_is_a_usage_error(ledger):
    assert _run("--legacy-timestamps-before", 2 ** 64, ledger).returncode == 2
    assert _run("--legacy-timestamps-before", 2 ** 64 - 1, ledger).returncode == 0
    assert _run("--legacy-timestamps-before", "0" * 30, ledger).returncode == 2


# ---- R2-04: a pydantic that does not import ----

def _site_with_a_broken_pydantic(tmp_path):
    (tmp_path / "site").mkdir()
    (tmp_path / "site" / "pydantic.py").write_text("raise ImportError('broken pydantic')\n")
    return os.pathsep.join([str(ROOT / "src"), str(tmp_path / "site")])


def test_a_failed_pydantic_import_is_not_an_integrity_verdict(ledger, tmp_path):
    done = _run("--json", ledger, PYTHONPATH=_site_with_a_broken_pydantic(tmp_path))
    assert done.returncode == 2 and b"Traceback" not in done.stderr
    assert json.loads(done.stdout) == {"valid": False, "error": "environment",
                                       "error_detail": "cannot load the verifier: broken pydantic"}


def test_control_the_stand_in_directory_alone_changes_nothing(ledger, tmp_path):
    (tmp_path / "site").mkdir()
    assert _run(ledger, PYTHONPATH=os.pathsep.join([str(ROOT / "src"), str(tmp_path / "site")])).returncode == 0


# ---- R2-06, R2-07: --json on an error ----

def test_json_mode_prints_one_object_when_stderr_is_closed(ledger):
    done = _run("--json", ledger.with_name("absent"), shut=[2])
    assert done.returncode == 2 and len(done.stdout.splitlines()) == 1
    assert json.loads(done.stdout)["error"] == "usage"


def test_an_abbreviated_option_is_refused_as_the_rust_binary_refuses_it(ledger):
    for option in ("--js", "--anch", "--legacy"):
        done = _run(option, ledger)
        assert done.returncode == 2 and b"unrecognized arguments" in done.stderr, option
    assert _rust("--js", ledger).returncode == 2


def test_control_json_mode_prints_one_object_for_an_error(ledger):
    assert json.loads(_run("--json", ledger.with_name("absent")).stdout)["valid"] is False
    assert json.loads(_run("--json", ledger).stdout)["valid"] is True


# ---- R2-08: the error line is one line ----

_FORGED = "x\nOK: 3 events, chain valid (verifier: native)"


@pytest.mark.parametrize("argv", [[_FORGED], ["--anchor-file", _FORGED], ["a", _FORGED],
                                  ["--anchor", _FORGED], ["--legacy-timestamps-before", _FORGED]])
def test_an_error_message_is_one_line(argv):
    done = _run(*argv, stderr=subprocess.STDOUT)
    lines = done.stdout.splitlines()
    assert done.returncode == 2 and len(lines) == 1 and lines[0].startswith(b"Error: ")


def test_control_a_verdict_escapes_the_file_name(tmp_path):
    path = tmp_path / _FORGED
    AppendOnlyLedger(str(path)).append("tool.exec", "writer", {})
    path.write_bytes(path.read_bytes().replace(b"writer", b"wraith"))
    done = _run(path)
    assert done.returncode == 1 and len(done.stdout.splitlines()) == 2 and b"\nOK:" not in done.stdout


# ---- R2-12: no reader changes the mode ----

def _mode(path):
    return stat.S_IMODE(path.stat().st_mode)


def test_argus_export_leaves_the_mode_of_the_ledger_alone(ledger):
    ledger.chmod(0o640)
    changed = ledger.stat().st_ctime_ns
    done = _run("--ledger", ledger, "--format", "cef", "--verify", command=[sys.executable, "-m", "argus_ledger.siem"])
    assert done.returncode == 0 and done.stdout.count(b"CEF:") == 3
    assert (_mode(ledger), ledger.stat().st_ctime_ns) == (0o640, changed)


def test_control_argus_mcp_leaves_the_mode_alone_and_a_writer_does_not(ledger):
    from argus_ledger.mcp_server import ArgusMCPServer

    ledger.chmod(0o640)
    ArgusMCPServer(str(ledger)).handle_request(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "argus_tail", "arguments": {}}})
    assert _mode(ledger) == 0o640
    AppendOnlyLedger(str(ledger))
    assert _mode(ledger) == 0o600


def test_the_siem_page_no_longer_says_that_readers_change_the_mode():
    page = " ".join((ROOT / "docs/siem-export.md").read_text(encoding="utf-8").split())
    assert "every other reader do the same" not in page
    assert "leaves the ledger's mode" in page


# ---- R2-13: an anchor sequence is read as the Rust binary reads it ----

def _anchor(ledger, prefix, at=2):
    return f"{prefix}{at}:{json.loads(ledger.read_text().splitlines()[at - 1])['event_hash']}"


@pytest.mark.parametrize("prefix", ["+", "0", "+00", "0" * 4400])
def test_an_anchor_sequence_with_a_sign_or_leading_zeros_is_taken(ledger, prefix):
    assert _run("--anchor", _anchor(ledger, prefix), ledger).returncode == 0
    assert _rust("--anchor", _anchor(ledger, prefix), ledger).returncode == 0
    wrong = f"{prefix}2:{'0' * 64}"   # and it is still compared, not skipped
    assert _run("--anchor", wrong, ledger).returncode == 1
    assert _rust("--anchor", wrong, ledger).returncode == 1


@pytest.mark.parametrize("sequence", ["0", "+0", "-1", "1_0", " 2", "2 ", "++2", "9" * 4301, str(2 ** 64)])
def test_control_an_anchor_sequence_that_is_no_position_is_a_usage_error(ledger, sequence):
    assert _run("--anchor", f"{sequence}:{'0' * 64}", ledger).returncode == 2


def test_control_both_commands_take_a_plain_anchor(ledger):
    assert _run("--anchor", _anchor(ledger, ""), ledger).returncode == 0
    assert _rust("--anchor", _anchor(ledger, ""), ledger).returncode == 0


# ---- R2-14: --help ----

@pytest.mark.parametrize("command", [PYTHON, [sys.executable, "-m", "argus_ledger.hook"]])
def test_help_prints_with_a_non_ascii_state_directory_on_an_ascii_stdout(command):
    done = _run("--help", command=command, XDG_STATE_HOME="/srv/caf\u00e9", PYTHONIOENCODING="ascii", PYTHONUTF8="0",
                LC_ALL="C")
    assert done.returncode == 0 and b"caf" in done.stdout and b"Traceback" not in done.stderr


def test_control_help_with_a_non_ascii_state_directory_on_a_utf8_stdout():
    done = _run("--help", XDG_STATE_HOME="/srv/caf\u00e9", PYTHONIOENCODING="utf-8", PYTHONUTF8="1")
    assert done.returncode == 0 and b"/srv/caf\\xe9" in done.stdout   # ASCII on every terminal


# ---- R2-15: an anchor file that opens but cannot be read ----

@pytest.mark.skipif(not os.path.exists("/proc/self/mem"), reason="needs a regular file whose read fails")
def test_a_read_error_on_an_anchor_file_names_the_anchor_file(ledger):
    done = _run("--json", "--anchor-file", "/proc/self/mem", ledger)
    assert done.returncode == 2
    report = json.loads(done.stdout)
    assert report["error"] == "usage" and report["error_detail"].startswith("anchor file error: /proc/self/mem: ")


def test_control_a_missing_anchor_file_is_named_in_the_error(ledger):
    assert b"anchor file error: absent" in _run("--anchor-file", "absent", ledger).stderr
