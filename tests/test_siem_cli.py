"""``argus-export`` command line: formats, output modes, --verify, read-only guarantee."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

from argus_ledger import AppendOnlyLedger
from argus_ledger.siem import main
from siem_support import build_mixed_ledger, file_fingerprint, legacy_record
from test_siem_cef import parse_cef
from test_siem_ocsf import validate
from test_siem_syslog import parse as parse_syslog

REPO = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def _no_ambient_ledger(monkeypatch):
    monkeypatch.delenv("ARGUS_LEDGER_PATH", raising=False)


@pytest.fixture
def ledger(tmp_path):
    path = tmp_path / "audit.jsonl"
    info = build_mixed_ledger(str(path))
    return path, info


def _lines(path):
    data = Path(path).read_bytes()
    assert data.endswith(b"\n")
    return data[:-1].split(b"\n")


def test_syslog_file_output_one_message_per_line(ledger, tmp_path):
    path, info = ledger
    out = tmp_path / "out.log"
    assert main(["--ledger", str(path), "--format", "syslog", "--output", str(out), "--hostname", "h"]) == 0
    lines = _lines(out)
    assert len(lines) == info["total"]
    parsed = [parse_syslog(line) for line in lines]
    assert [p["params"]["seq"] for p in parsed] == [str(i) for i in range(1, info["total"] + 1)]
    assert [p["params"]["hashVersion"] for p in parsed][:3] == ["1", "1", "2"]
    # the payload with a raw line break is JSON-escaped; the record still sits on one line
    assert "line1\\nline2" in parsed[3]["msg"]


def test_cef_file_output(ledger, tmp_path):
    path, info = ledger
    out = tmp_path / "out.cef"
    assert main(["--ledger", str(path), "--format", "cef", "--output", str(out)]) == 0
    lines = [parse_cef(line.decode("utf-8")) for line in _lines(out)]
    assert len(lines) == info["total"]
    assert lines[0]["ext"]["cs4"] == "hmac" and lines[0]["ext"]["cs3"] == "1"
    assert json.loads(lines[0]["ext"]["cs5"]) == {"i": 1, "note": "legacy | = \\ ] \""}


def test_ocsf_file_output_is_jsonl_that_passes_the_vendored_spec(ledger, tmp_path):
    path, info = ledger
    out = tmp_path / "out.ocsf.jsonl"
    assert main(["--ledger", str(path), "--format", "ocsf", "--output", str(out), "--hostname", "h"]) == 0
    records = [json.loads(line) for line in _lines(out)]
    assert len(records) == info["total"]
    assert all(validate(r) == [] for r in records)
    assert records[0]["metadata"]["log_name"] == "audit.jsonl"


def test_start_and_end_select_a_range(ledger, tmp_path):
    path, _ = ledger
    out = tmp_path / "out.jsonl"
    assert main(["--ledger", str(path), "--format", "ocsf", "--output", str(out), "--start", "2", "--end", "3"]) == 0
    assert [json.loads(l)["unmapped"]["sequence"] for l in _lines(out)] == [2, 3]


def test_include_signature_flag(ledger, tmp_path):
    path, _ = ledger
    out = tmp_path / "out.log"
    assert main(["--ledger", str(path), "--format", "syslog", "--output", str(out), "--include-signature"]) == 0
    first = parse_syslog(_lines(out)[0])["params"]
    assert first["sigScheme"] == "hmac" and len(first["signature"]) == 64


def test_verify_passes_a_valid_mixed_ledger(ledger, tmp_path):
    path, info = ledger
    out = tmp_path / "out.cef"
    assert main(["--ledger", str(path), "--format", "cef", "--output", str(out), "--verify"]) == 0
    assert len(_lines(out)) == info["total"]


def test_verify_refuses_a_broken_chain_and_exports_nothing(ledger, tmp_path, capsys):
    path, _ = ledger
    records = [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]
    records[2]["payload"] = {"tool": "forged"}
    path.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
    out = tmp_path / "out.log"
    assert main(["--ledger", str(path), "--format", "syslog", "--output", str(out), "--verify"]) == 1
    assert not out.exists()
    err = capsys.readouterr().err
    assert "chain verification failed" in err and "sequence 3" in err
    # without --verify the (tampered) records are exported as they are
    assert main(["--ledger", str(path), "--format", "syslog", "--output", str(out)]) == 0


def test_missing_ledger_is_refused_and_not_created(tmp_path, capsys):
    missing = tmp_path / "nope" / "audit.jsonl"
    assert main(["--ledger", str(missing), "--format", "cef"]) == 2
    assert not missing.exists() and not missing.parent.exists()
    assert "does not exist" in capsys.readouterr().err


def test_a_ledger_must_be_named(capsys):
    assert main(["--format", "cef"]) == 2
    assert "--ledger" in capsys.readouterr().err


def test_ledger_path_from_environment(ledger, tmp_path, monkeypatch):
    path, info = ledger
    monkeypatch.setenv("ARGUS_LEDGER_PATH", str(path))
    out = tmp_path / "out.cef"
    assert main(["--format", "cef", "--output", str(out)]) == 0
    assert len(_lines(out)) == info["total"]


def test_output_onto_the_ledger_is_refused(ledger, tmp_path):
    path, _ = ledger
    before = file_fingerprint(str(path))
    assert main(["--ledger", str(path), "--format", "cef", "--output", str(path)]) == 2
    link = tmp_path / "alias.jsonl"
    os.symlink(path, link)
    assert main(["--ledger", str(path), "--format", "cef", "--output", str(link)]) == 2
    assert file_fingerprint(str(path)) == before


@pytest.mark.parametrize("argv", [
    ["--format", "cef", "--transport", "udp", "--host", "127.0.0.1", "--port", "514"],
    ["--format", "ocsf", "--transport", "tcp", "--host", "127.0.0.1", "--port", "514"],
    ["--format", "syslog", "--transport", "tls", "--host", "127.0.0.1", "--port", "6514"],
    ["--format", "syslog", "--transport", "udp", "--port", "514"],
    ["--format", "syslog", "--transport", "tcp", "--host", "127.0.0.1"],
    ["--format", "syslog", "--transport", "udp", "--host", "127.0.0.1", "--port", "514", "--output", "x"],
    ["--format", "syslog", "--facility", "24"],
    ["--format", "syslog", "--enterprise-number", "0"],
    ["--format", "cef", "--cef-payload-max", "5"],
])
def test_bad_option_combinations_exit_2(ledger, argv):
    path, _ = ledger
    assert main(["--ledger", str(path)] + argv) == 2


def test_unparseable_timestamp_stops_the_export(tmp_path, capsys):
    path = tmp_path / "audit.jsonl"
    path.write_text(json.dumps(legacy_record(1, "0" * 64, {}, timestamp="sometime")) + "\n", encoding="utf-8")
    out = tmp_path / "out.cef"
    assert main(["--ledger", str(path), "--format", "cef", "--output", str(out)]) == 2
    assert "unparseable timestamp" in capsys.readouterr().err


@pytest.mark.parametrize("fmt", ["syslog", "cef", "ocsf"])
@pytest.mark.parametrize("verify", [False, True])
def test_export_leaves_the_ledger_bytes_and_mtime_unchanged(ledger, tmp_path, fmt, verify):
    path, _ = ledger
    os.chmod(path, 0o600)
    before = file_fingerprint(str(path))
    out = tmp_path / f"out.{fmt}"
    argv = ["--ledger", str(path), "--format", fmt, "--output", str(out)] + (["--verify"] if verify else [])
    assert main(argv) == 0
    assert file_fingerprint(str(path)) == before
    assert os.stat(path).st_mode & 0o777 == 0o600
    assert sorted(p.name for p in tmp_path.iterdir()) == sorted(["audit.jsonl", out.name])


def test_module_entry_point_writes_to_stdout(ledger):
    path, info = ledger
    env = dict(os.environ, PYTHONPATH=str(REPO / "src"))
    env.pop("ARGUS_LEDGER_PATH", None)
    run = subprocess.run(
        [sys.executable, "-m", "argus_ledger.siem", "--ledger", str(path), "--format", "cef"],
        capture_output=True, env=env, timeout=60, check=False,
    )
    assert run.returncode == 0, run.stderr
    assert len(run.stdout.decode("utf-8").splitlines()) == info["total"]
    assert f"exported {info['total']} events" in run.stderr.decode()
    helped = subprocess.run([sys.executable, "-m", "argus_ledger.siem", "--help"], capture_output=True,
                            env=env, timeout=60, check=False)
    assert helped.returncode == 0 and b"argus-export" in helped.stdout


def test_console_script_is_declared():
    with open(REPO / "pyproject.toml", "rb") as fh:
        scripts = tomllib.load(fh)["project"]["scripts"]
    assert scripts["argus-export"] == "argus_ledger.siem:main"


def test_reader_is_the_ledger_api(ledger, tmp_path, monkeypatch):
    """The exporter reads through AppendOnlyLedger.iter_events and never calls append()."""
    path, info = ledger
    calls = {"iter": 0}
    original = AppendOnlyLedger.iter_events

    def counting(self, *args, **kwargs):
        calls["iter"] += 1
        return original(self, *args, **kwargs)

    def refuse(self, *args, **kwargs):  # pragma: no cover - must not run
        raise AssertionError("append() called by the exporter")

    monkeypatch.setattr(AppendOnlyLedger, "iter_events", counting)
    monkeypatch.setattr(AppendOnlyLedger, "append", refuse)
    assert main(["--ledger", str(path), "--format", "ocsf", "--output", str(tmp_path / "o.jsonl")]) == 0
    assert calls["iter"] == 1
