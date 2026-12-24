"""The append path without pydantic, the lazy package, and ``argus-verify-py``.

``argus-hook`` starts one process per tool call, so what it imports is paid on every call. These tests
hold three things:

* the append path (``AppendOnlyLedger._append_record``, which ``append`` wraps and ``argus-hook`` calls)
  imports neither pydantic nor cryptography, and still works when pydantic cannot be imported at all;
* nothing about the stored bytes or the tail gate changed when the model was taken out of that path:
  ``_record_json`` writes what ``AuditEvent.model_dump_json`` wrote, and ``_parse_tail_fields`` accepts
  exactly the lines ``_parse_record`` accepts;
* ``argus-verify-py`` gives the verdicts and exit codes the Rust binary's contract names.
"""
from __future__ import annotations

import io
import json
import os
import random
import subprocess
import sys
from pathlib import Path

import pytest

import argus_ledger
from argus_ledger import AppendOnlyLedger, AuditEvent, ChainAnchor, verify_cli
from argus_ledger import ledger as ledger_module

REPO = Path(__file__).resolve().parents[1]


def _child_env(**extra):
    path = [str(REPO / "src")] + [p for p in [os.environ.get("PYTHONPATH")] if p]
    return dict(os.environ, PYTHONPATH=os.pathsep.join(path), **extra)


def _child(code, *args, env=None, stdin=None):
    return subprocess.run([sys.executable, "-c", code, *args], env=env or _child_env(), input=stdin,
                          capture_output=True, text=True, timeout=120)


# ---- what the append path imports ---------------------------------------------------------------------------

_HEAVY = ("pydantic", "pydantic_core", "cryptography", "argus_ledger.models", "argus_ledger.proofweave")


def test_importing_the_package_or_the_hook_loads_no_heavy_module():
    code = (
        "import sys, argus_ledger, argus_ledger.hook, argus_ledger.ledger\n"
        "from argus_ledger import AppendOnlyLedger, LedgerCorruptionError, canonical_json_bytes\n"
        f"print([m for m in {_HEAVY!r} if m in sys.modules])"
    )
    done = _child(code)
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == "[]"


_BLOCKED_HOOK = """
import io, json, sys

class Refuse:
    def find_spec(self, name, path=None, target=None):
        if name.split(".")[0] in ("pydantic", "pydantic_core", "cryptography"):
            raise ImportError("blocked for this test: " + name)

sys.meta_path.insert(0, Refuse())
from argus_ledger import hook
err = io.StringIO()
for event in json.loads(sys.argv[3]):
    code = hook.main(["--ledger", sys.argv[1], "--key-file", sys.argv[2]],
                     stdin=io.StringIO(json.dumps(event)), stdout=io.StringIO(), stderr=err)
    if code != 0 or err.getvalue():
        sys.exit("hook failed: " + err.getvalue())
code = hook.main(["--ledger", sys.argv[1], "--key-file", sys.argv[2]],
                 stdin=io.StringIO("{not json"), stdout=io.StringIO(), stderr=err)
if code != 0 or err.getvalue():
    sys.exit("hook failed on unreadable input: " + err.getvalue())
"""


def test_the_hook_records_every_event_kind_with_pydantic_unimportable(tmp_path):
    ledger = tmp_path / "state" / "ledger.jsonl"
    base = {"session_id": "s1", "tool_name": "Bash", "tool_input": {"command": "true"}, "tool_use_id": "t1"}
    events = [
        dict(base, hook_event_name="PreToolUse"),
        dict(base, hook_event_name="PostToolUse", duration_ms=12, tool_response={"stdout": "x"}),
        dict(base, hook_event_name="PostToolUseFailure", error="Exit code 3\nboom", duration_ms=4),
        # An oversized tool name and an argument name outside the identifier grammar.
        dict(base, hook_event_name="PreToolUse", tool_name="x" * 5000, tool_input={"a" * 900: 1.5}),
    ]
    done = _child(_BLOCKED_HOOK, str(ledger), str(tmp_path / "key"), json.dumps(events))
    assert done.returncode == 0, done.stderr
    stored = list(AppendOnlyLedger(str(ledger)).iter_events())
    assert [e.event_type for e in stored] == [
        "tool_authorization", "tool_execution", "tool_execution", "tool_authorization", "hook_input_refused"]
    assert stored[2].payload["exit_code"] == 3
    assert len(stored[3].payload["tool"]) <= 128 and stored[3].payload["arg_keys"] == ["[redacted]"]
    assert AppendOnlyLedger(str(ledger)).verify_chain().valid


# ---- the lazy package ---------------------------------------------------------------------------------------

def test_every_public_name_resolves_and_star_import_gives_them_all():
    for name in argus_ledger.__all__:
        assert getattr(argus_ledger, name) is not None, name
    namespace = {}
    exec("from argus_ledger import *", namespace)
    assert set(argus_ledger.__all__) <= set(namespace)
    assert set(argus_ledger.__all__) <= set(dir(argus_ledger))


def test_names_are_the_same_objects_wherever_they_are_reached():
    from argus_ledger import models

    assert argus_ledger.AuditEvent is models.AuditEvent is ledger_module.AuditEvent
    assert ledger_module.ChainAnchor is models.ChainAnchor
    assert ledger_module.ChainVerificationReport is models.ChainVerificationReport
    assert argus_ledger.GENESIS_PREV_HASH == models.GENESIS_PREV_HASH == "0" * 64
    assert argus_ledger.CURRENT_HASH_VERSION == models.CURRENT_HASH_VERSION == 2


def test_submodules_resolve_as_attributes_without_an_explicit_import():
    done = _child("import argus_ledger\n"
                  "print(argus_ledger.ledger.AppendOnlyLedger.__name__, argus_ledger.models.AuditEvent.__name__,"
                  " argus_ledger.hasher.compute_event_hash.__name__)")
    assert done.returncode == 0, done.stderr
    assert done.stdout.split() == ["AppendOnlyLedger", "AuditEvent", "compute_event_hash"]


def test_unknown_names_raise_attribute_error():
    with pytest.raises(AttributeError):
        argus_ledger.no_such_name
    with pytest.raises(AttributeError):
        ledger_module.no_such_name
    with pytest.raises(ImportError):
        exec("from argus_ledger import no_such_name", {})


def test_the_compatibility_package_still_reexports():
    import argus

    assert argus.AppendOnlyLedger is AppendOnlyLedger and argus.AuditEvent is AuditEvent


# ---- stored bytes: _record_json against the model's serializer ----------------------------------------------

_TEXTS = [
    "", "plain", "with \"quotes\" and \\backslash\\", "tab\tnewline\ncarriage\rbell\x07nul\x00del\x7f",
    "\x1f\x1e\x08\x0c", "é ü ß 日本語 한국어 العربية", "emoji 😀 \U0001f9d1\u200d\U0001f4bb", "\u2028\u2029\ufeff",
    "</script><!--", "a" * 300, "\\u0041 literal escape text", "/slash/", "\x80\x9f",
]


def _random_value(rng, depth=0):
    kind = rng.randrange(8 if depth < 4 else 5)
    if kind == 0:
        return rng.choice(_TEXTS)
    if kind == 1:
        return rng.choice([0, 1, -1, 2 ** 53 - 1, -(2 ** 53 - 1), 10 ** 15, rng.randrange(-10 ** 9, 10 ** 9)])
    if kind == 2:
        return rng.choice([True, False, None])
    if kind == 3:
        return "".join(chr(rng.choice([rng.randrange(0x20), rng.randrange(0x20, 0x7f), rng.randrange(0x80, 0x3000),
                                       rng.randrange(0x10000, 0x10400)])) for _ in range(rng.randrange(6)))
    if kind == 4:
        return []
    if kind in (5, 6):
        return [_random_value(rng, depth + 1) for _ in range(rng.randrange(4))]
    return {rng.choice(_TEXTS + ["k", "K", "10", "2", "z"]): _random_value(rng, depth + 1)
            for _ in range(rng.randrange(4))}


def _payloads():
    rng = random.Random(20261224)
    yield {}
    yield {text: text for text in _TEXTS}
    yield {"nested": {"deep": [{"x": [1, [2, [3, {"y": None}]]]}]}, "z": 0, "a": -0}
    for _ in range(300):
        yield {rng.choice(_TEXTS + ["k1", "k2", "k3"]): _random_value(rng) for _ in range(rng.randrange(5))}


def test_stored_line_is_byte_identical_to_the_model_serializer(tmp_path):
    path = tmp_path / "ledger.jsonl"
    ledger = AppendOnlyLedger(str(path))
    returned = [ledger.append("tool.exec", "writer", payload) for payload in _payloads()]
    lines = path.read_bytes().split(b"\n")
    assert lines[-1] == b"" and len(lines) == len(returned) + 1
    for event, line in zip(returned, lines):
        assert line == event.model_dump_json().encode("utf-8")
        assert line == ledger_module._record_json(event.model_dump()).encode("utf-8")
        assert ledger_module._parse_record(line) == event
    assert ledger.head() == returned[-1]
    assert ledger.verify_chain().valid


def test_signed_records_serialize_the_same(tmp_path):
    path = tmp_path / "signed.jsonl"
    ledger = AppendOnlyLedger(str(path), signing_key=b"k" * 32)
    events = [ledger.append("tool.exec", "writer", {"n": n, "t": "é\n"}) for n in range(5)]
    for event, line in zip(events, path.read_bytes().split(b"\n")):
        assert event.signature and line == event.model_dump_json().encode("utf-8")
    assert ledger.verify_chain().valid


def test_append_record_returns_the_stored_record(tmp_path):
    path = tmp_path / "ledger.jsonl"
    ledger = AppendOnlyLedger(str(path))
    record = ledger._append_record("tool.exec", "writer", {"b": 1, "a": {"y": 2, "x": 1}})
    assert type(record) is dict and list(record) == list(ledger_module._RECORD_ORDER)
    assert list(record["payload"]) == ["a", "b"] and list(record["payload"]["a"]) == ["x", "y"]
    assert json.loads(path.read_text()) == record
    assert ledger.head() == AuditEvent(**record)
    second = ledger.append("tool.exec", "writer", {})
    assert second.sequence == 2 and second.prev_hash == record["event_hash"]


# ---- the tail gate: _parse_tail_fields against _parse_record ------------------------------------------------

def _gate_corpus(tmp_path):
    path = tmp_path / "seed.jsonl"
    ledger = AppendOnlyLedger(str(path))
    for payload in ({}, {"a": 1, "t": "é"}, {"deep": [[{"k": None}]]}):
        ledger.append("tool.exec", "writer", payload)
    good = [line for line in path.read_bytes().split(b"\n") if line]
    yield from good
    rng = random.Random(7)
    for line in good:
        record = json.loads(line)
        for name in list(record):
            for value in (None, 0, -1, 1, 2 ** 64, 1.5, True, "", "x", [], {}, "0" * 64):
                changed = dict(record, **{name: value})
                yield json.dumps(changed).encode()
            dropped = dict(record)
            del dropped[name]
            yield json.dumps(dropped).encode()
        yield json.dumps(dict(record, extra=1)).encode()
        yield line + b" "
        yield b"  " + line
        yield line[:-1]
        yield line + line
        yield line.replace(b'"sequence":', b'"sequence":0,"sequence":', 1)
        yield b"[" + line + b"]"
        yield line.replace(b'"hash_version":2', b'"hash_version":3')
        yield line.replace(b'"hash_version":2', b'"hash_version":1')
        yield line.replace(b',"hash_version":2', b'')
        yield line.replace(b'"sequence":', b'"sequence":-0')
        yield line.replace(b"{", b"{\n", 1)
        for _ in range(60):   # single-byte damage
            at = rng.randrange(len(line))
            yield line[:at] + bytes([rng.randrange(256)]) + line[at + 1:]
    yield b""
    yield b"{}"
    yield b"null"
    yield b"\xff\xfe"
    yield b'{"sequence":1}'


def _verdict(parse, line):
    try:
        parse(line)
    except Exception:
        return False
    return True


def test_the_tail_gate_accepts_exactly_what_the_reader_accepts(tmp_path):
    accepted = refused = 0
    for line in _gate_corpus(tmp_path):
        fast = _verdict(ledger_module._parse_tail_fields, line)
        full = _verdict(ledger_module._parse_record, line)
        assert fast == full, line
        accepted += fast
        refused += not fast
    assert accepted >= 3 and refused >= 100   # the corpus exercises both verdicts


def test_append_refuses_a_tail_the_reader_refuses(tmp_path):
    path = tmp_path / "ledger.jsonl"
    ledger = AppendOnlyLedger(str(path))
    ledger.append("tool.exec", "writer", {})
    line = path.read_bytes()
    path.write_bytes(line.replace(b'"sequence":1', b'"sequence":0'))
    before = path.read_bytes()
    with pytest.raises(argus_ledger.LedgerCorruptionError):
        ledger._append_record("tool.exec", "writer", {})
    with pytest.raises(argus_ledger.LedgerCorruptionError):
        ledger.append("tool.exec", "writer", {})
    assert path.read_bytes() == before


# ---- argus-verify-py ----------------------------------------------------------------------------------------

def _ledger(tmp_path, n=6):
    path = tmp_path / "ledger.jsonl"
    ledger = AppendOnlyLedger(str(path))
    events = [ledger.append("tool.exec", "writer", {"n": i}) for i in range(n)]
    return path, events


def _verify(*argv):
    out, err = io.StringIO(), io.StringIO()
    code = verify_cli.main([str(a) for a in argv], stdout=out, stderr=err)
    return code, out.getvalue(), err.getvalue()


def test_a_valid_chain_exits_zero_and_prints_the_head_to_keep_as_an_anchor(tmp_path):
    path, events = _ledger(tmp_path)
    code, out, err = _verify(path)
    assert code == 0 and err == ""
    assert f"head: 6:{events[-1].event_hash}" in out
    assert "OK: 6 events" in out and "internal consistency only" in out
    code, out, _ = _verify("--ledger", path, "--json")
    report = json.loads(out)
    assert code == 0 and report["valid"] and report["total_events"] == 6 and report["head_sequence"] == 6
    assert report["head_hash"] == events[-1].event_hash and report["anchors_checked"] == 0
    assert report["anchored"] is False


def test_anchors_that_hold_pass_and_are_counted(tmp_path):
    path, events = _ledger(tmp_path)
    args = [f"--anchor={e.sequence}:{e.event_hash}" for e in (events[1], events[4], events[5])]
    code, out, _ = _verify(path, *args, "--json")
    report = json.loads(out)
    assert code == 0 and report["valid"] and report["anchored"] and report["anchors_checked"] == 3
    code, out, _ = _verify(path, args[0])
    assert code == 0 and "anchors: 1 checked" in out


@pytest.mark.parametrize("which", [0, 2, 5])
def test_a_rewritten_chain_passes_alone_and_fails_against_an_anchor(tmp_path, which):
    path, events = _ledger(tmp_path)
    anchors = [f"--anchor={e.sequence}:{e.event_hash}" for e in events]
    # Whoever can write the file rebuilds the whole chain with other content.
    path.unlink()
    forged = AppendOnlyLedger(str(path))
    for i in range(6):
        forged.append("tool.exec", "writer", {"n": i, "forged": True})
    assert _verify(path)[0] == 0   # consistent, so it passes without an anchor
    code, out, _ = _verify(path, anchors[which])
    assert code == 1 and "FAIL" in out
    code, out, _ = _verify(path, *anchors, "--json")   # every position: the first pass or the second catches it
    report = json.loads(out)
    assert code == 1 and report["valid"] is False and report["head_sequence"] is None


def test_a_mismatch_at_a_lower_anchor_is_caught_by_the_second_pass(tmp_path):
    path, events = _ledger(tmp_path)
    good_top = f"--anchor=6:{events[5].event_hash}"
    code, out, _ = _verify(path, good_top, "--anchor=3:" + "ab" * 32, "--json")
    report = json.loads(out)
    assert code == 1 and report["first_broken_sequence"] == 3 and "Anchor mismatch at sequence 3" in report["error_detail"]


def test_a_truncated_chain_fails_against_an_anchor_past_its_end(tmp_path):
    path, events = _ledger(tmp_path)
    lines = path.read_bytes().split(b"\n")
    path.write_bytes(b"\n".join(lines[:3]) + b"\n")
    assert _verify(path)[0] == 0
    code, out, _ = _verify(path, f"--anchor=6:{events[5].event_hash}")
    assert code == 1 and "does not contain anchored event 6" in out
    code, _, _ = _verify(path, f"--anchor=2:{events[1].event_hash}")
    assert code == 0


def test_two_hashes_for_one_position_fail(tmp_path):
    path, events = _ledger(tmp_path)
    code, out, _ = _verify(path, f"--anchor=2:{events[1].event_hash}", "--anchor=2:" + "cd" * 32)
    assert code == 1 and "two different hashes" in out


def test_a_broken_chain_exits_one(tmp_path):
    path, _ = _ledger(tmp_path)
    data = path.read_bytes()
    path.write_bytes(data.replace(b'"n":3', b'"n":4', 1))
    code, out, _ = _verify(path)
    assert code == 1 and out.startswith("FAIL") and "first broken sequence 4" in out


@pytest.mark.parametrize("shape", ["object", "array", "checkpoints", "short_names"])
def test_anchor_files_in_each_accepted_shape(tmp_path, shape):
    path, events = _ledger(tmp_path)
    one = {"sequence": 2, "head_hash": events[1].event_hash}
    two = {"sequence": 5, "event_hash": events[4].event_hash}
    body = {"object": one, "array": [one, two], "checkpoints": {"checkpoints": [one, two]},
            "short_names": [{"seq": 2, "event_hash": events[1].event_hash}]}[shape]
    anchor_file = tmp_path / "anchors.json"
    anchor_file.write_text(json.dumps(body))
    code, out, _ = _verify(path, "--anchor-file", anchor_file, "--json")
    assert code == 0 and json.loads(out)["anchors_checked"] == (1 if shape in ("object", "short_names") else 2)
    anchor_file.write_text(json.dumps(body).replace(events[1].event_hash, "ef" * 32))
    assert _verify(path, "--anchor-file", anchor_file)[0] == 1


@pytest.mark.parametrize("body", ["[]", '{"checkpoints": []}', "7", "not json", '[{"sequence": 1}]',
                                  '[{"sequence": 0, "head_hash": "%s"}]' % ("a" * 64), '[3]',
                                  '[{"sequence": 1, "head_hash": "ABC"}]', '[{"sequence": true, "head_hash": "%s"}]' % ("a" * 64)])
def test_a_bad_anchor_file_is_a_usage_error_not_a_pass(tmp_path, body):
    path, _ = _ledger(tmp_path)
    anchor_file = tmp_path / "anchors.json"
    anchor_file.write_text(body)
    code, out, err = _verify(path, "--anchor-file", anchor_file)
    assert code == 2 and out == "" and err.startswith("Error:")


@pytest.mark.parametrize("argv", [["--anchor", "x"], ["--anchor", "0:" + "a" * 64], ["--anchor", "1:" + "A" * 64],
                                  ["--anchor", "1:abc"], ["--anchor", "-1:" + "a" * 64], ["--anchor", " 1:" + "a" * 64],
                                  ["--legacy-timestamps-before", "0"], ["--no-such-option"],
                                  ["--anchor-file", "/nonexistent/anchors.json"]])
def test_usage_errors_exit_two(tmp_path, argv):
    path, _ = _ledger(tmp_path)
    code, out, err = _verify(path, *argv)
    assert code == 2 and out == "" and err.startswith("Error:")


def test_a_missing_ledger_is_a_usage_error_and_is_not_created(tmp_path):
    missing = tmp_path / "nowhere" / "ledger.jsonl"
    code, out, err = _verify(missing)
    assert code == 2 and "ledger not found" in err
    assert not missing.exists() and not missing.parent.exists()
    code, out, _ = _verify(missing, "--json")
    assert code == 2 and json.loads(out) == {"valid": False, "error": "usage", "error_detail": json.loads(out)["error_detail"]}
    assert _verify(tmp_path)[0] == 2                      # a directory
    link = tmp_path / "link.jsonl"
    path, _ = _ledger(tmp_path)
    link.symlink_to(path)
    assert _verify(link)[0] == 2                          # a symlink is not a ledger


def test_an_empty_ledger_is_valid_without_an_anchor_and_fails_with_one(tmp_path):
    path = tmp_path / "empty.jsonl"
    path.write_bytes(b"")
    code, out, _ = _verify(path)
    assert code == 0 and "OK: 0 events" in out and "head:" not in out
    assert _verify(path, "--anchor=1:" + "a" * 64)[0] == 1


def test_the_ledger_comes_from_the_environment_when_not_named(tmp_path, monkeypatch):
    path, _ = _ledger(tmp_path)
    monkeypatch.setenv("ARGUS_LEDGER_PATH", str(path))
    assert _verify()[0] == 0
    assert _verify(path, "--ledger", path)[0] == 2        # named twice


def test_verification_never_writes(tmp_path):
    path, events = _ledger(tmp_path)
    before = (path.read_bytes(), path.stat().st_mtime_ns, sorted(p.name for p in tmp_path.iterdir()))
    _verify(path)
    _verify(path, f"--anchor=6:{events[5].event_hash}", "--json")
    _verify(path, "--anchor=6:" + "a" * 64)
    assert before == (path.read_bytes(), path.stat().st_mtime_ns, sorted(p.name for p in tmp_path.iterdir()))


def test_the_module_runs_as_a_script(tmp_path):
    path, events = _ledger(tmp_path)
    done = subprocess.run([sys.executable, "-m", "argus_ledger.verify_cli", str(path), "--json",
                           f"--anchor=6:{events[5].event_hash}"], env=_child_env(), capture_output=True, text=True,
                          timeout=120)
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout)["anchored"] is True
    assert ChainAnchor(sequence=6, event_hash=events[5].event_hash) == events[5].anchor()


# ---- argus-verify-py against the Rust argus-verify binary ---------------------------------------------------

def _rust_verify():
    import shutil

    built = [p for p in (REPO / "target/release/argus-verify", REPO / "target/debug/argus-verify") if p.is_file()]
    if built:
        return str(max(built, key=lambda p: p.stat().st_mtime))
    return shutil.which("argus-verify")


def test_exit_codes_match_the_rust_binary(tmp_path):
    rust = _rust_verify()
    if not rust:
        pytest.skip("the argus-verify binary is not built")
    path, events = _ledger(tmp_path)
    good = f"{events[5].sequence}:{events[5].event_hash}"
    low = f"{events[1].sequence}:{events[1].event_hash}"
    forged_dir = tmp_path / "forged"
    forged_dir.mkdir()
    forged = forged_dir / "ledger.jsonl"
    writer = AppendOnlyLedger(str(forged))
    for i in range(6):
        writer.append("tool.exec", "writer", {"n": i, "forged": True})
    short = tmp_path / "short.jsonl"
    short.write_bytes(b"\n".join(path.read_bytes().split(b"\n")[:3]) + b"\n")
    broken = tmp_path / "broken.jsonl"
    broken.write_bytes(path.read_bytes().replace(b'"n":3', b'"n":4', 1))
    empty_set = tmp_path / "empty.json"
    empty_set.write_text("[]")
    anchors = tmp_path / "anchors.json"
    anchors.write_text(json.dumps({"checkpoints": [{"seq": 2, "event_hash": events[1].event_hash},
                                                   {"sequence": 6, "head_hash": events[5].event_hash}]}))
    cases = {
        "valid": ([path], 0),
        "valid, anchored": ([path, "--anchor", good, "--anchor", low], 0),
        "valid, anchor file": ([path, "--anchor-file", anchors], 0),
        "rewritten, no anchor": ([forged], 0),
        "rewritten, anchored": ([forged, "--anchor", good], 1),
        "rewritten, anchor file": ([forged, "--anchor-file", anchors], 1),
        "rewritten, low anchor wrong": ([forged, "--anchor", low], 1),
        "truncated, anchored past the end": ([short, "--anchor", good], 1),
        "truncated, anchored inside": ([short, "--anchor", low], 0),
        "broken": ([broken], 1),
        "missing ledger": ([tmp_path / "none.jsonl"], 2),
        "empty anchor set": ([path, "--anchor-file", empty_set], 2),
        "missing anchor file": ([path, "--anchor-file", tmp_path / "none.json"], 2),
        "malformed anchor": ([path, "--anchor", "x"], 2),
    }
    for name, (argv, expected) in cases.items():
        argv = [str(a) for a in argv]
        python_code = _verify(*argv)[0]
        rust_code = subprocess.run([rust, *argv], capture_output=True, timeout=120).returncode
        assert (python_code, rust_code) == (expected, expected), name


def test_a_torn_tail_warning_points_at_the_code_that_appended(tmp_path):
    for entry in ("append", "_append_record"):
        path = tmp_path / f"{entry}.jsonl"
        ledger = AppendOnlyLedger(str(path))
        ledger.append("tool.exec", "writer", {})
        with open(path, "ab") as fh:
            fh.write(b'{"sequence":2,"eve')
        with pytest.warns(UserWarning, match="incomplete record") as caught:
            getattr(ledger, entry)("tool.exec", "writer", {})
        assert [w.filename for w in caught] == [__file__], entry
        assert ledger.verify_chain().valid
