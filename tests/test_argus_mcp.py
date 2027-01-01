"""argus-mcp: a read-only stdio MCP server over one Argus ledger (verify and tail; no append)."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from argus_ledger import AppendOnlyLedger
from argus_ledger.mcp_server import ArgusMCPServer

REPO = Path(__file__).resolve().parents[1]


def _ledger(path: Path, n: int = 6) -> AppendOnlyLedger:
    led = AppendOnlyLedger(str(path))
    for i in range(n):
        led.append(event_type="tool_execution", actor="claude_code_hook", payload={"tool": "Bash", "i": i})
    return led


def _call(server, name, arguments=None, req_id=1):
    resp = server.handle_request({"jsonrpc": "2.0", "id": req_id, "method": "tools/call",
                                  "params": {"name": name, "arguments": arguments or {}}})
    assert resp["id"] == req_id
    result = resp["result"]
    return result, json.loads(result["content"][0]["text"])


def test_tools_list_is_exactly_verify_and_tail(tmp_path):
    server = ArgusMCPServer(str(tmp_path / "audit.jsonl"))
    resp = server.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    names = sorted(t["name"] for t in resp["result"]["tools"])
    assert names == ["argus_tail", "argus_verify"]
    for tool in resp["result"]["tools"]:
        assert tool["annotations"]["readOnlyHint"] is True


def test_initialize_negotiates_and_names_the_server(tmp_path):
    server = ArgusMCPServer(str(tmp_path / "audit.jsonl"))
    resp = server.handle_request({"jsonrpc": "2.0", "id": 0, "method": "initialize",
                                  "params": {"protocolVersion": "2025-06-18",
                                             "clientInfo": {"name": "claude-code", "version": "2"}}})
    assert resp["result"]["protocolVersion"] == "2025-06-18"
    assert resp["result"]["serverInfo"]["name"] == "argus-mcp"
    assert server.handle_request({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None


def test_verify_reports_a_valid_chain(tmp_path):
    path = tmp_path / "audit.jsonl"
    led = _ledger(path)
    head = led.head()
    server = ArgusMCPServer(str(path))
    result, body = _call(server, "argus_verify")
    assert result.get("isError") is not True
    assert body["valid"] is True and body["total_events"] == 6
    assert body["head_hash"] == head.event_hash
    _, anchored = _call(server, "argus_verify", {"anchor_sequence": 3, "anchor_hash": led.get_event(3).event_hash})
    assert anchored["valid"] is True and anchored["anchored"] is True
    _, wrong = _call(server, "argus_verify", {"anchor_sequence": 3, "anchor_hash": "0" * 64})
    assert wrong["valid"] is False and wrong["first_broken_sequence"] == 3


def test_verify_reports_tampering_with_first_broken_sequence(tmp_path):
    path = tmp_path / "audit.jsonl"
    _ledger(path)
    lines = path.read_bytes().splitlines(keepends=True)
    lines[3] = lines[3].replace(b'"i":3', b'"i":9')
    path.write_bytes(b"".join(lines))
    _, body = _call(ArgusMCPServer(str(path)), "argus_verify")
    assert body["valid"] is False
    assert body["first_broken_sequence"] == 4
    assert body["head_hash"] is None
    assert body["error_detail"]


def test_verify_rejects_malformed_anchor_hash(tmp_path):
    path = tmp_path / "audit.jsonl"
    led = _ledger(path)
    server = ArgusMCPServer(str(path))
    upper = led.get_event(1).event_hash.upper()
    result, body = _call(server, "argus_verify", {"anchor_sequence": 1, "anchor_hash": upper})
    assert result["isError"] is True
    assert "64 lower-case hex digits" in body["error"]
    result2, _ = _call(server, "argus_verify", {"anchor_sequence": 1, "anchor_hash": "abcd"})
    assert result2["isError"] is True


def test_verify_accepts_legacy_timestamp_cutoff(tmp_path):
    path = tmp_path / "audit.jsonl"
    _ledger(path)
    _, body = _call(ArgusMCPServer(str(path)), "argus_verify", {"legacy_timestamps_before": 2})
    assert body["valid"] is True
    result, body = _call(ArgusMCPServer(str(path)), "argus_verify", {"legacy_timestamps_before": 0})
    assert result["isError"] is True


def test_tail_returns_last_events_in_order(tmp_path):
    path = tmp_path / "audit.jsonl"
    _ledger(path)
    _, body = _call(ArgusMCPServer(str(path)), "argus_tail", {"n": 3})
    assert [e["sequence"] for e in body["events"]] == [4, 5, 6]
    assert body["events"][-1]["payload"] == {"tool": "Bash", "i": 5}
    assert set(body["events"][0]) >= {"sequence", "timestamp", "event_type", "actor", "payload", "event_hash"}
    _, default = _call(ArgusMCPServer(str(path)), "argus_tail")
    assert len(default["events"]) == 6
    result, _ = _call(ArgusMCPServer(str(path)), "argus_tail", {"n": 0})
    assert result["isError"] is True


def test_no_append_tool_and_missing_ledger_is_not_created(tmp_path):
    path = tmp_path / "none" / "audit.jsonl"
    server = ArgusMCPServer(str(path))
    result, _ = _call(server, "argus_append", {"event_type": "x", "actor": "y", "payload": {}})
    assert result["isError"] is True
    result, body = _call(server, "argus_verify")
    assert result["isError"] is True and "does not exist" in body["error"]
    _call(server, "argus_tail")
    assert not path.exists() and not path.parent.exists()


def test_stdio_round_trip(tmp_path):
    path = tmp_path / "audit.jsonl"
    _ledger(path, 2)
    env = dict(os.environ, ARGUS_LEDGER_PATH=str(path),
               PYTHONPATH=os.pathsep.join([str(REPO / "src")] + [p for p in [os.environ.get("PYTHONPATH")] if p]))
    reqs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "argus_verify", "arguments": {}}},
    ]
    run = subprocess.run([sys.executable, "-m", "argus_ledger.mcp_server"], env=env, capture_output=True,
                         text=True, timeout=60, input="".join(json.dumps(r) + "\n" for r in reqs) + "not json\n")
    assert run.returncode == 0, run.stderr
    out = [json.loads(line) for line in run.stdout.splitlines()]
    assert [o.get("id") for o in out] == [1, 2, 3, None]
    assert json.loads(out[2]["result"]["content"][0]["text"])["valid"] is True
    assert out[3]["error"]["code"] == -32700
