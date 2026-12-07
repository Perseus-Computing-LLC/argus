"""CEF (ArcSight Common Event Format) v0 formatting for the SIEM exporter (argus_ledger.siem.cef)."""
from __future__ import annotations

import json
import re

import pytest

import argus_ledger
from argus_ledger.siem.cef import (
    CefFormatter,
    TRUNCATION_MARKER,
    escape_extension_value,
    escape_header,
)
from siem_support import HASH_A, HASH_B, make_event


def _split_unescaped(text: str, sep: str, maxsplit: int):
    parts, cur, i = [], [], 0
    while i < len(text):
        ch = text[i]
        if ch == "\\" and i + 1 < len(text):
            cur.append(text[i:i + 2])
            i += 2
            continue
        if ch == sep and len(parts) < maxsplit:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
        i += 1
    parts.append("".join(cur))
    return parts


def _unescape_header(value: str) -> str:
    return re.sub(r"\\([|\\])", r"\1", value)


def _unescape_ext(value: str) -> str:
    return re.sub(r"\\([\\=nr])", lambda m: {"n": "\n", "r": "\r"}.get(m.group(1), m.group(1)), value)


def parse_cef(line: str) -> dict:
    """An independent CEF reader: 7 unescaped '|' split the header; each unescaped '=' ends a key."""
    assert line.startswith("CEF:")
    assert "\n" not in line and "\r" not in line
    parts = _split_unescaped(line[4:], "|", 7)
    assert len(parts) == 8, parts
    version, vendor, product, dev_version, sig_id, name, severity, ext = parts
    header = {
        "version": version, "vendor": _unescape_header(vendor), "product": _unescape_header(product),
        "device_version": _unescape_header(dev_version), "signature_id": _unescape_header(sig_id),
        "name": _unescape_header(name), "severity": severity,
    }
    # Positions of unescaped '=' in the extension.
    eqs, i = [], 0
    while i < len(ext):
        if ext[i] == "\\":
            i += 2
            continue
        if ext[i] == "=":
            eqs.append(i)
        i += 1
    fields = {}
    for n, pos in enumerate(eqs):
        key_start = ext.rfind(" ", 0, pos) + 1
        key = ext[key_start:pos]
        assert re.fullmatch(r"[A-Za-z0-9]+", key), key
        end = (ext.rfind(" ", 0, eqs[n + 1]) if n + 1 < len(eqs) else len(ext))
        fields[key] = _unescape_ext(ext[pos + 1:end])
    return {"header": header, "ext": fields}


def test_header_and_extension_carry_the_documented_mapping():
    line = CefFormatter().format(make_event())
    assert line.startswith(f"CEF:0|Perseus Computing|Argus|{argus_ledger.__version__}|tool.exec|tool.exec|3|")
    parsed = parse_cef(line)
    assert parsed["header"]["severity"] == "3"
    assert parsed["ext"] == {
        "rt": "1796638272123",
        "suser": "agent-1",
        "externalId": "ev-0007",
        "cs1Label": "eventHash", "cs1": HASH_B,
        "cs2Label": "prevHash", "cs2": HASH_A,
        "cs3Label": "hashVersion", "cs3": "2",
        "cs4Label": "signatureScheme", "cs4": "none",
        "cs5Label": "payload", "cs5": '{"command":"build","n":3}',
        "cn1Label": "sequence", "cn1": "7",
    }


@pytest.mark.parametrize("event_type,payload,severity", [
    ("tool.exec", {}, "3"),
    ("tool.failed", {}, "8"),
    ("tool_execution", {"status": "error"}, "8"),
    ("policy.denied", {}, "6"),
    ("hook_input_refused", {}, "6"),
])
def test_severity_mapping(event_type, payload, severity):
    assert parse_cef(CefFormatter().format(make_event(event_type=event_type, payload=payload)))["header"]["severity"] == severity


def test_header_escaping():
    assert escape_header("a|b\\c") == "a\\|b\\\\c"
    assert escape_header("x\ny\rz") == "x y z"


def test_extension_escaping():
    assert escape_extension_value("a=b\\c\nd\re|f") == "a\\=b\\\\c\\nd\\re|f"


@pytest.mark.parametrize("actor,event_type,payload", [
    ("evil|actor", "type|with|pipes", {"k": "v=1 \\ | ] \" end"}),
    ("back\\slash", "t\\x", {"multi": "line1\nline2\r\nline3"}),
    ("eq=uals x=y", "tool.exec", {"=": "=="}),
    ("agent-\u00e9", "tool.\u4e2d", {"text": "\u4e2d\u6587 \u00e9 \U0001f600"}),
    ("a", "b", {}),
    ("a", "b", {"deep": {"x": [1, {"y": [None, True, "z=1"]}]}}),
])
def test_escaped_fields_round_trip(actor, event_type, payload):
    event = make_event(actor=actor, event_type=event_type, payload=payload)
    parsed = parse_cef(CefFormatter().format(event))
    assert parsed["header"]["signature_id"] == parsed["header"]["name"] == event_type
    assert parsed["ext"]["suser"] == actor
    assert json.loads(parsed["ext"]["cs5"]) == payload


def test_header_newlines_do_not_break_the_line():
    line = CefFormatter().format(make_event(event_type="a\nb"))
    assert "\n" not in line
    assert parse_cef(line)["header"]["signature_id"] == "a b"


def test_long_payload_is_truncated_with_marker():
    event = make_event(payload={"blob": "x" * 10_000})
    parsed = parse_cef(CefFormatter(payload_max_chars=100).format(event))
    cs5 = parsed["ext"]["cs5"]
    assert len(cs5) == 100
    assert cs5.endswith(TRUNCATION_MARKER)
    assert cs5.startswith('{"blob":"xxx')
    short = parse_cef(CefFormatter(payload_max_chars=100).format(make_event(payload={"a": 1})))["ext"]["cs5"]
    assert short == '{"a":1}'
    with pytest.raises(ValueError):
        CefFormatter(payload_max_chars=len(TRUNCATION_MARKER))


def test_payload_limit_counts_characters_before_escaping():
    event = make_event(payload={"e": "=" * 50})
    cs5 = parse_cef(CefFormatter(payload_max_chars=40).format(event))["ext"]["cs5"]
    assert len(cs5) == 40 and cs5.endswith(TRUNCATION_MARKER)


@pytest.mark.parametrize("signature,scheme", [
    (None, "none"), ("ab" * 32, "hmac"), ("ed25519:" + "cd" * 64, "ed25519"),
    ("ecdsa-p384-sha384:" + "ef" * 96, "ecdsa-p384-sha384"),
])
def test_signature_scheme_and_optional_signature(signature, scheme):
    event = make_event(signature=signature)
    ext = parse_cef(CefFormatter().format(event))["ext"]
    assert ext["cs4"] == scheme
    assert "cs6" not in ext
    full = parse_cef(CefFormatter(include_signature=True).format(event))["ext"]
    if signature is None:
        assert "cs6" not in full
    else:
        assert (full["cs6Label"], full["cs6"]) == ("signature", signature)


def test_rt_handles_both_timestamp_forms_and_hash_versions():
    nanos = parse_cef(CefFormatter().format(make_event(timestamp="1760659200123456789", hash_version=1)))["ext"]
    assert (nanos["rt"], nanos["cs3"]) == ("1760659200123", "1")
