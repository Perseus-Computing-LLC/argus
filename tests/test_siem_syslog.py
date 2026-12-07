"""RFC 5424 syslog formatting for the SIEM exporter (argus_ledger.siem.syslog)."""
from __future__ import annotations

import json
import re

import pytest

from argus_ledger.siem import common
from argus_ledger.siem.syslog import (
    BOM,
    DEFAULT_ENTERPRISE_NUMBER,
    FACILITY_LOG_AUDIT,
    SyslogFormatter,
    escape_sd_value,
    format_timestamp,
    octet_counting_frame,
    to_line,
)
from siem_support import HASH_A, HASH_B, make_event

# RFC 5424 section 6 ABNF, as a regular expression over the decoded message.
_PRINTUSASCII = r"[\x21-\x7e]"
_SD_NAME = r"[\x21\x23-\x3c\x3e-\x5c\x5e-\x7e]{1,32}"
_PARAM_VALUE = r'(?:[^"\\\]]|\\["\\\]])*'
_SD_ELEMENT = rf'\[{_SD_NAME}(?: {_SD_NAME}="{_PARAM_VALUE}")*\]'
_TIMESTAMP = r"(?:-|[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|[+-][0-9]{2}:[0-9]{2}))"
RFC5424 = re.compile(
    rf"<(?P<pri>[0-9]{{1,3}})>(?P<version>[1-9][0-9]{{0,2}}) (?P<timestamp>{_TIMESTAMP}) "
    rf"(?P<hostname>-|{_PRINTUSASCII}{{1,255}}) (?P<app>-|{_PRINTUSASCII}{{1,48}}) "
    rf"(?P<procid>-|{_PRINTUSASCII}{{1,128}}) (?P<msgid>-|{_PRINTUSASCII}{{1,32}}) "
    rf"(?P<sd>-|(?:{_SD_ELEMENT})+)(?: (?P<msg>.*))?",
    re.DOTALL,
)
_SD_PARAM = re.compile(rf'({_SD_NAME})="({_PARAM_VALUE})"')


def parse(message: bytes) -> dict:
    text = message.decode("utf-8")
    m = RFC5424.fullmatch(text)
    assert m, f"not RFC 5424: {text!r}"
    out = m.groupdict()
    assert 0 <= int(out["pri"]) <= 191
    sd_id = re.match(rf"\[({_SD_NAME})", out["sd"]).group(1)
    out["sd_id"] = sd_id
    out["params"] = {k: re.sub(r'\\(["\\\]])', r"\1", v) for k, v in _SD_PARAM.findall(out["sd"])}
    return out


def test_message_matches_the_rfc5424_abnf_with_documented_defaults():
    msg = SyslogFormatter(hostname="collector-host.example").format(make_event())
    parsed = parse(msg)
    assert parsed["pri"] == str(FACILITY_LOG_AUDIT * 8 + 6) == "110"
    assert parsed["version"] == "1"
    assert parsed["timestamp"] == "2026-12-07T10:11:12.123456Z"
    assert (parsed["hostname"], parsed["app"], parsed["procid"], parsed["msgid"]) == (
        "collector-host.example", "argus", "-", "tool.exec")
    assert parsed["sd_id"] == f"argus@{DEFAULT_ENTERPRISE_NUMBER}" == "argus@32473"
    assert parsed["params"] == {
        "seq": "7", "eventId": "ev-0007", "eventType": "tool.exec", "actor": "agent-1",
        "eventHash": HASH_B, "prevHash": HASH_A, "hashVersion": "2", "sigScheme": "none",
    }
    raw_msg = msg.split(b"] ", 1)[1]
    assert raw_msg.startswith(BOM)
    assert raw_msg[len(BOM):].decode("utf-8") == '{"command":"build","n":3}'


@pytest.mark.parametrize("event_type,payload,severity", [
    ("tool.exec", {}, 6),
    ("tool_execution", {"status": "ok"}, 6),
    ("tool.failed", {}, 3),
    ("runtime.error", {}, 3),
    ("tool_execution", {"status": "error"}, 3),
    ("tool_execution", {"outcome": "FAILURE"}, 3),
    ("policy.denied", {}, 4),
    ("policy.deny", {}, 4),
    ("hook_input_refused", {}, 4),
    ("gate.rejected", {}, 4),
    ("tool_execution", {"status": "blocked"}, 4),
])
def test_severity_mapping(event_type, payload, severity):
    msg = SyslogFormatter(hostname="h").format(make_event(event_type=event_type, payload=payload))
    assert int(parse(msg)["pri"]) == FACILITY_LOG_AUDIT * 8 + severity


def test_facility_is_configurable_and_bounded():
    assert parse(SyslogFormatter(hostname="h", facility=16).format(make_event()))["pri"] == str(16 * 8 + 6)
    for bad in (-1, 24, True, "13"):
        with pytest.raises(ValueError):
            SyslogFormatter(facility=bad)


@pytest.mark.parametrize("stamp,expected", [
    ("2026-12-07T10:11:12.123456+00:00", "2026-12-07T10:11:12.123456Z"),
    ("2026-12-07T10:11:12+00:00", "2026-12-07T10:11:12.000000Z"),
    ("2026-12-07T12:11:12.5+02:00", "2026-12-07T10:11:12.500000Z"),
    ("2026-12-07T10:11:12.123456789Z", "2026-12-07T10:11:12.123456Z"),
    ("2026-12-07T10:11:12", "2026-12-07T10:11:12.000000Z"),
    ("1760659200000000001", "2025-10-17T00:00:00.000000Z"),
    ("2016-12-31T23:59:60Z", "2017-01-01T00:00:00.000000Z"),
])
def test_timestamp_is_rfc3339_utc_with_at_most_six_fraction_digits(stamp, expected):
    assert format_timestamp(common.event_nanos(make_event(timestamp=stamp))) == expected
    assert parse(SyslogFormatter(hostname="h").format(make_event(timestamp=stamp)))["timestamp"] == expected


def test_unparseable_timestamp_is_refused_not_guessed():
    with pytest.raises(common.UnexportableEvent, match="sequence 7"):
        SyslogFormatter(hostname="h").format(make_event(timestamp="yesterday"))


def test_sd_param_values_escape_quote_backslash_and_bracket():
    assert escape_sd_value('a"b\\c]d') == 'a\\"b\\\\c\\]d'
    actor = 'evil"] [x@1 y="z\\'
    parsed = parse(SyslogFormatter(hostname="h").format(make_event(actor=actor)))
    assert parsed["params"]["actor"] == actor
    assert parsed["sd"].count("[") == 2  # the opening bracket plus the literal one inside the value


def test_non_ascii_sd_values_and_payload_are_utf8():
    event = make_event(actor="agent-\u00e9", payload={"text": "\u4e2d\u6587 \u00e9", "emoji": "\U0001f600"})
    msg = SyslogFormatter(hostname="h").format(event)
    parsed = parse(msg)
    assert parsed["params"]["actor"] == "agent-\u00e9"
    assert json.loads(parsed["msg"].lstrip("\ufeff")) == event.payload


def test_msgid_is_sanitised_event_type_truncated_to_32():
    long_type = "a" * 40
    assert parse(SyslogFormatter(hostname="h").format(make_event(event_type=long_type)))["msgid"] == "a" * 32
    parsed = parse(SyslogFormatter(hostname="h").format(make_event(event_type="tool exec\u00e9=x")))
    assert parsed["msgid"] == "tool_exec_=x"
    assert parsed["params"]["eventType"] == "tool exec\u00e9=x"
    assert parse(SyslogFormatter(hostname="h").format(make_event(event_type="")))["msgid"] == "-"


def test_header_fields_obey_length_limits_and_nilvalue():
    fmt = SyslogFormatter(hostname="h" * 300, app_name="a" * 60, procid="p" * 200)
    parsed = parse(fmt.format(make_event()))
    assert (len(parsed["hostname"]), len(parsed["app"]), len(parsed["procid"])) == (255, 48, 128)
    nil = parse(SyslogFormatter(hostname="", app_name="", procid="").format(make_event()))
    assert (nil["hostname"], nil["app"], nil["procid"]) == ("-", "-", "-")
    odd = parse(SyslogFormatter(hostname="h\u00f6st name", app_name="my app").format(make_event()))
    assert (odd["hostname"], odd["app"]) == ("h_st_name", "my_app")


def test_bom_is_configurable_and_payload_is_canonical_json():
    event = make_event(payload={"b": {"y": [1, {"z": None}], "x": True}, "a": "q"})
    msg = SyslogFormatter(hostname="h", bom=False).format(event)
    assert BOM not in msg
    assert parse(msg)["msg"] == '{"a":"q","b":{"x":true,"y":[1,{"z":null}]}}'
    assert parse(SyslogFormatter(hostname="h").format(make_event(payload={})))["msg"] == "\ufeff{}"


@pytest.mark.parametrize("signature,scheme", [
    (None, "none"),
    ("ab" * 32, "hmac"),
    ("ed25519:" + "cd" * 64, "ed25519"),
    ("ecdsa-p384-sha384:" + "ef" * 96, "ecdsa-p384-sha384"),
    ("something-else", "unknown"),
])
def test_signature_scheme_is_reported_and_signature_bytes_only_on_request(signature, scheme):
    event = make_event(signature=signature)
    params = parse(SyslogFormatter(hostname="h").format(event))["params"]
    assert params["sigScheme"] == scheme
    assert "signature" not in params
    full = parse(SyslogFormatter(hostname="h", include_signature=True).format(event))["params"]
    if signature is None:
        assert "signature" not in full
    else:
        assert full["signature"] == signature


def test_both_hash_versions_are_labelled():
    for version in (1, 2):
        params = parse(SyslogFormatter(hostname="h").format(make_event(hash_version=version)))["params"]
        assert params["hashVersion"] == str(version)


def test_enterprise_number_and_sd_name_are_configurable_and_validated():
    parsed = parse(SyslogFormatter(hostname="h", enterprise_number=99999, sd_name="audit").format(make_event()))
    assert parsed["sd_id"] == "audit@99999"
    for kwargs in ({"enterprise_number": 0}, {"enterprise_number": -5}, {"enterprise_number": "x"},
                   {"sd_name": "has space"}, {"sd_name": "a=b"}, {"sd_name": 'q"'}, {"sd_name": "x]"},
                   {"sd_name": ""}, {"sd_name": "n" * 30}, {"sd_name": "a@b"}):
        with pytest.raises(ValueError):
            SyslogFormatter(**kwargs)


def test_line_mode_escapes_line_breaks_inside_sd_values():
    msg = SyslogFormatter(hostname="h").format(make_event(actor="a\nb\rc"))
    line = to_line(msg)
    assert b"\n" not in line and b"\r" not in line
    assert b'actor="a\\nb\\rc"' in line


def test_octet_counting_frame_counts_bytes_not_characters():
    msg = SyslogFormatter(hostname="h").format(make_event(payload={"t": "\u00e9\u4e2d"}))
    frame = octet_counting_frame(msg)
    length, rest = frame.split(b" ", 1)
    assert int(length) == len(msg) == len(rest)
    assert rest == msg
