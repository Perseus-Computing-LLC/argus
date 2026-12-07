"""OCSF 1.3.0 API Activity (class 6003) records for Argus events, checked against the vendored
OCSF attribute requirements (src/argus_ledger/siem/ocsf_1_3_0_api_activity.json)."""
from __future__ import annotations

import json
import re

import pytest

import argus_ledger
from argus_ledger import AppendOnlyLedger
from argus_ledger.siem import common
from argus_ledger.siem.ocsf import OCSF_VERSION, OcsfFormatter, load_vendored_spec
from siem_support import HASH_A, HASH_B, build_mixed_ledger, make_event

SPEC = load_vendored_spec()


# ---------------------------------------------------------------------------------------------
# A small validator over the vendored spec: required attributes present, no attribute outside the
# class/object, types, enum ids, ranges, regexes, string lengths, at_least_one constraints, and the
# class constants (class_uid, category_uid, type_uid = class_uid * 100 + activity_id).
# ---------------------------------------------------------------------------------------------
def _check_scalar(path, value, attr, errors):
    base = attr.get("base_type", attr["type"])
    if base in ("integer_t", "long_t"):
        if isinstance(value, bool) or not isinstance(value, int):
            errors.append(f"{path}: expected integer, got {type(value).__name__}")
            return
        if base == "integer_t" and not -(2**31) <= value < 2**31:
            errors.append(f"{path}: integer out of 32-bit range")
        if base == "long_t" and not -(2**63) <= value < 2**63:
            errors.append(f"{path}: long out of 64-bit range")
    elif base == "string_t":
        if not isinstance(value, str):
            errors.append(f"{path}: expected string, got {type(value).__name__}")
            return
        if "max_len" in attr and len(value) > attr["max_len"]:
            errors.append(f"{path}: longer than {attr['max_len']}")
        if "regex" in attr and not re.match(attr["regex"], value):
            errors.append(f"{path}: does not match {attr['type']} pattern")
    elif base == "boolean_t":
        if not isinstance(value, bool):
            errors.append(f"{path}: expected boolean")
    elif base == "float_t":
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            errors.append(f"{path}: expected number")
    elif base == "json_t":
        pass
    else:
        errors.append(f"{path}: unhandled type {base}")
    if "enum" in attr and value not in attr["enum"]:
        errors.append(f"{path}: {value!r} not in enum {attr['enum']}")
    if "range" in attr and not attr["range"][0] <= value <= attr["range"][1]:
        errors.append(f"{path}: {value!r} outside {attr['range']}")


def _check_value(path, value, attr, errors):
    if attr.get("is_array"):
        if not isinstance(value, list):
            errors.append(f"{path}: expected array")
            return
        items = [(f"{path}[{i}]", v) for i, v in enumerate(value)]
    else:
        items = [(path, value)]
    for item_path, item in items:
        if attr["type"] == "object":
            if not isinstance(item, dict):
                errors.append(f"{item_path}: expected object")
            elif attr["object_type"] in SPEC["objects"]:
                _check_object(item_path, item, SPEC["objects"][attr["object_type"]], errors)
            elif attr["object_type"] != "object":
                errors.append(f"{item_path}: object type {attr['object_type']} is not vendored")
        else:
            _check_scalar(item_path, item, attr, errors)


def _check_attributes(path, record, attributes, errors):
    for name, attr in attributes.items():
        if attr["requirement"] == "required" and record.get(name) is None:
            errors.append(f"{path}{name}: required attribute missing")
    for name, value in record.items():
        if name not in attributes:
            errors.append(f"{path}{name}: not an attribute here")
            continue
        _check_value(f"{path}{name}", value, attributes[name], errors)


def _check_object(path, obj, spec, errors):
    _check_attributes(path + ".", obj, spec["attributes"], errors)
    for name in ("at_least_one",):
        wanted = spec.get("constraints", {}).get(name)
        if wanted and not any(obj.get(k) is not None for k in wanted):
            errors.append(f"{path}: needs at least one of {wanted}")


def validate(record):
    errors = []
    cls = SPEC["class"]
    _check_attributes("", record, cls["attributes"], errors)
    for name, attr in cls["attributes"].items():
        if "const" in attr and record.get(name) != attr["const"]:
            errors.append(f"{name}: must be {attr['const']}")
    if record.get("type_uid") != record.get("class_uid", 0) * 100 + record.get("activity_id", 0):
        errors.append("type_uid: must be class_uid * 100 + activity_id")
    return errors


# ---------------------------------------------------------------------------------------------


def test_vendored_spec_is_pinned_to_ocsf_1_3_0_api_activity():
    assert OCSF_VERSION == SPEC["ocsf_version"] == "1.3.0"
    assert SPEC["source"]["tag"] == "v1.3.0"
    assert SPEC["source"]["repository"] == "https://github.com/ocsf/ocsf-schema"
    paths = {f["path"] for f in SPEC["source"]["files"]}
    assert {"events/application/api.json", "events/base_event.json", "dictionary.json"} <= paths
    assert all(re.fullmatch(r"[0-9a-f]{64}", f["sha256"]) for f in SPEC["source"]["files"])
    cls = SPEC["class"]
    assert (cls["uid"], cls["category_uid"], cls["caption"]) == (6003, 6, "API Activity")
    required = sorted(n for n, a in cls["attributes"].items() if a["requirement"] == "required")
    assert required == ["activity_id", "actor", "api", "category_uid", "class_uid", "metadata",
                        "severity_id", "src_endpoint", "time", "type_uid"]


def test_record_carries_the_documented_mapping():
    record = OcsfFormatter(hostname="collector-host.example").format(make_event())
    assert record == {
        "activity_id": 99, "activity_name": "tool.exec",
        "category_uid": 6, "category_name": "Application Activity",
        "class_uid": 6003, "class_name": "API Activity",
        "type_uid": 600399, "type_name": "API Activity: Other",
        "time": 1796638272123, "timezone_offset": 0,
        "severity_id": 1, "severity": "Informational",
        "status_id": 0, "status": "Unknown",
        "message": "tool.exec by agent-1 (Argus sequence 7)",
        "metadata": {
            "version": "1.3.0",
            "product": {"name": "Argus", "vendor_name": "Perseus Computing", "version": argus_ledger.__version__},
            "uid": "ev-0007",
            "log_provider": "argus-ledger",
            "original_time": "2026-12-07T10:11:12.123456+00:00",
            "sequence": 7,
        },
        "actor": {"user": {"name": "agent-1"}},
        "api": {"operation": "tool.exec"},
        "src_endpoint": {"hostname": "collector-host.example"},
        "unmapped": {
            "sequence": 7, "event_id": "ev-0007", "event_hash": HASH_B, "prev_hash": HASH_A,
            "hash_version": 2, "signature_scheme": "none", "payload": {"command": "build", "n": 3},
        },
    }
    assert validate(record) == []


def test_every_record_of_a_mixed_v1_v2_ledger_passes_the_vendored_spec(tmp_path):
    path = str(tmp_path / "audit.jsonl")
    info = build_mixed_ledger(path)
    formatter = OcsfFormatter(hostname="h", log_name="audit.jsonl", include_signature=True)
    records = [formatter.format(e) for e in AppendOnlyLedger(path).iter_events()]
    assert len(records) == info["total"]
    for record in records:
        assert validate(record) == [], record
        assert json.loads(formatter.format_line_from_record(record)) == record
    versions = [r["unmapped"]["hash_version"] for r in records]
    assert versions[:2] == [1, 1] and set(versions[2:]) == {2}
    assert records[0]["unmapped"]["signature_scheme"] == "hmac"
    assert records[1]["unmapped"]["signature_scheme"] == "none"
    assert records[1]["severity_id"] == 2 and records[1]["status_id"] == 2  # policy.denied
    assert records[3]["severity_id"] == 3 and records[3]["status_id"] == 2  # status: error
    assert all(r["metadata"]["log_name"] == "audit.jsonl" for r in records)


def test_the_validator_is_not_vacuous():
    good = OcsfFormatter(hostname="h").format(make_event())
    for mutate, needle in [
        (lambda r: r.pop("src_endpoint"), "src_endpoint: required"),
        (lambda r: r.update(severity_id=7), "severity_id"),
        (lambda r: r.update(type_uid=600301), "type_uid"),
        (lambda r: r.update(class_uid=3001), "class_uid"),
        (lambda r: r.update(time="2026-12-07"), "time: expected integer"),
        (lambda r: r.update(extra=1), "extra: not an attribute"),
        (lambda r: r["metadata"].pop("version"), "metadata.version: required"),
        (lambda r: r["metadata"]["product"].pop("vendor_name"), "vendor_name: required"),
        (lambda r: r.update(actor={}), "actor: needs at least one"),
        (lambda r: r.update(src_endpoint={"hostname": "bad host!"}), "hostname_t pattern"),
    ]:
        record = json.loads(json.dumps(good))
        mutate(record)
        assert any(needle in e for e in validate(record)), (needle, validate(record))


@pytest.mark.parametrize("event_type,payload,severity_id,status_id", [
    ("tool.exec", {}, 1, 0),
    ("tool_execution", {"status": "ok"}, 1, 1),
    ("policy.denied", {}, 2, 2),
    ("tool.failed", {}, 3, 2),
    ("tool_execution", {"outcome": "error"}, 3, 2),
])
def test_severity_and_status_mapping(event_type, payload, severity_id, status_id):
    record = OcsfFormatter(hostname="h").format(make_event(event_type=event_type, payload=payload))
    assert (record["severity_id"], record["status_id"]) == (severity_id, status_id)
    assert validate(record) == []


def test_a_host_name_that_is_not_a_dns_name_goes_to_src_endpoint_name():
    record = OcsfFormatter(hostname="build box #1").format(make_event())
    assert record["src_endpoint"] == {"name": "build box #1"}
    assert validate(record) == []


def test_signature_only_on_request_and_offset_kept():
    event = make_event(signature="ed25519:" + "cd" * 64, timestamp="2026-12-07T12:11:12.5+02:00")
    record = OcsfFormatter(hostname="h").format(event)
    assert record["unmapped"]["signature_scheme"] == "ed25519" and "signature" not in record["unmapped"]
    assert record["timezone_offset"] == 120 and record["time"] == 1796638272500
    full = OcsfFormatter(hostname="h", include_signature=True).format(event)
    assert full["unmapped"]["signature"] == event.signature
    assert validate(full) == []


@pytest.mark.parametrize("payload", [{}, {"deep": {"a": [1, {"b": None}]}}, {"t": "\u4e2d\u00e9\n|=]\"\\"}])
def test_payloads_are_kept_as_objects_and_lines_are_compact_json(payload):
    formatter = OcsfFormatter(hostname="h")
    event = make_event(payload=payload)
    line = formatter.format_line(event)
    assert b"\n" not in line
    assert json.loads(line)["unmapped"]["payload"] == payload


def test_unparseable_timestamp_is_refused():
    with pytest.raises(common.UnexportableEvent):
        OcsfFormatter(hostname="h").format(make_event(timestamp="not-a-time"))
