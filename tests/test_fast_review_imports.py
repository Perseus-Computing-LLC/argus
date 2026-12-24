"""Regression tests from the review of the lazy package: import forms and introspection that worked
when ``import argus_ledger`` loaded everything (findings FA-03, FA-05, FA-06, FA-07).

Each test asserts the behaviour the review asked for; the ``control`` test beside it uses the same
fixture on the neighbouring case that was never wrong. Imports are checked in a child interpreter,
where nothing else has loaded a module.
"""
from __future__ import annotations

import os
import subprocess
import sys
import typing
from pathlib import Path
from unittest import mock

import pytest

import argus_ledger
from argus_ledger import hasher, ledger, models, protocols

SRC = str(Path(argus_ledger.__file__).resolve().parents[1])   # the copy under test


def _runs(code):
    path = os.pathsep.join([SRC] + [p for p in [os.environ.get("PYTHONPATH")] if p])
    done = subprocess.run([sys.executable, "-c", code], env=dict(os.environ, PYTHONPATH=path),
                          capture_output=True, text=True, timeout=120)
    return done.returncode == 0, done.stderr


@pytest.mark.parametrize("function", [
    ledger.AppendOnlyLedger.append, ledger.AppendOnlyLedger.head, ledger.AppendOnlyLedger.get_event,
    ledger.AppendOnlyLedger.iter_events, ledger.AppendOnlyLedger.verify_chain,
    hasher.verify_event, hasher.verify_signature, hasher.verify_signature_ed25519,
    hasher.verify_signature_ecdsa_p384, protocols.AuditLedgerWriter.append, protocols.AuditLedgerReader.head,
    protocols.AuditLedgerReader.get_event, protocols.AuditLedgerReader.iter_events,
    protocols.AuditVerifier.verify_chain,
], ids=lambda f: f.__qualname__)
def test_type_hints_of_public_functions_resolve(function):
    """FA-03."""
    assert typing.get_type_hints(function)


@pytest.mark.parametrize("function", [hasher.compute_event_hash, ledger.AppendOnlyLedger.load_key,
                                      models.AuditEvent.anchor], ids=lambda f: f.__qualname__)
def test_control_type_hints_without_a_model_name_resolve(function):
    """Control for FA-03."""
    assert typing.get_type_hints(function)


@pytest.mark.parametrize("code", [
    "from argus_ledger.hasher import AuditEvent",
    "from argus_ledger.protocols import AuditEvent, ChainAnchor, ChainVerificationReport",
    "import argus_ledger\nargus_ledger._native.available()",
])
def test_import_forms_of_the_previous_version_still_work(code):
    """FA-05."""
    ok, stderr = _runs(code)
    assert ok, stderr


_HINTS = ("import typing, argus_ledger.ledger as ledger, argus_ledger.hasher as hasher, "
          "argus_ledger.protocols as protocols\n"
          "def hints():\n"
          "    for f in (ledger.AppendOnlyLedger.append, hasher.verify_event, protocols.AuditVerifier.verify_chain):\n"
          "        typing.get_type_hints(f)\n")


def test_the_stated_limit_model_names_are_module_globals_once_the_models_are_loaded():
    """FA-03 and the star import of FA-05, as far as they can be met without importing pydantic up front.
    Before ``argus_ledger.models`` is loaded a model name is reached by attribute only, so a star import
    of ``argus_ledger.ledger`` leaves the three out and ``typing.get_type_hints`` raises NameError. Any
    use of a model loads them, and from then on both work. CHANGELOG states this."""
    ok, stderr = _runs(_HINTS +
                       "assert 'AuditEvent' not in vars(ledger)\n"
                       "try: hints()\n"
                       "except NameError: pass\n"
                       "else: raise SystemExit('hints resolved with no model loaded: update the CHANGELOG')\n"
                       "ledger.AuditEvent   # any first use: an append, a verify, this attribute\n"
                       "hints()\n"
                       "from argus_ledger.ledger import *\n"
                       "assert AuditEvent is hasher.AuditEvent is protocols.AuditEvent\n"
                       "ChainAnchor, ChainVerificationReport\n")
    assert ok, stderr
    ok, stderr = _runs("import argus_ledger.models\n" + _HINTS + "hints()\n")   # the other import order
    assert ok, stderr


@pytest.mark.parametrize("code", [
    "from argus_ledger.ledger import AuditEvent, ChainAnchor, ChainVerificationReport",
    "from argus_ledger.ledger import *\nAppendOnlyLedger",
    "import argus_ledger\nargus_ledger.hasher.compute_event_hash",
])
def test_control_import_forms_that_do_work(code):
    """Control for FA-05."""
    ok, stderr = _runs(code)
    assert ok, stderr


def _verify_with_patched(tmp_path, name):
    led = ledger.AppendOnlyLedger(str(tmp_path / "ledger.jsonl"))
    led.append("tool.exec", "writer", {})
    with mock.patch(f"argus_ledger.ledger.{name}", wraps=getattr(ledger, name)) as spy:
        assert led.verify_chain().valid
    return spy


def test_patching_the_report_class_in_the_ledger_module_takes_effect(tmp_path):
    """FA-06."""
    assert _verify_with_patched(tmp_path, "ChainVerificationReport").called


def test_control_patching_a_name_that_is_still_a_global_takes_effect(tmp_path):
    """Control for FA-06: ``_snapshot_lines`` is a module global."""
    assert _verify_with_patched(tmp_path, "_snapshot_lines").called


def _patch_then_look(first):
    return _runs("from unittest import mock\nimport argus_ledger\n" + first +
                 "with mock.patch('argus_ledger.ledger.AppendOnlyLedger') as fake:\n"
                 "    argus_ledger.AppendOnlyLedger   # any code under test that uses the package name\n"
                 "assert argus_ledger.AppendOnlyLedger is not fake, 'the mock outlived the patch'\n")


def test_a_patch_of_the_submodule_does_not_outlive_its_context():
    """FA-07."""
    ok, stderr = _patch_then_look("")
    assert ok, stderr


def test_control_a_name_resolved_before_the_patch_is_unaffected():
    """Control for FA-07."""
    ok, stderr = _patch_then_look("argus_ledger.AppendOnlyLedger\n")
    assert ok, stderr
