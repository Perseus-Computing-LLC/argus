"""Regression tests from the second review of the lazy model names (findings R2-05, R2-09, R2-10
and R2-11): a patch or an assignment made before the models load holds, a failed model import is
not reported as a corrupt ledger, and the changelog states the limit as wide as it is.

Each test asserts the behaviour the review asked for; the ``control`` test beside it runs the same
script on the neighbouring case that was never wrong. Each case runs in a child interpreter, since
what is tested is the state of a process before ``argus_ledger.models`` is imported.
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
MODULES = ["ledger", "hasher", "protocols"]


def _child(code, cwd):
    env = {k: v for k, v in os.environ.items() if not k.startswith("ARGUS_")}
    env.update(PYTHONPATH=str(ROOT / "src"), PYTHONDONTWRITEBYTECODE="1")
    done = subprocess.run([sys.executable, "-c", code], env=env, cwd=cwd, capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stderr
    return done.stdout.split()


# ---- R2-09: mock.patch before the models load ----

_PATCH = """
import sys, typing, argus_ledger.{module} as module
from unittest import mock
{first}
with mock.patch("argus_ledger.{module}.AuditEvent") as stand_in:
    print(module.AuditEvent is stand_in)
import argus_ledger.models
print(module.AuditEvent is argus_ledger.models.AuditEvent)
print("AuditEvent" in vars(module))
names = {{}}
exec("from argus_ledger.{module} import *", names)
print("AuditEvent" in names)
"""
_HINTS = """
import argus_ledger.ledger as ledger
try:
    typing.get_type_hints(ledger.AppendOnlyLedger.append); print("hints-ok")
except NameError:
    print("NameError")
"""


@pytest.mark.parametrize("module", MODULES)
def test_a_patch_before_the_models_load_is_undone_to_the_real_class(tmp_path, module):
    assert _child(_PATCH.format(first="", module=module) + _HINTS, tmp_path) == ["True"] * 4 + ["hints-ok"]


@pytest.mark.parametrize("module", MODULES)
def test_control_a_patch_after_the_models_load_leaves_the_name_in_place(tmp_path, module):
    script = _PATCH.format(first="import argus_ledger.models", module=module) + _HINTS
    assert _child(script, tmp_path) == ["True"] * 4 + ["hints-ok"]


# ---- R2-10: a name assigned before the models load ----

_ASSIGN = """
import argus_ledger.ledger as ledger
{first}
class Report:
    def __init__(self, **fields): pass
ledger.ChainVerificationReport = Report
book = ledger.AppendOnlyLedger("ledger.jsonl")
book.append("tool.exec", "writer", {{}})
print(type(book.verify_chain()) is Report)
"""
_RELOAD = """
import argus_ledger.models, importlib
importlib.reload(argus_ledger.models)
print(ledger.ChainVerificationReport is Report)
print(ledger.AuditEvent is argus_ledger.models.AuditEvent)   # a name left alone follows the reload
"""


@pytest.mark.parametrize("first", ["", "import argus_ledger.models"])
def test_a_name_assigned_to_a_module_is_kept_when_the_models_load_or_reload(tmp_path, first):
    assert _child(_ASSIGN.format(first=first) + _RELOAD, tmp_path) == ["True", "True", "True"]


def test_control_a_name_assigned_after_the_models_load_is_used(tmp_path):
    assert _child(_ASSIGN.format(first="import argus_ledger.models"), tmp_path) == ["True"]


# ---- R2-11: the stated limit ----

_STAR = """
{first}
names = {{}}
exec("from argus_ledger.{module} import *", names)
print("AuditEvent" in names)
import argus_ledger.{module} as module
print("AuditEvent" in dir(module))
print(hasattr(module, "AuditEvent"))
"""


@pytest.mark.parametrize("module", MODULES)
def test_the_changelog_names_every_module_and_dir_in_the_stated_limit(tmp_path, module):
    log = " ".join((ROOT / "CHANGELOG.md").read_text(encoding="utf-8").split())
    limit = log[log.index("Until a model is first used in the process"):][:900]   # the entry, in whichever release
    assert f"`argus_ledger.{module}`" in limit and "`dir()`" in limit
    assert "Two things differ" not in log
    assert _child(_STAR.format(first="", module=module), tmp_path) == ["False", "False", "True"]


@pytest.mark.parametrize("module", MODULES)
def test_control_star_import_and_dir_hold_the_name_once_the_models_are_loaded(tmp_path, module):
    assert _child(_STAR.format(first="import argus_ledger.models", module=module), tmp_path) == ["True"] * 3


# ---- R2-05: a pydantic that does not import ----

_BROKEN = """
import sys
class NoPydantic:
    def find_spec(self, name, path=None, target=None):
        if name == "pydantic":
            raise ImportError("broken pydantic")
import argus_ledger.ledger as ledger
book = ledger.AppendOnlyLedger("ledger.jsonl")
book._append_record("tool.exec", "writer", {})
sys.meta_path.insert(0, NoPydantic())
"""
_CALL = """
try:
    {call}
except Exception as exc:
    print(type(exc).__name__)
"""


@pytest.mark.parametrize("call", ["book.head()", "list(book.iter_events())", "len(book)", "book.get_event(1)",
                                  "book.current_sequence"])
def test_a_failed_model_import_is_not_reported_as_a_corrupt_ledger(tmp_path, call):
    assert _child(_BROKEN + _CALL.format(call=call), tmp_path) == ["ImportError"]


def test_control_verify_and_append_report_a_failed_model_import_as_import_error(tmp_path):
    out = _child(_BROKEN + _CALL.format(call="book.verify_chain()")
                 + _CALL.format(call='book.append("tool.exec", "writer", {})')
                 + 'print(open("ledger.jsonl").read().count(chr(10)))', tmp_path)
    assert out == ["ImportError", "ImportError", "1"]


def test_control_a_record_that_does_not_parse_is_still_a_corrupt_ledger(tmp_path):
    script = ('import argus_ledger.ledger as ledger\nopen("ledger.jsonl", "w").write("{not json}\\n")\n'
              'book = ledger.AppendOnlyLedger("ledger.jsonl")\n'
              + _CALL.format(call="book.head()") + _CALL.format(call="list(book.iter_events())"))
    assert _child(script, tmp_path) == ["LedgerCorruptionError", "LedgerCorruptionError"]
