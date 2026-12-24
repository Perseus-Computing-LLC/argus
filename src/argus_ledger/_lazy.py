"""The record models as globals of modules that must import without pydantic.

``ledger``, ``hasher`` and ``protocols`` name ``AuditEvent`` and its companions in annotations and
used to import them. ``argus_ledger.models`` imports pydantic, which the append path must not pay
for, so each of those modules calls :func:`models` instead. The names then resolve on first
attribute access (PEP 562), and become real globals of the module as soon as anyone loads
``argus_ledger.models``, which is where ``typing.get_type_hints`` looks.
"""
from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional, Tuple

_clients: List[Tuple[Dict[str, Any], Tuple[str, ...]]] = []
_models: Optional[Dict[str, Any]] = None   # the namespace of argus_ledger.models, once it has run


def models(namespace: Dict[str, Any], *names: str) -> Callable[[str], Any]:
    """Give the module whose globals are ``namespace`` these names from ``argus_ledger.models``:
    now if that module is loaded, otherwise when it loads. Returns the module's ``__getattr__``."""
    _clients.append((namespace, names))
    if _models is not None:
        namespace.update((name, _models[name]) for name in names)

    def __getattr__(name: str) -> Any:
        if name in names:
            from . import models as loaded   # its last line calls publish()

            return getattr(loaded, name)
        raise AttributeError(f"module {namespace['__name__']!r} has no attribute {name!r}")

    return __getattr__


def publish(namespace: Dict[str, Any]) -> None:
    """Called by ``argus_ledger.models`` when it has run (again, on a reload)."""
    global _models
    _models = namespace
    for client, names in _clients:
        client.update((name, namespace[name]) for name in names)
