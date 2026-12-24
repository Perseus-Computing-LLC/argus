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
_published: Dict[str, Any] = {}            # what publish() last gave out, by name


def _give(namespace: Dict[str, Any], name: str, value: Any) -> Any:
    """Set ``name`` unless the module holds something of its own there: a value assigned or patched
    in before the models loaded stays, and so does one that replaced a class given out earlier."""
    if name not in namespace or namespace[name] is _published.get(name):
        namespace[name] = value
    return namespace[name]


def models(namespace: Dict[str, Any], *names: str) -> Callable[[str], Any]:
    """Give the module whose globals are ``namespace`` these names from ``argus_ledger.models``:
    now if that module is loaded, otherwise when it loads. Returns the module's ``__getattr__``."""
    if not any(client is namespace for client, _ in _clients):   # a reload of the module registers once
        _clients.append((namespace, names))
    if _models is not None:
        for name in names:
            _give(namespace, name, _models[name])

    def __getattr__(name: str) -> Any:
        if name in names:
            from . import models as loaded   # its last line calls publish()

            # Reached with the models loaded only after the name was deleted from the module, which
            # is how ``mock.patch`` undoes a patch of a name it first read through here. Put it back.
            return namespace.setdefault(name, getattr(loaded, name))
        raise AttributeError(f"module {namespace['__name__']!r} has no attribute {name!r}")

    return __getattr__


def publish(namespace: Dict[str, Any]) -> None:
    """Called by ``argus_ledger.models`` when it has run (again, on a reload)."""
    global _models
    _models = namespace
    given = {name for _, names in _clients for name in names}
    for client, names in _clients:
        for name in names:
            _give(client, name, namespace[name])
    _published.update((name, namespace[name]) for name in given)
