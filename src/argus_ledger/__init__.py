"""argus-ledger: Tamper-evident append-only SHA-256 provenance and audit ledger for autonomous agents.

Every public name is resolved on first use (PEP 562). ``import argus_ledger`` therefore costs a few
milliseconds, and a process that only appends (``argus-hook`` starts one per tool call) never imports
pydantic, which the record models and ProofWeave need and which is most of what the import used to cost.
``from argus_ledger import AppendOnlyLedger`` and every other import that worked before still works.
"""

from importlib import import_module
from typing import TYPE_CHECKING, Any, List

__version__ = "0.1.0a16"

#: Public name -> submodule that defines it.
_EXPORTS = {
    "AuditEvent": "models",
    "ChainAnchor": "models",
    "ChainVerificationReport": "models",
    "CURRENT_HASH_VERSION": "constants",
    "GENESIS_PREV_HASH": "constants",
    "FloatPayloadError": "canonical",
    "IdentifierError": "canonical",
    "IntegerRangeError": "canonical",
    "PayloadError": "canonical",
    "canonical_json_bytes": "canonical",
    "canonical_json_dumps": "canonical",
    "reject_float_payload": "canonical",
    "validate_identifiers": "canonical",
    "validate_payload": "canonical",
    "ECDSA_P384_SCHEME": "hasher",
    "SIGNATURE_DOMAIN": "hasher",
    "SIGNATURE_SCHEMES": "hasher",
    "compute_event_hash": "hasher",
    "compute_payload_digest": "hasher",
    "ecdsa_p384_public_key": "hasher",
    "ecdsa_p384_public_key_bytes": "hasher",
    "ecdsa_p384_public_key_pem": "hasher",
    "ed25519_public_key": "hasher",
    "sign_event_hash": "hasher",
    "sign_event_hash_ecdsa_p384": "hasher",
    "sign_event_hash_ed25519": "hasher",
    "verify_event": "hasher",
    "verify_signature": "hasher",
    "verify_signature_ecdsa_p384": "hasher",
    "verify_signature_ed25519": "hasher",
    "AuditLedgerReader": "protocols",
    "AuditLedgerWriter": "protocols",
    "AuditVerifier": "protocols",
    "LedgerCorruptionError": "protocols",
    "LedgerError": "protocols",
    "TamperDetectedError": "protocols",
    "AppendOnlyLedger": "ledger",
    "FipsRequiredError": "fips",
    "AgentTraceBinding": "proofweave",
    "MerkleMountainRange": "proofweave",
    "PolicyActionBinding": "proofweave",
    "PraxaGovernanceGovernor": "proofweave",
    "PraxaState": "proofweave",
    "ProofWeaveTransaction": "proofweave",
    "RAGTriadBinding": "proofweave",
}

#: Submodules that ``import argus_ledger`` used to load as a side effect; ``argus_ledger.ledger``
#: and the like still resolve without an explicit submodule import.
_SUBMODULES = frozenset(
    ("_native", "canonical", "constants", "fips", "hasher", "ledger", "models", "protocols", "proofweave",
     "timestamps")
)

if TYPE_CHECKING:  # what a type checker and an IDE see; nothing here runs
    from .canonical import (
        FloatPayloadError,
        IdentifierError,
        IntegerRangeError,
        PayloadError,
        canonical_json_bytes,
        canonical_json_dumps,
        reject_float_payload,
        validate_identifiers,
        validate_payload,
    )
    from .constants import CURRENT_HASH_VERSION, GENESIS_PREV_HASH
    from .fips import FipsRequiredError
    from .hasher import (
        ECDSA_P384_SCHEME,
        SIGNATURE_DOMAIN,
        SIGNATURE_SCHEMES,
        compute_event_hash,
        compute_payload_digest,
        ecdsa_p384_public_key,
        ecdsa_p384_public_key_bytes,
        ecdsa_p384_public_key_pem,
        ed25519_public_key,
        sign_event_hash,
        sign_event_hash_ecdsa_p384,
        sign_event_hash_ed25519,
        verify_event,
        verify_signature,
        verify_signature_ecdsa_p384,
        verify_signature_ed25519,
    )
    from .ledger import AppendOnlyLedger
    from .models import AuditEvent, ChainAnchor, ChainVerificationReport
    from .proofweave import (
        AgentTraceBinding,
        MerkleMountainRange,
        PolicyActionBinding,
        PraxaGovernanceGovernor,
        PraxaState,
        ProofWeaveTransaction,
        RAGTriadBinding,
    )
    from .protocols import (
        AuditLedgerReader,
        AuditLedgerWriter,
        AuditVerifier,
        LedgerCorruptionError,
        LedgerError,
        TamperDetectedError,
    )


def __getattr__(name: str) -> Any:
    module = _EXPORTS.get(name)
    if module is not None:
        # Not kept in globals(): a name first read while a test has the submodule's attribute patched
        # would then stay the mock for the rest of the process.
        return getattr(import_module(f"{__name__}.{module}"), name)
    if name in _SUBMODULES:
        return import_module(f"{__name__}.{name}")
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> List[str]:
    return sorted(set(globals()) | set(_EXPORTS) | _SUBMODULES)


__all__ = [
    "FloatPayloadError",
    "IdentifierError",
    "IntegerRangeError",
    "PayloadError",
    "reject_float_payload",
    "validate_identifiers",
    "validate_payload",
    "AuditEvent",
    "ChainVerificationReport",
    "GENESIS_PREV_HASH",
    "PolicyActionBinding",
    "AgentTraceBinding",
    "RAGTriadBinding",
    "ProofWeaveTransaction",
    "PraxaGovernanceGovernor",
    "PraxaState",
    "MerkleMountainRange",
    "canonical_json_bytes",
    "canonical_json_dumps",
    "compute_event_hash",
    "verify_event",
    "sign_event_hash",
    "sign_event_hash_ed25519",
    "verify_signature",
    "verify_signature_ed25519",
    "AuditLedgerReader",
    "AuditLedgerWriter",
    "AuditVerifier",
    "LedgerCorruptionError",
    "LedgerError",
    "TamperDetectedError",
    "AppendOnlyLedger",
    "ChainAnchor",
    "CURRENT_HASH_VERSION",
    "SIGNATURE_DOMAIN",
    "compute_payload_digest",
    "ed25519_public_key",
    "FipsRequiredError",
    "ECDSA_P384_SCHEME",
    "SIGNATURE_SCHEMES",
    "ecdsa_p384_public_key",
    "ecdsa_p384_public_key_bytes",
    "ecdsa_p384_public_key_pem",
    "sign_event_hash_ecdsa_p384",
    "verify_signature_ecdsa_p384",
]
