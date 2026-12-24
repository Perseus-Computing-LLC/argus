"""Constants shared by every module, kept free of third-party imports.

``argus_ledger.models`` re-exports both names. They live here so the append path (and with it
``argus-hook``, which starts one process per tool call) can be imported without ``pydantic``.
"""

GENESIS_PREV_HASH = "0" * 64

# Event hash format written by this version. Format 2 length-prefixes every field under a domain
# tag (byte-identical to the Rust crate); format 1 joined fields with ':' and is verify-only.
CURRENT_HASH_VERSION = 2
