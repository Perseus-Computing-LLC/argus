"""Optional bridge to the ``argus_ledger_native`` extension (bindings/python, pyo3).

When the extension is importable, :meth:`AppendOnlyLedger.verify_chain` runs the Rust
``ChainVerifier`` over the file's lines and reports ``verifier="native"``; otherwise, for an
HMAC-signed ledger (the Rust crate has no HMAC scheme), for an ECDSA P-384 ledger when the
installed extension predates that scheme, or when ``ARGUS_LEDGER_PURE_PYTHON=1`` is set, it runs
the pure-Python loop and reports ``verifier="python"``. Both paths return the
same verdict, position and counts; the cross-verifier matrix test holds them to that."""

import os
from typing import Any, Dict, Iterable, Optional, Tuple

PURE_PYTHON_ENV = "ARGUS_LEDGER_PURE_PYTHON"

try:  # pragma: no cover - exercised only where the extension is built
    import argus_ledger_native as _ext
except ImportError:  # pragma: no cover
    _ext = None


def available() -> bool:
    """True if the extension module is importable in this interpreter."""
    return _ext is not None


def enabled() -> bool:
    """True if verification should go through the extension: importable and not opted out."""
    return available() and os.environ.get(PURE_PYTHON_ENV, "").strip().lower() not in ("1", "true", "yes")


def verify_lines(
    lines: Iterable[str],
    *,
    anchor: Optional[Tuple[int, str]] = None,
    verifying_key: Optional[bytes] = None,
    legacy_timestamps_before: Optional[int] = None,
    scheme: str = "ed25519",
) -> Dict[str, Any]:
    """Run the Rust verifier over non-blank record lines in file order; see the extension docs.

    ``scheme`` names what ``verifying_key`` is: ``"ed25519"`` (a raw 32-byte public key, the
    default) or ``"ecdsa-p384-sha384"`` (a 97-byte uncompressed SEC1 point). An extension from
    before the second scheme takes no ``scheme`` argument, so it is passed only when it is not the
    default; check :func:`supports_scheme` first."""
    if _ext is None:
        raise RuntimeError("argus_ledger_native is not installed")
    if scheme == "ed25519":
        return _ext.verify_lines(
            lines, anchor=anchor, verifying_key=verifying_key, legacy_timestamps_before=legacy_timestamps_before
        )
    return _ext.verify_lines(
        lines,
        anchor=anchor,
        verifying_key=verifying_key,
        legacy_timestamps_before=legacy_timestamps_before,
        scheme=scheme,
    )


def supports_scheme(scheme: str) -> bool:
    """Whether the installed extension can check signatures in ``scheme``. Every version checks
    Ed25519; ECDSA P-384 arrived with the ``signature_schemes`` function."""
    if _ext is None:
        return False
    if scheme == "ed25519":
        return True
    schemes = getattr(_ext, "signature_schemes", None)
    return schemes is not None and scheme in schemes()


def sign_event_hash_ecdsa_p384(event_hash: str, private_key_pem: bytes) -> str:
    """``ecdsa-p384-sha384`` signature of a format-2 event hash, made by the Rust crate under a
    PEM PKCS#8 private key. The tests use it to check that each implementation accepts what the
    other signs."""
    if _ext is None:
        raise RuntimeError("argus_ledger_native is not installed")
    return _ext.sign_event_hash_ecdsa_p384(event_hash, private_key_pem)


def ecdsa_p384_public_key(private_key_pem: bytes) -> bytes:
    """The 97-byte SEC1 public point the Rust crate derives from a PEM PKCS#8 private key."""
    if _ext is None:
        raise RuntimeError("argus_ledger_native is not installed")
    return bytes(_ext.ecdsa_p384_public_key(private_key_pem))


def ecdsa_p384_public_key_from_pem(public_key_pem: bytes) -> bytes:
    """The 97-byte SEC1 point the Rust crate reads from a PEM SubjectPublicKeyInfo."""
    if _ext is None:
        raise RuntimeError("argus_ledger_native is not installed")
    return bytes(_ext.ecdsa_p384_public_key_from_pem(public_key_pem))


def canonical_json_line(line: str) -> str:
    """Parse one record with the Rust parser and re-serialise it with ``AuditEvent::to_json_line``."""
    if _ext is None:
        raise RuntimeError("argus_ledger_native is not installed")
    return _ext.canonical_json_line(line)


def crate_version() -> str:
    if _ext is None:
        raise RuntimeError("argus_ledger_native is not installed")
    return _ext.crate_version()


def crypto_backend() -> Dict[str, Any]:
    """Which cryptographic implementation the extension calls and what it reports.

    Keys: ``backend`` (``"rustcrypto"``, or ``"openssl"`` for a build with the ``fips`` feature),
    ``openssl_version``, ``fips_enabled``, ``sha256_provider``, ``ed25519_available``,
    ``ecdsa_p384_available`` (False from an extension that predates the scheme) and
    ``fips_provider_active``. An extension from before this report existed never called OpenSSL."""
    if _ext is None:
        raise RuntimeError("argus_ledger_native is not installed")
    report = getattr(_ext, "crypto_backend", None)
    if report is None:
        return {
            "backend": "rustcrypto",
            "openssl_version": None,
            "fips_enabled": False,
            "sha256_provider": None,
            "ed25519_available": True,
            "ecdsa_p384_available": False,
            "fips_provider_active": False,
        }
    out = dict(report())
    out.setdefault("ecdsa_p384_available", False)
    return out
