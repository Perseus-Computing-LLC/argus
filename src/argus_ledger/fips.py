"""Opt-in check that the OpenSSL this process uses requires FIPS and computes under that requirement.

Nothing here turns FIPS mode on, loads a provider, or changes which algorithms the ledger uses.
The host decides that (on RHEL: ``fips-mode-setup --enable`` and a reboot). This module only looks
at what the process got and, when asked, refuses to go on if it is not what was asked for.

Ask with ``AppendOnlyLedger(..., require_fips=True)`` or by setting ``ARGUS_REQUIRE_FIPS=1``.
With neither, no check runs and behaviour is unchanged.

What is checked:

* ``hashlib`` (SHA-256 for the hash chain, and HMAC-SHA256 signatures through ``hmac``) reports
  FIPS mode: ``_hashlib.get_fips_mode() == 1``.
* ``hashlib.sha256`` is OpenSSL's and gives the published digest for a known input. The flag
  above is a property query, and it can be set while no loaded provider satisfies it.
* When the ``cryptography`` package is importable (it does the Ed25519 signatures), its OpenSSL
  backend reports FIPS mode too. A ``cryptography`` wheel from PyPI carries its own copy of
  OpenSSL with no FIPS provider and fails this check; the package has to be built against the
  system OpenSSL.
* The ``argus_ledger_native`` extension is used for verification only when it was built with its
  ``fips`` feature and reports the FIPS provider answering; otherwise verification runs in Python.

A pass means OpenSSL's default properties require FIPS and SHA-256 computes under them. Python
has no way to ask OpenSSL which provider answered; the extension built with ``fips`` reports the
provider's name (``status()["native"]``), and so does ``argus-verify --crypto-info``. A pass says
nothing about whether that provider's certificate covers the machine it runs on, and it does not
make this package a validated module.

The requirement is checked where a ledger is opened. The functions this package exports for
hashing, signing and verifying on their own do not read ``ARGUS_REQUIRE_FIPS``.
"""

from __future__ import annotations

import os
from typing import Any, Dict, List, Optional

from . import _native

REQUIRE_FIPS_ENV = "ARGUS_REQUIRE_FIPS"
_OFF = ("", "0", "false", "no", "off")


class FipsRequiredError(RuntimeError):
    """FIPS was required and this process does not pass the check in this module, or OpenSSL
    does not offer, under that requirement, an algorithm the ledger was asked to use."""


def required(flag: Optional[bool] = None) -> bool:
    """Whether the check was asked for. An explicit ``True``/``False`` wins; ``None`` reads
    ``ARGUS_REQUIRE_FIPS``, where anything but an empty value, ``0``, ``false``, ``no`` or ``off``
    asks for it (so a value this code does not recognise turns the check on, not off)."""
    if flag is not None:
        return bool(flag)
    return os.environ.get(REQUIRE_FIPS_ENV, "").strip().lower() not in _OFF


def _hashlib_fips_mode() -> Optional[int]:
    try:
        import _hashlib
    except ImportError:
        return None
    get = getattr(_hashlib, "get_fips_mode", None)
    if get is None:
        return None
    try:
        return int(get())
    except Exception:  # an OpenSSL error while reading the property: treat as unknown
        return None


# SHA-256("abc"), FIPS 180-4 appendix B.1.
_SHA256_ABC = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def _sha256_problem() -> Optional[str]:
    """None when ``hashlib.sha256`` is OpenSSL's and gives the published digest for a known
    input; otherwise what is wrong.

    The FIPS-mode flag is OpenSSL's default property query (``fips=yes``). It can be set while
    no loaded provider satisfies it, and then every digest fails. Computing one here turns that
    state into a refusal at open instead of an error at the first append."""
    import hashlib

    try:
        import _hashlib
    except ImportError:
        return "hashlib has no OpenSSL behind it (_hashlib is missing)"
    if hashlib.sha256 is not getattr(_hashlib, "openssl_sha256", None):
        return "hashlib.sha256 is Python's built-in implementation, not OpenSSL's"
    try:
        digest = hashlib.sha256(b"abc").hexdigest()
    except Exception as exc:
        return f"no loaded OpenSSL provider computes SHA-256 under the default properties ({exc})"
    if digest != _SHA256_ABC:
        return "OpenSSL returned a wrong SHA-256 digest for a known input"
    return None


def _cryptography_fips() -> Optional[bool]:
    """True/False from the ``cryptography`` OpenSSL backend; None when the package is not installed."""
    try:
        from cryptography.hazmat.backends.openssl.backend import backend
    except ImportError:
        return None
    return bool(getattr(backend, "_fips_enabled", False))


# RFC 8032 section 7.1, test 1: a public key and its signature over the empty message.
_ED25519_KNOWN_PUBLIC_KEY = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
_ED25519_KNOWN_SIGNATURE = bytes.fromhex(
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
    "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
)


def ed25519_available() -> Optional[bool]:
    """Whether the ``cryptography`` backend can check an Ed25519 signature in this process; None
    when the package is not installed.

    Found out by checking the RFC 8032 test signature. The input is known to be good, so a failure
    of any kind means the active OpenSSL provider does not offer the algorithm. The kind of
    failure is not looked at: a provider that refuses Ed25519 surfaces through ``cryptography`` as
    a ``ValueError`` about the key, not as ``UnsupportedAlgorithm``."""
    try:
        from cryptography.hazmat.primitives.asymmetric import ed25519
    except ImportError:
        return None
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(_ED25519_KNOWN_PUBLIC_KEY).verify(_ED25519_KNOWN_SIGNATURE, b"")
    except Exception:
        return False
    return True


def _openssl_version() -> Optional[str]:
    try:
        import ssl
    except ImportError:
        return None
    return ssl.OPENSSL_VERSION


def status() -> Dict[str, Any]:
    """What this process reports, without judging it.

    ``hashlib_fips_mode``: 1, 0, or None when ``_hashlib`` cannot say. ``sha256_answers``: whether
    ``hashlib.sha256`` is OpenSSL's and gives the published digest for a known input.
    ``cryptography_fips``:
    True, False, or None when ``cryptography`` is not installed. ``ed25519_available``: see
    :func:`ed25519_available`. ``native``: the extension's own
    report (see ``argus_ledger_native.crypto_backend``), or None when it is not installed."""
    return {
        "required": required(),
        "hashlib_fips_mode": _hashlib_fips_mode(),
        "sha256_answers": _sha256_problem() is None,
        "cryptography_fips": _cryptography_fips(),
        "openssl_version": _openssl_version(),
        "ed25519_available": ed25519_available(),
        "native": _native.crypto_backend() if _native.available() else None,
    }


def failures(*, ed25519: bool = False) -> List[str]:
    """Reasons the FIPS requirement is not met; empty when it is.

    ``ed25519``: the caller will make or check Ed25519 signatures, so ``cryptography`` must be
    installed, its backend must be in FIPS mode, and the provider must offer Ed25519 (see
    :func:`ed25519_available`). A FIPS provider whose validation does not include Ed25519 does
    not."""
    reasons = []
    mode = _hashlib_fips_mode()
    if mode != 1:
        reasons.append(
            "hashlib does not report FIPS mode (_hashlib.get_fips_mode() is "
            f"{'unavailable' if mode is None else mode}, expected 1)"
        )
    else:
        problem = _sha256_problem()
        if problem is not None:
            reasons.append(problem)
    crypto = _cryptography_fips()
    if crypto is False:
        reasons.append(
            "the cryptography package's OpenSSL backend is not in FIPS mode (a wheel from PyPI "
            "carries its own OpenSSL; build cryptography against the system OpenSSL)"
        )
    elif crypto is None and ed25519:
        reasons.append("Ed25519 needs the cryptography package, which is not installed")
    if ed25519 and crypto is not None and not ed25519_available():
        reasons.append(
            "the active OpenSSL provider does not offer Ed25519, so this process cannot make or "
            "check Ed25519 signatures"
        )
    return reasons


def check(*, ed25519: bool = False) -> None:
    """Raise :class:`FipsRequiredError` unless :func:`failures` is empty."""
    reasons = failures(ed25519=ed25519)
    if reasons:
        raise FipsRequiredError("FIPS is required, but " + "; ".join(reasons))


def native_allowed() -> bool:
    """Whether a ledger that requires FIPS may verify through the native extension: only when the
    extension was built against OpenSSL and reports the FIPS provider answering."""
    if not _native.available():
        return False
    return bool(_native.crypto_backend().get("fips_provider_active"))
