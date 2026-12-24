"""Cryptographic hashing and signing for audit events.

Hash format 2, written by this version, is byte-identical to the Rust crate: SHA-256 over the domain
tag ``argus.event.v2\\0``, the sequence as a big-endian u64, then event_id, timestamp, event_type,
actor, prev_hash and the payload digest, each prefixed by its big-endian u64 byte length. The payload
digest is SHA-256 over ``argus.payload.v2\\0`` and the canonical JSON payload. Signatures over a
format-2 event cover ``argus.event.sig.v1\\0`` followed by the event hash.

Three signature schemes exist, and the verifier names the one it checks (``SIGNATURE_SCHEMES``):
HMAC-SHA256 under a shared secret, Ed25519, and ECDSA over NIST P-384 with SHA-384
(``ecdsa-p384-sha384``). The ECDSA signature on the wire is ``ecdsa-p384-sha384:`` followed by
192 lowercase hex digits: ``r`` then ``s``, each 48 bytes big-endian (IEEE P1363), with ``s`` in
the lower half of the group order, so each signature has one accepted string.

Format 1 is still verified for records written before ``AuditEvent.hash_version`` existed, but never
written: it joined fields with ``:``, so text could move between adjacent fields without changing the
hash (``event_type="a:b", actor="c"`` and ``event_type="a", actor="b:c"`` collide).
"""

from __future__ import annotations

import base64
import binascii
import functools
import hashlib
import hmac
import operator
import re
from typing import TYPE_CHECKING, Any, Dict, Tuple

from . import _lazy
from .canonical import canonical_json_bytes
from .constants import CURRENT_HASH_VERSION

if TYPE_CHECKING:  # annotations only: importing the models imports pydantic
    from .models import AuditEvent

__getattr__ = _lazy.models(globals(), "AuditEvent")

_EVENT_HASH_DOMAIN = b"argus.event.v2\x00"
_PAYLOAD_HASH_DOMAIN = b"argus.payload.v2\x00"
SIGNATURE_DOMAIN = b"argus.event.sig.v1\x00"
_ED25519_PREFIX = "ed25519:"
_ED25519_SIGNATURE_HEX = re.compile(r"[0-9a-f]{128}")

ECDSA_P384_SCHEME = "ecdsa-p384-sha384"
_ECDSA_P384_PREFIX = ECDSA_P384_SCHEME + ":"
_ECDSA_P384_SIGNATURE_HEX = re.compile(r"[0-9a-f]{192}")
# Order of the P-384 base point (FIPS 186-4 D.1.2.4), and half of it rounded down. A signature
# (r, s) and its twin (r, n - s) verify under the same key; only the one with s <= n // 2 is
# accepted, so a signed record cannot be rewritten into a second valid form.
_P384_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973
_P384_HALF_ORDER = _P384_ORDER // 2
# Length of an uncompressed SEC1 P-384 point: 0x04, then X and Y (48 bytes each).
ECDSA_P384_PUBLIC_KEY_LENGTH = 97
# DER SubjectPublicKeyInfo for an uncompressed P-384 point is these 23 bytes followed by the
# point: SEQUENCE { SEQUENCE { OID id-ecPublicKey, OID secp384r1 }, BIT STRING { 0x04 X Y } }.
# A named curve other than P-384, explicit curve parameters or a compressed point gives a
# different prefix or length.
_P384_SPKI_PREFIX = bytes.fromhex("3076301006072a8648ce3d020106052b81040022036200")
_PEM_PUBLIC_BEGIN = "-----BEGIN PUBLIC KEY-----"
_PEM_PUBLIC_END = "-----END PUBLIC KEY-----"
_PEM_PRIVATE_BEGIN = b"-----BEGIN PRIVATE KEY-----"
_BASE64 = re.compile(r"[A-Za-z0-9+/]*")

# The eight small-order Edwards25519 points with the sign bit cleared, including the non-canonical
# encodings of y = 0 and y = 1 (as rejected by libsodium). Under a small-order public key forged
# signatures verify; for the identity key, R = identity and S = 0 verifies every message, and
# OpenSSL's Ed25519 accepts it.
_SMALL_ORDER_POINTS = frozenset(
    bytes.fromhex(encoded)
    for encoded in (
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    )
)


def _has_small_order(point: bytes) -> bool:
    return point[:31] + bytes((point[31] & 0x7F,)) in _SMALL_ORDER_POINTS


def compute_payload_digest(payload: Dict[str, Any]) -> str:
    """Format-2 payload digest: SHA-256 over the payload domain tag and the canonical JSON payload."""
    hasher = hashlib.sha256(_PAYLOAD_HASH_DOMAIN)
    hasher.update(canonical_json_bytes(payload))
    return hasher.hexdigest()


def compute_event_hash(
    sequence: int,
    event_id: str,
    timestamp: str,
    event_type: str,
    actor: str,
    prev_hash: str,
    payload: Dict[str, Any],
    *,
    hash_version: int = CURRENT_HASH_VERSION,
) -> str:
    """Compute the SHA-256 event hash in format ``hash_version`` (default: the current format)."""
    if hash_version == 1:
        header = f"{sequence}:{event_id}:{timestamp}:{event_type}:{actor}:{prev_hash}:"
        hasher = hashlib.sha256(header.encode("utf-8"))
        hasher.update(canonical_json_bytes(payload))
        return hasher.hexdigest()
    if hash_version != 2:
        raise ValueError(f"unsupported hash_version: {hash_version!r}")
    fields = (event_id, timestamp, event_type, actor, prev_hash)
    if not all(isinstance(field, str) for field in fields):
        raise TypeError("event_id, timestamp, event_type, actor and prev_hash must be str")
    hasher = hashlib.sha256(_EVENT_HASH_DOMAIN)
    hasher.update(operator.index(sequence).to_bytes(8, "big"))
    for field in (*fields, compute_payload_digest(payload)):
        data = field.encode("utf-8")
        hasher.update(len(data).to_bytes(8, "big"))
        hasher.update(data)
    return hasher.hexdigest()


def verify_event(event: AuditEvent) -> bool:
    """Verify that an event's hash matches its contents, in the event's own hash format."""
    try:
        expected_hash = compute_event_hash(
            sequence=event.sequence,
            event_id=event.event_id,
            timestamp=event.timestamp,
            event_type=event.event_type,
            actor=event.actor,
            prev_hash=event.prev_hash,
            payload=event.payload,
            hash_version=event.hash_version,
        )
    except (TypeError, ValueError, OverflowError):
        # Out-of-range numbers, unencodable text or an out-of-range sequence: not a record this
        # ledger can have written.
        return False
    return event.event_hash == expected_hash


def _signed_message(event_hash: str, hash_version: int) -> bytes:
    message = event_hash.encode("ascii")
    return message if hash_version == 1 else SIGNATURE_DOMAIN + message


def sign_event_hash(event_hash: str, key: bytes, *, hash_version: int = CURRENT_HASH_VERSION) -> str:
    """HMAC-SHA256 signature of an event hash, as lowercase hex.

    From format 2 on, the MAC covers the signature domain tag followed by the hash."""
    return hmac.new(key, _signed_message(event_hash, hash_version), hashlib.sha256).hexdigest()


def sign_event_hash_ed25519(
    event_hash: str, private_key_bytes: bytes, *, hash_version: int = CURRENT_HASH_VERSION
) -> str:
    """Ed25519 signature (``ed25519:`` + lowercase hex) of an event hash under a 32-byte private
    seed. Format-2 signatures are byte-identical to the Rust crate's ``sign_event_hash_ed25519``."""
    from cryptography.hazmat.primitives.asymmetric import ed25519

    priv = ed25519.Ed25519PrivateKey.from_private_bytes(private_key_bytes)
    return _ED25519_PREFIX + priv.sign(_signed_message(event_hash, hash_version)).hex()


def ed25519_public_key(private_key_bytes: bytes) -> bytes:
    """Raw 32-byte Ed25519 public key for a 32-byte private seed."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519

    priv = ed25519.Ed25519PrivateKey.from_private_bytes(private_key_bytes)
    return priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def verify_signature_ed25519(event: AuditEvent, public_key_bytes: bytes) -> bool:
    """Verify an event's Ed25519 signature with a 32-byte public key.

    Strict, as ed25519-dalek's ``verify_strict``: only the lowercase-hex ``ed25519:`` encoding is
    accepted, and small-order public keys and ``R`` points are rejected."""
    signature = event.signature
    if not signature or not signature.startswith(_ED25519_PREFIX):
        return False
    encoded = signature[len(_ED25519_PREFIX):]
    if not _ED25519_SIGNATURE_HEX.fullmatch(encoded):
        return False
    sig_bytes = bytes.fromhex(encoded)
    if not isinstance(public_key_bytes, (bytes, bytearray, memoryview)):
        return False  # a str (a key read in text mode) is not a key: bytes(str) would raise
    public_key_bytes = bytes(public_key_bytes)
    if len(public_key_bytes) != 32 or _has_small_order(public_key_bytes) or _has_small_order(sig_bytes[:32]):
        return False
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric import ed25519

    try:
        message = _signed_message(event.event_hash, event.hash_version)
        ed25519.Ed25519PublicKey.from_public_bytes(public_key_bytes).verify(sig_bytes, message)
    except (ValueError, InvalidSignature):
        return False
    return True


def _p384_spki_pem_to_sec1(pem: bytes) -> bytes:
    """The 97-byte point in a PEM SubjectPublicKeyInfo for a P-384 key; ``ValueError`` otherwise.

    One form is accepted: the ``PUBLIC KEY`` label, base64 of exactly the 120-byte DER structure
    (named curve secp384r1, uncompressed point), and nothing before or after it but white space.
    The Rust crate parses the same way, so a key file means the same key to every verifier."""
    try:
        text = pem.decode("ascii")
    except UnicodeDecodeError:
        raise ValueError("a PEM public key is ASCII text") from None
    lines = [line.strip(" \t\r") for line in text.strip(" \t\r\n").split("\n")]
    if len(lines) < 3 or lines[0] != _PEM_PUBLIC_BEGIN or lines[-1] != _PEM_PUBLIC_END:
        raise ValueError("expected one PEM block labelled PUBLIC KEY (SubjectPublicKeyInfo)")
    body = "".join(lines[1:-1])
    # 120 bytes is 160 base64 digits with no padding.
    if len(body) != 160 or not _BASE64.fullmatch(body):
        raise ValueError("the PEM block is not a P-384 SubjectPublicKeyInfo with an uncompressed point")
    try:
        der = base64.b64decode(body, validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("the PEM block is not valid base64") from None
    if not der.startswith(_P384_SPKI_PREFIX) or len(der) != len(_P384_SPKI_PREFIX) + ECDSA_P384_PUBLIC_KEY_LENGTH:
        raise ValueError("the PEM block is not a P-384 SubjectPublicKeyInfo with an uncompressed point")
    return der[len(_P384_SPKI_PREFIX):]


@functools.lru_cache(maxsize=32)
def _p384_public_key_object(sec1: bytes) -> Any:
    """``cryptography`` public key for a validated 97-byte point. Loading checks that the point is
    on the curve; the result is cached because a chain check uses one key for every record."""
    from cryptography.hazmat.primitives.asymmetric import ec

    return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), sec1)


def ecdsa_p384_public_key_bytes(public_key: bytes) -> bytes:
    """Canonical bytes of an ECDSA P-384 public key: the 97-byte uncompressed SEC1 point
    (``0x04``, X, Y).

    ``public_key`` is either that point or a PEM SubjectPublicKeyInfo (``-----BEGIN PUBLIC
    KEY-----``, the form ``openssl pkey -pubout`` writes). Raises ``TypeError`` for a ``str`` and
    ``ValueError`` for anything else: another curve (P-256, P-521), a compressed or truncated
    point, a point that is not on the curve, or a private key."""
    if not isinstance(public_key, (bytes, bytearray, memoryview)):
        raise TypeError(f"an ECDSA P-384 public key must be bytes, not {type(public_key).__name__}")
    public_key = bytes(public_key)
    if public_key.lstrip(b" \t\r\n").startswith(b"-----BEGIN"):
        sec1 = _p384_spki_pem_to_sec1(public_key)
    else:
        sec1 = public_key
    if len(sec1) != ECDSA_P384_PUBLIC_KEY_LENGTH or sec1[0] != 0x04:
        raise ValueError(
            "an ECDSA P-384 public key is a 97-byte uncompressed SEC1 point (0x04, X, Y) or a PEM "
            "SubjectPublicKeyInfo holding one"
        )
    try:
        _p384_public_key_object(sec1)
    except ValueError:
        raise ValueError("the ECDSA P-384 public key is not a point on the curve") from None
    return sec1


def ecdsa_p384_public_key_pem(public_key: bytes) -> bytes:
    """PEM SubjectPublicKeyInfo for an ECDSA P-384 public key given in either accepted form."""
    der = _P384_SPKI_PREFIX + ecdsa_p384_public_key_bytes(public_key)
    body = base64.b64encode(der).decode("ascii")
    lines = [_PEM_PUBLIC_BEGIN, *(body[i:i + 64] for i in range(0, len(body), 64)), _PEM_PUBLIC_END]
    return ("\n".join(lines) + "\n").encode("ascii")


def _ecdsa_p384_private_key_object(private_key: bytes) -> Any:
    """``cryptography`` private key for an unencrypted PEM PKCS#8 P-384 key; ``ValueError`` for
    anything else, a public key included."""
    if not isinstance(private_key, (bytes, bytearray, memoryview)):
        raise TypeError(f"an ECDSA P-384 signing key must be bytes, not {type(private_key).__name__}")
    private_key = bytes(private_key)
    try:
        text = private_key.decode("ascii")
    except UnicodeDecodeError:
        raise ValueError(
            "an ECDSA P-384 signing key is an unencrypted PEM PKCS#8 private key "
            "(-----BEGIN PRIVATE KEY-----); a public key, a raw scalar or another PEM label is not"
        ) from None
    lines = [line.strip(" \t\r") for line in text.strip(" \t\r\n").split("\n")]
    if (
        len(lines) < 3
        or lines[0] != "-----BEGIN PRIVATE KEY-----"
        or lines[-1] != "-----END PRIVATE KEY-----"
        or any(line.startswith("-----") for line in lines[1:-1])
    ):
        raise ValueError(
            "an ECDSA P-384 signing key is a single unencrypted PEM PKCS#8 private key block "
            "(-----BEGIN PRIVATE KEY-----); a public key, a raw scalar, multiple PEM blocks, or another PEM label is not"
        )
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    try:
        key = serialization.load_pem_private_key(private_key, password=None)
    except (ValueError, TypeError) as exc:
        raise ValueError(f"cannot read the PEM PKCS#8 private key: {exc}") from None
    except Exception as exc:  # UnsupportedAlgorithm: a key type or curve this OpenSSL does not offer
        raise ValueError(f"cannot read the PEM PKCS#8 private key: {exc}") from None
    if not isinstance(key, ec.EllipticCurvePrivateKey) or key.curve.name != "secp384r1":
        raise ValueError("the signing key is not an ECDSA P-384 (secp384r1) private key")
    return key


def _ecdsa_p384_public_from_private(key: Any) -> bytes:
    from cryptography.hazmat.primitives import serialization

    return key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )


def ecdsa_p384_public_key(private_key: bytes) -> bytes:
    """The 97-byte uncompressed SEC1 public point for a PEM PKCS#8 P-384 private key."""
    return _ecdsa_p384_public_from_private(_ecdsa_p384_private_key_object(private_key))


def _ecdsa_p384_sign_with(key: Any, message: bytes) -> str:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

    r, s = decode_dss_signature(key.sign(message, ec.ECDSA(hashes.SHA384())))
    if s > _P384_HALF_ORDER:
        s = _P384_ORDER - s
    return _ECDSA_P384_PREFIX + r.to_bytes(48, "big").hex() + s.to_bytes(48, "big").hex()


def sign_event_hash_ecdsa_p384(
    event_hash: str, private_key: bytes, *, hash_version: int = CURRENT_HASH_VERSION
) -> str:
    """ECDSA P-384 / SHA-384 signature (``ecdsa-p384-sha384:`` + 192 lowercase hex digits) of an
    event hash under an unencrypted PEM PKCS#8 private key.

    The signed message is the one the other schemes sign. OpenSSL picks a fresh random nonce for
    each signature, so two signatures of one hash differ; both verify. ``s`` is reduced to the
    lower half of the group order before encoding."""
    key = _ecdsa_p384_private_key_object(private_key)
    return _ecdsa_p384_sign_with(key, _signed_message(event_hash, hash_version))


def _ecdsa_p384_signature_numbers(signature: Any) -> Tuple[int, int]:
    """``(r, s)`` of a canonical ``ecdsa-p384-sha384:`` signature string; ``ValueError`` otherwise."""
    if not isinstance(signature, str) or not signature.startswith(_ECDSA_P384_PREFIX):
        raise ValueError("not an ecdsa-p384-sha384 signature")
    encoded = signature[len(_ECDSA_P384_PREFIX):]
    if not _ECDSA_P384_SIGNATURE_HEX.fullmatch(encoded):
        raise ValueError("the signature is not 192 lowercase hex digits")
    r = int(encoded[:96], 16)
    s = int(encoded[96:], 16)
    if not (1 <= r < _P384_ORDER and 1 <= s <= _P384_HALF_ORDER):
        raise ValueError("r or s is out of range, or s is in the upper half of the group order")
    return r, s


def verify_signature_ecdsa_p384(event: AuditEvent, public_key: bytes) -> bool:
    """Verify an event's ECDSA P-384 / SHA-384 signature with a public key (the 97-byte SEC1 point
    or a PEM SubjectPublicKeyInfo).

    Strict: only the ``ecdsa-p384-sha384:`` prefix with 192 lowercase hex digits is accepted, ``r``
    must be in ``[1, n - 1]`` and ``s`` in ``[1, n // 2]``, and a key that is not a valid P-384
    public key verifies nothing."""
    try:
        r, s = _ecdsa_p384_signature_numbers(event.signature)
        sec1 = ecdsa_p384_public_key_bytes(public_key)
    except (TypeError, ValueError):
        return False
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

    try:
        message = _signed_message(event.event_hash, event.hash_version)
        _p384_public_key_object(sec1).verify(encode_dss_signature(r, s), message, ec.ECDSA(hashes.SHA384()))
    except (ValueError, InvalidSignature):
        return False
    return True


SIGNATURE_SCHEMES = ("hmac", "ed25519", ECDSA_P384_SCHEME)


def verify_signature(event: AuditEvent, key: bytes, *, scheme: str = "hmac") -> bool:
    """True when the event carries a valid ``scheme`` signature under ``key``.

    The verifier chooses the scheme; the signature never does. ``"hmac"`` checks an HMAC-SHA256
    signature under the secret ``key``. ``"ed25519"`` checks an ``ed25519:`` signature under the
    32-byte public ``key``. ``"ecdsa-p384-sha384"`` checks an ``ecdsa-p384-sha384:`` signature
    under a P-384 public ``key`` (see :func:`verify_signature_ecdsa_p384`). A signature in another
    scheme fails. Letting the signature choose let anyone who knew a public key forge events: as
    an HMAC keyed with the public key, or as an Ed25519 signature made with the public key's bytes
    as a private seed.
    """
    if scheme == "ed25519":
        return verify_signature_ed25519(event, key)
    if scheme == ECDSA_P384_SCHEME:
        return verify_signature_ecdsa_p384(event, key)
    if scheme != "hmac":
        raise ValueError(f"unknown signature scheme {scheme!r}; expected one of {SIGNATURE_SCHEMES}")
    signature = event.signature
    if not signature or signature.startswith((_ED25519_PREFIX, _ECDSA_P384_PREFIX)):
        return False
    if not isinstance(key, (bytes, bytearray, memoryview)):
        return False  # no event was signed under a str key: the writer refuses one
    try:
        expected = sign_event_hash(event.event_hash, key, hash_version=event.hash_version)
    except ValueError:  # a non-ASCII event hash was not produced by this ledger
        return False
    return hmac.compare_digest(signature.encode("utf-8"), expected.encode("ascii"))
