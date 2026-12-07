"""The ``ecdsa-p384-sha384`` signature scheme: ECDSA over NIST P-384 with SHA-384.

What is held here:

* the wire form: ``ecdsa-p384-sha384:`` and 192 lowercase hex digits (``r`` then ``s``, 48 bytes
  each), with ``s`` in the lower half of the group order, and nothing else accepted;
* the key forms: an unencrypted PEM PKCS#8 private key, and a public key as a PEM
  SubjectPublicKeyInfo or the 97-byte uncompressed point, with other curves, compressed points,
  points off the curve and keys of the wrong kind refused;
* one verdict from the Python loop, the native extension and the ``argus-verify`` binary, on
  ledgers signed by Python and on signatures made by the Rust crate;
* the schemes that existed before behave as they did.

Every key is made when a test runs. The RFC 6979 scalar below is a published test value.
The cells that need the native extension or the ``argus-verify`` binary are skipped on a machine
without them and fail in CI, where the workflow builds both first.
"""

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from argus_ledger import (
    ECDSA_P384_SCHEME,
    SIGNATURE_SCHEMES,
    AppendOnlyLedger,
    FipsRequiredError,
    _native,
    ecdsa_p384_public_key,
    ecdsa_p384_public_key_bytes,
    ecdsa_p384_public_key_pem,
    fips,
    sign_event_hash_ecdsa_p384,
    verify_signature,
    verify_signature_ecdsa_p384,
)
from argus_ledger.hasher import ed25519_public_key

REPO = Path(__file__).resolve().parents[1]
PURE = "ARGUS_LEDGER_PURE_PYTHON"
PREFIX = "ecdsa-p384-sha384:"
ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973

# RFC 6979 appendix A.2.6 (curve P-384): the private key, the public key, and the signature of
# "sample" with SHA-384. The published s is in the upper half of the order.
RFC_SCALAR = 0x6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D896D5724E4C70A825F872C9EA60D2EDF5
RFC_PUBLIC = bytes.fromhex(
    "04"
    "ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e06aae5286b300c64def8f0ea9055866064a254515480bc13"
    "8015d9b72d7d57244ea8ef9ac0c621896708a59367f9dfb9f54ca84b3f1c9db1288b231c3ae0d4fe7344fd2533264720"
)
RFC_R = 0x94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C81A648152E44ACF96E36DD1E80FABE46
RFC_S = 0x99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94FA329C145786E679E7B82C71A38628AC8

pytestmark = pytest.mark.skipif(
    not fips.ecdsa_p384_available(), reason="the active OpenSSL provider does not offer ECDSA P-384 with SHA-384"
)


def _in_ci():
    return os.environ.get("CI", "").lower() in ("1", "true")


def _need(present, reason):
    """Skip on a developer machine without the Rust artifacts; fail in CI."""
    if present:
        return
    if _in_ci():
        pytest.fail(f"{reason} (CI must build it before pytest)")
    pytest.skip(reason)


def _need_native():
    _need(_native.available() and _native.supports_scheme(ECDSA_P384_SCHEME),
          "argus_ledger_native with ecdsa-p384-sha384 is not installed")


def _cli() -> str:
    # The newer of the two builds: a release binary left from an earlier checkout would
    # otherwise be tested in place of the debug binary just built.
    built = [p for p in (REPO / "target/release/argus-verify", REPO / "target/debug/argus-verify") if p.is_file()]
    if built:
        return str(max(built, key=lambda p: p.stat().st_mtime))
    found = shutil.which("argus-verify")
    _need(found, "the argus-verify binary is not built")
    return str(found)


def _private_pem(curve=None, scalar=None):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    curve = curve or ec.SECP384R1()
    key = ec.derive_private_key(scalar, curve) if scalar is not None else ec.generate_private_key(curve)
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )


def _public_pem_of(private_pem):
    from cryptography.hazmat.primitives import serialization

    key = serialization.load_pem_private_key(private_pem, password=None)
    return key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def _point_of(private_pem, compressed=False):
    from cryptography.hazmat.primitives import serialization

    key = serialization.load_pem_private_key(private_pem, password=None)
    form = serialization.PublicFormat.CompressedPoint if compressed else serialization.PublicFormat.UncompressedPoint
    return key.public_key().public_bytes(serialization.Encoding.X962, form)


@pytest.fixture(scope="module")
def key():
    return _private_pem()


@pytest.fixture(scope="module")
def public(key):
    return ecdsa_p384_public_key(key)


def _write(path, key, n=3):
    ledger = AppendOnlyLedger(str(path), signing_key=key, signature_scheme=ECDSA_P384_SCHEME)
    return [ledger.append("payment.sent", "agent_1", {"amount": i, "to": "bob"}) for i in range(1, n + 1)]


def _reader(path, public, **kwargs):
    return AppendOnlyLedger(str(path), verify_key=public, signature_scheme=ECDSA_P384_SCHEME, **kwargs)


def _verify_python(path, public, monkeypatch):
    monkeypatch.setenv(PURE, "1")
    report = _reader(path, public).verify_chain()
    assert report.verifier == "python"
    return report.valid, report.first_broken_sequence


def _verify_native(path, public, monkeypatch):
    _need_native()
    monkeypatch.delenv(PURE, raising=False)
    report = _reader(path, public).verify_chain()
    assert report.verifier == "native"
    return report.valid, report.first_broken_sequence


def _verify_cli(path, public, monkeypatch, *extra):
    key_path = Path(path).with_name("verify.pem")
    key_path.write_bytes(ecdsa_p384_public_key_pem(public))
    run = subprocess.run(
        [_cli(), "--json", "--verifying-key", str(key_path), *extra, str(path)], capture_output=True, text=True
    )
    out = json.loads(run.stdout)
    assert run.returncode == (0 if out["valid"] else 1), run.stdout + run.stderr
    return out["valid"], out.get("first_broken_sequence")


VERIFIERS = {"python": _verify_python, "native": _verify_native, "cli": _verify_cli}


def _set_signature(path, sequence, signature):
    """Replace the stored signature of one record. The signature is not part of the event hash,
    so the chain itself stays intact and only the signature check can object."""
    lines = Path(path).read_text(encoding="utf-8").splitlines()
    record = json.loads(lines[sequence - 1])
    old = record["signature"]
    stored = f'"signature":{json.dumps(old)}'
    assert lines[sequence - 1].count(stored) == 1
    lines[sequence - 1] = lines[sequence - 1].replace(stored, f'"signature":{json.dumps(signature)}')
    Path(path).write_text("\n".join(lines) + "\n", encoding="utf-8")
    return old


def _numbers(signature):
    encoded = signature[len(PREFIX):]
    return int(encoded[:96], 16), int(encoded[96:], 16)


def _encode(r, s):
    return PREFIX + r.to_bytes(48, "big").hex() + s.to_bytes(48, "big").hex()


# --- the wire form ---------------------------------------------------------------------------


def test_the_scheme_is_listed_and_the_older_ones_keep_their_names():
    assert SIGNATURE_SCHEMES == ("hmac", "ed25519", "ecdsa-p384-sha384")
    assert ECDSA_P384_SCHEME == "ecdsa-p384-sha384"


def test_a_signature_is_the_prefix_and_192_lowercase_hex_digits_with_a_low_s(tmp_path, key):
    events = _write(tmp_path / "audit.jsonl", key, n=40)
    for event in events:
        assert event.hash_version == 2
        assert event.signature.startswith(PREFIX)
        encoded = event.signature[len(PREFIX):]
        assert len(encoded) == 192 and encoded == encoded.lower()
        int(encoded, 16)
        r, s = _numbers(event.signature)
        assert 1 <= r < ORDER and 1 <= s <= ORDER // 2
    # OpenSSL draws a fresh nonce for each signature: nothing here depends on the bytes
    # repeating, and two signatures of one hash both verify.
    first = sign_event_hash_ecdsa_p384(events[0].event_hash, key)
    second = sign_event_hash_ecdsa_p384(events[0].event_hash, key)
    public = ecdsa_p384_public_key(key)
    for signature in (first, second):
        assert verify_signature_ecdsa_p384(events[0].model_copy(update={"signature": signature}), public)


@pytest.mark.parametrize("verifier", sorted(VERIFIERS))
def test_a_signed_ledger_verifies_and_a_changed_record_does_not(tmp_path, key, public, monkeypatch, verifier):
    path = tmp_path / "audit.jsonl"
    _write(path, key)
    assert VERIFIERS[verifier](path, public, monkeypatch) == (True, None)
    lines = path.read_text(encoding="utf-8").splitlines()
    lines[1] = lines[1].replace('"amount":2', '"amount":7')
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert VERIFIERS[verifier](path, public, monkeypatch) == (False, 2)


def _bad_signatures(good):
    r, s = _numbers(good)
    encoded = good[len(PREFIX):]
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

    return {
        "high_s_twin": _encode(r, ORDER - s),
        "uppercase_hex": PREFIX + encoded.upper(),
        "uppercase_prefix": "ECDSA-P384-SHA384:" + encoded,
        "one_digit_short": good[:-1],
        "one_digit_long": good + "0",
        "odd_length": good[:-3],
        "der_encoding": PREFIX + encode_dss_signature(r, s).hex(),
        "r_zero": _encode(0, s),
        "s_zero": _encode(r, 0),
        "r_is_the_order": _encode(ORDER, s),
        "r_plus_order_wraps": PREFIX + "f" * 96 + encoded[96:],
        "s_just_over_half": _encode(r, ORDER // 2 + 1),
        "r_changed": _encode(r ^ 1, s),
        "s_changed": _encode(r, s ^ 1),
        "r_and_s_swapped": _encode(s, r) if 1 <= r <= ORDER // 2 else _encode(r ^ 2, s),
        "no_prefix": encoded,
        "ed25519_prefix": "ed25519:" + encoded[:128],
        "hmac_shaped": encoded[:64],
        "space_before": " " + good,
        "newline_after": good + "\n",
        "empty": "",
        "missing": None,
    }


@pytest.mark.parametrize("verifier", sorted(VERIFIERS))
def test_only_the_canonical_string_verifies(tmp_path, key, public, monkeypatch, verifier):
    """The high-s twin satisfies the ECDSA equation; it and every other respelling is refused,
    by each verifier, at the record that carries it."""
    path = tmp_path / "audit.jsonl"
    _write(path, key)
    good = json.loads(path.read_text(encoding="utf-8").splitlines()[1])["signature"]
    for name, bad in _bad_signatures(good).items():
        _set_signature(path, 2, bad)
        assert VERIFIERS[verifier](path, public, monkeypatch) == (False, 2), name
        _set_signature(path, 2, good)
    assert VERIFIERS[verifier](path, public, monkeypatch) == (True, None)


def test_the_high_s_twin_is_refused_for_its_form_and_not_for_its_arithmetic(tmp_path, key, public):
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
    from argus_ledger.hasher import _signed_message

    event = _write(tmp_path / "audit.jsonl", key, n=1)[0]
    r, s = _numbers(event.signature)
    twin = event.model_copy(update={"signature": _encode(r, ORDER - s)})
    openssl_key = serialization.load_pem_public_key(ecdsa_p384_public_key_pem(public))
    message = _signed_message(event.event_hash, event.hash_version)
    # OpenSSL accepts the twin; the scheme's rule is what turns it away.
    openssl_key.verify(encode_dss_signature(r, ORDER - s), message, ec.ECDSA(hashes.SHA384()))
    assert verify_signature_ecdsa_p384(event, public)
    assert not verify_signature_ecdsa_p384(twin, public)
    assert not verify_signature(twin, public, scheme=ECDSA_P384_SCHEME)


def test_rfc6979_vector(tmp_path):
    key = _private_pem(scalar=RFC_SCALAR)
    assert ecdsa_p384_public_key(key) == RFC_PUBLIC
    assert RFC_S > ORDER // 2
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

    openssl_key = serialization.load_pem_public_key(ecdsa_p384_public_key_pem(RFC_PUBLIC))
    openssl_key.verify(encode_dss_signature(RFC_R, RFC_S), b"sample", ec.ECDSA(hashes.SHA384()))
    assert fips.ecdsa_p384_available() is True


# --- keys ------------------------------------------------------------------------------------


def test_public_key_forms_agree(key, public):
    pem = _public_pem_of(key)
    assert len(public) == 97 and public[0] == 4
    assert ecdsa_p384_public_key_bytes(pem) == public
    assert ecdsa_p384_public_key_bytes(public) == public
    assert ecdsa_p384_public_key_bytes(bytearray(public)) == public
    assert ecdsa_p384_public_key_pem(public) == pem
    assert ecdsa_p384_public_key_pem(pem) == pem
    assert ecdsa_p384_public_key_bytes(b"\r\n  " + pem.replace(b"\n", b"\r\n") + b"  \n") == public
    assert public == _point_of(key)


def _not_p384_public_keys(key, public):
    from cryptography.hazmat.primitives.asymmetric import ec

    p256 = _private_pem(ec.SECP256R1())
    p521 = _private_pem(ec.SECP521R1())
    off_curve = bytearray(public)
    off_curve[-1] ^= 1
    pem = _public_pem_of(key)
    body = pem.split(b"\n")
    out = {
        "p256_pem": _public_pem_of(p256),
        "p521_pem": _public_pem_of(p521),
        "p256_point": _point_of(p256),
        "p521_point": _point_of(p521),
        "compressed_point": _point_of(key, compressed=True),
        "truncated_point": public[:-1],
        "long_point": public + b"\x00",
        "point_at_infinity": b"\x00",
        "zero_point": b"\x04" + bytes(96),
        "hybrid_prefix": b"\x06" + public[1:],
        "off_curve": bytes(off_curve),
        "private_key_pem": key,
        "two_pem_blocks": pem + pem,
        "pem_with_trailing_text": pem + b"extra\n",
        "pem_with_leading_text": b"extra\n" + pem,
        "pem_wrong_label": pem.replace(b"PUBLIC KEY", b"EC PUBLIC KEY"),
        "pem_bad_base64": b"\n".join([body[0], b"!" + body[1][1:], *body[2:]]),
        "pem_missing_end": b"\n".join(body[:-2]) + b"\n",
        "empty": b"",
        "ed25519_sized": bytes(32),
        "hex_text": public.hex().encode(),
    }
    return out


def test_keys_that_are_not_p384_public_keys_are_refused(tmp_path, key, public):
    path = tmp_path / "audit.jsonl"
    event = _write(path, key, n=1)[0]
    for name, bad in _not_p384_public_keys(key, public).items():
        with pytest.raises(ValueError):
            ecdsa_p384_public_key_bytes(bad)
        with pytest.raises(ValueError):
            _reader(path, bad)
        assert not verify_signature_ecdsa_p384(event, bad), name
    with pytest.raises(TypeError):
        ecdsa_p384_public_key_bytes(public.hex())
    with pytest.raises(TypeError):
        _reader(path, public.hex())


def test_keys_that_are_not_p384_private_keys_are_refused(tmp_path, key, public):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    path = str(tmp_path / "audit.jsonl")
    loaded = serialization.load_pem_private_key(key, password=None)
    encrypted = loaded.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(b"not used for anything"),
    )
    bad = {
        "public_key_pem": _public_pem_of(key),
        "public_point": public,
        "p256_key": _private_pem(ec.SECP256R1()),
        "p521_key": _private_pem(ec.SECP521R1()),
        "encrypted_pkcs8": encrypted,
        "raw_scalar": loaded.private_numbers().private_value.to_bytes(48, "big"),
        "der_pkcs8": loaded.private_bytes(
            serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        ),
        "hmac_secret": b"k" * 32,
        "truncated_pem": key[: len(key) // 2],
        "two_pem_blocks": key + b"\n" + _public_pem_of(key),
        "pem_with_trailing_text": key + b"extra\n",
        "pem_with_leading_text": b"extra\n" + key,
    }
    for name, value in bad.items():
        with pytest.raises(ValueError):
            AppendOnlyLedger(path, signing_key=value, signature_scheme=ECDSA_P384_SCHEME)
        with pytest.raises(ValueError):
            sign_event_hash_ecdsa_p384("0" * 64, value)
        with pytest.raises(ValueError):
            ecdsa_p384_public_key(value)
        assert not os.path.exists(path), name
    with pytest.raises(TypeError):
        AppendOnlyLedger(path, signing_key=key.decode(), signature_scheme=ECDSA_P384_SCHEME)


def test_a_pem_private_key_without_scheme_is_not_taken_as_hmac_secret(tmp_path, key):
    """Forgetting signature_scheme='ecdsa-p384-sha384' with a PEM private key must fail closed
    instead of silently opening an HMAC ledger keyed with the PEM bytes."""
    path = str(tmp_path / "audit.jsonl")
    with pytest.raises(ValueError, match="ecdsa-p384-sha384"):
        AppendOnlyLedger(path, signing_key=key)
    with pytest.raises(ValueError, match="ecdsa-p384-sha384"):
        AppendOnlyLedger(path, signing_key=key, signature_scheme="hmac")
    assert not os.path.exists(path)



@pytest.mark.parametrize("fmt", ["rsa_traditional", "openssh", "dsa_traditional_label"])
def test_any_pem_private_key_label_is_not_taken_as_hmac_secret(tmp_path, fmt):
    """The guard above named three labels; an RSA or OpenSSH private key file still opened an
    HMAC ledger keyed with its bytes. Any PEM private key block is refused (audit 2026-12-07)."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    if fmt == "dsa_traditional_label":
        pem = b"-----BEGIN DSA " + b"PRIVATE KEY-----\nAAAA\n-----END DSA " + b"PRIVATE KEY-----\n"
    else:
        rk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        form = serialization.PrivateFormat.OpenSSH if fmt == "openssh" else serialization.PrivateFormat.TraditionalOpenSSL
        pem = rk.private_bytes(serialization.Encoding.PEM, form, serialization.NoEncryption())
    path = str(tmp_path / "audit.jsonl")
    with pytest.raises(ValueError, match="PEM private key"):
        AppendOnlyLedger(path, signing_key=pem)
    with pytest.raises(ValueError, match="PEM private key"):
        AppendOnlyLedger(path, signing_key=b"\r\n " + pem, signature_scheme="hmac")
    assert not os.path.exists(path)


def test_an_hmac_secret_that_merely_mentions_pem_is_still_accepted(tmp_path):
    path = str(tmp_path / "audit.jsonl")
    AppendOnlyLedger(path, signing_key=b"my secret is not -----BEGIN anything----- at all")


def test_a_public_key_is_never_taken_as_a_secret(tmp_path, key):
    """Without the scheme named, signing_key is an HMAC secret. A PEM public key there would
    make a ledger anyone could sign."""
    path = str(tmp_path / "audit.jsonl")
    public_pem = _public_pem_of(key)
    with pytest.raises(ValueError, match="not a secret"):
        AppendOnlyLedger(path, signing_key=public_pem)
    with pytest.raises(ValueError, match="not a secret"):
        AppendOnlyLedger(path, signing_key=b"\n " + public_pem, signature_scheme="hmac")
    with pytest.raises(ValueError):
        AppendOnlyLedger(path, signing_key=public_pem, use_ed25519=True)
    assert not os.path.exists(path)


def test_constructor_arguments_that_contradict_each_other_are_refused(tmp_path, key, public):
    path = str(tmp_path / "audit.jsonl")
    with pytest.raises(ValueError, match="unknown signature_scheme"):
        AppendOnlyLedger(path, signing_key=key, signature_scheme="ecdsa-p256-sha256")
    with pytest.raises(ValueError, match="unknown signature_scheme"):
        AppendOnlyLedger(path, signing_key=key, signature_scheme="ECDSA-P384-SHA384")
    with pytest.raises(ValueError, match="contradicts"):
        AppendOnlyLedger(path, signing_key=key, use_ed25519=True, signature_scheme=ECDSA_P384_SCHEME)
    with pytest.raises(ValueError, match="needs a signing_key or a verify_key"):
        AppendOnlyLedger(path, signature_scheme=ECDSA_P384_SCHEME)
    with pytest.raises(ValueError, match="not both"):
        AppendOnlyLedger(path, signing_key=key, verify_key=public, signature_scheme=ECDSA_P384_SCHEME)
    with pytest.raises(ValueError, match="no verify_key"):
        AppendOnlyLedger(path, verify_key=public, signature_scheme="hmac")
    # A P-384 public key without the scheme named is not silently taken for an Ed25519 key.
    with pytest.raises(ValueError, match="ecdsa-p384-sha384"):
        AppendOnlyLedger(path, verify_key=public)
    assert not os.path.exists(path)


def test_a_ledger_opened_with_the_public_key_checks_and_cannot_append(tmp_path, key, public):
    path = tmp_path / "audit.jsonl"
    _write(path, key)
    for form in (public, _public_pem_of(key)):
        reader = _reader(path, form, require_signature=True)
        assert reader.verify_chain().valid
        with pytest.raises(PermissionError):
            reader.append("payment.sent", "agent_1", {"amount": 9})
    assert len(path.read_text(encoding="utf-8").splitlines()) == 3


def test_the_writer_reopens_and_extends_its_own_ledger(tmp_path, key, public):
    path = tmp_path / "audit.jsonl"
    _write(path, key, n=2)
    _write(path, key, n=2)
    report = _reader(path, public).verify_chain()
    assert report.valid and report.total_events == 4
    writer = AppendOnlyLedger(str(path), signing_key=key, signature_scheme=ECDSA_P384_SCHEME)
    assert writer.verify_chain().valid


# --- scheme confusion ------------------------------------------------------------------------


@pytest.mark.parametrize("verifier", sorted(VERIFIERS))
def test_another_key_does_not_verify(tmp_path, key, monkeypatch, verifier):
    path = tmp_path / "audit.jsonl"
    _write(path, key)
    other = ecdsa_p384_public_key(_private_pem())
    assert VERIFIERS[verifier](path, other, monkeypatch) == (False, 1)


def test_an_unsigned_record_fails_a_keyed_check(tmp_path, key, public, monkeypatch):
    path = tmp_path / "audit.jsonl"
    AppendOnlyLedger(str(path)).append("payment.sent", "agent_1", {"amount": 1})
    assert _verify_python(path, public, monkeypatch) == (False, 1)
    if _native.available() and _native.supports_scheme(ECDSA_P384_SCHEME):
        assert _verify_native(path, public, monkeypatch) == (False, 1)


def test_a_ledger_in_one_scheme_fails_a_check_in_another(tmp_path, key, public, monkeypatch):
    monkeypatch.setenv(PURE, "1")
    hmac_key = b"k" * 32
    ecdsa_path, hmac_path = tmp_path / "ecdsa.jsonl", tmp_path / "hmac.jsonl"
    _write(ecdsa_path, key)
    AppendOnlyLedger(str(hmac_path), signing_key=hmac_key).append("payment.sent", "agent_1", {"amount": 1})

    report = AppendOnlyLedger(str(ecdsa_path), signing_key=hmac_key).verify_chain()
    assert not report.valid and report.first_broken_sequence == 1
    assert "ECDSA P-384 signature at sequence 1" in report.error_detail and "HMAC" in report.error_detail
    assert _verify_python(hmac_path, public, monkeypatch) == (False, 1)

    # The public key used as an HMAC secret, in either of its forms, forges nothing.
    event = json.loads(ecdsa_path.read_text(encoding="utf-8").splitlines()[0])
    from argus_ledger import sign_event_hash

    for secret in (public, ecdsa_p384_public_key_pem(public)):
        _set_signature(ecdsa_path, 1, sign_event_hash(event["event_hash"], secret))
        assert _verify_python(ecdsa_path, public, monkeypatch) == (False, 1)


@pytest.mark.skipif(not fips.ed25519_available(), reason="the active OpenSSL provider does not offer Ed25519")
def test_ed25519_and_ecdsa_ledgers_do_not_verify_under_each_other(tmp_path, key, public, monkeypatch):
    seed = bytes(range(32))
    ed_path, ecdsa_path = tmp_path / "ed.jsonl", tmp_path / "ecdsa.jsonl"
    AppendOnlyLedger(str(ed_path), signing_key=seed, use_ed25519=True).append("payment.sent", "agent_1", {"amount": 1})
    _write(ecdsa_path, key)
    for name in ("python", "native"):
        if name == "native" and not (_native.available() and _native.supports_scheme(ECDSA_P384_SCHEME)):
            continue
        assert VERIFIERS[name](ed_path, public, monkeypatch) == (False, 1), name
        if name == "python":
            monkeypatch.setenv(PURE, "1")
        else:
            monkeypatch.delenv(PURE, raising=False)
        report = AppendOnlyLedger(str(ecdsa_path), verify_key=ed25519_public_key(seed)).verify_chain()
        assert report.verifier == name
        assert (report.valid, report.first_broken_sequence) == (False, 1), name
    monkeypatch.setenv(PURE, "1")
    report = AppendOnlyLedger(str(ecdsa_path), verify_key=ed25519_public_key(seed)).verify_chain()
    assert "ECDSA P-384 signature at sequence 1" in report.error_detail
    report = _reader(ed_path, public).verify_chain()
    assert "Ed25519 signature at sequence 1" in report.error_detail


# --- the schemes that existed before -----------------------------------------------------------


def test_naming_an_older_scheme_is_the_same_as_implying_it(tmp_path):
    hmac_key = b"k" * 32
    implied, named = tmp_path / "implied.jsonl", tmp_path / "named.jsonl"
    AppendOnlyLedger(str(implied), signing_key=hmac_key).append("tool.exec", "worker", {"n": 1})
    AppendOnlyLedger(str(named), signing_key=hmac_key, signature_scheme="hmac").append("tool.exec", "worker", {"n": 1})
    for path in (implied, named):
        signature = json.loads(path.read_text(encoding="utf-8"))["signature"]
        assert len(signature) == 64 and ":" not in signature
        assert AppendOnlyLedger(str(path), signing_key=hmac_key).verify_chain().valid
        assert AppendOnlyLedger(str(path), signing_key=hmac_key, signature_scheme="hmac").verify_chain().valid


@pytest.mark.skipif(not fips.ed25519_available(), reason="the active OpenSSL provider does not offer Ed25519")
def test_naming_ed25519_is_the_same_as_use_ed25519(tmp_path):
    seed = bytes(range(32))
    public = ed25519_public_key(seed)
    implied, named = tmp_path / "implied.jsonl", tmp_path / "named.jsonl"
    AppendOnlyLedger(str(implied), signing_key=seed, use_ed25519=True).append("tool.exec", "worker", {"n": 1})
    AppendOnlyLedger(str(named), signing_key=seed, signature_scheme="ed25519").append("tool.exec", "worker", {"n": 1})
    for path in (implied, named):
        assert json.loads(path.read_text(encoding="utf-8"))["signature"].startswith("ed25519:")
        assert AppendOnlyLedger(str(path), verify_key=public).verify_chain().valid
        assert AppendOnlyLedger(str(path), verify_key=public, signature_scheme="ed25519").verify_chain().valid
        assert AppendOnlyLedger(str(path), signing_key=seed, use_ed25519=True).verify_chain().valid


# --- the FIPS requirement ----------------------------------------------------------------------


def _fips_process():
    from unittest import mock

    return mock.patch.multiple(fips, _hashlib_fips_mode=lambda: 1, _cryptography_fips=lambda: True)


def test_require_fips_passes_where_the_provider_offers_the_scheme(tmp_path, key, public):
    from unittest import mock

    path = tmp_path / "audit.jsonl"
    with _fips_process(), mock.patch.object(fips, "native_allowed", return_value=False):
        ledger = AppendOnlyLedger(
            str(path), signing_key=key, signature_scheme=ECDSA_P384_SCHEME, require_fips=True
        )
        ledger.append("tool.exec", "worker", {"n": 1})
        report = _reader(path, public, require_fips=True).verify_chain()
    assert report.valid and report.verifier == "python"


def test_require_fips_refuses_where_the_provider_does_not_offer_the_scheme(tmp_path, key, public):
    from unittest import mock

    path = str(tmp_path / "audit.jsonl")
    with _fips_process(), mock.patch.object(fips, "ecdsa_p384_available", return_value=False):
        assert len(fips.failures(ecdsa_p384=True)) == 1 and fips.failures() == []
        with pytest.raises(FipsRequiredError, match="ECDSA over P-384"):
            AppendOnlyLedger(path, signing_key=key, signature_scheme=ECDSA_P384_SCHEME, require_fips=True)
        with pytest.raises(FipsRequiredError):
            AppendOnlyLedger(path, verify_key=public, signature_scheme=ECDSA_P384_SCHEME, require_fips=True)
    assert not os.path.exists(path)


def test_require_fips_refuses_on_a_machine_that_is_not_in_fips_mode(tmp_path, key):
    if fips.status()["hashlib_fips_mode"] == 1:
        pytest.skip("this machine is in FIPS mode")
    with pytest.raises(FipsRequiredError):
        AppendOnlyLedger(
            str(tmp_path / "audit.jsonl"), signing_key=key, signature_scheme=ECDSA_P384_SCHEME, require_fips=True
        )


# --- Python and Rust agree -------------------------------------------------------------------


def test_each_implementation_accepts_what_the_other_signs(tmp_path, key, public, monkeypatch):
    _need_native()
    assert _native.ecdsa_p384_public_key(key) == public
    assert _native.ecdsa_p384_public_key_from_pem(_public_pem_of(key)) == public
    assert _native.crypto_backend()["ecdsa_p384_available"] is True

    path = tmp_path / "audit.jsonl"
    events = _write(path, key, n=6)
    # Records 2, 4 and 6 get a signature made by the Rust crate over the same hash.
    for event in events[1::2]:
        rust = _native.sign_event_hash_ecdsa_p384(event.event_hash, key)
        assert rust.startswith(PREFIX) and len(rust) == len(PREFIX) + 192
        r, s = _numbers(rust)
        assert 1 <= r < ORDER and 1 <= s <= ORDER // 2
        assert verify_signature_ecdsa_p384(event.model_copy(update={"signature": rust}), public)
        _set_signature(path, event.sequence, rust)
    for name in sorted(VERIFIERS):
        assert VERIFIERS[name](path, public, monkeypatch) == (True, None), name


def test_the_rust_parser_refuses_the_keys_python_refuses(key, public):
    _need_native()
    for name, bad in _not_p384_public_keys(key, public).items():
        if not bad.lstrip(b" \t\r\n").startswith(b"-----BEGIN"):
            continue
        with pytest.raises(ValueError):
            _native.ecdsa_p384_public_key_from_pem(bad)
    for bad in (_public_pem_of(key), b"k" * 32, key[: len(key) // 2]):
        with pytest.raises(ValueError):
            _native.ecdsa_p384_public_key(bad)
    with pytest.raises(ValueError):
        _native.verify_lines([], verifying_key=public[:-1], scheme=ECDSA_P384_SCHEME)
    with pytest.raises(ValueError):
        _native.verify_lines([], verifying_key=public, scheme="ecdsa-p256-sha256")
    with pytest.raises(ValueError):
        # A P-384 point is not an Ed25519 key: the scheme is named, never guessed from the key.
        _native.verify_lines([], verifying_key=public)


def test_format_1_records_get_one_verdict(tmp_path, key, public, monkeypatch):
    """No release wrote format-1 records with this scheme. The verifiers still have to agree on
    one if it is ever met: the format-1 message is the bare event hash, for every scheme."""
    _need_native()
    from argus_ledger import GENESIS_PREV_HASH, compute_event_hash

    lines, prev = [], GENESIS_PREV_HASH
    for sequence in (1, 2):
        fields = dict(
            sequence=sequence,
            event_id=f"ev_{sequence}",
            timestamp=f"2026-10-14T00:00:0{sequence}+00:00",
            event_type="tool.call",
            actor="agent_1",
            prev_hash=prev,
        )
        payload = {"n": sequence}
        event_hash = compute_event_hash(payload=payload, hash_version=1, **fields)
        signature = sign_event_hash_ecdsa_p384(event_hash, key, hash_version=1)
        lines.append(json.dumps(dict(fields, payload=payload, event_hash=event_hash, signature=signature),
                                separators=(",", ":")))
        prev = event_hash
    path = tmp_path / "audit.jsonl"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert _verify_python(path, public, monkeypatch) == (True, None)
    assert _verify_native(path, public, monkeypatch) == (True, None)
    # Relabelling the records as format 2 changes the signed message, and the hash.
    assert _verify_python(path, ecdsa_p384_public_key(_private_pem()), monkeypatch) == (False, 1)


def test_an_extension_from_before_the_scheme_is_not_asked_to_check_it(tmp_path, key, public, monkeypatch):
    from unittest import mock

    path = tmp_path / "audit.jsonl"
    _write(path, key)
    monkeypatch.delenv(PURE, raising=False)
    with mock.patch.object(_native, "supports_scheme", return_value=False):
        report = _reader(path, public).verify_chain()
    assert report.valid and report.verifier == "python"


# --- checked-in vectors ------------------------------------------------------------------------

VECTORS = REPO / "tests/vectors/ecdsa_p384_sha384"


def _vectors(tmp_path):
    """The checked-in ledger, copied so that nothing here writes into the repository."""
    spec = json.loads((VECTORS / "vectors.json").read_text(encoding="utf-8"))
    path = tmp_path / "audit.jsonl"
    shutil.copyfile(VECTORS / spec["ledger"], path)
    public = ecdsa_p384_public_key_bytes((VECTORS / spec["public_key_pem"]).read_bytes())
    return spec, path, public


def test_the_vector_key_is_the_rfc6979_key(tmp_path):
    spec, _, public = _vectors(tmp_path)
    assert spec["scheme"] == ECDSA_P384_SCHEME
    assert public == RFC_PUBLIC == bytes.fromhex(spec["public_key_sec1_hex"])
    # Two records each from the Python package, the default Rust build and the `fips` Rust build.
    signers = [spec["signed_by"][str(n)].split(" (")[0] for n in range(1, 7)]
    assert signers == ["python", "python", "rust default build", "rust default build",
                       "rust fips build", "rust fips build"]


@pytest.mark.parametrize("verifier", sorted(VERIFIERS))
def test_the_vector_ledger_verifies(tmp_path, monkeypatch, verifier):
    """Signatures made by the Python package, by the default Rust build and by the `fips` Rust
    build, checked in so that every build and every verifier meets all three."""
    spec, path, public = _vectors(tmp_path)
    assert VERIFIERS[verifier](path, public, monkeypatch) == (True, None)
    report = _reader(path, public).verify_chain()
    assert report.total_events == 6


@pytest.mark.parametrize("verifier", sorted(VERIFIERS))
def test_the_vector_rejections_are_rejected(tmp_path, monkeypatch, verifier):
    spec, path, public = _vectors(tmp_path)
    rejected = spec["rejected_signatures_for_record_1"]
    assert len(rejected) >= 18
    good = json.loads(path.read_text(encoding="utf-8").splitlines()[0])["signature"]
    for name, bad in rejected.items():
        _set_signature(path, 1, bad)
        assert VERIFIERS[verifier](path, public, monkeypatch) == (False, 1), name
        _set_signature(path, 1, good)
    assert VERIFIERS[verifier](path, public, monkeypatch) == (True, None)


# --- argus-verify ------------------------------------------------------------------------------


def _run_cli(*args):
    run = subprocess.run([_cli(), "--json", *map(str, args)], capture_output=True, text=True)
    return run.returncode, json.loads(run.stdout), run.stderr


def test_cli_reads_the_scheme_from_the_key_file_or_from_the_flag(tmp_path, key, public, monkeypatch):
    path = tmp_path / "audit.jsonl"
    _write(path, key)
    assert _verify_cli(path, public, monkeypatch) == (True, None)
    assert _verify_cli(path, public, monkeypatch, "--signature-scheme", ECDSA_P384_SCHEME) == (True, None)
    pem = tmp_path / "verify.pem"

    code, out, _ = _run_cli("--verifying-key", pem, "--signature-scheme", "ed25519", path)
    assert code == 2 and out["valid"] is False

    raw = tmp_path / "raw.key"
    raw.write_bytes(bytes(range(32)))
    code, out, _ = _run_cli("--verifying-key", raw, "--signature-scheme", ECDSA_P384_SCHEME, path)
    assert code == 2 and out["valid"] is False

    point = tmp_path / "point.key"
    point.write_bytes(public)
    code, out, _ = _run_cli("--verifying-key", point, path)
    assert code == 2 and out["valid"] is False

    code, out, _ = _run_cli("--signature-scheme", ECDSA_P384_SCHEME, path)
    assert code == 2 and out["valid"] is False

    run = subprocess.run(
        [_cli(), "--json", "--verifying-key", str(pem), "--signature-scheme", "ecdsa-p256-sha256", str(path)],
        capture_output=True, text=True,
    )
    assert run.returncode == 2


def test_cli_refuses_key_files_that_are_not_p384_public_keys(tmp_path, key, public):
    path = tmp_path / "audit.jsonl"
    _write(path, key)
    for name, bad in _not_p384_public_keys(key, public).items():
        if not bad.lstrip(b" \t\r\n").startswith(b"-----BEGIN"):
            continue
        key_path = tmp_path / f"{name}.pem"
        key_path.write_bytes(bad)
        code, out, stderr = _run_cli("--verifying-key", key_path, path)
        assert code == 2 and out["valid"] is False, name


def test_cli_reports_the_scheme_in_its_backend_report():
    run = subprocess.run([_cli(), "--crypto-info"], capture_output=True, text=True)
    assert run.returncode == 0
    assert json.loads(run.stdout)["ecdsa_p384_available"] is True
