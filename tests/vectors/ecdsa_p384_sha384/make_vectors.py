"""Regenerate the ecdsa-p384-sha384 vectors in this directory.

    python make_vectors.py write <dir>      # with the default build of argus_ledger_native
    python make_vectors.py resign <dir>     # with the `fips` build of argus_ledger_native

``write`` makes a six-record ledger signed by the Python package, then replaces the signatures
of records 3 and 4 with ones made by the extension it finds (the default build: RustCrypto
``p384``). ``resign`` replaces those of records 5 and 6 the same way; run it in an interpreter
whose extension was built with ``--features fips`` (OpenSSL). The signature is not part of the
event hash, so the chain is the same throughout.

The key is the P-384 key of RFC 6979 appendix A.2.6, a published test value. OpenSSL draws a
fresh nonce for every signature, so a regenerated file differs from the checked-in one in its
signatures (and in its event ids and timestamps) and verifies the same.
"""

import json
import sys
from pathlib import Path

from argus_ledger import ECDSA_P384_SCHEME, AppendOnlyLedger, _native, ecdsa_p384_public_key, ecdsa_p384_public_key_pem

SCALAR = 0x6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D896D5724E4C70A825F872C9EA60D2EDF5
ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973
PREFIX = ECDSA_P384_SCHEME + ":"


def private_pem():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    return ec.derive_private_key(SCALAR, ec.SECP384R1()).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )


def resign(directory, sequences, signer):
    path = directory / "ledger.jsonl"
    lines = path.read_text(encoding="utf-8").splitlines()
    key = private_pem()
    for sequence in sequences:
        record = json.loads(lines[sequence - 1])
        stored = '"signature":' + json.dumps(record["signature"])
        assert lines[sequence - 1].count(stored) == 1
        signature = _native.sign_event_hash_ecdsa_p384(record["event_hash"], key)
        lines[sequence - 1] = lines[sequence - 1].replace(stored, '"signature":' + json.dumps(signature))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    vectors = json.loads((directory / "vectors.json").read_text(encoding="utf-8"))
    for sequence in sequences:
        vectors["signed_by"][str(sequence)] = signer
    (directory / "vectors.json").write_text(json.dumps(vectors, indent=2) + "\n", encoding="utf-8")


def encode(r, s):
    return PREFIX + r.to_bytes(48, "big").hex() + s.to_bytes(48, "big").hex()


def write(directory):
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

    path = directory / "ledger.jsonl"
    if path.exists():
        path.unlink()
    key = private_pem()
    ledger = AppendOnlyLedger(str(path), signing_key=key, signature_scheme=ECDSA_P384_SCHEME)
    for n in range(1, 7):
        ledger.append("vector.event", "vector_writer", {"n": n, "note": "ecdsa-p384-sha384 vector"})
    public = ecdsa_p384_public_key(key)
    (directory / "public_key.pem").write_bytes(ecdsa_p384_public_key_pem(public))

    first = json.loads(path.read_text(encoding="utf-8").splitlines()[0])
    good = first["signature"]
    encoded = good[len(PREFIX):]
    r, s = int(encoded[:96], 16), int(encoded[96:], 16)
    rejected = {
        "high_s_twin": encode(r, ORDER - s),
        "uppercase_hex": PREFIX + encoded.upper(),
        "uppercase_prefix": PREFIX.upper() + encoded,
        "one_digit_short": good[:-1],
        "one_digit_long": good + "0",
        "der_encoding": PREFIX + encode_dss_signature(r, s).hex(),
        "r_zero": encode(0, s),
        "s_zero": encode(r, 0),
        "r_is_the_order": encode(ORDER, s),
        "s_just_over_half_the_order": encode(r, ORDER // 2 + 1),
        "r_last_bit_changed": encode(r ^ 1, s),
        "s_last_bit_changed": encode(r, s ^ 1),
        "no_prefix": encoded,
        "ed25519_prefix": "ed25519:" + encoded[:128],
        "hmac_shaped": encoded[:64],
        "space_before": " " + good,
        "newline_after": good + "\n",
        "empty": "",
    }
    vectors = {
        "scheme": ECDSA_P384_SCHEME,
        "key": "RFC 6979 appendix A.2.6 (P-384); a published test key",
        "public_key_sec1_hex": public.hex(),
        "ledger": "ledger.jsonl",
        "public_key_pem": "public_key.pem",
        "signed_by": {str(n): "python (cryptography, OpenSSL)" for n in range(1, 7)},
        "rejected_signatures_for_record_1": rejected,
    }
    (directory / "vectors.json").write_text(json.dumps(vectors, indent=2) + "\n", encoding="utf-8")
    resign(directory, (3, 4), "rust default build (p384, RFC 6979 nonce)")


if __name__ == "__main__":
    command, directory = sys.argv[1], Path(sys.argv[2])
    if command == "write":
        write(directory)
    elif command == "resign":
        report = _native.crypto_backend()
        assert report["backend"] == "openssl", report
        resign(directory, (5, 6), "rust fips build (" + report["openssl_version"] + ")")
    else:
        raise SystemExit(__doc__)
