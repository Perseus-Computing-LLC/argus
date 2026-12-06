# `ecdsa-p384-sha384` vectors

- `ledger.jsonl`: six format-2 records signed with the P-384 key of RFC 6979 appendix A.2.6
  (a published test key). Records 1-2 were signed by the Python package, 3-4 by the default
  build of the Rust crate (`p384`), 5-6 by its `fips` build (OpenSSL). `vectors.json` names
  the signer of each.
- `public_key.pem`: the verifying key, as a PEM SubjectPublicKeyInfo.
- `vectors.json`: the public point, and signatures for record 1 that must not verify: the
  high-s twin, other spellings of the same numbers, out-of-range numbers, changed bits, and
  signatures shaped like the other schemes.

`tests/test_ecdsa_p384.py` checks them with the Python loop, the native extension and
`argus-verify`; `tests/ecdsa_p384_vectors.rs` checks them with the crate, in the default build
and with `--features fips`. `make_vectors.py` regenerates them; a regenerated ledger has new
signatures, because OpenSSL draws a fresh nonce for each one.
