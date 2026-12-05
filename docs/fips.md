# Running Argus against an OpenSSL FIPS provider

Argus is not a FIPS-validated module and this page does not claim it is. What Argus offers is a
way to have its cryptography done by the OpenSSL library the host provides, and a check that
refuses to run when that library is not answering through its FIPS provider. Whether the result
meets a requirement depends on the host: which provider it runs, whether that provider's
certificate covers the machine, and how the host was put in FIPS mode.

Everything here is opt-in. A default build and a default install behave exactly as before.

## What does the cryptography

| Path | Default | With the opt-in |
| --- | --- | --- |
| Rust crate, `argus-verify`, `argus_ledger_native`: SHA-256 | RustCrypto `sha2` | `EVP_Digest*` in the system `libcrypto.so.3` |
| Same: Ed25519 sign and verify | `ed25519-dalek` | `EVP_DigestSign` / `EVP_DigestVerify` in the system `libcrypto.so.3` |
| Same: ledger identity bytes | `getrandom` | `RAND_bytes` |
| Python library: SHA-256, HMAC-SHA256 | `hashlib`, `hmac` (the OpenSSL Python links) | unchanged; the check confirms that OpenSSL is in FIPS mode |
| Python library: Ed25519 | `cryptography` | unchanged; the check confirms its backend is in FIPS mode |

The opt-in for the Rust paths is the Cargo feature `fips`. It links the system OpenSSL 3
dynamically; the `openssl` crate's `vendored` feature is never used, so no copy of OpenSSL is
compiled in. OpenSSL then routes each call to whichever provider the host has made the default.
Argus does not load or select a provider.

## Building

```sh
# the crate and the verifier (needs OpenSSL 3 headers: openssl-devel / libssl-dev)
cargo build --release --features fips --bin argus-verify

# the Python extension
cd bindings/python && maturin build --release --features fips --compatibility linux
```

`--compatibility linux` matters for the wheel: a `manylinux` build makes maturin copy
`libcrypto.so.3` into the wheel, and a bundled copy is not the host's library.

Check what a build links and what it reports:

```sh
ldd target/release/argus-verify | grep -E 'libcrypto|libssl'
argus-verify --crypto-info
python -c "import argus_ledger_native as n; print(n.crypto_backend())"
```

`--crypto-info` prints the backend (`rustcrypto` or `openssl`), the OpenSSL version, whether
OpenSSL's default properties require FIPS, the name of the provider that answers for SHA-256, and
whether that provider offers Ed25519.

## Requiring it

| Where | How |
| --- | --- |
| `argus-verify` | `--require-fips`, or `ARGUS_REQUIRE_FIPS=1` |
| Python | `AppendOnlyLedger(..., require_fips=True)`, or `ARGUS_REQUIRE_FIPS=1` |

`argus-verify --require-fips` exits 2 without reading the ledger unless the binary was built with
`fips`, OpenSSL's default properties require FIPS, and the provider named `fips` answers for
SHA-256.

`AppendOnlyLedger(..., require_fips=True)` raises `argus_ledger.fips.FipsRequiredError` unless
`_hashlib.get_fips_mode()` is 1 and, when the `cryptography` package is installed, its OpenSSL
backend reports FIPS mode. A `cryptography` wheel from PyPI carries its own OpenSSL with no FIPS
provider and fails this check; build the package against the system OpenSSL. A ledger opened this
way verifies through `argus_ledger_native` only when the extension reports the FIPS provider
answering, and verifies in Python otherwise.

`argus_ledger.fips.status()` reports what the process sees without judging it.

Any value of `ARGUS_REQUIRE_FIPS` other than empty, `0`, `false`, `no` or `off` turns the
requirement on.

## Ed25519

A FIPS provider offers Ed25519 only if its validation includes it. The provider in RHEL 9
(OpenSSL FIPS provider 3.0.7, CMVP certificate 5573) does not. On such a host:

- A `fips` build does not sign or verify with `ed25519-dalek` instead. Signing returns an error
  and the append records nothing; verifying reports that the signature could not be checked, and
  the ledger does not verify.
- `AppendOnlyLedger(..., require_fips=True)` with an Ed25519 key raises `FipsRequiredError` and
  writes nothing. The check is a known answer (the first RFC 8032 test signature), not the kind of
  error: `cryptography` reports a refused Ed25519 key as a `ValueError` about its length.
  `argus_ledger.fips.ed25519_available()` gives the result on its own.
- Without `require_fips`, the same ledger fails with that `ValueError`.
- HMAC-SHA256 signatures and unsigned hash chains are unaffected.

Where the provider does offer Ed25519, a `fips` build applies the same strict rule as the default
build: small-order public keys and small-order `R` points are rejected before OpenSSL is asked.

## What this does not cover

- The Rust API keeps the `ed25519_dalek` key types. Building a `SigningKey` from its 32-byte seed
  computes the public key in `ed25519-dalek`, in a `fips` build as well. Signing and verification
  go to OpenSSL.
- Python code outside the ledger's hashing and signing still draws random bytes from the
  operating system (`secrets`, `os.urandom`): the argument-digest key `argus-hook` creates and the
  commitment salts in `proofweave`.
- A passing check says the calls reach a FIPS provider. It does not say the provider's certificate
  lists the machine's processor and operating system; compare the host against the certificate's
  tested configurations.
- A build with the `fips` feature on a host that is not in FIPS mode uses OpenSSL's default
  provider. It works, and `--crypto-info` says so.

## Agreement between the two builds

The default build and the `fips` build produce and accept the same bytes. The test suite runs
against both; `src/backend.rs` checks SHA-256 against published vectors and Ed25519 against
RFC 8032, including the small-order cases.
