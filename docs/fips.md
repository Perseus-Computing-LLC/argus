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
| Same: ECDSA P-384 with SHA-384, sign and verify | RustCrypto `p384` | `EVP_DigestSign` / `EVP_DigestVerify` in the system `libcrypto.so.3` |
| Same: ledger identity bytes | `getrandom` | `RAND_bytes` |
| Python library: SHA-256, HMAC-SHA256 | `hashlib`, `hmac` (the OpenSSL Python links) | unchanged; the check confirms that OpenSSL is in FIPS mode |
| Python library: Ed25519, ECDSA P-384 | `cryptography` | unchanged; the check confirms its backend is in FIPS mode |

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
OpenSSL's default properties require FIPS (`fips_enabled`), the name of the provider that answers
for SHA-256 (`sha256_provider`), whether Ed25519 can be used in this process under those
properties (`ed25519_available`; the lookup is for the process, not for one named provider), the
same for ECDSA P-384 with SHA-384 (`ecdsa_p384_available`), and
`fips_provider_active`, which is true only when the build is `fips`, the properties require FIPS
and the SHA-256 provider is the one named `fips`.

## Requiring it

| Where | How |
| --- | --- |
| `argus-verify` | `--require-fips`, or `ARGUS_REQUIRE_FIPS=1` |
| Python | `AppendOnlyLedger(..., require_fips=True)`, or `ARGUS_REQUIRE_FIPS=1` |

`argus-verify --require-fips` exits 2 without reading the ledger unless the binary was built with
`fips`, OpenSSL's default properties require FIPS, and the provider named `fips` answers for
SHA-256. With `--crypto-info` as well, the report is printed and the exit code is still 2.

`AppendOnlyLedger(..., require_fips=True)` raises `argus_ledger.fips.FipsRequiredError`, before
it creates or reads anything, unless:

- `_hashlib.get_fips_mode()` is 1;
- `hashlib.sha256` is OpenSSL's and gives the published digest for a known input (the mode is a
  property query, and it can be set while no loaded provider satisfies it; every digest then
  fails);
- when the `cryptography` package is installed, its OpenSSL backend reports FIPS mode. A
  `cryptography` wheel from PyPI carries its own OpenSSL with no FIPS provider and fails this
  check; build the package against the system OpenSSL.

Python has no way to ask OpenSSL which provider answered, so the Python check does not see the
provider's name. The extension built with `fips` reports it (`argus_ledger.fips.status()["native"]`),
and a ledger opened this way verifies through `argus_ledger_native` only when the extension reports
the provider named `fips` answering; it verifies in Python otherwise.

The requirement is checked where a ledger is opened. The functions the package exports for
hashing, signing and verifying on their own (`argus_ledger.hasher`, `argus_ledger_native.verify_lines`,
`proofweave`) do not read `ARGUS_REQUIRE_FIPS`. `argus-hook` and `argus-mcp` open a ledger, so the
variable applies to them. `argus-hook` treats the refusal like any other failure to record: it
prints one line to stderr and lets the tool call go on unrecorded, unless it runs with
`--fail-closed`, which blocks the call when the event is a `PreToolUse` (the one event a hook can
block).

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
- Without `require_fips`, a ledger opened with an Ed25519 signing key fails with that
  `ValueError`. A ledger opened only to verify (`verify_key`) reports each signature as invalid
  when it verifies in Python. With the default build of the extension it is verified by
  `ed25519-dalek`, as on any other host: the default build does not call OpenSSL.
- HMAC-SHA256 signatures and unsigned hash chains are unaffected.

Where the provider does offer Ed25519, a `fips` build applies the same strict rule as the default
build: small-order public keys and small-order `R` points are rejected before OpenSSL is asked.

## ECDSA P-384 with SHA-384

The scheme `ecdsa-p384-sha384` is the asymmetric signature for a host whose provider leaves
Ed25519 out. The RHEL 9 provider named above offers ECDSA with P-384 and SHA-384.

- A signature is `ecdsa-p384-sha384:` followed by 192 lowercase hex digits: `r` then `s`, 48
  bytes each (IEEE P1363), with `1 <= r < n` and `1 <= s <= n // 2`. The signer lowers `s` before
  writing; a verifier refuses the upper twin and every other spelling (uppercase, DER, a
  different length), so a signed record has one valid form. The record format is unchanged
  (`hash_version` 2), and the signed bytes are the same as for the other schemes.
- Keys at a file or command line: an unencrypted PEM PKCS#8 private key and a PEM
  SubjectPublicKeyInfo public key, as `openssl genpkey` and `openssl pkey -pubout` write them.
  In memory a public key may also be the 97-byte uncompressed point. Another curve, a compressed
  point, a point off the curve and a private key where a public key belongs are refused.
- Python: `AppendOnlyLedger(path, signing_key=private_pem, signature_scheme="ecdsa-p384-sha384")`
  to write, `AppendOnlyLedger(path, verify_key=public_pem, signature_scheme="ecdsa-p384-sha384")`
  to check. With `require_fips=True` both open where the provider offers the scheme
  (`argus_ledger.fips.ecdsa_p384_available()`) and raise `FipsRequiredError` where it does not.
- `argus-verify --verifying-key public.pem ledger.jsonl` reads the scheme from the PEM file;
  `--signature-scheme ecdsa-p384-sha384` names it outright. A raw 32-byte or 64-hex key file is
  an Ed25519 key, as before. A key file in one scheme's form with the other scheme named is a
  usage error (exit 2).
- OpenSSL draws a fresh nonce for each signature, so two signatures of one event differ and
  both verify. The default Rust build derives its nonce from the key and the message (RFC 6979).
  Nothing depends on which: the tests check that each implementation accepts what the others
  sign, not that the bytes repeat.
- An existing ledger keeps its scheme. A ledger signed with Ed25519 is still checked with its
  Ed25519 key on a host that offers Ed25519; a writer that moves to a host without it starts
  signing with a P-384 key in a new ledger file, and the old file stays verifiable where
  Ed25519 is available.

## What this does not cover

- The Rust API keeps the `ed25519_dalek` key types. Building a `SigningKey` from its 32-byte seed
  computes the public key in `ed25519-dalek`, in a `fips` build as well. Signing and verification
  go to OpenSSL.
- Python code outside the ledger's hashing and signing still draws random bytes from the
  operating system (`secrets`, `os.urandom`, `uuid.uuid4`): ledger event ids, the argument-digest
  key `argus-hook` creates, and the token and commitment salts in `proofweave`.
- A passing `--require-fips` says the provider named `fips` answers. A passing Python check says
  OpenSSL's default properties require FIPS and SHA-256 computes under them. Neither says the
  provider's certificate lists the machine's processor and operating system; compare the host
  against the certificate's tested configurations.
- In a `fips` build, hashing in the Rust API panics if no loaded provider offers SHA-256 under
  the default properties (for example `fips=yes` with the FIPS provider not loaded).
  `argus-verify` and the extension check first (`backend::self_check`) and report an error: exit
  2, or `RuntimeError`.
- A build with the `fips` feature on a host that is not in FIPS mode uses OpenSSL's default
  provider. It works, and `--crypto-info` says so.

## Agreement between the two builds

The default build and the `fips` build produce and accept the same bytes. The test suite runs
against both; `src/backend.rs` checks SHA-256 against published vectors and Ed25519 against
RFC 8032, including the small-order cases. For ECDSA P-384, `tests/vectors/ecdsa_p384_sha384`
holds a ledger with records signed by the Python package, by the default build and by the `fips`
build, and signatures that must not verify; `tests/ecdsa_p384_vectors.rs` and
`tests/test_ecdsa_p384.py` check them with each build and each verifier.
