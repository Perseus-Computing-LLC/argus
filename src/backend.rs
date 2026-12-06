//! The primitives the ledger calls: SHA-256, Ed25519 and ECDSA P-384 / SHA-384 over an event
//! hash, and random bytes for a ledger identity.
//!
//! Two implementations sit behind one interface, chosen at compile time:
//!
//! - **Default build:** RustCrypto `sha2`, `ed25519-dalek`, `p384` and the OS random source
//!   (`getrandom`). Nothing outside this crate's Rust dependencies is linked.
//! - **`fips` feature:** every operation is a call into the system OpenSSL 3 `libcrypto` through
//!   its EVP interface, which picks the implementation from whichever provider the host has made
//!   the default. The library is linked dynamically and never vendored, so on a host in FIPS mode
//!   the operations run in that host's OpenSSL FIPS provider. This crate does not load or select
//!   a provider; [`info`] reports which one answered.
//!
//! The two produce the same bytes for the same input (the tests at the end of this file run the
//! same vectors under both), with one exception that is the point of the feature: where the active
//! provider does not offer an algorithm, the `fips` build reports an error instead of computing
//! the result some other way. Ed25519 is the case that matters today. `ed25519-dalek` stays a
//! dependency of the `fips` build only for its key types, which appear in this crate's public
//! API; no signature is made or checked by it there. `p384` is compiled into the `fips` build
//! too (Cargo cannot drop a dependency when a feature is on) and nothing there calls it.
//!
//! ECDSA signatures cross this interface as 96 bytes, `r` then `s` (IEEE P1363), and public keys
//! as the 97-byte uncompressed SEC1 point. The default build signs with the deterministic nonce
//! of RFC 6979; OpenSSL draws a random nonce for each signature. Both verify everywhere, so the
//! tests compare verdicts across builds and never signature bytes. In the `fips` build signing
//! and verifying are `EVP_DigestSign` / `EVP_DigestVerify` with SHA-384, which is the call a
//! provider answers; reading a key and deriving a public point from a private scalar use
//! `libcrypto`'s EC functions. [`crate::ecdsa_p384`] applies the low-`s` rule on top of both.

/// Why a backend operation did not produce a result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendError {
    /// The active OpenSSL provider does not offer the algorithm (for example Ed25519 under a
    /// FIPS provider that does not approve it).
    Unavailable(String),
    /// The backend reported a failure for a reason other than availability.
    Failed(String),
}

impl std::fmt::Display for BackendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unavailable(msg) => write!(f, "unavailable: {msg}"),
            Self::Failed(msg) => write!(f, "failed: {msg}"),
        }
    }
}

impl std::error::Error for BackendError {}

/// Which implementation this build calls, and what it found at run time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CryptoBackendInfo {
    /// `"rustcrypto"` (default build) or `"openssl"` (`fips` feature).
    pub name: &'static str,
    /// Version string of the linked OpenSSL library; `None` in the default build.
    pub openssl_version: Option<String>,
    /// True when OpenSSL's default property query for the default library context has
    /// `fips=yes`, which is what a FIPS-mode host sets. Always false in the default build.
    pub fips_enabled: bool,
    /// Name of the OpenSSL provider that supplies SHA-256 to this process (`"fips"`,
    /// `"default"`, ...); `None` in the default build or when the lookup fails.
    pub sha256_provider: Option<String>,
    /// Whether the active provider offers Ed25519. Always true in the default build.
    pub ed25519_available: bool,
    /// Whether the active provider offers ECDSA over P-384 with SHA-384. Always true in the
    /// default build; in the `fips` build it is the result of checking a known signature.
    pub ecdsa_p384_available: bool,
}

impl CryptoBackendInfo {
    /// True when this is the `fips` build, OpenSSL's default properties require FIPS, and the
    /// provider that answers for SHA-256 is the one named `fips`.
    pub fn fips_provider_active(&self) -> bool {
        self.name == "openssl"
            && self.fips_enabled
            && self.sha256_provider.as_deref() == Some("fips")
    }
}

/// The seven encodings `argus_ledger.hasher` rejects as small-order points (sign bit cleared),
/// so a `fips` build gives the same verdict as the Python verifier, which also checks signatures
/// with OpenSSL. `ed25519-dalek`'s `verify_strict` rejects these itself.
#[cfg(any(feature = "fips", test))]
const SMALL_ORDER_POINTS: [[u8; 32]; 7] = [
    [
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ],
    [
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ],
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x05,
    ],
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0x7a,
    ],
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
];

#[cfg(any(feature = "fips", test))]
fn has_small_order(point: &[u8]) -> bool {
    let Ok(mut cleared) = <[u8; 32]>::try_from(point) else {
        return false;
    };
    cleared[31] &= 0x7f;
    SMALL_ORDER_POINTS.contains(&cleared)
}

#[cfg(not(feature = "fips"))]
mod imp {
    use super::{BackendError, CryptoBackendInfo};
    use sha2::Digest;

    /// Incremental SHA-256 (RustCrypto `sha2`).
    pub struct Sha256(sha2::Sha256);

    impl Sha256 {
        pub fn new() -> Self {
            Self(sha2::Sha256::new())
        }

        pub fn update(&mut self, data: &[u8]) {
            self.0.update(data);
        }

        pub fn finalize(self) -> [u8; 32] {
            self.0.finalize().into()
        }
    }

    pub fn fill_random(buf: &mut [u8]) -> Result<(), BackendError> {
        getrandom::fill(buf).map_err(|e| BackendError::Failed(e.to_string()))
    }

    pub fn ed25519_sign(
        key: &ed25519_dalek::SigningKey,
        message: &[u8],
    ) -> Result<[u8; 64], BackendError> {
        use ed25519_dalek::Signer;
        Ok(key.sign(message).to_bytes())
    }

    pub fn ed25519_verify(
        public_key: &[u8; 32],
        message: &[u8],
        signature: &[u8; 64],
    ) -> Result<bool, BackendError> {
        use ed25519_dalek::{Signature, VerifyingKey};
        let Ok(key) = VerifyingKey::from_bytes(public_key) else {
            return Ok(false);
        };
        Ok(key
            .verify_strict(message, &Signature::from_bytes(signature))
            .is_ok())
    }

    pub fn ecdsa_p384_point_on_curve(point: &[u8; 97]) -> Result<bool, BackendError> {
        Ok(p384::ecdsa::VerifyingKey::from_sec1_bytes(point).is_ok())
    }

    fn ecdsa_p384_signing_key(scalar: &[u8; 48]) -> Result<p384::ecdsa::SigningKey, BackendError> {
        p384::ecdsa::SigningKey::from_slice(scalar).map_err(|_| {
            BackendError::Failed("the private scalar is not in [1, n - 1]".to_string())
        })
    }

    pub fn ecdsa_p384_public_key(scalar: &[u8; 48]) -> Result<[u8; 97], BackendError> {
        let key = ecdsa_p384_signing_key(scalar)?;
        let point = key.verifying_key().to_sec1_point(false);
        <[u8; 97]>::try_from(point.as_bytes())
            .map_err(|_| BackendError::Failed("the public point is not 97 bytes".to_string()))
    }

    pub fn ecdsa_p384_sign(
        scalar: &[u8; 48],
        _public_key: &[u8; 97],
        message: &[u8],
    ) -> Result<[u8; 96], BackendError> {
        use p384::ecdsa::signature::Signer;
        let key = ecdsa_p384_signing_key(scalar)?;
        let signature: p384::ecdsa::Signature = key
            .try_sign(message)
            .map_err(|e| BackendError::Failed(e.to_string()))?;
        <[u8; 96]>::try_from(&signature.to_bytes()[..])
            .map_err(|_| BackendError::Failed("the signature is not 96 bytes".to_string()))
    }

    pub fn ecdsa_p384_verify(
        public_key: &[u8; 97],
        message: &[u8],
        signature: &[u8; 96],
    ) -> Result<bool, BackendError> {
        use p384::ecdsa::signature::Verifier;
        let Ok(key) = p384::ecdsa::VerifyingKey::from_sec1_bytes(public_key) else {
            return Ok(false);
        };
        // Refuses r or s that is zero or not below the group order.
        let Ok(signature) = p384::ecdsa::Signature::from_slice(signature) else {
            return Ok(false);
        };
        Ok(key.verify(message, &signature).is_ok())
    }

    pub fn self_check() -> Result<(), BackendError> {
        Ok(())
    }

    pub fn info() -> CryptoBackendInfo {
        CryptoBackendInfo {
            name: "rustcrypto",
            openssl_version: None,
            fips_enabled: false,
            sha256_provider: None,
            ed25519_available: true,
            ecdsa_p384_available: true,
        }
    }
}

#[cfg(feature = "fips")]
mod imp {
    use super::{has_small_order, BackendError, CryptoBackendInfo};
    use openssl::bn::{BigNum, BigNumContext};
    use openssl::ec::{EcGroup, EcKey, EcPoint, PointConversionForm};
    use openssl::ecdsa::EcdsaSig;
    use openssl::hash::{Hasher, MessageDigest};
    use openssl::nid::Nid;
    use openssl::pkey::{Id, PKey, Public};
    use openssl::sign::{Signer, Verifier};
    use std::cell::RefCell;
    use std::ffi::CStr;
    use std::os::raw::c_char;
    use std::sync::OnceLock;

    /// Incremental SHA-256 through `EVP_Digest*`. The EVP interface is the one that reaches a
    /// provider; OpenSSL's older `SHA256_*` functions compute the digest in `libcrypto` itself
    /// and would bypass a FIPS provider, so they are not used.
    pub struct Sha256(Hasher);

    impl Sha256 {
        /// Panics when no loaded provider offers SHA-256 under OpenSSL's default properties (for
        /// example `fips=yes` with the FIPS provider not loaded). Callers that take outside
        /// input run [`super::self_check`] first and report that as an error.
        pub fn new() -> Self {
            Self(
                Hasher::new(MessageDigest::sha256())
                    .unwrap_or_else(|e| panic!("OpenSSL offers no SHA-256 to this process: {e}")),
            )
        }

        pub fn update(&mut self, data: &[u8]) {
            self.0
                .update(data)
                .unwrap_or_else(|e| panic!("OpenSSL SHA-256 update failed: {e}"));
        }

        pub fn finalize(mut self) -> [u8; 32] {
            let digest = self
                .0
                .finish()
                .unwrap_or_else(|e| panic!("OpenSSL SHA-256 finish failed: {e}"));
            <[u8; 32]>::try_from(&digest[..]).expect("SHA-256 digest is 32 bytes")
        }
    }

    pub fn fill_random(buf: &mut [u8]) -> Result<(), BackendError> {
        openssl::rand::rand_bytes(buf).map_err(|e| BackendError::Failed(e.to_string()))
    }

    /// RFC 8032 section 7.1, test 1: a public key every Ed25519 implementation accepts. Loading
    /// it tells an unavailable algorithm apart from a caller's bad key.
    const PROBE_PUBLIC_KEY: [u8; 32] = [
        0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07,
        0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07,
        0x51, 0x1a,
    ];

    fn ed25519_available() -> bool {
        static AVAILABLE: OnceLock<bool> = OnceLock::new();
        *AVAILABLE.get_or_init(|| {
            PKey::public_key_from_raw_bytes(&PROBE_PUBLIC_KEY, Id::ED25519)
                .and_then(|key| Verifier::new_without_digest(&key).map(|_| ()))
                .is_ok()
        })
    }

    fn unavailable() -> BackendError {
        BackendError::Unavailable(
            "the active OpenSSL provider does not offer Ed25519 (a FIPS provider that has not \
             approved it refuses the algorithm)"
                .to_string(),
        )
    }

    pub fn ed25519_sign(
        key: &ed25519_dalek::SigningKey,
        message: &[u8],
    ) -> Result<[u8; 64], BackendError> {
        if !ed25519_available() {
            return Err(unavailable());
        }
        let seed = key.to_bytes();
        let pkey = PKey::private_key_from_raw_bytes(&seed, Id::ED25519)
            .map_err(|e| BackendError::Failed(e.to_string()))?;
        let signature = Signer::new_without_digest(&pkey)
            .and_then(|mut signer| signer.sign_oneshot_to_vec(message))
            .map_err(|e| BackendError::Failed(e.to_string()))?;
        <[u8; 64]>::try_from(&signature[..])
            .map_err(|_| BackendError::Failed("Ed25519 signature is not 64 bytes".to_string()))
    }

    pub fn ed25519_verify(
        public_key: &[u8; 32],
        message: &[u8],
        signature: &[u8; 64],
    ) -> Result<bool, BackendError> {
        if !ed25519_available() {
            return Err(unavailable());
        }
        if has_small_order(public_key) || has_small_order(&signature[..32]) {
            return Ok(false);
        }
        let Ok(pkey) = PKey::public_key_from_raw_bytes(public_key, Id::ED25519) else {
            return Ok(false);
        };
        let Ok(mut verifier) = Verifier::new_without_digest(&pkey) else {
            return Ok(false);
        };
        // A signature OpenSSL cannot parse or that does not verify is an invalid signature;
        // both leave an entry on OpenSSL's error queue, which `verify_oneshot` drains.
        Ok(verifier.verify_oneshot(signature, message).unwrap_or(false))
    }

    fn failed(error: openssl::error::ErrorStack) -> BackendError {
        BackendError::Failed(error.to_string())
    }

    fn p384_unavailable() -> BackendError {
        BackendError::Unavailable(
            "the active OpenSSL provider does not offer ECDSA over P-384 with SHA-384".to_string(),
        )
    }

    /// RFC 6979 appendix A.2.6: the P-384 public key, and its signature over "sample" with
    /// SHA-384. Checking it tells an unavailable algorithm apart from a caller's bad input.
    const P384_PROBE_PUBLIC_KEY: [u8; 97] = [
        0x04, 0xec, 0x3a, 0x4e, 0x41, 0x5b, 0x4e, 0x19, 0xa4, 0x56, 0x86, 0x18, 0x02, 0x9f, 0x42,
        0x7f, 0xa5, 0xda, 0x9a, 0x8b, 0xc4, 0xae, 0x92, 0xe0, 0x2e, 0x06, 0xaa, 0xe5, 0x28, 0x6b,
        0x30, 0x0c, 0x64, 0xde, 0xf8, 0xf0, 0xea, 0x90, 0x55, 0x86, 0x60, 0x64, 0xa2, 0x54, 0x51,
        0x54, 0x80, 0xbc, 0x13, 0x80, 0x15, 0xd9, 0xb7, 0x2d, 0x7d, 0x57, 0x24, 0x4e, 0xa8, 0xef,
        0x9a, 0xc0, 0xc6, 0x21, 0x89, 0x67, 0x08, 0xa5, 0x93, 0x67, 0xf9, 0xdf, 0xb9, 0xf5, 0x4c,
        0xa8, 0x4b, 0x3f, 0x1c, 0x9d, 0xb1, 0x28, 0x8b, 0x23, 0x1c, 0x3a, 0xe0, 0xd4, 0xfe, 0x73,
        0x44, 0xfd, 0x25, 0x33, 0x26, 0x47, 0x20,
    ];
    const P384_PROBE_SIGNATURE: [u8; 96] = [
        0x94, 0xed, 0xbb, 0x92, 0xa5, 0xec, 0xb8, 0xaa, 0xd4, 0x73, 0x6e, 0x56, 0xc6, 0x91, 0x91,
        0x6b, 0x3f, 0x88, 0x14, 0x06, 0x66, 0xce, 0x9f, 0xa7, 0x3d, 0x64, 0xc4, 0xea, 0x95, 0xad,
        0x13, 0x3c, 0x81, 0xa6, 0x48, 0x15, 0x2e, 0x44, 0xac, 0xf9, 0x6e, 0x36, 0xdd, 0x1e, 0x80,
        0xfa, 0xbe, 0x46, 0x99, 0xef, 0x4a, 0xeb, 0x15, 0xf1, 0x78, 0xce, 0xa1, 0xfe, 0x40, 0xdb,
        0x26, 0x03, 0x13, 0x8f, 0x13, 0x0e, 0x74, 0x0a, 0x19, 0x62, 0x45, 0x26, 0x20, 0x3b, 0x63,
        0x51, 0xd0, 0xa3, 0xa9, 0x4f, 0xa3, 0x29, 0xc1, 0x45, 0x78, 0x6e, 0x67, 0x9e, 0x7b, 0x82,
        0xc7, 0x1a, 0x38, 0x62, 0x8a, 0xc8,
    ];

    fn p384_group() -> Result<EcGroup, BackendError> {
        EcGroup::from_curve_name(Nid::SECP384R1).map_err(|_| p384_unavailable())
    }

    /// The point as an OpenSSL public key. `EC_POINT_oct2point` refuses bytes that are not a
    /// point on the curve, and `EC_KEY_check_key` the point at infinity and a wrong order.
    fn p384_public_pkey(point: &[u8; 97]) -> Result<PKey<Public>, openssl::error::ErrorStack> {
        let group = EcGroup::from_curve_name(Nid::SECP384R1)?;
        let mut ctx = BigNumContext::new()?;
        let point = EcPoint::from_bytes(&group, point, &mut ctx)?;
        let key = EcKey::from_public_key(&group, &point)?;
        key.check_key()?;
        PKey::from_ec_key(key)
    }

    fn p384_verify_with(
        pkey: &PKey<Public>,
        message: &[u8],
        signature: &[u8; 96],
    ) -> Result<bool, openssl::error::ErrorStack> {
        let r = BigNum::from_slice(&signature[..48])?;
        let s = BigNum::from_slice(&signature[48..])?;
        let der = EcdsaSig::from_private_components(r, s)?.to_der()?;
        let mut verifier = Verifier::new(MessageDigest::sha384(), pkey)?;
        // A signature that does not verify leaves an entry on OpenSSL's error queue, which
        // `verify_oneshot` drains; it is an invalid signature, not a backend failure.
        Ok(verifier.verify_oneshot(&der, message).unwrap_or(false))
    }

    fn ecdsa_p384_available() -> bool {
        static AVAILABLE: OnceLock<bool> = OnceLock::new();
        *AVAILABLE.get_or_init(|| {
            p384_public_pkey(&P384_PROBE_PUBLIC_KEY)
                .and_then(|pkey| p384_verify_with(&pkey, b"sample", &P384_PROBE_SIGNATURE))
                .unwrap_or(false)
        })
    }

    pub fn ecdsa_p384_point_on_curve(point: &[u8; 97]) -> Result<bool, BackendError> {
        if !ecdsa_p384_available() {
            return Err(p384_unavailable());
        }
        Ok(p384_public_pkey(point).is_ok())
    }

    pub fn ecdsa_p384_public_key(scalar: &[u8; 48]) -> Result<[u8; 97], BackendError> {
        if !ecdsa_p384_available() {
            return Err(p384_unavailable());
        }
        let group = p384_group()?;
        let mut ctx = BigNumContext::new().map_err(failed)?;
        // A secure BIGNUM: OpenSSL clears its memory when it is freed.
        let mut private = BigNum::new_secure().map_err(failed)?;
        private.copy_from_slice(scalar).map_err(failed)?;
        let mut point = EcPoint::new(&group).map_err(failed)?;
        point
            .mul_generator2(&group, &private, &mut ctx)
            .map_err(failed)?;
        let bytes = point
            .to_bytes(&group, PointConversionForm::UNCOMPRESSED, &mut ctx)
            .map_err(failed)?;
        <[u8; 97]>::try_from(&bytes[..])
            .map_err(|_| BackendError::Failed("the public point is not 97 bytes".to_string()))
    }

    pub fn ecdsa_p384_sign(
        scalar: &[u8; 48],
        public_key: &[u8; 97],
        message: &[u8],
    ) -> Result<[u8; 96], BackendError> {
        if !ecdsa_p384_available() {
            return Err(p384_unavailable());
        }
        let group = p384_group()?;
        let mut ctx = BigNumContext::new().map_err(failed)?;
        let mut private = BigNum::new_secure().map_err(failed)?;
        private.copy_from_slice(scalar).map_err(failed)?;
        let point = EcPoint::from_bytes(&group, public_key, &mut ctx).map_err(failed)?;
        let key = EcKey::from_private_components(&group, &private, &point).map_err(failed)?;
        let pkey = PKey::from_ec_key(key).map_err(failed)?;
        let der = Signer::new(MessageDigest::sha384(), &pkey)
            .and_then(|mut signer| signer.sign_oneshot_to_vec(message))
            .map_err(failed)?;
        let signature = EcdsaSig::from_der(&der).map_err(failed)?;
        let mut out = [0u8; 96];
        out[..48].copy_from_slice(&signature.r().to_vec_padded(48).map_err(failed)?);
        out[48..].copy_from_slice(&signature.s().to_vec_padded(48).map_err(failed)?);
        Ok(out)
    }

    thread_local! {
        /// The last public key verified with on this thread. A chain check uses one key for
        /// every record, and building the OpenSSL key costs about as much as a verification.
        static P384_LAST_KEY: RefCell<Option<([u8; 97], PKey<Public>)>> = const { RefCell::new(None) };
    }

    pub fn ecdsa_p384_verify(
        public_key: &[u8; 97],
        message: &[u8],
        signature: &[u8; 96],
    ) -> Result<bool, BackendError> {
        if !ecdsa_p384_available() {
            return Err(p384_unavailable());
        }
        P384_LAST_KEY.with(|cache| {
            let mut cache = cache.borrow_mut();
            if cache.as_ref().is_none_or(|(point, _)| point != public_key) {
                let Ok(pkey) = p384_public_pkey(public_key) else {
                    return Ok(false);
                };
                *cache = Some((*public_key, pkey));
            }
            let (_, pkey) = cache.as_ref().expect("set above");
            // r or s that is zero or not below the order makes OpenSSL report an error or a
            // failed check; both mean the signature does not verify.
            Ok(p384_verify_with(pkey, message, signature).unwrap_or(false))
        })
    }

    extern "C" {
        fn EVP_MD_get0_provider(
            md: *const openssl_sys::EVP_MD,
        ) -> *const openssl_sys::OSSL_PROVIDER;
        fn OSSL_PROVIDER_get0_name(prov: *const openssl_sys::OSSL_PROVIDER) -> *const c_char;
    }

    /// Name of the provider an explicit fetch of SHA-256 resolves to under the default library
    /// context and its default properties: the same lookup `EVP_DigestInit_ex` makes for
    /// [`Sha256`].
    fn sha256_provider() -> Option<String> {
        // SAFETY: `EVP_MD_fetch` returns an owned `EVP_MD` or null. The provider pointer and its
        // name are borrowed from that `EVP_MD` and stay valid until `EVP_MD_free`; the name is
        // copied out before the free.
        unsafe {
            let md = openssl_sys::EVP_MD_fetch(
                std::ptr::null_mut(),
                c"SHA256".as_ptr(),
                std::ptr::null(),
            );
            if md.is_null() {
                // The failed fetch left entries on the thread's error queue.
                let _ = openssl::error::ErrorStack::get();
                return None;
            }
            let provider = EVP_MD_get0_provider(md);
            let name = if provider.is_null() {
                None
            } else {
                let raw = OSSL_PROVIDER_get0_name(provider);
                (!raw.is_null()).then(|| CStr::from_ptr(raw).to_string_lossy().into_owned())
            };
            openssl_sys::EVP_MD_free(md);
            name
        }
    }

    /// SHA-256("abc"), FIPS 180-4 appendix B.1.
    const SHA256_ABC: [u8; 32] = [
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22,
        0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00,
        0x15, 0xad,
    ];

    pub fn self_check() -> Result<(), BackendError> {
        openssl_sys::init();
        let mut hasher = Hasher::new(MessageDigest::sha256()).map_err(|e| {
            BackendError::Unavailable(format!(
                "no loaded OpenSSL provider offers SHA-256 under the default properties: {e}"
            ))
        })?;
        hasher
            .update(b"abc")
            .map_err(|e| BackendError::Failed(e.to_string()))?;
        let digest = hasher
            .finish()
            .map_err(|e| BackendError::Failed(e.to_string()))?;
        if digest[..] != SHA256_ABC {
            return Err(BackendError::Failed(
                "OpenSSL returned a wrong SHA-256 digest for a known input".to_string(),
            ));
        }
        Ok(())
    }

    pub fn info() -> CryptoBackendInfo {
        openssl_sys::init();
        // SAFETY: a null library context selects the default one; the call only reads it.
        let fips_enabled = unsafe {
            openssl_sys::EVP_default_properties_is_fips_enabled(std::ptr::null_mut()) == 1
        };
        CryptoBackendInfo {
            name: "openssl",
            openssl_version: Some(openssl::version::version().to_string()),
            fips_enabled,
            sha256_provider: sha256_provider(),
            ed25519_available: ed25519_available(),
            ecdsa_p384_available: ecdsa_p384_available(),
        }
    }
}

pub(crate) use imp::{
    ecdsa_p384_point_on_curve, ecdsa_p384_public_key, ecdsa_p384_sign, ecdsa_p384_verify,
    ed25519_sign, ed25519_verify, fill_random, Sha256,
};

/// Whether the backend can hash at all. Always `Ok` in the default build. In the `fips` build
/// it computes one SHA-256 known answer through OpenSSL and returns an error when no loaded
/// provider offers SHA-256 under the default properties, or when the answer is wrong. Hashing
/// itself is infallible in this crate's API and panics in that state, so `argus-verify` and the
/// Python extension call this before they read a ledger.
pub fn self_check() -> Result<(), BackendError> {
    imp::self_check()
}

/// Which implementation this build calls and what the linked library reports. In the `fips`
/// build this queries OpenSSL each time it is called.
pub fn info() -> CryptoBackendInfo {
    imp::info()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_order_check_clears_the_sign_bit() {
        let mut identity = [0u8; 32];
        identity[0] = 1;
        assert!(has_small_order(&identity));
        identity[31] = 0x80;
        assert!(has_small_order(&identity));
        assert!(!has_small_order(&[0x42u8; 32]));
        assert!(!has_small_order(&[0u8; 31]));
    }

    fn unhex<const N: usize>(text: &str) -> [u8; N] {
        assert_eq!(text.len(), 2 * N, "vector has the wrong length");
        let mut out = [0u8; N];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).expect("hex digit");
        }
        out
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn sha256(chunks: &[&[u8]]) -> String {
        let mut hasher = Sha256::new();
        for chunk in chunks {
            hasher.update(chunk);
        }
        hex(&hasher.finalize())
    }

    /// FIPS 180-4 / NIST CAVP example messages. Both backends must give these digests.
    #[test]
    fn sha256_matches_the_published_vectors() {
        assert_eq!(
            sha256(&[]),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256(&[b"abc"]),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256(&[b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"]),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        let long = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn\
hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
        assert_eq!(
            sha256(&[long]),
            "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"
        );
        // One million 'a', fed in pieces that do not line up with the 64-byte block.
        let piece = [b'a'; 1000];
        let mut hasher = Sha256::new();
        let mut left = 1_000_000usize;
        let mut step = 1usize;
        while left > 0 {
            let take = step.min(left).min(piece.len());
            hasher.update(&piece[..take]);
            left -= take;
            step = step % 997 + 1;
        }
        assert_eq!(
            hex(&hasher.finalize()),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    /// Splitting the input differently must not change the digest.
    #[test]
    fn sha256_is_independent_of_how_the_input_is_split() {
        let data: Vec<u8> = (0..4099u32)
            .map(|i| (i.wrapping_mul(31) % 251) as u8)
            .collect();
        let whole = sha256(&[&data]);
        for split in [0, 1, 55, 56, 63, 64, 65, 127, 128, 4098, 4099] {
            assert_eq!(
                sha256(&[&data[..split], &data[split..]]),
                whole,
                "split at {split}"
            );
        }
    }

    /// RFC 8032 section 7.1, tests 1 to 3: (seed, public key, message, signature).
    const RFC8032: [(&str, &str, &str, &str); 3] = [
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        (
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
        (
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            "af82",
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        ),
    ];

    fn message(text: &str) -> Vec<u8> {
        (0..text.len() / 2)
            .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).expect("hex digit"))
            .collect()
    }

    /// Where Ed25519 is offered, both backends make and accept the RFC 8032 signatures. Where the
    /// active OpenSSL provider does not offer it (a `fips` build on a host in FIPS mode), every
    /// operation reports `Unavailable`: nothing is signed and nothing is accepted.
    #[test]
    fn ed25519_matches_rfc8032_or_reports_that_it_is_unavailable() {
        let available = info().ed25519_available;
        for (seed, public, text, signature) in RFC8032 {
            let key = ed25519_dalek::SigningKey::from_bytes(&unhex::<32>(seed));
            let public = unhex::<32>(public);
            let msg = message(text);
            let expected = unhex::<64>(signature);
            if !available {
                assert!(matches!(
                    ed25519_sign(&key, &msg),
                    Err(BackendError::Unavailable(_))
                ));
                assert!(matches!(
                    ed25519_verify(&public, &msg, &expected),
                    Err(BackendError::Unavailable(_))
                ));
                continue;
            }
            assert_eq!(ed25519_sign(&key, &msg).unwrap(), expected);
            assert_eq!(ed25519_verify(&public, &msg, &expected), Ok(true));

            let mut wrong_message = msg.clone();
            wrong_message.push(0);
            assert_eq!(
                ed25519_verify(&public, &wrong_message, &expected),
                Ok(false)
            );
            for flip in [0usize, 31, 32, 63] {
                let mut tampered = expected;
                tampered[flip] ^= 0x01;
                assert_eq!(
                    ed25519_verify(&public, &msg, &tampered),
                    Ok(false),
                    "byte {flip}"
                );
            }
            let mut wrong_key = public;
            wrong_key[0] ^= 0x01;
            assert_eq!(ed25519_verify(&wrong_key, &msg, &expected), Ok(false));
        }
    }

    /// Under the identity public key, `R` = identity and `S` = 0 satisfies the verification
    /// equation for every message. Both backends must reject it.
    #[test]
    fn ed25519_rejects_small_order_keys_and_r_points() {
        if !info().ed25519_available {
            return;
        }
        let mut identity = [0u8; 32];
        identity[0] = 1;
        let mut forged = [0u8; 64];
        forged[0] = 1;
        assert_eq!(
            ed25519_verify(&identity, b"any message", &forged),
            Ok(false)
        );
        for point in SMALL_ORDER_POINTS {
            assert_eq!(ed25519_verify(&point, b"any message", &forged), Ok(false));
            let (_, public, text, signature) = RFC8032[1];
            let mut small_r = unhex::<64>(signature);
            small_r[..32].copy_from_slice(&point);
            assert_eq!(
                ed25519_verify(&unhex::<32>(public), &message(text), &small_r),
                Ok(false)
            );
        }
    }

    /// A signature whose `S` has the group order added to it satisfies the same equation as the
    /// original. Both backends must reject it (RFC 8032 section 5.1.7 requires `S` below the
    /// order).
    #[test]
    fn ed25519_rejects_a_non_canonical_s() {
        if !info().ed25519_available {
            return;
        }
        // The order of the base point, little-endian.
        const ORDER: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
            0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x10,
        ];
        for (_, public, text, signature) in RFC8032 {
            let public = unhex::<32>(public);
            let msg = message(text);
            let good = unhex::<64>(signature);
            assert_eq!(ed25519_verify(&public, &msg, &good), Ok(true));
            let mut shifted = good;
            let mut carry = 0u16;
            for (byte, order) in shifted[32..].iter_mut().zip(ORDER) {
                let sum = u16::from(*byte) + u16::from(order) + carry;
                *byte = (sum & 0xff) as u8;
                carry = sum >> 8;
            }
            assert_eq!(carry, 0, "S plus the order fits in 32 bytes");
            assert_eq!(ed25519_verify(&public, &msg, &shifted), Ok(false));
        }
    }

    #[test]
    fn self_check_passes_where_sha256_is_offered() {
        assert_eq!(self_check(), Ok(()));
    }

    #[test]
    fn random_bytes_are_filled_and_differ_between_calls() {
        let mut first = [0u8; 32];
        let mut second = [0u8; 32];
        fill_random(&mut first).unwrap();
        fill_random(&mut second).unwrap();
        assert_ne!(first, [0u8; 32]);
        assert_ne!(first, second);
    }

    #[test]
    fn info_names_the_compiled_backend() {
        let info = info();
        if cfg!(feature = "fips") {
            assert_eq!(info.name, "openssl");
            assert!(info.openssl_version.is_some());
            assert!(info.sha256_provider.is_some());
        } else {
            assert_eq!(info.name, "rustcrypto");
            assert!(info.openssl_version.is_none());
            assert!(!info.fips_enabled);
            assert!(!info.fips_provider_active());
            assert!(info.ed25519_available);
        }
    }
}
