//! Keys and wire format for the `ecdsa-p384-sha384` signature scheme: ECDSA over NIST P-384
//! with SHA-384.
//!
//! A signature on the wire is `ecdsa-p384-sha384:` followed by 192 lowercase hex digits: `r`
//! then `s`, each 48 bytes big-endian (IEEE P1363). `r` is in `[1, n - 1]` and `s` in
//! `[1, n / 2]`, where `n` is the order of the base point. A signature `(r, s)` and its twin
//! `(r, n - s)` satisfy the same equation, so only the lower `s` is accepted and a signed record
//! has one valid string form. Signing reduces `s` before encoding.
//!
//! A public key is the 97-byte uncompressed SEC1 point (`0x04`, X, Y). At a file or command
//! line it is a PEM SubjectPublicKeyInfo (`-----BEGIN PUBLIC KEY-----`), and a private key is
//! an unencrypted PEM PKCS#8 block (`-----BEGIN PRIVATE KEY-----`), the forms `openssl pkey`
//! and `openssl genpkey` write. Parsing is exact: the named curve must be secp384r1 and the
//! point uncompressed and on the curve, so a P-256 or P-521 key, a compressed point or a
//! truncated one is refused. `argus_ledger.hasher` applies the same rules.
//!
//! The arithmetic is done by [`crate::backend`]: the `p384` crate in the default build, the
//! system OpenSSL in a `fips` build. This module holds only byte handling that both share.

use crate::backend::{self, BackendError};
use crate::LedgerError;
use zeroize::Zeroize;

/// Name of the scheme, as `argus-verify --signature-scheme` and the Python package spell it.
pub const SCHEME: &str = "ecdsa-p384-sha384";
/// Prefix of a signature string in this scheme.
pub(crate) const PREFIX: &str = "ecdsa-p384-sha384:";
/// Length of an uncompressed SEC1 P-384 point.
pub const PUBLIC_KEY_LENGTH: usize = 97;
/// Length of an IEEE P1363 P-384 signature (`r` and `s`, 48 bytes each).
pub const SIGNATURE_LENGTH: usize = 96;
const SCALAR_LENGTH: usize = 48;

/// Order `n` of the P-384 base point (FIPS 186-4 D.1.2.4), big-endian.
const ORDER: [u8; SCALAR_LENGTH] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf,
    0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73,
];
/// `n / 2` rounded down, big-endian: the largest `s` a canonical signature carries.
const HALF_ORDER: [u8; SCALAR_LENGTH] = [
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xe3, 0xb1, 0xa6, 0xc0, 0xfa, 0x1b, 0x96, 0xef,
    0xac, 0x0d, 0x06, 0xd9, 0x24, 0x58, 0x53, 0xbd, 0x76, 0x76, 0x0c, 0xb5, 0x66, 0x62, 0x94, 0xb9,
];

/// DER of `SEQUENCE { OID id-ecPublicKey, OID secp384r1 }`, the algorithm identifier of a
/// P-384 key in both SubjectPublicKeyInfo and PKCS#8.
const ALGORITHM_ID: [u8; 18] = [
    0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b, 0x81, 0x04,
    0x00, 0x22,
];
/// DER of `OID secp384r1`.
const CURVE_OID: [u8; 7] = [0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
/// Everything in a DER SubjectPublicKeyInfo for an uncompressed P-384 point that comes before
/// the point: the outer SEQUENCE header, [`ALGORITHM_ID`], and the BIT STRING header.
const SPKI_PREFIX: [u8; 23] = [
    0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b,
    0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00,
];
const PEM_PUBLIC_LABEL: &str = "PUBLIC KEY";
const PEM_PRIVATE_LABEL: &str = "PRIVATE KEY";

fn invalid(detail: &str) -> LedgerError {
    LedgerError::InvalidInput(detail.to_string())
}

fn backend_error(what: &str, error: BackendError) -> LedgerError {
    LedgerError::InvalidInput(format!("{what}: ECDSA P-384 is {error}"))
}

fn is_zero(value: &[u8]) -> bool {
    value.iter().all(|&b| b == 0)
}

/// `1 <= value <= limit`, both big-endian and of the same length.
fn in_range(value: &[u8], limit: &[u8; SCALAR_LENGTH]) -> bool {
    !is_zero(value) && value <= &limit[..]
}

/// `1 <= value < n`.
fn below_order(value: &[u8]) -> bool {
    !is_zero(value) && value < &ORDER[..]
}

/// Whether `signature` (`r || s`) is the one accepted form: `r` in `[1, n - 1]`, `s` in
/// `[1, n / 2]`.
pub(crate) fn is_canonical(signature: &[u8; SIGNATURE_LENGTH]) -> bool {
    let (r, s) = signature.split_at(SCALAR_LENGTH);
    below_order(r) && in_range(s, &HALF_ORDER)
}

/// Replace `s` by `n - s` when it is in the upper half of the order. `s` must be in
/// `[1, n - 1]`, which every signature a backend returns satisfies.
pub(crate) fn normalize_low_s(signature: &mut [u8; SIGNATURE_LENGTH]) {
    let s = &mut signature[SCALAR_LENGTH..];
    if s[..] <= HALF_ORDER[..] {
        return;
    }
    let mut borrow = 0u16;
    for (digit, order) in s.iter_mut().zip(ORDER).rev() {
        let subtrahend = u16::from(*digit) + borrow;
        let minuend = u16::from(order);
        if minuend >= subtrahend {
            *digit = (minuend - subtrahend) as u8;
            borrow = 0;
        } else {
            *digit = (minuend + 0x100 - subtrahend) as u8;
            borrow = 1;
        }
    }
    debug_assert_eq!(borrow, 0, "s was below the order");
}

/// The 6-bit value of one base64 digit of the standard alphabet.
fn base64_value(digit: u8) -> Option<u8> {
    match digit {
        b'A'..=b'Z' => Some(digit - b'A'),
        b'a'..=b'z' => Some(digit - b'a' + 26),
        b'0'..=b'9' => Some(digit - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Strict standard base64: the alphabet of RFC 4648 section 4, `=` padding only at the end and
/// only as much as the length calls for, and no set bits left over in the last digit.
fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    let padding = bytes.iter().rev().take_while(|&&b| b == b'=').count();
    if padding > 2 {
        return None;
    }
    let digits = &bytes[..bytes.len() - padding];
    let mut out = Vec::with_capacity(digits.len() / 4 * 3 + 2);
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for &digit in digits {
        buffer = (buffer << 6) | u32::from(base64_value(digit)?);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    (buffer == 0).then_some(out)
}

fn base64_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let n = u32::from(chunk[0]) << 16
            | u32::from(*chunk.get(1).unwrap_or(&0)) << 8
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for (i, shift) in [18u32, 12, 6, 0].into_iter().enumerate() {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[((n >> shift) & 0x3f) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// The DER inside one PEM block labelled `label`, with nothing but white space around the
/// block. Headers inside the block (an encrypted legacy key has them) do not parse.
fn pem_decode(text: &str, label: &str) -> Result<Vec<u8>, LedgerError> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let lines: Vec<&str> = text
        .trim_matches([' ', '\t', '\r', '\n'])
        .split('\n')
        .map(|line| line.trim_matches([' ', '\t', '\r']))
        .collect();
    if lines.len() < 3 || lines[0] != begin || lines[lines.len() - 1] != end {
        return Err(LedgerError::InvalidInput(format!(
            "expected one PEM block labelled {label}"
        )));
    }
    base64_decode(&lines[1..lines.len() - 1].concat())
        .ok_or_else(|| invalid("the PEM block is not valid base64"))
}

fn pem_encode(der: &[u8], label: &str) -> String {
    let body = base64_encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in body.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

/// A cursor over DER: definite lengths in their shortest form only.
struct Der<'a>(&'a [u8]);

impl<'a> Der<'a> {
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn peek(&self) -> Option<u8> {
        self.0.first().copied()
    }

    /// The contents of the next element, which must have tag `tag`.
    fn take(&mut self, tag: u8) -> Option<&'a [u8]> {
        let (&found, rest) = self.0.split_first()?;
        if found != tag {
            return None;
        }
        let (&first, rest) = rest.split_first()?;
        let (length, rest) = match first {
            0..=0x7f => (usize::from(first), rest),
            0x81 => {
                let (&low, rest) = rest.split_first()?;
                if low < 0x80 {
                    return None;
                }
                (usize::from(low), rest)
            }
            0x82 => {
                let (&high, rest) = rest.split_first()?;
                let (&low, rest) = rest.split_first()?;
                if high == 0 {
                    return None;
                }
                (usize::from(high) << 8 | usize::from(low), rest)
            }
            _ => return None,
        };
        if rest.len() < length {
            return None;
        }
        let (contents, rest) = rest.split_at(length);
        self.0 = rest;
        Some(contents)
    }
}

/// The private scalar and, when the file carries it, the public point of a PKCS#8
/// `PrivateKeyInfo` for a P-384 key (RFC 5208, with the RFC 5915 `ECPrivateKey` inside).
fn parse_pkcs8(der: &[u8]) -> Option<([u8; SCALAR_LENGTH], Option<[u8; PUBLIC_KEY_LENGTH]>)> {
    let mut outer = Der(der);
    let mut info = Der(outer.take(0x30)?);
    if !outer.is_empty() {
        return None;
    }
    // version 0, then the algorithm identifier: id-ecPublicKey with the named curve secp384r1.
    if info.take(0x02)? != [0x00] || info.take(0x30)? != &ALGORITHM_ID[2..] {
        return None;
    }
    let mut wrapped = Der(info.take(0x04)?);
    // Attributes after the key are allowed by PKCS#8 and written by nobody for an EC key.
    if !info.is_empty() {
        return None;
    }
    let mut key = Der(wrapped.take(0x30)?);
    if !wrapped.is_empty() || key.take(0x02)? != [0x01] {
        return None;
    }
    let scalar: [u8; SCALAR_LENGTH] = key.take(0x04)?.try_into().ok()?;
    if key.peek() == Some(0xa0) {
        // The curve again, optional here; it must agree with the algorithm identifier.
        if key.take(0xa0)? != CURVE_OID {
            return None;
        }
    }
    let mut public = None;
    if key.peek() == Some(0xa1) {
        let mut tagged = Der(key.take(0xa1)?);
        let bits = tagged.take(0x03)?;
        if !tagged.is_empty() {
            return None;
        }
        // A BIT STRING starts with the count of unused bits, which is zero for a point.
        let (&unused, point) = bits.split_first()?;
        if unused != 0 {
            return None;
        }
        public = Some(<[u8; PUBLIC_KEY_LENGTH]>::try_from(point).ok()?);
    }
    key.is_empty().then_some((scalar, public))
}

/// An ECDSA P-384 public key: a point on the curve, held as its 97-byte uncompressed SEC1
/// encoding.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct EcdsaP384VerifyingKey([u8; PUBLIC_KEY_LENGTH]);

impl std::fmt::Debug for EcdsaP384VerifyingKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "EcdsaP384VerifyingKey({})", crate::hex_lower(&self.0))
    }
}

impl EcdsaP384VerifyingKey {
    /// From the 97-byte uncompressed SEC1 point (`0x04`, X, Y). A compressed or truncated
    /// point, a point of another curve, and a point that is not on P-384 are refused.
    pub fn from_sec1_bytes(bytes: &[u8]) -> Result<Self, LedgerError> {
        let point: [u8; PUBLIC_KEY_LENGTH] = bytes
            .try_into()
            .ok()
            .filter(|point: &[u8; PUBLIC_KEY_LENGTH]| point[0] == 0x04)
            .ok_or_else(|| {
                invalid(
                    "an ECDSA P-384 public key is a 97-byte uncompressed SEC1 point (0x04, X, Y)",
                )
            })?;
        match backend::ecdsa_p384_point_on_curve(&point) {
            Ok(true) => Ok(Self(point)),
            Ok(false) => Err(invalid(
                "the ECDSA P-384 public key is not a point on the curve",
            )),
            Err(error) => Err(backend_error("cannot check the public key", error)),
        }
    }

    /// From a DER SubjectPublicKeyInfo: exactly the 120-byte structure that names secp384r1
    /// and holds an uncompressed point.
    pub fn from_spki_der(der: &[u8]) -> Result<Self, LedgerError> {
        match der.strip_prefix(&SPKI_PREFIX[..]) {
            Some(point) if point.len() == PUBLIC_KEY_LENGTH => Self::from_sec1_bytes(point),
            _ => Err(invalid(
                "not a P-384 SubjectPublicKeyInfo with an uncompressed point",
            )),
        }
    }

    /// From a PEM SubjectPublicKeyInfo (`-----BEGIN PUBLIC KEY-----`).
    pub fn from_spki_pem(pem: &str) -> Result<Self, LedgerError> {
        Self::from_spki_der(&pem_decode(pem, PEM_PUBLIC_LABEL)?)
    }

    /// The 97-byte uncompressed SEC1 point.
    pub fn as_sec1_bytes(&self) -> &[u8; PUBLIC_KEY_LENGTH] {
        &self.0
    }

    /// DER SubjectPublicKeyInfo of this key.
    pub fn to_spki_der(&self) -> Vec<u8> {
        [&SPKI_PREFIX[..], &self.0[..]].concat()
    }

    /// PEM SubjectPublicKeyInfo of this key, as `openssl pkey -pubout` writes it.
    pub fn to_spki_pem(&self) -> String {
        pem_encode(&self.to_spki_der(), PEM_PUBLIC_LABEL)
    }
}

/// An ECDSA P-384 private key. The scalar is overwritten when the key is dropped, and `Debug`
/// prints the public key only.
#[derive(Clone)]
pub struct EcdsaP384SigningKey {
    scalar: [u8; SCALAR_LENGTH],
    public: EcdsaP384VerifyingKey,
}

impl Drop for EcdsaP384SigningKey {
    fn drop(&mut self) {
        self.scalar.zeroize();
    }
}

impl std::fmt::Debug for EcdsaP384SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EcdsaP384SigningKey")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

impl EcdsaP384SigningKey {
    /// From the private scalar, 48 bytes big-endian, in `[1, n - 1]`.
    pub fn from_scalar_bytes(scalar: &[u8; SCALAR_LENGTH]) -> Result<Self, LedgerError> {
        if !below_order(scalar) {
            return Err(invalid(
                "the ECDSA P-384 private scalar is zero or not below the group order",
            ));
        }
        let public = backend::ecdsa_p384_public_key(scalar)
            .map_err(|error| backend_error("cannot derive the public key", error))?;
        Ok(Self {
            scalar: *scalar,
            public: EcdsaP384VerifyingKey(public),
        })
    }

    /// From an unencrypted DER PKCS#8 `PrivateKeyInfo` for a secp384r1 key. A public key, a
    /// key on another curve, and a file whose stored public point is not the one the scalar
    /// gives are refused.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, LedgerError> {
        let (mut scalar, stored_public) = parse_pkcs8(der).ok_or_else(|| {
            invalid("not an unencrypted PKCS#8 private key for ECDSA P-384 (secp384r1)")
        })?;
        let key = Self::from_scalar_bytes(&scalar);
        scalar.zeroize();
        let key = key?;
        match stored_public {
            Some(stored) if stored != key.public.0 => Err(invalid(
                "the public point stored in the PKCS#8 key does not belong to its private scalar",
            )),
            _ => Ok(key),
        }
    }

    /// From an unencrypted PEM PKCS#8 private key (`-----BEGIN PRIVATE KEY-----`).
    pub fn from_pkcs8_pem(pem: &str) -> Result<Self, LedgerError> {
        let mut der = pem_decode(pem, PEM_PRIVATE_LABEL)?;
        let key = Self::from_pkcs8_der(&der);
        der.zeroize();
        key
    }

    /// The public key that checks this key's signatures.
    pub fn verifying_key(&self) -> EcdsaP384VerifyingKey {
        self.public
    }

    /// Unencrypted PEM PKCS#8 of this key, with the public point included, as
    /// `openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384` writes it.
    pub fn to_pkcs8_pem(&self) -> String {
        let mut der = Vec::with_capacity(185);
        // PrivateKeyInfo, 182 bytes of contents: version 0, the algorithm identifier, and an
        // OCTET STRING holding the 158-byte ECPrivateKey (version 1, the scalar, [1] the point).
        der.extend_from_slice(&[0x30, 0x81, 0xb6, 0x02, 0x01, 0x00]);
        der.extend_from_slice(&ALGORITHM_ID);
        der.extend_from_slice(&[
            0x04, 0x81, 0x9e, 0x30, 0x81, 0x9b, 0x02, 0x01, 0x01, 0x04, 0x30,
        ]);
        der.extend_from_slice(&self.scalar);
        der.extend_from_slice(&[0xa1, 0x64, 0x03, 0x62, 0x00]);
        der.extend_from_slice(&self.public.0);
        let pem = pem_encode(&der, PEM_PRIVATE_LABEL);
        der.zeroize();
        pem
    }

    /// Sign `message` (hashed with SHA-384 by the backend) and return `r || s` with `s` in the
    /// lower half of the order.
    pub(crate) fn sign(&self, message: &[u8]) -> Result<[u8; SIGNATURE_LENGTH], BackendError> {
        let mut signature = backend::ecdsa_p384_sign(&self.scalar, &self.public.0, message)?;
        normalize_low_s(&mut signature);
        Ok(signature)
    }
}

/// Check a canonical signature over `message`. A signature that is not canonical (see
/// [`is_canonical`]) is `Ok(false)` without asking the backend.
pub(crate) fn verify(
    key: &EcdsaP384VerifyingKey,
    message: &[u8],
    signature: &[u8; SIGNATURE_LENGTH],
) -> Result<bool, BackendError> {
    if !is_canonical(signature) {
        return Ok(false);
    }
    backend::ecdsa_p384_verify(&key.0, message, signature)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len() / 2)
            .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).expect("hex digit"))
            .collect()
    }

    /// RFC 6979 appendix A.2.6: private key, public key, and the signature over "sample"
    /// with SHA-384.
    const RFC6979_X: &str = "6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d8\
96d5724e4c70a825f872c9ea60d2edf5";
    const RFC6979_PUBLIC: &str = "04\
ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e06aae5286b300c64def8f0ea9055866064a254515480bc13\
8015d9b72d7d57244ea8ef9ac0c621896708a59367f9dfb9f54ca84b3f1c9db1288b231c3ae0d4fe7344fd2533264720";
    const RFC6979_R: &str = "94edbb92a5ecb8aad4736e56c691916b3f88140666ce9fa73d64c4ea95ad133c\
81a648152e44acf96e36dd1e80fabe46";
    /// The published `s`, which is in the upper half of the order.
    const RFC6979_S: &str = "99ef4aeb15f178cea1fe40db2603138f130e740a19624526203b6351d0a3a94f\
a329c145786e679e7b82c71a38628ac8";
    /// `n - s`: the canonical twin.
    const RFC6979_LOW_S: &str = "6610b514ea0e87315e01bf24d9fcec70ecf18bf5e69dbad9a727ea302393848f\
b4f04c6cd0423fdc7169525094629eab";

    fn signature(r: &str, s: &str) -> [u8; SIGNATURE_LENGTH] {
        [unhex(r), unhex(s)].concat().try_into().unwrap()
    }

    fn rfc_key() -> EcdsaP384SigningKey {
        EcdsaP384SigningKey::from_scalar_bytes(&unhex(RFC6979_X).try_into().unwrap()).unwrap()
    }

    #[test]
    fn half_order_is_half_of_the_order() {
        // 2 * HALF_ORDER + 1 == ORDER (the order is odd).
        let mut doubled = [0u8; SCALAR_LENGTH];
        let mut carry = 1u16;
        for (out, half) in doubled.iter_mut().zip(HALF_ORDER).rev() {
            let sum = 2 * u16::from(half) + carry;
            *out = (sum & 0xff) as u8;
            carry = sum >> 8;
        }
        assert_eq!(carry, 0);
        assert_eq!(doubled, ORDER);
    }

    #[test]
    fn the_public_key_follows_from_the_private_scalar() {
        let key = rfc_key();
        assert_eq!(
            key.verifying_key().as_sec1_bytes()[..],
            unhex(RFC6979_PUBLIC)[..]
        );
        assert!(!format!("{key:?}").contains(&RFC6979_X[..16]));
    }

    #[test]
    fn the_published_signature_verifies_only_in_its_low_s_form() {
        let key = rfc_key().verifying_key();
        let high = signature(RFC6979_R, RFC6979_S);
        let low = signature(RFC6979_R, RFC6979_LOW_S);
        assert!(!is_canonical(&high));
        assert!(is_canonical(&low));
        assert_eq!(verify(&key, b"sample", &low), Ok(true));
        assert_eq!(verify(&key, b"sample", &high), Ok(false));
        // The backend itself accepts the published form: it is the canonical rule that refuses.
        assert_eq!(
            backend::ecdsa_p384_verify(key.as_sec1_bytes(), b"sample", &high),
            Ok(true)
        );
        let mut normalized = high;
        normalize_low_s(&mut normalized);
        assert_eq!(normalized, low);
        normalize_low_s(&mut normalized);
        assert_eq!(normalized, low, "a low s is left alone");
        assert_eq!(verify(&key, b"samplf", &low), Ok(false));
    }

    #[test]
    fn out_of_range_r_and_s_are_not_canonical() {
        let low = signature(RFC6979_R, RFC6979_LOW_S);
        let key = rfc_key().verifying_key();
        let mut zero_r = low;
        zero_r[..SCALAR_LENGTH].fill(0);
        let mut zero_s = low;
        zero_s[SCALAR_LENGTH..].fill(0);
        let mut order_r = low;
        order_r[..SCALAR_LENGTH].copy_from_slice(&ORDER);
        let mut big_r = low;
        big_r[..SCALAR_LENGTH].fill(0xff);
        let mut half_plus_one = low;
        half_plus_one[SCALAR_LENGTH..].copy_from_slice(&HALF_ORDER);
        half_plus_one[SIGNATURE_LENGTH - 1] += 1;
        for bad in [zero_r, zero_s, order_r, big_r, half_plus_one] {
            assert!(!is_canonical(&bad));
            assert_eq!(verify(&key, b"sample", &bad), Ok(false));
        }
        let mut half = low;
        half[SCALAR_LENGTH..].copy_from_slice(&HALF_ORDER);
        assert!(is_canonical(&half), "s == n / 2 is the largest accepted");
    }

    #[test]
    fn signatures_are_low_s_and_verify() {
        let key = rfc_key();
        for i in 0..64u8 {
            let message = [b"message ".as_slice(), &[i]].concat();
            let made = key.sign(&message).unwrap();
            assert!(is_canonical(&made));
            assert_eq!(verify(&key.verifying_key(), &message, &made), Ok(true));
            for flip in [0usize, 47, 48, 95] {
                let mut tampered = made;
                tampered[flip] ^= 0x01;
                assert_eq!(
                    verify(&key.verifying_key(), &message, &tampered),
                    Ok(false),
                    "byte {flip}"
                );
            }
            // The twin (r, n - s) satisfies the equation and is refused for its form.
            let mut twin = made;
            let mut borrow = 0i16;
            for (digit, order) in twin[SCALAR_LENGTH..].iter_mut().zip(ORDER).rev() {
                let value = i16::from(order) - i16::from(*digit) - borrow;
                borrow = i16::from(value < 0);
                *digit = (value & 0xff) as u8;
            }
            assert_eq!(
                backend::ecdsa_p384_verify(key.verifying_key().as_sec1_bytes(), &message, &twin),
                Ok(true)
            );
            assert_eq!(verify(&key.verifying_key(), &message, &twin), Ok(false));
        }
    }

    #[test]
    fn key_files_round_trip_and_keep_the_openssl_layout() {
        let key = rfc_key();
        let private_pem = key.to_pkcs8_pem();
        assert!(private_pem.starts_with("-----BEGIN PRIVATE KEY-----\n"));
        let again = EcdsaP384SigningKey::from_pkcs8_pem(&private_pem).unwrap();
        assert_eq!(again.verifying_key(), key.verifying_key());
        let public_pem = key.verifying_key().to_spki_pem();
        assert_eq!(
            EcdsaP384VerifyingKey::from_spki_pem(&public_pem).unwrap(),
            key.verifying_key()
        );
        // CRLF line ends and surrounding white space are a transport detail.
        let crlf = format!("\r\n  {}  \r\n", public_pem.replace('\n', "\r\n"));
        assert_eq!(
            EcdsaP384VerifyingKey::from_spki_pem(&crlf).unwrap(),
            key.verifying_key()
        );
        assert_eq!(key.verifying_key().to_spki_der().len(), 120);
    }

    /// PKCS#8 without the optional public point and curve, as `openssl pkcs8 -topk8` can
    /// write it: the scalar alone decides the key.
    #[test]
    fn a_pkcs8_key_without_the_public_point_is_read() {
        let mut der = vec![0x30, 0x4e, 0x02, 0x01, 0x00];
        der.extend_from_slice(&ALGORITHM_ID);
        der.extend_from_slice(&[0x04, 0x37, 0x30, 0x35, 0x02, 0x01, 0x01, 0x04, 0x30]);
        der.extend_from_slice(&unhex(RFC6979_X));
        let key = EcdsaP384SigningKey::from_pkcs8_der(&der).unwrap();
        assert_eq!(key.verifying_key(), rfc_key().verifying_key());
    }

    #[test]
    fn keys_that_are_not_p384_keys_are_refused() {
        let key = rfc_key();
        let public = *key.verifying_key().as_sec1_bytes();
        // Compressed, truncated, over-long, wrong leading byte, off the curve.
        let mut compressed = public[..49].to_vec();
        compressed[0] = 0x02;
        assert!(EcdsaP384VerifyingKey::from_sec1_bytes(&compressed).is_err());
        assert!(EcdsaP384VerifyingKey::from_sec1_bytes(&public[..96]).is_err());
        assert!(EcdsaP384VerifyingKey::from_sec1_bytes(&[&public[..], &[0]].concat()).is_err());
        let mut hybrid = public;
        hybrid[0] = 0x06;
        assert!(EcdsaP384VerifyingKey::from_sec1_bytes(&hybrid).is_err());
        let mut off_curve = public;
        off_curve[96] ^= 0x01;
        assert!(EcdsaP384VerifyingKey::from_sec1_bytes(&off_curve).is_err());
        assert!(EcdsaP384VerifyingKey::from_sec1_bytes(&[0u8; 97]).is_err());
        // A P-256 point (65 bytes) and a P-521 point (133 bytes) have the wrong length.
        assert!(EcdsaP384VerifyingKey::from_sec1_bytes(&[4u8; 65]).is_err());
        assert!(EcdsaP384VerifyingKey::from_sec1_bytes(&[4u8; 133]).is_err());
        // A SubjectPublicKeyInfo naming P-256 (OID 1.2.840.10045.3.1.7) differs in the prefix.
        let mut p256_named = key.verifying_key().to_spki_der();
        p256_named[15..23].copy_from_slice(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]);
        assert!(EcdsaP384VerifyingKey::from_spki_der(&p256_named).is_err());
        // The public key is not a private key, and the private key is not a public key.
        assert!(EcdsaP384SigningKey::from_pkcs8_pem(&key.verifying_key().to_spki_pem()).is_err());
        assert!(EcdsaP384SigningKey::from_pkcs8_der(&key.verifying_key().to_spki_der()).is_err());
        assert!(EcdsaP384VerifyingKey::from_spki_pem(&key.to_pkcs8_pem()).is_err());
        // Scalars outside [1, n - 1].
        assert!(EcdsaP384SigningKey::from_scalar_bytes(&[0u8; 48]).is_err());
        assert!(EcdsaP384SigningKey::from_scalar_bytes(&ORDER).is_err());
        assert!(EcdsaP384SigningKey::from_scalar_bytes(&[0xffu8; 48]).is_err());
    }

    #[test]
    fn a_pkcs8_key_whose_stored_point_is_wrong_is_refused() {
        let key = rfc_key();
        let mut der = pem_decode(&key.to_pkcs8_pem(), PEM_PRIVATE_LABEL).unwrap();
        assert!(EcdsaP384SigningKey::from_pkcs8_der(&der).is_ok());
        let last = der.len() - 1;
        der[last] ^= 0x01;
        assert!(EcdsaP384SigningKey::from_pkcs8_der(&der).is_err());
        // Trailing bytes after the structure.
        der[last] ^= 0x01;
        der.push(0);
        assert!(EcdsaP384SigningKey::from_pkcs8_der(&der).is_err());
    }

    #[test]
    fn base64_is_strict() {
        assert_eq!(base64_decode("TWFu"), Some(b"Man".to_vec()));
        assert_eq!(base64_decode("TWE="), Some(b"Ma".to_vec()));
        assert_eq!(base64_decode("TQ=="), Some(b"M".to_vec()));
        assert_eq!(base64_decode(""), Some(Vec::new()));
        for bad in [
            "TWF", "TWFu=", "TQ=", "T===", "TW=u", "TWF-", "TWF_", "TW F", "TR==", "TWF=",
        ] {
            assert_eq!(base64_decode(bad), None, "{bad}");
        }
        for data in [&b""[..], b"a", b"ab", b"abc", b"abcd", &[0xff; 100]] {
            assert_eq!(base64_decode(&base64_encode(data)).as_deref(), Some(data));
        }
    }
}
