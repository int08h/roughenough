//! ECDSA over NIST P-384 with SHA-384, in the encodings of `doc/P384-SPEC-DELTA.md`.
//!
//! - A public key is 52 bytes: the 49-byte SEC1 compressed point followed by three zero bytes.
//! - A signature is 96 bytes: `r` then `s`, each a 48-byte big-endian integer.
//! - Every signature has `s <= floor(n / 2)` ("low-s"), so each one has a single valid
//!   encoding. [`SigningKey::sign`] always produces that form and [`verify`] rejects the other.

use std::fmt::{Debug, Formatter};

use aws_lc_rs::hkdf::{HKDF_SHA384, KeyType, Salt};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P384_SHA384_FIXED, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
    ParsedPublicKey,
};
use zeroize::Zeroizing;

/// Length of an encoded public key: compressed point plus padding to a multiple of four
pub const PUBLIC_KEY_LEN: usize = 52;
/// Length of an encoded signature: `r || s`
pub const SIGNATURE_LEN: usize = 96;
/// Length of the seed a key is derived from
pub const SEED_LEN: usize = 32;

/// Length of a private scalar, and of each of r and s
pub const SCALAR_LEN: usize = 48;
const COMPRESSED_POINT_LEN: usize = 1 + SCALAR_LEN;
/// Length of a SEC1 uncompressed point: `0x04 || X || Y`
pub const UNCOMPRESSED_POINT_LEN: usize = 1 + 2 * SCALAR_LEN;
const WIDE_LEN: usize = 72;

/// Fixed HKDF `info` for [`SigningKey::from_seed`]. Changing it changes every derived key.
const SEED_LABEL: &[u8] = b"roughenough p384 seed to scalar v1";

/// n, the order of the P-384 base point
pub const ORDER: [u8; SCALAR_LEN] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf,
    0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73,
];

/// floor(n / 2), the largest `s` a signature may carry
pub const HALF_ORDER: [u8; SCALAR_LEN] = [
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xe3, 0xb1, 0xa6, 0xc0, 0xfa, 0x1b, 0x96, 0xef,
    0xac, 0x0d, 0x06, 0xd9, 0x24, 0x58, 0x53, 0xbd, 0x76, 0x76, 0x0c, 0xb5, 0x66, 0x62, 0x94, 0xb9,
];

/// Why [`verify`] rejected a signature
#[derive(thiserror::Error, Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyError {
    #[error("signature is {0} bytes, expected {SIGNATURE_LEN}")]
    SignatureLength(usize),

    #[error("signature has s greater than half the group order")]
    HighS,

    #[error("public key is {0} bytes, expected {PUBLIC_KEY_LEN}")]
    KeyLength(usize),

    #[error("public key padding is not zero")]
    KeyPadding,

    #[error("public key prefix is 0x{0:02x}, expected 0x02 or 0x03")]
    KeyPrefix(u8),

    #[error("public key is not a point on P-384")]
    KeyNotOnCurve,

    #[error("signature does not verify")]
    BadSignature,
}

/// A P-384 private key and its encoded public key
pub struct SigningKey {
    // AWS-LC holds the scalar and clears it when the key is freed (OPENSSL_free zeroes
    // every allocation it releases), so no copy of it is kept here
    key_pair: EcdsaKeyPair,
    public_key: [u8; PUBLIC_KEY_LEN],
}

impl SigningKey {
    /// A key with a fresh random scalar
    pub fn generate() -> SigningKey {
        let key_pair = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_FIXED_SIGNING)
            .expect("P-384 key generation failed");
        SigningKey::from_key_pair(key_pair)
    }

    /// The key derived from `seed`: HKDF-SHA-384 expands the seed to 72 bytes, which are read
    /// as a big-endian integer `v`, and the private scalar is `(v mod (n - 1)) + 1`.
    ///
    /// Deriving from a 32-byte seed keeps the stored secret the same size and format as the
    /// Ed25519 seed it replaces, which simplifies experimenting with this variant. A 32-byte
    /// seed holds less entropy than a P-384 scalar, so this choice is provisional and will be
    /// revisited.
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> SigningKey {
        let scalar = scalar_from_seed(seed);
        SigningKey::from_scalar(&scalar).expect("a scalar in [1, n - 1] is a valid private key")
    }

    /// The key whose private scalar is the big-endian integer `scalar`. Fails unless
    /// `1 <= scalar <= n - 1`.
    pub fn from_scalar(scalar: &[u8; SCALAR_LEN]) -> Result<SigningKey, InvalidScalar> {
        // RFC 5915 ECPrivateKey without the optional public key, which AWS-LC then computes:
        //   SEQUENCE { INTEGER 1, OCTET STRING scalar, [0] { OID secp384r1 } }
        const DER_PREFIX: [u8; 7] = [0x30, 0x3e, 0x02, 0x01, 0x01, 0x04, 0x30];
        const DER_SUFFIX: [u8; 9] = [0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
        const DER_LEN: usize = DER_PREFIX.len() + SCALAR_LEN + DER_SUFFIX.len();

        let mut der = Zeroizing::new([0u8; DER_LEN]);
        let scalar_end = DER_PREFIX.len() + SCALAR_LEN;
        der[..DER_PREFIX.len()].copy_from_slice(&DER_PREFIX);
        der[DER_PREFIX.len()..scalar_end].copy_from_slice(scalar);
        der[scalar_end..].copy_from_slice(&DER_SUFFIX);

        let key_pair =
            EcdsaKeyPair::from_private_key_der(&ECDSA_P384_SHA384_FIXED_SIGNING, der.as_ref())
                .map_err(|_| InvalidScalar)?;
        Ok(SigningKey::from_key_pair(key_pair))
    }

    fn from_key_pair(key_pair: EcdsaKeyPair) -> SigningKey {
        let uncompressed = key_pair.public_key().as_ref();
        let public_key = public_key_from_uncompressed(uncompressed)
            .expect("the library's own public key is a valid uncompressed point");

        SigningKey {
            key_pair,
            public_key,
        }
    }

    pub fn public_key(&self) -> &[u8; PUBLIC_KEY_LEN] {
        &self.public_key
    }

    /// The public key as a SEC1 uncompressed point, the form SSH and PKCS#11 exchange
    pub fn uncompressed_public_key(&self) -> [u8; UNCOMPRESSED_POINT_LEN] {
        let mut point = [0u8; UNCOMPRESSED_POINT_LEN];
        point.copy_from_slice(self.key_pair.public_key().as_ref());
        point
    }

    /// Signs `message` (hashed with SHA-384) and returns the low-s signature.
    ///
    /// AWS-LC picks the per-signature nonce from its random generator mixed with a hash of
    /// the private key and the message digest, so a repeated or predictable random output
    /// alone does not repeat a nonce.
    pub fn sign(&self, message: &[u8]) -> [u8; SIGNATURE_LEN] {
        let rng = SystemRandom::new();
        let library_signature = self
            .key_pair
            .sign(&rng, message)
            .expect("P-384 signing failed");

        let mut signature = [0u8; SIGNATURE_LEN];
        signature.copy_from_slice(library_signature.as_ref());
        normalize_s(&mut signature);
        signature
    }
}

impl Debug for SigningKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningKey")
            .field(
                "public_key",
                &roughenough_protocol::util::as_hex(&self.public_key),
            )
            .finish_non_exhaustive()
    }
}

#[derive(thiserror::Error, Debug, Clone, Copy, PartialEq, Eq)]
#[error("private scalar is not in [1, n - 1]")]
pub struct InvalidScalar;

/// Requests [`WIDE_LEN`] bytes of HKDF output
struct WideLen;

impl KeyType for WideLen {
    fn len(&self) -> usize {
        WIDE_LEN
    }
}

/// The private scalar [`SigningKey::from_seed`] derives from `seed`. Exposed for backends
/// that hand the key to a device instead of holding it.
pub fn scalar_from_seed(seed: &[u8; SEED_LEN]) -> Zeroizing<[u8; SCALAR_LEN]> {
    let mut wide = Zeroizing::new([0u8; WIDE_LEN]);
    let salt = Salt::new(HKDF_SHA384, &[]);
    let pseudorandom_key = salt.extract(seed);
    let output = pseudorandom_key
        .expand(&[SEED_LABEL], WideLen)
        .expect("72 bytes is within the HKDF-SHA-384 output limit");
    output
        .fill(wide.as_mut())
        .expect("output buffer matches the requested length");

    scalar_from_wide(&wide)
}

/// The 52-byte encoding of a public key given as a SEC1 uncompressed point. Fails when
/// `point` is not `0x04 || X || Y` for a point on the curve.
pub fn public_key_from_uncompressed(point: &[u8]) -> Result<[u8; PUBLIC_KEY_LEN], VerifyError> {
    if point.len() != UNCOMPRESSED_POINT_LEN {
        return Err(VerifyError::KeyLength(point.len()));
    }
    if point[0] != 0x04 {
        return Err(VerifyError::KeyPrefix(point[0]));
    }
    ParsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, point)
        .map_err(|_| VerifyError::KeyNotOnCurve)?;

    let x = &point[1..1 + SCALAR_LEN];
    let y_is_odd = point[UNCOMPRESSED_POINT_LEN - 1] & 1 == 1;

    let mut public_key = [0u8; PUBLIC_KEY_LEN];
    public_key[0] = if y_is_odd { 0x03 } else { 0x02 };
    public_key[1..COMPRESSED_POINT_LEN].copy_from_slice(x);
    Ok(public_key)
}

/// `(wide mod (n - 1)) + 1`: a scalar in `[1, n - 1]` with bias below 2^-190.
fn scalar_from_wide(wide: &[u8; WIDE_LEN]) -> Zeroizing<[u8; SCALAR_LEN]> {
    let mut modulus = ORDER;
    modulus[SCALAR_LEN - 1] -= 1;

    // Binary long division, one input bit at a time. The remainder needs one byte more
    // than the modulus to hold the shifted value before it is reduced.
    let mut remainder = Zeroizing::new([0u8; SCALAR_LEN + 1]);
    for byte in wide.iter() {
        for bit_index in (0..8).rev() {
            let bit = (byte >> bit_index) & 1;
            shift_left_one_bit(&mut remainder, bit);
            subtract_if_not_less(&mut remainder, &modulus);
        }
    }

    let mut carry = 1u16;
    for byte in remainder.iter_mut().rev() {
        let sum = u16::from(*byte) + carry;
        *byte = sum as u8;
        carry = sum >> 8;
    }

    let mut scalar = Zeroizing::new([0u8; SCALAR_LEN]);
    scalar.copy_from_slice(&remainder[1..]);
    scalar
}

fn shift_left_one_bit(value: &mut [u8; SCALAR_LEN + 1], low_bit: u8) {
    let mut carry = low_bit;
    for byte in value.iter_mut().rev() {
        let shifted_out = *byte >> 7;
        *byte = (*byte << 1) | carry;
        carry = shifted_out;
    }
}

/// `value -= modulus` when `value >= modulus`. The secret seed drives `value`, so the choice
/// is made with a mask instead of a branch.
fn subtract_if_not_less(value: &mut [u8; SCALAR_LEN + 1], modulus: &[u8; SCALAR_LEN]) {
    let mut difference = Zeroizing::new([0u8; SCALAR_LEN + 1]);
    let mut borrow = 0u16;
    for index in (0..=SCALAR_LEN).rev() {
        let modulus_byte = if index == 0 { 0 } else { modulus[index - 1] };
        let wide_difference = u16::from(value[index])
            .wrapping_sub(u16::from(modulus_byte))
            .wrapping_sub(borrow);
        difference[index] = wide_difference as u8;
        borrow = (wide_difference >> 8) & 1;
    }

    // borrow == 0 means value >= modulus: keep the difference
    let keep_difference = (borrow as u8).wrapping_sub(1);
    for (byte, difference_byte) in value.iter_mut().zip(difference.iter()) {
        *byte = (difference_byte & keep_difference) | (*byte & !keep_difference);
    }
}

/// True when the signature's `s` is at most `floor(n / 2)`
pub fn is_low_s(signature: &[u8; SIGNATURE_LEN]) -> bool {
    signature[SCALAR_LEN..] <= HALF_ORDER[..]
}

/// Replaces a high `s` with `n - s`, which verifies under the same key and message. Needs no
/// private key, so it also applies to signatures made by a device the caller does not control.
pub fn normalize_s(signature: &mut [u8; SIGNATURE_LEN]) {
    if !is_low_s(signature) {
        negate_s(signature);
    }
}

/// Replaces `s` with `n - s`, turning a signature into its other valid form. `s` must be
/// in `[1, n - 1]`.
pub fn negate_s(signature: &mut [u8; SIGNATURE_LEN]) {
    let s = &mut signature[SCALAR_LEN..];
    let mut borrow = 0u16;
    for index in (0..SCALAR_LEN).rev() {
        let wide_difference = u16::from(ORDER[index])
            .wrapping_sub(u16::from(s[index]))
            .wrapping_sub(borrow);
        s[index] = wide_difference as u8;
        borrow = (wide_difference >> 8) & 1;
    }
}

/// Verifies `signature` over `message` under `public_key`, applying every strict rule of the
/// specification: exact lengths, low-s, zero key padding, a compressed-point prefix, and a
/// point on the curve.
pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), VerifyError> {
    let signature: &[u8; SIGNATURE_LEN] = signature
        .try_into()
        .map_err(|_| VerifyError::SignatureLength(signature.len()))?;
    if !is_low_s(signature) {
        return Err(VerifyError::HighS);
    }

    let point = compressed_point(public_key)?;
    let parsed_key = ParsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, point)
        .map_err(|_| VerifyError::KeyNotOnCurve)?;

    // The library rejects r and s that are zero or not below n
    parsed_key
        .verify_sig(message, signature)
        .map_err(|_| VerifyError::BadSignature)
}

/// Checks the encoding rules of a public key that need no curve arithmetic, and returns the
/// 49-byte compressed point inside it
fn compressed_point(public_key: &[u8]) -> Result<&[u8], VerifyError> {
    if public_key.len() != PUBLIC_KEY_LEN {
        return Err(VerifyError::KeyLength(public_key.len()));
    }

    let (point, padding) = public_key.split_at(COMPRESSED_POINT_LEN);
    if padding.iter().any(|byte| *byte != 0) {
        return Err(VerifyError::KeyPadding);
    }
    if point[0] != 0x02 && point[0] != 0x03 {
        return Err(VerifyError::KeyPrefix(point[0]));
    }

    Ok(point)
}

/// Checks that `public_key` is a validly encoded key: the encoding rules and a point on the
/// curve
pub fn validate_public_key(public_key: &[u8]) -> Result<(), VerifyError> {
    let point = compressed_point(public_key)?;
    ParsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, point)
        .map(|_| ())
        .map_err(|_| VerifyError::KeyNotOnCurve)
}

#[cfg(test)]
mod tests {
    use data_encoding::HEXLOWER_PERMISSIVE;

    use super::*;

    const NIST_SIGVER: &str = include_str!("../testdata/nist-186-4-p384-sha384-sigver.rsp");
    const NIST_SIGGEN: &str = include_str!("../testdata/nist-186-4-p384-sha384-siggen.txt");

    fn unhex(value: &str) -> Vec<u8> {
        HEXLOWER_PERMISSIVE.decode(value.as_bytes()).unwrap()
    }

    fn unhex_array<const N: usize>(value: &str) -> [u8; N] {
        unhex(value).try_into().unwrap()
    }

    /// One `name = value` record group of a NIST response file
    struct NistVector {
        fields: Vec<(String, String)>,
    }

    impl NistVector {
        fn get(&self, name: &str) -> &str {
            let field = self.fields.iter().find(|(key, _)| key == name);
            &field.unwrap_or_else(|| panic!("no {name} field")).1
        }

        fn public_key(&self) -> [u8; PUBLIC_KEY_LEN] {
            let x = unhex(self.get("Qx"));
            let y = unhex(self.get("Qy"));
            let mut key = [0u8; PUBLIC_KEY_LEN];
            key[0] = if y[y.len() - 1] & 1 == 1 { 0x03 } else { 0x02 };
            key[1..COMPRESSED_POINT_LEN].copy_from_slice(&x);
            key
        }

        fn signature(&self) -> [u8; SIGNATURE_LEN] {
            let mut signature = [0u8; SIGNATURE_LEN];
            signature[..SCALAR_LEN].copy_from_slice(&unhex(self.get("R")));
            signature[SCALAR_LEN..].copy_from_slice(&unhex(self.get("S")));
            signature
        }
    }

    fn nist_vectors(file: &str) -> Vec<NistVector> {
        let mut vectors = Vec::new();
        let mut fields = Vec::new();
        for line in file.lines() {
            match line.split_once(" = ") {
                Some((name, value)) => fields.push((name.to_string(), value.to_string())),
                None if !fields.is_empty() => {
                    vectors.push(NistVector {
                        fields: std::mem::take(&mut fields),
                    });
                }
                None => {}
            }
        }
        if !fields.is_empty() {
            vectors.push(NistVector { fields });
        }
        vectors
    }

    fn high_s_twin(signature: &[u8; SIGNATURE_LEN]) -> [u8; SIGNATURE_LEN] {
        assert!(is_low_s(signature));
        let mut twin = *signature;
        negate_s(&mut twin);
        twin
    }

    #[test]
    fn nist_signature_verification_vectors() {
        let vectors = nist_vectors(NIST_SIGVER);
        assert_eq!(vectors.len(), 15);

        let mut accepted = 0;
        for vector in &vectors {
            let message = unhex(vector.get("Msg"));
            let should_pass = vector.get("Result").starts_with('P');

            // NIST signatures predate the low-s rule; normalizing does not change validity
            let mut signature = vector.signature();
            normalize_s(&mut signature);

            let result = verify(&vector.public_key(), &message, &signature);
            assert_eq!(result.is_ok(), should_pass, "{}", vector.get("Result"));
            accepted += usize::from(should_pass);
        }
        assert!(accepted > 0, "the file must contain passing vectors");
    }

    #[test]
    fn nist_signature_generation_vectors() {
        let vectors = nist_vectors(NIST_SIGGEN);
        assert_eq!(vectors.len(), 15);

        for vector in &vectors {
            let key = SigningKey::from_scalar(&unhex_array(vector.get("d"))).unwrap();
            assert_eq!(key.public_key(), &vector.public_key());

            // The published signature for this key and message verifies
            let message = unhex(vector.get("Msg"));
            let mut published = vector.signature();
            normalize_s(&mut published);
            assert_eq!(verify(key.public_key(), &message, &published), Ok(()));

            // The signer's nonce is randomized, so its output is checked by verifying it
            let signature = key.sign(&message);
            assert_eq!(verify(key.public_key(), &message, &signature), Ok(()));
        }
    }

    // Expected values computed independently with Python: HKDF from the `cryptography`
    // package, integer arithmetic for the reduction, and its P-384 point multiplication
    #[test]
    fn seed_derivation_is_pinned() {
        let seed: [u8; 32] = std::array::from_fn(|i| i as u8);
        let expected = unhex_array::<PUBLIC_KEY_LEN>(
            "03e72c748bafbb66da44a27b0771b9a0c357d209c8e169a41e6219e015d13f86\
             14a4d9b4d5bfed4528cd017658e5e89189000000",
        );
        assert_eq!(SigningKey::from_seed(&seed).public_key(), &expected);
        assert_eq!(SigningKey::from_seed(&seed).public_key(), &expected);

        let expected = unhex_array::<PUBLIC_KEY_LEN>(
            "0262b73b7ccc50f2d4167a38461b2f60425f85e5c178eb6b8904e2517f913069\
             ad1ae7dc6a64a3957354bf58b158f9e56f000000",
        );
        assert_eq!(SigningKey::from_seed(&[0xa5; 32]).public_key(), &expected);
    }

    #[test]
    fn wide_values_reduce_into_the_scalar_range() {
        let order_minus_two = "ffffffffffffffffffffffffffffffffffffffffffffffff\
                               c7634d81f4372ddf581a0db248b0a77aecec196accc52971";
        let order_minus_one = "ffffffffffffffffffffffffffffffffffffffffffffffff\
                               c7634d81f4372ddf581a0db248b0a77aecec196accc52972";
        let one = format!("{:0>96}", "1");
        let two = format!("{:0>96}", "2");

        // (wide input as 144 hex digits, expected scalar)
        let cases = [
            ("0".repeat(144), one.clone()),
            (format!("{:0>144}", "1"), two.clone()),
            (
                format!("{:0>144}", order_minus_two),
                order_minus_one.to_string(),
            ),
            (format!("{:0>144}", order_minus_one), one),
            (
                "f".repeat(144),
                "389cb27e0bc8d220a7e5f24db74f58851313e695333ad68e\
                 000000000000000000000000000000000000000000000000"
                    .to_string(),
            ),
            (
                format!(
                    "{:0>144}",
                    "3038fffffffffffffffffffffffffffffffffffffffffffff55603a49fb9b8e3\
                     173f805e7a534ebc56cb0555af2c8fab9a69"
                ),
                format!("{:0>96}", "8"),
            ),
        ];

        for (wide_hex, expected_hex) in cases {
            let wide = unhex_array::<WIDE_LEN>(&wide_hex);
            let scalar = scalar_from_wide(&wide);
            assert_eq!(
                scalar.as_ref(),
                unhex(&expected_hex).as_slice(),
                "{wide_hex}"
            );
        }
    }

    #[test]
    fn scalars_outside_the_valid_range_are_rejected() {
        assert!(SigningKey::from_scalar(&[0u8; SCALAR_LEN]).is_err());
        assert!(SigningKey::from_scalar(&ORDER).is_err());
        assert!(SigningKey::from_scalar(&[0xff; SCALAR_LEN]).is_err());
    }

    #[test]
    fn every_signature_is_low_s() {
        let key = SigningKey::generate();
        for round in 0u32..500 {
            let message = round.to_le_bytes();
            let signature = key.sign(&message);
            assert!(is_low_s(&signature), "round {round}");
            assert_eq!(verify(key.public_key(), &message, &signature), Ok(()));
        }
    }

    #[test]
    fn high_s_twin_is_rejected_until_normalized() {
        let key = SigningKey::generate();
        let message = b"malleability";
        let signature = key.sign(message);

        let mut twin = high_s_twin(&signature);
        assert_ne!(twin, signature);
        assert_eq!(
            verify(key.public_key(), message, &twin),
            Err(VerifyError::HighS)
        );

        normalize_s(&mut twin);
        assert_eq!(twin, signature);
        assert_eq!(verify(key.public_key(), message, &twin), Ok(()));
    }

    #[test]
    fn s_equal_to_half_the_order_counts_as_low() {
        let mut signature = [0u8; SIGNATURE_LEN];
        signature[SCALAR_LEN..].copy_from_slice(&HALF_ORDER);
        assert!(is_low_s(&signature));

        signature[SIGNATURE_LEN - 1] += 1;
        assert!(!is_low_s(&signature));
    }

    #[test]
    fn wrong_signature_length_is_rejected() {
        let key = SigningKey::generate();
        let signature = key.sign(b"message");

        for length in [0, SIGNATURE_LEN - 1, SIGNATURE_LEN + 1] {
            let mut resized = signature.to_vec();
            resized.resize(length, 0);
            assert_eq!(
                verify(key.public_key(), b"message", &resized),
                Err(VerifyError::SignatureLength(length))
            );
        }
    }

    #[test]
    fn wrong_key_length_is_rejected() {
        let key = SigningKey::generate();
        let signature = key.sign(b"message");

        // The bare 49-byte compressed point, without padding, is not a valid key
        for length in [
            0,
            COMPRESSED_POINT_LEN,
            PUBLIC_KEY_LEN - 1,
            PUBLIC_KEY_LEN + 1,
        ] {
            let mut resized = key.public_key().to_vec();
            resized.resize(length, 0);
            assert_eq!(
                verify(&resized, b"message", &signature),
                Err(VerifyError::KeyLength(length))
            );
        }
    }

    #[test]
    fn nonzero_key_padding_is_rejected() {
        let key = SigningKey::generate();
        let signature = key.sign(b"message");

        for padding_index in COMPRESSED_POINT_LEN..PUBLIC_KEY_LEN {
            let mut public_key = *key.public_key();
            public_key[padding_index] = 1;
            assert_eq!(
                verify(&public_key, b"message", &signature),
                Err(VerifyError::KeyPadding)
            );
        }
    }

    #[test]
    fn key_prefix_other_than_compressed_is_rejected() {
        let key = SigningKey::generate();
        let signature = key.sign(b"message");

        // 0x04 marks an uncompressed point and 0x00 the point at infinity
        for prefix in [0x00, 0x01, 0x04, 0x06, 0x07, 0xff] {
            let mut public_key = *key.public_key();
            public_key[0] = prefix;
            assert_eq!(
                verify(&public_key, b"message", &signature),
                Err(VerifyError::KeyPrefix(prefix))
            );
        }
    }

    #[test]
    fn point_not_on_the_curve_is_rejected() {
        let key = SigningKey::generate();
        let signature = key.sign(b"message");

        // x = 1 gives a right-hand side of the curve equation with no square root (checked
        // with Euler's criterion), and an x at or above the field prime is never valid
        let mut no_square_root = [0u8; PUBLIC_KEY_LEN];
        no_square_root[0] = 0x02;
        no_square_root[COMPRESSED_POINT_LEN - 1] = 1;
        let mut oversized_x = [0xffu8; PUBLIC_KEY_LEN];
        oversized_x[0] = 0x02;
        oversized_x[COMPRESSED_POINT_LEN..].fill(0);

        for public_key in [no_square_root, oversized_x] {
            assert_eq!(
                verify(&public_key, b"message", &signature),
                Err(VerifyError::KeyNotOnCurve)
            );
            assert_eq!(
                validate_public_key(&public_key),
                Err(VerifyError::KeyNotOnCurve)
            );
        }
        assert_eq!(validate_public_key(key.public_key()), Ok(()));
    }

    #[test]
    fn zero_and_oversized_signature_integers_are_rejected() {
        let key = SigningKey::generate();
        let signature = key.sign(b"message");

        let mut zero_r = signature;
        zero_r[..SCALAR_LEN].fill(0);
        let mut zero_s = signature;
        zero_s[SCALAR_LEN..].fill(0);
        let mut oversized_r = signature;
        oversized_r[..SCALAR_LEN].copy_from_slice(&ORDER);

        for tampered in [zero_r, zero_s, oversized_r] {
            assert_eq!(
                verify(key.public_key(), b"message", &tampered),
                Err(VerifyError::BadSignature)
            );
        }
    }

    #[test]
    fn wrong_message_or_key_fails() {
        let key = SigningKey::generate();
        let other = SigningKey::generate();
        let signature = key.sign(b"message");

        assert_eq!(
            verify(key.public_key(), b"massage", &signature),
            Err(VerifyError::BadSignature)
        );
        assert_eq!(
            verify(other.public_key(), b"message", &signature),
            Err(VerifyError::BadSignature)
        );
    }

    #[test]
    fn uncompressed_point_converts_to_the_padded_compressed_key() {
        let key = SigningKey::generate();
        let uncompressed = key.uncompressed_public_key();
        assert_eq!(
            public_key_from_uncompressed(&uncompressed),
            Ok(*key.public_key())
        );

        let compressed = &key.public_key()[..COMPRESSED_POINT_LEN];
        assert_eq!(
            public_key_from_uncompressed(compressed),
            Err(VerifyError::KeyLength(COMPRESSED_POINT_LEN))
        );

        let mut wrong_prefix = uncompressed;
        wrong_prefix[0] = 0x02;
        assert_eq!(
            public_key_from_uncompressed(&wrong_prefix),
            Err(VerifyError::KeyPrefix(0x02))
        );

        let mut off_curve = uncompressed;
        off_curve[UNCOMPRESSED_POINT_LEN - 1] ^= 1;
        assert_eq!(
            public_key_from_uncompressed(&off_curve),
            Err(VerifyError::KeyNotOnCurve)
        );
    }

    #[test]
    fn seed_scalar_matches_the_key_derived_from_the_seed() {
        let seed = [0x2a; SEED_LEN];
        let scalar = scalar_from_seed(&seed);
        // Computed independently with Python, as for `seed_derivation_is_pinned`
        let expected = unhex(
            "2188ff30d2bd18f4c0bce3f56786168fa29ab9cca660860506a94535b89d1294\
             50044d2b272e071b31be299ceed678f9",
        );
        assert_eq!(scalar.as_ref(), expected.as_slice());

        let from_scalar = SigningKey::from_scalar(&scalar).unwrap();
        assert_eq!(
            from_scalar.public_key(),
            SigningKey::from_seed(&seed).public_key()
        );
    }

    #[test]
    fn debug_output_has_no_private_material() {
        let scalar = [0x5a; SCALAR_LEN];
        let key = SigningKey::from_scalar(&scalar).unwrap();
        let debug = format!("{key:?}");

        assert!(debug.contains("public_key"), "{debug}");
        assert!(!debug.contains("5a5a5a5a"), "{debug}");
    }
}
