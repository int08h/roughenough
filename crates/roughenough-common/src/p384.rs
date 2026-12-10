//! ECDSA over NIST P-384 with SHA-384, in the encodings of `doc/P384-SPEC-DELTA.md`.
//!
//! - A public key is 52 bytes: the 49-byte SEC1 compressed point followed by three zero bytes.
//! - A signature is 96 bytes: `r` then `s`, each a 48-byte big-endian integer.
//! - Every signature has `s <= floor(n / 2)` ("low-s"), so each one has a single valid
//!   encoding. Signers produce that form ([`normalize_s`]) and [`verify`] rejects the other.
//!
//! This module verifies and encodes. Signing lives in the keys crate, next to the private
//! key material.

use aws_lc_rs::hkdf::{HKDF_SHA384, KeyType, Salt};
use aws_lc_rs::signature::{ECDSA_P384_SHA384_FIXED, ParsedPublicKey};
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

/// Fixed HKDF `info` for [`scalar_from_seed`]. Changing it changes every derived key.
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

/// The private scalar derived from `seed`: HKDF-SHA-384 expands the seed to 72 bytes, which
/// are read as a big-endian integer `v`, and the scalar is `(v mod (n - 1)) + 1`.
///
/// Deriving from a 32-byte seed keeps the stored secret the same size and format as the
/// Ed25519 seed it replaces, which simplifies experimenting with this variant. A 32-byte
/// seed holds less entropy than a P-384 scalar, so this choice is provisional and will be
/// revisited.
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
    let signature = strict_signature(signature)?;
    let key = VerifyingKey::new(public_key)?;
    key.verify_strict_signature(message, signature)
}

/// The length and low-s rules, which need neither the key nor the message
fn strict_signature(signature: &[u8]) -> Result<&[u8; SIGNATURE_LEN], VerifyError> {
    let signature: &[u8; SIGNATURE_LEN] = signature
        .try_into()
        .map_err(|_| VerifyError::SignatureLength(signature.len()))?;
    if !is_low_s(signature) {
        return Err(VerifyError::HighS);
    }
    Ok(signature)
}

/// A public key that has passed the encoding rules and the curve check.
///
/// Decompressing the point takes about a seventh of a verification, so a verifier that
/// sees the same key repeatedly keeps one of these instead of the 52 bytes.
#[derive(Clone, Debug)]
pub struct VerifyingKey {
    parsed: ParsedPublicKey,
}

impl VerifyingKey {
    /// Fails unless `public_key` is a validly encoded key: 52 bytes, zero padding, a
    /// compressed-point prefix, and a point on the curve
    pub fn new(public_key: &[u8]) -> Result<VerifyingKey, VerifyError> {
        let point = compressed_point(public_key)?;
        let parsed = ParsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, point)
            .map_err(|_| VerifyError::KeyNotOnCurve)?;
        Ok(VerifyingKey { parsed })
    }

    /// Verifies `signature` over `message` with the same strict rules as [`verify`]
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), VerifyError> {
        let signature = strict_signature(signature)?;
        self.verify_strict_signature(message, signature)
    }

    fn verify_strict_signature(
        &self,
        message: &[u8],
        signature: &[u8; SIGNATURE_LEN],
    ) -> Result<(), VerifyError> {
        // The library rejects r and s that are zero or not below n
        self.parsed
            .verify_sig(message, signature)
            .map_err(|_| VerifyError::BadSignature)
    }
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
    VerifyingKey::new(public_key)?;
    Ok(())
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

    /// The public key, uncompressed point, message, and low-s signature of the first NIST
    /// signing vector
    struct Signed {
        public_key: [u8; PUBLIC_KEY_LEN],
        uncompressed: [u8; UNCOMPRESSED_POINT_LEN],
        message: Vec<u8>,
        signature: [u8; SIGNATURE_LEN],
    }

    fn signed_fixture() -> Signed {
        let vectors = nist_vectors(NIST_SIGGEN);
        let vector = &vectors[0];

        let mut uncompressed = [0x04u8; UNCOMPRESSED_POINT_LEN];
        uncompressed[1..1 + SCALAR_LEN].copy_from_slice(&unhex(vector.get("Qx")));
        uncompressed[1 + SCALAR_LEN..].copy_from_slice(&unhex(vector.get("Qy")));

        let mut signature = vector.signature();
        normalize_s(&mut signature);

        Signed {
            public_key: vector.public_key(),
            uncompressed,
            message: unhex(vector.get("Msg")),
            signature,
        }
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
        let mut rejected_high_s = 0;
        for vector in &vectors {
            let message = unhex(vector.get("Msg"));
            let should_pass = vector.get("Result").starts_with('P');

            // NIST signatures predate the low-s rule; normalizing does not change validity
            let original = vector.signature();
            let mut signature = original;
            normalize_s(&mut signature);

            if !is_low_s(&original) {
                let strict = verify(&vector.public_key(), &message, &original);
                assert_eq!(strict, Err(VerifyError::HighS), "{}", vector.get("Result"));
                rejected_high_s += 1;
            }

            let result = verify(&vector.public_key(), &message, &signature);
            assert_eq!(result.is_ok(), should_pass, "{}", vector.get("Result"));
            accepted += usize::from(should_pass);
        }
        assert!(accepted > 0, "the file must contain passing vectors");
        assert!(rejected_high_s > 0, "the file must contain high-s vectors");
    }

    #[test]
    fn nist_published_signatures_verify() {
        let vectors = nist_vectors(NIST_SIGGEN);
        assert_eq!(vectors.len(), 15);

        for vector in &vectors {
            let message = unhex(vector.get("Msg"));
            let mut published = vector.signature();
            normalize_s(&mut published);
            assert_eq!(verify(&vector.public_key(), &message, &published), Ok(()));
        }
    }

    // Expected values computed independently with Python: HKDF from the `cryptography`
    // package and integer arithmetic for the reduction
    #[test]
    fn seed_derivation_is_pinned() {
        let scalar = scalar_from_seed(&[0x2a; SEED_LEN]);
        let expected = unhex(
            "2188ff30d2bd18f4c0bce3f56786168fa29ab9cca660860506a94535b89d1294\
             50044d2b272e071b31be299ceed678f9",
        );
        assert_eq!(scalar.as_ref(), expected.as_slice());

        let again = scalar_from_seed(&[0x2a; SEED_LEN]);
        assert_eq!(scalar.as_ref(), again.as_ref());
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
    fn high_s_twin_is_rejected_until_normalized() {
        let signed = signed_fixture();

        let mut twin = high_s_twin(&signed.signature);
        assert_ne!(twin, signed.signature);
        assert_eq!(
            verify(&signed.public_key, &signed.message, &twin),
            Err(VerifyError::HighS)
        );

        normalize_s(&mut twin);
        assert_eq!(twin, signed.signature);
        assert_eq!(verify(&signed.public_key, &signed.message, &twin), Ok(()));
    }

    #[test]
    fn verifying_key_applies_the_same_rules_as_verify() {
        let signed = signed_fixture();
        let key = VerifyingKey::new(&signed.public_key).unwrap();

        assert_eq!(key.verify(&signed.message, &signed.signature), Ok(()));
        assert_eq!(
            key.verify(b"massage", &signed.signature),
            Err(VerifyError::BadSignature)
        );
        assert_eq!(
            key.verify(&signed.message, &high_s_twin(&signed.signature)),
            Err(VerifyError::HighS)
        );
        assert_eq!(
            key.verify(&signed.message, &signed.signature[..SIGNATURE_LEN - 1]),
            Err(VerifyError::SignatureLength(SIGNATURE_LEN - 1))
        );

        let mut padded = signed.public_key;
        padded[PUBLIC_KEY_LEN - 1] = 1;
        assert_eq!(
            VerifyingKey::new(&padded).err(),
            Some(VerifyError::KeyPadding)
        );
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
        let signed = signed_fixture();
        let signature = signed.signature;

        for length in [0, SIGNATURE_LEN - 1, SIGNATURE_LEN + 1] {
            let mut resized = signature.to_vec();
            resized.resize(length, 0);
            assert_eq!(
                verify(&signed.public_key, &signed.message, &resized),
                Err(VerifyError::SignatureLength(length))
            );
        }
    }

    #[test]
    fn wrong_key_length_is_rejected() {
        let signed = signed_fixture();
        let signature = signed.signature;

        // The bare 49-byte compressed point, without padding, is not a valid key
        for length in [
            0,
            COMPRESSED_POINT_LEN,
            PUBLIC_KEY_LEN - 1,
            PUBLIC_KEY_LEN + 1,
        ] {
            let mut resized = signed.public_key.to_vec();
            resized.resize(length, 0);
            assert_eq!(
                verify(&resized, &signed.message, &signature),
                Err(VerifyError::KeyLength(length))
            );
        }
    }

    #[test]
    fn nonzero_key_padding_is_rejected() {
        let signed = signed_fixture();
        let signature = signed.signature;

        for padding_index in COMPRESSED_POINT_LEN..PUBLIC_KEY_LEN {
            let mut public_key = signed.public_key;
            public_key[padding_index] = 1;
            assert_eq!(
                verify(&public_key, &signed.message, &signature),
                Err(VerifyError::KeyPadding)
            );
        }
    }

    #[test]
    fn key_prefix_other_than_compressed_is_rejected() {
        let signed = signed_fixture();
        let signature = signed.signature;

        // 0x04 marks an uncompressed point and 0x00 the point at infinity
        for prefix in [0x00, 0x01, 0x04, 0x06, 0x07, 0xff] {
            let mut public_key = signed.public_key;
            public_key[0] = prefix;
            assert_eq!(
                verify(&public_key, &signed.message, &signature),
                Err(VerifyError::KeyPrefix(prefix))
            );
        }
    }

    #[test]
    fn point_not_on_the_curve_is_rejected() {
        let signed = signed_fixture();
        let signature = signed.signature;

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
                verify(&public_key, &signed.message, &signature),
                Err(VerifyError::KeyNotOnCurve)
            );
            assert_eq!(
                validate_public_key(&public_key),
                Err(VerifyError::KeyNotOnCurve)
            );
        }
        assert_eq!(validate_public_key(&signed.public_key), Ok(()));
    }

    #[test]
    fn key_validation_reports_the_rule_that_failed() {
        let signed = signed_fixture();

        let mut padded = signed.public_key;
        padded[PUBLIC_KEY_LEN - 1] = 1;
        assert_eq!(validate_public_key(&padded), Err(VerifyError::KeyPadding));

        let mut uncompressed_prefix = signed.public_key;
        uncompressed_prefix[0] = 0x04;
        assert_eq!(
            validate_public_key(&uncompressed_prefix),
            Err(VerifyError::KeyPrefix(0x04))
        );

        let short = &signed.public_key[..COMPRESSED_POINT_LEN];
        assert_eq!(
            validate_public_key(short),
            Err(VerifyError::KeyLength(COMPRESSED_POINT_LEN))
        );
    }

    #[test]
    fn zero_and_oversized_signature_integers_are_rejected() {
        let signed = signed_fixture();
        let signature = signed.signature;

        let mut zero_r = signature;
        zero_r[..SCALAR_LEN].fill(0);
        let mut zero_s = signature;
        zero_s[SCALAR_LEN..].fill(0);
        let mut oversized_r = signature;
        oversized_r[..SCALAR_LEN].copy_from_slice(&ORDER);

        for tampered in [zero_r, zero_s, oversized_r] {
            assert_eq!(
                verify(&signed.public_key, &signed.message, &tampered),
                Err(VerifyError::BadSignature)
            );
        }
    }

    #[test]
    fn wrong_message_or_key_fails() {
        let signed = signed_fixture();
        let signature = signed.signature;
        let other_vector = &nist_vectors(NIST_SIGGEN)[1];
        let other_key = other_vector.public_key();

        assert_eq!(
            verify(&signed.public_key, b"massage", &signature),
            Err(VerifyError::BadSignature)
        );
        assert_eq!(
            verify(&other_key, &signed.message, &signature),
            Err(VerifyError::BadSignature)
        );
    }

    #[test]
    fn uncompressed_point_converts_to_the_padded_compressed_key() {
        let signed = signed_fixture();
        let uncompressed = signed.uncompressed;
        assert_eq!(
            public_key_from_uncompressed(&uncompressed),
            Ok(signed.public_key)
        );

        let compressed = &signed.public_key[..COMPRESSED_POINT_LEN];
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
}
