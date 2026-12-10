//! The P-384 key pair behind the online key and the seed backends: key derivation and
//! signing through direct calls into AWS-LC, returning the protocol's tag types.
//!
//! Signing here makes no allocation on the Rust heap, which the safe aws-lc-rs API does
//! several times per signature. It is not allocation-free: for each signature AWS-LC
//! allocates the `ECDSA_SIG` and its two integers on the C heap, which Rust's global
//! allocator does not see, and frees them before `sign` returns. The two paths take the
//! same time; this one was chosen for the server's allocation-free steady state.

use std::fmt::{Debug, Formatter};
use std::ptr::{self, NonNull};

use roughenough_common::p384::{
    self, InvalidScalar, PUBLIC_KEY_LEN, SCALAR_LEN, SEED_LEN, SIGNATURE_LEN,
};
use roughenough_protocol::tags::{PublicKey, Signature};
use zeroize::Zeroizing;

const COMPRESSED_POINT_LEN: usize = 1 + SCALAR_LEN;
const SHA384_LEN: usize = 48;

// The primitive's encodings are written straight into the protocol's tag types
const _: () = assert!(PublicKey::SIZE == PUBLIC_KEY_LEN);
const _: () = assert!(Signature::SIZE == SIGNATURE_LEN);

/// An AWS-LC `EC_KEY` on P-384 holding a private key, with its encoded public key
pub(crate) struct KeyPair {
    // AWS-LC holds the scalar and clears it when the key is freed (OPENSSL_free zeroes
    // every allocation it releases), so no copy of it is kept here
    key: NonNull<aws_lc_sys::EC_KEY>,
    public_key: [u8; PUBLIC_KEY_LEN],
}

// SAFETY: the EC_KEY is owned exclusively by this value and is not tied to the thread that
// created it. After construction it is only read: ECDSA_do_sign takes a const EC_KEY.
#[allow(unsafe_code, reason = "moving an owned AWS-LC key between threads")]
unsafe impl Send for KeyPair {}

#[allow(
    unsafe_code,
    reason = "FFI into AWS-LC; invariants documented at each call site"
)]
impl KeyPair {
    /// A key with a fresh random scalar
    pub(crate) fn generate() -> KeyPair {
        // SAFETY: EC_KEY_new_by_curve_name returns an owned key or null. The null check
        // precedes every use, and ownership passes to the returned value, whose Drop frees it.
        let key = unsafe { aws_lc_sys::EC_KEY_new_by_curve_name(aws_lc_sys::NID_secp384r1) };
        let key = NonNull::new(key).expect("P-384 key allocation failed");
        let key_pair = KeyPair {
            key,
            public_key: [0; PUBLIC_KEY_LEN],
        };

        // SAFETY: the pointer is a live EC_KEY with its group set
        let generated = unsafe { aws_lc_sys::EC_KEY_generate_key(key_pair.key.as_ptr()) };
        assert_eq!(generated, 1, "P-384 key generation failed");

        key_pair.with_public_key()
    }

    /// The key whose scalar is [`p384::scalar_from_seed`] of `seed`
    pub(crate) fn from_seed(seed: &[u8; SEED_LEN]) -> KeyPair {
        let scalar = p384::scalar_from_seed(seed);
        KeyPair::from_scalar(&scalar).expect("a scalar in [1, n - 1] is a valid private key")
    }

    /// The key whose private scalar is the big-endian integer `scalar`. Fails unless
    /// `1 <= scalar <= n - 1`.
    pub(crate) fn from_scalar(scalar: &[u8; SCALAR_LEN]) -> Result<KeyPair, InvalidScalar> {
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

        let mut reader = aws_lc_sys::CBS {
            data: ptr::null(),
            len: 0,
        };

        // SAFETY: `reader` borrows `der`, which outlives both calls. EC_group_p384 returns a
        // static group. EC_KEY_parse_private_key returns an owned key or null and keeps no
        // pointer into `der`.
        let key = unsafe {
            aws_lc_sys::CBS_init(&mut reader, der.as_ptr(), der.len());
            aws_lc_sys::EC_KEY_parse_private_key(&mut reader, aws_lc_sys::EC_group_p384())
        };
        let key = NonNull::new(key).ok_or(InvalidScalar)?;
        let key_pair = KeyPair {
            key,
            public_key: [0; PUBLIC_KEY_LEN],
        };

        Ok(key_pair.with_public_key())
    }

    fn with_public_key(mut self) -> KeyPair {
        let mut compressed = [0u8; COMPRESSED_POINT_LEN];

        // SAFETY: the key is live and has a group and a public point, both borrowed only
        // for this call. The output buffer is exactly the length passed. A null BN_CTX
        // makes AWS-LC use a temporary one.
        let written = unsafe {
            let group = aws_lc_sys::EC_KEY_get0_group(self.key.as_ptr());
            let point = aws_lc_sys::EC_KEY_get0_public_key(self.key.as_ptr());
            aws_lc_sys::EC_POINT_point2oct(
                group,
                point,
                aws_lc_sys::point_conversion_form_t::POINT_CONVERSION_COMPRESSED,
                compressed.as_mut_ptr(),
                compressed.len(),
                ptr::null_mut(),
            )
        };
        assert_eq!(
            written, COMPRESSED_POINT_LEN,
            "P-384 public key export failed"
        );

        self.public_key[..COMPRESSED_POINT_LEN].copy_from_slice(&compressed);
        self
    }

    pub(crate) fn public_key(&self) -> PublicKey {
        PublicKey::from(self.public_key)
    }

    /// The public key as a SEC1 uncompressed point, `0x04 || X || Y`
    #[cfg(any(test, feature = "online-ssh-agent"))]
    pub(crate) fn uncompressed_public_key(&self) -> [u8; p384::UNCOMPRESSED_POINT_LEN] {
        let mut point = [0u8; p384::UNCOMPRESSED_POINT_LEN];

        // SAFETY: as for the compressed export in `with_public_key`; the output buffer is
        // exactly the length passed
        let written = unsafe {
            let group = aws_lc_sys::EC_KEY_get0_group(self.key.as_ptr());
            let public_point = aws_lc_sys::EC_KEY_get0_public_key(self.key.as_ptr());
            aws_lc_sys::EC_POINT_point2oct(
                group,
                public_point,
                aws_lc_sys::point_conversion_form_t::POINT_CONVERSION_UNCOMPRESSED,
                point.as_mut_ptr(),
                point.len(),
                ptr::null_mut(),
            )
        };
        assert_eq!(
            written,
            p384::UNCOMPRESSED_POINT_LEN,
            "P-384 public key export failed"
        );

        point
    }

    /// Signs `message` (hashed with SHA-384) and returns the low-s signature.
    ///
    /// AWS-LC picks the per-signature nonce from its random generator mixed with a hash of
    /// the private key and the message digest, so a repeated or predictable random output
    /// alone does not repeat a nonce.
    pub(crate) fn sign(&self, message: &[u8]) -> Signature {
        let mut digest = [0u8; SHA384_LEN];
        let mut signature = [0u8; SIGNATURE_LEN];
        let (r_out, s_out) = signature.split_at_mut(SCALAR_LEN);

        // SAFETY: `message` is readable for `message.len()` bytes, including zero, and
        // `digest` is the 48 bytes SHA384 writes. ECDSA_do_sign reads the digest and the
        // live key and returns an owned ECDSA_SIG or null; the null check precedes its use.
        // ECDSA_SIG_get0 lends r and s, which stay valid until ECDSA_SIG_free, called after
        // the last read. Each BN_bn2bin_padded writes exactly SCALAR_LEN bytes into a
        // buffer of that length.
        let exported = unsafe {
            aws_lc_sys::SHA384(message.as_ptr(), message.len(), digest.as_mut_ptr());

            let ecdsa_sig =
                aws_lc_sys::ECDSA_do_sign(digest.as_ptr(), digest.len(), self.key.as_ptr());
            assert!(!ecdsa_sig.is_null(), "P-384 signing failed");

            let mut r = ptr::null();
            let mut s = ptr::null();
            aws_lc_sys::ECDSA_SIG_get0(ecdsa_sig, &mut r, &mut s);
            let r_exported = aws_lc_sys::BN_bn2bin_padded(r_out.as_mut_ptr(), SCALAR_LEN, r);
            let s_exported = aws_lc_sys::BN_bn2bin_padded(s_out.as_mut_ptr(), SCALAR_LEN, s);
            aws_lc_sys::ECDSA_SIG_free(ecdsa_sig);

            r_exported == 1 && s_exported == 1
        };
        assert!(exported, "P-384 signature export failed");

        p384::normalize_s(&mut signature);
        Signature::from(signature)
    }
}

impl Drop for KeyPair {
    #[allow(unsafe_code, reason = "releasing the owned AWS-LC key")]
    fn drop(&mut self) {
        // SAFETY: the key was returned owned by AWS-LC and is freed exactly once, here
        unsafe { aws_lc_sys::EC_KEY_free(self.key.as_ptr()) }
    }
}

impl Debug for KeyPair {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyPair")
            .field("public_key", &self.public_key())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use data_encoding::HEXLOWER_PERMISSIVE;
    use roughenough_common::p384::{is_low_s, negate_s, verify};

    use super::*;

    const NIST_SIGGEN: &str =
        include_str!("../../../roughenough-common/testdata/nist-186-4-p384-sha384-siggen.txt");

    fn unhex(value: &str) -> Vec<u8> {
        HEXLOWER_PERMISSIVE.decode(value.as_bytes()).unwrap()
    }

    /// The `name = value` records of the NIST file, one map per vector
    fn nist_vectors() -> Vec<Vec<(String, String)>> {
        let mut vectors = Vec::new();
        let mut fields = Vec::new();
        for line in NIST_SIGGEN.lines() {
            match line.split_once(" = ") {
                Some((name, value)) => fields.push((name.to_string(), value.to_string())),
                None if !fields.is_empty() => vectors.push(std::mem::take(&mut fields)),
                None => {}
            }
        }
        if !fields.is_empty() {
            vectors.push(fields);
        }
        vectors
    }

    fn field<'a>(vector: &'a [(String, String)], name: &str) -> &'a str {
        let (_, value) = vector.iter().find(|(n, _)| n == name).unwrap();
        value
    }

    #[test]
    fn nist_signature_generation_vectors() {
        let vectors = nist_vectors();
        assert_eq!(vectors.len(), 15);

        for vector in &vectors {
            let scalar: [u8; SCALAR_LEN] = unhex(field(vector, "d")).try_into().unwrap();
            let key = KeyPair::from_scalar(&scalar).unwrap();

            let mut uncompressed = vec![0x04];
            uncompressed.extend(unhex(field(vector, "Qx")));
            uncompressed.extend(unhex(field(vector, "Qy")));
            let expected_key = p384::public_key_from_uncompressed(&uncompressed).unwrap();
            assert_eq!(key.public_key().as_array(), &expected_key);

            // The nonce is randomized, so the output is checked by verifying it
            let message = unhex(field(vector, "Msg"));
            let signature = key.sign(&message);
            assert_eq!(verify(&expected_key, &message, signature.as_ref()), Ok(()));
        }
    }

    fn published_vectors() -> serde_json::Value {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../doc/test-vectors/p384-vectors.json"
        );
        let text = std::fs::read_to_string(path).unwrap();
        serde_json::from_str(&text).unwrap()
    }

    fn published_field<const N: usize>(vector: &serde_json::Value, name: &str) -> [u8; N] {
        let text = vector[name].as_str().unwrap();
        unhex(text).try_into().unwrap()
    }

    #[test]
    fn published_key_encoding_vectors_match() {
        let vectors = published_vectors();
        let key_vectors = vectors["key_encoding"].as_array().unwrap();
        assert!(!key_vectors.is_empty());

        for vector in key_vectors {
            let scalar: [u8; SCALAR_LEN] = published_field(vector, "private_scalar");
            let expected: [u8; PublicKey::SIZE] = published_field(vector, "public_key");

            let key_pair = KeyPair::from_scalar(&scalar).unwrap();
            assert_eq!(
                key_pair.public_key().as_ref(),
                expected,
                "{}",
                vector["name"]
            );
        }
    }

    #[test]
    fn published_seed_derivation_vectors_match() {
        let vectors = published_vectors();
        let seed_vectors = vectors["seed_derivation"]["vectors"].as_array().unwrap();
        assert!(!seed_vectors.is_empty());

        for vector in seed_vectors {
            let seed: [u8; SEED_LEN] = published_field(vector, "seed");
            let expected_scalar: [u8; SCALAR_LEN] = published_field(vector, "private_scalar");
            let expected_key: [u8; PublicKey::SIZE] = published_field(vector, "public_key");

            let scalar = p384::scalar_from_seed(&seed);
            assert_eq!(*scalar, expected_scalar, "{}", vector["name"]);

            let key_pair = KeyPair::from_seed(&seed);
            assert_eq!(
                key_pair.public_key().as_ref(),
                expected_key,
                "{}",
                vector["name"]
            );
        }
    }

    // Expected keys computed independently with Python: HKDF from the `cryptography`
    // package, integer arithmetic for the reduction, and its P-384 point multiplication
    #[test]
    fn seed_derivation_is_pinned() {
        let sequential_seed: [u8; 32] = std::array::from_fn(|i| i as u8);
        let cases = [
            (
                [0u8; 32],
                "0381040a3e4c47a71ab651352dd3923296d9e8fe0ff04e5512288b67139f9f2e\
                 46bd76da56782e191506ac6733944b2669000000",
            ),
            (
                sequential_seed,
                "03e72c748bafbb66da44a27b0771b9a0c357d209c8e169a41e6219e015d13f86\
                 14a4d9b4d5bfed4528cd017658e5e89189000000",
            ),
            (
                [0xa5; 32],
                "0262b73b7ccc50f2d4167a38461b2f60425f85e5c178eb6b8904e2517f913069\
                 ad1ae7dc6a64a3957354bf58b158f9e56f000000",
            ),
        ];

        for (seed, expected_hex) in cases {
            let expected = unhex(expected_hex);
            assert_eq!(
                KeyPair::from_seed(&seed).public_key().as_ref(),
                &expected[..]
            );
            assert_eq!(
                KeyPair::from_seed(&seed).public_key().as_ref(),
                &expected[..]
            );
        }
    }

    #[test]
    fn uncompressed_public_key_is_the_same_point() {
        let key = KeyPair::generate();
        let uncompressed = key.uncompressed_public_key();
        assert_eq!(
            p384::public_key_from_uncompressed(&uncompressed),
            Ok(*key.public_key().as_array())
        );
    }

    #[test]
    fn debug_output_has_no_private_material() {
        let key = KeyPair::from_scalar(&[0x5a; SCALAR_LEN]).unwrap();
        let debug = format!("{key:?}");

        assert!(debug.contains("public_key"), "{debug}");
        assert!(!debug.contains("5a5a5a5a"), "{debug}");
    }

    #[test]
    fn out_of_range_scalars_are_rejected() {
        assert_eq!(
            KeyPair::from_scalar(&[0u8; SCALAR_LEN]).err(),
            Some(InvalidScalar)
        );
        assert_eq!(
            KeyPair::from_scalar(&p384::ORDER).err(),
            Some(InvalidScalar)
        );
        assert_eq!(
            KeyPair::from_scalar(&[0xff; SCALAR_LEN]).err(),
            Some(InvalidScalar)
        );

        let mut largest = p384::ORDER;
        largest[SCALAR_LEN - 1] -= 1;
        assert!(KeyPair::from_scalar(&largest).is_ok());
    }

    #[test]
    fn every_signature_is_low_s_and_verifies() {
        let key = KeyPair::generate();

        for index in 0u32..500 {
            let message = index.to_le_bytes();
            let signature = key.sign(&message);
            assert!(is_low_s(signature.as_array()));
            let verified = verify(key.public_key().as_ref(), &message, signature.as_ref());
            assert_eq!(verified, Ok(()));
        }
    }

    #[test]
    fn high_s_twin_of_a_signature_is_rejected() {
        let key = KeyPair::generate();
        let mut signature = *key.sign(b"message").as_array();
        negate_s(&mut signature);
        assert!(verify(key.public_key().as_ref(), b"message", &signature).is_err());
    }

    #[test]
    fn empty_message_is_signed() {
        let key = KeyPair::generate();
        let signature = key.sign(b"");
        let verified = verify(key.public_key().as_ref(), b"", signature.as_ref());
        assert_eq!(verified, Ok(()));
    }

    #[test]
    fn generated_keys_differ_and_are_valid_points() {
        let first = KeyPair::generate();
        let second = KeyPair::generate();
        assert_ne!(first.public_key(), second.public_key());
        assert_eq!(
            p384::validate_public_key(first.public_key().as_ref()),
            Ok(())
        );
    }
}
