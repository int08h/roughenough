//! Cryptographic utilities shared across the project

use aws_lc_rs::digest::{SHA512, digest};
use roughenough_protocol::tags::{Nonce, PublicKey, SrvCommitment};

use crate::p384;

/// Calculate the chained nonce from a prior response and random value.
/// Returns `SHA512(prior_response_frame || rand)[0:32]`
///
/// `prior_response_frame` is the prior response packet exactly as received,
/// including the "ROUGHTIM" framing.
pub fn calculate_chained_nonce(prior_response_frame: &[u8], rand: &[u8]) -> Nonce {
    let mut chain_value = prior_response_frame.to_vec();
    chain_value.extend_from_slice(rand);

    let digest = digest(&SHA512, &chain_value);
    Nonce::try_from(&digest.as_ref()[..32]).expect("SHA-512 digest is 64 bytes")
}

/// Generate cryptographically secure random bytes
pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut val = [0u8; N];
    aws_lc_rs::rand::fill(&mut val).expect("should be infallible");
    val
}

/// RFC 5.1.4: The value of the SRV tag is H(0xff || public_key) where H is SHA-512 truncated
/// to the first 32 bytes. Spec delta 6: public_key is the server's long-term key in its
/// 52-byte encoding, padding included.
pub fn make_srv_commitment(pub_key: &PublicKey) -> SrvCommitment {
    let mut data = Vec::from(SrvCommitment::HASH_PREFIX_SRV);
    data.extend_from_slice(pub_key.as_ref());

    let digest = digest(&SHA512, &data);
    SrvCommitment::try_from(&digest.as_ref()[0..32]).expect("should be infallible")
}

/// Verify an ECDSA P-384 `signature` over `context || message` under the strict rules of
/// spec delta 5.4. Roughtime signs SREP and DELE with a version-specific context prefix
/// (RFC 5.2).
pub fn verify_with_context(
    public_key: &[u8],
    context: &[u8],
    message: &[u8],
    signature: &[u8],
) -> bool {
    let signed = with_context(context, message);
    p384::verify(public_key, &signed, signature).is_ok()
}

/// [`verify_with_context`] under a key that was parsed and checked earlier
pub fn verify_with_context_key(
    public_key: &p384::VerifyingKey,
    context: &[u8],
    message: &[u8],
    signature: &[u8],
) -> bool {
    let signed = with_context(context, message);
    public_key.verify(&signed, signature).is_ok()
}

fn with_context(context: &[u8], message: &[u8]) -> Vec<u8> {
    let mut signed = Vec::with_capacity(context.len() + message.len());
    signed.extend_from_slice(context);
    signed.extend_from_slice(message);
    signed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_calculate_chained_nonce() {
        let prior_response_frame = [0x5au8; 128];
        let rand = [0x42u8; 32];

        let nonce1 = calculate_chained_nonce(&prior_response_frame, &rand);
        let nonce2 = calculate_chained_nonce(&prior_response_frame, &rand);

        // Should be deterministic
        assert_eq!(nonce1, nonce2);

        // And sensitive to both inputs
        let other = calculate_chained_nonce(&prior_response_frame, &[0x43u8; 32]);
        assert_ne!(nonce1, other);
    }

    #[test]
    fn test_random_bytes() {
        let bytes1 = random_bytes::<32>();
        let bytes2 = random_bytes::<32>();

        // Should be different (extremely high probability)
        assert_ne!(bytes1, bytes2);
        assert_eq!(bytes1.len(), 32);
        assert_eq!(bytes2.len(), 32);
    }

    #[test]
    fn test_make_srv_commitment() {
        let key_bytes = [0x01u8; PublicKey::SIZE];
        let pub_key = PublicKey::from(key_bytes);

        let commitment1 = make_srv_commitment(&pub_key);
        let commitment2 = make_srv_commitment(&pub_key);

        // Should be deterministic
        assert_eq!(commitment1, commitment2);
        assert_eq!(commitment1.as_ref().len(), 32);
    }

    #[test]
    fn verify_with_context_rejects_wrong_context() {
        use data_encoding::HEXLOWER;

        // A key and its signature over "context-a" || "message", made with Python's
        // `cryptography` package
        let public_key = HEXLOWER
            .decode(
                b"02335a342b29c2e28cafcc43b29d5d37a15ee15f401d254efdbc578d9e9e1fc1\
                  7e9d70e5ec606d15f63a2a43de201aa171000000",
            )
            .unwrap();
        let signature = HEXLOWER
            .decode(
                b"95472200f84e33ff4a3255bfb217e5359b78bd57c9b5f66f139e13158e9968a7\
                  7c222fff2bdd87a8d6973366d70e76211c851f0c16273179ac214349df753c17\
                  6033113476b594f19b62a167a734d9c7c112a1351334d59d5118185daa28a6de",
            )
            .unwrap();
        let message = b"message";

        assert!(verify_with_context(
            &public_key,
            b"context-a",
            message,
            &signature
        ));
        assert!(!verify_with_context(
            &public_key,
            b"context-b",
            message,
            &signature
        ));
        assert!(!verify_with_context(&public_key, b"", message, &signature));

        let parsed = p384::VerifyingKey::new(&public_key).unwrap();
        assert!(verify_with_context_key(
            &parsed,
            b"context-a",
            message,
            &signature
        ));
        assert!(!verify_with_context_key(
            &parsed,
            b"context-b",
            message,
            &signature
        ));
    }
}
