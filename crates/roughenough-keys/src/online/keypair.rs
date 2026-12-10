//! The P-384 key pair behind the online key and the in-memory seed backend, returning the
//! protocol's tag types.

use std::fmt::{Debug, Formatter};

use roughenough_common::p384::{self, SigningKey};
use roughenough_protocol::tags::{PublicKey, Signature};

// The primitive's encodings are written straight into the protocol's tag types
const _: () = assert!(PublicKey::SIZE == p384::PUBLIC_KEY_LEN);
const _: () = assert!(Signature::SIZE == p384::SIGNATURE_LEN);

pub(crate) struct KeyPair {
    signing_key: SigningKey,
}

impl KeyPair {
    pub(crate) fn from_seed(seed: &[u8; p384::SEED_LEN]) -> KeyPair {
        let signing_key = SigningKey::from_seed(seed);
        KeyPair { signing_key }
    }

    pub(crate) fn generate() -> KeyPair {
        let signing_key = SigningKey::generate();
        KeyPair { signing_key }
    }

    pub(crate) fn public_key(&self) -> PublicKey {
        PublicKey::from(*self.signing_key.public_key())
    }

    pub(crate) fn sign(&self, message: &[u8]) -> Signature {
        let signature = self.signing_key.sign(message);
        Signature::from(signature)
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
    use roughenough_common::p384::verify;

    use super::*;

    #[test]
    fn same_seed_gives_the_same_key() {
        let first = KeyPair::from_seed(&[7u8; 32]);
        let second = KeyPair::from_seed(&[7u8; 32]);
        let other = KeyPair::from_seed(&[8u8; 32]);

        assert_eq!(first.public_key(), second.public_key());
        assert_ne!(first.public_key(), other.public_key());
    }

    #[test]
    fn generated_keys_differ() {
        let first = KeyPair::generate();
        let second = KeyPair::generate();
        assert_ne!(first.public_key(), second.public_key());
    }

    #[test]
    fn signatures_verify_under_the_public_key() {
        let key_pair = KeyPair::generate();
        let signature = key_pair.sign(b"message");

        let public_key = key_pair.public_key();
        assert_eq!(
            verify(public_key.as_ref(), b"message", signature.as_ref()),
            Ok(())
        );
    }
}
