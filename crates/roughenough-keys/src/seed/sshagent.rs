use std::env;
use std::path::Path;

use roughenough_common::p384::{self, SCALAR_LEN};
use roughenough_protocol::tags::{PublicKey, Signature};
use ssh_agent_client_rs::Client;
use ssh_encoding::Decode;
use ssh_key::PrivateKey;
use ssh_key::private::EcdsaKeypair;
use tracing::{debug, info};
use zeroize::Zeroizing;

use crate::online::keypair::KeyPair;
use crate::seed::{BackendError, Seed, SeedBackend};

/// SSH's name for the P-384 curve inside an `ecdsa-sha2-nistp384` key (RFC 5656 section 6.1)
const SSH_CURVE_NAME: &[u8] = b"nistp384";

/// Uses `ssh-agent` to hold the private key and perform signing operations on our behalf.
///
/// The agent, not this process, chooses each signature's ECDSA nonce. A repeated or
/// predictable nonce reveals the long-term key, so the quality of the agent's nonce
/// generation is the operator's responsibility.
pub struct SshAgentBackend {
    connection: Client,
    agent_key: ssh_key::PublicKey,
    public_key: PublicKey,
}

impl SshAgentBackend {
    /// Connects to the agent at `SSH_AUTH_SOCK` and adds the key derived from `seed` to it
    pub fn new(seed: Seed) -> Result<SshAgentBackend, BackendError> {
        let path = env::var("SSH_AUTH_SOCK").map_err(|_| {
            BackendError::NotFound("SSH_AUTH_SOCK environment variable".to_string())
        })?;

        let mut connection = Client::connect(Path::new(&path)).map_err(|e| {
            BackendError::NotSupported(format!("failed connecting to ssh-agent at {path}: {e}"))
        })?;

        debug!("ssh-agent connected to agent: {}", path);

        let scalar = p384::scalar_from_seed(seed.expose());
        let key_pair = KeyPair::from_scalar(&scalar)
            .expect("a scalar derived from a seed is a valid private key");
        let public_key = key_pair.public_key();

        let keypair = ssh_keypair(&scalar, &key_pair.uncompressed_public_key())?;
        let mut private_key = PrivateKey::from(keypair);
        private_key.set_comment("roughenough-seed");

        connection.add_identity(&private_key)?;

        debug!(
            "added the P-384 key derived from the {}-byte seed to ssh-agent",
            Seed::LEN
        );

        Ok(SshAgentBackend {
            connection,
            agent_key: private_key.public_key().clone(),
            public_key,
        })
    }
}

/// Builds the `ssh-key` form of a P-384 key pair. That crate offers no constructor from raw
/// bytes without its own P-384 implementation, so the key goes through the SSH wire encoding
/// it does accept: `string curve || string point || mpint scalar`.
fn ssh_keypair(
    scalar: &[u8; SCALAR_LEN],
    uncompressed_public_key: &[u8],
) -> Result<EcdsaKeypair, BackendError> {
    let mut encoded = Zeroizing::new(Vec::new());
    push_ssh_string(&mut encoded, SSH_CURVE_NAME);
    push_ssh_string(&mut encoded, uncompressed_public_key);

    // An mpint is signed: a leading zero byte keeps a scalar with its top bit set positive
    let needs_leading_zero = scalar[0] & 0x80 != 0;
    let mpint_len = SCALAR_LEN + usize::from(needs_leading_zero);
    encoded.extend_from_slice(&(mpint_len as u32).to_be_bytes());
    if needs_leading_zero {
        encoded.push(0);
    }
    encoded.extend_from_slice(scalar);

    let mut reader = encoded.as_slice();
    EcdsaKeypair::decode(&mut reader).map_err(|e| {
        BackendError::NotSupported(format!("failed building the ssh-agent P-384 key: {e}"))
    })
}

fn push_ssh_string(encoded: &mut Vec<u8>, value: &[u8]) {
    encoded.extend_from_slice(&(value.len() as u32).to_be_bytes());
    encoded.extend_from_slice(value);
}

/// Converts an SSH ECDSA signature blob, `mpint r || mpint s` (RFC 5656 section 3.1.2), to
/// the fixed 96-byte `r || s` encoding. The result is not yet normalized to low-s.
fn fixed_from_ssh_signature(blob: &[u8]) -> Result<[u8; Signature::SIZE], BackendError> {
    let mut fixed = [0u8; Signature::SIZE];
    let (r, rest) = read_ssh_mpint(blob)?;
    let (s, rest) = read_ssh_mpint(rest)?;
    if !rest.is_empty() {
        return Err(malformed_signature("trailing bytes after s"));
    }

    copy_right_aligned(&mut fixed[..SCALAR_LEN], r)?;
    copy_right_aligned(&mut fixed[SCALAR_LEN..], s)?;
    Ok(fixed)
}

/// Splits one length-prefixed mpint off the front of `blob`
fn read_ssh_mpint(blob: &[u8]) -> Result<(&[u8], &[u8]), BackendError> {
    let (length_bytes, rest) = blob
        .split_at_checked(size_of::<u32>())
        .ok_or_else(|| malformed_signature("truncated length"))?;
    let length = u32::from_be_bytes(length_bytes.try_into().expect("four bytes")) as usize;
    rest.split_at_checked(length)
        .ok_or_else(|| malformed_signature("truncated integer"))
}

/// Writes the big-endian integer `value` into `out`, padding on the left with zeros. Leading
/// zero bytes of `value`, such as an mpint's sign byte, are dropped first.
fn copy_right_aligned(out: &mut [u8], value: &[u8]) -> Result<(), BackendError> {
    let first_nonzero = value.iter().position(|byte| *byte != 0);
    let significant = first_nonzero.map_or(&[][..], |index| &value[index..]);
    if significant.len() > out.len() {
        return Err(malformed_signature("integer longer than 48 bytes"));
    }

    let start = out.len() - significant.len();
    out[start..].copy_from_slice(significant);
    Ok(())
}

fn malformed_signature(reason: &str) -> BackendError {
    BackendError::NotSupported(format!(
        "ssh-agent returned a malformed ECDSA signature: {reason}"
    ))
}

impl Drop for SshAgentBackend {
    fn drop(&mut self) {
        // `ssh_agent_client_rs::remove_identity` requires the *private* key. It's an implementation
        // oddity as OpenSSH `ssh-add -d` takes the public key.
        // Instead of caching the private key (which defeats the purpose of this whole thing),
        // remove all keys
        match self.connection.remove_all_identities() {
            Ok(_) => info!("removed all identities from ssh-agent"),
            Err(e) => debug!("failed removing identities from ssh-agent: {e}"),
        };
    }
}

// SAFETY: `SeedBackend: Send` requires this backend to be Send, but
// `ssh_agent_client_rs::Client` erases its transport to `Box<dyn ReadWrite>`
// without a Send bound. The only constructor this backend uses is
// `Client::connect`, which always boxes a `std::os::unix::net::UnixStream`
// on unix and an `interprocess` duplex pipe stream on windows; both concrete
// types are Send, so the erased box is too. Revisit if the Client is ever
// built from any other transport.
#[allow(unsafe_code)]
unsafe impl Send for SshAgentBackend {}

impl SeedBackend for SshAgentBackend {
    fn sign(&mut self, data: &[u8]) -> Result<Signature, BackendError> {
        let agent_signature = self.connection.sign(&self.agent_key, data)?;
        let mut fixed = fixed_from_ssh_signature(agent_signature.as_bytes())?;

        // The agent does not apply the low-s rule; spec delta 5.3 lets the server do it
        p384::normalize_s(&mut fixed);

        // A CERT that clients reject makes every response worthless, so a signature the
        // agent got wrong must not leave this function
        p384::verify(self.public_key.as_ref(), data, &fixed).map_err(|e| {
            BackendError::NotSupported(format!("ssh-agent returned an unusable signature: {e}"))
        })?;
        Ok(Signature::from(fixed))
    }

    fn public_key(&self) -> PublicKey {
        self.public_key
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::seed::MemoryBackend;
    use crate::test_util::{assert_backend_delegates, assert_backend_signs, enable_logging};

    /// Environment variable that must name the agent socket these tests may use. They remove
    /// every identity from the agent they talk to, so they never fall back to `SSH_AUTH_SOCK`
    /// on their own: the caller must state that the agent is disposable.
    const DEDICATED_AGENT_ENV: &str = "ROUGHENOUGH_TEST_SSH_AGENT";

    /// True when `SSH_AUTH_SOCK` is the agent the caller dedicated to these tests
    fn dedicated_agent_is_selected() -> bool {
        let Ok(dedicated) = env::var(DEDICATED_AGENT_ENV) else {
            eprintln!(
                "skipped: set {DEDICATED_AGENT_ENV} and SSH_AUTH_SOCK to the socket of a \
                 throwaway ssh-agent; this test removes every identity from it"
            );
            return false;
        };

        let selected = env::var("SSH_AUTH_SOCK").unwrap_or_default();
        assert_eq!(
            selected, dedicated,
            "SSH_AUTH_SOCK must equal {DEDICATED_AGENT_ENV}; refusing to touch another agent"
        );
        true
    }

    fn mpint(value: &[u8]) -> Vec<u8> {
        let mut encoded = (value.len() as u32).to_be_bytes().to_vec();
        encoded.extend_from_slice(value);
        encoded
    }

    // Verify that a signature generated by `ssh-agent` is verifiable by aws-lc-rs
    #[test]
    fn signature_validates_cross_libraries() {
        if !dedicated_agent_is_selected() {
            return;
        }
        enable_logging();

        let mut agent = SshAgentBackend::new(Seed::new_random()).unwrap();
        assert_backend_signs(&mut agent);
    }

    #[test]
    fn delegation_verifies() {
        if !dedicated_agent_is_selected() {
            return;
        }

        let agent = SshAgentBackend::new(Seed::new_random()).unwrap();
        assert_backend_delegates(Box::new(agent));
    }

    #[test]
    fn public_key_matches_the_memory_backend() {
        if !dedicated_agent_is_selected() {
            return;
        }

        let seed_bytes = [0x5c; 32];
        let agent = SshAgentBackend::new(Seed::from_bytes(&seed_bytes)).unwrap();
        let memory = MemoryBackend::from_value(&seed_bytes);
        assert_eq!(agent.public_key(), memory.public_key());
    }

    #[test]
    fn full_width_integers_convert() {
        let r = [0x11u8; SCALAR_LEN];
        let s = [0x22u8; SCALAR_LEN];
        let mut blob = mpint(&r);
        blob.extend_from_slice(&mpint(&s));

        let fixed = fixed_from_ssh_signature(&blob).unwrap();
        assert_eq!(&fixed[..SCALAR_LEN], &r);
        assert_eq!(&fixed[SCALAR_LEN..], &s);
    }

    #[test]
    fn short_integers_are_left_padded() {
        // r is one byte and s is 47 bytes: both shorter than the 48-byte field
        let s = [0x33u8; SCALAR_LEN - 1];
        let mut blob = mpint(&[0x7f]);
        blob.extend_from_slice(&mpint(&s));

        let fixed = fixed_from_ssh_signature(&blob).unwrap();
        assert!(fixed[..SCALAR_LEN - 1].iter().all(|byte| *byte == 0));
        assert_eq!(fixed[SCALAR_LEN - 1], 0x7f);
        assert_eq!(fixed[SCALAR_LEN], 0);
        assert_eq!(&fixed[SCALAR_LEN + 1..], &s);
    }

    #[test]
    fn leading_zero_sign_byte_is_dropped() {
        // An mpint with its top bit set carries a leading zero: 49 bytes on the wire
        let mut r_mpint = vec![0u8];
        r_mpint.extend_from_slice(&[0xf1; SCALAR_LEN]);
        let mut s_mpint = vec![0u8];
        s_mpint.extend_from_slice(&[0x80; SCALAR_LEN]);
        let mut blob = mpint(&r_mpint);
        blob.extend_from_slice(&mpint(&s_mpint));

        let fixed = fixed_from_ssh_signature(&blob).unwrap();
        assert_eq!(&fixed[..SCALAR_LEN], &[0xf1; SCALAR_LEN]);
        assert_eq!(&fixed[SCALAR_LEN..], &[0x80; SCALAR_LEN]);
    }

    #[test]
    fn malformed_signature_blobs_are_rejected() {
        let good = mpint(&[1u8; SCALAR_LEN]);

        let mut trailing = good.clone();
        trailing.extend_from_slice(&good);
        trailing.push(0);

        let mut oversized = mpint(&[1u8; SCALAR_LEN + 1]);
        oversized.extend_from_slice(&good);

        let mut truncated = good.clone();
        truncated.extend_from_slice(&good[..good.len() - 1]);

        for blob in [
            &[][..],
            &good[..],
            &trailing[..],
            &oversized[..],
            &truncated[..],
        ] {
            assert!(
                matches!(
                    fixed_from_ssh_signature(blob),
                    Err(BackendError::NotSupported(_))
                ),
                "accepted a {}-byte blob",
                blob.len()
            );
        }
    }

    #[test]
    fn converted_high_s_signature_normalizes_to_one_that_verifies() {
        // A signature in SSH form whose s was replaced by n - s, as an agent may return
        let key = KeyPair::generate();
        let public_key = key.public_key();
        let message = b"delegation";
        let low = *key.sign(message).as_array();
        let mut high = low;
        p384::negate_s(&mut high);

        let mut s_mpint = vec![0u8];
        s_mpint.extend_from_slice(&high[SCALAR_LEN..]);
        let mut blob = mpint(&low[..SCALAR_LEN]);
        blob.extend_from_slice(&mpint(&s_mpint));

        let mut fixed = fixed_from_ssh_signature(&blob).unwrap();
        assert!(!p384::is_low_s(&fixed));
        assert!(p384::verify(public_key.as_ref(), message, &fixed).is_err());

        p384::normalize_s(&mut fixed);
        assert_eq!(fixed, low);
        assert_eq!(p384::verify(public_key.as_ref(), message, &fixed), Ok(()));
    }
}
