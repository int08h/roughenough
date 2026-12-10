// Two modules opt in explicitly: the AWS-LC signer for its FFI calls and the ssh-agent
// backend for its `unsafe impl Send`.
#![deny(unsafe_code)]

pub mod logging;
pub mod longterm;
pub mod online;
#[cfg(any(feature = "longterm-aws", feature = "longterm-gcp"))]
pub(crate) mod runtime;
pub mod seed;
pub mod seed_file;
pub mod storage;
#[cfg(test)]
mod test_util;

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use roughenough_common::clocksource::ClockSource;
    use roughenough_common::crypto::verify_with_context;
    use roughenough_protocol::tags::{MerkleRoot, ProtocolVersion, SupportedVersions};
    use roughenough_protocol::wire::ToWire;

    use crate::longterm::LongTermIdentity;
    use crate::online::keypair::KeyPair;
    use crate::seed::MemoryBackend;

    mod lifecycle_tests;

    fn generate_ltk() -> LongTermIdentity {
        let seed = MemoryBackend::from_random();
        LongTermIdentity::new(Box::new(seed))
    }

    #[test]
    fn signer_verifier_roundtrip() {
        let message = b"hello world";
        let key_pair = KeyPair::generate();
        let signature = key_pair.sign(message);

        assert!(verify_with_context(
            key_pair.public_key().as_ref(),
            &[],
            message,
            signature.as_ref()
        ));
    }

    #[test]
    fn cert_is_created_correctly() {
        let mut ltk = generate_ltk();
        let now = ClockSource::System.epoch_seconds();
        let clock = ClockSource::new_mock(now);
        let olk = ltk.make_online_key(&clock, Duration::from_secs(60));

        let dele = olk.cert().dele();
        assert_eq!(
            dele.pubk().as_ref(),
            olk.public_key().as_ref(),
            "public key in DELE should match OnlineKey"
        );
        assert_eq!(dele.mint(), now, "MINT is the now time");
        assert!(
            dele.maxt() as f64 >= now as f64 + 60.0,
            "MAXT is approximately 60 seconds in the future"
        );
    }

    #[test]
    fn online_key_generates_valid_srep_values() {
        let mut ltk = generate_ltk();
        let now = ClockSource::System.epoch_seconds();
        let clock = ClockSource::new_mock(now);
        let mut olk = ltk.make_online_key(&clock, Duration::from_secs(60));

        let merkle_root = MerkleRoot::default();
        let (srep, sig) = olk.make_srep(ProtocolVersion::P384, &merkle_root);

        assert_eq!(srep.root(), &merkle_root);
        assert_eq!(srep.midp(), clock.epoch_seconds());
        assert_eq!(srep.radi(), 5);
        assert_eq!(srep.ver(), &ProtocolVersion::P384);
        // RFC 5.2.5: VERS lists the versions the server advertises
        let expected_vers = SupportedVersions::from(ProtocolVersion::ADVERTISED.as_ref());
        assert_eq!(srep.vers(), &expected_vers);

        let srep_bytes = srep.as_bytes().expect("SREP serialization should not fail");
        assert!(verify_with_context(
            olk.public_key().as_ref(),
            ProtocolVersion::P384.srep_prefix(),
            &srep_bytes,
            sig.as_ref()
        ));
    }

    #[test]
    fn signatures_use_the_variant_context_strings_not_the_rfc_ones() {
        // RFC 10049 5.2.1 and 5.2.6
        const RFC_SREP_PREFIX: &[u8] = b"Roughtime v1 response signature\x00";
        const RFC_DELE_PREFIX: &[u8] = b"Roughtime v1 delegation signature\x00";

        let mut ltk = generate_ltk();
        let now = ClockSource::System.epoch_seconds();
        let clock = ClockSource::new_mock(now);
        let mut olk = ltk.make_online_key(&clock, Duration::from_secs(60));
        let (srep, sig) = olk.make_srep(ProtocolVersion::P384, &MerkleRoot::default());

        let srep_bytes = srep.as_bytes().expect("SREP serialization should not fail");
        let dele_bytes = olk
            .cert()
            .dele()
            .as_bytes()
            .expect("DELE serialization should not fail");
        let ltk_pubk = ltk.public_key_bytes();

        for (srep_prefix, dele_prefix, expected) in [
            (
                ProtocolVersion::P384.srep_prefix(),
                ProtocolVersion::P384.dele_prefix(),
                true,
            ),
            (RFC_SREP_PREFIX, RFC_DELE_PREFIX, false),
        ] {
            assert_eq!(
                verify_with_context(
                    olk.public_key().as_ref(),
                    srep_prefix,
                    &srep_bytes,
                    sig.as_ref()
                ),
                expected,
                "SREP with context string {srep_prefix:?}"
            );

            assert_eq!(
                verify_with_context(
                    &ltk_pubk,
                    dele_prefix,
                    &dele_bytes,
                    olk.cert().sig().as_ref()
                ),
                expected,
                "DELE with context string {dele_prefix:?}"
            );
        }
    }
}
