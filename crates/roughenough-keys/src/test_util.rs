use std::time::Duration;

use roughenough_common::clocksource::ClockSource;
use roughenough_common::p384;
use roughenough_protocol::tags::ProtocolVersion;
use roughenough_protocol::wire::ToWire;

use crate::longterm::LongTermIdentity;
use crate::seed::SeedBackend;

// Only the device-backed backends' tests log, so gate on the same cfgs to avoid dead code
#[cfg(any(
    all(target_os = "linux", feature = "online-linux-krs"),
    feature = "online-ssh-agent",
    feature = "online-pkcs11"
))]
pub(crate) fn enable_logging() {
    // try_init installs a global subscriber once; later calls are harmless no-ops
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_test_writer()
        .compact()
        .try_init();
}

pub(crate) fn assert_backend_signs(backend: &mut dyn SeedBackend) {
    let data = b"hello world";
    let signature = backend.sign(data).unwrap();

    let public_key = backend.public_key();
    p384::verify(public_key.as_ref(), data, signature.as_ref()).unwrap();
}

/// The key lifecycle step every backend exists for: sign a delegation for a new online key.
/// The CERT must verify under the backend's public key with the strict rules, as a client
/// would check it.
pub(crate) fn assert_backend_delegates(backend: Box<dyn SeedBackend>) {
    let long_term_key = backend.public_key();
    let mut identity = LongTermIdentity::new(backend);
    let clock = ClockSource::new_mock(1_000_000);
    let online_key = identity.make_online_key(&clock, Duration::from_secs(3600));

    let cert = online_key.cert();
    let mut signed = ProtocolVersion::P384.dele_prefix().to_vec();
    signed.extend_from_slice(&cert.dele().as_bytes().unwrap());

    let verified = p384::verify(long_term_key.as_ref(), &signed, cert.sig().as_ref());
    assert_eq!(verified, Ok(()));
    assert_eq!(cert.dele().pubk(), &online_key.public_key());
}
