//! Validate Responses from Roughtime servers.
//!
//! * Use [`ResponseValidator::validate`] to validate an individual [`Response`], or
//! * [`CausalityViolation::find`]
//!   to inspect the results of a [`MeasurementSequence`](crate::sequence::MeasurementSequence).

use std::sync::Mutex;

use data_encoding::HEXLOWER;
use roughenough_common::crypto::verify_with_context_key;
use roughenough_common::p384::{VerifyError, VerifyingKey};
use roughenough_merkle::root_from_paths;
use roughenough_protocol::header::find_value_range;
use roughenough_protocol::request::Request;
use roughenough_protocol::response::Response;
use roughenough_protocol::tag::Tag;
use roughenough_protocol::tags::{ProtocolVersion, PublicKey};
use roughenough_protocol::wire::{FRAME_OVERHEAD, FromFrame};

use crate::measurement::Measurement;

/// Reasons a response's time may be invalid
#[derive(thiserror::Error, Debug)]
pub enum ValidationError {
    #[error("The returned midpoint time is invalid: {0}")]
    InvalidMidpoint(String),

    #[error("Bad signature: {0}")]
    BadSignature(String),

    #[error("Invalid Merkle proof: {0}")]
    FailedProof(String),

    #[error("Invalid message: {0}")]
    InvalidMessage(#[from] roughenough_protocol::error::Error),

    #[error("Response version {0:?} was not offered in the request")]
    UnofferedVersion(ProtocolVersion),

    #[error("Response VERS {vers:?} does not contain its VER {ver:?} (RFC 5.2.5)")]
    VerNotInVers {
        ver: ProtocolVersion,
        vers: Vec<ProtocolVersion>,
    },
}

/// `(MIDP - RADI, MIDP + RADI)`, saturating: both values are wire-derived.
pub(crate) fn interval(midp: u64, radi: u32) -> (u64, u64) {
    (
        midp.saturating_sub(radi as u64),
        midp.saturating_add(radi as u64),
    )
}

/// Index pairs `(i, j)`, `i < j`, where the earliest time of `i` is after the latest time of
/// `j`. `bounds` holds each measurement's [`interval`], in the order performed.
pub(crate) fn violating_pairs(bounds: &[(u64, u64)]) -> Vec<(usize, usize)> {
    let mut pairs = Vec::new();

    for (i, &(lower_i, _)) in bounds.iter().enumerate() {
        for (j, &(_, upper_j)) in bounds.iter().enumerate().skip(i + 1) {
            if lower_i > upper_j {
                pairs.push((i, j));
            }
        }
    }

    pairs
}

/// An instance of causality constraints being violated. For the pair of measurements
/// `(i, j)` where `i` was received before `j`, the lower bound (`MIDP_i - RADI_i`) is
/// greater than the upper bound (`MIDP_j + RADI_j`).
///
/// Carries the full measurement chain from the first measurement through `j`: a
/// malfeasance report must reproduce the contiguous nonce chain (RFC 8.4.1), since the
/// verifier recomputes each nonce as `H(prior_response || rand)`. Dropping measurements
/// before or between the violating pair would break that recomputation.
#[derive(Debug)]
pub struct CausalityViolation {
    chain: Vec<Measurement>,
    index_i: usize,
    index_j: usize,
}

impl CausalityViolation {
    /// Find every pair of `measurements` that violates causality. For each pair `(i, j)`,
    /// where `i` was received before `j`, checks that `MIDP_i - RADI_i <= MIDP_j + RADI_j`.
    /// Returns an empty list if all pairs are consistent.
    pub fn find(measurements: &[Measurement]) -> Vec<CausalityViolation> {
        let bounds: Vec<(u64, u64)> = measurements
            .iter()
            .map(|m| (m.lower_bound(), m.upper_bound()))
            .collect();

        violating_pairs(&bounds)
            .into_iter()
            .map(|(i, j)| Self::new(measurements, i, j))
            .collect()
    }

    /// The violating pair `(index_i, index_j)` of `measurements`, with `index_i < index_j`.
    pub fn new(measurements: &[Measurement], index_i: usize, index_j: usize) -> Self {
        debug_assert!(index_i < index_j);

        Self {
            chain: measurements[..=index_j].to_vec(),
            index_i,
            index_j,
        }
    }

    /// Measurements 0 through `j` inclusive, in the order performed
    pub fn chain(&self) -> &[Measurement] {
        &self.chain
    }

    /// Index of the earlier measurement of the violating pair
    pub fn index_i(&self) -> usize {
        self.index_i
    }

    /// Index of the later measurement of the violating pair
    pub fn index_j(&self) -> usize {
        self.index_j
    }

    /// The earlier measurement of the violating pair
    pub fn measurement_i(&self) -> &Measurement {
        &self.chain[self.index_i]
    }

    /// The later measurement of the violating pair
    pub fn measurement_j(&self) -> &Measurement {
        &self.chain[self.index_j]
    }

    /// `MIDP_i - RADI_i` (saturating)
    pub fn lower_bound_i(&self) -> u64 {
        self.measurement_i().lower_bound()
    }

    /// `MIDP_j + RADI_j` (saturating)
    pub fn upper_bound_j(&self) -> u64 {
        self.measurement_j().upper_bound()
    }
}

/// Validate the [`Response`]s from roughtime servers.
///
/// See [`CausalityViolation::find`] to inspect the results of a
/// [`MeasurementSequence`](crate::sequence::MeasurementSequence).
#[derive(Debug, Default)]
pub struct ResponseValidator {
    /// The long-term key, parsed once. An invalid key is kept as `Err` and fails every
    /// response.
    long_term_key: Option<Result<VerifyingKey, VerifyError>>,

    /// The most recently seen delegated key. A server keeps its online key for hours, so
    /// consecutive responses nearly always reuse the entry.
    delegated_key: Mutex<Option<(PublicKey, VerifyingKey)>>,
}

impl ResponseValidator {
    /// With `pub_key` (the server's long-term key) the DELE signature is verified as well;
    /// without it, the response is only self-consistent.
    pub fn new(pub_key: Option<PublicKey>) -> Self {
        let long_term_key = pub_key.map(|key| VerifyingKey::new(key.as_ref()));
        Self {
            long_term_key,
            delegated_key: Mutex::new(None),
        }
    }

    /// Parse and validate a response. Validity of a response does not prove that the
    /// timestamp's value in the response is correct, but merely that the server represents it
    /// signed the timestamp and computed its signature during the time interval
    /// (MIDP-RADI, MIDP+RADI).
    ///
    /// `request_bytes` is the framed request as sent, and `response_bytes` the response packet
    /// exactly as received (including the "ROUGHTIM" framing).
    pub fn validate(
        &self,
        request_bytes: &[u8],
        response_bytes: &[u8],
    ) -> Result<Response, ValidationError> {
        let request = Request::from_frame_bytes(request_bytes)?;
        let response = Response::from_frame_bytes(response_bytes)?;

        // RFC 7: a response with a version number not in the request is
        // invalid. Checked first because the version selects the signature
        // context strings.
        check_version(&request, &response)?;

        // RFC section 5.4. Validity of Response:
        //   "A client MUST check the following properties when it receives a
        //   response. We assume the long-term server public key is known to the
        //   client through other means."

        // The signature in CERT was made with the long-term key of the server.
        match &self.long_term_key {
            Some(Ok(long_term_key)) => {
                check_dele_signature(long_term_key, response_bytes, &response)?;
            }
            Some(Err(e)) => {
                let msg = format!("long-term public key is invalid: {e}");
                return Err(ValidationError::BadSignature(msg));
            }
            None => {}
        }

        // The MIDP timestamp lies in the interval specified by the MINT and MAXT timestamps.
        check_midpoint(&response)?;

        // The INDX and PATH values prove a hash value derived from the request packet was included
        // in the Merkle tree ROOT
        check_merkle_proof(request_bytes, &response)?;

        // The signature of SREP in SIG validates with the public key in DELE.
        self.check_srep_signature_cached(response_bytes, &response)?;

        Ok(response)
    }

    fn check_srep_signature_cached(
        &self,
        response_bytes: &[u8],
        response: &Response,
    ) -> Result<(), ValidationError> {
        let pubk = response.cert().dele().pubk();
        let mut cached = self
            .delegated_key
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        let is_cached = matches!(cached.as_ref(), Some((key, _)) if key == pubk);
        if !is_cached {
            let parsed = parse_delegated_key(pubk)?;
            *cached = Some((*pubk, parsed));
        }

        let (_, delegated_key) = cached.as_ref().expect("filled above");
        check_srep_signature(delegated_key, response_bytes, response)
    }
}

fn parse_delegated_key(pubk: &PublicKey) -> Result<VerifyingKey, ValidationError> {
    VerifyingKey::new(pubk.as_ref()).map_err(|e| {
        let msg = format!("delegated key {pubk:?} that signed SREP is invalid: {e}");
        ValidationError::BadSignature(msg)
    })
}

/// Slice the value of nested `path` tags out of a received response packet that has already
/// parsed, so it is at least `FRAME_OVERHEAD` long.
fn received_value<'a>(response_bytes: &'a [u8], path: &[Tag]) -> Result<&'a [u8], ValidationError> {
    let msg = &response_bytes[FRAME_OVERHEAD..];
    let range = find_value_range(msg, path)?;
    Ok(&msg[range])
}

fn check_version(request: &Request, response: &Response) -> Result<(), ValidationError> {
    let version = *response.srep().ver();
    if request.ver().versions().contains(&version) {
        Ok(())
    } else {
        Err(ValidationError::UnofferedVersion(version))
    }
}

/// RFC 5.2.5 obliges the server, not the client; the client enforces it on its own queries
/// only. Not part of [`ResponseValidator::validate`], so stored reports that contain such a
/// response still validate.
pub fn check_vers_contains_ver(response: &Response) -> Result<(), ValidationError> {
    let ver = *response.srep().ver();
    let vers = response.srep().vers().versions();

    if vers.contains(&ver) {
        Ok(())
    } else {
        Err(ValidationError::VerNotInVers {
            ver,
            vers: vers.to_vec(),
        })
    }
}

fn check_dele_signature(
    long_term_key: &VerifyingKey,
    response_bytes: &[u8],
    response: &Response,
) -> Result<(), ValidationError> {
    let dele_bytes = received_value(response_bytes, &[Tag::CERT, Tag::DELE])?;
    let prefix = response.srep().ver().dele_prefix();
    let signature = response.cert().sig();

    if verify_with_context_key(long_term_key, prefix, dele_bytes, signature.as_ref()) {
        Ok(())
    } else {
        Err(ValidationError::BadSignature(
            "signature on DELE is invalid".to_string(),
        ))
    }
}

/// `delegated_key` is the parsed form of the response's DELE public key
fn check_srep_signature(
    delegated_key: &VerifyingKey,
    response_bytes: &[u8],
    response: &Response,
) -> Result<(), ValidationError> {
    let srep_bytes = received_value(response_bytes, &[Tag::SREP])?;
    let prefix = response.srep().ver().srep_prefix();
    let pubk = response.cert().dele().pubk();

    if verify_with_context_key(delegated_key, prefix, srep_bytes, response.sig().as_ref()) {
        Ok(())
    } else {
        let msg = format!(
            "signature {:?} by {:?} on SREP is invalid",
            response.sig(),
            pubk
        );
        Err(ValidationError::BadSignature(msg))
    }
}

fn check_merkle_proof(request_bytes: &[u8], response: &Response) -> Result<(), ValidationError> {
    let merkle_path = response.path();
    let index = response.indx() as usize;

    let Some(computed_root) = root_from_paths(index, request_bytes, merkle_path) else {
        let msg = format!(
            "INDX {index} has nonzero bits beyond the PATH length {}",
            merkle_path.depth()
        );
        return Err(ValidationError::FailedProof(msg));
    };
    let response_root = response.srep().root().as_array();

    if computed_root != *response_root {
        let msg = format!(
            "Nonce is not present in the response's merkle tree: computed {} != ROOT {}",
            HEXLOWER.encode(&computed_root),
            HEXLOWER.encode(response_root)
        );
        return Err(ValidationError::FailedProof(msg));
    }

    Ok(())
}

fn check_midpoint(response: &Response) -> Result<(), ValidationError> {
    let midpoint = response.srep().midp();
    let mint = response.cert().dele().mint();
    let maxt = response.cert().dele().maxt();

    if midpoint < mint {
        let msg = format!("midpoint ({midpoint}) is *before* delegation span ({mint}, {maxt})");
        return Err(ValidationError::InvalidMidpoint(msg));
    }
    if midpoint > maxt {
        let msg = format!("midpoint ({midpoint}) is *after* delegation span ({mint}, {maxt})");
        return Err(ValidationError::InvalidMidpoint(msg));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use ValidationError::{BadSignature, InvalidMidpoint};
    use data_encoding::BASE64;
    use roughenough_common::crypto::verify_with_context;
    use roughenough_common::p384::VerifyingKey;
    use roughenough_protocol::response::Response;
    use roughenough_protocol::tags::{ProtocolVersion, PublicKey};
    use roughenough_protocol::wire::FromFrame;

    use crate::transport::testing::{signed_response, signed_response_with_wire_vers};
    use crate::validation::{
        ResponseValidator, ValidationError, check_dele_signature, check_merkle_proof,
        check_midpoint, check_srep_signature, check_vers_contains_ver, received_value,
    };

    /// The exchange recorded by the server crate's `fixture_generation` test
    const P384_REQUEST: &[u8] =
        include_bytes!("../../roughenough-protocol/testdata/p384-request.104172a3");
    const P384_RESPONSE: &[u8] =
        include_bytes!("../../roughenough-protocol/testdata/p384-response.104172a3");
    const P384_PUB_KEY: &[u8] =
        b"A0kXoI4o8sWRn2DG/7+cQSxgLQ6M1Codt1Cr5ERx0SqlcN6meCCyFthCjiquQMD8ygAAAA==";

    fn verifying_key(pub_key_b64: &[u8]) -> VerifyingKey {
        VerifyingKey::new(pub_key(pub_key_b64).as_ref()).unwrap()
    }

    fn delegated_key(response: &Response) -> VerifyingKey {
        VerifyingKey::new(response.cert().dele().pubk().as_ref()).unwrap()
    }

    fn pub_key(pub_key_b64: &[u8]) -> PublicKey {
        let pub_key = BASE64.decode(pub_key_b64).unwrap();
        PublicKey::try_from(pub_key.as_slice()).unwrap()
    }

    fn validator_for(pub_key_b64: &[u8]) -> ResponseValidator {
        ResponseValidator::new(Some(pub_key(pub_key_b64)))
    }

    fn test_request_bytes() -> Vec<u8> {
        use roughenough_protocol::ToFrame;
        use roughenough_protocol::request::Request;
        use roughenough_protocol::tags::Nonce;

        Request::new(&Nonce::from([0x42u8; 32]))
            .as_frame_bytes()
            .unwrap()
    }

    #[test]
    fn recorded_fixture_validates() {
        let response = validator_for(P384_PUB_KEY)
            .validate(P384_REQUEST, P384_RESPONSE)
            .unwrap();
        assert_eq!(*response.srep().ver(), ProtocolVersion::P384);
        assert_eq!(response.srep().midp(), 1_791_158_400);
    }

    #[test]
    fn invalid_long_term_key_fails_every_response() {
        // Nonzero padding: 52 bytes, but not a valid key encoding
        let mut key_bytes = *pub_key(P384_PUB_KEY).as_array();
        key_bytes[PublicKey::SIZE - 1] = 1;
        let validator = ResponseValidator::new(Some(PublicKey::from(key_bytes)));

        match validator.validate(P384_REQUEST, P384_RESPONSE) {
            Err(BadSignature(msg)) => assert!(msg.contains("long-term public key"), "{msg}"),
            other => panic!("expected BadSignature, got {other:?}"),
        }
    }

    #[test]
    fn responses_under_alternating_delegated_keys_validate() {
        use roughenough_protocol::ToFrame;
        use roughenough_server::test_utils::TestContext;

        // Two server instances with the same long-term key and different online keys, as
        // after a key rotation. The validator remembers one delegated key at a time.
        let mut first = TestContext::new_at(1, 1000);
        let mut second = TestContext::new_at(1, 1000);
        let validator = ResponseValidator::new(Some(first.key_source.public_key()));

        let mut delegated_keys = Vec::new();
        for round in 0..3 {
            for ctx in [&mut first, &mut second] {
                let (request, response) = ctx.create_interaction_pair(1000 + round);
                let request_bytes = request.as_frame_bytes().unwrap();
                let response_bytes = response.as_frame_bytes().unwrap();

                validator.validate(&request_bytes, &response_bytes).unwrap();
                delegated_keys.push(*response.cert().dele().pubk());
            }
        }
        assert_ne!(delegated_keys[0], delegated_keys[1]);

        // A cached key must not be used for a response that names a different one
        let (request, response) = first.create_interaction_pair(2000);
        let mut swapped = response.clone();
        let mut cert = swapped.cert().clone();
        let mut dele = cert.dele().clone();
        dele.set_pubk(delegated_keys[1]);
        cert.set_dele(dele);
        swapped.set_cert(cert);

        let request_bytes = request.as_frame_bytes().unwrap();
        validator
            .validate(&request_bytes, &response.as_frame_bytes().unwrap())
            .unwrap();
        let result = validator.validate(&request_bytes, &swapped.as_frame_bytes().unwrap());
        assert!(matches!(result, Err(BadSignature(_))), "{result:?}");
    }

    #[test]
    fn validate_returns_the_parsed_response() {
        let validated = validator_for(P384_PUB_KEY)
            .validate(P384_REQUEST, P384_RESPONSE)
            .unwrap();
        let parsed = Response::from_frame_bytes(P384_RESPONSE).unwrap();

        assert_eq!(validated.srep().midp(), parsed.srep().midp());
        assert_eq!(validated.srep().root(), parsed.srep().root());
    }

    #[test]
    fn truncated_response_is_invalid_message() {
        match validator_for(P384_PUB_KEY).validate(P384_REQUEST, &P384_RESPONSE[..100]) {
            Err(ValidationError::InvalidMessage(_)) => {}
            other => panic!("expected InvalidMessage, got {other:?}"),
        }
    }

    #[test]
    fn signatures_do_not_verify_with_the_rfc_context_strings() {
        use roughenough_protocol::tag::Tag;

        // RFC 10049 sections 5.2.2 and 5.2.5; the variant replaces both strings
        const RFC_DELE_PREFIX: &[u8] = b"Roughtime v1 delegation signature\x00";
        const RFC_SREP_PREFIX: &[u8] = b"Roughtime v1 response signature\x00";

        let response = Response::from_frame_bytes(P384_RESPONSE).unwrap();
        let long_term_key = BASE64.decode(P384_PUB_KEY).unwrap();
        let dele = received_value(P384_RESPONSE, &[Tag::CERT, Tag::DELE]).unwrap();
        let srep = received_value(P384_RESPONSE, &[Tag::SREP]).unwrap();
        let dele_sig = response.cert().sig().as_ref();
        let srep_sig = response.sig().as_ref();
        let online_key = response.cert().dele().pubk().as_ref();
        let version = ProtocolVersion::P384;

        let dele_verifies = |prefix| verify_with_context(&long_term_key, prefix, dele, dele_sig);
        let srep_verifies = |prefix| verify_with_context(online_key, prefix, srep, srep_sig);

        assert!(dele_verifies(version.dele_prefix()));
        assert!(!dele_verifies(RFC_DELE_PREFIX));
        assert!(srep_verifies(version.srep_prefix()));
        assert!(!srep_verifies(RFC_SREP_PREFIX));
    }

    /// The recorded response with `s` of the signature at `sig_path` replaced by `n - s`:
    /// the other signature that plain ECDSA accepts for the same message
    fn response_with_high_s(sig_path: &[roughenough_protocol::tag::Tag]) -> Vec<u8> {
        use roughenough_common::p384;
        use roughenough_protocol::header::find_value_range;
        use roughenough_protocol::wire::FRAME_OVERHEAD;

        let mut response_bytes = P384_RESPONSE.to_vec();
        let message = &response_bytes[FRAME_OVERHEAD..];
        let sig_range = find_value_range(message, sig_path).unwrap();
        let start = FRAME_OVERHEAD + sig_range.start;
        let end = FRAME_OVERHEAD + sig_range.end;

        let mut signature: [u8; p384::SIGNATURE_LEN] =
            response_bytes[start..end].try_into().unwrap();
        assert!(p384::is_low_s(&signature));
        p384::negate_s(&mut signature);
        response_bytes[start..end].copy_from_slice(&signature);
        response_bytes
    }

    #[test]
    fn high_s_response_signature_is_rejected() {
        use roughenough_protocol::tag::Tag;

        let response_bytes = response_with_high_s(&[Tag::SIG]);

        match validator_for(P384_PUB_KEY).validate(P384_REQUEST, &response_bytes) {
            Err(BadSignature(msg)) => assert!(msg.contains("SREP")),
            other => panic!("expected BadSignature, got {other:?}"),
        }
    }

    #[test]
    fn high_s_delegation_signature_is_rejected() {
        use roughenough_protocol::tag::Tag;

        let response_bytes = response_with_high_s(&[Tag::CERT, Tag::SIG]);

        match validator_for(P384_PUB_KEY).validate(P384_REQUEST, &response_bytes) {
            Err(BadSignature(msg)) => assert!(msg.contains("DELE")),
            other => panic!("expected BadSignature, got {other:?}"),
        }
    }

    #[test]
    fn response_with_unoffered_version_is_rejected() {
        use roughenough_protocol::ToFrame;
        use roughenough_protocol::request::Request;

        // RFC 7: "version numbers not in the request" make a response invalid. Here the
        // request offered only RFC version 1.
        let response = Response::from_frame_bytes(P384_RESPONSE).unwrap();
        let request = Request::new_with_versions(response.nonc(), &[ProtocolVersion::RFC]);
        let request_bytes = request.as_frame_bytes().unwrap();

        match validator_for(P384_PUB_KEY).validate(&request_bytes, P384_RESPONSE) {
            Err(ValidationError::UnofferedVersion(v)) => assert_eq!(v, ProtocolVersion::P384),
            other => panic!("expected UnofferedVersion, got {other:?}"),
        }
    }

    #[test]
    fn dele_signature_is_validated() {
        let response = Response::from_frame_bytes(P384_RESPONSE).unwrap();
        let long_term_key = verifying_key(P384_PUB_KEY);

        check_dele_signature(&long_term_key, P384_RESPONSE, &response).unwrap();
    }

    #[test]
    fn srep_signature_is_validated() {
        use roughenough_protocol::ToFrame;
        use roughenough_server::test_utils::TestContext;

        let mut ctx = TestContext::new(64);
        let (_request, response) = ctx.create_interaction_pair(1000);
        let response_bytes = response.as_frame_bytes().unwrap();

        check_srep_signature(&delegated_key(&response), &response_bytes, &response).unwrap();
    }

    #[test]
    fn corrupt_dele_signature_is_detected() {
        use roughenough_protocol::header::find_value_range;
        use roughenough_protocol::tag::Tag;
        use roughenough_protocol::wire::FRAME_OVERHEAD;

        let mut response_bytes = P384_RESPONSE.to_vec();

        // Corrupt the last byte of the DELE value (high byte of MAXT) in the
        // received bytes; the message still parses but the signature is broken
        let dele_range =
            find_value_range(&response_bytes[FRAME_OVERHEAD..], &[Tag::CERT, Tag::DELE]).unwrap();
        response_bytes[FRAME_OVERHEAD + dele_range.end - 1] ^= 0xff;

        let response = Response::from_frame_bytes(&response_bytes).unwrap();
        let long_term_key = verifying_key(P384_PUB_KEY);

        match check_dele_signature(&long_term_key, &response_bytes, &response) {
            Err(BadSignature(msg)) => assert!(msg.contains("DELE")), // ok, expected failure
            Err(e) => panic!("expected BadSignature, got {e:?}"),
            Ok(_) => panic!("expected validation to fail"),
        }
    }

    #[test]
    fn corrupt_srep_signature_is_detected() {
        use roughenough_protocol::ToFrame;
        use roughenough_protocol::header::find_value_range;
        use roughenough_protocol::tag::Tag;
        use roughenough_protocol::wire::FRAME_OVERHEAD;
        use roughenough_server::test_utils::TestContext;

        let mut ctx = TestContext::new(64);
        let (_request, response) = ctx.create_interaction_pair(1000);
        let mut response_bytes = response.as_frame_bytes().unwrap();

        // Corrupt the last byte of the SREP value (part of ROOT) in the received bytes
        let srep_range = find_value_range(&response_bytes[FRAME_OVERHEAD..], &[Tag::SREP]).unwrap();
        response_bytes[FRAME_OVERHEAD + srep_range.end - 1] ^= 0xff;

        match check_srep_signature(&delegated_key(&response), &response_bytes, &response) {
            Err(BadSignature(msg)) => assert!(msg.contains("SREP")), // ok, expected failure
            Err(e) => panic!("expected BadSignature, got {e:?}"),
            Ok(_) => panic!("expected validation to fail"),
        }
    }

    #[test]
    fn midpoint_is_validated() {
        let response1 = Response::from_frame_bytes(P384_RESPONSE).unwrap();

        // Happy-path should pass
        check_midpoint(&response1).unwrap();
    }

    #[test]
    fn midpoint_outside_of_dele_bounds_is_detected() {
        let response = Response::from_frame_bytes(P384_RESPONSE).unwrap();

        //
        // Change request so that the midpoint is *before* MINT
        //
        let mut response1 = response.clone();
        let mut cert1 = response1.cert().clone();
        let mut dele1 = cert1.dele().clone();

        dele1.set_mint(response1.srep().midp() + 1000);
        cert1.set_dele(dele1);
        response1.set_cert(cert1);

        match check_midpoint(&response1) {
            Err(InvalidMidpoint(msg)) => assert!(msg.contains("before")),
            Err(e) => panic!("expected InvalidMidpoint, got {e:?}"),
            Ok(_) => panic!("expected validation to fail"),
        }

        //
        // Other direction: request midpoint is *after* MAXT
        //
        let mut response2 = response.clone();
        let mut cert2 = response2.cert().clone();
        let mut dele2 = cert2.dele().clone();

        dele2.set_maxt(response2.srep().midp() - 1000);
        cert2.set_dele(dele2);
        response2.set_cert(cert2);

        match check_midpoint(&response2) {
            Err(InvalidMidpoint(msg)) => assert!(msg.contains("after")),
            Err(e) => panic!("expected InvalidMidpoint, got {e:?}"),
            Ok(_) => panic!("expected validation to fail"),
        }
    }

    #[test]
    fn merkle_proof_with_wrong_nonce_is_detected() {
        use roughenough_protocol::ToWire;
        use roughenough_protocol::request::RequestPlain;
        use roughenough_protocol::tags::Nonce;

        let nonce = Nonce::from([0x42u8; 32]);
        let request = RequestPlain::new(&nonce);
        let request_bytes = request.as_bytes().unwrap();

        let response = Response::from_frame_bytes(P384_RESPONSE).unwrap();

        // This should fail because the response was for a different nonce
        match check_merkle_proof(&request_bytes, &response) {
            Err(ValidationError::FailedProof(_)) => {} // ok, expected failure
            Err(e) => panic!("expected ValidationError::FailedProof, got {e:?}"),
            Ok(_) => panic!("expected validation to fail"),
        }
    }

    #[test]
    fn greased_response_with_valid_signatures_validates() {
        // RFC 7 / 9.2: a response may carry undefined tags (including inside
        // SREP and DELE) with signatures computed over the bytes as sent. The
        // client MUST ignore the undefined tags and the response validates.
        let request_bytes = test_request_bytes();
        let (pub_key, response_bytes) = signed_response(
            &request_bytes,
            ProtocolVersion::P384,
            &[ProtocolVersion::P384],
            true,
        );
        let validator = ResponseValidator::new(Some(pub_key));

        let response = validator.validate(&request_bytes, &response_bytes).unwrap();
        assert_eq!(response.srep().midp(), 1000);
    }

    #[test]
    fn vers_without_ver_is_rejected() {
        use roughenough_protocol::tags::{SignedResponse, SupportedVersions};

        // The typed list can hold a version the parser would drop
        let mut srep = SignedResponse::default();
        srep.set_ver(ProtocolVersion::P384);
        srep.set_vers(&SupportedVersions::new(&[ProtocolVersion::RFC]));
        let mut response = Response::default();
        response.set_srep(srep);

        match check_vers_contains_ver(&response) {
            Err(ValidationError::VerNotInVers { ver, vers }) => {
                assert_eq!(ver, ProtocolVersion::P384);
                assert_eq!(vers, vec![ProtocolVersion::RFC]);
            }
            other => panic!("expected VerNotInVers, got {other:?}"),
        }
    }

    #[test]
    fn received_vers_without_a_known_version_is_invalid_message() {
        use roughenough_protocol::error::Error;

        // A correctly signed response whose VERS lists only RFC version 1
        let request_bytes = test_request_bytes();
        let (pub_key, response_bytes) = signed_response(
            &request_bytes,
            ProtocolVersion::P384,
            &[ProtocolVersion::RFC],
            false,
        );

        let validator = ResponseValidator::new(Some(pub_key));
        match validator.validate(&request_bytes, &response_bytes) {
            Err(ValidationError::InvalidMessage(Error::NoSupportedVersions)) => (),
            other => panic!("expected NoSupportedVersions, got {other:?}"),
        }
    }

    /// `count` ascending versions: version 1, then consecutive experimental versions
    /// ending at the one this client speaks
    fn versions_ending_at_p384(count: u32) -> Vec<u32> {
        let last = ProtocolVersion::P384.as_u32();
        let experimental = (0..count - 1).map(|i| last - (count - 2) + i);
        std::iter::once(1u32).chain(experimental).collect()
    }

    #[test]
    fn reply_listing_thirteen_versions_validates() {
        // The selected version sorts last in VERS, behind twelve versions this client
        // does not know
        let wire_vers = versions_ending_at_p384(13);
        assert_eq!(wire_vers.len(), 13);

        let request_bytes = test_request_bytes();
        let (pub_key, response_bytes) = signed_response_with_wire_vers(
            &request_bytes,
            ProtocolVersion::P384,
            &wire_vers,
            false,
        );

        let validator = ResponseValidator::new(Some(pub_key));
        let response = validator.validate(&request_bytes, &response_bytes).unwrap();

        check_vers_contains_ver(&response).unwrap();
        assert_eq!(response.srep().ver(), &ProtocolVersion::P384);
        assert_eq!(response.srep().vers().versions(), &[ProtocolVersion::P384]);
    }

    #[test]
    fn reply_listing_thirty_two_versions_validates() {
        // The longest VERS that RFC 5.2.5 permits
        let wire_vers = versions_ending_at_p384(32);
        assert_eq!(wire_vers.len(), 32);

        let request_bytes = test_request_bytes();
        let (pub_key, response_bytes) = signed_response_with_wire_vers(
            &request_bytes,
            ProtocolVersion::P384,
            &wire_vers,
            false,
        );

        let validator = ResponseValidator::new(Some(pub_key));
        let response = validator.validate(&request_bytes, &response_bytes).unwrap();

        check_vers_contains_ver(&response).unwrap();
    }

    #[test]
    fn reply_listing_thirty_three_versions_is_invalid_message() {
        use roughenough_protocol::error::Error;

        let wire_vers = versions_ending_at_p384(33);
        assert_eq!(wire_vers.len(), 33);

        let request_bytes = test_request_bytes();
        let (pub_key, response_bytes) = signed_response_with_wire_vers(
            &request_bytes,
            ProtocolVersion::P384,
            &wire_vers,
            false,
        );

        let validator = ResponseValidator::new(Some(pub_key));
        let result = validator.validate(&request_bytes, &response_bytes);

        match result {
            Err(ValidationError::InvalidMessage(Error::TooManyVersions(33))) => (),
            other => panic!("expected TooManyVersions, got {other:?}"),
        }
    }

    #[test]
    fn reply_repeating_a_version_is_invalid_message() {
        use roughenough_protocol::error::Error;

        let version = ProtocolVersion::P384.as_u32();
        let wire_vers = [1, version, version];

        let request_bytes = test_request_bytes();
        let (pub_key, response_bytes) = signed_response_with_wire_vers(
            &request_bytes,
            ProtocolVersion::P384,
            &wire_vers,
            false,
        );

        let validator = ResponseValidator::new(Some(pub_key));
        let result = validator.validate(&request_bytes, &response_bytes);

        match result {
            Err(ValidationError::InvalidMessage(Error::UnorderedVersion(2, value))) => {
                assert_eq!(value, version);
            }
            other => panic!("expected UnorderedVersion, got {other:?}"),
        }
    }

    #[test]
    fn vers_with_ver_passes() {
        let request_bytes = test_request_bytes();
        let (_, response_bytes) = signed_response(
            &request_bytes,
            ProtocolVersion::P384,
            &[ProtocolVersion::RFC, ProtocolVersion::P384],
            false,
        );
        let response = Response::from_frame_bytes(&response_bytes).unwrap();

        check_vers_contains_ver(&response).unwrap();
    }

    #[test]
    fn merkle_proof_with_leftover_index_bits_is_detected() {
        use roughenough_protocol::ToFrame;
        use roughenough_server::test_utils::TestContext;

        let mut ctx = TestContext::new(64);
        let (request, mut response) = ctx.create_interaction_pair(1000);
        let request_bytes = request.as_frame_bytes().unwrap();

        // Sanity check: the unmodified proof is valid
        check_merkle_proof(&request_bytes, &response).unwrap();

        // RFC 5.3.1: any nonzero INDX bits beyond the PATH length must fail
        response.set_indx(response.indx() | (1 << response.path().depth()));

        match check_merkle_proof(&request_bytes, &response) {
            Err(ValidationError::FailedProof(_)) => {} // ok, expected failure
            Err(e) => panic!("expected ValidationError::FailedProof, got {e:?}"),
            Ok(_) => panic!("expected validation to fail"),
        }
    }
}

#[cfg(test)]
mod causality {
    use super::*;
    use crate::test_utils::{hostile_measurement, measurement};

    #[test]
    fn midpoint_smaller_than_radius_saturates_and_is_not_a_violation() {
        // MIDP < RADI must saturate to zero
        let hostile = hostile_measurement(10, 100);
        assert_eq!(hostile.lower_bound(), 0);

        let normal = measurement(1000);
        let violations = CausalityViolation::find(&[hostile, normal]);
        assert!(
            violations.is_empty(),
            "saturated lower bound must not flag a violation against an honest server"
        );
    }

    #[test]
    fn midpoint_near_u64_max_saturates() {
        let hostile = hostile_measurement(u64::MAX - 1, 100);
        assert_eq!(hostile.upper_bound(), u64::MAX);
    }

    #[test]
    fn empty() {
        let measurements = vec![];
        let result = CausalityViolation::find(&measurements);
        assert!(
            result.is_empty(),
            "Empty measurements should return no violations"
        );
    }

    #[test]
    fn single() {
        let measurements = vec![measurement(1000000)];
        let result = CausalityViolation::find(&measurements);
        assert!(
            result.is_empty(),
            "Single measurement should return no violations"
        );
    }

    #[test]
    fn valid_sequence() {
        // Create causally consistent measurements
        // M0: [ 995, 1005]
        // M1: [1995, 2005]
        // M2: [2995, 3005]
        let measurements = vec![measurement(1000), measurement(2000), measurement(3000)];

        let result = CausalityViolation::find(&measurements);
        assert!(
            result.is_empty(),
            "Valid causal sequence should return no violations"
        );
    }

    #[test]
    fn invalid_sequence() {
        // Create causally inconsistent measurements
        // M0: [1995, 2005]
        // M1: [995, 1005]
        // Violation: 1995 > 1005
        let measurements = vec![measurement(2000), measurement(1000)];

        let violations = CausalityViolation::find(&measurements);
        assert!(
            !violations.is_empty(),
            "Invalid sequence should return some violations"
        );

        assert_eq!(violations.len(), 1, "Should have exactly one violation");

        let v = &violations[0];
        assert_eq!(v.lower_bound_i(), 1995);
        assert_eq!(v.upper_bound_j(), 1005);
        assert_eq!((v.index_i(), v.index_j()), (0, 1));
        assert_eq!(v.chain().len(), 2, "chain covers measurements 0..=j");
    }

    #[test]
    fn multiple_violations() {
        // Create multiple violations
        // M0: [2995, 3005]
        // M1: [ 995, 1005] - violates with M0
        // M2: [1000, 1010] - violates with M0
        let measurements = vec![measurement(3000), measurement(1000), measurement(1005)];

        let violations = CausalityViolation::find(&measurements);
        assert!(!violations.is_empty(), "Should have violations");
        assert_eq!(violations.len(), 2, "Should have exactly two violations");

        // Check first violation (0,1)
        assert_eq!(violations[0].lower_bound_i(), 2995);
        assert_eq!(violations[0].upper_bound_j(), 1005);
        assert_eq!(violations[0].chain().len(), 2);

        // Check second violation (0,2)
        assert_eq!(violations[1].lower_bound_i(), 2995);
        assert_eq!(violations[1].upper_bound_j(), 1010);
        assert_eq!(violations[1].chain().len(), 3);
    }

    #[test]
    fn edge_case() {
        // boundary condition: lower_bound_i == upper_bound_j
        // M0: [995, 1005]
        // M1: [985, 995]
        // This is valid (995 <= 995)
        let measurements = vec![measurement(1000), measurement(990)];

        let result = CausalityViolation::find(&measurements);
        assert!(result.is_empty(), "Exact boundary should be valid");
    }

    #[test]
    fn violating_pairs_boundary_is_not_a_violation() {
        // lower_i == upper_j is causally consistent; only strictly greater
        // demonstrates a violation
        assert!(violating_pairs(&[interval(1000, 5), interval(990, 5)]).is_empty());
        assert_eq!(
            violating_pairs(&[interval(1001, 5), interval(990, 5)]),
            vec![(0, 1)]
        );
    }

    #[test]
    fn violating_pairs_hostile_bounds_saturate() {
        // MIDP < RADI saturates to zero instead of wrapping
        assert!(violating_pairs(&[interval(10, 100), interval(1000, 5)]).is_empty());
        // MIDP near u64::MAX saturates the upper bound
        assert!(violating_pairs(&[interval(u64::MAX, 5), interval(u64::MAX - 1, 100)]).is_empty());
    }
}
