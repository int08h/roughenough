//! Checks this implementation against the published vectors in `doc/test-vectors`. The same
//! file is checked with an independent library by `doc/test-vectors/check_vectors.py`. The
//! key-encoding and seed-derivation vectors are checked in the keys crate, next to the
//! signer.

use data_encoding::HEXLOWER;
use roughenough_client::ResponseValidator;
use roughenough_common::crypto::{make_srv_commitment, verify_with_context};
use roughenough_common::p384::{self, VerifyError};
use roughenough_protocol::tags::{ProtocolVersion, PublicKey};
use serde_json::Value;

const VECTORS_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../doc/test-vectors/p384-vectors.json"
);

fn vectors() -> Value {
    let text = std::fs::read_to_string(VECTORS_PATH).unwrap();
    serde_json::from_str(&text).unwrap()
}

fn list<'a>(vectors: &'a Value, name: &str) -> &'a [Value] {
    let entries = vectors[name].as_array().unwrap();
    assert!(!entries.is_empty(), "no {name} vectors");
    entries
}

fn bytes(vector: &Value, field: &str) -> Vec<u8> {
    let text = vector[field].as_str().unwrap();
    HEXLOWER.decode(text.as_bytes()).unwrap()
}

fn public_key(vector: &Value, field: &str) -> PublicKey {
    let key: [u8; PublicKey::SIZE] = bytes(vector, field).try_into().unwrap();
    PublicKey::from(key)
}

#[test]
fn version_and_context_strings_match() {
    let vectors = vectors();
    let version = ProtocolVersion::P384;

    assert_eq!(vectors["version"].as_u64(), Some(0x8000_0384));
    assert_eq!(bytes(&vectors, "delegation_context"), version.dele_prefix());
    assert_eq!(bytes(&vectors, "response_context"), version.srep_prefix());
}

#[test]
fn srv_commitments_match() {
    let vectors = vectors();
    for vector in list(&vectors, "srv") {
        let key = public_key(vector, "public_key");
        let commitment = make_srv_commitment(&key);
        assert_eq!(commitment.as_ref(), bytes(vector, "srv").as_slice());
    }
}

#[test]
fn signature_vectors_verify() {
    let vectors = vectors();
    for kind in ["delegation_signature", "response_signature"] {
        for vector in list(&vectors, kind) {
            let name = &vector["name"];
            let key = bytes(vector, "public_key");
            let signature = bytes(vector, "signature");

            let verified = p384::verify(&key, &bytes(vector, "signed_bytes"), &signature);
            assert_eq!(verified, Ok(()), "{name}");

            // The same check as the protocol code performs it: context and message apart
            let context = bytes(vector, "context");
            let message = bytes(vector, "message");
            assert!(
                verify_with_context(&key, &context, &message, &signature),
                "{name}"
            );
        }
    }
}

#[test]
fn recorded_exchanges_validate() {
    let vectors = vectors();
    for vector in list(&vectors, "exchanges") {
        let name = &vector["name"];
        let long_term_key = public_key(vector, "long_term_public_key");
        let validator = ResponseValidator::new(Some(long_term_key));

        let request = bytes(vector, "request");
        let response = bytes(vector, "response");
        let validated = validator.validate(&request, &response);
        let validated = validated.unwrap_or_else(|e| panic!("{name}: {e}"));

        assert_eq!(Some(validated.srep().midp()), vector["midpoint"].as_u64());
        assert_eq!(
            Some(u64::from(validated.indx())),
            vector["index"].as_u64(),
            "{name}"
        );
    }
}

#[test]
fn negative_vectors_are_rejected_for_the_stated_reason() {
    let vectors = vectors();
    let mut reasons = Vec::new();

    for vector in list(&vectors, "negative") {
        let name = &vector["name"];
        let key = bytes(vector, "public_key");
        let reason = vector["reason"].as_str().unwrap();

        let result = p384::verify(
            &key,
            &bytes(vector, "signed_bytes"),
            &bytes(vector, "signature"),
        );
        let expected = match reason {
            "high-s" => VerifyError::HighS,
            "key-padding" => VerifyError::KeyPadding,
            "key-prefix" => VerifyError::KeyPrefix(key[0]),
            "key-not-on-curve" => VerifyError::KeyNotOnCurve,
            other => panic!("{name}: unknown reason {other}"),
        };
        assert_eq!(result, Err(expected), "{name}");
        reasons.push(reason);
    }

    for required in ["high-s", "key-padding", "key-prefix", "key-not-on-curve"] {
        assert!(reasons.contains(&required), "no {required} vector");
    }
}
