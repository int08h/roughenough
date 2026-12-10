//! Regenerates the recorded exchanges under `roughenough-protocol/testdata`.
//!
//! The fixtures are responses from this implementation's own server. ECDSA signatures are
//! randomized, so a regenerated fixture differs from the committed one in its signature
//! bytes while remaining valid; regenerate only when the wire format changes, and commit
//! the result.
//!
//! Run with:
//!   cargo test -p roughenough-server --test fixture_generation -- --ignored --nocapture

use std::net::SocketAddr;
use std::path::PathBuf;

use data_encoding::BASE64;
use roughenough_common::crypto::make_srv_commitment;
use roughenough_protocol::ToFrame;
use roughenough_protocol::request::Request;
use roughenough_protocol::tags::{Nonce, ProtocolVersion};
use roughenough_server::test_utils::TestContext;

/// MIDP of every fixture: 2026-10-05T00:00:00Z
const EPOCH: u64 = 1_791_158_400;

const SINGLE_NONCE: &str = "104172a3d405366798c9fa2b5c8dbeef205182b3e4154677a8d90a3b6c9dceff";
const SRV_NONCE: &str = "417aa962cd46e1e5073e84b907ead5773b0cf191438fc013ea0c538bc689ceca";
const PATH6_NONCE: &str = "4c16c619d7716fae49552b3393fd07cff4c6f16a1ab5a2f7ce5240f94a6d1f29";

/// Requests in the batch behind the PATH fixture: the largest the server accepts, giving a 6-level tree
const PATH6_BATCH: usize = 64;
const PATH6_INDEX: usize = 2;

fn nonce(hex: &str) -> Nonce {
    let bytes = data_encoding::HEXLOWER.decode(hex.as_bytes()).unwrap();
    Nonce::try_from(bytes.as_slice()).unwrap()
}

fn write_fixture(name: &str, bytes: &[u8]) {
    let mut path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    path.push("../roughenough-protocol/testdata");
    path.push(name);
    std::fs::write(&path, bytes).unwrap();
    println!("wrote {} ({} bytes)", path.display(), bytes.len());
}

#[test]
#[ignore = "rewrites the recorded fixtures under roughenough-protocol/testdata"]
fn regenerate_fixtures() {
    // A single request and its response: empty PATH, the smallest response
    let mut ctx = TestContext::new_at(1, EPOCH);
    let long_term_key = ctx.key_source.public_key();
    println!(
        "long-term public key (seed [42; 32]): {}",
        BASE64.encode(long_term_key.as_ref())
    );

    let (request, response) = ctx.create_interaction_pair_with_nonce(EPOCH, &nonce(SINGLE_NONCE));
    write_fixture("p384-request.104172a3", &request.as_frame_bytes().unwrap());
    write_fixture(
        "p384-response.104172a3",
        &response.as_frame_bytes().unwrap(),
    );

    // A request that commits to the server's long-term key with SRV
    let srv = make_srv_commitment(&long_term_key);
    let srv_request = Request::new_with_server(&nonce(SRV_NONCE), &srv);
    write_fixture(
        "p384-request.SRV.417aa962",
        &srv_request.as_frame_bytes().unwrap(),
    );

    // One request and response out of a large batch: a 6-element PATH at INDX 2
    let mut ctx = TestContext::new_at(PATH6_BATCH as u8, EPOCH);
    let addr: SocketAddr = "127.0.0.1:8080".parse().unwrap();
    let mut requests = Vec::new();
    for index in 0..PATH6_BATCH {
        let request_nonce = if index == PATH6_INDEX {
            nonce(PATH6_NONCE)
        } else {
            let mut bytes = [0u8; 32];
            bytes[..8].copy_from_slice(&(index as u64).to_le_bytes());
            Nonce::from(bytes)
        };
        let request = Request::new(&request_nonce);
        let request_bytes = request.as_frame_bytes().unwrap();
        ctx.response_handler
            .add_request(&request_bytes, request, ProtocolVersion::P384, addr);
        requests.push(request_bytes);
    }

    let mut responses = Vec::new();
    ctx.response_handler
        .process_responses(|_addr, bytes| responses.push(bytes.to_vec()));
    assert_eq!(responses.len(), PATH6_BATCH);

    write_fixture("p384-request.path6.index2.4c16c619", &requests[PATH6_INDEX]);
    write_fixture(
        "p384-response.path6.index2.4c16c619",
        &responses[PATH6_INDEX],
    );
}
