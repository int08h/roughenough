//! Latency percentiles for the signature-bound operations of an exchange.
//!
//! The divan benches report a median and a mean. Comparing signature schemes needs the
//! tail as well, so this bench times each operation individually, keeps every sample,
//! and prints the distribution as a Markdown table row.
//!
//! Run with `cargo bench -p roughenough-server --bench percentiles`.

use std::hint::black_box;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use roughenough_client::ResponseValidator;
use roughenough_common::clocksource::ClockSource;
use roughenough_common::crypto::verify_with_context;
use roughenough_keys::seed::MemoryBackend;
use roughenough_protocol::request::Request;
use roughenough_protocol::tags::{MerkleRoot, Nonce, ProtocolVersion};
use roughenough_protocol::{ToFrame, ToWire};
use roughenough_server::keysource::KeySource;
use roughenough_server::responses::ResponseHandler;
use roughenough_server::test_utils::RequestPipeline;

const WARMUP_SAMPLES: usize = 2_000;
const SAMPLES: usize = 20_000;
const BATCH_SIZES: [usize; 7] = [1, 2, 4, 8, 16, 32, 64];

fn main() {
    println!("| Operation | Samples | min ns | p50 ns | p90 ns | p99 ns | max ns |");
    println!("|---|---|---|---|---|---|---|");

    sign_srep();
    verify_srep();

    for batch_size in BATCH_SIZES {
        batch_processing(batch_size);
    }

    for batch_size in [1, 64] {
        validate_response(batch_size);
    }
}

fn key_source() -> KeySource {
    let seed = Box::new(MemoryBackend::from_random());
    KeySource::new(seed, ClockSource::System, Duration::from_secs(60))
}

fn version() -> ProtocolVersion {
    ProtocolVersion::ADVERTISED[0]
}

fn framed_request(index: usize) -> Vec<u8> {
    let mut nonce = [0u8; 32];
    nonce[..8].copy_from_slice(&(index as u64).to_le_bytes());
    let request = Request::new(&Nonce::from(nonce));
    request.as_frame_bytes().unwrap()
}

/// Times `operation` once per sample and prints the distribution of the samples.
fn measure(name: &str, mut operation: impl FnMut()) {
    for _ in 0..WARMUP_SAMPLES {
        operation();
    }

    let mut samples = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        let start = Instant::now();
        operation();
        samples.push(start.elapsed().as_nanos() as u64);
    }
    samples.sort_unstable();

    let percentile = |p: usize| samples[(samples.len() * p / 100).min(samples.len() - 1)];
    println!(
        "| {name} | {} | {} | {} | {} | {} | {} |",
        samples.len(),
        samples[0],
        percentile(50),
        percentile(90),
        percentile(99),
        samples[samples.len() - 1],
    );
}

/// One online-key signature over a signed response, as the server makes once per batch.
fn sign_srep() {
    let mut online_key = key_source().make_online_key();
    let root = MerkleRoot::default();

    measure("sign SREP (online key)", || {
        black_box(online_key.make_srep(version(), black_box(&root)));
    });
}

/// One signature verification, as the client makes twice per response.
fn verify_srep() {
    let mut online_key = key_source().make_online_key();
    let (srep, signature) = online_key.make_srep(version(), &MerkleRoot::default());
    let srep_bytes = srep.as_bytes().unwrap();
    let public_key = online_key.public_key();
    let prefix = version().srep_prefix();

    measure("verify SREP signature", || {
        let valid = verify_with_context(
            black_box(public_key.as_ref()),
            prefix,
            black_box(&srep_bytes),
            black_box(signature.as_ref()),
        );
        assert!(valid);
    });
}

/// The server's request path for one full batch: validate, build the tree, sign, respond.
fn batch_processing(batch_size: usize) {
    let responder = ResponseHandler::new(64, key_source());
    let mut pipeline = RequestPipeline::with_responder(responder);
    let mut requests: Vec<Vec<u8>> = (0..batch_size).map(framed_request).collect();
    let addr: SocketAddr = "127.0.0.1:8080".parse().unwrap();

    measure(&format!("server batch, {batch_size} requests"), || {
        for request in requests.iter_mut() {
            pipeline.collect(request, addr);
        }

        let mut byte_count = 0;
        pipeline.responder.process_responses(|_addr, bytes| {
            byte_count += bytes.len();
        });
        black_box(byte_count);
    });
}

/// A full client-side validation: both signature checks plus the Merkle path.
fn validate_response(batch_size: usize) {
    let key_source = key_source();
    let long_term_key = key_source.public_key();
    let responder = ResponseHandler::new(64, key_source);
    let mut pipeline = RequestPipeline::with_responder(responder);
    let addr: SocketAddr = "127.0.0.1:8080".parse().unwrap();

    let requests: Vec<Vec<u8>> = (0..batch_size).map(framed_request).collect();
    for request in &requests {
        let mut scratch = request.clone();
        pipeline.collect(&mut scratch, addr);
    }
    let responses = pipeline.drain();
    assert_eq!(responses.len(), batch_size);

    // Responses come back in request order, so the last pair has the longest PATH
    let request = &requests[batch_size - 1];
    let response = &responses[batch_size - 1].1;
    let validator = ResponseValidator::new(Some(long_term_key));

    measure(
        &format!("client validation, response from a batch of {batch_size}"),
        || {
            let validated = validator.validate(black_box(request), black_box(response));
            assert!(validated.is_ok());
        },
    );
}
