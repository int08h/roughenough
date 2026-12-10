use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use data_encoding::BASE64;
use roughenough_client::test_utils::{BASE_TIME, chained_measurements};
use roughenough_client::{CausalityViolation, MalfeasanceReport, REPORT_MEDIA_TYPE};
use roughenough_common::p384;
use roughenough_protocol::ToFrame;
use roughenough_protocol::header::find_value_range;
use roughenough_protocol::tag::Tag;
use roughenough_protocol::tags::Nonce;
use roughenough_protocol::wire::FRAME_OVERHEAD;
use roughenough_reporting_server::storage::InMemoryStorage;
use roughenough_reporting_server::{AppState, CreationResponse};
use roughenough_server::test_utils::TestContext;
use tokio::task::JoinHandle;

/// Test server instance that runs in the background
struct TestServer {
    addr: SocketAddr,
    handle: JoinHandle<()>,
}

impl TestServer {
    /// Spawn a new test server on an available port
    async fn spawn() -> Self {
        Self::spawn_with_storage(Arc::new(InMemoryStorage::new())).await
    }

    /// Spawn a test server with specific storage
    async fn spawn_with_storage(storage: Arc<InMemoryStorage>) -> Self {
        let state = AppState { storage };

        let app = roughenough_reporting_server::create_app(state);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let handle = tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });

        TestServer { addr, handle }
    }

    /// Get the base URL for this test server
    fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        // Abort the server task when the test ends
        self.handle.abort();
    }
}

fn create_test_malfeasance_report() -> MalfeasanceReport {
    let measurements = chained_measurements(&[BASE_TIME + 2_000_000, BASE_TIME], None);
    let violation = CausalityViolation::new(&measurements, 0, 1);
    MalfeasanceReport::from_violation(&violation)
}

#[tokio::test]
async fn test_health_endpoint() {
    let server = TestServer::spawn().await;
    let client = reqwest::Client::new();

    let response = client
        .get(format!("{}/health", server.base_url()))
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), 200);
    assert_eq!(response.text().await.unwrap(), "OK");
}

#[tokio::test]
async fn test_submit_valid_report() {
    let server = TestServer::spawn().await;
    let client = reqwest::Client::new();
    let report = create_test_malfeasance_report();

    let response = client
        .post(format!("{}/api/v1/reports", server.base_url()))
        .json(&report)
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), 201);

    let create_response: CreationResponse = response.json().await.unwrap();
    assert!(!create_response.id.is_empty());
}

#[tokio::test]
async fn test_retrieve_report() {
    let server = TestServer::spawn().await;
    let client = reqwest::Client::new();
    let report = create_test_malfeasance_report();

    // Submit report
    let submit_response = client
        .post(format!("{}/api/v1/reports", server.base_url()))
        .json(&report)
        .send()
        .await
        .unwrap();

    let create_response: CreationResponse = submit_response.json().await.unwrap();
    let report_id = create_response.id;

    // Retrieve report
    let get_response = client
        .get(format!(
            "{}/api/v1/reports/{}",
            server.base_url(),
            report_id
        ))
        .send()
        .await
        .unwrap();

    assert_eq!(get_response.status(), 200);

    let stored_report: serde_json::Value = get_response.json().await.unwrap();

    // Verify stored report structure
    assert_eq!(stored_report["id"].as_str().unwrap(), report_id);
    assert!(stored_report["timestamp"].is_string());
    assert!(stored_report["source_ip"].is_string());
    assert!(stored_report["report"]["responses"].is_array());
    assert_eq!(
        stored_report["report"]["responses"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
}

#[tokio::test]
async fn test_invalid_report_missing_entries() {
    let server = TestServer::spawn().await;
    let client = reqwest::Client::new();

    // Create report with only one entry
    let measurements = chained_measurements(&[BASE_TIME], None);
    let measurement = &measurements[0];

    // Manually create a report with only one entry
    let report_json = serde_json::json!({
        "responses": [{
            "request": BASE64.encode(&measurement.request().as_frame_bytes().unwrap()),
            "response": BASE64.encode(&measurement.response().as_frame_bytes().unwrap()),
            "publicKey": BASE64.encode(measurement.public_key().unwrap().as_ref())
        }]
    });

    let response = client
        .post(format!("{}/api/v1/reports", server.base_url()))
        .json(&report_json)
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), 400);
}

#[tokio::test]
async fn test_invalid_report_bad_chaining() {
    let server = TestServer::spawn().await;
    let client = reqwest::Client::new();

    // First Request/Response pair, nonce = [0x44; 32]
    let mut ctx1 = TestContext::new_at(1, BASE_TIME);
    let current_time = ctx1.clock.epoch_seconds();
    let nonce1 = Nonce::from([0x44u8; 32]);
    let public_key = ctx1.key_source.public_key();
    let (request1, response1) = ctx1.create_interaction_pair_with_nonce(current_time, &nonce1);

    // Second Request/Response pair, nonce = [0x55; 32]
    let mut ctx2 = TestContext::new_at(1, BASE_TIME);
    let nonce2 = Nonce::from([0x55u8; 32]);
    let (request2, response2) =
        ctx2.create_interaction_pair_with_nonce(current_time + 1000, &nonce2);

    // Create report with incorrect chaining
    let report_json = serde_json::json!({
        "responses": [
            {
                "request": BASE64.encode(&request1.as_frame_bytes().unwrap()),
                "response": BASE64.encode(&response1.as_frame_bytes().unwrap()),
                "publicKey": BASE64.encode(public_key.as_ref())
            },
            {
                "rand": BASE64.encode(&[0x66u8; 32]), // WRONG rand value (should be [0x55; 32])
                "request": BASE64.encode(&request2.as_frame_bytes().unwrap()),
                "response": BASE64.encode(&response2.as_frame_bytes().unwrap()),
                "publicKey": BASE64.encode(public_key.as_ref())
            }
        ]
    });

    let response = client
        .post(format!("{}/api/v1/reports", server.base_url()))
        .json(&report_json)
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), 400);
}

/// A valid report as JSON, for tests that corrupt one field of it
fn valid_report_json() -> serde_json::Value {
    let report = create_test_malfeasance_report();
    serde_json::to_value(&report).unwrap()
}

async fn submit_status(report_json: &serde_json::Value) -> reqwest::StatusCode {
    let server = TestServer::spawn().await;
    let client = reqwest::Client::new();
    let response = client
        .post(format!("{}/api/v1/reports", server.base_url()))
        .json(report_json)
        .send()
        .await
        .unwrap();
    response.status()
}

/// Rewrites the signature at `sig_path` in the first entry's response to its high-s form,
/// which is the same signature mathematically but not the one encoding the variant allows
fn with_high_s(mut report_json: serde_json::Value, sig_path: &[Tag]) -> serde_json::Value {
    let encoded = report_json["responses"][0]["response"].as_str().unwrap();
    let mut response_bytes = BASE64.decode(encoded.as_bytes()).unwrap();

    let message = &response_bytes[FRAME_OVERHEAD..];
    let sig_range = find_value_range(message, sig_path).unwrap();
    let start = FRAME_OVERHEAD + sig_range.start;
    let end = FRAME_OVERHEAD + sig_range.end;

    let mut signature: [u8; p384::SIGNATURE_LEN] = response_bytes[start..end].try_into().unwrap();
    assert!(p384::is_low_s(&signature));
    p384::negate_s(&mut signature);
    response_bytes[start..end].copy_from_slice(&signature);

    report_json["responses"][0]["response"] = BASE64.encode(&response_bytes).into();
    report_json
}

fn with_public_key(mut report_json: serde_json::Value, key: &[u8]) -> serde_json::Value {
    report_json["responses"][0]["publicKey"] = BASE64.encode(key).into();
    report_json
}

fn first_public_key(report_json: &serde_json::Value) -> Vec<u8> {
    let encoded = report_json["responses"][0]["publicKey"].as_str().unwrap();
    BASE64.decode(encoded.as_bytes()).unwrap()
}

#[tokio::test]
async fn unmodified_report_json_is_accepted() {
    assert_eq!(submit_status(&valid_report_json()).await, 201);
}

#[tokio::test]
async fn report_with_high_s_response_signature_is_rejected() {
    let report_json = with_high_s(valid_report_json(), &[Tag::SIG]);
    assert_eq!(submit_status(&report_json).await, 400);
}

#[tokio::test]
async fn report_with_high_s_delegation_signature_is_rejected() {
    let report_json = with_high_s(valid_report_json(), &[Tag::CERT, Tag::SIG]);
    assert_eq!(submit_status(&report_json).await, 400);
}

#[tokio::test]
async fn report_with_nonzero_key_padding_is_rejected() {
    let valid = valid_report_json();
    let mut key = first_public_key(&valid);
    key[p384::PUBLIC_KEY_LEN - 1] = 1;

    assert_eq!(submit_status(&with_public_key(valid, &key)).await, 400);
}

#[tokio::test]
async fn report_with_bad_key_prefix_is_rejected() {
    let valid = valid_report_json();
    let mut key = first_public_key(&valid);
    key[0] = 0x04;

    assert_eq!(submit_status(&with_public_key(valid, &key)).await, 400);
}

#[tokio::test]
async fn report_with_ed25519_length_key_is_rejected() {
    let report_json = with_public_key(valid_report_json(), &[0x11; 32]);
    assert_eq!(submit_status(&report_json).await, 400);
}

#[tokio::test]
async fn test_nonexistent_report() {
    let server = TestServer::spawn().await;
    let client = reqwest::Client::new();

    let response = client
        .get(format!(
            "{}/api/v1/reports/nonexistent-id",
            server.base_url()
        ))
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), 404);
}

#[tokio::test]
async fn test_multiple_reports_storage() {
    let server = TestServer::spawn().await;
    let client = reqwest::Client::new();

    let mut report_ids = Vec::new();

    // Submit multiple reports
    for _i in 0..3 {
        let report = create_test_malfeasance_report();

        let response = client
            .post(format!("{}/api/v1/reports", server.base_url()))
            .json(&report)
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), 201);

        let create_response: CreationResponse = response.json().await.unwrap();
        report_ids.push(create_response.id);
    }

    // Verify all reports can be retrieved
    for id in report_ids {
        let response = client
            .get(format!("{}/api/v1/reports/{}", server.base_url(), id))
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), 200);
    }
}

#[tokio::test]
async fn test_storage_cap_returns_503() {
    let storage = Arc::new(InMemoryStorage::with_limits(
        2,
        100,
        Duration::from_secs(60),
    ));
    let server = TestServer::spawn_with_storage(storage).await;
    let client = reqwest::Client::new();

    for _ in 0..2 {
        let response = client
            .post(format!("{}/api/v1/reports", server.base_url()))
            .json(&create_test_malfeasance_report())
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 201);
    }

    // cap+1: the store is full and rejects rather than evicting
    let response = client
        .post(format!("{}/api/v1/reports", server.base_url()))
        .json(&create_test_malfeasance_report())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 503);
}

#[tokio::test]
async fn test_rate_limit_returns_429() {
    let storage = Arc::new(InMemoryStorage::with_limits(
        100,
        2,
        Duration::from_secs(3600),
    ));
    let server = TestServer::spawn_with_storage(storage).await;
    let client = reqwest::Client::new();

    for _ in 0..2 {
        let response = client
            .post(format!("{}/api/v1/reports", server.base_url()))
            .json(&create_test_malfeasance_report())
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 201);
    }

    // A burst from one source trips the fixed-window limit. Cross-source
    // isolation is covered by the storage unit tests: over loopback HTTP
    // every request shares the same source IP.
    let response = client
        .post(format!("{}/api/v1/reports", server.base_url()))
        .json(&create_test_malfeasance_report())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 429);
}

#[tokio::test]
async fn test_registered_media_type_accepted() {
    let server = TestServer::spawn().await;
    let client = reqwest::Client::new();
    let body = serde_json::to_vec(&create_test_malfeasance_report()).unwrap();

    // RFC 8.4.1 registered media type
    let response = client
        .post(format!("{}/api/v1/reports", server.base_url()))
        .header("content-type", REPORT_MEDIA_TYPE)
        .body(body)
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), 201);
}

#[tokio::test]
async fn test_oversized_body_rejected() {
    let server = TestServer::spawn().await;
    let client = reqwest::Client::new();

    // Larger than MAX_REPORT_BODY_BYTES; must be refused before JSON parsing
    let body = vec![b'x'; roughenough_reporting_server::MAX_REPORT_BODY_BYTES + 1];

    let response = client
        .post(format!("{}/api/v1/reports", server.base_url()))
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), 413);
}
