//! End-to-end tests through the real router.
//!
//! Every test drives `pigeon_api::router` with a real `AppState` on a real
//! tempdir database and a real (generated, Argon2id-hashed) API key — nothing is
//! stubbed. That matters here: the middleware chain, the sealed-body path, the
//! problem+json mapping and the SQL all have to agree, and only a full request
//! proves they do.

use axum::body::{to_bytes, Body};
use axum::extract::ConnectInfo;
use axum::http::{header, HeaderMap, Method, Request, StatusCode};
use axum::Router;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use pigeon_api::auth::{LOGIN_FAILURE_WINDOW, MAX_LOGIN_FAILURES, MAX_LOGIN_FAILURES_PER_ADDRESS};
use pigeon_api::dns::{DnsError, TxtFuture, TxtResolver};
use pigeon_api::wkd::{HttpsFetcher, KeyFetcher};
use pigeon_api::{ids, ApiConfig, AppState};
use pigeon_core::types::CatchallAction;
use pigeon_core::{ApiKeyScope, Direction, EmailAddress, IpCidr, MessageFolder};
use pigeon_crypto::MasterKey;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use store::{NewMessage, Storage};
use tempfile::TempDir;
use tower::ServiceExt;

/// Master key for the whole suite: tests never inspect it, it only has to seal
/// and open.
const TEST_MASTER_KEY: [u8; 32] = [0x24; 32];
/// Server address used by the DNS-record test.
const TEST_PUBLIC_IP: &str = "203.0.113.10";

struct TestApp {
    // Dropping the tempdir deletes the database the two connections share.
    _dir: TempDir,
    /// Path of the database file, so a test can seed states the API cannot reach
    /// (a message that has been in the trash for 40 days).
    path: PathBuf,
    state: AppState,
    router: Router,
    full_key: String,
    account_id: i64,
}

impl TestApp {
    fn new() -> Self {
        Self::with_config(ApiConfig::default())
    }

    fn with_config(config: ApiConfig) -> Self {
        Self::with_state(config, Arc::new(NoKeys))
    }

    /// Build the app with an explicit TXT resolver (domain verification).
    fn with_txt(config: ApiConfig, txt: Arc<dyn TxtResolver>) -> Self {
        Self::with_everything(config, Arc::new(NoKeys), txt)
    }

    /// Build the app with an explicit key directory.
    ///
    /// Every test injects one: discovery is the only part of the send pipeline
    /// that talks to the network, and a suite that fetched `example.org` would be
    /// slow, flaky and dependent on somebody else's DNS.
    fn with_state(config: ApiConfig, fetcher: Arc<dyn KeyFetcher>) -> Self {
        Self::with_everything(config, fetcher, Arc::new(NoTxt))
    }

    fn with_everything(
        config: ApiConfig,
        fetcher: Arc<dyn KeyFetcher>,
        txt: Arc<dyn TxtResolver>,
    ) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("pigeon.db");
        let state = AppState::open(
            &path,
            MasterKey::parse(&TEST_MASTER_KEY).expect("master key"),
            config,
        )
        .expect("state")
        .with_key_fetcher(fetcher)
        .with_txt_resolver(txt);
        let account = EmailAddress::parse("owner@example.com").expect("address");
        let account_id = state.store.create_account(&account).expect("account");
        let (_, full_key) = pigeon_api::keys::issue(
            &state.store,
            &state.db,
            account_id,
            "full",
            &[ApiKeyScope::Full],
            false,
        )
        .expect("full key");
        let router = pigeon_api::router(state.clone());
        Self {
            _dir: dir,
            path,
            state,
            router,
            full_key,
            account_id,
        }
    }

    /// Issue an extra key with the given scopes.
    fn key_with(&self, scopes: &[ApiKeyScope], sandbox: bool) -> String {
        let (_, key) = pigeon_api::keys::issue(
            &self.state.store,
            &self.state.db,
            self.account_id,
            "scoped",
            scopes,
            sandbox,
        )
        .expect("scoped key");
        key
    }

    async fn call(&self, request: Request<Body>) -> Response {
        let response = self
            .router
            .clone()
            .oneshot(request)
            .await
            .expect("router call");
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = to_bytes(response.into_body(), 8 * 1024 * 1024)
            .await
            .expect("read body");
        let body = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes)
                .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()))
        };
        Response {
            status,
            headers,
            body,
            raw: bytes.to_vec(),
        }
    }

    async fn get(&self, path: &str, key: Option<&str>) -> Response {
        self.call(build(Method::GET, path, key, None, &[])).await
    }

    async fn post(&self, path: &str, key: Option<&str>, body: Value) -> Response {
        self.call(build(Method::POST, path, key, Some(body), &[]))
            .await
    }

    async fn post_with_header(
        &self,
        path: &str,
        key: Option<&str>,
        body: Value,
        name: &'static str,
        value: &str,
    ) -> Response {
        self.call(build(Method::POST, path, key, Some(body), &[(name, value)]))
            .await
    }

    async fn patch(&self, path: &str, key: Option<&str>, body: Value) -> Response {
        self.call(build(Method::PATCH, path, key, Some(body), &[]))
            .await
    }

    async fn delete(&self, path: &str, key: Option<&str>) -> Response {
        self.call(build(Method::DELETE, path, key, None, &[])).await
    }

    /// Queue one email through the API and return its id.
    async fn send(&self, key: &str, body: Value) -> String {
        let response = self.post("/v1/emails", Some(key), body).await;
        assert_eq!(response.status, StatusCode::ACCEPTED, "{:?}", response.body);
        response.body["id"].as_str().expect("id").to_string()
    }
}

/// A key directory that publishes nothing: the default for tests that are not
/// about sealing.
#[derive(Debug)]
struct NoKeys;

impl KeyFetcher for NoKeys {
    fn fetch(&self, _url: &str) -> Result<Option<Vec<u8>>, String> {
        Ok(None)
    }
}

/// A key directory that generates and serves one certificate per address.
///
/// It keeps the private halves so a test can play the recipient and prove the seal
/// really is only openable by the account key.
#[derive(Debug, Default)]
struct KeyDirectory {
    keys: Mutex<HashMap<String, (String, String)>>,
    /// When set, only these addresses publish a key (everything else 404s, like a
    /// domain that has no WKD entry for the address).
    only: Option<Vec<String>>,
}

impl KeyDirectory {
    /// A directory that publishes keys for exactly `addresses`.
    fn only(addresses: &[&str]) -> Self {
        Self {
            keys: Mutex::new(HashMap::new()),
            only: Some(addresses.iter().map(|a| a.to_lowercase()).collect()),
        }
    }

    fn key_for(&self, address: &str) -> (String, String) {
        let address = address.to_lowercase();
        let mut keys = self.keys.lock().expect("lock");
        keys.entry(address.clone())
            .or_insert_with(|| {
                let generated =
                    pigeon_crypto::generate_account_key(&address).expect("generated key");
                (generated.public_armored, generated.private_armored)
            })
            .clone()
    }

    fn private_for(&self, address: &str) -> String {
        self.key_for(address).1
    }
}

impl KeyFetcher for KeyDirectory {
    fn fetch(&self, url: &str) -> Result<Option<Vec<u8>>, String> {
        // Only the simple endpoint answers; the advanced paths are exercised by
        // their own tests.
        let Some((_, query)) = url.split_once("?email=") else {
            return Ok(None);
        };
        let address = query.replace("%40", "@").replace("%2E", ".");
        if let Some(only) = &self.only {
            if !only.contains(&address.to_lowercase()) {
                return Ok(None);
            }
        }
        Ok(Some(self.key_for(&address).0.into_bytes()))
    }
}

/// Points WKD discovery at a loopback port while keeping the production
/// [`HttpsFetcher`] in the path.
///
/// The only thing replaced is DNS: a test cannot own a recipient domain, and a
/// discovery URL always uses port 443, which a test cannot bind. Everything the
/// guard protects — resolution, the public-address filter, TLS, HTTP — is the
/// real implementation (Gitea #129).
#[derive(Debug)]
struct LoopbackDirectory {
    inner: HttpsFetcher,
    port: u16,
    /// Every inner result, so a test can prove the verdict was `NotPublished`
    /// (`Ok(None)`) rather than a transport failure (`Err`), which is what an
    /// attempted connection produces.
    outcomes: Mutex<Vec<Result<Option<Vec<u8>>, String>>>,
}

impl LoopbackDirectory {
    fn new(port: u16) -> Self {
        Self {
            inner: HttpsFetcher::with_deadline(std::time::Duration::from_millis(250)),
            port,
            outcomes: Mutex::new(Vec::new()),
        }
    }

    fn outcomes(&self) -> Vec<Result<Option<Vec<u8>>, String>> {
        self.outcomes.lock().expect("lock").clone()
    }
}

impl KeyFetcher for LoopbackDirectory {
    fn fetch(&self, url: &str) -> Result<Option<Vec<u8>>, String> {
        let rest = url.strip_prefix("https://").unwrap_or(url);
        let path = rest.find('/').map(|index| &rest[index..]).unwrap_or("/");
        let outcome = self
            .inner
            .fetch(&format!("https://127.0.0.1:{}{path}", self.port));
        self.outcomes.lock().expect("lock").push(outcome.clone());
        outcome
    }
}

/// Pull the armored OpenPGP message out of a stored PGP/MIME body.
fn armored_payload(mime: &str) -> String {
    let start = mime
        .find("-----BEGIN PGP MESSAGE-----")
        .unwrap_or_else(|| panic!("no armored payload in {mime}"));
    let end = mime
        .find("-----END PGP MESSAGE-----")
        .map(|index| index + "-----END PGP MESSAGE-----".len())
        .unwrap_or_else(|| panic!("no armored payload end in {mime}"));
    mime[start..end].replace("\r\n", "\n")
}

struct Response {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
    /// Exactly what the handler wrote: `body` is the JSON reading of it, which
    /// cannot represent a binary key.
    raw: Vec<u8>,
}

impl Response {
    fn assert_problem(&self, status: StatusCode, type_: &str) {
        assert_eq!(self.status, status, "{:?}", self.body);
        assert_eq!(self.body["type"], type_, "{:?}", self.body);
        assert_eq!(self.body["status"], status.as_u16(), "{:?}", self.body);
        assert_eq!(
            self.headers[header::CONTENT_TYPE],
            "application/problem+json",
            "every error is a problem document"
        );
        assert!(
            self.body["detail"].as_str().is_some_and(|d| !d.is_empty()),
            "a problem always explains itself: {:?}",
            self.body
        );
    }
}

/// Source address every request reports.
///
/// The WKD endpoints are rate limited per source address, and they read the peer
/// from `ConnectInfo`, which `axum::serve` fills in from the socket. A router
/// driven directly (as here) has no socket, so the harness supplies the same
/// extension the server would.
const TEST_PEER: ([u8; 4], u16) = ([198, 51, 100, 9], 4242);

fn build(
    method: Method,
    path: &str,
    key: Option<&str>,
    body: Option<Value>,
    extra_headers: &[(&str, &str)],
) -> Request<Body> {
    build_from(method, path, key, body, extra_headers, TEST_PEER)
}

fn build_from(
    method: Method,
    path: &str,
    key: Option<&str>,
    body: Option<Value>,
    extra_headers: &[(&str, &str)],
    peer: ([u8; 4], u16),
) -> Request<Body> {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(key) = key {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {key}"));
    }
    for (name, value) in extra_headers {
        builder = builder.header(*name, *value);
    }
    let mut request = match body {
        Some(value) => builder
            .body(Body::from(value.to_string()))
            .expect("request"),
        None => builder.body(Body::empty()).expect("request"),
    };
    request
        .extensions_mut()
        .insert(ConnectInfo(std::net::SocketAddr::from(peer)));
    request
}

fn valid_send() -> Value {
    json!({
        // The caller's own address: `from` is checked against the account and its
        // sender aliases (see `send_from_an_unassigned_alias_is_refused`).
        "from": "Dana <owner@example.com>",
        "to": ["carol@example.org"],
        "cc": ["dave@example.net"],
        "bcc": ["secret@example.org"],
        "subject": "Invoice #2041 paid",
        "text": "Thanks! Your renewal was processed.",
        "tags": ["billing"],
    })
}

// ---------------------------------------------------------------------------
// Send and lifecycle
// ---------------------------------------------------------------------------

#[tokio::test]
async fn post_emails_queues_and_returns_a_lifecycle_view() {
    let app = TestApp::new();
    let response = app
        .post("/v1/emails", Some(&app.full_key), valid_send())
        .await;

    assert_eq!(response.status, StatusCode::ACCEPTED);
    let id = response.body["id"].as_str().expect("id").to_string();
    assert!(id.starts_with("eml_"), "{id}");
    assert_eq!(response.body["status"], "queued");
    assert_eq!(
        response.body["e2e"], "tls_only",
        "no recipient publishes a key in this app: transport TLS only, never a false `sealed`"
    );
    // Rate-limit headers ride on (successful) authenticated responses.
    assert_eq!(response.headers["x-ratelimit-limit"], "10");
    assert!(response.headers.contains_key("x-ratelimit-remaining"));
    assert!(response.headers.contains_key("x-ratelimit-reset"));

    let view = app
        .get(&format!("/v1/emails/{id}"), Some(&app.full_key))
        .await;
    assert_eq!(view.status, StatusCode::OK);
    assert_eq!(view.body["id"], id.as_str());
    assert_eq!(view.body["status"], "queued");
    assert_eq!(view.body["subject"], "Invoice #2041 paid");
    assert_eq!(view.body["from"], "owner@example.com");
    assert_eq!(view.body["to"][0], "carol@example.org");
    assert_eq!(view.body["tags"][0], "billing");
    assert_eq!(view.body["sandbox"], false);
    assert!(
        !view.body.to_string().contains("secret@example.org"),
        "bcc must never be echoed: {}",
        view.body
    );
}

#[tokio::test]
async fn scheduled_sends_report_scheduled_status() {
    let app = TestApp::new();
    let mut body = valid_send();
    body["scheduled_at"] = json!("2030-01-01T00:00:00Z");
    let response = app.post("/v1/emails", Some(&app.full_key), body).await;
    assert_eq!(response.status, StatusCode::ACCEPTED, "{:?}", response.body);
    assert_eq!(response.body["status"], "scheduled");

    let id = response.body["id"].as_str().expect("id");
    let view = app
        .get(&format!("/v1/emails/{id}"), Some(&app.full_key))
        .await;
    assert_eq!(view.body["status"], "scheduled");
}

#[tokio::test]
async fn the_daily_quota_is_a_402_problem() {
    let app = TestApp::with_config(ApiConfig {
        daily_send_quota: 1,
        ..ApiConfig::default()
    });
    app.send(&app.full_key, valid_send()).await;

    let refused = app
        .post("/v1/emails", Some(&app.full_key), valid_send())
        .await;
    refused.assert_problem(StatusCode::PAYMENT_REQUIRED, "quota-exceeded");
    assert_eq!(refused.body["quota"]["limit"], 1);
    assert_eq!(refused.body["quota"]["used"], 1);
    assert!(refused.body["quota"]["reset_at"]
        .as_str()
        .expect("reset_at")
        .ends_with('Z'));
}

#[tokio::test]
async fn a_body_without_from_is_a_validation_problem_with_field_errors() {
    let app = TestApp::new();
    let response = app
        .post(
            "/v1/emails",
            Some(&app.full_key),
            json!({"to": ["carol@example.org"], "subject": "hi", "text": "x"}),
        )
        .await;

    response.assert_problem(StatusCode::UNPROCESSABLE_ENTITY, "validation");
    let errors = response.body["errors"].as_array().expect("errors array");
    assert!(!errors.is_empty());
    assert_eq!(errors[0]["field"], "from");
    assert!(errors[0]["message"].as_str().is_some());
}

#[tokio::test]
async fn unknown_request_fields_are_rejected_not_ignored() {
    let app = TestApp::new();
    let mut body = valid_send();
    body["subjct"] = json!("typo");
    let response = app.post("/v1/emails", Some(&app.full_key), body).await;
    response.assert_problem(StatusCode::UNPROCESSABLE_ENTITY, "validation");
    assert_eq!(response.body["errors"][0]["field"], "subjct");
}

#[tokio::test]
async fn idempotency_keys_in_the_local_delivery_namespace_are_refused() {
    let app = TestApp::new();
    let mut body = valid_send();
    body["idempotency_key"] = json!("local:1:1:-");

    let refused = app.post("/v1/emails", Some(&app.full_key), body).await;
    refused.assert_problem(StatusCode::UNPROCESSABLE_ENTITY, "validation");
    assert_eq!(refused.body["errors"][0]["field"], "idempotency_key");
    assert_eq!(
        refused.body["errors"][0]["code"], "reserved",
        "the error names the reservation: {:?}",
        refused.body
    );
    // Nothing was written: the refusal happens before any row is stored.
    assert_eq!(row_count(&app.path, "SELECT COUNT(*) FROM messages"), 0);
    assert_eq!(row_count(&app.path, "SELECT COUNT(*) FROM queue"), 0);

    // A key outside the reserved namespace is still accepted.
    let mut body = valid_send();
    body["idempotency_key"] = json!("client-key-1");
    let accepted = app.post("/v1/emails", Some(&app.full_key), body).await;
    assert_eq!(accepted.status, StatusCode::ACCEPTED, "{:?}", accepted.body);
}

#[tokio::test]
async fn attachment_parameters_cannot_inject_mime_headers() {
    let app = TestApp::new();

    for filename in [
        "report.pdf\"; x-warning=\"pwned",
        "report.pdf;x.pdf",
        "report<.pdf",
        "report>.pdf",
        "report\u{7f}.pdf",
        "report\\there.pdf",
    ] {
        let mut body = valid_send();
        body["attachments"] = json!([{"filename": filename, "content": "aGVsbG8="}]);
        let refused = app.post("/v1/emails", Some(&app.full_key), body).await;
        refused.assert_problem(StatusCode::UNPROCESSABLE_ENTITY, "validation");
        let errors = refused.body["errors"].as_array().expect("errors array");
        assert!(
            errors.iter().any(|error| {
                error["field"] == "attachments[0].filename" && error["code"] == "invalid"
            }),
            "{filename:?} must be refused with a field error: {:?}",
            refused.body
        );
    }

    for content_id in [
        "cid\"><script>alert(1)</script>",
        "cid<script>",
        "cid;param",
    ] {
        let mut body = valid_send();
        body["attachments"] = json!([{
            "filename": "receipt.pdf",
            "content": "aGVsbG8=",
            "content_id": content_id
        }]);
        let refused = app.post("/v1/emails", Some(&app.full_key), body).await;
        refused.assert_problem(StatusCode::UNPROCESSABLE_ENTITY, "validation");
        let errors = refused.body["errors"].as_array().expect("errors array");
        assert!(
            errors.iter().any(|error| {
                error["field"] == "attachments[0].content_id" && error["code"] == "invalid"
            }),
            "{content_id:?} must be refused with a field error: {:?}",
            refused.body
        );
    }

    // Every refusal happens before a row exists: nothing was queued.
    assert_eq!(row_count(&app.path, "SELECT COUNT(*) FROM messages"), 0);
    assert_eq!(row_count(&app.path, "SELECT COUNT(*) FROM queue"), 0);

    // The names the documentation advertises still send.
    let mut body = valid_send();
    body["attachments"] = json!([{
        "filename": "receipt.pdf",
        "content": "aGVsbG8=",
        "content_id": "receipt"
    }]);
    let accepted = app.post("/v1/emails", Some(&app.full_key), body).await;
    assert_eq!(accepted.status, StatusCode::ACCEPTED, "{:?}", accepted.body);
}

/// Gitea #150: an accepted send is already scanned. The outbound path knows its
/// parts up front and writes them with the message, so the marker must be set —
/// including for a send with no attachments at all, which is the difference
/// between "nothing to extract" and "not extracted yet".
#[tokio::test]
async fn an_accepted_send_marks_its_attachments_as_extracted() {
    let app = TestApp::new();

    let mut with_attachment = valid_send();
    with_attachment["attachments"] = json!([{"filename": "receipt.pdf", "content": "aGVsbG8="}]);
    let accepted = app
        .post("/v1/emails", Some(&app.full_key), with_attachment)
        .await;
    assert_eq!(accepted.status, StatusCode::ACCEPTED, "{:?}", accepted.body);

    let accepted = app
        .post("/v1/emails", Some(&app.full_key), valid_send())
        .await;
    assert_eq!(accepted.status, StatusCode::ACCEPTED, "{:?}", accepted.body);

    assert_eq!(
        row_count(
            &app.path,
            "SELECT COUNT(*) FROM messages WHERE attachments_extracted = 1"
        ),
        2,
        "both sends are marked scanned, with and without attachments"
    );
    assert_eq!(row_count(&app.path, "SELECT COUNT(*) FROM messages"), 2);
}

/// Gitea #150 S5: the send path knows its parts and writes the media type with
/// the row. The sealed blob holds bytes, not headers, so nothing else records
/// what a part is; the type the MIME renderer emits is the one persisted.
#[tokio::test]
async fn an_accepted_send_persists_the_attachment_content_type() {
    let app = TestApp::new();
    let mut body = valid_send();
    body["attachments"] = json!([
        {"filename": "receipt.pdf", "content": "aGVsbG8="},
        {"filename": "photo.png", "content": "aGVsbG8="},
    ]);
    let accepted = app.post("/v1/emails", Some(&app.full_key), body).await;
    assert_eq!(accepted.status, StatusCode::ACCEPTED, "{:?}", accepted.body);

    let persisted: Vec<(String, String)> = {
        let conn = raw_connection(&app.path);
        let mut statement = conn
            .prepare("SELECT filename, content_type FROM attachments ORDER BY ordinal")
            .expect("prepare content types");
        statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .expect("query content types")
            .collect::<rusqlite::Result<Vec<_>>>()
            .expect("content types")
    };
    assert_eq!(
        persisted,
        vec![
            (
                "receipt.pdf".to_string(),
                "application/octet-stream".to_string()
            ),
            (
                "photo.png".to_string(),
                "application/octet-stream".to_string()
            ),
        ],
        "every part is written with the type the MIME renderer uses"
    );
}

#[tokio::test]
async fn a_replayed_idempotency_key_returns_the_original_id() {
    let app = TestApp::new();
    let mut body = valid_send();
    body["idempotency_key"] = json!("invoice-2041-paid-v1");

    let first = app
        .post("/v1/emails", Some(&app.full_key), body.clone())
        .await;
    assert_eq!(first.status, StatusCode::ACCEPTED);
    let original = first.body["id"].as_str().expect("id").to_string();

    let second = app.post("/v1/emails", Some(&app.full_key), body).await;
    second.assert_problem(StatusCode::CONFLICT, "idempotent-replay");
    assert_eq!(second.body["id"], original.as_str());

    // The header form of the same key deduplicates too.
    let header_key_replay = app
        .post_with_header(
            "/v1/emails",
            Some(&app.full_key),
            valid_send(),
            "Idempotency-Key",
            "invoice-2041-paid-v1",
        )
        .await;
    header_key_replay.assert_problem(StatusCode::CONFLICT, "idempotent-replay");
    assert_eq!(header_key_replay.body["id"], original.as_str());
}

#[tokio::test]
async fn batch_send_reports_every_item_and_never_blocks_the_rest() {
    let app = TestApp::new();
    let response = app
        .post(
            "/v1/emails/batch",
            Some(&app.full_key),
            json!({
                "items": [
                    valid_send(),
                    {"to": ["nobody@example.org"], "subject": "no from", "text": "x"}
                ]
            }),
        )
        .await;

    assert_eq!(response.status, StatusCode::ACCEPTED, "{:?}", response.body);
    let results = response.body["results"].as_array().expect("results");
    assert_eq!(results.len(), 2);
    assert_eq!(results[0]["index"], 0);
    assert!(results[0]["id"].as_str().expect("id").starts_with("eml_"));
    assert_eq!(results[0]["status"], "queued");
    assert_eq!(results[1]["index"], 1);
    assert_eq!(results[1]["error"]["type"], "validation");
    assert!(results[1]["id"].is_null());
}

#[tokio::test]
async fn list_emails_pages_with_metadata() {
    let app = TestApp::new();
    for _ in 0..3 {
        app.send(&app.full_key, valid_send()).await;
    }

    let first = app.get("/v1/emails?limit=2", Some(&app.full_key)).await;
    assert_eq!(first.status, StatusCode::OK);
    assert_eq!(first.body["items"].as_array().expect("items").len(), 2);
    assert_eq!(first.body["page"]["total"], 3);
    assert_eq!(first.body["page"]["has_more"], true);
    assert_eq!(first.body["page"]["next_offset"], 2);

    let second = app
        .get("/v1/emails?limit=2&offset=2", Some(&app.full_key))
        .await;
    assert_eq!(second.body["items"].as_array().expect("items").len(), 1);
    assert_eq!(second.body["page"]["has_more"], false);
    assert!(second.body["page"]["next_offset"].is_null());

    // Filters are applied server-side.
    let filtered = app.get("/v1/emails?status=sent", Some(&app.full_key)).await;
    assert_eq!(filtered.body["page"]["total"], 0);
    let tagged = app.get("/v1/emails?tag=billing", Some(&app.full_key)).await;
    assert_eq!(tagged.body["page"]["total"], 3);

    let bad = app.get("/v1/emails?limit=1000", Some(&app.full_key)).await;
    bad.assert_problem(StatusCode::UNPROCESSABLE_ENTITY, "validation");
}

#[tokio::test]
async fn cancel_is_202_while_queued_and_409_once_sent() {
    let app = TestApp::new();
    let queued = app.send(&app.full_key, valid_send()).await;
    let cancelled = app
        .delete(&format!("/v1/emails/{queued}"), Some(&app.full_key))
        .await;
    assert_eq!(cancelled.status, StatusCode::ACCEPTED);
    let view = app
        .get(&format!("/v1/emails/{queued}"), Some(&app.full_key))
        .await;
    assert_eq!(view.body["status"], "cancelled");

    // A delivered email cannot be recalled: the worker already sent it.
    let sent = app.send(&app.full_key, valid_send()).await;
    app.state
        .db
        .set_email_status(app.account_id, &sent, "sent")
        .expect("mark sent");
    let refused = app
        .delete(&format!("/v1/emails/{sent}"), Some(&app.full_key))
        .await;
    refused.assert_problem(StatusCode::CONFLICT, "not-cancellable");
}

#[tokio::test]
async fn delete_sent_email_via_eml_id_is_permanent() {
    let app = TestApp::new();
    let email_id = app.send(&app.full_key, valid_send()).await;
    app.state
        .db
        .set_email_status(app.account_id, &email_id, "sent")
        .expect("mark sent");

    // A delivered sent email is deleted through its `eml_` id on the mailbox
    // surface: permanent, no trash round-trip.
    let deleted = app
        .delete(&format!("/v1/messages/{email_id}"), Some(&app.full_key))
        .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{:?}", deleted.body);

    // The sent listing and the lifecycle row are both gone.
    let sent = app
        .get("/v1/messages?folder=sent", Some(&app.full_key))
        .await;
    assert!(sent.body["items"].as_array().expect("items").is_empty());
    assert_eq!(sent.body["counts"]["sent"], 0, "{:?}", sent.body);
    assert!(app
        .state
        .db
        .email_by_public_id(app.account_id, &email_id)
        .expect("lookup")
        .is_none());
    let twice = app
        .delete(&format!("/v1/messages/{email_id}"), Some(&app.full_key))
        .await;
    twice.assert_problem(StatusCode::NOT_FOUND, "not-found");
}

#[tokio::test]
async fn delete_sent_email_guards_ownership_and_queued_state() {
    let app = TestApp::new();
    let email_id = app.send(&app.full_key, valid_send()).await;
    let (_, other_key) = app.account_with_key("other@example.com");

    // Another account's `eml_` id is a plain 404, and the row survives.
    let foreign = app
        .delete(&format!("/v1/messages/{email_id}"), Some(&other_key))
        .await;
    foreign.assert_problem(StatusCode::NOT_FOUND, "not-found");
    let sent = app
        .get("/v1/messages?folder=sent", Some(&app.full_key))
        .await;
    assert_eq!(sent.body["counts"]["sent"], 1, "{:?}", sent.body);

    // A queued email is not deletable: cancel it through the send surface.
    let refused = app
        .delete(&format!("/v1/messages/{email_id}"), Some(&app.full_key))
        .await;
    refused.assert_problem(StatusCode::CONFLICT, "not-cancellable");
    // The cancel route speaks eml_: the named id must be that shape.
    let detail = refused.body["detail"].as_str().unwrap_or_default();
    assert!(detail.contains("/v1/emails"), "{detail}");
    assert!(
        detail.contains("DELETE /v1/emails/eml_"),
        "the hint must name an eml_ id: {detail}"
    );

    // PATCH keeps speaking `msg_` only: an `eml_` id stays a 404 there.
    let patched = app
        .patch(
            &format!("/v1/messages/{email_id}"),
            Some(&app.full_key),
            json!({ "read": true }),
        )
        .await;
    patched.assert_problem(StatusCode::NOT_FOUND, "not-found");

    // Once delivered, the same id deletes permanently.
    app.state
        .db
        .set_email_status(app.account_id, &email_id, "sent")
        .expect("mark sent");
    let deleted = app
        .delete(&format!("/v1/messages/{email_id}"), Some(&app.full_key))
        .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{:?}", deleted.body);
}

/// The queued guard must hold on every id shape a caller can hold: the
/// derived `msg_` id of a queued outbound email (handed out by
/// GET /v1/messages?folder=sent) refuses with the same 409 as the `eml_`
/// form — deliverability is a live decision, whichever surface names it.
#[tokio::test]
async fn delete_queued_outbound_email_is_refused_on_its_msg_id_too() {
    let app = TestApp::new();
    let _email_id = app.send(&app.full_key, valid_send()).await;

    let sent = app
        .get("/v1/messages?folder=sent", Some(&app.full_key))
        .await;
    let msg_id = sent.body["items"][0]["id"]
        .as_str()
        .expect("derived msg_ id")
        .to_string();
    assert!(msg_id.starts_with("msg_"), "{msg_id}");

    let refused = app
        .delete(&format!("/v1/messages/{msg_id}"), Some(&app.full_key))
        .await;
    refused.assert_problem(StatusCode::CONFLICT, "not-cancellable");
    assert!(
        refused.body["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("/v1/emails"),
        "the 409 must point at the cancel route: {:?}",
        refused.body
    );

    // The queued row is untouched by the refusal.
    let still = app
        .get("/v1/messages?folder=sent", Some(&app.full_key))
        .await;
    assert_eq!(still.body["counts"]["sent"], 1, "{:?}", still.body);
}

#[tokio::test]
async fn raw_mime_is_sandbox_only() {
    let app = TestApp::new();
    let sandbox_key = app.key_with(&[ApiKeyScope::Full], true);
    let sandbox_id = app.send(&sandbox_key, valid_send()).await;

    let raw = app
        .get(
            &format!("/v1/emails/{sandbox_id}?raw=true"),
            Some(&sandbox_key),
        )
        .await;
    assert_eq!(raw.status, StatusCode::OK, "{:?}", raw.body);
    let mime = raw.body["mime"].as_str().expect("mime");
    assert!(mime.contains("Subject: Invoice #2041 paid"));
    assert!(mime.contains("MIME-Version: 1.0"));
    assert!(
        !mime.contains("secret@example.org"),
        "bcc never reaches the generated MIME"
    );
    assert_eq!(raw.body["id"], sandbox_id.as_str());

    // A real (non-sandbox) message has no raw view.
    let real_id = app.send(&app.full_key, valid_send()).await;
    let refused = app
        .get(
            &format!("/v1/emails/{real_id}?raw=true"),
            Some(&app.full_key),
        )
        .await;
    refused.assert_problem(StatusCode::FORBIDDEN, "forbidden");
}

// ---------------------------------------------------------------------------
// Authentication and scopes
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_missing_key_is_401_and_a_wrong_scope_is_403() {
    let app = TestApp::new();

    let anonymous = app.get("/v1/emails", None).await;
    anonymous.assert_problem(StatusCode::UNAUTHORIZED, "unauthorized");

    let malformed = app.get("/v1/emails", Some("pk_not-a-key")).await;
    malformed.assert_problem(StatusCode::UNAUTHORIZED, "unauthorized");

    // `send` may queue but not read.
    let send_only = app.key_with(&[ApiKeyScope::Send], false);
    let accepted = app.post("/v1/emails", Some(&send_only), valid_send()).await;
    assert_eq!(accepted.status, StatusCode::ACCEPTED);
    let wrong = app.get("/v1/emails", Some(&send_only)).await;
    wrong.assert_problem(StatusCode::FORBIDDEN, "forbidden");

    // `read` may read but not queue, and may not see admin surfaces.
    let read_only = app.key_with(&[ApiKeyScope::Read], false);
    let refused = app.post("/v1/emails", Some(&read_only), valid_send()).await;
    refused.assert_problem(StatusCode::FORBIDDEN, "forbidden");
    let admin = app.get("/v1/account/keys", Some(&read_only)).await;
    admin.assert_problem(StatusCode::FORBIDDEN, "forbidden");
    assert_eq!(
        app.get("/v1/emails", Some(&read_only)).await.status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn a_revoked_key_stops_working_immediately() {
    let app = TestApp::new();
    let scoped = app.key_with(&[ApiKeyScope::Read], false);
    assert_eq!(
        app.get("/v1/emails", Some(&scoped)).await.status,
        StatusCode::OK
    );

    let listed = app.get("/v1/account/keys", Some(&app.full_key)).await;
    let keys = listed.body.as_array().expect("keys");
    assert_eq!(keys.len(), 2);
    let revoke_id = keys
        .iter()
        .find(|key| key["name"] == "scoped")
        .expect("scoped key")["id"]
        .as_str()
        .expect("id")
        .to_string();

    let patched = app
        .patch(
            &format!("/v1/account/keys/{revoke_id}"),
            Some(&app.full_key),
            json!({"revoked": true}),
        )
        .await;
    assert_eq!(patched.status, StatusCode::OK);
    assert_eq!(patched.body["revoked"], true);

    let refused = app.get("/v1/emails", Some(&scoped)).await;
    refused.assert_problem(StatusCode::UNAUTHORIZED, "unauthorized");
}

#[tokio::test]
async fn the_rate_limiter_answers_429_with_retry_after() {
    let app = TestApp::with_config(ApiConfig {
        rate_limit_rps: 1,
        rate_limit_burst: 1,
        ..ApiConfig::default()
    });
    let first = app.get("/v1/emails", Some(&app.full_key)).await;
    assert_eq!(first.status, StatusCode::OK);
    assert_eq!(first.headers["x-ratelimit-remaining"], "0");

    let second = app.get("/v1/emails", Some(&app.full_key)).await;
    second.assert_problem(StatusCode::TOO_MANY_REQUESTS, "rate-limited");
    assert!(second.headers.contains_key(header::RETRY_AFTER));
}

// ---------------------------------------------------------------------------
// Account keys
// ---------------------------------------------------------------------------

#[tokio::test]
async fn api_keys_are_shown_once_and_listed_without_material() {
    let app = TestApp::new();
    let created = app
        .post(
            "/v1/account/keys",
            Some(&app.full_key),
            json!({"name": "ci", "scopes": ["send", "read"]}),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    let id = created.body["id"].as_str().expect("id").to_string();
    let key = created.body["key"].as_str().expect("key").to_string();
    assert!(id.starts_with("key_"), "{id}");
    assert!(key.starts_with("pk_"), "{key}");
    assert_eq!(key.len(), 46);

    // The new key works and carries exactly the requested scopes.
    assert_eq!(
        app.get("/v1/emails", Some(&key)).await.status,
        StatusCode::OK
    );

    let listed = app.get("/v1/account/keys", Some(&app.full_key)).await;
    assert_eq!(listed.status, StatusCode::OK);
    let text = listed.body.to_string();
    assert!(!text.contains(&key), "listing must not echo key material");
    assert!(
        !text.contains("pk_"),
        "no key material in any listing: {text}"
    );
    let entry = listed
        .body
        .as_array()
        .expect("array")
        .iter()
        .find(|entry| entry["id"] == id.as_str())
        .expect("created key is listed");
    assert_eq!(entry["name"], "ci");
    assert_eq!(entry["scopes"], json!(["send", "read"]));
    assert_eq!(entry["revoked"], false);
    assert!(entry["last_used_at"].as_str().is_some(), "use was recorded");

    let deleted = app
        .delete(&format!("/v1/account/keys/{id}"), Some(&app.full_key))
        .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    let gone = app
        .delete(&format!("/v1/account/keys/{id}"), Some(&app.full_key))
        .await;
    gone.assert_problem(StatusCode::NOT_FOUND, "not-found");
}

// ---------------------------------------------------------------------------
// Templates, domains, webhooks, suppressions
// ---------------------------------------------------------------------------

#[tokio::test]
async fn templates_create_render_and_refuse_duplicate_names() {
    let app = TestApp::new();
    let body = json!({
        "name": "welcome",
        "subject": "Welcome {{name}}",
        "html": "<p>Hi {{name}}</p>",
        "text": "Hi {{name}}",
    });
    let created = app
        .post("/v1/templates", Some(&app.full_key), body.clone())
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    assert!(created.body["id"].as_str().expect("id").starts_with("tpl_"));
    assert_eq!(created.body["name"], "welcome");

    let duplicate = app.post("/v1/templates", Some(&app.full_key), body).await;
    duplicate.assert_problem(StatusCode::CONFLICT, "conflict");

    let id = created.body["id"].as_str().expect("id").to_string();
    let fetched = app
        .get(&format!("/v1/templates/{id}"), Some(&app.full_key))
        .await;
    assert_eq!(fetched.status, StatusCode::OK);
    assert_eq!(fetched.body["subject"], "Welcome {{name}}");

    let test_send = app
        .post(
            &format!("/v1/templates/{id}/test-send"),
            Some(&app.full_key),
            json!({"to": ["carol@example.org"], "variables": {"name": "Carol"}}),
        )
        .await;
    assert_eq!(
        test_send.status,
        StatusCode::ACCEPTED,
        "{:?}",
        test_send.body
    );
    let email_id = test_send.body["id"].as_str().expect("id").to_string();
    let view = app
        .get(&format!("/v1/emails/{email_id}"), Some(&app.full_key))
        .await;
    assert_eq!(view.body["subject"], "Welcome Carol");

    let updated = app
        .patch(
            &format!("/v1/templates/{id}"),
            Some(&app.full_key),
            json!({"subject": "Hello {{name}}"}),
        )
        .await;
    assert_eq!(updated.status, StatusCode::OK);
    assert_eq!(updated.body["subject"], "Hello {{name}}");

    let deleted = app
        .delete(&format!("/v1/templates/{id}"), Some(&app.full_key))
        .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    let gone = app
        .get(&format!("/v1/templates/{id}"), Some(&app.full_key))
        .await;
    gone.assert_problem(StatusCode::NOT_FOUND, "not-found");
}

#[tokio::test]
async fn templates_carry_a_description_and_have_no_cap() {
    let app = TestApp::new();
    // Twelve is above any plausible implicit cap: creation is unlimited.
    for index in 0..12 {
        let created = app
            .post(
                "/v1/templates",
                Some(&app.full_key),
                json!({
                    "name": format!("invoice-{index}"),
                    "description": format!("Template number {index}"),
                    "subject": format!("Invoice {index}"),
                    "text": "Hi there",
                }),
            )
            .await;
        assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
        assert_eq!(
            created.body["description"],
            format!("Template number {index}")
        );
    }

    let listed = app.get("/v1/templates", Some(&app.full_key)).await;
    assert_eq!(listed.status, StatusCode::OK, "{:?}", listed.body);
    let templates = listed.body.as_array().expect("array");
    assert_eq!(
        templates.len(),
        12,
        "creating templates must never hit a cap"
    );
    assert!(
        templates
            .iter()
            .all(|template| template["description"].is_string()),
        "every listed template carries its description: {:?}",
        templates
    );

    let id = templates[0]["id"].as_str().expect("id").to_string();
    let patched = app
        .patch(
            &format!("/v1/templates/{id}"),
            Some(&app.full_key),
            json!({"description": "Rewritten"}),
        )
        .await;
    assert_eq!(patched.status, StatusCode::OK, "{:?}", patched.body);
    assert_eq!(patched.body["description"], "Rewritten");

    let fetched = app
        .get(&format!("/v1/templates/{id}"), Some(&app.full_key))
        .await;
    assert_eq!(fetched.body["description"], "Rewritten");
    assert_eq!(fetched.body["name"], "invoice-11");
}

// ---------------------------------------------------------------------------
// Drafts
// ---------------------------------------------------------------------------

fn draft_body() -> Value {
    json!({
        "from": "Dana <owner@example.com>",
        "to": ["carol@example.org"],
        "cc": ["dave@example.net"],
        "bcc": ["secret@example.org"],
        "subject": "Half written",
        "html": "<p>still writing</p>",
        "text": "still writing",
        "attachments": [{"filename": "notes.txt", "content": "aGVsbG8="}],
        "tags": ["billing"],
    })
}

#[tokio::test]
async fn drafts_save_continue_and_delete() {
    let app = TestApp::new();

    let created = app
        .post("/v1/drafts", Some(&app.full_key), draft_body())
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    let draft_id = created.body["id"].as_str().expect("id").to_string();
    assert!(draft_id.starts_with("drf_"), "{draft_id}");

    let listed = app.get("/v1/drafts", Some(&app.full_key)).await;
    assert_eq!(listed.status, StatusCode::OK, "{:?}", listed.body);
    let items = listed.body["items"].as_array().expect("items");
    assert_eq!(items.len(), 1, "{:?}", listed.body);
    assert_eq!(items[0]["id"], draft_id.as_str());
    assert_eq!(items[0]["subject"], "Half written");
    assert_eq!(items[0]["to"][0], "carol@example.org");
    assert_eq!(listed.body["page"]["total"], 1);

    let patched = app
        .patch(
            &format!("/v1/drafts/{draft_id}"),
            Some(&app.full_key),
            json!({"subject": "Renamed", "to": ["erin@example.org"]}),
        )
        .await;
    assert_eq!(patched.status, StatusCode::OK, "{:?}", patched.body);
    assert_eq!(patched.body["subject"], "Renamed");
    assert_eq!(patched.body["to"][0], "erin@example.org");
    assert_eq!(
        patched.body["cc"][0], "dave@example.net",
        "untouched fields stay"
    );
    assert!(patched.body["updated_at"].as_str().is_some());

    let fetched = app
        .get(&format!("/v1/drafts/{draft_id}"), Some(&app.full_key))
        .await;
    assert_eq!(fetched.status, StatusCode::OK, "{:?}", fetched.body);
    assert_eq!(fetched.body["html"], "<p>still writing</p>");
    assert_eq!(fetched.body["attachments"][0]["filename"], "notes.txt");

    // Continue the draft: it goes through the real send path and leaves `drafts`.
    let sent = app
        .post(
            &format!("/v1/drafts/{draft_id}/send"),
            Some(&app.full_key),
            json!({}),
        )
        .await;
    assert_eq!(sent.status, StatusCode::ACCEPTED, "{:?}", sent.body);
    let email_id = sent.body["id"].as_str().expect("email id").to_string();
    assert!(email_id.starts_with("eml_"), "{email_id}");
    let view = app
        .get(&format!("/v1/emails/{email_id}"), Some(&app.full_key))
        .await;
    assert_eq!(view.body["subject"], "Renamed");
    assert_eq!(view.body["to"][0], "erin@example.org");
    assert_eq!(view.body["tags"][0], "billing");

    let gone = app
        .get(&format!("/v1/drafts/{draft_id}"), Some(&app.full_key))
        .await;
    gone.assert_problem(StatusCode::NOT_FOUND, "not-found");
    let empty = app.get("/v1/drafts", Some(&app.full_key)).await;
    assert_eq!(empty.body["page"]["total"], 0);

    // A second draft can be deleted outright.
    let another = app
        .post("/v1/drafts", Some(&app.full_key), draft_body())
        .await;
    let another_id = another.body["id"].as_str().expect("id").to_string();
    let deleted = app
        .delete(&format!("/v1/drafts/{another_id}"), Some(&app.full_key))
        .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{:?}", deleted.body);
    let deleted_again = app
        .delete(&format!("/v1/drafts/{another_id}"), Some(&app.full_key))
        .await;
    deleted_again.assert_problem(StatusCode::NOT_FOUND, "not-found");
}

#[tokio::test]
async fn drafts_validate_fields_and_respect_scopes() {
    let app = TestApp::new();
    let read_key = app.key_with(&[ApiKeyScope::Read], false);
    let send_key = app.key_with(&[ApiKeyScope::Send], false);

    let bad_address = app
        .post(
            "/v1/drafts",
            Some(&app.full_key),
            json!({"to": ["not-an-address"]}),
        )
        .await;
    assert_eq!(
        bad_address.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{:?}",
        bad_address.body
    );
    assert_eq!(bad_address.body["errors"][0]["field"], "to[0]");

    let unknown_field = app
        .post(
            "/v1/drafts",
            Some(&app.full_key),
            json!({"subject": "x", "body": "typo"}),
        )
        .await;
    unknown_field.assert_problem(StatusCode::UNPROCESSABLE_ENTITY, "validation");

    let read_only_write = app
        .post("/v1/drafts", Some(&read_key), json!({"subject": "x"}))
        .await;
    read_only_write.assert_problem(StatusCode::FORBIDDEN, "forbidden");

    // `send` writes but does not list: listing is the `read` tier.
    let created = app
        .post("/v1/drafts", Some(&send_key), json!({"subject": "scoped"}))
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    let refused = app.get("/v1/drafts", Some(&send_key)).await;
    refused.assert_problem(StatusCode::FORBIDDEN, "forbidden");
    let listed = app.get("/v1/drafts", Some(&read_key)).await;
    assert_eq!(listed.status, StatusCode::OK, "{:?}", listed.body);
    assert_eq!(listed.body["page"]["total"], 1);

    let missing = app
        .get("/v1/drafts/drf_0000000000000000", Some(&app.full_key))
        .await;
    missing.assert_problem(StatusCode::NOT_FOUND, "not-found");
}

#[tokio::test]
async fn domains_expose_the_records_to_publish() {
    let app = TestApp::with_config(ApiConfig {
        public_ip: Some(TEST_PUBLIC_IP.to_string()),
        ..ApiConfig::default()
    });

    let listed = app.get("/v1/domains", Some(&app.full_key)).await;
    assert_eq!(listed.status, StatusCode::OK, "{:?}", listed.body);
    let domains = listed.body.as_array().expect("array");
    assert_eq!(domains.len(), 1, "the account domain is seeded");
    assert_eq!(domains[0]["name"], "example.com");
    assert_eq!(domains[0]["verified"], false);

    let added = app
        .post(
            "/v1/domains",
            Some(&app.full_key),
            json!({"name": "pigeonmail.dev"}),
        )
        .await;
    assert_eq!(added.status, StatusCode::CREATED, "{:?}", added.body);
    let id = added.body["id"].as_str().expect("id").to_string();

    let dns = app
        .get(&format!("/v1/domains/{id}/dns"), Some(&app.full_key))
        .await;
    assert_eq!(dns.status, StatusCode::OK, "{:?}", dns.body);
    let records = dns.body.as_array().expect("records");
    assert_eq!(records.len(), 5);
    assert_eq!(records[0]["type"], "A");
    assert_eq!(records[0]["value"], TEST_PUBLIC_IP);
    assert_eq!(records[1]["type"], "MX");
    assert_eq!(records[1]["priority"], 10);
    assert_eq!(records[2]["value"], "v=spf1 a mx -all");
    assert!(records[3]["value"]
        .as_str()
        .expect("dkim")
        .starts_with("v=DKIM1; k=rsa; p="));
    // The DKIM record is published under the selector, and its p= is the RSA
    // public key the worker signs with — not a placeholder.
    assert_eq!(records[3]["host"], "pigeon._domainkey.pigeonmail.dev");
    assert!(records[4]["value"]
        .as_str()
        .expect("dmarc")
        .starts_with("v=DMARC1;"));
    // The domain object itself stays small: records live on the sub-resource.
    assert!(added.body.get("dns_records").is_none());

    let verified = app
        .get(&format!("/v1/domains/{id}?verify=now"), Some(&app.full_key))
        .await;
    assert_eq!(verified.status, StatusCode::OK);
    assert_eq!(verified.body["verified"], false, "DNS checks land in v0.2");
}

/// The DKIM record served by `/dns` must be a real RSA key (not a placeholder),
/// and asking twice must return the *same* record: key generation happens once
/// per domain, so a second read cannot rotate a key operators already published.
#[tokio::test]
async fn the_dkim_record_is_a_real_rsa_key_and_stable_across_calls() {
    let app = TestApp::with_config(ApiConfig {
        public_ip: Some(TEST_PUBLIC_IP.to_string()),
        ..ApiConfig::default()
    });
    let added = app
        .post(
            "/v1/domains",
            Some(&app.full_key),
            json!({ "name": "stable.example" }),
        )
        .await;
    assert_eq!(added.status, StatusCode::CREATED, "{:?}", added.body);
    let id = added.body["id"].as_str().expect("id").to_string();

    let first = app
        .get(&format!("/v1/domains/{id}/dns"), Some(&app.full_key))
        .await;
    assert_eq!(first.status, StatusCode::OK, "{:?}", first.body);
    let dkim = first.body.as_array().expect("records")[3].clone();
    assert_eq!(dkim["host"], "pigeon._domainkey.stable.example");
    let value = dkim["value"].as_str().expect("dkim value");

    let encoded = value
        .strip_prefix("v=DKIM1; k=rsa; p=")
        .expect("an RSA DKIM record");
    let der = STANDARD.decode(encoded).expect("p= is base64");
    // A 2048-bit RSA SubjectPublicKeyInfo is 294 bytes; anything much shorter is
    // a placeholder rather than a key that can sign.
    assert!(
        der.len() >= 290,
        "a 2048-bit RSA SPKI is ~294 bytes, got {}",
        der.len()
    );
    assert_eq!(der[0], 0x30, "SPKI DER starts with a SEQUENCE");

    let second = app
        .get(&format!("/v1/domains/{id}/dns"), Some(&app.full_key))
        .await;
    assert_eq!(
        second.body.as_array().expect("records")[3],
        dkim,
        "a second read must not rotate the published key"
    );
}

#[tokio::test]
async fn dns_records_are_refused_when_the_public_ip_is_unknown() {
    let app = TestApp::new();
    let listed = app.get("/v1/domains", Some(&app.full_key)).await;
    let id = listed.body[0]["id"].as_str().expect("id").to_string();
    let dns = app
        .get(&format!("/v1/domains/{id}/dns"), Some(&app.full_key))
        .await;
    dns.assert_problem(StatusCode::SERVICE_UNAVAILABLE, "unavailable");
}

#[tokio::test]
async fn webhooks_show_the_secret_once() {
    let app = TestApp::new();
    let created = app
        .post(
            "/v1/webhooks",
            Some(&app.full_key),
            json!({"url": "https://example.com/hook", "events": ["email.sent", "email.bounced"]}),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    let id = created.body["id"].as_str().expect("id").to_string();
    let secret = created.body["secret"].as_str().expect("secret").to_string();
    assert!(secret.starts_with("whsec_"), "{secret}");
    assert_eq!(secret.len(), 6 + 43);

    let listed = app.get("/v1/webhooks", Some(&app.full_key)).await;
    let text = listed.body.to_string();
    assert!(!text.contains(&secret), "list must not leak the secret");
    assert!(!text.contains("whsec_"), "{text}");
    assert_eq!(listed.body[0]["id"], id.as_str());

    let fetched = app
        .get(&format!("/v1/webhooks/{id}"), Some(&app.full_key))
        .await;
    assert_eq!(fetched.status, StatusCode::OK);
    assert!(fetched.body.get("secret").is_none());

    let deleted = app
        .delete(&format!("/v1/webhooks/{id}"), Some(&app.full_key))
        .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    let gone = app
        .get(&format!("/v1/webhooks/{id}"), Some(&app.full_key))
        .await;
    gone.assert_problem(StatusCode::NOT_FOUND, "not-found");
}

/// Gitea #8 / W6 D3+D7: registration requires `https://` unless the operator
/// turned on `PIGEON_WEBHOOK_ALLOW_PRIVATE_TARGETS`, which is what a LAN receiver
/// over plain HTTP needs.
#[tokio::test]
async fn webhooks_require_https_unless_private_targets_are_allowed() {
    let app = TestApp::new();
    let refused = app
        .post(
            "/v1/webhooks",
            Some(&app.full_key),
            json!({"url": "http://127.0.0.1:8080/hook", "events": ["email.sent"]}),
        )
        .await;
    refused.assert_problem(StatusCode::UNPROCESSABLE_ENTITY, "validation");
    assert_eq!(
        refused.body["errors"][0]["field"], "url",
        "{:?}",
        refused.body
    );
    assert_eq!(
        refused.body["errors"][0]["code"], "invalid",
        "{:?}",
        refused.body
    );

    let permissive = TestApp::with_config(ApiConfig {
        webhook_allow_private_targets: true,
        ..ApiConfig::default()
    });
    let accepted = permissive
        .post(
            "/v1/webhooks",
            Some(&permissive.full_key),
            json!({"url": "http://127.0.0.1:8080/hook", "events": ["email.sent"]}),
        )
        .await;
    assert_eq!(accepted.status, StatusCode::CREATED, "{:?}", accepted.body);
    assert_eq!(accepted.body["url"], "http://127.0.0.1:8080/hook");
}

/// W6 D4: the signing secret is sealed at rest. The legacy column is written
/// empty and the blob never contains the plaintext, so a database dump is not a
/// set of usable signing keys.
#[tokio::test]
async fn a_created_webhook_stores_no_plaintext_secret() {
    let app = TestApp::new();
    let created = app
        .post(
            "/v1/webhooks",
            Some(&app.full_key),
            json!({"url": "https://example.com/hook", "events": ["email.sent"]}),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    let id = created.body["id"].as_str().expect("id").to_string();
    let secret = created.body["secret"].as_str().expect("secret").to_string();
    assert!(secret.starts_with("whsec_"));

    // Straight from the file, not through the API: what is actually stored.
    let conn = rusqlite::Connection::open(&app.path).expect("open db");
    let (legacy, sealed): (String, Option<Vec<u8>>) = conn
        .query_row(
            "SELECT secret, secret_sealed FROM api_webhooks WHERE public_id = ?1",
            [&id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("read the row");
    assert_eq!(legacy, "", "the retired plaintext column is written empty");
    let sealed = sealed.expect("the secret is sealed");
    assert!(
        !sealed
            .windows(secret.len())
            .any(|window| window == secret.as_bytes()),
        "the sealed blob must not contain the plaintext"
    );
    assert!(
        !sealed.windows(6).any(|window| window == b"whsec_"),
        "not even the prefix is visible"
    );
}

#[tokio::test]
async fn suppressions_page_add_and_remove() {
    let app = TestApp::new();
    let added = app
        .post(
            "/v1/suppressions",
            Some(&app.full_key),
            json!({"addresses": ["Bad@Example.org", "bad@example.org"], "reason": "manual"}),
        )
        .await;
    assert_eq!(added.status, StatusCode::CREATED, "{:?}", added.body);

    let page = app.get("/v1/suppressions", Some(&app.full_key)).await;
    assert_eq!(page.status, StatusCode::OK);
    assert_eq!(
        page.body["page"]["total"], 1,
        "case variants are one mailbox"
    );
    assert_eq!(page.body["items"][0]["address"], "Bad@example.org");
    assert_eq!(page.body["items"][0]["reason"], "manual");

    let removed = app
        .delete("/v1/suppressions/bad@example.org", Some(&app.full_key))
        .await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT);
    let missing = app
        .delete("/v1/suppressions/bad@example.org", Some(&app.full_key))
        .await;
    missing.assert_problem(StatusCode::NOT_FOUND, "not-found");
}

/// A suppressed recipient refuses the **whole** send: the list is a compliance
/// control, not a filter, so the request is `422` and nothing is stored or
/// queued. Silently stripping the recipient would tell the caller the mail went
/// out when it never did.
#[tokio::test]
async fn a_suppressed_recipient_refuses_the_whole_send_before_anything_is_queued() {
    let app = TestApp::new();
    let added = app
        .post(
            "/v1/suppressions",
            Some(&app.full_key),
            json!({"addresses": ["victim@example.org"], "reason": "complaint"}),
        )
        .await;
    assert_eq!(added.status, StatusCode::CREATED, "{:?}", added.body);

    // The list matches on the normalized address, so case cannot dodge it.
    let refused = app
        .post(
            "/v1/emails",
            Some(&app.full_key),
            json!({
                "from": "owner@example.com",
                "to": ["Victim@Example.ORG"],
                "subject": "still there?",
                "text": "hello",
            }),
        )
        .await;
    refused.assert_problem(StatusCode::UNPROCESSABLE_ENTITY, "validation");
    let errors = refused.body["errors"].as_array().expect("field errors");
    assert!(
        errors.iter().any(|error| error["message"]
            .as_str()
            .is_some_and(|message| message.contains("victim@example.org"))),
        "the refusal names the suppressed address: {:?}",
        refused.body
    );
    assert_eq!(row_count(&app.path, "SELECT COUNT(*) FROM queue"), 0);
    assert_eq!(row_count(&app.path, "SELECT COUNT(*) FROM messages"), 0);
    assert_eq!(row_count(&app.path, "SELECT COUNT(*) FROM api_messages"), 0);

    // Mixed recipients are the same request, not a partial send: one suppressed
    // address refuses the message, and the deliverable sibling is not queued
    // alone. The caller decides whether to drop it and resend explicitly.
    let mixed = app
        .post(
            "/v1/emails",
            Some(&app.full_key),
            json!({
                "from": "owner@example.com",
                "to": ["carol@example.org"],
                "cc": ["victim@example.org"],
                "subject": "mixed",
                "text": "hello",
            }),
        )
        .await;
    mixed.assert_problem(StatusCode::UNPROCESSABLE_ENTITY, "validation");
    assert_eq!(row_count(&app.path, "SELECT COUNT(*) FROM queue"), 0);
    assert_eq!(row_count(&app.path, "SELECT COUNT(*) FROM messages"), 0);

    // The refusal is scoped to the suppressed address: another recipient still
    // goes through.
    let accepted = app
        .post(
            "/v1/emails",
            Some(&app.full_key),
            json!({
                "from": "owner@example.com",
                "to": ["carol@example.org"],
                "subject": "allowed",
                "text": "hello",
            }),
        )
        .await;
    assert_eq!(accepted.status, StatusCode::ACCEPTED, "{:?}", accepted.body);
    assert_eq!(row_count(&app.path, "SELECT COUNT(*) FROM queue"), 1);
}

/// Gitea #159 (WP8 S2): the gate looks at `to`/`cc`/`bcc`, but `docs/API.md`
/// promises that **bcc never appears in a response**. A suppressed blind copy
/// therefore still refuses the whole request while its address — in the spelling
/// the caller sent and in the normalized form — appears nowhere in the `422`.
/// Suppressed `to`/`cc` recipients keep being named, because that is what the
/// caller wrote in the header.
#[tokio::test]
async fn a_suppressed_bcc_refuses_the_send_without_naming_it() {
    let app = TestApp::new();
    let added = app
        .post(
            "/v1/suppressions",
            Some(&app.full_key),
            json!({
                "addresses": ["hidden@example.org", "victim@example.org"],
                "reason": "complaint"
            }),
        )
        .await;
    assert_eq!(added.status, StatusCode::CREATED, "{:?}", added.body);

    // Only a blind copy is suppressed: the request is still refused, but the
    // address is not reported anywhere in the problem.
    let refused = app
        .post(
            "/v1/emails",
            Some(&app.full_key),
            json!({
                "from": "owner@example.com",
                "to": ["carol@example.org"],
                "bcc": ["Hidden@Example.ORG"],
                "subject": "bcc refusal",
                "text": "hello",
            }),
        )
        .await;
    refused.assert_problem(StatusCode::UNPROCESSABLE_ENTITY, "validation");
    let rendered = refused.body.to_string();
    assert!(
        !rendered.to_ascii_lowercase().contains("hidden@example.org"),
        "a suppressed bcc must not appear in the problem: {rendered}"
    );
    let errors = refused.body["errors"].as_array().expect("field errors");
    let hidden = errors
        .iter()
        .find(|error| error["field"] == "bcc")
        .unwrap_or_else(|| panic!("the refusal still points at the bcc set: {rendered}"));
    assert_eq!(hidden["code"], "suppressed", "{rendered}");
    assert!(
        !hidden["message"]
            .as_str()
            .unwrap_or_default()
            .to_ascii_lowercase()
            .contains("hidden@example.org"),
        "the field error keeps the address out too: {rendered}"
    );
    assert_eq!(row_count(&app.path, "SELECT COUNT(*) FROM queue"), 0);
    assert_eq!(row_count(&app.path, "SELECT COUNT(*) FROM messages"), 0);
    assert_eq!(row_count(&app.path, "SELECT COUNT(*) FROM api_messages"), 0);

    // Mixed: the suppressed `cc` recipient is still named exactly as before, and
    // the suppressed bcc in the same request stays absent.
    let mixed = app
        .post(
            "/v1/emails",
            Some(&app.full_key),
            json!({
                "from": "owner@example.com",
                "to": ["carol@example.org"],
                "cc": ["victim@example.org"],
                "bcc": ["hidden@example.org"],
                "subject": "mixed",
                "text": "hello",
            }),
        )
        .await;
    mixed.assert_problem(StatusCode::UNPROCESSABLE_ENTITY, "validation");
    let rendered = mixed.body.to_string();
    assert!(
        rendered.to_ascii_lowercase().contains("victim@example.org"),
        "a suppressed to/cc recipient is still named: {rendered}"
    );
    assert!(
        !rendered.to_ascii_lowercase().contains("hidden@example.org"),
        "the suppressed bcc of the same request stays out: {rendered}"
    );
    assert_eq!(row_count(&app.path, "SELECT COUNT(*) FROM queue"), 0);

    // The refusal is still scoped to the suppressed addresses: a clean request
    // goes through.
    let accepted = app
        .post(
            "/v1/emails",
            Some(&app.full_key),
            json!({
                "from": "owner@example.com",
                "to": ["carol@example.org"],
                "subject": "allowed",
                "text": "hello",
            }),
        )
        .await;
    assert_eq!(accepted.status, StatusCode::ACCEPTED, "{:?}", accepted.body);
}

// ---------------------------------------------------------------------------
// Receive surface and probes
// ---------------------------------------------------------------------------

#[tokio::test]
async fn empty_inbox_pages_and_decryption_requires_the_decrypt_scope() {
    let app = TestApp::new();
    let page = app
        .get("/v1/messages?folder=inbox", Some(&app.full_key))
        .await;
    assert_eq!(page.status, StatusCode::OK);
    assert_eq!(page.body["items"].as_array().expect("items").len(), 0);
    assert_eq!(page.body["page"]["total"], 0);
    assert_eq!(page.body["page"]["has_more"], false);

    let invalid = app
        .get("/v1/messages?folder=archive", Some(&app.full_key))
        .await;
    invalid.assert_problem(StatusCode::UNPROCESSABLE_ENTITY, "validation");

    let read_only = app.key_with(&[ApiKeyScope::Read], false);
    let refused = app
        .get("/v1/messages/msg_00000001?sealed=false", Some(&read_only))
        .await;
    refused.assert_problem(StatusCode::FORBIDDEN, "forbidden");
}

/// RFC822 document used by the plaintext-scope tests below: one text part, so
/// the decrypted view has a `body_text` to assert on.
const PLAINTEXT_DOCUMENT: &str =
    "Content-Type: text/plain; charset=utf-8\r\n\r\nplaintext body\r\n";
/// Attachment bytes sealed under the same message content key.
const PLAINTEXT_ATTACHMENT: &[u8] = b"%PDF-1.4 receipt";

/// One inbound message plus one attachment, both sealed the way the inbound
/// pipeline seals them: the attachment shares the message's content key and its
/// AAD carries the part ordinal and filename. Returns the two public ids.
fn seed_message_with_attachment(app: &TestApp) -> (String, String) {
    seed_message_with_typed_attachment(app, "application/octet-stream")
}

/// The same seed, with the attachment row carrying `content_type`: the tests
/// that assert the stored media type reaches the download need a value that
/// differs from the default, so a leak of it cannot pass by coincidence.
fn seed_message_with_typed_attachment(app: &TestApp, content_type: &str) -> (String, String) {
    let account_id = app.account_id;
    let filename = "receipt.pdf";
    let reserved = app.state.store.reserve_message_id().expect("reserve id");
    let aad = format!("account:{account_id}:message:{reserved}");
    let content_key = pigeon_crypto::generate_content_key();
    let wrapped_key = app
        .state
        .master_key
        .wrap_content_key(&content_key, aad.as_bytes())
        .expect("wrap key");
    let sealed =
        pigeon_crypto::seal_content(&content_key, PLAINTEXT_DOCUMENT.as_bytes(), aad.as_bytes())
            .expect("seal body");
    app.state
        .store
        .insert_message(
            NewMessage {
                account_id,
                direction: Direction::In,
                from_addr: EmailAddress::parse("friend@example.org").expect("sender"),
                to_addrs: vec![EmailAddress::parse("owner@example.com").expect("recipient")],
                subject: "decrypt scope seed".to_string(),
                sealed_body: sealed,
                idempotency_key: None,
                delivered_for: None,
            },
            reserved,
        )
        .expect("insert message");
    app.state
        .db
        .insert_email(&pigeon_api::db::NewEmail {
            account_id,
            message_id: reserved,
            public_id: pigeon_api::ids::derived(pigeon_api::ids::MSG, reserved),
            status: "received".to_string(),
            to_addrs: vec!["owner@example.com".to_string()],
            cc_addrs: Vec::new(),
            header_to_addrs: None,
            header_cc_addrs: None,
            tags: Vec::new(),
            sandbox: false,
            e2e: "tls_only".to_string(),
            wrapped_key,
        })
        .expect("lifecycle row");
    let attachment_aad = pigeon_api::aad::attachment(account_id, reserved, 0, filename);
    let sealed_attachment = pigeon_crypto::seal_content(
        &content_key,
        PLAINTEXT_ATTACHMENT,
        attachment_aad.as_bytes(),
    )
    .expect("seal attachment");
    let attachment_row = app
        .state
        .db
        .insert_attachment(
            reserved,
            0,
            filename,
            PLAINTEXT_ATTACHMENT.len() as i64,
            content_type,
            &sealed_attachment,
        )
        .expect("insert attachment");
    (
        pigeon_api::ids::derived(pigeon_api::ids::MSG, reserved),
        pigeon_api::ids::derived(pigeon_api::ids::ATC, attachment_row),
    )
}

/// A 403 that refuses plaintext has to name the scope that grants it, and must
/// not still point at the `full` scope the change removes (Gitea #74).
fn assert_refusal_names_decrypt(response: &Response) {
    let detail = response.body["detail"].as_str().expect("detail");
    assert!(
        detail.contains("decrypt"),
        "the refusal must name the decrypt scope: {detail}"
    );
    assert!(
        !detail.contains("full"),
        "the refusal must not still point at `full`: {detail}"
    );
}

/// Gitea #74: plaintext is its own scope, not an extra meaning of `full`. A key
/// that holds `read,decrypt` opens the four paths that return plaintext — the
/// detail view, the single-message export, the folder archive and the
/// attachment download — and holds nothing else.
#[tokio::test]
async fn a_read_and_decrypt_key_opens_every_plaintext_path() {
    let app = TestApp::new();
    let (message_id, attachment_id) = seed_message_with_attachment(&app);
    let key = app.key_with(&[ApiKeyScope::Read, ApiKeyScope::Decrypt], false);

    // The detail view: the plaintext branch, asked for explicitly.
    let decrypted = app
        .get(
            &format!("/v1/messages/{message_id}?sealed=false"),
            Some(&key),
        )
        .await;
    assert_eq!(decrypted.status, StatusCode::OK, "{:?}", decrypted.body);
    assert!(
        decrypted.body["body_text"]
            .as_str()
            .is_some_and(|text| text.contains("plaintext body")),
        "the decrypt scope must return the body: {:?}",
        decrypted.body
    );

    // The single-message export: the original RFC822 document.
    let eml = app
        .get(&format!("/v1/messages/{message_id}/export"), Some(&key))
        .await;
    assert_eq!(eml.status, StatusCode::OK, "{:?}", eml.body);
    assert!(
        String::from_utf8_lossy(&eml.raw).contains("plaintext body"),
        "the export must carry the document"
    );

    // The folder archive.
    let mbox = app
        .get("/v1/messages/export?folder=inbox", Some(&key))
        .await;
    assert_eq!(mbox.status, StatusCode::OK, "{:?}", mbox.body);
    assert!(
        String::from_utf8_lossy(&mbox.raw).contains("plaintext body"),
        "the archive must carry the document"
    );

    // The attachment bytes.
    let attachment = app
        .get(
            &format!("/v1/messages/{message_id}/attachments/{attachment_id}?sealed=false"),
            Some(&key),
        )
        .await;
    assert_eq!(attachment.status, StatusCode::OK, "{:?}", attachment.body);
    assert_eq!(attachment.raw, PLAINTEXT_ATTACHMENT);
}

/// `decrypt` opens content; it does not widen the key into the administration
/// tier, and it does not replace the `read` requirement that enters the
/// handler.
#[tokio::test]
async fn a_read_and_decrypt_key_is_refused_on_full_only_surfaces() {
    let app = TestApp::new();
    let key = app.key_with(&[ApiKeyScope::Read, ApiKeyScope::Decrypt], false);

    for path in ["/v1/webhooks", "/v1/suppressions", "/v1/domains"] {
        let refused = app.get(path, Some(&key)).await;
        refused.assert_problem(StatusCode::FORBIDDEN, "forbidden");
    }
    let created = app
        .post(
            "/v1/account/keys",
            Some(&key),
            json!({"name": "widened", "scopes": ["read"]}),
        )
        .await;
    created.assert_problem(StatusCode::FORBIDDEN, "forbidden");

    // `decrypt` without `read` never reaches a body handler: the route's `read`
    // requirement still decides who may ask.
    let decrypt_only = app.key_with(&[ApiKeyScope::Decrypt], false);
    let refused = app
        .get("/v1/messages?folder=inbox", Some(&decrypt_only))
        .await;
    refused.assert_problem(StatusCode::FORBIDDEN, "forbidden");
    let refused = app
        .get(
            "/v1/messages/msg_00000001?sealed=false",
            Some(&decrypt_only),
        )
        .await;
    refused.assert_problem(StatusCode::FORBIDDEN, "forbidden");
}

/// A `read`-only key still cannot see plaintext, and every refusal on a
/// plaintext path names `decrypt` so a client can ask for the right key.
#[tokio::test]
async fn a_read_only_key_is_refused_on_every_plaintext_path_naming_decrypt() {
    let app = TestApp::new();
    let (message_id, attachment_id) = seed_message_with_attachment(&app);
    let read_only = app.key_with(&[ApiKeyScope::Read], false);

    let refused = app
        .get(
            &format!("/v1/messages/{message_id}?sealed=false"),
            Some(&read_only),
        )
        .await;
    refused.assert_problem(StatusCode::FORBIDDEN, "forbidden");
    assert_refusal_names_decrypt(&refused);

    let refused = app
        .get(
            &format!("/v1/messages/{message_id}/attachments/{attachment_id}?sealed=false"),
            Some(&read_only),
        )
        .await;
    refused.assert_problem(StatusCode::FORBIDDEN, "forbidden");
    assert_refusal_names_decrypt(&refused);

    let refused = app
        .get(
            &format!("/v1/messages/{message_id}/export"),
            Some(&read_only),
        )
        .await;
    refused.assert_problem(StatusCode::FORBIDDEN, "forbidden");
    assert_refusal_names_decrypt(&refused);

    let refused = app
        .get("/v1/messages/export?folder=inbox", Some(&read_only))
        .await;
    refused.assert_problem(StatusCode::FORBIDDEN, "forbidden");
    assert_refusal_names_decrypt(&refused);
}

/// Superset: an existing `full` key behaves exactly as before — plaintext on
/// every path that returns it, with no migration and no stored row rewritten.
#[tokio::test]
async fn an_existing_full_key_still_opens_every_plaintext_path() {
    let app = TestApp::new();
    let (message_id, attachment_id) = seed_message_with_attachment(&app);

    let decrypted = app
        .get(
            &format!("/v1/messages/{message_id}?sealed=false"),
            Some(&app.full_key),
        )
        .await;
    assert_eq!(decrypted.status, StatusCode::OK, "{:?}", decrypted.body);
    assert!(
        decrypted.body["body_text"]
            .as_str()
            .is_some_and(|text| text.contains("plaintext body")),
        "{:?}",
        decrypted.body
    );

    let eml = app
        .get(
            &format!("/v1/messages/{message_id}/export"),
            Some(&app.full_key),
        )
        .await;
    assert_eq!(eml.status, StatusCode::OK, "{:?}", eml.body);

    let mbox = app
        .get("/v1/messages/export?folder=inbox", Some(&app.full_key))
        .await;
    assert_eq!(mbox.status, StatusCode::OK, "{:?}", mbox.body);

    let attachment = app
        .get(
            &format!("/v1/messages/{message_id}/attachments/{attachment_id}?sealed=false"),
            Some(&app.full_key),
        )
        .await;
    assert_eq!(attachment.status, StatusCode::OK, "{:?}", attachment.body);
    assert_eq!(attachment.raw, PLAINTEXT_ATTACHMENT);
}

/// The default read stays the sealed view for every scope that can read at all:
/// ciphertext plus metadata, never plaintext by omission.
#[tokio::test]
async fn the_default_sealed_read_serves_ciphertext_and_metadata_for_every_read_scope() {
    let app = TestApp::new();
    let (message_id, _) = seed_message_with_attachment(&app);

    for scopes in [
        vec![ApiKeyScope::Read],
        vec![ApiKeyScope::Read, ApiKeyScope::Decrypt],
        vec![ApiKeyScope::Full],
    ] {
        let key = app.key_with(&scopes, false);
        let sealed = app
            .get(&format!("/v1/messages/{message_id}"), Some(&key))
            .await;
        assert_eq!(
            sealed.status,
            StatusCode::OK,
            "{scopes:?}: {:?}",
            sealed.body
        );

        assert_eq!(sealed.body["from_addr"], "friend@example.org");
        assert_eq!(sealed.body["attachments"][0]["filename"], "receipt.pdf");
        assert!(
            sealed.body.get("body_text").is_none() && sealed.body.get("body_html").is_none(),
            "{scopes:?} must not get a plaintext field: {:?}",
            sealed.body
        );
        let ciphertext = STANDARD
            .decode(sealed.body["sealed_body"].as_str().expect("sealed_body"))
            .expect("base64");
        assert!(
            !ciphertext
                .windows(b"plaintext body".len())
                .any(|window| window == b"plaintext body"),
            "{scopes:?} must get ciphertext, not plaintext"
        );
    }
}

/// Gitea #150 R3: the sealed download is ciphertext, so it stays opaque — the
/// baseline `application/octet-stream` and no `Content-Disposition` at all. Only
/// the `decrypt` branch, which holds the plaintext part, names the file and
/// reports the stored media type. Same attachment, both branches.
#[tokio::test]
async fn a_sealed_attachment_download_is_opaque_and_the_decrypted_one_is_named() {
    let app = TestApp::new();
    let (message_id, attachment_id) = seed_message_with_typed_attachment(&app, "application/pdf");
    let url = format!("/v1/messages/{message_id}/attachments/{attachment_id}");

    // Both spellings of the sealed view: the default and the explicit parameter.
    for query in ["", "?sealed=true"] {
        let sealed = app.get(&format!("{url}{query}"), Some(&app.full_key)).await;
        assert_eq!(sealed.status, StatusCode::OK, "{query}: {:?}", sealed.body);
        assert_eq!(
            sealed
                .headers
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok()),
            Some("application/octet-stream"),
            "{query}: the sealed bytes are ciphertext, so the type is opaque"
        );
        assert!(
            sealed.headers.get(header::CONTENT_DISPOSITION).is_none(),
            "{query}: the sealed download must not name the part: {:?}",
            sealed.headers.get(header::CONTENT_DISPOSITION)
        );
        assert!(
            !sealed.raw.is_empty() && sealed.raw != PLAINTEXT_ATTACHMENT,
            "{query}: the sealed download is ciphertext, not the part"
        );
    }

    let decrypted = app
        .get(&format!("{url}?sealed=false"), Some(&app.full_key))
        .await;
    assert_eq!(decrypted.status, StatusCode::OK, "{:?}", decrypted.body);
    assert_eq!(
        decrypted.raw, PLAINTEXT_ATTACHMENT,
        "the decrypted branch returns the stored bytes"
    );
    assert_eq!(
        decrypted
            .headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("application/pdf"),
        "the decrypted branch keeps the stored media type"
    );
    let disposition = decrypted
        .headers
        .get(header::CONTENT_DISPOSITION)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    assert!(
        disposition.contains("filename=\"receipt.pdf\""),
        "the decrypted download names the sender's file: {disposition}"
    );
}

/// The webmail is a session, not a key: it carries no key row and no scopes
/// column, so the change must not strand it. A synthesized `full` context still
/// satisfies `decrypt` (Gitea #74 session note).
#[tokio::test]
async fn a_webmail_session_still_reads_plaintext_on_the_sealed_false_view() {
    let app = TestApp::new();
    let (message_id, attachment_id) = seed_message_with_attachment(&app);

    let token = app.bootstrap_token();
    let login = app
        .login(json!({"email": "owner@example.com", "code": token}))
        .await;
    assert_eq!(login.status, StatusCode::OK, "{:?}", login.body);
    let cookie = session_cookie(&login);

    let decrypted = app
        .get_with_session(&format!("/v1/messages/{message_id}?sealed=false"), &cookie)
        .await;
    assert_eq!(decrypted.status, StatusCode::OK, "{:?}", decrypted.body);
    assert!(
        decrypted.body["body_text"]
            .as_str()
            .is_some_and(|text| text.contains("plaintext body")),
        "the webmail must keep its plaintext reader: {:?}",
        decrypted.body
    );

    let attachment = app
        .get_with_session(
            &format!("/v1/messages/{message_id}/attachments/{attachment_id}?sealed=false"),
            &cookie,
        )
        .await;
    assert_eq!(attachment.status, StatusCode::OK, "{:?}", attachment.body);
    assert_eq!(attachment.raw, PLAINTEXT_ATTACHMENT);
}

// ------------------------ historical inbound attachments (Gitea #150 T3)

/// RFC822 document of an already-received message that predates inbound
/// attachment extraction: the body is sealed with a real attachment part and
/// `attachments` holds no row for it. This is the shape of the owner's DTE
/// email — sealed at ingest, never scanned, nothing to download (Gitea #150 S10).
const HISTORICAL_DOCUMENT: &str = "Received: from mx.example.org by mail.example.com\r\n\
    Subject: TEXACO MADRESELVA - Documento Tributario Electronico\r\n\
    Content-Type: multipart/mixed; boundary=\"hist\"\r\n\
    \r\n\
    --hist\r\n\
    Content-Type: text/plain; charset=utf-8\r\n\
    \r\n\
    Adjunto su documento tributario.\r\n\
    --hist\r\n\
    Content-Type: application/pdf; name=\"documento.pdf\"\r\n\
    Content-Transfer-Encoding: base64\r\n\
    Content-Disposition: attachment; filename=\"documento.pdf\"\r\n\
    \r\n\
    JVBERi0xLjQgaGlzdG9yaWNhbCBpbnZvaWNl\r\n\
    --hist--\r\n";

/// The decoded bytes of the part in [`HISTORICAL_DOCUMENT`]: the download has to
/// return exactly these.
const HISTORICAL_ATTACHMENT: &[u8] = b"%PDF-1.4 historical invoice";

/// The bookkeeping a scan leaves on the message row, read through the API's own
/// auxiliary connection: `(attachments_extracted, skipped_parts)`.
fn attachment_scan(app: &TestApp, message_id: i64) -> (bool, i64) {
    app.state
        .db
        .attachment_scan(message_id)
        .expect("read the attachment scan")
        .map(|scan| (scan.extracted, scan.skipped_parts))
        .expect("the message row")
}

/// One multipart/mixed document with `count` small parts, used to reach the
/// part-count cap without allocating a 25 MiB body.
fn document_with_parts(count: usize) -> String {
    let mut document = String::from("Content-Type: multipart/mixed; boundary=\"many\"\r\n\r\n");
    for index in 0..count {
        document.push_str(&format!(
            "--many\r\nContent-Type: application/octet-stream\r\n\
             Content-Transfer-Encoding: base64\r\n\
             Content-Disposition: attachment; filename=\"part-{index}.bin\"\r\n\r\n{}\r\n",
            STANDARD.encode([index as u8; 8]),
        ));
    }
    document.push_str("--many--\r\n");
    document
}

/// Gitea #150 S10: the owner's mail was received before inbound extraction
/// existed. Its first `decrypt`-authorized read scans the sealed document,
/// stores the parts, and the download returns the sender's bytes — while the
/// stored document stays exactly as it was.
#[tokio::test]
async fn a_decrypt_read_lazily_extracts_a_historical_inbound_attachment() {
    let app = TestApp::new();
    let (message_id, public_id) = seed_inbound_document(
        &app,
        app.account_id,
        "documento tributario",
        HISTORICAL_DOCUMENT,
    );

    // The state the owner's mailbox is in: the document is sealed, the scan
    // never ran, and there is nothing to download.
    assert_eq!(attachment_scan(&app, message_id), (false, 0));
    assert_eq!(
        row_count(&app.path, "SELECT COUNT(*) FROM attachments"),
        0,
        "a historical message starts with no attachment rows"
    );

    let decrypted = app
        .get(
            &format!("/v1/messages/{public_id}?sealed=false"),
            Some(&app.full_key),
        )
        .await;
    assert_eq!(decrypted.status, StatusCode::OK, "{:?}", decrypted.body);
    let listed = decrypted.body["attachments"]
        .as_array()
        .unwrap_or_else(|| panic!("attachments must be a list: {:?}", decrypted.body));
    assert_eq!(listed.len(), 1, "{:?}", decrypted.body);
    assert_eq!(listed[0]["filename"], "documento.pdf");
    assert_eq!(
        listed[0]["size"],
        HISTORICAL_ATTACHMENT.len() as i64,
        "the listed size is the decoded size"
    );
    assert_eq!(decrypted.body["skipped_parts"], 0);
    assert_eq!(
        attachment_scan(&app, message_id),
        (true, 0),
        "the scan completes and is recorded"
    );

    // The download: byte-identical content under the part's own name and type.
    let aid = listed[0]["id"].as_str().expect("attachment id");
    let download = app
        .get(
            &format!("/v1/messages/{public_id}/attachments/{aid}?sealed=false"),
            Some(&app.full_key),
        )
        .await;
    assert_eq!(download.status, StatusCode::OK, "{:?}", download.body);
    assert_eq!(download.raw, HISTORICAL_ATTACHMENT);
    assert_eq!(
        download
            .headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("application/pdf"),
        "the stored media type is the download type"
    );
    let disposition = download
        .headers
        .get(header::CONTENT_DISPOSITION)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    assert!(
        disposition.contains("filename=\"documento.pdf\""),
        "the download names the sender's file: {disposition}"
    );

    // A second read replays the completed scan: same list, same rows.
    let again = app
        .get(
            &format!("/v1/messages/{public_id}?sealed=false"),
            Some(&app.full_key),
        )
        .await;
    assert_eq!(again.status, StatusCode::OK, "{:?}", again.body);
    assert_eq!(
        again.body["attachments"].as_array().map(Vec::len),
        Some(1),
        "a repeated read must not duplicate the part: {:?}",
        again.body
    );
    assert_eq!(again.body["skipped_parts"], 0);
    assert_eq!(
        row_count(&app.path, "SELECT COUNT(*) FROM attachments"),
        1,
        "the second read wrote no second row"
    );
}

/// The sealed view is the default for every scope, and a `read`-only key must
/// never make the server decrypt a body: a sealed read lists the rows that
/// exist (none here) and leaves the message unscanned.
#[tokio::test]
async fn a_sealed_read_of_a_historical_message_extracts_nothing() {
    let app = TestApp::new();
    let (message_id, public_id) = seed_inbound_document(
        &app,
        app.account_id,
        "documento tributario",
        HISTORICAL_DOCUMENT,
    );
    let read_only = app.key_with(&[ApiKeyScope::Read], false);

    let sealed = app
        .get(&format!("/v1/messages/{public_id}"), Some(&read_only))
        .await;
    assert_eq!(sealed.status, StatusCode::OK, "{:?}", sealed.body);
    assert_eq!(
        sealed.body["attachments"].as_array().map(Vec::len),
        Some(0),
        "nothing is stored yet and nothing is invented: {:?}",
        sealed.body
    );
    assert_eq!(sealed.body["skipped_parts"], 0);
    assert_eq!(
        attachment_scan(&app, message_id),
        (false, 0),
        "a read-only sealed view must not run the scan"
    );
    assert_eq!(row_count(&app.path, "SELECT COUNT(*) FROM attachments"), 0);

    // A key that *holds* `decrypt` still gets a sealed read when it does not ask
    // for plaintext: extraction follows the parameter, not the credential.
    let sealed = app
        .get(&format!("/v1/messages/{public_id}"), Some(&app.full_key))
        .await;
    assert_eq!(sealed.status, StatusCode::OK, "{:?}", sealed.body);
    assert_eq!(sealed.body["attachments"].as_array().map(Vec::len), Some(0));
    assert_eq!(
        attachment_scan(&app, message_id),
        (false, 0),
        "only `?sealed=false` authorizes the scan"
    );
}

/// `attachments_extracted` marks a completed scan, not "has attachments": a
/// historical message with no parts is scanned exactly once, so the server does
/// not reparse it on every read.
#[tokio::test]
async fn a_historical_message_without_attachments_is_scanned_once() {
    let app = TestApp::new();
    let (message_id, public_id) = seed_inbound_document(
        &app,
        app.account_id,
        "solo texto",
        "Content-Type: text/plain; charset=utf-8\r\n\r\nno adjuntos\r\n",
    );
    assert_eq!(attachment_scan(&app, message_id), (false, 0));

    let view = app
        .get(
            &format!("/v1/messages/{public_id}?sealed=false"),
            Some(&app.full_key),
        )
        .await;
    assert_eq!(view.status, StatusCode::OK, "{:?}", view.body);
    assert_eq!(
        view.body["attachments"].as_array().map(Vec::len),
        Some(0),
        "an empty list, not a missing field: {:?}",
        view.body
    );
    assert_eq!(view.body["skipped_parts"], 0);
    assert_eq!(
        attachment_scan(&app, message_id),
        (true, 0),
        "a zero-attachment message is scanned too"
    );

    let again = app
        .get(
            &format!("/v1/messages/{public_id}?sealed=false"),
            Some(&app.full_key),
        )
        .await;
    assert_eq!(again.status, StatusCode::OK, "{:?}", again.body);
    assert_eq!(again.body["attachments"].as_array().map(Vec::len), Some(0));
    assert_eq!(attachment_scan(&app, message_id), (true, 0));
    assert_eq!(row_count(&app.path, "SELECT COUNT(*) FROM attachments"), 0);
}

/// Gitea #150 S4: past the part-count cap the message is still readable, the
/// extra part is skipped, logged and counted, and the kept parts keep the
/// ordinals the sender's document gave them — `skipped_parts` reaches the view.
#[tokio::test]
async fn a_historical_message_over_the_part_cap_is_counted_and_never_renumbered() {
    let app = TestApp::new();
    let document = document_with_parts(21);
    let (message_id, public_id) =
        seed_inbound_document(&app, app.account_id, "many parts", &document);

    let view = app
        .get(
            &format!("/v1/messages/{public_id}?sealed=false"),
            Some(&app.full_key),
        )
        .await;
    assert_eq!(view.status, StatusCode::OK, "{:?}", view.body);
    let listed = view.body["attachments"].as_array().expect("attachments");
    assert_eq!(listed.len(), 20, "the first 20 parts are kept");
    assert_eq!(listed[0]["filename"], "part-0.bin");
    assert_eq!(listed[19]["filename"], "part-19.bin");
    assert_eq!(
        view.body["skipped_parts"], 1,
        "the view says one part was left behind: {:?}",
        view.body
    );
    assert_eq!(attachment_scan(&app, message_id), (true, 1));

    // The rows carry the extractor's own ordinals: the skipped 21st part did not
    // shift the twenty that were kept, so every sealed blob still opens under the
    // AAD it was sealed with.
    let rows = app
        .state
        .db
        .attachments_for(message_id)
        .expect("stored rows");
    assert_eq!(rows.len(), 20);
    assert_eq!(
        rows.iter().map(|row| row.ordinal).collect::<Vec<_>>(),
        (0..20).collect::<Vec<_>>(),
        "ordinals are the document's, never renumbered"
    );

    // The last kept part still downloads as its own bytes.
    let aid = listed[19]["id"].as_str().expect("attachment id");
    let download = app
        .get(
            &format!("/v1/messages/{public_id}/attachments/{aid}?sealed=false"),
            Some(&app.full_key),
        )
        .await;
    assert_eq!(download.status, StatusCode::OK, "{:?}", download.body);
    assert_eq!(download.raw, vec![19u8; 8]);

    // A repeated read keeps the count and adds nothing.
    let again = app
        .get(
            &format!("/v1/messages/{public_id}?sealed=false"),
            Some(&app.full_key),
        )
        .await;
    assert_eq!(again.body["skipped_parts"], 1);
    assert_eq!(again.body["attachments"].as_array().map(Vec::len), Some(20));
    assert_eq!(row_count(&app.path, "SELECT COUNT(*) FROM attachments"), 20);
}

/// Ownership is the first gate: another mailbox can neither make the server scan
/// a foreign document nor download a row it produced.
#[tokio::test]
async fn another_account_cannot_extract_or_download_a_historical_attachment() {
    let app = TestApp::new();
    let (message_id, public_id) = seed_inbound_document(
        &app,
        app.account_id,
        "documento tributario",
        HISTORICAL_DOCUMENT,
    );
    let other_account = app
        .state
        .store
        .create_account(&EmailAddress::parse("other@example.com").expect("address"))
        .expect("second account");
    let (_, other_key) = pigeon_api::keys::issue(
        &app.state.store,
        &app.state.db,
        other_account,
        "other",
        &[ApiKeyScope::Full],
        false,
    )
    .expect("other key");

    // A foreign id is a 404, and a 404 never triggers extraction on the row it
    // names.
    let refused = app
        .get(
            &format!("/v1/messages/{public_id}?sealed=false"),
            Some(&other_key),
        )
        .await;
    refused.assert_problem(StatusCode::NOT_FOUND, "not-found");
    assert_eq!(
        attachment_scan(&app, message_id),
        (false, 0),
        "a foreign read must not scan the owner's message"
    );
    assert_eq!(row_count(&app.path, "SELECT COUNT(*) FROM attachments"), 0);

    // The owner extracts; the other mailbox still cannot fetch the row.
    let owner = app
        .get(
            &format!("/v1/messages/{public_id}?sealed=false"),
            Some(&app.full_key),
        )
        .await;
    let aid = owner.body["attachments"][0]["id"]
        .as_str()
        .expect("attachment id")
        .to_string();
    let refused = app
        .get(
            &format!("/v1/messages/{public_id}/attachments/{aid}?sealed=false"),
            Some(&other_key),
        )
        .await;
    refused.assert_problem(StatusCode::NOT_FOUND, "not-found");
    assert_eq!(
        row_count(&app.path, "SELECT COUNT(*) FROM attachments"),
        1,
        "the refused download left the owner's row alone"
    );
}

/// Lazy extraction is inbound-only. Outbound mail is scanned and marked by the
/// send path; a row whose marker was lost is still not re-parsed into new
/// attachment rows on a read.
#[tokio::test]
async fn an_outbound_message_is_never_lazily_extracted() {
    let app = TestApp::new();
    let document = "Content-Type: multipart/mixed; boundary=\"s\"\r\n\r\n\
        --s\r\n\
        Content-Type: application/pdf\r\n\
        Content-Disposition: attachment; filename=\"sent.pdf\"\r\n\
        \r\n\
        JVBERi0=\r\n\
        --s--\r\n";
    let message_id = seed_stored_outbound(&app.state, app.account_id, "sent", document.as_bytes());
    // The send path marks its rows scanned; clearing the marker leaves the
    // direction as the only guard, which is what this test pins.
    raw_connection(&app.path)
        .execute(
            "UPDATE messages SET attachments_extracted = 0 WHERE id = ?1",
            [message_id],
        )
        .expect("clear the scan marker");

    let view = app
        .get(
            &format!("/v1/messages/msg_{message_id:08x}?sealed=false"),
            Some(&app.full_key),
        )
        .await;
    assert_eq!(view.status, StatusCode::OK, "{:?}", view.body);
    assert_eq!(view.body["attachments"].as_array().map(Vec::len), Some(0));
    assert_eq!(
        attachment_scan(&app, message_id),
        (false, 0),
        "outbound mail is not scanned by a read"
    );
    assert_eq!(row_count(&app.path, "SELECT COUNT(*) FROM attachments"), 0);
}

/// A received email must read as a message, not as wire format: the inbound
/// SMTP path stores the whole RFC822 document (trace headers, boundaries,
/// encoded parts), and the reader extracts the text/html parts instead of
/// exposing the raw bytes a mail client would never show.

#[tokio::test]
async fn the_from_filter_narrows_the_inbox_listing() {
    let app = TestApp::new();
    let key = app.key_with(&[ApiKeyScope::Full], false);
    let account_id = app.account_id;

    // Two messages from different senders in the inbox.
    for sender in ["alice@sender.example", "bob@other.example"] {
        let reserved = app.state.store.reserve_message_id().expect("reserve id");
        let aad = format!("account:{account_id}:message:{reserved}");
        let content_key = pigeon_crypto::generate_content_key();
        let wrapped_key = app
            .state
            .master_key
            .wrap_content_key(&content_key, aad.as_bytes())
            .expect("wrap key");
        let sealed =
            pigeon_crypto::seal_content(&content_key, b"body", aad.as_bytes()).expect("seal");
        app.state
            .store
            .insert_message(
                NewMessage {
                    account_id,
                    direction: Direction::In,
                    from_addr: EmailAddress::parse(sender).expect("sender"),
                    to_addrs: vec![EmailAddress::parse("owner@example.com").expect("to")],
                    subject: format!("from {sender}"),
                    sealed_body: sealed,
                    idempotency_key: None,
                    delivered_for: None,
                },
                reserved,
            )
            .expect("insert");
        app.state
            .db
            .insert_email(&pigeon_api::db::NewEmail {
                account_id,
                message_id: reserved,
                public_id: pigeon_api::ids::derived(pigeon_api::ids::MSG, reserved),
                status: "received".to_string(),
                to_addrs: vec!["owner@example.com".to_string()],
                cc_addrs: Vec::new(),
                header_to_addrs: None,
                header_cc_addrs: None,

                tags: Vec::new(),
                sandbox: false,
                e2e: "tls_only".to_string(),
                wrapped_key,
            })
            .expect("lifecycle");
    }

    // No filter: both.
    let response = app
        .get("/v1/messages?folder=inbox&limit=10", Some(&key))
        .await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.body["items"].as_array().map(Vec::len), Some(2));

    // From alice: only her message.
    let response = app
        .get(
            "/v1/messages?folder=inbox&from=alice@sender.example",
            Some(&key),
        )
        .await;
    assert_eq!(response.status, StatusCode::OK);
    let items = response.body["items"].as_array().expect("items");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["from_addr"], "alice@sender.example");

    // Case-insensitive match.
    let response = app
        .get(
            "/v1/messages?folder=inbox&from=ALICE@SENDER.EXAMPLE",
            Some(&key),
        )
        .await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(
        response.body["items"].as_array().map(Vec::len),
        Some(1),
        "the from filter is case-insensitive"
    );

    // An invalid address is a 422, not a 500.
    let response = app
        .get("/v1/messages?folder=inbox&from=not-an-address", Some(&key))
        .await;
    assert_eq!(response.status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn message_language_is_exposed_on_the_list_and_both_detail_views() {
    let app = TestApp::new();
    let account_id = app.account_id;

    // Seed one message with a language and one without, each with its lifecycle
    // row so both detail id shapes (`msg_` and `eml_`) resolve the same row.
    let seed = |subject: &str, lang: Option<&str>, public_id: String| {
        let reserved = app.state.store.reserve_message_id().expect("reserve id");
        let aad = format!("account:{account_id}:message:{reserved}");
        let content_key = pigeon_crypto::generate_content_key();
        let wrapped_key = app
            .state
            .master_key
            .wrap_content_key(&content_key, aad.as_bytes())
            .expect("wrap key");
        let sealed =
            pigeon_crypto::seal_content(&content_key, b"body", aad.as_bytes()).expect("seal");
        let message_id = app
            .state
            .store
            .insert_message_with_lang(
                NewMessage {
                    account_id,
                    direction: Direction::In,
                    from_addr: EmailAddress::parse("sender@example.org").expect("sender"),
                    to_addrs: vec![EmailAddress::parse("owner@example.com").expect("to")],
                    subject: subject.to_string(),
                    sealed_body: sealed,
                    idempotency_key: None,
                    delivered_for: None,
                },
                reserved,
                lang,
            )
            .expect("insert message");
        app.state
            .db
            .insert_email(&pigeon_api::db::NewEmail {
                account_id,
                message_id,
                public_id: public_id.clone(),
                status: "received".to_string(),
                to_addrs: vec!["owner@example.com".to_string()],
                cc_addrs: Vec::new(),
                header_to_addrs: None,
                header_cc_addrs: None,

                tags: Vec::new(),
                sandbox: false,
                e2e: "tls_only".to_string(),
                wrapped_key,
            })
            .expect("lifecycle row");
        (message_id, public_id)
    };

    let (tagged_id, tagged_eml) = seed(
        "hola",
        Some("es-AR"),
        format!(
            "eml_{:08x}",
            app.state.store.reserve_message_id().expect("id")
        ),
    );
    let (untagged_id, _) = seed(
        "hello",
        None,
        format!(
            "msg_{:08x}",
            app.state.store.reserve_message_id().expect("id")
        ),
    );

    // Listing: the language is present when stored and absent when it is not
    // (the same optional-field convention as `delivered_for`).
    let page = app
        .get("/v1/messages?folder=inbox&limit=10", Some(&app.full_key))
        .await;
    assert_eq!(page.status, StatusCode::OK, "{:?}", page.body);
    let items = page.body["items"].as_array().expect("items");
    let tagged_item = items
        .iter()
        .find(|item| item["subject"] == "hola")
        .expect("tagged item");
    assert_eq!(tagged_item["lang"], "es-AR", "{tagged_item:?}");
    let untagged_item = items
        .iter()
        .find(|item| item["subject"] == "hello")
        .expect("untagged item");
    assert!(
        untagged_item.get("lang").is_none(),
        "a message without Content-Language must not invent one: {untagged_item:?}"
    );

    // Detail, `msg_` id shape (message_by_public_id): sealed view.
    let tagged_msg = ids::derived(ids::MSG, tagged_id);
    let sealed = app
        .get(&format!("/v1/messages/{tagged_msg}"), Some(&app.full_key))
        .await;
    assert_eq!(sealed.status, StatusCode::OK, "{:?}", sealed.body);
    assert_eq!(sealed.body["lang"], "es-AR", "{:?}", sealed.body);

    // Detail, `eml_` id shape (message_by_row_id): decrypted view.
    let decrypted = app
        .get(
            &format!("/v1/messages/{tagged_eml}?sealed=false"),
            Some(&app.full_key),
        )
        .await;
    assert_eq!(decrypted.status, StatusCode::OK, "{:?}", decrypted.body);
    assert_eq!(decrypted.body["lang"], "es-AR", "{:?}", decrypted.body);

    // Detail without a language: the key is omitted, not set to a guess.
    let plain = app
        .get(
            &format!("/v1/messages/{}", ids::derived(ids::MSG, untagged_id)),
            Some(&app.full_key),
        )
        .await;
    assert_eq!(plain.status, StatusCode::OK, "{:?}", plain.body);
    assert!(
        plain.body.get("lang").is_none(),
        "a message without Content-Language must not invent one: {:?}",
        plain.body
    );
}

/// Reply-all needs the RFC 5322 `To:`/`Cc:` header recipients: both detail
/// views expose them when captured at ingest, and omit the keys entirely on
/// rows that predate capture (the same optional-field convention as `lang`).
#[tokio::test]
async fn header_recipients_are_exposed_on_both_detail_views_and_omitted_when_absent() {
    let app = TestApp::new();
    let account_id = app.account_id;

    let seed = |subject: &str, headers: (Option<Vec<String>>, Option<Vec<String>>)| {
        let reserved = app.state.store.reserve_message_id().expect("reserve id");
        let aad = format!("account:{account_id}:message:{reserved}");
        let content_key = pigeon_crypto::generate_content_key();
        let wrapped_key = app
            .state
            .master_key
            .wrap_content_key(&content_key, aad.as_bytes())
            .expect("wrap key");
        let sealed =
            pigeon_crypto::seal_content(&content_key, b"body", aad.as_bytes()).expect("seal");
        let message_id = app
            .state
            .store
            .insert_message_with_lang(
                NewMessage {
                    account_id,
                    direction: Direction::In,
                    from_addr: EmailAddress::parse("sender@example.org").expect("sender"),
                    to_addrs: vec![EmailAddress::parse("owner@example.com").expect("to")],
                    subject: subject.to_string(),
                    sealed_body: sealed,
                    idempotency_key: None,
                    delivered_for: None,
                },
                reserved,
                None,
            )
            .expect("insert message");
        app.state
            .db
            .insert_email(&pigeon_api::db::NewEmail {
                account_id,
                message_id,
                public_id: format!("eml_{:08x}", reserved),
                status: "received".to_string(),
                to_addrs: vec!["owner@example.com".to_string()],
                cc_addrs: Vec::new(),
                header_to_addrs: headers.0,
                header_cc_addrs: headers.1,
                tags: Vec::new(),
                sandbox: false,
                e2e: "tls_only".to_string(),
                wrapped_key,
            })
            .expect("lifecycle row");
        message_id
    };

    let captured = seed(
        "group mail",
        (
            Some(vec!["alice@example.net".to_string()]),
            Some(vec!["dana@example.org".to_string()]),
        ),
    );
    let legacy = seed("legacy row", (None, None));

    // Captured headers surface on both id shapes and both views.
    let sealed = app
        .get(
            &format!("/v1/messages/{}", ids::derived(ids::MSG, captured)),
            Some(&app.full_key),
        )
        .await;
    assert_eq!(sealed.status, StatusCode::OK, "{:?}", sealed.body);
    assert_eq!(
        sealed.body["header_to"][0], "alice@example.net",
        "{:?}",
        sealed.body
    );
    assert_eq!(
        sealed.body["header_cc"][0], "dana@example.org",
        "{:?}",
        sealed.body
    );

    let decrypted = app
        .get(
            &format!("/v1/messages/eml_{:08x}?sealed=false", captured),
            Some(&app.full_key),
        )
        .await;
    assert_eq!(decrypted.status, StatusCode::OK, "{:?}", decrypted.body);
    assert_eq!(decrypted.body["header_to"][0], "alice@example.net");
    assert_eq!(decrypted.body["header_cc"][0], "dana@example.org");

    // A row that predates the columns must not invent empty lists: the keys
    // are omitted, so clients can tell "no capture" from "no recipients".
    let plain = app
        .get(
            &format!("/v1/messages/{}", ids::derived(ids::MSG, legacy)),
            Some(&app.full_key),
        )
        .await;
    assert_eq!(plain.status, StatusCode::OK, "{:?}", plain.body);
    assert!(plain.body.get("header_to").is_none(), "{:?}", plain.body);
    assert!(plain.body.get("header_cc").is_none(), "{:?}", plain.body);
}

#[tokio::test]
async fn received_mime_messages_read_as_text_not_wire() {
    let app = TestApp::new();
    let reserved = app.state.store.reserve_message_id().expect("reserve id");
    let aad = format!("account:{}:message:{}", app.account_id, reserved);
    // The content key is what decrypts the body; the master key only wraps it
    // in the lifecycle row — the same split the inbound SMTP path performs.
    let content_key = pigeon_crypto::generate_content_key();
    let wrapped_key = app
        .state
        .master_key
        .wrap_content_key(&content_key, aad.as_bytes())
        .expect("wrap key");
    let text_encoded = base64::engine::general_purpose::STANDARD.encode("Hola de la prueba");
    let raw = format!(
        "Received: from mail.example.org by mail.example.com\r\n\
         DKIM-Signature: v=1; a=rsa-sha256; d=example.org; b=abc\r\n\
         Content-Type: multipart/alternative;\r\n \n        boundary=\"b-123\"\r\n\
         \r\n\
         --b-123\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         Content-Transfer-Encoding: base64\r\n\
         \r\n\
         {text_encoded}\r\n\
         --b-123\r\n\
         Content-Type: text/html; charset=utf-8\r\n\
         Content-Transfer-Encoding: quoted-printable\r\n\
         \r\n\
         <p>Hola=2C qu=C3=A9 tal</p>\r\n\
         --b-123--\r\n"
    );
    let sealed = pigeon_crypto::seal_content(&content_key, raw.as_bytes(), aad.as_bytes())
        .expect("seal body");
    app.state
        .store
        .insert_message(
            NewMessage {
                account_id: app.account_id,
                direction: Direction::In,
                from_addr: EmailAddress::parse("friend@example.org").expect("sender"),
                to_addrs: vec![EmailAddress::parse("owner@example.com").expect("recipient")],
                subject: "real inbound mail".to_string(),
                sealed_body: sealed,
                idempotency_key: None,
                delivered_for: None,
            },
            reserved,
        )
        .expect("insert message");
    // The read path opens bodies through the lifecycle row's wrapped content
    // key, exactly as the inbound SMTP path stores them.
    app.state
        .db
        .insert_email(&pigeon_api::db::NewEmail {
            account_id: app.account_id,
            message_id: reserved,
            public_id: pigeon_api::ids::derived(pigeon_api::ids::MSG, reserved),
            status: "received".to_string(),
            to_addrs: vec!["owner@example.com".to_string()],
            cc_addrs: Vec::new(),
            header_to_addrs: None,
            header_cc_addrs: None,
            tags: Vec::new(),
            sandbox: false,
            e2e: "tls_only".to_string(),
            wrapped_key,
        })
        .expect("lifecycle row");

    let id = format!("msg_{reserved:08x}");
    let view = app
        .get(
            &format!("/v1/messages/{id}?sealed=false"),
            Some(&app.full_key),
        )
        .await;
    assert_eq!(view.status, StatusCode::OK, "{:?}", view.body);
    assert_eq!(
        view.body["body_text"], "Hola de la prueba",
        "{:?}",
        view.body
    );
    assert_eq!(
        view.body["body_html"], "<p>Hola, qué tal</p>",
        "{:?}",
        view.body
    );
    let text = view.body["body_text"].as_str().expect("text");
    assert!(!text.contains("Content-Type:"), "raw MIME leaked: {text}");
    assert!(!text.contains("--b-123"), "boundary leaked: {text}");
    assert!(!text.contains("Received:"), "trace header leaked: {text}");
}

/// Gitea #196: a single-part attachment-only message (a Google DMARC report
/// zip) has no text/html part. The decrypted HTTP view must omit both body
/// fields and list the attachment, never expose the raw headers/base64 wire.
#[tokio::test]
async fn attachment_only_mime_message_reads_with_an_empty_body() {
    let app = TestApp::new();
    let document = "Received: from mail.example.org by mx.test\r\n\
        DKIM-Signature: v=1; a=rsa-sha256; d=google.com; b=abc\r\n\
        Content-Type: application/zip; name=\"google.com!example.com!123.zip\"\r\n\
        Content-Disposition: attachment; filename=\"google.com!example.com!123.zip\"\r\n\
        Content-Transfer-Encoding: base64\r\n\
        \r\n\
        UEsDBAoAAAAAAA==\r\n";
    let (_, public_id) = seed_inbound_document(&app, app.account_id, "DMARC report", document);

    let view = app
        .get(
            &format!("/v1/messages/{public_id}?sealed=false"),
            Some(&app.full_key),
        )
        .await;
    assert_eq!(view.status, StatusCode::OK, "{:?}", view.body);
    assert!(
        view.body.get("body_text").is_none() && view.body.get("body_html").is_none(),
        "attachment-only mail must not invent a body from the wire: {:?}",
        view.body
    );
    let attachments = view.body["attachments"]
        .as_array()
        .unwrap_or_else(|| panic!("attachments must be listed: {:?}", view.body));
    assert_eq!(attachments.len(), 1, "{:?}", view.body);
    assert_eq!(
        attachments[0]["filename"], "google.com!example.com!123.zip",
        "{:?}",
        view.body
    );
}

/// Rule 2: the gate is deliberately narrow. Multipart attachment-only mail
/// keeps the baseline verbatim body; the attachment stays listed.
#[tokio::test]
async fn multipart_attachment_only_message_keeps_the_verbatim_body() {
    let app = TestApp::new();
    let document = "Content-Type: multipart/mixed; boundary=\"m\"\r\n\
        \r\n\
        --m\r\n\
        Content-Type: application/zip; name=\"report.zip\"\r\n\
        Content-Disposition: attachment; filename=\"report.zip\"\r\n\
        Content-Transfer-Encoding: base64\r\n\
        \r\n\
        UEsDBAoAAAAAAA==\r\n\
        --m--\r\n";
    let (_, public_id) = seed_inbound_document(&app, app.account_id, "Multipart zip", document);

    let view = app
        .get(
            &format!("/v1/messages/{public_id}?sealed=false"),
            Some(&app.full_key),
        )
        .await;
    assert_eq!(view.status, StatusCode::OK, "{:?}", view.body);
    assert_eq!(
        view.body["body_text"], document,
        "multipart attachment-only mail must keep the verbatim body: {:?}",
        view.body
    );
    assert!(
        view.body.get("body_html").is_none(),
        "no html part exists: {:?}",
        view.body
    );
    let attachments = view.body["attachments"]
        .as_array()
        .unwrap_or_else(|| panic!("attachments must be listed: {:?}", view.body));
    assert!(
        attachments
            .iter()
            .any(|attachment| attachment["filename"] == "report.zip"),
        "the zip attachment must stay listed: {:?}",
        view.body
    );
}

/// Rule 4: a single-part attachment without Content-Disposition: attachment
/// is not listed as an attachment, so the HTTP view keeps the verbatim body.
#[tokio::test]
async fn single_part_attachment_without_disposition_keeps_the_verbatim_body() {
    let app = TestApp::new();
    let document = "Content-Type: application/zip; name=\"report.zip\"\r\n\
        Content-Transfer-Encoding: base64\r\n\
        \r\n\
        UEsDBAoAAAAAAA==\r\n";
    let (_, public_id) = seed_inbound_document(&app, app.account_id, "No disposition", document);

    let view = app
        .get(
            &format!("/v1/messages/{public_id}?sealed=false"),
            Some(&app.full_key),
        )
        .await;
    assert_eq!(view.status, StatusCode::OK, "{:?}", view.body);
    assert_eq!(
        view.body["body_text"], document,
        "a part without explicit attachment disposition must surface verbatim: {:?}",
        view.body
    );
    assert!(
        view.body.get("body_html").is_none(),
        "no html part exists: {:?}",
        view.body
    );
}

/// Rule 3: text/plain is a body type the reader shows even when the sender
/// marked it as an attachment.
#[tokio::test]
async fn single_part_text_attachment_still_reads_as_body() {
    let app = TestApp::new();
    let document = "Content-Type: text/plain; charset=utf-8\r\n\
        Content-Disposition: attachment; filename=\"notes.txt\"\r\n\
        \r\n\
        readable text\r\n";
    let (_, public_id) = seed_inbound_document(&app, app.account_id, "Text attachment", document);

    let view = app
        .get(
            &format!("/v1/messages/{public_id}?sealed=false"),
            Some(&app.full_key),
        )
        .await;
    assert_eq!(view.status, StatusCode::OK, "{:?}", view.body);
    assert_eq!(
        view.body["body_text"], "readable text",
        "text/plain must still read as the body: {:?}",
        view.body
    );
    assert!(
        view.body.get("body_html").is_none(),
        "no html part exists: {:?}",
        view.body
    );
}

/// R1-001: a readable text/* part the body walk does not render as
/// text/plain or text/html (here text/calendar) must not be dropped when the
/// message also carries an attachment. The HTTP view keeps the verbatim body.
#[tokio::test]
async fn calendar_part_with_attachment_keeps_the_verbatim_body() {
    let app = TestApp::new();
    let document = "Content-Type: multipart/mixed; boundary=\"m\"\r\n\
        \r\n\
        --m\r\n\
        Content-Type: text/calendar; charset=utf-8\r\n\
        \r\n\
        BEGIN:VCALENDAR\r\n\
        END:VCALENDAR\r\n\
        --m\r\n\
        Content-Type: application/zip; name=\"report.zip\"\r\n\
        Content-Disposition: attachment; filename=\"report.zip\"\r\n\
        Content-Transfer-Encoding: base64\r\n\
        \r\n\
        UEsDBAoAAAAAAA==\r\n\
        --m--\r\n";
    let (_, public_id) = seed_inbound_document(&app, app.account_id, "Calendar", document);

    let view = app
        .get(
            &format!("/v1/messages/{public_id}?sealed=false"),
            Some(&app.full_key),
        )
        .await;
    assert_eq!(view.status, StatusCode::OK, "{:?}", view.body);
    assert_eq!(
        view.body["body_text"], document,
        "calendar content must stay reachable verbatim: {:?}",
        view.body
    );
    assert!(
        view.body.get("body_html").is_none(),
        "no html part exists: {:?}",
        view.body
    );
    let attachments = view.body["attachments"]
        .as_array()
        .unwrap_or_else(|| panic!("attachments must be listed: {:?}", view.body));
    assert!(
        attachments
            .iter()
            .any(|attachment| attachment["filename"] == "report.zip"),
        "the zip attachment must stay listed: {:?}",
        view.body
    );
}

/// The #196 finding: an inline application/xhtml+xml part is a body the
/// reader does not claim as text/html and not an explicit attachment. The HTTP
/// view must keep the verbatim body and still list the zip attachment.
#[tokio::test]
async fn xhtml_part_with_attachment_keeps_the_verbatim_body() {
    let app = TestApp::new();
    let document = "Content-Type: multipart/mixed; boundary=\"m\"\r\n\
        \r\n\
        --m\r\n\
        Content-Type: application/xhtml+xml; charset=utf-8\r\n\
        \r\n\
        <html><body>report</body></html>\r\n\
        --m\r\n\
        Content-Type: application/zip; name=\"report.zip\"\r\n\
        Content-Disposition: attachment; filename=\"report.zip\"\r\n\
        Content-Transfer-Encoding: base64\r\n\
        \r\n\
        UEsDBAoAAAAAAA==\r\n\
        --m--\r\n";
    let (_, public_id) = seed_inbound_document(&app, app.account_id, "XHTML", document);

    let view = app
        .get(
            &format!("/v1/messages/{public_id}?sealed=false"),
            Some(&app.full_key),
        )
        .await;
    assert_eq!(view.status, StatusCode::OK, "{:?}", view.body);
    assert_eq!(
        view.body["body_text"], document,
        "xhtml content must stay reachable verbatim: {:?}",
        view.body
    );
    assert!(
        view.body.get("body_html").is_none(),
        "no html part exists: {:?}",
        view.body
    );
    let attachments = view.body["attachments"]
        .as_array()
        .unwrap_or_else(|| panic!("attachments must be listed: {:?}", view.body));
    assert!(
        attachments
            .iter()
            .any(|attachment| attachment["filename"] == "report.zip"),
        "the zip attachment must stay listed: {:?}",
        view.body
    );
}

/// Every content-bearing leaf is an explicit attachment: the csv is listed for
/// download, so the HTTP view omits both body fields.
#[tokio::test]
async fn explicit_csv_attachment_only_reads_with_an_empty_body_and_lists_the_attachment() {
    let app = TestApp::new();
    let document = "Content-Type: text/csv; name=\"report.csv\"\r\n\
        Content-Disposition: attachment; filename=\"report.csv\"\r\n\
        \r\n\
        name,value\r\n\
        a,1\r\n";
    let (_, public_id) = seed_inbound_document(&app, app.account_id, "CSV", document);

    let view = app
        .get(
            &format!("/v1/messages/{public_id}?sealed=false"),
            Some(&app.full_key),
        )
        .await;
    assert_eq!(view.status, StatusCode::OK, "{:?}", view.body);
    assert!(
        view.body.get("body_text").is_none() && view.body.get("body_html").is_none(),
        "an explicit attachment is not a body: {:?}",
        view.body
    );
    let attachments = view.body["attachments"]
        .as_array()
        .unwrap_or_else(|| panic!("attachments must be listed: {:?}", view.body));
    assert_eq!(attachments.len(), 1, "{:?}", view.body);
    assert_eq!(attachments[0]["filename"], "report.csv", "{:?}", view.body);
}

/// R1-001: a PGP/MIME message has no text/html part, but its armor is the
/// payload. The decrypted HTTP view must keep the verbatim fallback instead of
/// reporting an empty body.
#[tokio::test]
async fn pgp_mime_message_keeps_the_verbatim_body() {
    let app = TestApp::new();
    let document = "Content-Type: multipart/encrypted; boundary=\"pgp\"\r\n\
        \r\n\
        --pgp\r\n\
        Content-Type: application/pgp-encrypted\r\n\
        \r\n\
        Version: 1\r\n\
        --pgp\r\n\
        Content-Type: application/octet-stream\r\n\
        \r\n\
        -----BEGIN PGP MESSAGE-----\r\n\
        hQEMA\r\n\
        --pgp--\r\n";
    let (_, public_id) = seed_inbound_document(&app, app.account_id, "Encrypted", document);

    let view = app
        .get(
            &format!("/v1/messages/{public_id}?sealed=false"),
            Some(&app.full_key),
        )
        .await;
    assert_eq!(view.status, StatusCode::OK, "{:?}", view.body);
    assert_eq!(
        view.body["body_text"], document,
        "PGP/MIME armor must surface verbatim: {:?}",
        view.body
    );
    assert!(
        view.body.get("body_html").is_none(),
        "no html part exists: {:?}",
        view.body
    );
}

/// R4-001: a multipart without a boundary parameter is unreadable wire, not an
/// attachment-only message. The HTTP reader must keep the verbatim fallback.
#[tokio::test]
async fn malformed_multipart_message_keeps_the_verbatim_body() {
    let app = TestApp::new();
    let document = "Content-Type: multipart/mixed\r\n\
        \r\n\
        --x\r\n\
        Content-Type: text/plain\r\n\
        \r\n\
        body\r\n\
        --x--\r\n";
    let (_, public_id) = seed_inbound_document(&app, app.account_id, "Malformed", document);

    let view = app
        .get(
            &format!("/v1/messages/{public_id}?sealed=false"),
            Some(&app.full_key),
        )
        .await;
    assert_eq!(view.status, StatusCode::OK, "{:?}", view.body);
    assert_eq!(
        view.body["body_text"], document,
        "unreadable MIME must surface verbatim: {:?}",
        view.body
    );
    assert!(
        view.body.get("body_html").is_none(),
        "no html part exists: {:?}",
        view.body
    );
}

/// A helper that seeds a complete inbound message (message row + lifecycle
/// row with a wrapped content key) with an arbitrary RFC822 document — the
/// shape the inbound SMTP path produces.
fn seed_inbound_document(
    app: &TestApp,
    account_id: i64,
    subject: &str,
    document: &str,
) -> (i64, String) {
    let reserved = app.state.store.reserve_message_id().expect("reserve id");
    let aad = format!("account:{account_id}:message:{reserved}");
    let content_key = pigeon_crypto::generate_content_key();
    let wrapped_key = app
        .state
        .master_key
        .wrap_content_key(&content_key, aad.as_bytes())
        .expect("wrap key");
    let sealed = pigeon_crypto::seal_content(&content_key, document.as_bytes(), aad.as_bytes())
        .expect("seal body");
    app.state
        .store
        .insert_message(
            NewMessage {
                account_id,
                direction: Direction::In,
                from_addr: EmailAddress::parse("friend@example.org").expect("sender"),
                to_addrs: vec![EmailAddress::parse("owner@example.com").expect("recipient")],
                subject: subject.to_string(),
                sealed_body: sealed,
                idempotency_key: None,
                delivered_for: None,
            },
            reserved,
        )
        .expect("insert message");
    app.state
        .db
        .insert_email(&pigeon_api::db::NewEmail {
            account_id,
            message_id: reserved,
            public_id: pigeon_api::ids::derived(pigeon_api::ids::MSG, reserved),
            status: "received".to_string(),
            to_addrs: vec!["owner@example.com".to_string()],
            cc_addrs: Vec::new(),
            header_to_addrs: None,
            header_cc_addrs: None,
            tags: Vec::new(),
            sandbox: false,
            e2e: "tls_only".to_string(),
            wrapped_key,
        })
        .expect("lifecycle row");
    let public_id = pigeon_api::ids::derived(pigeon_api::ids::MSG, reserved);
    (reserved, public_id)
}

/// Typical backups: a single message downloads as its original RFC822
/// document, a folder downloads as an mbox archive, and both answers honor
/// ownership and the `full` scope the way decrypted bodies do.
#[tokio::test]
async fn export_endpoints_deliver_eml_and_mbox_backups() {
    let app = TestApp::new();

    // Inbound doc with an mbox-risky line: "From " at a line start must come
    // out escaped in the archive.
    let (_, inbox_id) = seed_inbound_document(
        &app,
        app.account_id,
        "backup me",
        "Received: from mx.test by mail.example.com\r\n\
         Subject: backup me\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         \r\n\
         From the top, this is stored mail.\r\n\
         From the bottom too.\r\n",
    );

    // A sent message exports through its `eml_` id (the id the Sent UI
    // holds).
    let email_id = app.send(&app.full_key, valid_send()).await;
    app.state
        .db
        .set_email_status(app.account_id, &email_id, "sent")
        .expect("mark sent");

    let eml = app
        .get(
            &format!("/v1/messages/{email_id}/export"),
            Some(&app.full_key),
        )
        .await;
    assert_eq!(eml.status, StatusCode::OK, "{:?}", eml.body);
    assert_eq!(
        eml.headers
            .get("content-type")
            .expect("content type")
            .to_str()
            .expect("value"),
        "message/rfc822"
    );
    let mime = String::from_utf8(eml.raw).expect("mime");
    assert!(
        mime.contains("Subject: Invoice #2041 paid"),
        "wire doc: {mime}"
    );

    let single = app
        .get(
            &format!("/v1/messages/{inbox_id}/export"),
            Some(&app.full_key),
        )
        .await;
    assert_eq!(single.status, StatusCode::OK, "{:?}", single.body);
    let doc = String::from_utf8(single.raw).expect("doc");
    assert!(doc.contains("From the top, this is stored mail."));

    let mbox = app
        .get("/v1/messages/export?folder=inbox", Some(&app.full_key))
        .await;
    assert_eq!(mbox.status, StatusCode::OK, "{:?}", mbox.body);
    let archive = String::from_utf8(mbox.raw).expect("archive");
    assert!(archive.starts_with("From "), "mbox From_ separator");
    assert!(archive.contains("Subject: backup me"));
    // mboxrd escaping: every line-initial "From " gains one ">".
    assert!(archive.contains(">From the top, this is stored mail."));
    assert!(archive.contains(">From the bottom too."));
    assert!(
        !archive.contains("\nFrom the top"),
        "unescaped From_ in body"
    );

    // Ownership: another account cannot export by id or list by folder.
    let (_, foreign_id) = seed_inbound_document(
        &app,
        app.account_id,
        "mine only",
        "Content-Type: text/plain\r\n\r\nforeign body\r\n",
    );
    let (_, other_key) = app.account_with_key("thief@example.com");
    let stolen = app
        .get(
            &format!("/v1/messages/{foreign_id}/export"),
            Some(&other_key),
        )
        .await;
    stolen.assert_problem(StatusCode::NOT_FOUND, "not-found");

    // Scope: decrypted-content exports require the `full` scope.
    let read_only = app.key_with(&[ApiKeyScope::Read], false);
    let refused = app
        .get("/v1/messages/export?folder=inbox", Some(&read_only))
        .await;
    refused.assert_problem(StatusCode::FORBIDDEN, "forbidden");
}

/// The doc-comment promise: rows the ingest crashed between its two inserts
/// (message row present, lifecycle row missing — no content key) are skipped,
/// never allowed to abort the whole folder backup; with a streamed body the
/// archive's own From_ structure is the record of what was archived.
#[tokio::test]
async fn export_folder_skips_orphan_rows_without_content_keys() {
    let app = TestApp::new();
    let (_, good_id) = seed_inbound_document(
        &app,
        app.account_id,
        "good row",
        "Content-Type: text/plain\r\nSubject: good row\r\n\r\nreadable body\r\n",
    );
    // An orphan: message row WITHOUT its lifecycle row (no wrapped key).
    let orphan_reserved = app.state.store.reserve_message_id().expect("reserve id");
    let orphan_aad = format!("account:{}:message:{}", app.account_id, orphan_reserved);
    let orphan_sealed = pigeon_crypto::seal_content(
        &pigeon_crypto::generate_content_key(),
        b"Content-Type: text/plain\r\n\r\nunreachable body\r\n",
        orphan_aad.as_bytes(),
    )
    .expect("seal body");
    app.state
        .store
        .insert_message(
            NewMessage {
                account_id: app.account_id,
                direction: Direction::In,
                from_addr: EmailAddress::parse("ghost@example.org").expect("sender"),
                to_addrs: vec![EmailAddress::parse("owner@example.com").expect("recipient")],
                subject: "orphan".to_string(),
                sealed_body: orphan_sealed,
                idempotency_key: None,
                delivered_for: None,
            },
            orphan_reserved,
        )
        .expect("insert orphan");

    let mbox = app
        .get("/v1/messages/export?folder=inbox", Some(&app.full_key))
        .await;
    assert_eq!(mbox.status, StatusCode::OK, "{:?}", mbox.body);
    // The orphan never reaches the archive (it had no readable body); the
    // healthy row appears exactly once — the streamed body carries no count
    // header, so the archive itself is the record.
    assert_eq!(
        String::from_utf8_lossy(&mbox.raw)
            .lines()
            .filter(|line| line.starts_with("From "))
            .count(),
        1,
        "only the readable row is archived"
    );
    let archive = String::from_utf8(mbox.raw).expect("archive");
    assert!(archive.contains("Subject: good row"), "{archive}");
    assert!(!archive.contains("unreachable body"), "{archive}");

    // The healthy message still exports by id.
    let single = app
        .get(
            &format!("/v1/messages/{good_id}/export"),
            Some(&app.full_key),
        )
        .await;
    assert_eq!(single.status, StatusCode::OK);
}

/// mboxrd escaping covers quoted depth: every line starting with any number
/// of `>` followed by `From ` gains one `>`, so a conformant reader's import
/// (which strips one `>` from such lines) round-trips the content.
#[tokio::test]
async fn export_folder_escapes_quoted_from_lines_too() {
    let app = TestApp::new();
    seed_inbound_document(
        &app,
        app.account_id,
        "quoted from lines",
        "Content-Type: text/plain\r\nSubject: quoted from lines\r\n\r\n\
         >From the quoted reply.\r\n\
         >>From the nested one.\r\n",
    );

    let mbox = app
        .get("/v1/messages/export?folder=inbox", Some(&app.full_key))
        .await;
    assert_eq!(mbox.status, StatusCode::OK, "{:?}", mbox.body);
    let archive = String::from_utf8(mbox.raw).expect("archive");
    assert!(archive.contains(">>From the quoted reply."), "{archive}");
    assert!(archive.contains(">>>From the nested one."), "{archive}");
    // No unescaped quoted From_ survives: the original one-`>` form must not
    // appear at a line start (its escaped form is two `>`).
    assert!(!archive.contains("\n>From the quoted reply."), "{archive}");
    assert!(archive.contains(">>From the quoted reply."), "{archive}");
}

/// Byte fidelity: a non-UTF-8 stored document (latin-1 8-bit bytes) must
/// round-trip through the folder mbox byte-identically — no U+FFFD
/// substitution anywhere in the archive bytes (PR #7 r1 finding 7).
#[tokio::test]
async fn export_folder_archive_is_byte_faithful_for_non_utf8_mail() {
    let app = TestApp::new();
    // Latin-1 body: "español año" encoded in iso-8859-1 (0xF1 = ñ, 0xB0 = °).
    let latin1 = b"Subject: latin-1 body\r\n\
         Content-Type: text/plain; charset=iso-8859-1\r\n\
         Content-Transfer-Encoding: 8bit\r\n\
         \r\n\
         espa\xF1ol a\xB0, c\xE1lido\r\n";
    let reserved = app.state.store.reserve_message_id().expect("reserve id");
    let aad = format!("account:{}:message:{}", app.account_id, reserved);
    let content_key = pigeon_crypto::generate_content_key();
    let wrapped_key = app
        .state
        .master_key
        .wrap_content_key(&content_key, aad.as_bytes())
        .expect("wrap key");
    let sealed =
        pigeon_crypto::seal_content(&content_key, latin1, aad.as_bytes()).expect("seal body");
    app.state
        .store
        .insert_message(
            NewMessage {
                account_id: app.account_id,
                direction: Direction::In,
                from_addr: EmailAddress::parse("friend@example.org").expect("sender"),
                to_addrs: vec![EmailAddress::parse("owner@example.com").expect("recipient")],
                subject: "latin-1 body".to_string(),
                sealed_body: sealed,
                idempotency_key: None,
                delivered_for: None,
            },
            reserved,
        )
        .expect("insert message");
    app.state
        .db
        .insert_email(&pigeon_api::db::NewEmail {
            account_id: app.account_id,
            message_id: reserved,
            public_id: pigeon_api::ids::derived(pigeon_api::ids::MSG, reserved),
            status: "received".to_string(),
            to_addrs: vec!["owner@example.com".to_string()],
            cc_addrs: Vec::new(),
            header_to_addrs: None,
            header_cc_addrs: None,
            tags: Vec::new(),
            sandbox: false,
            e2e: "tls_only".to_string(),
            wrapped_key,
        })
        .expect("lifecycle row");

    let mbox = app
        .get("/v1/messages/export?folder=inbox", Some(&app.full_key))
        .await;
    assert_eq!(mbox.status, StatusCode::OK, "{:?}", mbox.body);
    let archive = &mbox.raw;
    // The exact 8-bit sequence survives byte-for-byte.
    let needle: &[u8] = b"espa\xF1ol a\xB0, c\xE1lido";
    assert!(
        archive.windows(needle.len()).any(|window| window == needle),
        "8-bit bytes must survive: {:?}",
        String::from_utf8_lossy(archive)
    );
    // And no replacement character ever appears.
    assert!(!archive.windows(3).any(|w| w == b"\xEF\xBF\xBD"));
}

/// Paging termination without truncation: a folder bigger than one page
/// (100) exports every row — the loop keeps walking until the empty page
/// (PR #7 r1 finding 10).
#[tokio::test]
async fn export_folder_walks_past_the_first_page() {
    let app = TestApp::new();
    for index in 0..120 {
        seed_inbound_document(
            &app,
            app.account_id,
            &format!("page walk {index}"),
            "Content-Type: text/plain\r\nSubject: page walk\r\n\r\nbody\r\n",
        );
    }
    // Every row written in the same second, so the export's cursor has to break
    // the tie on the row id: a `created_at`-only cursor would stop after the first
    // page and silently truncate the archive (issue #12).
    {
        let conn = raw_connection(&app.path);
        conn.execute(
            "UPDATE messages SET created_at = '2026-11-30 10:00:00' WHERE account_id = ?1",
            [app.account_id],
        )
        .expect("one timestamp for every row");
    }
    let mbox = app
        .get("/v1/messages/export?folder=inbox", Some(&app.full_key))
        .await;
    assert_eq!(mbox.status, StatusCode::OK, "{:?}", mbox.body);
    let from_lines = String::from_utf8_lossy(&mbox.raw)
        .lines()
        .filter(|line| line.starts_with("From "))
        .count();
    assert_eq!(from_lines, 120, "every row archived exactly once");
}

/// Gitea #128: folder exports are bounded per account. Two may stream at once;
/// a third and a fourth answer `429` instead of spawning two more producer
/// threads that contend the single SQLite connection. A finished stream frees
/// its slot for the next export.
#[tokio::test]
async fn concurrent_folder_exports_are_capped_per_account() {
    let app = TestApp::new();
    seed_inbound_document(
        &app,
        app.account_id,
        "capped export",
        "Subject: capped export\r\nContent-Type: text/plain\r\n\r\nbody\r\n",
    );

    let export = || {
        app.router.clone().oneshot(build(
            Method::GET,
            "/v1/messages/export?folder=inbox",
            Some(&app.full_key),
            None,
            &[],
        ))
    };
    // The handler answers as soon as the stream starts; holding the body
    // without reading it is the slow reader that keeps a slot occupied.
    let first = export().await.expect("first export");
    let second = export().await.expect("second export");
    assert_eq!(first.status(), StatusCode::OK);
    assert_eq!(second.status(), StatusCode::OK);

    let third = app
        .get("/v1/messages/export?folder=inbox", Some(&app.full_key))
        .await;
    third.assert_problem(StatusCode::TOO_MANY_REQUESTS, "rate-limited");
    let fourth = app
        .get("/v1/messages/export?folder=inbox", Some(&app.full_key))
        .await;
    fourth.assert_problem(StatusCode::TOO_MANY_REQUESTS, "rate-limited");

    // Draining one stream releases exactly one slot: the next export gets 200.
    let archive = to_bytes(first.into_body(), 8 * 1024 * 1024)
        .await
        .expect("read first archive");
    assert!(!archive.is_empty(), "the export still carries the message");

    let next = app
        .get("/v1/messages/export?folder=inbox", Some(&app.full_key))
        .await;
    assert_eq!(next.status, StatusCode::OK, "{:?}", next.body);
}

/// The sidebar badges are the server's to answer: every folder reports its size
/// *and* how much of it is still unread, so a client showing "Sent" cannot make
/// the inbox badge claim the sent page's size.
#[tokio::test]
async fn folder_counts_report_per_folder_unread() {
    let app = TestApp::new();

    // An empty mailbox answers zeros, unread halves included: an absent field
    // would push the webmail back onto a client-side guess.
    let empty = app
        .get("/v1/messages?folder=inbox", Some(&app.full_key))
        .await;
    assert_eq!(empty.status, StatusCode::OK, "{:?}", empty.body);
    let counts = empty.body["counts"].as_object().expect("counts object");
    for key in [
        "inbox",
        "sent",
        "spam",
        "trash",
        "unread_inbox",
        "unread_spam",
        "unread_trash",
    ] {
        assert_eq!(
            counts.get(key),
            Some(&json!(0)),
            "{key} on an empty mailbox: {:?}",
            empty.body
        );
    }
    assert!(
        !counts.contains_key("unread_sent"),
        "outbound mail is never unread, so sent reports no unread field: {:?}",
        empty.body
    );

    // Mixed read/unread rows in three folders. Each folder's mix is asymmetric
    // (more unread than read, or the other way round) so a filter that counted
    // the wrong half could not land on the same number by accident.
    let mut inbox_unread = Vec::new();
    for subject in ["inbox unread a", "inbox unread b"] {
        inbox_unread.push(seed_stored_message(
            &app.state,
            app.account_id,
            MessageFolder::Inbox,
            subject,
        ));
    }
    let inbox_read = seed_stored_message(
        &app.state,
        app.account_id,
        MessageFolder::Inbox,
        "inbox read",
    );
    app.state
        .store
        .set_message_read(inbox_read, true)
        .expect("mark inbox row read");

    for _ in 0..3 {
        seed_stored_message(
            &app.state,
            app.account_id,
            MessageFolder::Trash,
            "trash unread",
        );
    }
    let trash_read = seed_stored_message(
        &app.state,
        app.account_id,
        MessageFolder::Trash,
        "trash read",
    );
    app.state
        .store
        .set_message_read(trash_read, true)
        .expect("mark trash row read");

    for _ in 0..2 {
        seed_stored_message(
            &app.state,
            app.account_id,
            MessageFolder::Spam,
            "spam unread",
        );
    }

    // An unread row that ended up in `sent`: a move (spam, here) keeps `read_at`
    // NULL, so the row is genuinely unread and yet must not be reported as
    // anybody's unread mail — outbound copies are never unread.
    let outbound = seed_stored_message(
        &app.state,
        app.account_id,
        MessageFolder::Inbox,
        "outbound unread",
    );
    app.state
        .store
        .set_message_folder(outbound, MessageFolder::Sent)
        .expect("move to sent");

    let page = app
        .get("/v1/messages?folder=inbox", Some(&app.full_key))
        .await;
    assert_eq!(page.status, StatusCode::OK, "{:?}", page.body);
    assert_eq!(
        page.body["counts"],
        json!({
            "inbox": 3,
            "sent": 1,
            "spam": 2,
            "trash": 4,
            "unread_inbox": 2,
            "unread_spam": 2,
            "unread_trash": 3,
        }),
        "per-folder totals and unread: {:?}",
        page.body
    );

    // The counts ride along with every folder's page: the badge is the account's
    // unread mail, never the size of the page the client happens to be showing.
    let sent_page = app
        .get("/v1/messages?folder=sent", Some(&app.full_key))
        .await;
    assert_eq!(sent_page.status, StatusCode::OK, "{:?}", sent_page.body);
    assert_eq!(
        sent_page.body["items"][0]["read"], false,
        "the sent copy really is unread: {:?}",
        sent_page.body
    );
    assert_eq!(
        sent_page.body["counts"]["unread_inbox"], 2,
        "the inbox badge does not follow the active folder: {:?}",
        sent_page.body
    );

    // Reading one inbox row moves only the unread half, and every other folder's
    // unread count is untouched.
    let patched = app
        .patch(
            &format!("/v1/messages/{}", ids::derived(ids::MSG, inbox_unread[0])),
            Some(&app.full_key),
            json!({ "read": true }),
        )
        .await;
    assert_eq!(patched.status, StatusCode::OK, "{:?}", patched.body);
    let after = app
        .get("/v1/messages?folder=inbox", Some(&app.full_key))
        .await;
    assert_eq!(after.body["counts"]["inbox"], 3, "{:?}", after.body);
    assert_eq!(after.body["counts"]["unread_inbox"], 1, "{:?}", after.body);
    assert_eq!(
        after.body["counts"]["unread_trash"], 3,
        "another folder's unread is untouched: {:?}",
        after.body
    );
}

#[tokio::test]
async fn mailbox_folders_read_state_and_trash_purge() {
    let app = TestApp::new();
    let read_key = app.key_with(&[ApiKeyScope::Read], false);

    // Accept a message through the send surface; the row is outbound, so the
    // insert files it in `sent` — not in the inbox it used to land in.
    let email_id = app.send(&app.full_key, valid_send()).await;

    let inbox = app
        .get("/v1/messages?folder=inbox", Some(&app.full_key))
        .await;
    assert_eq!(inbox.status, StatusCode::OK, "{:?}", inbox.body);
    assert!(
        inbox.body["items"].as_array().expect("items").is_empty(),
        "a sent copy must not show up in the inbox: {:?}",
        inbox.body
    );
    assert_eq!(inbox.body["counts"]["inbox"], 0);

    let sent = app
        .get("/v1/messages?folder=sent", Some(&app.full_key))
        .await;
    assert_eq!(sent.status, StatusCode::OK, "{:?}", sent.body);
    let items = sent.body["items"].as_array().expect("items");
    assert_eq!(items.len(), 1, "{:?}", sent.body);
    let message_id = items[0]["id"].as_str().expect("id").to_string();
    assert!(
        message_id.starts_with("msg_"),
        "the mailbox surface speaks msg_ ids, got {message_id}"
    );
    assert_eq!(items[0]["from_addr"], "owner@example.com");
    assert_eq!(items[0]["folder"], "sent");
    assert_eq!(items[0]["read"], false, "a new message is unread");
    assert_eq!(sent.body["page"]["total"], 1);
    assert_eq!(sent.body["counts"]["sent"], 1, "{:?}", sent.body);
    assert_eq!(sent.body["counts"]["inbox"], 0);
    assert_eq!(sent.body["counts"]["spam"], 0);
    assert_eq!(sent.body["counts"]["trash"], 0);

    // No `folder` at all means inbox, which this message is not part of.
    let defaulted = app.get("/v1/messages", Some(&app.full_key)).await;
    assert_eq!(defaulted.status, StatusCode::OK);
    assert!(
        defaulted.body["items"]
            .as_array()
            .expect("items")
            .is_empty(),
        "the default listing is the inbox: {:?}",
        defaulted.body
    );
    assert_eq!(defaulted.body["counts"]["sent"], 1);

    // Moving and deleting is a write: a read-only key is refused.
    let refused = app
        .patch(
            &format!("/v1/messages/{message_id}"),
            Some(&read_key),
            json!({ "read": true }),
        )
        .await;
    refused.assert_problem(StatusCode::FORBIDDEN, "forbidden");

    // Read state round-trips through the API and back into the listing.
    let patched = app
        .patch(
            &format!("/v1/messages/{message_id}"),
            Some(&app.full_key),
            json!({ "read": true }),
        )
        .await;
    assert_eq!(patched.status, StatusCode::OK, "{:?}", patched.body);
    assert_eq!(patched.body["id"], message_id.as_str());
    assert_eq!(patched.body["read"], true);
    assert_eq!(patched.body["folder"], "sent");
    let sent = app
        .get("/v1/messages?folder=sent", Some(&app.full_key))
        .await;
    assert_eq!(sent.body["items"][0]["read"], true);

    // Move to spam: the sent folder empties, the spam folder lists it, counts
    // follow.
    let moved = app
        .patch(
            &format!("/v1/messages/{message_id}"),
            Some(&app.full_key),
            json!({ "folder": "spam" }),
        )
        .await;
    assert_eq!(moved.status, StatusCode::OK, "{:?}", moved.body);
    assert_eq!(moved.body["folder"], "spam");
    assert_eq!(moved.body["read"], true, "a move must not clear read state");
    let spam = app
        .get("/v1/messages?folder=spam", Some(&app.full_key))
        .await;
    assert_eq!(spam.status, StatusCode::OK);
    assert_eq!(spam.body["items"][0]["id"], message_id.as_str());
    assert_eq!(spam.body["counts"]["spam"], 1);
    assert_eq!(spam.body["counts"]["sent"], 0, "{:?}", spam.body);
    let sent = app
        .get("/v1/messages?folder=sent", Some(&app.full_key))
        .await;
    assert_eq!(sent.body["items"].as_array().expect("items").len(), 0);

    // Bad folder values and empty patches are validation problems, unknown ids
    // are 404s — never a silent no-op.
    for body in [json!({ "folder": "archive" }), json!({})] {
        let invalid = app
            .patch(
                &format!("/v1/messages/{message_id}"),
                Some(&app.full_key),
                body,
            )
            .await;
        invalid.assert_problem(StatusCode::UNPROCESSABLE_ENTITY, "validation");
    }
    let unknown = app
        .patch(
            "/v1/messages/msg_00ffffff",
            Some(&app.full_key),
            json!({ "read": true }),
        )
        .await;
    unknown.assert_problem(StatusCode::NOT_FOUND, "not-found");

    // Delete is permanent: the row, its public id and its listing all go.
    let deleted = app
        .delete(&format!("/v1/messages/{message_id}"), Some(&app.full_key))
        .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{:?}", deleted.body);
    assert!(
        deleted.body.is_null(),
        "204 carries no body: {:?}",
        deleted.body
    );
    let gone = app
        .get(&format!("/v1/messages/{message_id}"), Some(&app.full_key))
        .await;
    gone.assert_problem(StatusCode::NOT_FOUND, "not-found");
    let spam = app
        .get("/v1/messages?folder=spam", Some(&app.full_key))
        .await;
    assert_eq!(spam.body["counts"]["spam"], 0);
    assert!(spam.body["items"].as_array().expect("items").is_empty());
    // The lifecycle row went with it: the send-side id no longer resolves.
    assert!(app
        .state
        .db
        .email_by_public_id(app.account_id, &email_id)
        .expect("lookup")
        .is_none());
    let twice = app
        .delete(&format!("/v1/messages/{message_id}"), Some(&app.full_key))
        .await;
    twice.assert_problem(StatusCode::NOT_FOUND, "not-found");

    // Empty-trash purges exactly the caller's trash and reports how many rows
    // it removed; other folders survive.
    let first = app.send(&app.full_key, valid_send()).await;
    let second = app.send(&app.full_key, valid_send()).await;
    assert_ne!(first, second);
    let trashed = app
        .get("/v1/messages?folder=sent", Some(&app.full_key))
        .await;
    let trashed_ids: Vec<String> = trashed.body["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|item| item["id"].as_str().expect("id").to_string())
        .collect();
    assert_eq!(trashed_ids.len(), 2, "{:?}", trashed.body);
    for id in &trashed_ids {
        let moved = app
            .patch(
                &format!("/v1/messages/{id}"),
                Some(&app.full_key),
                json!({ "folder": "trash" }),
            )
            .await;
        assert_eq!(moved.status, StatusCode::OK, "{:?}", moved.body);
    }
    let trash = app
        .get("/v1/messages?folder=trash", Some(&app.full_key))
        .await;
    assert_eq!(trash.body["items"].as_array().expect("items").len(), 2);
    assert_eq!(trash.body["counts"]["trash"], 2);

    let emptied = app
        .post("/v1/messages/empty-trash", Some(&app.full_key), json!({}))
        .await;
    assert_eq!(emptied.status, StatusCode::OK, "{:?}", emptied.body);
    assert_eq!(emptied.body["deleted"], 2, "{:?}", emptied.body);
    let trash = app
        .get("/v1/messages?folder=trash", Some(&app.full_key))
        .await;
    assert!(trash.body["items"].as_array().expect("items").is_empty());
    assert_eq!(trash.body["counts"]["trash"], 0);

    // Emptying an already-empty trash is a zero, not an error.
    let emptied_again = app
        .post("/v1/messages/empty-trash", Some(&app.full_key), json!({}))
        .await;
    assert_eq!(emptied_again.status, StatusCode::OK);
    assert_eq!(emptied_again.body["deleted"], 0);

    // Empty-trash needs the write scope too.
    let refused = app
        .post("/v1/messages/empty-trash", Some(&read_key), json!({}))
        .await;
    refused.assert_problem(StatusCode::FORBIDDEN, "forbidden");
}

#[tokio::test]
async fn a_sent_email_is_filed_in_the_sent_folder_not_the_inbox() {
    let app = TestApp::new();
    let email_id = app.send(&app.full_key, valid_send()).await;

    let sent = app
        .get("/v1/messages?folder=sent", Some(&app.full_key))
        .await;
    assert_eq!(sent.status, StatusCode::OK, "{:?}", sent.body);
    let items = sent.body["items"].as_array().expect("items");
    assert_eq!(items.len(), 1, "the sent copy is listed: {:?}", sent.body);
    assert!(
        items[0]["id"].as_str().expect("id").starts_with("msg_"),
        "the mailbox surface speaks msg_ ids: {:?}",
        items[0]
    );
    assert_eq!(items[0]["folder"], "sent");
    assert_eq!(items[0]["subject"], "Invoice #2041 paid");
    assert_eq!(sent.body["counts"]["sent"], 1, "{:?}", sent.body);

    // The same message must not be in the inbox, not even as a duplicate copy.
    let inbox = app
        .get("/v1/messages?folder=inbox", Some(&app.full_key))
        .await;
    assert_eq!(inbox.status, StatusCode::OK, "{:?}", inbox.body);
    assert!(
        inbox.body["items"].as_array().expect("items").is_empty(),
        "outbound mail must not be stored as inbox mail: {:?}",
        inbox.body
    );
    assert_eq!(inbox.body["counts"]["inbox"], 0);
    assert_eq!(inbox.body["counts"]["sent"], 1, "{:?}", inbox.body);

    // The move into `sent` is a folder change only: the send-side lifecycle row
    // still resolves, so the copy is the same email the caller queued.
    assert!(app
        .state
        .db
        .email_by_public_id(app.account_id, &email_id)
        .expect("lookup")
        .is_some());
}

#[tokio::test]
async fn health_probes_answer_without_authentication() {
    let app = TestApp::new();
    assert_eq!(app.get("/healthz", None).await.status, StatusCode::OK);

    // GET /v1/instance — public branding, no auth (issues #132 and #136).
    // The default test app has no branding configured → null.
    let response = app.get("/v1/instance", None).await;
    assert_eq!(response.status, StatusCode::OK);
    assert!(response.body["display_name"].is_null());

    // Per-hostname branding: the handler resolves the name from the Host
    // header via ApiConfig::display_name_for_host (unit tests below), so the
    // route test only pins the wire shape. The resolution matrix lives in
    // the state unit tests where the config is easy to construct.
    assert_eq!(app.get("/readyz", None).await.status, StatusCode::OK);
}

// ------------------------------------------------------- trash retention

/// Seed one stored message for `account_id` straight through the store (reserve
/// the id, seal with it as AAD, insert) and move it to `folder`.
///
/// The send path cannot produce a message that has been sitting in the trash for
/// weeks, so the retention tests build the row they need instead of waiting.
fn seed_stored_message(
    state: &AppState,
    account_id: i64,
    folder: MessageFolder,
    subject: &str,
) -> i64 {
    let reserved = state.store.reserve_message_id().expect("reserve id");
    let aad = format!("account:{account_id}:message:{reserved}");
    let sealed = pigeon_crypto::seal_content(
        &TEST_MASTER_KEY,
        b"Subject: seeded\r\n\r\nbody",
        aad.as_bytes(),
    )
    .expect("seal body");
    state
        .store
        .insert_message(
            NewMessage {
                account_id,
                direction: Direction::In,
                from_addr: EmailAddress::parse("sender@example.net").expect("sender"),
                to_addrs: vec![EmailAddress::parse("owner@example.com").expect("recipient")],
                subject: subject.to_string(),
                sealed_body: sealed,
                idempotency_key: None,
                delivered_for: None,
            },
            reserved,
        )
        .expect("insert message");
    state
        .store
        .set_message_folder(reserved, folder)
        .expect("move message");
    reserved
}

/// Seed an outbound message in the sent folder with a multipart-style body,
/// mirroring what `pigeon-smtp` stores for mail the queue handed to the wire.
fn seed_stored_outbound(state: &AppState, account_id: i64, subject: &str, body: &[u8]) -> i64 {
    let reserved = state.store.reserve_message_id().expect("reserve id");
    let aad = format!("account:{account_id}:message:{reserved}");
    // Same key split as the real ingest: a fresh content key seals the body,
    // the master key wraps it into the lifecycle row.
    let content_key = pigeon_crypto::generate_content_key();
    let wrapped_key = state
        .master_key
        .wrap_content_key(&content_key, aad.as_bytes())
        .expect("wrap key");
    let sealed =
        pigeon_crypto::seal_content(&content_key, body, aad.as_bytes()).expect("seal body");
    state
        .store
        .insert_message(
            NewMessage {
                account_id,
                direction: Direction::Out,
                from_addr: EmailAddress::parse("owner@example.com").expect("sender"),
                to_addrs: vec![EmailAddress::parse("friend@example.net").expect("recipient")],
                subject: subject.to_string(),
                sealed_body: sealed,
                idempotency_key: None,
                delivered_for: None,
            },
            reserved,
        )
        .expect("insert message");
    state
        .store
        .set_message_folder(reserved, MessageFolder::Sent)
        .expect("move message");
    state
        .db
        .insert_email(&pigeon_api::db::NewEmail {
            account_id,
            message_id: reserved,
            public_id: format!("eml_seed{reserved:06}"),
            status: "sent".to_string(),
            to_addrs: vec!["friend@example.net".to_string()],
            cc_addrs: Vec::new(),
            header_to_addrs: None,
            header_cc_addrs: None,

            tags: Vec::new(),
            sandbox: false,
            e2e: "sealed".to_string(),
            wrapped_key,
        })
        .expect("insert email lifecycle row");
    reserved
}

/// Rewrite `messages.trashed_at` to `now + offset` (`'-40 days'`) on the file the
/// API is using. The store only writes `datetime('now')`, so this is the only way
/// to reach the expired state the purge is supposed to act on.
fn craft_trashed_at(path: &Path, message_id: i64, offset: &str) {
    let conn = raw_connection(path);
    conn.execute(
        "UPDATE messages SET trashed_at = datetime('now', ?2) WHERE id = ?1",
        rusqlite::params![message_id, offset],
    )
    .expect("craft trashed_at");
}

fn stored_trashed_at(path: &Path, message_id: i64) -> Option<String> {
    let conn = raw_connection(path);
    conn.query_row(
        "SELECT trashed_at FROM messages WHERE id = ?1",
        [message_id],
        |row| row.get(0),
    )
    .expect("read trashed_at")
}

/// A second connection to the test database, with the same busy timeout the
/// store uses.
///
/// Without the timeout a statement that races the API's own writer fails
/// immediately with `SQLITE_BUSY` instead of waiting, which would make the
/// retention tests flaky rather than wrong.
fn raw_connection(path: &Path) -> rusqlite::Connection {
    let conn = rusqlite::Connection::open(path).expect("open raw connection");
    conn.busy_timeout(std::time::Duration::from_secs(5))
        .expect("set busy timeout");
    conn
}

#[tokio::test]
async fn account_settings_read_and_update_the_trash_retention() {
    let app = TestApp::new();

    // The documented default: an account that never opened settings still has a
    // bounded trash.
    let current = app.get("/v1/account/settings", Some(&app.full_key)).await;
    assert_eq!(current.status, StatusCode::OK, "{:?}", current.body);
    assert_eq!(current.body["trash_retention_days"], 30);

    // A read key may see the policy; only a write credential may change it.
    let read_key = app.key_with(&[ApiKeyScope::Read], false);
    let seen = app.get("/v1/account/settings", Some(&read_key)).await;
    assert_eq!(seen.status, StatusCode::OK, "{:?}", seen.body);
    assert_eq!(seen.body["trash_retention_days"], 30);
    let refused = app
        .patch(
            "/v1/account/settings",
            Some(&read_key),
            json!({ "trash_retention_days": 7 }),
        )
        .await;
    refused.assert_problem(StatusCode::FORBIDDEN, "forbidden");

    // A valid patch answers with the updated settings and persists them.
    for days in [0_i64, 1, 90, 365] {
        let patched = app
            .patch(
                "/v1/account/settings",
                Some(&app.full_key),
                json!({ "trash_retention_days": days }),
            )
            .await;
        assert_eq!(patched.status, StatusCode::OK, "{:?}", patched.body);
        assert_eq!(patched.body["trash_retention_days"], days);
        let reread = app.get("/v1/account/settings", Some(&app.full_key)).await;
        assert_eq!(reread.body["trash_retention_days"], days);
        assert_eq!(
            app.state
                .store
                .get_trash_retention(app.account_id)
                .expect("store read"),
            days,
            "the API writes through to the store, not to a copy"
        );
    }

    // Out of range is a validation problem, and the stored value is untouched:
    // a rejected patch must not be a partial write.
    for (body, expected) in [
        (json!({ "trash_retention_days": 366 }), 366),
        (json!({ "trash_retention_days": 400 }), 400),
        (json!({ "trash_retention_days": -1 }), -1),
    ] {
        let invalid = app
            .patch("/v1/account/settings", Some(&app.full_key), body)
            .await;
        invalid.assert_problem(StatusCode::UNPROCESSABLE_ENTITY, "validation");
        assert_eq!(invalid.body["errors"][0]["field"], "trash_retention_days");
        assert!(
            invalid.body["errors"][0]["message"]
                .as_str()
                .is_some_and(|message| message.contains(&expected.to_string())),
            "the message names the offending value: {:?}",
            invalid.body
        );
        assert_eq!(
            app.state
                .store
                .get_trash_retention(app.account_id)
                .expect("store read"),
            365,
            "an invalid patch leaves the old policy in place"
        );
    }

    // An empty body and an unknown member are validation problems too.
    let empty = app
        .patch("/v1/account/settings", Some(&app.full_key), json!({}))
        .await;
    empty.assert_problem(StatusCode::UNPROCESSABLE_ENTITY, "validation");
    let unknown = app
        .patch(
            "/v1/account/settings",
            Some(&app.full_key),
            json!({ "trash_retention_days": 7, "trash_days": 7 }),
        )
        .await;
    unknown.assert_problem(StatusCode::UNPROCESSABLE_ENTITY, "validation");
}

#[tokio::test]
async fn purge_trash_deletes_only_the_callers_expired_trash() {
    let app = TestApp::new();
    // A second mailbox with its own policy and its own expired trash.
    let other_account = app
        .state
        .store
        .create_account(&EmailAddress::parse("other@example.com").expect("address"))
        .expect("second account");

    // Expired, fresh, and old-but-not-in-the-trash rows of the caller.
    let expired = seed_stored_message(&app.state, app.account_id, MessageFolder::Trash, "expired");
    craft_trashed_at(&app.path, expired, "-40 days");
    let fresh = seed_stored_message(&app.state, app.account_id, MessageFolder::Trash, "fresh");
    craft_trashed_at(&app.path, fresh, "-1 days");
    let inbox = seed_stored_message(&app.state, app.account_id, MessageFolder::Inbox, "inbox");
    craft_trashed_at(&app.path, inbox, "-400 days");
    let sent = seed_stored_message(&app.state, app.account_id, MessageFolder::Sent, "sent");
    craft_trashed_at(&app.path, sent, "-400 days");
    let spam = seed_stored_message(&app.state, app.account_id, MessageFolder::Spam, "spam");
    craft_trashed_at(&app.path, spam, "-400 days");

    // The other mailbox's expired trash is untouched by this caller's purge.
    let foreign = seed_stored_message(&app.state, other_account, MessageFolder::Trash, "foreign");
    craft_trashed_at(&app.path, foreign, "-400 days");
    let foreign_stamp = stored_trashed_at(&app.path, foreign).expect("foreign stamp");

    let purged = app
        .post("/v1/messages/purge-trash", Some(&app.full_key), json!({}))
        .await;
    assert_eq!(purged.status, StatusCode::OK, "{:?}", purged.body);
    assert_eq!(purged.body["deleted"], 1, "{:?}", purged.body);
    assert_eq!(purged.body["trash_remaining"], 1, "{:?}", purged.body);

    let trash = app
        .get("/v1/messages?folder=trash", Some(&app.full_key))
        .await;
    let remaining: Vec<&str> = trash.body["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|item| item["subject"].as_str().expect("subject"))
        .collect();
    assert_eq!(remaining, vec!["fresh"], "the fresh trash stays");
    assert_eq!(trash.body["counts"]["trash"], 1);

    // Every other folder survives, however old its stamp is.
    for folder in ["inbox", "sent", "spam"] {
        let listing = app
            .get(
                &format!("/v1/messages?folder={folder}"),
                Some(&app.full_key),
            )
            .await;
        assert_eq!(
            listing.body["items"].as_array().expect("items").len(),
            1,
            "{folder} must survive the purge: {:?}",
            listing.body
        );
    }
    assert_eq!(
        app.state.store.count_trash(other_account).expect("count"),
        1,
        "another account's trash is its own policy's business"
    );
    assert_eq!(
        stored_trashed_at(&app.path, foreign).as_deref(),
        Some(foreign_stamp.as_str()),
        "the foreign row keeps the stamp it had"
    );

    // The purge follows the account's own policy: `0` keeps everything.
    let set = app
        .patch(
            "/v1/account/settings",
            Some(&app.full_key),
            json!({ "trash_retention_days": 0 }),
        )
        .await;
    assert_eq!(set.status, StatusCode::OK, "{:?}", set.body);
    let kept = app
        .post("/v1/messages/purge-trash", Some(&app.full_key), json!({}))
        .await;
    assert_eq!(kept.status, StatusCode::OK, "{:?}", kept.body);
    assert_eq!(
        kept.body["deleted"], 0,
        "keep-forever deletes nothing: {:?}",
        kept.body
    );
    assert_eq!(kept.body["trash_remaining"], 1);

    // Purge is a write: a read key is refused.
    let read_key = app.key_with(&[ApiKeyScope::Read], false);
    let refused = app
        .post("/v1/messages/purge-trash", Some(&read_key), json!({}))
        .await;
    refused.assert_problem(StatusCode::FORBIDDEN, "forbidden");
}

// ------------------------------------------------------------ sessions / 2fa

/// Pull the session cookie out of a `Set-Cookie` header, asserting the
/// attributes the contract promises. A cookie that lost `HttpOnly` or
/// `SameSite=Strict` would still authenticate, so the test checks them here
/// once instead of trusting the handler.
fn session_cookie(response: &Response) -> String {
    let header = response
        .headers
        .get(header::SET_COOKIE)
        .expect("login sets the session cookie")
        .to_str()
        .expect("cookie header is ASCII")
        .to_string();
    for expected in ["HttpOnly", "SameSite=Strict", "Path=/", "Max-Age=604800"] {
        assert!(
            header
                .to_ascii_lowercase()
                .contains(&expected.to_ascii_lowercase()),
            "cookie must carry {expected}: {header}"
        );
    }
    let (pair, _) = header.split_once(';').expect("attributes follow the pair");
    let (name, value) = pair.split_once('=').expect("name=value");
    assert_eq!(name, "pigeon_session");
    assert_eq!(value.len(), 65, "sess_ id, a dot, then 43 base64url chars");
    value.to_string()
}

/// The `secret_base32` from an enroll response, decoded for TOTP generation.
fn enrolled_secret(body: &Value) -> Vec<u8> {
    let encoded = body["secret_base32"].as_str().expect("secret_base32");
    assert!(
        !encoded.contains('='),
        "RFC 4648 base32 without padding: {encoded}"
    );
    pigeon_api::base32::decode(encoded).expect("enrolled secret decodes")
}

fn code_now(secret: &[u8]) -> String {
    code_at(secret, pigeon_api::time::now_unix().max(0) as u64)
}

/// The TOTP code for `at` (unix seconds): a test needs the code of a
/// neighbouring step, not only the current one, to exercise the skew window.
fn code_at(secret: &[u8], at: u64) -> String {
    let totp = pigeon_crypto::Totp::try_new(secret).expect("totp");
    totp.generate(at)
}

impl TestApp {
    async fn login(&self, body: Value) -> Response {
        self.post("/v1/auth/login", None, body).await
    }

    /// Creates a pending bootstrap invitation for the owner account and returns
    /// the one-time token (the login requires a code since the security fix).
    fn bootstrap_token(&self) -> String {
        // Create an org so the invitation has an owner context, then mint the
        // invitation for the owner's own address. The token is returned once.
        let org_id = self.state.store.create_org("test-org").expect("org");
        self.state
            .store
            .set_account_org(
                self.account_id,
                Some(org_id),
                pigeon_core::types::OrgRole::Owner,
            )
            .expect("org membership");
        let email = EmailAddress::parse("owner@example.com").expect("address");
        self.state
            .store
            .create_invitation(
                org_id,
                &email,
                pigeon_core::types::OrgRole::Admin,
                self.account_id,
            )
            .expect("invitation")
    }

    async fn get_with_session(&self, path: &str, cookie: &str) -> Response {
        let authorization = format!("pigeon_session={cookie}");
        self.call(build(
            Method::GET,
            path,
            None,
            None,
            &[(header::COOKIE.as_str(), authorization.as_str())],
        ))
        .await
    }

    async fn post_with_session(&self, path: &str, cookie: &str, body: Value) -> Response {
        let authorization = format!("pigeon_session={cookie}");
        self.call(build(
            Method::POST,
            path,
            None,
            Some(body),
            &[(header::COOKIE.as_str(), authorization.as_str())],
        ))
        .await
    }
}

#[tokio::test]
async fn login_issues_a_session_cookie_that_authenticates_full_scope_routes() {
    let app = TestApp::new();
    let token = app.bootstrap_token();
    let login = app
        .login(json!({"email": "owner@example.com", "code": token}))
        .await;

    assert_eq!(login.status, StatusCode::OK, "{:?}", login.body);
    let session_id = login.body["session_id"].as_str().expect("session_id");
    assert!(session_id.starts_with("sess_"), "{session_id}");
    assert!(login.body["expires_at"]
        .as_str()
        .expect("expires_at")
        .ends_with('Z'));
    let cookie = session_cookie(&login);
    assert!(
        cookie.starts_with(session_id),
        "the cookie names its own session: {cookie} vs {session_id}"
    );

    // A session satisfies the `full` scope: reads and writes both work.
    let keys = app.get_with_session("/v1/account/keys", &cookie).await;
    assert_eq!(keys.status, StatusCode::OK, "{:?}", keys.body);
    let created = app
        .post_with_session(
            "/v1/account/keys",
            &cookie,
            json!({"name": "dashboard", "scopes": ["send"]}),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    assert!(created.body["key"]
        .as_str()
        .expect("key")
        .starts_with("pk_"));

    // Logout revokes the session: the same cookie is dead immediately.
    let logout = app
        .post_with_session("/v1/auth/logout", &cookie, json!({}))
        .await;
    assert_eq!(logout.status, StatusCode::NO_CONTENT, "{:?}", logout.body);
    let after = app.get_with_session("/v1/account/keys", &cookie).await;
    after.assert_problem(StatusCode::UNAUTHORIZED, "unauthorized");

    // An unknown address gets the same code-less challenge an existing one
    // gets (`403 mfa-required`): the login must not reveal whether the address
    // exists. A malformed address is a different problem — `422` validation,
    // which says nothing about existence.
    let unknown = app.login(json!({"email": "nobody@example.com"})).await;
    unknown.assert_problem(StatusCode::FORBIDDEN, "mfa-required");
    let malformed = app.login(json!({"email": "not-an-address"})).await;
    malformed.assert_problem(StatusCode::UNPROCESSABLE_ENTITY, "validation");
    assert_eq!(malformed.body["errors"][0]["field"], "email");
}

#[tokio::test]
async fn login_carries_the_organization_and_the_account_org_endpoint_rehydrates_it() {
    let app = TestApp::new();
    let token = app.bootstrap_token();
    let login = app
        .login(json!({"email": "owner@example.com", "code": token}))
        .await;
    assert_eq!(login.status, StatusCode::OK, "{:?}", login.body);
    assert_eq!(
        login.body["org_name"], "test-org",
        "the login answer carries the organization the account belongs to: {}",
        login.body
    );
    let cookie = session_cookie(&login);
    let org_id = app.org_of(app.account_id);

    // The SPA rehydrates the same pair after a reload, from the session cookie.
    let org = app.get_with_session("/v1/account/org", &cookie).await;
    assert_eq!(org.status, StatusCode::OK, "{:?}", org.body);
    assert_eq!(org.body["org_id"], org_id);
    assert_eq!(org.body["org_name"], "test-org");

    // A personal workspace reports nulls, never an invented organization.
    let (solo_id, solo_key) = app.account_with_key("solo@example.net");
    let none = app.get("/v1/account/org", Some(&solo_key)).await;
    assert_eq!(none.status, StatusCode::OK, "{:?}", none.body);
    assert!(
        none.body["org_id"].is_null(),
        "an account with no organization reports null, not a personal one: {}",
        none.body
    );
    assert!(none.body["org_name"].is_null());

    // Joining an organization is visible at once, and losing it (an admin moves
    // the member out) too — both through the joined lookup, with a real join
    // (invitation accepted with the member's own credential). The previous
    // version of this block "lost" an account that had never joined, so it
    // passed no matter how the endpoint resolved membership (review advisory
    // R2-005).
    let invited = app
        .post(
            &format!("/v1/orgs/{org_id}/invitations"),
            Some(&app.full_key),
            json!({"email": "solo@example.net"}),
        )
        .await;
    assert_eq!(invited.status, StatusCode::CREATED, "{:?}", invited.body);
    let invitation_token = invited.body["token"].as_str().expect("token").to_string();
    let joined = app
        .post(
            "/v1/invitations/accept",
            Some(&solo_key),
            json!({"token": invitation_token}),
        )
        .await;
    assert_eq!(joined.status, StatusCode::OK, "{:?}", joined.body);
    let member = app.get("/v1/account/org", Some(&solo_key)).await;
    assert_eq!(member.status, StatusCode::OK, "{:?}", member.body);
    assert_eq!(member.body["org_id"], org_id);
    assert_eq!(member.body["org_name"], "test-org");

    // An admin moves the member out. The product has no member-removal endpoint
    // yet (PATCH only changes role/display name), so the loss is exercised at
    // the store boundary the operator tooling uses — after a real join through
    // the invitation API above. When a removal route lands, switch this poke to
    // that route (issue: review advisory R2-005).
    app.state
        .store
        .set_account_org(solo_id, None, pigeon_core::types::OrgRole::Member)
        .expect("member moved out");
    let still_member = app.get("/v1/account/org", Some(&solo_key)).await;
    assert_eq!(
        still_member.status,
        StatusCode::OK,
        "{:?}",
        still_member.body
    );
    assert!(still_member.body["org_id"].is_null());
    assert!(still_member.body["org_name"].is_null());

    // The endpoint is account-scoped: no credential, no answer.
    let anonymous = app.get("/v1/account/org", None).await;
    anonymous.assert_problem(StatusCode::UNAUTHORIZED, "unauthorized");
}

#[tokio::test]
async fn account_org_answers_a_read_scope_key() {
    // Issue #8 (review advisory R3-004): docs/API.md and openapi.yaml advertise
    // the endpoint for read-scope API keys too, so that grant is pinned here —
    // not just full-scope keys and session cookies.
    let app = TestApp::new();
    let token = app.bootstrap_token();
    let login = app
        .login(json!({"email": "owner@example.com", "code": token}))
        .await;
    assert_eq!(login.status, StatusCode::OK, "{:?}", login.body);
    let read_key = app.key_with(&[ApiKeyScope::Read], false);
    let org = app.get("/v1/account/org", Some(&read_key)).await;
    assert_eq!(org.status, StatusCode::OK, "{:?}", org.body);
    assert_eq!(org.body["org_name"], "test-org");
}

#[tokio::test]
async fn repeated_login_failures_are_rate_limited() {
    let app = TestApp::new();
    for attempt in 0..5 {
        // A rejected code charges both budgets; the code-less challenge would
        // be exempt from the account bucket by design (it is the documented
        // first step of a login, not a guessed credential).
        let failed = app
            .login(json!({"email": "nobody@example.com", "code": "000000"}))
            .await;
        assert_eq!(
            failed.status,
            StatusCode::UNAUTHORIZED,
            "attempt {attempt}: {:?}",
            failed.body
        );
    }
    // The budget is keyed on the account (and on the address), so the same
    // mailbox is refused... (Gitea #6: a different mailbox from the same address
    // is *not* — see `login_failures_are_budgeted_per_account_not_only_per_address`).
    let limited = app.login(json!({"email": "nobody@example.com"})).await;
    limited.assert_problem(StatusCode::TOO_MANY_REQUESTS, "rate-limited");
    assert!(
        limited.headers.contains_key(header::RETRY_AFTER),
        "429 must tell the client when to retry"
    );
}

/// The `Retry-After` delay-seconds a response advertises.
fn retry_after_secs(response: &Response) -> u64 {
    response.headers[header::RETRY_AFTER]
        .to_str()
        .expect("Retry-After is ASCII")
        .parse()
        .expect("Retry-After is delay-seconds")
}

/// Gitea #123: an exhausted account budget degrades to a slow drip, never a hard
/// lockout.
///
/// Five wrong codes from anywhere used to make every later attempt answer `429`
/// for the whole 15-minute window, so anyone who knew a mailbox could deny its
/// owner every login with five requests. The bucket now admits **one attempt per
/// `LOGIN_LOCKOUT_DRIP`** once it is exhausted: still `429` inside the interval,
/// an admitted attempt after it, and a wrong code that is admitted is still
/// verified and rejected — never accepted. A successful login still clears the
/// bucket (Gitea #39).
///
/// Gitea #168: the test drives the interval this process enforces instead of
/// sleeping the production 30 s, so the assertions cannot race Argon2id latency;
/// the refusal must advertise that interval (never the address window); and the
/// code-less `403 mfa-required` challenge must not consume the drip admission.
#[tokio::test]
async fn an_exhausted_account_budget_degrades_to_a_slow_drip() {
    let app = TestApp::new();
    // The documented test seam. The production interval is 30 s and a suite that
    // slept it would be a slow suite, so the test drives the enforced interval:
    // a long one closes the drip without racing Argon2id latency, and a token
    // one re-opens it without a multi-second sleep (Gitea #168).
    let drip = std::time::Duration::from_secs(300);
    app.state.auth.set_login_lockout_drip_interval(drip);

    // Enroll and activate 2FA: the login has to have a real second factor to guess.
    let token = app.bootstrap_token();
    let login = app
        .login(json!({"email": "owner@example.com", "code": token}))
        .await;
    assert_eq!(login.status, StatusCode::OK, "{:?}", login.body);
    let cookie = session_cookie(&login);
    let enroll = app
        .post_with_session("/v1/account/2fa/enroll", &cookie, json!({}))
        .await;
    assert_eq!(enroll.status, StatusCode::OK, "{:?}", enroll.body);
    let secret = enrolled_secret(&enroll.body);
    let activate = app
        .post_with_session(
            "/v1/account/2fa/activate",
            &cookie,
            json!({"code": code_now(&secret)}),
        )
        .await;
    assert_eq!(activate.status, StatusCode::OK, "{:?}", activate.body);
    let wrong = if code_now(&secret) == "000000" {
        "000001"
    } else {
        "000000"
    };

    // Five wrong codes spend the account budget.
    for attempt in 0..MAX_LOGIN_FAILURES {
        let failed = app
            .login(json!({"email": "owner@example.com", "code": wrong}))
            .await;
        assert_eq!(
            failed.status,
            StatusCode::UNAUTHORIZED,
            "attempt {attempt}: {:?}",
            failed.body
        );
    }

    // The sixth, immediately after the fifth, is refused: the drip is not free
    // and it is not a bypass of the budget that just filled. The refusal is built
    // from the interval this process enforces (Gitea #168): the header and the
    // message name it, and neither is the address ceiling's window.
    let inside = app
        .login(json!({"email": "owner@example.com", "code": wrong}))
        .await;
    inside.assert_problem(StatusCode::TOO_MANY_REQUESTS, "rate-limited");
    assert_eq!(
        retry_after_secs(&inside),
        drip.as_secs(),
        "the drip 429 advertises the interval it enforces"
    );
    assert_ne!(
        retry_after_secs(&inside),
        LOGIN_FAILURE_WINDOW.as_secs(),
        "a spent account drip must not advertise the address window"
    );
    assert!(
        inside.body["detail"]
            .as_str()
            .is_some_and(|detail| detail.contains(&format!("{} seconds", drip.as_secs()))),
        "the message names the enforced interval: {:?}",
        inside.body
    );
    // A wrong code inside the drip window never passes: the refusal is the same
    // `429`, never a session and never a different document.
    let wrong_inside = app
        .login(json!({"email": "owner@example.com", "code": wrong}))
        .await;
    wrong_inside.assert_problem(StatusCode::TOO_MANY_REQUESTS, "rate-limited");
    assert!(
        !wrong_inside.headers.contains_key(header::SET_COOKIE),
        "a throttled attempt must never issue a session"
    );

    // The code-less `403 mfa-required` challenge is not a guess, so it must not
    // consume the drip admission (Gitea #168). Re-open the drip with a short
    // interval — long enough that a consuming challenge would still be holding it
    // shut when the guess arrives — ask for the code, and the code-bearing attempt
    // that follows is admitted immediately instead of answering `429`.
    let reopened = std::time::Duration::from_millis(500);
    app.state.auth.set_login_lockout_drip_interval(reopened);
    tokio::time::sleep(reopened + std::time::Duration::from_millis(50)).await;
    let challenge = app.login(json!({"email": "owner@example.com"})).await;
    challenge.assert_problem(StatusCode::FORBIDDEN, "mfa-required");
    let after_challenge = app
        .login(json!({"email": "owner@example.com", "code": wrong}))
        .await;
    assert_eq!(
        after_challenge.status,
        StatusCode::UNAUTHORIZED,
        "the challenge consumed nothing, so the guess after it is verified, not paced: {:?}",
        after_challenge.body
    );
    assert!(
        !after_challenge.headers.contains_key(header::SET_COOKIE),
        "a wrong code never issues a session, drip window or not"
    );

    // The admitted guess reserved its slot, so with the interval set long again
    // the next attempt is refused — deterministically, without waiting on
    // Argon2id latency.
    app.state.auth.set_login_lockout_drip_interval(drip);
    let throttled_again = app
        .login(json!({"email": "owner@example.com", "code": wrong}))
        .await;
    throttled_again.assert_problem(StatusCode::TOO_MANY_REQUESTS, "rate-limited");
    assert_eq!(
        retry_after_secs(&throttled_again),
        drip.as_secs(),
        "every drip refusal advertises the same enforced interval"
    );

    // The owner gets in with the right code: a third party could not lock the
    // mailbox out (Gitea #123). Re-open the drip without sleeping a real interval.
    app.state
        .auth
        .set_login_lockout_drip_interval(std::time::Duration::from_millis(1));
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    let success = app
        .login(json!({"email": "owner@example.com", "code": code_now(&secret)}))
        .await;
    assert_eq!(
        success.status,
        StatusCode::OK,
        "an attacker's five guesses must not deny the owner the mailbox: {:?}",
        success.body
    );

    // The successful login cleared the bucket (Gitea #39): the next failures count
    // from zero instead of being throttled by the drip.
    for attempt in 0..MAX_LOGIN_FAILURES - 1 {
        let after = app
            .login(json!({"email": "owner@example.com", "code": wrong}))
            .await;
        assert_eq!(
            after.status,
            StatusCode::UNAUTHORIZED,
            "attempt {attempt} after the successful login must count from zero, not be \
             throttled: {:?}",
            after.body
        );
    }
}

/// Gitea #6, second-factor half: the 2FA endpoints share the login budgets, so a
/// guessed code is throttled per account (five per window), not just per address.
#[tokio::test]
async fn second_factor_attempts_are_budgeted_per_account() {
    let app = TestApp::new();
    let token = app.bootstrap_token();
    let login = app
        .login(json!({"email": "owner@example.com", "code": token}))
        .await;
    assert_eq!(login.status, StatusCode::OK, "{:?}", login.body);
    let cookie = session_cookie(&login);

    let enroll = app
        .post_with_session("/v1/account/2fa/enroll", &cookie, json!({}))
        .await;
    assert_eq!(enroll.status, StatusCode::OK, "{:?}", enroll.body);
    let secret = enrolled_secret(&enroll.body);
    let activate = app
        .post_with_session(
            "/v1/account/2fa/activate",
            &cookie,
            json!({"code": code_now(&secret)}),
        )
        .await;
    assert_eq!(activate.status, StatusCode::OK, "{:?}", activate.body);

    // A code no window can accept (the real one is six digits from the secret).
    let wrong = if code_now(&secret) == "000000" {
        "000001"
    } else {
        "000000"
    };
    for attempt in 0..MAX_LOGIN_FAILURES {
        let failed = app
            .post_with_session("/v1/account/2fa/verify", &cookie, json!({"code": wrong}))
            .await;
        assert_eq!(
            failed.status,
            StatusCode::UNAUTHORIZED,
            "attempt {attempt}: {:?}",
            failed.body
        );
    }
    let limited = app
        .post_with_session("/v1/account/2fa/verify", &cookie, json!({"code": wrong}))
        .await;
    limited.assert_problem(StatusCode::TOO_MANY_REQUESTS, "rate-limited");
}

/// Gitea #166: step-up admission must be one locked decision, like the login.
///
/// The account budget used to be a check-then-record pair, so N concurrent
/// guesses all read an under-budget bucket before any of them charged it and a
/// single authenticated session bought N verifications from a fresh budget. The
/// successful verification first proves the other half of the contract: a valid
/// step-up still works and does not spend one of the account's five slots.
#[tokio::test]
async fn concurrent_step_up_guesses_are_capped_by_the_account_budget() {
    let app = TestApp::new();
    let token = app.bootstrap_token();
    let login = app
        .login(json!({"email": "owner@example.com", "code": token}))
        .await;
    assert_eq!(login.status, StatusCode::OK, "{:?}", login.body);
    let cookie = session_cookie(&login);
    let enroll = app
        .post_with_session("/v1/account/2fa/enroll", &cookie, json!({}))
        .await;
    assert_eq!(enroll.status, StatusCode::OK, "{:?}", enroll.body);
    let secret = enrolled_secret(&enroll.body);
    let activate = app
        .post_with_session(
            "/v1/account/2fa/activate",
            &cookie,
            json!({"code": code_now(&secret)}),
        )
        .await;
    assert_eq!(activate.status, StatusCode::OK, "{:?}", activate.body);

    // A valid code still verifies, and its reserved failure slot is refunded: the
    // burst below starts from the full budget, not from four.
    let accepted = app
        .post_with_session(
            "/v1/account/2fa/verify",
            &cookie,
            json!({"code": code_now(&secret)}),
        )
        .await;
    assert_eq!(accepted.status, StatusCode::OK, "{:?}", accepted.body);

    let wrong = if code_now(&secret) == "000000" {
        "000001"
    } else {
        "000000"
    };
    let attempts = MAX_LOGIN_FAILURES * 3 + 1;
    let mut guesses = Vec::with_capacity(attempts);
    for _ in 0..attempts {
        let router = app.router.clone();
        let cookie = cookie.clone();
        let code = wrong.to_string();
        guesses.push(tokio::spawn(async move {
            let authorization = format!("pigeon_session={cookie}");
            let response = router
                .oneshot(build(
                    Method::POST,
                    "/v1/account/2fa/verify",
                    None,
                    Some(json!({"code": code})),
                    &[(header::COOKIE.as_str(), authorization.as_str())],
                ))
                .await
                .expect("router call");
            let status = response.status();
            let _ = to_bytes(response.into_body(), 8 * 1024 * 1024).await;
            status
        }));
    }
    let mut verified = 0usize;
    let mut limited = 0usize;
    for guess in guesses {
        match guess.await.expect("guess task") {
            StatusCode::UNAUTHORIZED => verified += 1,
            StatusCode::TOO_MANY_REQUESTS => limited += 1,
            other => panic!("unexpected status {other}"),
        }
    }
    assert_eq!(
        verified, MAX_LOGIN_FAILURES,
        "a burst of {attempts} concurrent guesses must verify at most {MAX_LOGIN_FAILURES} \
         codes, one account budget, and answer 429 for the rest"
    );
    assert_eq!(
        limited,
        attempts - MAX_LOGIN_FAILURES,
        "every guess the reserved budget did not admit must be a hard 429"
    );
}

/// Gitea #166: the step-up endpoints keep their **hard** `429`. The account
/// budget's slow drip (Gitea #123) belongs to the login, where a third party
/// must not deny the owner every attempt for the rest of the window; a step-up
/// code is guessed inside an already authenticated session, so there is no
/// owner to protect from the lockout and no drip to reopen.
#[tokio::test]
async fn an_exhausted_step_up_budget_is_a_hard_429_and_never_drips() {
    let app = TestApp::new();
    let token = app.bootstrap_token();
    let login = app
        .login(json!({"email": "owner@example.com", "code": token}))
        .await;
    assert_eq!(login.status, StatusCode::OK, "{:?}", login.body);
    let cookie = session_cookie(&login);
    let enroll = app
        .post_with_session("/v1/account/2fa/enroll", &cookie, json!({}))
        .await;
    assert_eq!(enroll.status, StatusCode::OK, "{:?}", enroll.body);
    let secret = enrolled_secret(&enroll.body);
    let activate = app
        .post_with_session(
            "/v1/account/2fa/activate",
            &cookie,
            json!({"code": code_now(&secret)}),
        )
        .await;
    assert_eq!(activate.status, StatusCode::OK, "{:?}", activate.body);

    let wrong = if code_now(&secret) == "000000" {
        "000001"
    } else {
        "000000"
    };
    for attempt in 0..MAX_LOGIN_FAILURES {
        let failed = app
            .post_with_session("/v1/account/2fa/verify", &cookie, json!({"code": wrong}))
            .await;
        assert_eq!(
            failed.status,
            StatusCode::UNAUTHORIZED,
            "attempt {attempt}: {:?}",
            failed.body
        );
    }

    // Open the login's drip gate as far as the test seam allows: a step-up
    // attempt still gets the hard `429`, advertising the whole failure window
    // rather than the drip interval.
    app.state
        .auth
        .set_login_lockout_drip_interval(std::time::Duration::from_millis(1));
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    let limited = app
        .post_with_session("/v1/account/2fa/verify", &cookie, json!({"code": wrong}))
        .await;
    limited.assert_problem(StatusCode::TOO_MANY_REQUESTS, "rate-limited");
    assert_eq!(
        retry_after_secs(&limited),
        LOGIN_FAILURE_WINDOW.as_secs(),
        "a spent step-up budget is a hard 429 for the window, not a drip"
    );
}

#[tokio::test]
async fn the_2fa_endpoints_are_session_realm_only() {
    let app = TestApp::new();
    let body = json!({"code": "123456"});
    for path in [
        "/v1/account/2fa/enroll",
        "/v1/account/2fa/activate",
        "/v1/account/2fa/verify",
        "/v1/account/2fa/disable",
    ] {
        let anonymous = app.post(path, None, body.clone()).await;
        anonymous.assert_problem(StatusCode::UNAUTHORIZED, "unauthorized");

        // A `full` API key is a machine credential: 2FA protects sessions, so
        // it must not be able to enroll or disable the second factor.
        let by_key = app.post(path, Some(&app.full_key), body.clone()).await;
        by_key.assert_problem(StatusCode::UNAUTHORIZED, "unauthorized");
    }

    let logout_anonymous = app.post("/v1/auth/logout", None, json!({})).await;
    logout_anonymous.assert_problem(StatusCode::UNAUTHORIZED, "unauthorized");
    let logout_by_key = app
        .post("/v1/auth/logout", Some(&app.full_key), json!({}))
        .await;
    logout_by_key.assert_problem(StatusCode::UNAUTHORIZED, "unauthorized");
}

#[tokio::test]
async fn totp_enroll_activate_and_login_with_a_code_rejects_replay() {
    let app = TestApp::new();
    let token = app.bootstrap_token();
    let login = app
        .login(json!({"email": "owner@example.com", "code": token}))
        .await;
    assert_eq!(login.status, StatusCode::OK, "{:?}", login.body);
    let cookie = session_cookie(&login);

    let enroll = app
        .post_with_session("/v1/account/2fa/enroll", &cookie, json!({}))
        .await;
    assert_eq!(enroll.status, StatusCode::OK, "{:?}", enroll.body);
    let secret = enrolled_secret(&enroll.body);
    let otpauth = enroll.body["otpauth_uri"].as_str().expect("otpauth_uri");
    assert!(otpauth.starts_with("otpauth://totp/"), "{otpauth}");
    assert!(otpauth.contains("secret="), "{otpauth}");
    assert_eq!(
        enroll.body["secret_base32"].as_str().expect("secret"),
        pigeon_api::base32::encode(&secret),
        "the returned secret is the stored one"
    );

    // Before activation the account is challenged (the security fix requires
    // a code on every login — no more email-only sessions).
    let without_code = app.login(json!({"email": "owner@example.com"})).await;
    without_code.assert_problem(StatusCode::FORBIDDEN, "mfa-required");

    // Deterministic window: wait for a fresh TOTP window (30s boundaries) so the
    // code has the full window ahead of it. Without this, a code generated near
    // the end of a window plus slow CI steps can land the replay in the NEXT
    // window, where drift tolerance accepts it (not a "replay") — flaky.
    let now = pigeon_api::time::now_unix().max(0) as u64;
    let secs_into_window = now % 30;
    let wait = 30 - secs_into_window + 1;
    if wait < 30 {
        tokio::time::sleep(std::time::Duration::from_secs(wait)).await;
    }
    let code = code_now(&secret);
    let activate = app
        .post_with_session("/v1/account/2fa/activate", &cookie, json!({"code": code}))
        .await;
    assert_eq!(activate.status, StatusCode::OK, "{:?}", activate.body);
    let recovery = activate.body["recovery_codes"]
        .as_array()
        .expect("recovery_codes")
        .clone();
    assert_eq!(recovery.len(), 10, "the contract issues ten codes");
    let unique: std::collections::HashSet<&str> =
        recovery.iter().filter_map(|value| value.as_str()).collect();
    assert_eq!(unique.len(), 10, "recovery codes never repeat");

    // 2FA is active: no code is a challenge, a wrong code is a rejection.
    let challenged = app.login(json!({"email": "owner@example.com"})).await;
    challenged.assert_problem(StatusCode::FORBIDDEN, "mfa-required");
    let wrong = app
        .login(json!({"email": "owner@example.com", "code": "000000"}))
        .await;
    wrong.assert_problem(StatusCode::UNAUTHORIZED, "unauthorized");

    // The same (still time-valid) code cannot be used twice.
    let accepted = app
        .login(json!({"email": "owner@example.com", "code": code.clone()}))
        .await;
    assert_eq!(accepted.status, StatusCode::OK, "{:?}", accepted.body);
    let replay = app
        .login(json!({"email": "owner@example.com", "code": code}))
        .await;
    replay.assert_problem(StatusCode::UNAUTHORIZED, "unauthorized");
    assert!(replay.body["detail"]
        .as_str()
        .expect("detail")
        .contains("replay"));

    // The session issued by the coded login works, and disable tears 2FA down.
    let accepted_cookie = session_cookie(&accepted);
    let keys = app
        .get_with_session("/v1/account/keys", &accepted_cookie)
        .await;
    assert_eq!(keys.status, StatusCode::OK, "{:?}", keys.body);

    let disable = app
        .post_with_session(
            "/v1/account/2fa/disable",
            &accepted_cookie,
            json!({"code": recovery[0].as_str().expect("code")}),
        )
        .await;
    assert_eq!(disable.status, StatusCode::NO_CONTENT, "{:?}", disable.body);

    // Disabling revokes every other session but the one that disabled it.
    let stale = app.get_with_session("/v1/account/keys", &cookie).await;
    stale.assert_problem(StatusCode::UNAUTHORIZED, "unauthorized");
    let still_valid = app
        .get_with_session("/v1/account/keys", &accepted_cookie)
        .await;
    assert_eq!(still_valid.status, StatusCode::OK, "{:?}", still_valid.body);

    // And login works again with a fresh bootstrap token (the security fix
    // requires a code on every login; the first invitation was burned).
    let fresh_token = app.bootstrap_token();
    let no_second_factor = app
        .login(json!({"email": "owner@example.com", "code": fresh_token}))
        .await;
    assert_eq!(
        no_second_factor.status,
        StatusCode::OK,
        "{:?}",
        no_second_factor.body
    );
}

/// Gitea #124: the anti-replay counter must store the **highest** step the
/// accepted code could have matched, not the wall-clock step.
///
/// A code for step N+1 submitted during step N is accepted through the +1 skew
/// neighbour. Storing the wall-clock step (N) left the same code usable again at
/// step N+1, where it matches exactly: one code, two logins. Storing
/// `step + TOTP_WINDOW` spends every step the code could have matched.
#[tokio::test]
async fn a_totp_code_accepted_through_the_skew_step_cannot_be_replayed_in_the_next_step() {
    let app = TestApp::new();
    let token = app.bootstrap_token();
    let login = app
        .login(json!({"email": "owner@example.com", "code": token}))
        .await;
    assert_eq!(login.status, StatusCode::OK, "{:?}", login.body);
    let cookie = session_cookie(&login);
    let enroll = app
        .post_with_session("/v1/account/2fa/enroll", &cookie, json!({}))
        .await;
    assert_eq!(enroll.status, StatusCode::OK, "{:?}", enroll.body);
    let secret = enrolled_secret(&enroll.body);
    let activate = app
        .post_with_session(
            "/v1/account/2fa/activate",
            &cookie,
            json!({"code": code_now(&secret)}),
        )
        .await;
    assert_eq!(activate.status, StatusCode::OK, "{:?}", activate.body);

    // Start far enough inside the step that the first login cannot be served
    // across the boundary the replay depends on (a request that straddles it
    // would make the test pass for the wrong reason).
    let now = pigeon_api::time::now_unix().max(0) as u64;
    if now % 30 > 25 {
        tokio::time::sleep(std::time::Duration::from_secs(30 - now % 30 + 2)).await;
    }
    let now = pigeon_api::time::now_unix().max(0) as u64;
    // The NEXT step's code: during this step it only verifies through the +1 skew
    // neighbour, which is exactly the acceptance the audit describes.
    let skew_code = code_at(&secret, now + 30);
    let first = app
        .login(json!({"email": "owner@example.com", "code": skew_code.clone()}))
        .await;
    assert_eq!(
        first.status,
        StatusCode::OK,
        "a code one step ahead is accepted inside the skew window: {:?}",
        first.body
    );

    // One step later the very same code matches the *current* step. It is spent:
    // the counter already holds N+1, so a second presentation is a replay.
    let now = pigeon_api::time::now_unix().max(0) as u64;
    tokio::time::sleep(std::time::Duration::from_secs(30 - now % 30 + 2)).await;
    let replay = app
        .login(json!({"email": "owner@example.com", "code": skew_code}))
        .await;
    replay.assert_problem(StatusCode::UNAUTHORIZED, "unauthorized");
    assert!(
        replay.body["detail"]
            .as_str()
            .expect("detail")
            .contains("replay"),
        "one code must buy exactly one login: {:?}",
        replay.body
    );
    assert!(
        !replay.headers.contains_key(header::SET_COOKIE),
        "a replayed code must not issue a session"
    );
}

#[tokio::test]
async fn bootstrap_token_burns_on_login_and_replay_is_rejected() {
    let app = TestApp::new();
    let token = app.bootstrap_token();
    let first = app
        .login(json!({"email": "owner@example.com", "code": &token}))
        .await;
    assert_eq!(first.status, StatusCode::OK, "{:?}", first.body);
    // The token is single-use: the same code is a failed login now.
    let replay = app
        .login(json!({"email": "owner@example.com", "code": &token}))
        .await;
    replay.assert_problem(StatusCode::UNAUTHORIZED, "unauthorized");
}

/// Gitea #121: a wrong bootstrap code used to Argon2-verify every live
/// invitation, so one unauthenticated request could buy a KDF sweep. The store
/// resolves the token's public lookup prefix now, so a wrong code costs at most
/// one hash and the 401 stays fast however many invitations are pending.
#[tokio::test]
async fn a_wrong_bootstrap_code_does_not_scan_every_invitation() {
    let app = TestApp::new();
    // 20 live invitations: the shape a busy organization produces after an invite
    // run. Before the prefix index each wrong login hashed all of them.
    let org_id = app.state.store.create_org("test-org").expect("org");
    for index in 0..20 {
        let invited = EmailAddress::parse(&format!("member{index}@example.com")).expect("address");
        app.state
            .store
            .create_invitation(
                org_id,
                &invited,
                pigeon_core::types::OrgRole::Member,
                app.account_id,
            )
            .expect("invitation");
    }

    // `owner@example.com` has no TOTP, so `code` is read as a bootstrap token.
    // Five attempts is exactly the per-account budget; each must stay a 401 (the
    // fifth exhausts the bucket, and a sixth attempt would be a 429).
    let wrong = "not-a-real-invitation-token-000000000000";
    let started = std::time::Instant::now();
    for attempt in 0..MAX_LOGIN_FAILURES {
        let response = app
            .login(json!({"email": "owner@example.com", "code": wrong}))
            .await;
        assert_eq!(
            response.status,
            StatusCode::UNAUTHORIZED,
            "attempt {attempt}: {:?}",
            response.body
        );
    }
    let average = started.elapsed() / MAX_LOGIN_FAILURES as u32;
    assert!(
        average < std::time::Duration::from_millis(300),
        "{MAX_LOGIN_FAILURES} wrong bootstrap codes averaged {average:?}, which is a \
         per-invitation Argon2id sweep, not one lookup"
    );
}

#[tokio::test]
async fn login_never_reveals_whether_the_address_exists() {
    // An address the instance has never heard of must be indistinguishable,
    // status for status and byte for byte, from one that exists: the login is
    // not an account-existence oracle (OWASP Authentication Cheat Sheet).
    let app = TestApp::new();

    // Code-less: both addresses get the same `403 mfa-required` challenge.
    let unknown = app.login(json!({"email": "ghost@example.com"})).await;
    let existing = app.login(json!({"email": "owner@example.com"})).await;
    unknown.assert_problem(StatusCode::FORBIDDEN, "mfa-required");
    existing.assert_problem(StatusCode::FORBIDDEN, "mfa-required");
    assert_eq!(unknown.body, existing.body, "identical challenge documents");

    // A TOTP-shaped code that matches nothing: the same `401` document for both.
    let unknown_code = app
        .login(json!({"email": "ghost@example.com", "code": "000000"}))
        .await;
    let existing_code = app
        .login(json!({"email": "owner@example.com", "code": "000000"}))
        .await;
    unknown_code.assert_problem(StatusCode::UNAUTHORIZED, "unauthorized");
    existing_code.assert_problem(StatusCode::UNAUTHORIZED, "unauthorized");
    assert_eq!(
        unknown_code.body, existing_code.body,
        "identical rejection documents"
    );

    // A recovery-code-shaped code behaves the same on both addresses.
    let unknown_recovery = app
        .login(json!({
            "email": "ghost@example.com",
            "code": "aaaaaaaaaaaaaaaaaaaa"
        }))
        .await;
    let existing_recovery = app
        .login(json!({
            "email": "owner@example.com",
            "code": "aaaaaaaaaaaaaaaaaaaa"
        }))
        .await;
    unknown_recovery.assert_problem(StatusCode::UNAUTHORIZED, "unauthorized");
    existing_recovery.assert_problem(StatusCode::UNAUTHORIZED, "unauthorized");
    assert_eq!(
        unknown_recovery.body, existing_recovery.body,
        "identical rejection documents"
    );
}

#[tokio::test]
async fn the_mfa_required_challenge_does_not_lock_the_account_out() {
    // The documented first step of an enrolled login is the right password with no
    // code: a `403 mfa-required` challenge, not a guessed credential. Charging it to
    // the account bucket locked a mailbox out for *asking* — five code-less
    // submissions exhausted the budget with nothing guessed and emitted a false
    // `signal="account_lockout"` page (multi-address abuse that never happened).
    let app = TestApp::new();
    let token = app.bootstrap_token();
    let login = app
        .login(json!({"email": "owner@example.com", "code": token}))
        .await;
    assert_eq!(login.status, StatusCode::OK, "{:?}", login.body);
    let cookie = session_cookie(&login);
    let enroll = app
        .post_with_session("/v1/account/2fa/enroll", &cookie, json!({}))
        .await;
    assert_eq!(enroll.status, StatusCode::OK, "{:?}", enroll.body);
    let secret = enrolled_secret(&enroll.body);
    let activate = app
        .post_with_session(
            "/v1/account/2fa/activate",
            &cookie,
            json!({"code": code_now(&secret)}),
        )
        .await;
    assert_eq!(activate.status, StatusCode::OK, "{:?}", activate.body);

    // The documented first step, five times: the right password, no code. Each one
    // is a challenge, never a spent budget. (`password` is accepted and ignored —
    // v0.1 has no password realm, see the handler docs — so this is the shape a
    // real client sends, not a checked credential.)
    for _ in 1..=MAX_LOGIN_FAILURES {
        let challenged = app
            .login(json!({"email": "owner@example.com", "password": "correct horse"}))
            .await;
        challenged.assert_problem(StatusCode::FORBIDDEN, "mfa-required");
    }

    // Real guesses start from zero, not from five: the challenges charged the
    // account bucket nothing, so this many wrong codes still all fit in it.
    for attempt in 1..MAX_LOGIN_FAILURES {
        let failed = app
            .login(json!({"email": "owner@example.com", "code": "000000"}))
            .await;
        assert_eq!(
            failed.status,
            StatusCode::UNAUTHORIZED,
            "guess {attempt} must be counted from zero, not from the challenges: {:?}",
            failed.body
        );
    }

    // The owner completes the login with a valid code: no lockout, no 429.
    let success = app
        .login(json!({"email": "owner@example.com", "code": code_now(&secret)}))
        .await;
    assert_eq!(
        success.status,
        StatusCode::OK,
        "asking for the code must never lock the mailbox out: {:?}",
        success.body
    );
}

#[tokio::test]
async fn the_mfa_required_challenge_still_charges_the_address_budget() {
    // The exemption is about the *account* bucket only: the challenge is not free
    // to hammer from one address, so the anti-spray ceiling still counts it.
    let app = TestApp::new();
    for attempt in 0..MAX_LOGIN_FAILURES_PER_ADDRESS {
        let challenged = app
            .login_from(TEST_PEER, None, json!({"email": "owner@example.com"}))
            .await;
        assert_eq!(
            challenged.status,
            StatusCode::FORBIDDEN,
            "attempt {attempt}: {:?}",
            challenged.body
        );
    }
    let limited = app
        .login_from(TEST_PEER, None, json!({"email": "owner@example.com"}))
        .await;
    limited.assert_problem(StatusCode::TOO_MANY_REQUESTS, "rate-limited");
}

#[tokio::test]
async fn recovery_codes_log_in_once_and_step_up_verification_works() {
    let app = TestApp::new();
    let bootstrap = app.bootstrap_token();
    let login = app
        .login(json!({"email": "owner@example.com", "code": bootstrap}))
        .await;
    let cookie = session_cookie(&login);
    let enroll = app
        .post_with_session("/v1/account/2fa/enroll", &cookie, json!({}))
        .await;
    let secret = enrolled_secret(&enroll.body);
    let activate = app
        .post_with_session(
            "/v1/account/2fa/activate",
            &cookie,
            json!({"code": code_now(&secret)}),
        )
        .await;
    assert_eq!(activate.status, StatusCode::OK, "{:?}", activate.body);
    let codes: Vec<String> = activate.body["recovery_codes"]
        .as_array()
        .expect("recovery_codes")
        .iter()
        .map(|value| value.as_str().expect("code").to_string())
        .collect();

    // A recovery code is a login credential: it burns on use.
    let burned = app
        .login(json!({"email": "owner@example.com", "code": codes[0].clone()}))
        .await;
    assert_eq!(burned.status, StatusCode::OK, "{:?}", burned.body);
    let reused = app
        .login(json!({"email": "owner@example.com", "code": codes[0].clone()}))
        .await;
    reused.assert_problem(StatusCode::UNAUTHORIZED, "unauthorized");

    // Step-up verification accepts a different recovery code...
    let session = session_cookie(&burned);
    let verified = app
        .post_with_session(
            "/v1/account/2fa/verify",
            &session,
            json!({"code": codes[1]}),
        )
        .await;
    assert_eq!(verified.status, StatusCode::OK, "{:?}", verified.body);
    assert_eq!(verified.body["verified"], true);

    // ...and rejects a code that is neither TOTP nor unused recovery code.
    let refused = app
        .post_with_session(
            "/v1/account/2fa/verify",
            &session,
            json!({"code": codes[0]}),
        )
        .await;
    refused.assert_problem(StatusCode::UNAUTHORIZED, "unauthorized");

    // The used step-up code is burned too.
    let replay = app
        .post_with_session(
            "/v1/account/2fa/verify",
            &session,
            json!({"code": codes[1]}),
        )
        .await;
    replay.assert_problem(StatusCode::UNAUTHORIZED, "unauthorized");
}

#[tokio::test]
async fn activating_without_a_pending_enrollment_or_with_a_wrong_code_fails() {
    let app = TestApp::new();
    let bootstrap = app.bootstrap_token();
    let login = app
        .login(json!({"email": "owner@example.com", "code": bootstrap}))
        .await;
    let cookie = session_cookie(&login);

    // Nothing enrolled yet.
    let activate = app
        .post_with_session(
            "/v1/account/2fa/activate",
            &cookie,
            json!({"code": "123456"}),
        )
        .await;
    activate.assert_problem(StatusCode::NOT_FOUND, "not-found");

    let enroll = app
        .post_with_session("/v1/account/2fa/enroll", &cookie, json!({}))
        .await;
    let secret = enrolled_secret(&enroll.body);
    let wrong = app
        .post_with_session(
            "/v1/account/2fa/activate",
            &cookie,
            json!({"code": "000000"}),
        )
        .await;
    wrong.assert_problem(StatusCode::UNPROCESSABLE_ENTITY, "validation");
    assert_eq!(wrong.body["errors"][0]["field"], "code");
    // The enrollment is still pending, so a good code activates it.
    let good = app
        .post_with_session(
            "/v1/account/2fa/activate",
            &cookie,
            json!({"code": code_now(&secret)}),
        )
        .await;
    assert_eq!(good.status, StatusCode::OK, "{:?}", good.body);
}

#[tokio::test]
async fn unknown_routes_are_not_served_as_success() {
    let app = TestApp::new();
    let response = app.get("/v1/nonsense", Some(&app.full_key)).await;
    assert_eq!(response.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn two_apps_never_share_rows() {
    // Guards the fixture itself: a leak here would make every other assertion
    // silently order-dependent.
    let first = TestApp::new();
    let second = TestApp::new();
    first.send(&first.full_key, valid_send()).await;
    let page = second.get("/v1/emails", Some(&second.full_key)).await;
    assert_eq!(page.body["page"]["total"], 0);
}

// ---------------------------------------------------------------------------
// Multi-tenant: organizations, members, invitations and catch-all routing
// ---------------------------------------------------------------------------

impl TestApp {
    /// Issue a `full` key for an existing account.
    fn key_for_account(&self, account_id: i64) -> String {
        let (_, key) = pigeon_api::keys::issue(
            &self.state.store,
            &self.state.db,
            account_id,
            "full",
            &[ApiKeyScope::Full],
            false,
        )
        .expect("key");
        key
    }

    /// Create an account directly in the store and return a `full` key for it.
    ///
    /// Standing in for "this person already has a mailbox": the invitation flow
    /// links an existing account, and the installer/CLI is what creates it.
    fn account_with_key(&self, email: &str) -> (i64, String) {
        let address = EmailAddress::parse(email).expect("address");
        let account_id = self.state.store.create_account(&address).expect("account");
        (account_id, self.key_for_account(account_id))
    }

    /// `POST /v1/orgs` and return `(id, name)`.
    /// An organization with an owner and one plain `member`.
    ///
    /// A personal-workspace account is its own `owner`, so "this call needs an
    /// admin" can only be proven with somebody who is a `member` of somebody
    /// else's organization.
    async fn org_member(&self, owner_email: &str, member_email: &str) -> (i64, String) {
        let (_, owner_key) = self.account_with_key(owner_email);
        let org_id = self.create_org(&owner_key, "Team").await;
        let (member_id, member_key) = self.account_with_key(member_email);
        self.state
            .store
            .set_account_org(member_id, Some(org_id), pigeon_core::types::OrgRole::Member)
            .expect("member joins");
        (member_id, member_key)
    }

    async fn create_org(&self, key: &str, name: &str) -> i64 {
        let response = self
            .post("/v1/orgs", Some(key), json!({"name": name}))
            .await;
        assert_eq!(response.status, StatusCode::CREATED, "{:?}", response.body);
        assert_eq!(response.body["name"], name);
        assert_eq!(response.body["role"], "owner");
        response.body["id"].as_i64().expect("org id")
    }
}

#[tokio::test]
async fn an_organization_is_created_and_its_members_are_administered() {
    let app = TestApp::new();
    let org_id = app.create_org(&app.full_key, "Acme").await;

    // The creator is the owner and sees the organization in its own listing.
    let listing = app.get("/v1/orgs", Some(&app.full_key)).await;
    assert_eq!(listing.status, StatusCode::OK, "{:?}", listing.body);
    assert_eq!(listing.body.as_array().expect("array").len(), 1);
    assert_eq!(listing.body[0]["id"], org_id);
    assert_eq!(listing.body[0]["role"], "owner");

    // A member can be created directly, and the response carries the token once.
    let created = app
        .post(
            &format!("/v1/orgs/{org_id}/members"),
            Some(&app.full_key),
            json!({"email": "eli@acme.com", "display_name": "Eli", "role": "admin"}),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    assert_eq!(created.body["member"]["email"], "eli@acme.com");
    assert_eq!(created.body["member"]["display_name"], "Eli");
    assert_eq!(created.body["member"]["role"], "admin");
    let bootstrap = created.body["bootstrap_token"]
        .as_str()
        .expect("bootstrap token")
        .to_string();
    assert_eq!(bootstrap.len(), 43, "32 random bytes as unpadded base64url");

    // Display names and roles are patchable, and the change is visible.
    let eli_id = created.body["member"]["account_id"]
        .as_i64()
        .expect("account id");
    let patched = app
        .patch(
            &format!("/v1/orgs/{org_id}/members/{eli_id}"),
            Some(&app.full_key),
            json!({"display_name": "Eli Admin", "role": "member"}),
        )
        .await;
    assert_eq!(patched.status, StatusCode::OK, "{:?}", patched.body);
    assert_eq!(patched.body["display_name"], "Eli Admin");
    assert_eq!(patched.body["role"], "member");

    // One account belongs to one organization: creating a second one is refused
    // rather than silently moving the mailbox out of the first.
    let second = app
        .post("/v1/orgs", Some(&app.full_key), json!({"name": "Second"}))
        .await;
    second.assert_problem(StatusCode::CONFLICT, "conflict");

    // The member list is the organization's, not the caller's.
    let members = app
        .get(&format!("/v1/orgs/{org_id}/members"), Some(&app.full_key))
        .await;
    assert_eq!(members.status, StatusCode::OK, "{:?}", members.body);
    let emails: Vec<&str> = members
        .body
        .as_array()
        .expect("array")
        .iter()
        .map(|member| member["email"].as_str().expect("email"))
        .collect();
    assert_eq!(emails, vec!["owner@example.com", "eli@acme.com"]);
}

#[tokio::test]
async fn an_invitation_is_returned_once_and_linking_an_account_burns_it() {
    let app = TestApp::new();
    let org_id = app.create_org(&app.full_key, "Acme").await;
    let (dana_id, dana_key) = app.account_with_key("dana@acme.com");

    let created = app
        .post(
            &format!("/v1/orgs/{org_id}/invitations"),
            Some(&app.full_key),
            json!({"email": "dana@acme.com", "role": "member"}),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    let token = created.body["token"].as_str().expect("token").to_string();
    assert_eq!(token.len(), 43);
    assert_eq!(created.body["invitation"]["email"], "dana@acme.com");
    assert!(
        created.body["invitation"].get("token").is_none(),
        "the token lives beside the invitation, never inside it"
    );

    // The listing shows the invitation but not the token: it is available once.
    let listed = app
        .get(
            &format!("/v1/orgs/{org_id}/invitations"),
            Some(&app.full_key),
        )
        .await;
    assert_eq!(listed.status, StatusCode::OK, "{:?}", listed.body);
    assert_eq!(listed.body.as_array().expect("array").len(), 1);
    assert!(listed.body[0].get("token").is_none());
    assert!(listed.body[0].get("accepted_at").is_none());

    // Somebody else's token is refused rather than spent.
    let stolen = app
        .post(
            "/v1/invitations/accept",
            Some(&app.full_key),
            json!({"token": token}),
        )
        .await;
    stolen.assert_problem(StatusCode::FORBIDDEN, "forbidden");

    // Dana redeems it with her own credential.
    let accepted = app
        .post(
            "/v1/invitations/accept",
            Some(&dana_key),
            json!({"token": token}),
        )
        .await;
    assert_eq!(accepted.status, StatusCode::OK, "{:?}", accepted.body);
    assert_eq!(accepted.body["id"], org_id);
    assert_eq!(accepted.body["role"], "member");
    assert_eq!(
        app.state
            .store
            .get_account_membership(dana_id)
            .expect("membership"),
        (Some(org_id), pigeon_core::types::OrgRole::Member)
    );

    // The token is burned: a replay is not found, and the row is still listed as
    // history with its acceptance stamp.
    let replay = app
        .post(
            "/v1/invitations/accept",
            Some(&dana_key),
            json!({"token": token}),
        )
        .await;
    replay.assert_problem(StatusCode::NOT_FOUND, "not-found");
    let listed = app
        .get(
            &format!("/v1/orgs/{org_id}/invitations"),
            Some(&app.full_key),
        )
        .await;
    assert!(listed.body[0]["accepted_at"].as_str().is_some());
}

#[tokio::test]
async fn a_bootstrap_token_logs_a_new_member_in_exactly_once() {
    let app = TestApp::new();
    let org_id = app.create_org(&app.full_key, "Acme").await;
    let created = app
        .post(
            &format!("/v1/orgs/{org_id}/members"),
            Some(&app.full_key),
            json!({"email": "eli@acme.com"}),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    assert_eq!(created.body["member"]["role"], "member");
    let bootstrap = created.body["bootstrap_token"]
        .as_str()
        .expect("bootstrap token")
        .to_string();

    // The token is the second factor slot: without it the member has no TOTP, so
    // with it the login succeeds and sets a session cookie.
    let login = app
        .login(json!({"email": "eli@acme.com", "code": bootstrap}))
        .await;
    assert_eq!(login.status, StatusCode::OK, "{:?}", login.body);
    let cookie = session_cookie(&login);
    assert!(!cookie.is_empty());
    let page = app.get_with_session("/v1/orgs", &cookie).await;
    assert_eq!(page.status, StatusCode::OK, "{:?}", page.body);
    assert_eq!(page.body[0]["role"], "member");

    // Burning is real: the same token is refused on the next attempt.
    let replay = app
        .login(json!({"email": "eli@acme.com", "code": bootstrap}))
        .await;
    replay.assert_problem(StatusCode::UNAUTHORIZED, "unauthorized");

    // A code that matches no invitation is a failed login, not a silent success.
    let wrong = app
        .login(json!({"email": "owner@example.com", "code": "not-a-real-token"}))
        .await;
    wrong.assert_problem(StatusCode::UNAUTHORIZED, "unauthorized");
}

#[tokio::test]
async fn the_last_owner_cannot_be_demoted_and_members_cannot_administrate() {
    let app = TestApp::new();
    let org_id = app.create_org(&app.full_key, "Acme").await;
    let added = app
        .post(
            &format!("/v1/orgs/{org_id}/members"),
            Some(&app.full_key),
            json!({"email": "eli@acme.com", "role": "admin"}),
        )
        .await;
    assert_eq!(added.status, StatusCode::CREATED, "{:?}", added.body);
    let eli_id = added.body["member"]["account_id"]
        .as_i64()
        .expect("member id");
    // A key for the new member's own account: the routes below must judge *its*
    // role, not its credential's scopes.
    let eli_key = app.key_for_account(eli_id);

    // The only owner cannot step down: the organization would be unadministered.
    let demote = app
        .patch(
            &format!("/v1/orgs/{org_id}/members/{}", app.account_id),
            Some(&app.full_key),
            json!({"role": "admin"}),
        )
        .await;
    demote.assert_problem(StatusCode::CONFLICT, "last-owner");

    // An admin cannot grant or take away ownership, even though it may edit
    // members.
    let promote_self = app
        .patch(
            &format!("/v1/orgs/{org_id}/members/{eli_id}"),
            Some(&eli_key),
            json!({"role": "owner"}),
        )
        .await;
    promote_self.assert_problem(StatusCode::FORBIDDEN, "forbidden");

    // Once the admin is demoted to member, every administration route is closed.
    let demote_admin = app
        .patch(
            &format!("/v1/orgs/{org_id}/members/{eli_id}"),
            Some(&app.full_key),
            json!({"role": "member"}),
        )
        .await;
    assert_eq!(
        demote_admin.status,
        StatusCode::OK,
        "{:?}",
        demote_admin.body
    );
    let forbidden = app
        .get(&format!("/v1/orgs/{org_id}/members"), Some(&eli_key))
        .await;
    forbidden.assert_problem(StatusCode::FORBIDDEN, "forbidden");
    let forbidden_invite = app
        .post(
            &format!("/v1/orgs/{org_id}/invitations"),
            Some(&eli_key),
            json!({"email": "someone@acme.com"}),
        )
        .await;
    forbidden_invite.assert_problem(StatusCode::FORBIDDEN, "forbidden");

    // A member of no organization cannot use the endpoints as an existence oracle:
    // a foreign organization id and a nonexistent one answer identically.
    let foreign = app
        .get(
            &format!("/v1/orgs/{}/members", org_id + 999),
            Some(&eli_key),
        )
        .await;
    foreign.assert_problem(StatusCode::FORBIDDEN, "forbidden");
}

// ------------------------------------------------------------ organization domains

/// A DNS zone that answers TXT queries from a table and remembers what was asked.
///
/// Verification is the one place the API resolves a name, so the suite injects
/// this instead of reaching the network: a test that queried real DNS would be
/// slow, flaky and dependent on somebody else's zone.
#[derive(Debug, Default)]
struct TxtZone {
    records: Mutex<HashMap<String, Vec<String>>>,
    queries: Mutex<Vec<String>>,
    /// When true every lookup fails the way a resolver outage does.
    broken: bool,
}

impl TxtZone {
    /// A zone that fails every lookup.
    fn broken() -> Arc<Self> {
        Arc::new(Self {
            broken: true,
            ..Self::default()
        })
    }

    /// Publish (or replace) the TXT records of `name`.
    fn publish(&self, name: &str, values: &[&str]) {
        self.records.lock().expect("lock").insert(
            name.to_string(),
            values.iter().map(|value| value.to_string()).collect(),
        );
    }

    /// Every name looked up so far, in order.
    fn queries(&self) -> Vec<String> {
        self.queries.lock().expect("lock").clone()
    }
}

impl TxtResolver for TxtZone {
    fn txt<'a>(&'a self, name: &'a str) -> TxtFuture<'a> {
        Box::pin(async move {
            self.queries.lock().expect("lock").push(name.to_string());
            if self.broken {
                return Err(DnsError::new("the system resolver is unreachable"));
            }
            Ok(self
                .records
                .lock()
                .expect("lock")
                .get(name)
                .cloned()
                .unwrap_or_default())
        })
    }
}

/// A resolver that publishes nothing: the default for tests that are not about
/// verification, so no test ever reaches the real DNS.
#[derive(Debug)]
struct NoTxt;

impl TxtResolver for NoTxt {
    fn txt<'a>(&'a self, _name: &'a str) -> TxtFuture<'a> {
        Box::pin(async { Ok(Vec::new()) })
    }
}

/// A resolver that never answers within any sane bound: the verification
/// endpoint must cut it off with its application-level timeout and answer a
/// fast `503`, never hang (review advisory R4-003).
struct SlowTxt;

impl TxtResolver for SlowTxt {
    fn txt<'a>(&'a self, _name: &'a str) -> TxtFuture<'a> {
        Box::pin(async {
            tokio::time::sleep(std::time::Duration::from_secs(120)).await;
            Ok(Vec::new())
        })
    }
}

impl TestApp {
    /// The organization an account belongs to (the membership every org route is
    /// scoped by).
    fn org_of(&self, account_id: i64) -> i64 {
        self.state
            .store
            .get_account_membership(account_id)
            .expect("membership")
            .0
            .expect("the account belongs to an organization")
    }

    /// Claim `name` for `org_id` and return the created body.
    async fn claim_domain(&self, org_id: i64, key: &str, name: &str) -> Response {
        self.post(
            &format!("/v1/orgs/{org_id}/domains"),
            Some(key),
            json!({"name": name}),
        )
        .await
    }

    /// The verification token of a freshly created claim.
    fn claim_token(response: &Response) -> String {
        let value = response.body["verification"]["value"]
            .as_str()
            .expect("the claim carries the TXT value");
        value
            .strip_prefix("pigeon-org-verification=")
            .expect("the documented prefix")
            .to_string()
    }
}

#[tokio::test]
async fn an_org_admin_claims_a_domain_and_gets_the_txt_record_to_publish() {
    let app = TestApp::new();
    let org_id = app.create_org(&app.full_key, "Acme").await;

    let created = app
        .claim_domain(org_id, &app.full_key, "  ACME.com.  ")
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    assert_eq!(
        created.body["domain"]["name"], "acme.com",
        "the claim is stored in the form a lookup will use"
    );
    assert_eq!(created.body["domain"]["org_id"], org_id);
    assert_eq!(created.body["domain"]["verified"], false);
    let record = &created.body["verification"];
    assert_eq!(record["type"], "TXT");
    assert_eq!(record["host"], "_pigeon-org.acme.com");
    assert_eq!(
        TestApp::claim_token(&created).len(),
        43,
        "32 random bytes as unpadded base64url"
    );

    // The listing is the organization's and never carries the token.
    let listing = app
        .get(&format!("/v1/orgs/{org_id}/domains"), Some(&app.full_key))
        .await;
    assert_eq!(listing.status, StatusCode::OK, "{:?}", listing.body);
    assert_eq!(listing.body.as_array().expect("array").len(), 1);
    assert_eq!(listing.body[0]["name"], "acme.com");
    assert_eq!(listing.body[0]["verified"], false);
    assert!(
        listing.body[0].get("verification_token").is_none(),
        "a listing must not hand the token around: {}",
        listing.body
    );

    // A name that is not a domain is a validation problem, never a claim.
    let invalid = app.claim_domain(org_id, &app.full_key, "localhost").await;
    invalid.assert_problem(StatusCode::UNPROCESSABLE_ENTITY, "validation");
    assert_eq!(invalid.body["errors"][0]["field"], "name");

    // Deleting releases the claim; a second delete is a 404.
    let deleted = app
        .delete(
            &format!("/v1/orgs/{org_id}/domains/acme.com"),
            Some(&app.full_key),
        )
        .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{:?}", deleted.body);
    let empty = app
        .get(&format!("/v1/orgs/{org_id}/domains"), Some(&app.full_key))
        .await;
    assert_eq!(empty.body.as_array().expect("array").len(), 0);
    let gone = app
        .delete(
            &format!("/v1/orgs/{org_id}/domains/acme.com"),
            Some(&app.full_key),
        )
        .await;
    gone.assert_problem(StatusCode::NOT_FOUND, "not-found");
}

#[tokio::test]
async fn org_domains_are_administered_by_an_admin_only() {
    let app = TestApp::new();
    let (member_id, member_key) = app.org_member("boss@acme.com", "dana@acme.com").await;
    let org_id = app.org_of(member_id);
    let base = format!("/v1/orgs/{org_id}/domains");
    let verify = format!("{base}/acme.com/verify");

    // A plain member administers nothing: claiming a domain decides which tenant
    // owns it, which is an owner/admin decision.
    for (method, path, body) in [
        (Method::GET, base.clone(), None),
        (
            Method::POST,
            base.clone(),
            Some(json!({"name": "acme.com"})),
        ),
        (Method::POST, verify.clone(), Some(json!({}))),
        (Method::DELETE, format!("{base}/acme.com"), None),
    ] {
        let response = app
            .call(build(method, &path, Some(&member_key), body, &[]))
            .await;
        response.assert_problem(StatusCode::FORBIDDEN, "forbidden");
    }

    // Anonymous callers are refused by the scope gate before any handler runs.
    let anonymous = app.get(&base, None).await;
    anonymous.assert_problem(StatusCode::UNAUTHORIZED, "unauthorized");

    // A foreign organization id answers exactly like a nonexistent one: the
    // membership check runs before the organization is loaded.
    let foreign = app
        .get(
            &format!("/v1/orgs/{}/domains", org_id + 999),
            Some(&member_key),
        )
        .await;
    foreign.assert_problem(StatusCode::FORBIDDEN, "forbidden");
}

#[tokio::test]
async fn a_domain_belongs_to_one_organization() {
    let app = TestApp::new();
    let acme = app.create_org(&app.full_key, "Acme").await;
    let first = app.claim_domain(acme, &app.full_key, "acme.com").await;
    assert_eq!(first.status, StatusCode::CREATED, "{:?}", first.body);

    let (_, other_key) = app.account_with_key("boss@other.com");
    let other = app.create_org(&other_key, "Other").await;
    let conflict = app.claim_domain(other, &other_key, "acme.com").await;
    conflict.assert_problem(StatusCode::CONFLICT, "conflict");

    // The first claim is untouched, and the second organization lists nothing.
    let owned = app
        .get(&format!("/v1/orgs/{acme}/domains"), Some(&app.full_key))
        .await;
    assert_eq!(owned.body.as_array().expect("array").len(), 1);
    assert_eq!(owned.body[0]["org_id"], acme);
    let none = app
        .get(&format!("/v1/orgs/{other}/domains"), Some(&other_key))
        .await;
    assert_eq!(none.body.as_array().expect("array").len(), 0);

    // Verification is not a claim oracle either: the second organization cannot
    // verify (or read) a claim it does not hold, and the answer is the same as for
    // a domain nobody claimed.
    let foreign_verify = app
        .post(
            &format!("/v1/orgs/{other}/domains/acme.com/verify"),
            Some(&other_key),
            json!({}),
        )
        .await;
    foreign_verify.assert_problem(StatusCode::NOT_FOUND, "not-found");
    let still_owned = app
        .get(&format!("/v1/orgs/{acme}/domains"), Some(&app.full_key))
        .await;
    assert_eq!(
        still_owned.body[0]["verified"], false,
        "another organization's verification attempt must change nothing: {}",
        still_owned.body
    );
}

#[tokio::test]
async fn a_claim_is_verified_only_when_its_txt_record_is_published() {
    let zone = Arc::new(TxtZone::default());
    let app = TestApp::with_txt(ApiConfig::default(), zone.clone());
    let org_id = app.create_org(&app.full_key, "Acme").await;
    let created = app.claim_domain(org_id, &app.full_key, "acme.com").await;
    let token = TestApp::claim_token(&created);
    let verify_path = format!("/v1/orgs/{org_id}/domains/acme.com/verify");
    let list_path = format!("/v1/orgs/{org_id}/domains");

    // Nothing published: the claim stays unverified and the answer names the
    // record that is missing.
    let missing = app.post(&verify_path, Some(&app.full_key), json!({})).await;
    missing.assert_problem(StatusCode::UNPROCESSABLE_ENTITY, "validation");
    assert_eq!(missing.body["errors"][0]["code"], "unverified");
    assert!(
        missing.body["errors"][0]["message"]
            .as_str()
            .expect("message")
            .contains("_pigeon-org.acme.com"),
        "the problem names the host to publish the record on: {}",
        missing.body
    );
    assert!(
        !missing.body.to_string().contains(&token),
        "the verification token exists only in the creation response: {}",
        missing.body
    );
    assert_eq!(
        zone.queries(),
        vec!["_pigeon-org.acme.com".to_string()],
        "verification looks up the documented host"
    );
    let unverified = app.get(&list_path, Some(&app.full_key)).await;
    assert_eq!(unverified.body[0]["verified"], false);

    // Somebody else's token on the same host is not proof.
    zone.publish(
        "_pigeon-org.acme.com",
        &["v=spf1 -all", "pigeon-org-verification=not-my-token"],
    );
    let wrong = app.post(&verify_path, Some(&app.full_key), json!({})).await;
    wrong.assert_problem(StatusCode::UNPROCESSABLE_ENTITY, "validation");
    assert!(
        !wrong.body.to_string().contains(&token),
        "a wrong record must not leak the expected token: {}",
        wrong.body
    );

    // The published record verifies the claim, and a second check is idempotent.
    zone.publish(
        "_pigeon-org.acme.com",
        &[&format!("pigeon-org-verification={token}")],
    );
    let verified = app.post(&verify_path, Some(&app.full_key), json!({})).await;
    assert_eq!(verified.status, StatusCode::OK, "{:?}", verified.body);
    assert_eq!(verified.body["verified"], true);
    assert_eq!(verified.body["name"], "acme.com");
    let again = app.post(&verify_path, Some(&app.full_key), json!({})).await;
    assert_eq!(again.status, StatusCode::OK, "{:?}", again.body);
    assert_eq!(again.body["verified"], true);

    // An unclaimed domain has no claim to verify.
    let unknown = app
        .post(
            &format!("/v1/orgs/{org_id}/domains/ghost.example/verify"),
            Some(&app.full_key),
            json!({}),
        )
        .await;
    unknown.assert_problem(StatusCode::NOT_FOUND, "not-found");
}

#[tokio::test]
async fn a_resolver_failure_is_a_503_and_never_verifies_a_claim() {
    let zone = TxtZone::broken();
    let app = TestApp::with_txt(ApiConfig::default(), zone);
    let org_id = app.create_org(&app.full_key, "Acme").await;
    app.claim_domain(org_id, &app.full_key, "acme.com").await;

    let failed = app
        .post(
            &format!("/v1/orgs/{org_id}/domains/acme.com/verify"),
            Some(&app.full_key),
            json!({}),
        )
        .await;
    failed.assert_problem(StatusCode::SERVICE_UNAVAILABLE, "unavailable");

    let listing = app
        .get(&format!("/v1/orgs/{org_id}/domains"), Some(&app.full_key))
        .await;
    assert_eq!(
        listing.body[0]["verified"], false,
        "a resolver outage must never read as proof: {}",
        listing.body
    );
}

#[tokio::test]
async fn a_verification_lookup_that_never_answers_is_a_fast_503() {
    // Review advisory R4-003: the lookup is bounded by an application-level
    // timeout — an unreachable resolver answers `503` in seconds, not after the
    // resolver's full retry ladder.
    let started = std::time::Instant::now();
    let app = TestApp::with_txt(ApiConfig::default(), Arc::new(SlowTxt));
    let org_id = app.create_org(&app.full_key, "Acme").await;
    app.claim_domain(org_id, &app.full_key, "acme.com").await;

    let failed = app
        .post(
            &format!("/v1/orgs/{org_id}/domains/acme.com/verify"),
            Some(&app.full_key),
            json!({}),
        )
        .await;
    failed.assert_problem(StatusCode::SERVICE_UNAVAILABLE, "unavailable");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(30),
        "the application timeout must cut the lookup, not wait out the resolver: {:?}",
        started.elapsed()
    );
}

/// A raw SMTP dialogue: enough to drive the inbound server from a test.
struct SmtpClient {
    reader: tokio::io::BufReader<tokio::net::tcp::OwnedReadHalf>,
    writer: tokio::net::tcp::OwnedWriteHalf,
}

impl SmtpClient {
    async fn connect(address: std::net::SocketAddr) -> Self {
        let stream = tokio::net::TcpStream::connect(address)
            .await
            .expect("connect to the inbound server");
        let (reader, writer) = stream.into_split();
        let mut client = Self {
            reader: tokio::io::BufReader::new(reader),
            writer,
        };
        assert_eq!(client.read_reply().await.0, 220, "banner");
        client
    }

    /// Read one reply, joining a multi-line reply into one string.
    async fn read_reply(&mut self) -> (u16, String) {
        let mut lines: Vec<String> = Vec::new();
        loop {
            use tokio::io::AsyncBufReadExt;
            let mut line = String::new();
            let read = self.reader.read_line(&mut line).await.expect("read reply");
            assert_ne!(read, 0, "the server closed during the dialogue");
            let line = line.trim_end_matches(['\r', '\n']).to_string();
            let code: u16 = line
                .get(..3)
                .and_then(|prefix| prefix.parse().ok())
                .unwrap_or_else(|| panic!("reply without a code: {line:?}"));
            let last = line.len() == 3 || line.as_bytes().get(3) == Some(&b' ');
            lines.push(line.get(4..).unwrap_or_default().to_string());
            if last {
                return (code, lines.join(" | "));
            }
        }
    }

    async fn command(&mut self, line: &str) -> (u16, String) {
        use tokio::io::AsyncWriteExt;
        self.writer
            .write_all(format!("{line}\r\n").as_bytes())
            .await
            .expect("write command");
        self.writer.flush().await.expect("flush");
        self.read_reply().await
    }

    /// Run `EHLO`/`MAIL`/`RCPT`/`DATA` and return the reply to the message data.
    ///
    /// For a recipient this deployment resolves — an ordinary mailbox, a sender
    /// alias, or a catch-all `route`/`discard` domain — `RCPT` answers `250`
    /// before `DATA`, because locality is decided at `RCPT` time (issue #112). A
    /// recipient nobody hosts is refused right there, so that case drives the
    /// commands itself instead of calling this helper.
    async fn deliver(&mut self, from: &str, to: &str, body: &str) -> (u16, String) {
        assert_eq!(self.command("EHLO test.local").await.0, 250);
        assert_eq!(self.command(&format!("MAIL FROM:<{from}>")).await.0, 250);
        let (rcpt_code, rcpt_text) = self.command(&format!("RCPT TO:<{to}>")).await;
        assert_eq!(
            rcpt_code, 250,
            "RCPT is accepted for a hosted recipient before DATA (issue #112): {rcpt_text}"
        );
        assert_eq!(self.command("DATA").await.0, 354);
        use tokio::io::AsyncWriteExt;
        self.writer
            .write_all(format!("{body}\r\n.\r\n").as_bytes())
            .await
            .expect("write data");
        self.writer.flush().await.expect("flush");
        self.read_reply().await
    }
}

/// Start the real inbound server against the app's own store and database.
async fn start_inbound(app: &TestApp) -> (std::net::SocketAddr, tokio::sync::oneshot::Sender<()>) {
    let server = std::sync::Arc::new(pigeon_smtp::InboundSmtpServer::new(
        std::sync::Arc::clone(&app.state.store),
        std::sync::Arc::clone(&app.state.db),
        std::sync::Arc::clone(&app.state.master_key),
        pigeon_smtp::ServerConfig::default(),
    ));
    let (listener, address) = server.bind("127.0.0.1:0").await.expect("bind");
    let (stop, stopped) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        server
            .serve_with_shutdown(listener, async {
                let _ = stopped.await;
            })
            .await;
    });
    (address, stop)
}

async fn inbox_subjects(app: &TestApp, account_id: i64) -> Vec<String> {
    app.state
        .store
        .list_folder(account_id, pigeon_core::MessageFolder::Inbox, 50, 0)
        .expect("inbox")
        .into_iter()
        .map(|row| row.subject)
        .collect()
}

/// `PUT /v1/catchall/{domain}` with an action, as the contract now shapes it.
async fn put_catchall(app: &TestApp, key: &str, domain: &str, action: &str) -> Response {
    app.call(build(
        Method::PUT,
        &format!("/v1/catchall/{domain}"),
        Some(key),
        Some(json!({ "action": action })),
        &[],
    ))
    .await
}

/// Assign one account to a domain's catch-all.
async fn assign_catchall(app: &TestApp, key: &str, domain: &str, account_id: i64) -> Response {
    app.call(build(
        Method::POST,
        &format!("/v1/catchall/{domain}/assign"),
        Some(key),
        Some(json!({ "account_id": account_id })),
        &[],
    ))
    .await
}

#[tokio::test]
async fn catchall_route_copies_the_mail_to_every_assignee() {
    let app = TestApp::new();
    let (second_id, _) = app.account_with_key("second@example.com");

    let rule = put_catchall(&app, &app.full_key, "example.com", "route").await;
    assert_eq!(rule.status, StatusCode::OK, "{:?}", rule.body);
    assert_eq!(rule.body["domain"], "example.com");
    assert_eq!(rule.body["action"], "route");

    // Two mailboxes hold the same catch-all; a third assignment is a conflict.
    for account_id in [app.account_id, second_id] {
        let assigned = assign_catchall(&app, &app.full_key, "example.com", account_id).await;
        assert_eq!(assigned.status, StatusCode::OK, "{:?}", assigned.body);
    }
    let assignees = app.get("/v1/catchall", Some(&app.full_key)).await;
    assert_eq!(assignees.status, StatusCode::OK, "{:?}", assignees.body);
    let assignments = assignees.body[0]["assignments"]
        .as_array()
        .expect("assignments");
    assert_eq!(assignments.len(), 2, "{:?}", assignees.body);
    assert!(assignments.iter().all(|row| row["paused"] == false));
    assert_eq!(assignments[0]["email"], "owner@example.com");

    let duplicate = assign_catchall(&app, &app.full_key, "example.com", second_id).await;
    duplicate.assert_problem(StatusCode::CONFLICT, "conflict");

    // A mailbox of another domain cannot hold this catch-all.
    let (elsewhere_id, _) = app.account_with_key("dana@other.example");
    let mismatched = assign_catchall(&app, &app.full_key, "example.com", elsewhere_id).await;
    mismatched.assert_problem(StatusCode::UNPROCESSABLE_ENTITY, "validation");
    assert_eq!(mismatched.body["errors"][0]["field"], "account_id");
    let unknown = assign_catchall(&app, &app.full_key, "example.com", 9_999).await;
    unknown.assert_problem(StatusCode::NOT_FOUND, "not-found");

    let (address, stop) = start_inbound(&app).await;
    let mut client = SmtpClient::connect(address).await;
    let (code, text) = client
        .deliver(
            "dana@example.org",
            "nobody-here@example.com",
            "Subject: hello catch-all\r\nFrom: dana@example.org\r\n\r\nbody",
        )
        .await;
    assert_eq!(code, 250, "{text}");
    assert!(text.contains("queued as"), "{text}");

    // Every assignee gets its own copy, marked with the address it arrived for.
    for account_id in [app.account_id, second_id] {
        let rows = app
            .state
            .store
            .list_folder(account_id, pigeon_core::MessageFolder::Inbox, 10, 0)
            .expect("inbox");
        assert_eq!(rows.len(), 1, "account {account_id}: {rows:?}");
        assert_eq!(rows[0].subject, "hello catch-all");
        assert_eq!(
            rows[0].delivered_for.as_deref(),
            Some("nobody-here@example.com"),
            "the copy records the address it was delivered for"
        );
        assert_eq!(
            rows[0]
                .to_addrs
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            vec!["nobody-here@example.com"]
        );
        let events = app.state.store.list_events(rows[0].id).expect("events");
        assert!(
            events[0].1.contains("via=catchall"),
            "the delivery event records why it arrived: {:?}",
            events[0]
        );
        assert!(
            events[0]
                .1
                .contains("delivered_for=nobody-here@example.com"),
            "{:?}",
            events[0]
        );
    }

    // A recipient of a domain without a rule is refused at `RCPT` time, so the
    // body is never uploaded (issue #112). The refusal moved earlier; the
    // outcome is the same ordinary 550.
    let mut client = SmtpClient::connect(address).await;
    assert_eq!(client.command("EHLO test.local").await.0, 250);
    assert_eq!(client.command("MAIL FROM:<dana@example.org>").await.0, 250);
    let (code, text) = client.command("RCPT TO:<nobody@unmanaged.example>").await;
    assert_eq!(code, 550, "an unmanaged domain is refused at RCPT: {text}");
    assert!(text.contains("5.1.1"), "{text}");
    // No accepted recipient: `DATA` is a sequence error, never a data phase.
    assert_eq!(client.command("DATA").await.0, 503);
    let _ = stop.send(());

    // And it stored nothing: the only copies are the two catch-all ones above.
    for account_id in [app.account_id, second_id] {
        let rows = app
            .state
            .store
            .list_folder(account_id, pigeon_core::MessageFolder::Inbox, 10, 0)
            .expect("inbox");
        assert_eq!(
            rows.len(),
            1,
            "a refused recipient stores nothing for account {account_id}: {rows:?}"
        );
    }
}

#[tokio::test]
async fn catchall_discard_accepts_and_stores_nothing() {
    let app = TestApp::new();
    let rule = put_catchall(&app, &app.full_key, "example.com", "discard").await;
    assert_eq!(rule.status, StatusCode::OK, "{:?}", rule.body);
    assert_eq!(rule.body["action"], "discard");
    assert!(
        rule.body.get("assignments").is_none(),
        "a discard rule names nobody: {:?}",
        rule.body
    );

    let (address, stop) = start_inbound(&app).await;
    let mut client = SmtpClient::connect(address).await;
    let (code, text) = client
        .deliver(
            "dana@example.org",
            "made-up@example.com",
            "Subject: discarded\r\n\r\nbody",
        )
        .await;
    // Accepted on purpose: a 550 here would tell the sender the address is
    // fictional, which is exactly what a catch-all exists to hide.
    assert_eq!(code, 250, "{text}");
    let _ = stop.send(());

    assert!(
        inbox_subjects(&app, app.account_id).await.is_empty(),
        "a discarded message is not stored anywhere"
    );

    // Removing the rule makes the same address a 550 again (answered at RCPT,
    // before any body is uploaded: issue #112).
    let deleted = app
        .delete("/v1/catchall/example.com", Some(&app.full_key))
        .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{:?}", deleted.body);
    let missing = app
        .delete("/v1/catchall/example.com", Some(&app.full_key))
        .await;
    missing.assert_problem(StatusCode::NOT_FOUND, "not-found");
}

#[tokio::test]
async fn catchall_pause_is_per_member_and_an_admin_can_force_a_resume() {
    let app = TestApp::new();
    let (member_id, member_key) = app
        .org_member("team-lead@example.com", "eli@example.com")
        .await;
    put_catchall(&app, &app.full_key, "example.com", "route").await;

    // Pausing before holding anything is a conflict, not a silent no-op.
    let never_assigned = app
        .post("/v1/catchall/me/pause", Some(&member_key), json!({}))
        .await;
    never_assigned.assert_problem(StatusCode::CONFLICT, "conflict");

    assign_catchall(&app, &app.full_key, "example.com", app.account_id).await;
    let paused = app
        .post("/v1/catchall/me/pause", Some(&app.full_key), json!({}))
        .await;
    assert_eq!(paused.status, StatusCode::OK, "{:?}", paused.body);
    assert_eq!(paused.body["paused"], true);
    assert_eq!(paused.body["email"], "owner@example.com");

    // A paused copy is not delivered, and the message is still accepted.
    let (address, stop) = start_inbound(&app).await;
    let mut client = SmtpClient::connect(address).await;
    let (code, text) = client
        .deliver(
            "dana@example.org",
            "nobody-here@example.com",
            "Subject: while paused\r\n\r\nbody",
        )
        .await;
    assert_eq!(code, 250, "{text}");
    assert!(
        inbox_subjects(&app, app.account_id).await.is_empty(),
        "a paused assignee receives nothing"
    );

    let resumed = app
        .post("/v1/catchall/me/resume", Some(&app.full_key), json!({}))
        .await;
    assert_eq!(resumed.status, StatusCode::OK, "{:?}", resumed.body);
    assert_eq!(resumed.body["paused"], false);

    // The member holds nothing yet, so their listing is empty rather than a 403.
    let member_view = app.get("/v1/catchall", Some(&member_key)).await;
    assert_eq!(member_view.status, StatusCode::OK, "{:?}", member_view.body);
    assert_eq!(member_view.body.as_array().expect("array").len(), 0);

    // The admin force: assign the member, then pause and resume them.
    assign_catchall(&app, &app.full_key, "example.com", member_id).await;
    let forced = app
        .patch(
            &format!("/v1/catchall/example.com/assignments/{member_id}"),
            Some(&app.full_key),
            json!({"paused": true}),
        )
        .await;
    assert_eq!(forced.status, StatusCode::OK, "{:?}", forced.body);
    assert_eq!(forced.body["paused"], true);
    let forced_back = app
        .patch(
            &format!("/v1/catchall/example.com/assignments/{member_id}"),
            Some(&app.full_key),
            json!({"paused": false}),
        )
        .await;
    assert_eq!(forced_back.status, StatusCode::OK, "{:?}", forced_back.body);
    assert_eq!(forced_back.body["paused"], false);

    // The member now sees exactly their own row.
    let member_view = app.get("/v1/catchall", Some(&member_key)).await;
    assert_eq!(member_view.status, StatusCode::OK, "{:?}", member_view.body);
    let own = member_view.body.as_array().expect("array");
    assert_eq!(own.len(), 1);
    assert_eq!(own[0]["assignments"].as_array().expect("rows").len(), 1);
    assert_eq!(own[0]["assignments"][0]["account_id"], member_id);

    // Removing the assignment stops delivery and the self-service pause.
    let removed = app
        .delete(
            &format!("/v1/catchall/example.com/assign/{member_id}"),
            Some(&app.full_key),
        )
        .await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT, "{:?}", removed.body);
    let gone = app
        .post("/v1/catchall/me/pause", Some(&member_key), json!({}))
        .await;
    gone.assert_problem(StatusCode::CONFLICT, "conflict");

    // And the message sent while the owner was paused is still the only one: the
    // resumed owner receives the next message, nobody receives the old one.
    let mut client = SmtpClient::connect(address).await;
    let (code, text) = client
        .deliver(
            "dana@example.org",
            "another-ghost@example.com",
            "Subject: after resume\r\n\r\nbody",
        )
        .await;
    assert_eq!(code, 250, "{text}");
    assert_eq!(
        inbox_subjects(&app, app.account_id).await,
        vec!["after resume".to_string()]
    );
    assert!(
        inbox_subjects(&app, member_id).await.is_empty(),
        "an unassigned mailbox receives nothing"
    );
    let _ = stop.send(());
}

#[tokio::test]
async fn catchall_rules_require_a_real_domain_and_an_admin() {
    let app = TestApp::new();

    let discard_with_target = app
        .call(build(
            Method::PUT,
            "/v1/catchall/example.com",
            Some(&app.full_key),
            Some(json!({"action": "discard", "target_account_id": app.account_id})),
            &[],
        ))
        .await;
    discard_with_target.assert_problem(StatusCode::UNPROCESSABLE_ENTITY, "validation");

    // The domain itself is validated, and an unknown action is a 422.
    let bad_domain = put_catchall(&app, &app.full_key, "not-a-domain", "discard").await;
    bad_domain.assert_problem(StatusCode::UNPROCESSABLE_ENTITY, "validation");
    let bad_action = put_catchall(&app, &app.full_key, "example.com", "bounce").await;
    bad_action.assert_problem(StatusCode::UNPROCESSABLE_ENTITY, "validation");

    // A plain member may not change the domain decision, and may not assign.
    let (member_id, member_key) = app
        .org_member("lead@other.example", "eli@other.example")
        .await;
    let forbidden = put_catchall(&app, &member_key, "other.example", "discard").await;
    forbidden.assert_problem(StatusCode::FORBIDDEN, "forbidden");
    let forbidden_assign = assign_catchall(&app, &member_key, "other.example", member_id).await;
    forbidden_assign.assert_problem(StatusCode::FORBIDDEN, "forbidden");
}

// ---------------------------------------------------------------------------
// Sender aliases
// ---------------------------------------------------------------------------

#[tokio::test]
async fn sender_aliases_are_free_addresses_an_admin_shares() {
    let app = TestApp::new();

    // A free address on a served domain: created by the owner, `201`.
    let created = app
        .post(
            "/v1/aliases",
            Some(&app.full_key),
            json!({"address": "Sales@Example.com"}),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.body);
    assert_eq!(
        created.body["address"], "sales@example.com",
        "the stored alias is normalized"
    );
    assert_eq!(created.body["domain"], "example.com");
    let alias_id = created.body["id"].as_i64().expect("alias id");

    // Collisions and nonsense are refused with distinct answers.
    let duplicate = app
        .post(
            "/v1/aliases",
            Some(&app.full_key),
            json!({"address": "sales@example.com"}),
        )
        .await;
    duplicate.assert_problem(StatusCode::CONFLICT, "conflict");
    let owned_by_an_account = app
        .post(
            "/v1/aliases",
            Some(&app.full_key),
            json!({"address": "owner@example.com"}),
        )
        .await;
    owned_by_an_account.assert_problem(StatusCode::UNPROCESSABLE_ENTITY, "validation");
    assert_eq!(owned_by_an_account.body["errors"][0]["field"], "address");
    let foreign_domain = app
        .post(
            "/v1/aliases",
            Some(&app.full_key),
            json!({"address": "sales@elsewhere.example"}),
        )
        .await;
    foreign_domain.assert_problem(StatusCode::UNPROCESSABLE_ENTITY, "validation");
    let not_an_address = app
        .post(
            "/v1/aliases",
            Some(&app.full_key),
            json!({"address": "sales"}),
        )
        .await;
    not_an_address.assert_problem(StatusCode::UNPROCESSABLE_ENTITY, "validation");

    // A member may read their own list and nothing else.
    let (member_id, member_key) = app
        .org_member("team-lead@example.com", "eli@example.com")
        .await;
    let member_create = app
        .post(
            "/v1/aliases",
            Some(&member_key),
            json!({"address": "soporte@example.com"}),
        )
        .await;
    member_create.assert_problem(StatusCode::FORBIDDEN, "forbidden");
    let member_list = app.get("/v1/aliases", Some(&member_key)).await;
    assert_eq!(member_list.status, StatusCode::OK, "{:?}", member_list.body);
    assert_eq!(member_list.body.as_array().expect("array").len(), 0);

    // Assigning shares the address; assigning twice is a conflict.
    let assigned = app
        .post(
            &format!("/v1/aliases/{alias_id}/assign"),
            Some(&app.full_key),
            json!({"account_id": member_id}),
        )
        .await;
    assert_eq!(assigned.status, StatusCode::OK, "{:?}", assigned.body);
    assert_eq!(assigned.body["assignments"][0]["account_id"], member_id);
    assert_eq!(assigned.body["assignments"][0]["email"], "eli@example.com");
    let again = app
        .post(
            &format!("/v1/aliases/{alias_id}/assign"),
            Some(&app.full_key),
            json!({"account_id": member_id}),
        )
        .await;
    again.assert_problem(StatusCode::CONFLICT, "conflict");

    // The member now sees it: this is the compose-box list.
    let mine = app.get("/v1/aliases?mine=1", Some(&member_key)).await;
    assert_eq!(mine.status, StatusCode::OK, "{:?}", mine.body);
    assert_eq!(mine.body.as_array().expect("array").len(), 1);
    assert_eq!(mine.body[0]["address"], "sales@example.com");

    // Unassigning stops it being theirs; deleting the alias removes it entirely.
    let unassigned = app
        .post(
            &format!("/v1/aliases/{alias_id}/unassign"),
            Some(&app.full_key),
            json!({"account_id": member_id}),
        )
        .await;
    assert_eq!(unassigned.status, StatusCode::OK, "{:?}", unassigned.body);
    assert!(unassigned.body["assignments"]
        .as_array()
        .expect("array")
        .is_empty());
    let unassigned_again = app
        .post(
            &format!("/v1/aliases/{alias_id}/unassign"),
            Some(&app.full_key),
            json!({"account_id": member_id}),
        )
        .await;
    unassigned_again.assert_problem(StatusCode::NOT_FOUND, "not-found");

    let deleted = app
        .delete(&format!("/v1/aliases/{alias_id}"), Some(&app.full_key))
        .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{:?}", deleted.body);
    let deleted_again = app
        .delete(&format!("/v1/aliases/{alias_id}"), Some(&app.full_key))
        .await;
    deleted_again.assert_problem(StatusCode::NOT_FOUND, "not-found");
}

#[tokio::test]
async fn a_member_account_cannot_take_a_sender_alias_address() {
    let app = TestApp::new();
    let org_id = app.create_org(&app.full_key, "Acme").await;
    let alias = app
        .post(
            "/v1/aliases",
            Some(&app.full_key),
            json!({"address": "sales@example.com"}),
        )
        .await;
    assert_eq!(alias.status, StatusCode::CREATED, "{:?}", alias.body);
    let alias_id = alias.body["id"].as_i64().expect("alias id");

    // The invariant: an address is either a mailbox or an alias, never both. A
    // mailbox on top of an alias would divert the shared address into one inbox.
    let refused = app
        .post(
            &format!("/v1/orgs/{org_id}/members"),
            Some(&app.full_key),
            json!({"email": "sales@example.com", "display_name": "Sales", "role": "member"}),
        )
        .await;
    refused.assert_problem(StatusCode::CONFLICT, "conflict");
    assert!(
        refused.body["detail"]
            .as_str()
            .is_some_and(|detail| detail.contains("sender alias")),
        "the detail has to say why: {:?}",
        refused.body
    );

    // Nothing was created, and the alias still owns the address.
    let members = app
        .get(&format!("/v1/orgs/{org_id}/members"), Some(&app.full_key))
        .await;
    assert_eq!(members.status, StatusCode::OK, "{:?}", members.body);
    let listed = members.body.as_array().expect("members");
    assert_eq!(listed.len(), 1, "only the owner exists: {listed:?}");
    assert!(
        listed
            .iter()
            .all(|member| member["email"] != "sales@example.com"),
        "{listed:?}"
    );
    assert!(
        app.state
            .store
            .get_account_by_email("sales@example.com")
            .expect("lookup")
            .is_none(),
        "no mailbox took the alias address"
    );

    // Delivery is not diverted: mail to the alias still goes to its holders, and
    // to nobody else.
    app.post(
        &format!("/v1/aliases/{alias_id}/assign"),
        Some(&app.full_key),
        json!({"account_id": app.account_id}),
    )
    .await;
    let (address, stop) = start_inbound(&app).await;
    let mut client = SmtpClient::connect(address).await;
    let (code, text) = client
        .deliver(
            "dana@example.org",
            "sales@example.com",
            "Subject: sigue siendo alias\r\n\r\nbody",
        )
        .await;
    assert_eq!(code, 250, "{text}");
    let _ = stop.send(());
    let inbox = app
        .state
        .store
        .list_folder(app.account_id, pigeon_core::MessageFolder::Inbox, 10, 0)
        .expect("inbox");
    assert_eq!(inbox.len(), 1, "{inbox:?}");
    assert_eq!(inbox[0].delivered_for.as_deref(), Some("sales@example.com"));

    // A genuine duplicate mailbox is still a `409`, with its own detail: the two
    // collisions are distinguishable for whoever has to fix them.
    let duplicate = app
        .post(
            &format!("/v1/orgs/{org_id}/members"),
            Some(&app.full_key),
            json!({"email": "owner@example.com", "role": "member"}),
        )
        .await;
    duplicate.assert_problem(StatusCode::CONFLICT, "conflict");
    assert!(
        duplicate.body["detail"]
            .as_str()
            .is_some_and(|detail| detail.contains("already has an account")),
        "{:?}",
        duplicate.body
    );
}

#[tokio::test]
async fn a_catchall_assignment_without_a_rule_is_a_404_and_changes_nothing() {
    let app = TestApp::new();

    // The rule is the domain decision; an assignment it can never apply to would
    // be a grant the listing shows and delivery ignores.
    let refused = assign_catchall(&app, &app.full_key, "example.com", app.account_id).await;
    refused.assert_problem(StatusCode::NOT_FOUND, "not-found");
    assert!(
        refused.body["detail"]
            .as_str()
            .is_some_and(|detail| detail.contains("no catch-all rule")),
        "{:?}",
        refused.body
    );

    // Nothing persisted: the refused call must not leave a row the next listing
    // would report.
    let listed = app.get("/v1/catchall", Some(&app.full_key)).await;
    assert_eq!(listed.status, StatusCode::OK, "{:?}", listed.body);
    assert!(
        listed.body.as_array().expect("array").is_empty(),
        "{:?}",
        listed.body
    );
    assert!(
        app.state
            .store
            .list_catchall_assignments()
            .expect("assignments")
            .is_empty(),
        "a refused assignment writes no row"
    );

    // With the rule in place the same call succeeds.
    let rule = put_catchall(&app, &app.full_key, "example.com", "route").await;
    assert_eq!(rule.status, StatusCode::OK, "{:?}", rule.body);
    let assigned = assign_catchall(&app, &app.full_key, "example.com", app.account_id).await;
    assert_eq!(assigned.status, StatusCode::OK, "{:?}", assigned.body);
    assert_eq!(
        assigned.body["assignments"][0]["account_id"],
        app.account_id
    );
}

#[tokio::test]
async fn the_alias_self_view_needs_send_scope_and_the_mutations_need_full() {
    let app = TestApp::new();
    let send_key = app.key_with(&[ApiKeyScope::Send], false);

    // The compose box asks with a `send` key: the self view must answer it.
    let mine = app.get("/v1/aliases?mine=1", Some(&send_key)).await;
    assert_eq!(mine.status, StatusCode::OK, "{:?}", mine.body);

    // Creating one is account administration, not a send.
    let refused = app
        .post(
            "/v1/aliases",
            Some(&send_key),
            json!({"address": "sales@example.com"}),
        )
        .await;
    refused.assert_problem(StatusCode::FORBIDDEN, "forbidden");

    // The member's own pause switch is `send` too (it changes where their mail
    // lands, but only their own): it answers 409 for a caller holding nothing,
    // which is proof the scope gate let it through.
    let pause = app
        .post("/v1/catchall/me/pause", Some(&send_key), json!({}))
        .await;
    pause.assert_problem(StatusCode::CONFLICT, "conflict");
}

#[tokio::test]
async fn a_sender_may_only_send_as_itself_or_an_assigned_alias() {
    let app = TestApp::new();
    let (member_id, member_key) = app
        .org_member("team-lead@example.com", "eli@example.com")
        .await;

    let alias = app
        .post(
            "/v1/aliases",
            Some(&app.full_key),
            json!({"address": "sales@example.com"}),
        )
        .await;
    let alias_id = alias.body["id"].as_i64().expect("alias id");

    // Not assigned yet: the member cannot send as it.
    let refused = app
        .post(
            "/v1/emails",
            Some(&member_key),
            json!({
                "from": "sales@example.com",
                "to": ["carol@example.org"],
                "subject": "hi",
                "text": "x",
            }),
        )
        .await;
    refused.assert_problem(StatusCode::FORBIDDEN, "from-not-allowed");

    app.post(
        &format!("/v1/aliases/{alias_id}/assign"),
        Some(&app.full_key),
        json!({"account_id": member_id}),
    )
    .await;

    // Assigned: sending as the alias is allowed, in any letter case.
    let accepted = app
        .post(
            "/v1/emails",
            Some(&member_key),
            json!({
                "from": "Sales <Sales@Example.com>",
                "to": ["carol@example.org"],
                "subject": "from the alias",
                "text": "x",
            }),
        )
        .await;
    assert_eq!(accepted.status, StatusCode::ACCEPTED, "{:?}", accepted.body);
    let id = accepted.body["id"].as_str().expect("id");
    let view = app
        .get(&format!("/v1/emails/{id}"), Some(&member_key))
        .await;
    // The local part keeps the case the caller wrote (SMTP may treat it as
    // significant); only the domain is folded, which is what the check compared.
    assert_eq!(view.body["from"], "Sales@example.com");

    // Somebody else's address is still refused, alias or not.
    let stranger = app
        .post(
            "/v1/emails",
            Some(&member_key),
            json!({
                "from": "owner@example.com",
                "to": ["carol@example.org"],
                "subject": "spoof",
                "text": "x",
            }),
        )
        .await;
    stranger.assert_problem(StatusCode::FORBIDDEN, "from-not-allowed");
}

#[tokio::test]
async fn a_catchall_assignee_may_send_as_free_local_parts_on_that_domain() {
    let app = TestApp::new();
    let (member_id, member_key) = app
        .org_member("team-lead@example.com", "eli@example.com")
        .await;

    // The admin gives the member a catch-all copy on the org domain.
    let rule = put_catchall(&app, &app.full_key, "example.com", "route").await;
    assert_eq!(rule.status, StatusCode::OK, "{:?}", rule.body);
    let assigned = assign_catchall(&app, &app.full_key, "example.com", member_id).await;
    assert_eq!(assigned.status, StatusCode::OK, "{:?}", assigned.body);

    // Any free local part on the catch-all domain is now a permitted From.
    let accepted = app
        .post(
            "/v1/emails",
            Some(&member_key),
            json!({
                "from": "Maria <maria@example.com>",
                "to": ["carol@example.org"],
                "subject": "ad hoc identity",
                "text": "x",
            }),
        )
        .await;
    assert_eq!(accepted.status, StatusCode::ACCEPTED, "{:?}", accepted.body);

    // The comparison is on the normalized address: an uppercase local part
    // rides the same grant.
    let case_variant = app
        .post(
            "/v1/emails",
            Some(&member_key),
            json!({
                "from": "Maria <MARIA@example.com>",
                "to": ["carol@example.org"],
                "subject": "case variant",
                "text": "x",
            }),
        )
        .await;
    assert_eq!(
        case_variant.status,
        StatusCode::ACCEPTED,
        "{:?}",
        case_variant.body
    );

    // An address that already belongs to an account stays reserved: the
    // catch-all grant must not enable impersonating a real mailbox.
    let impersonated = app
        .post(
            "/v1/emails",
            Some(&member_key),
            json!({
                "from": "owner@example.com",
                "to": ["carol@example.org"],
                "subject": "spoof",
                "text": "x",
            }),
        )
        .await;
    impersonated.assert_problem(StatusCode::FORBIDDEN, "from-not-allowed");

    // The caller's own assigned alias keeps working — the alias grant allows
    // it, exactly as before; the wildcard is not involved.
    let alias = app
        .post(
            "/v1/aliases",
            Some(&app.full_key),
            json!({"address": "sales@example.com"}),
        )
        .await;
    let alias_id = alias.body["id"].as_i64().expect("alias id");
    app.post(
        &format!("/v1/aliases/{alias_id}/assign"),
        Some(&app.full_key),
        json!({"account_id": member_id}),
    )
    .await;
    let own_alias = app
        .post(
            "/v1/emails",
            Some(&member_key),
            json!({
                "from": "sales@example.com",
                "to": ["carol@example.org"],
                "subject": "own alias",
                "text": "x",
            }),
        )
        .await;
    assert_eq!(
        own_alias.status,
        StatusCode::ACCEPTED,
        "{:?}",
        own_alias.body
    );

    // A sender alias held by a DIFFERENT account is never covered by the
    // wildcard: the grant speaks for unclaimed addresses only.
    let other_alias = app
        .post(
            "/v1/aliases",
            Some(&app.full_key),
            json!({"address": "help@example.com"}),
        )
        .await;
    let other_alias_id = other_alias.body["id"].as_i64().expect("alias id");
    let (other_account_id, _) = app.account_with_key("holder@example.com");
    app.post(
        &format!("/v1/aliases/{other_alias_id}/assign"),
        Some(&app.full_key),
        json!({"account_id": other_account_id}),
    )
    .await;
    let aliased = app
        .post(
            "/v1/emails",
            Some(&member_key),
            json!({
                "from": "help@example.com",
                "to": ["carol@example.org"],
                "subject": "claimed elsewhere",
                "text": "x",
            }),
        )
        .await;
    aliased.assert_problem(StatusCode::FORBIDDEN, "from-not-allowed");

    // A member without a catch-all copy keeps today's rule: ad hoc addresses
    // are refused even on a domain the deployment serves and that has a rule —
    // the grant follows the assignment, not the domain rule.
    let (_, outsider_key) = app
        .org_member("other-boss@example.com", "pat@example.com")
        .await;
    let outsider = app
        .post(
            "/v1/emails",
            Some(&outsider_key),
            json!({
                "from": "nobody@example.com",
                "to": ["carol@example.org"],
                "subject": "no grant",
                "text": "x",
            }),
        )
        .await;
    outsider.assert_problem(StatusCode::FORBIDDEN, "from-not-allowed");

    // The grant is scoped to the assigned domain: a free address on ANOTHER
    // served domain is still refused (making the domain served by creating an
    // account on it does not widen the grant).
    app.account_with_key("clerk@example.net");
    let other_domain = app
        .post(
            "/v1/emails",
            Some(&member_key),
            json!({
                "from": "maria@example.net",
                "to": ["carol@example.org"],
                "subject": "other domain",
                "text": "x",
            }),
        )
        .await;
    other_domain.assert_problem(StatusCode::FORBIDDEN, "from-not-allowed");

    // The grant follows the assignment, not the domain's delivery action:
    // flipping the rule to discard stops inbound routing, not sending.
    let discard = put_catchall(&app, &app.full_key, "example.com", "discard").await;
    assert_eq!(discard.status, StatusCode::OK, "{:?}", discard.body);
    let while_discard = app
        .post(
            "/v1/emails",
            Some(&member_key),
            json!({
                "from": "maria@example.com",
                "to": ["carol@example.org"],
                "subject": "still granted",
                "text": "x",
            }),
        )
        .await;
    assert_eq!(
        while_discard.status,
        StatusCode::ACCEPTED,
        "{:?}",
        while_discard.body
    );

    // Revoking the assignment removes the wildcard grant; mail already sent
    // keeps its stored From.
    let revoke = app
        .delete(
            &format!("/v1/catchall/example.com/assign/{member_id}"),
            Some(&app.full_key),
        )
        .await;
    assert_eq!(revoke.status, StatusCode::NO_CONTENT, "{:?}", revoke.body);
    let after_revoke = app
        .post(
            "/v1/emails",
            Some(&member_key),
            json!({
                "from": "maria@example.com",
                "to": ["carol@example.org"],
                "subject": "revoked",
                "text": "x",
            }),
        )
        .await;
    after_revoke.assert_problem(StatusCode::FORBIDDEN, "from-not-allowed");
}

#[tokio::test]
async fn mail_to_an_alias_reaches_every_assignee_and_files_under_its_address() {
    let app = TestApp::new();
    let (second_id, _) = app.account_with_key("second@example.com");
    let alias = app
        .post(
            "/v1/aliases",
            Some(&app.full_key),
            json!({"address": "sales@example.com"}),
        )
        .await;
    let alias_id = alias.body["id"].as_i64().expect("alias id");
    for account_id in [app.account_id, second_id] {
        app.post(
            &format!("/v1/aliases/{alias_id}/assign"),
            Some(&app.full_key),
            json!({"account_id": account_id}),
        )
        .await;
    }

    let (address, stop) = start_inbound(&app).await;
    let mut client = SmtpClient::connect(address).await;
    let (code, text) = client
        .deliver(
            "dana@example.org",
            "sales@example.com",
            "Subject: pedido nuevo\r\nFrom: dana@example.org\r\n\r\nbody",
        )
        .await;
    assert_eq!(code, 250, "{text}");

    for account_id in [app.account_id, second_id] {
        let rows = app
            .state
            .store
            .list_folder(account_id, pigeon_core::MessageFolder::Inbox, 10, 0)
            .expect("inbox");
        assert_eq!(rows.len(), 1, "account {account_id}: {rows:?}");
        assert_eq!(rows[0].subject, "pedido nuevo");
        assert_eq!(rows[0].delivered_for.as_deref(), Some("sales@example.com"));
        let events = app.state.store.list_events(rows[0].id).expect("events");
        assert!(events[0].1.contains("via=alias"), "{:?}", events[0]);
    }

    // The pseudo-folder listing narrows the inbox to that address, and carries a
    // count so the sidebar can render it without a second request.
    let filtered = app
        .get(
            "/v1/messages?folder=inbox&delivered_for=sales@example.com",
            Some(&app.full_key),
        )
        .await;
    assert_eq!(filtered.status, StatusCode::OK, "{:?}", filtered.body);
    assert_eq!(filtered.body["page"]["total"], 1);
    assert_eq!(
        filtered.body["items"][0]["delivered_for"],
        "sales@example.com"
    );
    assert_eq!(
        filtered.body["delivered_for_counts"][0]["address"],
        "sales@example.com"
    );
    assert_eq!(filtered.body["delivered_for_counts"][0]["count"], 1);

    let empty = app
        .get(
            "/v1/messages?delivered_for=nobody@example.com",
            Some(&app.full_key),
        )
        .await;
    assert_eq!(empty.body["page"]["total"], 0);
    let invalid = app
        .get(
            "/v1/messages?delivered_for=not-an-address",
            Some(&app.full_key),
        )
        .await;
    invalid.assert_problem(StatusCode::UNPROCESSABLE_ENTITY, "validation");

    // Removing one holder stops that mailbox receiving the next one; the alias
    // itself keeps delivering to whoever is left.
    let removed = app
        .post(
            &format!("/v1/aliases/{alias_id}/unassign"),
            Some(&app.full_key),
            json!({"account_id": second_id}),
        )
        .await;
    assert_eq!(removed.status, StatusCode::OK, "{:?}", removed.body);
    let mut client = SmtpClient::connect(address).await;
    let (code, text) = client
        .deliver(
            "dana@example.org",
            "sales@example.com",
            "Subject: segunda orden\r\n\r\nbody",
        )
        .await;
    assert_eq!(code, 250, "{text}");
    assert_eq!(
        inbox_subjects(&app, app.account_id).await.len(),
        2,
        "the remaining holder keeps receiving"
    );
    assert_eq!(
        inbox_subjects(&app, second_id).await,
        vec!["pedido nuevo".to_string()],
        "the removed holder receives nothing new"
    );
    let _ = stop.send(());
}

// ---------------------------------------------------------------------------
// Layer 3 — WKD publication and honest e2e reporting
// ---------------------------------------------------------------------------

#[tokio::test]
async fn wkd_publishes_the_key_of_a_local_account_and_nothing_else() {
    let app = TestApp::new();

    let published = app
        .get("/.well-known/pigeon-pgp?email=owner%40example.com", None)
        .await;
    assert_eq!(published.status, StatusCode::OK, "{:?}", published.body);
    assert_eq!(
        published.headers[header::CONTENT_TYPE],
        "application/pgp-keys",
        "the published answer declares what it is"
    );
    let armor = published.body.as_str().expect("armored key");
    assert!(armor.starts_with("-----BEGIN PGP PUBLIC KEY BLOCK-----"));
    assert!(
        !armor.contains("PRIVATE KEY"),
        "a key directory publishes public halves only"
    );

    // The published key really is the account's key: the store agrees.
    let (stored, fingerprint) = app
        .state
        .store
        .get_pgp_public_by_email("owner@example.com")
        .expect("lookup")
        .expect("published row");
    assert_eq!(stored, armor);
    assert_eq!(fingerprint.len(), 40);

    // Addresses this instance does not serve publish nothing.
    let foreign = app
        .get("/.well-known/pigeon-pgp?email=carol%40example.org", None)
        .await;
    foreign.assert_problem(StatusCode::NOT_FOUND, "not-found");

    // A malformed request explains itself instead of 404-ing silently.
    let missing = app.get("/.well-known/pigeon-pgp", None).await;
    missing.assert_problem(StatusCode::UNPROCESSABLE_ENTITY, "validation");
    let invalid = app
        .get("/.well-known/pigeon-pgp?email=not-an-address", None)
        .await;
    invalid.assert_problem(StatusCode::UNPROCESSABLE_ENTITY, "validation");
}

#[tokio::test]
async fn advanced_wkd_serves_the_binary_key_under_its_zbase32_hash() {
    let app = TestApp::new();
    let hash = pigeon_api::wkd::zbase32_sha1("owner");
    let path = format!("/.well-known/openpgpkey/example.com/hu/{hash}");
    let response = app.get(&path, None).await;
    assert_eq!(response.status, StatusCode::OK, "{:?}", response.body);
    assert_eq!(
        response.headers[header::CONTENT_TYPE],
        "application/octet-stream"
    );

    // The body is the same certificate, in binary: parse it back and compare the
    // fingerprint with the one the simple endpoint publishes.
    let (cert, fingerprint) =
        pigeon_crypto::parse_cert_with_fingerprint(&response.raw).expect("served key parses");
    assert_eq!(fingerprint.len(), 40);
    let (stored, stored_fingerprint) = app
        .state
        .store
        .get_pgp_public_by_email("owner@example.com")
        .expect("lookup")
        .expect("published row");
    assert_eq!(fingerprint, stored_fingerprint);
    let stored_cert = pigeon_crypto::parse_cert(stored.as_bytes()).expect("stored cert");
    assert_eq!(
        cert.fingerprint(),
        stored_cert.fingerprint(),
        "both endpoints serve one identity"
    );
}

/// The simple endpoint gates on the **served domain** before it looks anything up,
/// exactly like the advanced path: a foreign domain and a non-existent address on a
/// served domain are indistinguishable, so the endpoint is not an enumeration
/// oracle.
#[tokio::test]
async fn the_simple_endpoint_answers_404_for_a_foreign_domain() {
    let app = TestApp::new();

    // A served domain with no such mailbox.
    let unknown_local = app
        .get("/.well-known/pigeon-pgp?email=nobody%40example.com", None)
        .await;
    unknown_local.assert_problem(StatusCode::NOT_FOUND, "not-found");

    // A domain this instance does not serve at all.
    let foreign = app
        .get(
            "/.well-known/pigeon-pgp?email=carol%40foreign.example",
            None,
        )
        .await;
    foreign.assert_problem(StatusCode::NOT_FOUND, "not-found");

    // Same status, same problem type, same shape: nothing tells the caller which
    // of the two it hit.
    assert_eq!(unknown_local.body["type"], foreign.body["type"]);
    assert_eq!(unknown_local.status, foreign.status);

    // And no key was created for the foreign address on the way.
    assert!(app
        .state
        .store
        .get_pgp_public_by_email("carol@foreign.example")
        .expect("lookup")
        .is_none());

    // The gate is "is this domain served", not "does this account exist": a second
    // account on the same domain still publishes after the first one answered.
    assert!(pigeon_api::wkd::served_domain(&app.state.store, "example.com").expect("served"));
    assert!(!pigeon_api::wkd::served_domain(&app.state.store, "foreign.example").expect("served"));
}

/// Both unauthenticated WKD routes share one per-address budget, and the refusal is
/// the contract's `429` with `Retry-After`.
#[tokio::test]
async fn the_wkd_endpoints_are_rate_limited_per_source_address() {
    let app = TestApp::new();
    // A fresh app has a full bucket; drain it from one address.
    // The loop bound is 3x the burst: on a loaded CI machine each call can take
    // long enough for the bucket to refill at WKD_RATE_RPS between requests, so
    // a burst+1 bound can be outrun by the refill and never see the 429
    // (flaky under parallel load). 3x guarantees the drain outpaces the refill
    // on any realistic CI timing; the loop breaks on the first 429.
    let peer = ([203, 0, 113, 40], 5000);
    let mut limited = false;
    for _ in 0..(pigeon_api::rate_limit::WKD_RATE_BURST * 3 + 1) {
        let response = app
            .call(build_from(
                Method::GET,
                "/.well-known/pigeon-pgp?email=owner%40example.com",
                None,
                None,
                &[],
                peer,
            ))
            .await;
        if response.status == StatusCode::TOO_MANY_REQUESTS {
            limited = true;
            response.assert_problem(StatusCode::TOO_MANY_REQUESTS, "rate-limited");
            let retry_after = response.headers["retry-after"]
                .to_str()
                .expect("retry-after")
                .parse::<u64>()
                .expect("a number of seconds");
            assert!(retry_after >= 1, "the client is told when to come back");
            break;
        }
        assert_eq!(response.status, StatusCode::OK, "{:?}", response.body);
    }
    assert!(
        limited,
        "a burst above WKD_RATE_BURST must be refused instead of served forever"
    );

    // The advanced route shares the budget: one directory, one limit.
    let advanced = app
        .call(build_from(
            Method::GET,
            &format!(
                "/.well-known/openpgpkey/example.com/hu/{}",
                pigeon_api::wkd::zbase32_sha1("owner")
            ),
            None,
            None,
            &[],
            peer,
        ))
        .await;
    advanced.assert_problem(StatusCode::TOO_MANY_REQUESTS, "rate-limited");

    // A different address is unaffected.
    let other = app
        .call(build_from(
            Method::GET,
            "/.well-known/pigeon-pgp?email=owner%40example.com",
            None,
            None,
            &[],
            ([203, 0, 113, 41], 5000),
        ))
        .await;
    assert_eq!(other.status, StatusCode::OK, "{:?}", other.body);
}

#[tokio::test]
async fn advanced_wkd_answers_404_for_a_wrong_hash_or_a_foreign_domain() {
    let app = TestApp::new();
    let wrong = app
        .get(
            "/.well-known/openpgpkey/example.com/hu/aaaaaaaaaaaaaaaa",
            None,
        )
        .await;
    wrong.assert_problem(StatusCode::NOT_FOUND, "not-found");
    let foreign = app
        .get(
            &format!(
                "/.well-known/openpgpkey/elsewhere.example/hu/{}",
                pigeon_api::wkd::zbase32_sha1("owner")
            ),
            None,
        )
        .await;
    foreign.assert_problem(StatusCode::NOT_FOUND, "not-found");
}

#[tokio::test]
async fn e2e_is_sealed_when_every_recipient_publishes_a_key() {
    let directory = Arc::new(KeyDirectory::default());
    let app = TestApp::with_state(ApiConfig::default(), directory.clone());
    let sandbox_key = app.key_with(&[ApiKeyScope::Full], true);

    let response = app
        .post(
            "/v1/emails",
            Some(&sandbox_key),
            json!({
                "from": "Dana <owner@example.com>",
                "to": ["carol@example.org"],
                "cc": ["dave@example.net"],
                "subject": "Sealed invoice",
                "text": "The renewal was processed.",
            }),
        )
        .await;
    assert_eq!(response.status, StatusCode::ACCEPTED, "{:?}", response.body);
    assert_eq!(
        response.body["e2e"], "sealed",
        "every recipient key was discovered: the payload must be sealed: {:?}",
        response.body
    );
    let id = response.body["id"].as_str().expect("id").to_string();

    // The lifecycle row carries the same honest value.
    let view = app
        .get(&format!("/v1/emails/{id}"), Some(&sandbox_key))
        .await;
    assert_eq!(view.body["e2e"], "sealed");

    // The stored MIME is a PGP/MIME message: headers in the clear, body sealed.
    let raw = app
        .get(&format!("/v1/emails/{id}?raw=true"), Some(&sandbox_key))
        .await;
    let mime = raw.body["mime"].as_str().expect("mime");
    assert!(
        mime.contains("Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\""),
        "{mime}"
    );
    assert!(mime.contains("Subject: Sealed invoice"), "{mime}");
    assert!(
        !mime.contains("The renewal was processed."),
        "the body must not survive in the clear: {mime}"
    );

    // Only the recipients' account keys open it — including the sender's own, so
    // the sent copy stays readable by the account that sent it.
    let payload = armored_payload(mime);
    let opened = pigeon_crypto::open_payload_with_key(
        directory.private_for("carol@example.org").as_bytes(),
        payload.as_bytes(),
    )
    .expect("the recipient's account key opens the seal");
    let opened = String::from_utf8(opened).expect("utf8");
    assert!(
        opened.contains("Content-Type: text/plain; charset=utf-8"),
        "{opened}"
    );
    assert!(
        opened.contains("VGhlIHJlbmV3YWwgd2FzIHByb2Nlc3NlZC4="),
        "the body part carries the original text (base64 per MIME): {opened}"
    );
    assert!(
        opened.contains("Content-Type:"),
        "the sealed entity is a MIME body part, headers included: {opened}"
    );
    assert!(
        pigeon_crypto::open_payload_with_key(
            directory.private_for("dave@example.net").as_bytes(),
            payload.as_bytes()
        )
        .is_ok(),
        "every recipient of the message can open it"
    );

    // The sender's own key opens the same payload (sent-folder readability).
    let own = pigeon_api::pgp::ensure_account_key(
        &app.state.store,
        &app.state.master_key,
        app.account_id,
        &EmailAddress::parse("owner@example.com").expect("address"),
    )
    .expect("own key");
    assert!(
        pigeon_crypto::open_payload_with_key(own.private_armored.as_bytes(), payload.as_bytes())
            .is_ok(),
        "the sending account must be able to read its own sent mail"
    );
}

#[tokio::test]
async fn a_recipient_without_a_key_makes_the_whole_message_tls_only() {
    // Only `carol` answers; `nokey.example` publishes nothing.
    let directory = Arc::new(KeyDirectory::only(&["carol@example.org"]));
    let app = TestApp::with_state(ApiConfig::default(), directory.clone());

    let response = app
        .post(
            "/v1/emails",
            Some(&app.full_key),
            json!({
                "from": "Dana <owner@example.com>",
                "to": ["carol@example.org", "stranger@nokey.example"],
                "subject": "Mixed",
                "text": "body",
            }),
        )
        .await;
    assert_eq!(response.status, StatusCode::ACCEPTED, "{:?}", response.body);
    assert_eq!(
        response.body["e2e"], "tls_only",
        "v1 is all-or-nothing: one unsealable recipient downgrades the whole message"
    );
}

#[tokio::test]
async fn a_local_recipient_keeps_the_message_tls_only() {
    // A second mailbox on this instance: delivery never leaves, layer 1 already
    // covers storage, and sealing would hide the mail from the webmail.
    let directory = Arc::new(KeyDirectory::default());
    let app = TestApp::with_state(ApiConfig::default(), directory);
    app.state
        .store
        .create_account(&EmailAddress::parse("mate@example.com").expect("address"))
        .expect("second account");

    let response = app
        .post(
            "/v1/emails",
            Some(&app.full_key),
            json!({
                "from": "Dana <owner@example.com>",
                "to": ["mate@example.com"],
                "subject": "Internal",
                "text": "body",
            }),
        )
        .await;
    assert_eq!(response.status, StatusCode::ACCEPTED, "{:?}", response.body);
    assert_eq!(response.body["e2e"], "tls_only");
}

/// Gitea #129: WKD discovery is not an SSRF oracle. A recipient domain that
/// resolves only to a private address is never contacted, so `POST /v1/emails`
/// answers the same whether the private host is listening or refusing, and every
/// fetch reports `NotPublished` (`Ok(None)`) instead of a transport failure
/// (`Err`), which is what an attempted connection produces.
#[tokio::test]
async fn wkd_discovery_never_contacts_a_private_recipient_domain() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    listener.set_nonblocking(true).expect("nonblocking");
    let listening_port = listener.local_addr().expect("addr").port();
    // "Refused": a loopback port with nothing bound to it.
    let refused_port = {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        probe.local_addr().expect("addr").port()
    };

    let body = json!({
        "from": "Dana <owner@example.com>",
        "to": ["carol@private.example"],
        "subject": "Private directory",
        "text": "body",
    });

    let listening_directory = Arc::new(LoopbackDirectory::new(listening_port));
    let refused_directory = Arc::new(LoopbackDirectory::new(refused_port));

    let listening_app = TestApp::with_state(ApiConfig::default(), listening_directory.clone());
    let listening = listening_app
        .post("/v1/emails", Some(&listening_app.full_key), body.clone())
        .await;

    let refused_app = TestApp::with_state(ApiConfig::default(), refused_directory.clone());
    let refused = refused_app
        .post("/v1/emails", Some(&refused_app.full_key), body)
        .await;

    assert_eq!(
        listening.status,
        StatusCode::ACCEPTED,
        "{:?}",
        listening.body
    );
    assert_eq!(refused.status, StatusCode::ACCEPTED, "{:?}", refused.body);
    assert_eq!(
        listening.body["e2e"], "tls_only",
        "a private directory publishes nothing this server may use: {:?}",
        listening.body
    );
    assert_eq!(
        listening.body["e2e"], refused.body["e2e"],
        "the response must not reveal whether the private host is listening"
    );
    // `Ok(None)` is the fetcher's "not published" verdict; with the old
    // unfiltered connect it would be `Err` (after a TCP/TLS attempt), so this is
    // also the proof that no connection was tried.
    for directory in [&listening_directory, &refused_directory] {
        let outcomes = directory.outcomes();
        assert_eq!(
            outcomes.len(),
            3,
            "one attempt per discovery URL: {outcomes:?}"
        );
        assert!(
            outcomes.iter().all(|outcome| *outcome == Ok(None)),
            "a private address must be NotPublished without a transport attempt: {outcomes:?}"
        );
    }
}

#[tokio::test]
async fn an_explicit_plaintext_override_is_reported_and_never_seals() {
    let directory = Arc::new(KeyDirectory::default());
    let app = TestApp::with_state(
        ApiConfig {
            plaintext_override_domains: vec!["legacy.example".to_string()],
            ..ApiConfig::default()
        },
        directory.clone(),
    );
    let sandbox_key = app.key_with(&[ApiKeyScope::Full], true);

    let response = app
        .post(
            "/v1/emails",
            Some(&sandbox_key),
            json!({
                "from": "Dana <owner@example.com>",
                "to": ["archive@legacy.example"],
                "subject": "Overridden",
                "text": "readable on purpose",
            }),
        )
        .await;
    assert_eq!(response.status, StatusCode::ACCEPTED, "{:?}", response.body);
    assert_eq!(
        response.body["e2e"], "plaintext_override",
        "an operator opt-out is reported, never hidden behind tls_only"
    );

    // And the body really is in the clear: the override means what it says.
    let id = response.body["id"].as_str().expect("id");
    let raw = app
        .get(&format!("/v1/emails/{id}?raw=true"), Some(&sandbox_key))
        .await;
    let mime = raw.body["mime"].as_str().expect("mime");
    assert!(!mime.contains("multipart/encrypted"), "{mime}");
    assert!(
        mime.contains("cmVhZGFibGUgb24gcHVycG9zZQ=="),
        "the body is in the clear (base64 per MIME): {mime}"
    );
}

#[tokio::test]
async fn the_override_list_matches_case_insensitively() {
    let config = ApiConfig {
        plaintext_override_domains: vec!["Legacy.Example".to_string()],
        ..ApiConfig::default()
    };
    assert!(config.is_plaintext_override("legacy.example"));
    assert!(config.is_plaintext_override("LEGACY.EXAMPLE"));
    assert!(!config.is_plaintext_override("other.example"));
}

#[tokio::test]
async fn sent_email_reads_back_its_body_with_sealed_false() {
    let app = TestApp::new();
    // What the queue stores is the wire document: full MIME, not a bare body.
    let body = b"Content-Type: multipart/alternative;\r\n boundary=\"b-out\"\r\n\r\n\
        --b-out\r\n\
        Content-Type: text/plain; charset=utf-8\r\n\r\n\
        Sent copy plain\r\n\
        --b-out\r\n\
        Content-Type: text/html; charset=utf-8\r\n\r\n\
        <h2>Sent copy</h2><p>render me</p>\r\n\
        --b-out--\r\n";
    seed_stored_outbound(&app.state, app.account_id, "my sent copy", body);
    let public = app
        .state
        .db
        .email_page(app.account_id, 10, 0, None, None)
        .expect("page")
        .0
        .first()
        .expect("seeded email row")
        .public_id
        .clone();

    let response = app
        .get(
            &format!("/v1/messages/{public}?sealed=false"),
            Some(&app.full_key),
        )
        .await;
    assert_eq!(response.status, StatusCode::OK, "{:?}", response.body);
    assert_eq!(response.body["subject"], "my sent copy");
    assert_eq!(
        response.body["body_html"],
        "<h2>Sent copy</h2><p>render me</p>"
    );
}

// ---------------------------------------------------------------------------
// Issue #10: a send that fails after its lifecycle row leaves nothing stranded
// ---------------------------------------------------------------------------

/// Count rows straight from the database: the assertion is about what is
/// committed, not about what a handler returned.
fn row_count(path: &Path, sql: &str) -> i64 {
    let conn = raw_connection(path);
    conn.query_row(sql, [], |row| row.get(0)).expect(sql)
}

/// Make every insert into `table` that `when` selects fail, the way a full disk
/// or a lock beyond the busy timeout would.
///
/// A trigger instead of a test-only knob: the handler sees a real
/// `SQLITE_CONSTRAINT` from the real database it writes to.
fn inject_failure(path: &Path, table: &str, when: Option<&str>) {
    let conn = raw_connection(path);
    let condition = when.map(|when| format!("WHEN {when} ")).unwrap_or_default();
    conn.execute_batch(&format!(
        "CREATE TRIGGER injected_failure_{table} BEFORE INSERT ON {table} \
         {condition}BEGIN SELECT RAISE(ABORT, 'injected storage failure'); END;"
    ))
    .expect("create injection trigger");
}

/// Clear the fault, the way a freed disk or a released lock would.
fn clear_failure(path: &Path, table: &str) {
    let conn = raw_connection(path);
    conn.execute_batch(&format!("DROP TRIGGER injected_failure_{table}"))
        .expect("drop injection trigger");
}

#[tokio::test]
async fn a_failed_enqueue_strands_nothing_and_the_retry_is_accepted() {
    let app = TestApp::new();
    let mut body = valid_send();
    body["idempotency_key"] = json!("stranded-by-enqueue");

    // The queue write is the last of the three, so the message row and its
    // lifecycle row are already committed when this fails. Nothing writes to
    // `queue` in a fresh database except the send path.
    inject_failure(&app.path, "queue", None);

    let failed = app
        .post("/v1/emails", Some(&app.full_key), body.clone())
        .await;
    assert_eq!(
        failed.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "the enqueue failure is the client's error to retry: {:?}",
        failed.body
    );

    // No ghost: the lifecycle row that would read `queued` forever is gone, and
    // so is the message row it belonged to (and the queue row that never landed).
    assert_eq!(
        row_count(&app.path, "SELECT COUNT(*) FROM api_messages"),
        0,
        "a failed send must not leave a lifecycle row behind"
    );
    assert_eq!(
        row_count(&app.path, "SELECT COUNT(*) FROM messages"),
        0,
        "the message row of a failed send must be rolled back too"
    );
    assert_eq!(row_count(&app.path, "SELECT COUNT(*) FROM queue"), 0);

    clear_failure(&app.path, "queue");

    // The idempotency key now resolves to nothing, so the standard client remedy
    // — retry with the same key — is accepted instead of refused with 409.
    let retried = app
        .post("/v1/emails", Some(&app.full_key), body.clone())
        .await;
    assert_eq!(
        retried.status,
        StatusCode::ACCEPTED,
        "the retry of a rolled-back send must be accepted: {:?}",
        retried.body
    );
    assert_eq!(row_count(&app.path, "SELECT COUNT(*) FROM queue"), 1);

    // A send that *did* enqueue keeps the documented replay answer: only rows
    // that are genuinely tracked are protected from a second copy.
    let replay = app.post("/v1/emails", Some(&app.full_key), body).await;
    replay.assert_problem(StatusCode::CONFLICT, "idempotent-replay");
    assert_eq!(replay.body["id"], retried.body["id"]);
}

#[tokio::test]
async fn a_failed_attachment_write_rolls_back_the_whole_send() {
    let app = TestApp::new();
    let mut body = valid_send();
    body["idempotency_key"] = json!("stranded-by-attachment");
    body["attachments"] = json!([
        {"filename": "first.bin", "content": "aGVsbG8="},
        {"filename": "second.bin", "content": "aGVsbG8="},
        {"filename": "third.bin", "content": "aGVsbG8="},
    ]);

    // The third attachment is the one that fails: two rows are already written,
    // which is the partial state a naive retry would inherit.
    inject_failure(&app.path, "attachments", Some("NEW.filename = 'third.bin'"));

    let failed = app
        .post("/v1/emails", Some(&app.full_key), body.clone())
        .await;
    assert_eq!(
        failed.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{:?}",
        failed.body
    );

    assert_eq!(
        row_count(&app.path, "SELECT COUNT(*) FROM attachments"),
        0,
        "the attachments written before the failure must not survive"
    );
    assert_eq!(row_count(&app.path, "SELECT COUNT(*) FROM api_messages"), 0);
    assert_eq!(row_count(&app.path, "SELECT COUNT(*) FROM messages"), 0);
    assert_eq!(row_count(&app.path, "SELECT COUNT(*) FROM queue"), 0);

    clear_failure(&app.path, "attachments");

    let retried = app.post("/v1/emails", Some(&app.full_key), body).await;
    assert_eq!(
        retried.status,
        StatusCode::ACCEPTED,
        "the retry must start clean: {:?}",
        retried.body
    );
    assert_eq!(row_count(&app.path, "SELECT COUNT(*) FROM attachments"), 3);
}

// ---------------------------------------------------------------------------
// Gitea #5: a sandbox key accepts, stores and renders — it never delivers
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_sandbox_send_is_never_enqueued_and_never_delivered() {
    let app = TestApp::new();
    let sandbox_key = app.key_with(&[ApiKeyScope::Full], true);
    let id = app.send(&sandbox_key, valid_send()).await;

    // Accepted and stored: the sandbox contract is "store and render", so the
    // listing and the raw MIME introspection keep working.
    let page = app.get("/v1/emails", Some(&sandbox_key)).await;
    assert_eq!(page.body["page"]["total"], 1, "{:?}", page.body);
    assert_eq!(page.body["items"][0]["id"], id.as_str());
    assert_eq!(
        page.body["items"][0]["status"], "queued",
        "the documented sandbox steady state is `queued`, not `sent`"
    );
    assert_eq!(page.body["items"][0]["sandbox"], true);
    let raw = app
        .get(&format!("/v1/emails/{id}?raw=true"), Some(&sandbox_key))
        .await;
    assert_eq!(raw.status, StatusCode::OK, "{:?}", raw.body);
    assert!(raw.body["mime"]
        .as_str()
        .expect("mime")
        .contains("Subject: Invoice #2041 paid"));

    // The delivery boundary: no queue row, so the worker can never claim it and
    // no delivery webhook can ever be emitted for it.
    assert_eq!(
        row_count(&app.path, "SELECT COUNT(*) FROM queue"),
        0,
        "a sandbox send must not be enqueued (it would be delivered for real)"
    );
    assert_eq!(
        row_count(
            &app.path,
            "SELECT COUNT(*) FROM queue q JOIN api_messages a ON a.message_id = q.message_id \
             WHERE a.sandbox = 1"
        ),
        0,
        "no queue row may point at a sandbox message"
    );
    assert!(
        app.state
            .store
            .queue_claim("sandbox-worker", 30)
            .expect("claim")
            .is_none(),
        "a drained worker finds nothing to deliver"
    );
    assert_eq!(
        row_count(&app.path, "SELECT COUNT(*) FROM events WHERE kind = 'sent'"),
        0,
        "no delivery event for a sandbox send"
    );

    // The boundary is the sandbox flag, not a blanket "never enqueue": a real
    // key on the same instance still queues.
    app.send(&app.full_key, valid_send()).await;
    assert_eq!(
        row_count(&app.path, "SELECT COUNT(*) FROM queue"),
        1,
        "a non-sandbox send still reaches the queue"
    );
}

/// A sandbox send that fails mid-accept still compensates: skipping the enqueue
/// must not skip the rollback that issue #10 introduced.
#[tokio::test]
async fn a_failed_sandbox_send_still_compensates() {
    let app = TestApp::new();
    let sandbox_key = app.key_with(&[ApiKeyScope::Full], true);
    let mut body = valid_send();
    body["idempotency_key"] = json!("sandbox-stranded");

    inject_failure(&app.path, "api_messages", None);
    let failed = app
        .post("/v1/emails", Some(&sandbox_key), body.clone())
        .await;
    assert_eq!(
        failed.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{:?}",
        failed.body
    );
    assert_eq!(row_count(&app.path, "SELECT COUNT(*) FROM api_messages"), 0);
    assert_eq!(row_count(&app.path, "SELECT COUNT(*) FROM messages"), 0);
    assert_eq!(row_count(&app.path, "SELECT COUNT(*) FROM queue"), 0);

    clear_failure(&app.path, "api_messages");
    let retried = app.post("/v1/emails", Some(&sandbox_key), body).await;
    assert_eq!(
        retried.status,
        StatusCode::ACCEPTED,
        "the retry of a rolled-back sandbox send must be accepted: {:?}",
        retried.body
    );
    // Still a sandbox send: stored, listed, and never queued.
    assert_eq!(row_count(&app.path, "SELECT COUNT(*) FROM api_messages"), 1);
    assert_eq!(row_count(&app.path, "SELECT COUNT(*) FROM queue"), 0);
}

// ---------------------------------------------------------------------------
// Gitea #6: per-IP budgets behind a TLS terminator (trusted proxies)
// ---------------------------------------------------------------------------

/// The peer address a request through the documented TLS terminator reports.
const PROXY_PEER: ([u8; 4], u16) = ([127, 0, 0, 1], 5000);

impl TestApp {
    /// A login from `peer`, carrying `x-forwarded-for` when given.
    async fn login_from(
        &self,
        peer: ([u8; 4], u16),
        forwarded: Option<&str>,
        body: Value,
    ) -> Response {
        let headers: Vec<(&str, &str)> = match forwarded {
            Some(value) => vec![("x-forwarded-for", value)],
            None => Vec::new(),
        };
        self.call(build_from(
            Method::POST,
            "/v1/auth/login",
            None,
            Some(body),
            &headers,
            peer,
        ))
        .await
    }
}

fn trusting_loopback() -> ApiConfig {
    ApiConfig {
        trusted_proxies: vec![IpCidr::parse("127.0.0.1/32").expect("cidr")],
        ..ApiConfig::default()
    }
}

#[tokio::test]
async fn a_trusted_proxy_gives_every_forwarded_client_its_own_login_budget() {
    let app = TestApp::with_config(trusting_loopback());

    // Drain client A's address ceiling from behind the proxy. The code-less
    // challenge is the right probe here: it is exempt from the account budget
    // but still costs the *address* bucket — exactly the property under test.
    for attempt in 0..MAX_LOGIN_FAILURES_PER_ADDRESS {
        let failed = app
            .login_from(
                PROXY_PEER,
                Some("203.0.113.5"),
                json!({ "email": format!("a{attempt}@example.org") }),
            )
            .await;
        assert_eq!(
            failed.status,
            StatusCode::FORBIDDEN,
            "attempt {attempt}: {:?}",
            failed.body
        );
    }
    // Client A is now over its budget...
    let blocked = app
        .login_from(
            PROXY_PEER,
            Some("203.0.113.5"),
            json!({ "email": "a-blocked@example.org" }),
        )
        .await;
    blocked.assert_problem(StatusCode::TOO_MANY_REQUESTS, "rate-limited");

    // ...and client B, through the same proxy, is not: the budgets are per client
    // address, not one global bucket keyed on the proxy.
    let other = app
        .login_from(
            PROXY_PEER,
            Some("203.0.113.6"),
            json!({ "email": "b@example.org" }),
        )
        .await;
    assert_eq!(
        other.status,
        StatusCode::FORBIDDEN,
        "a second client behind the same proxy keeps its own budget: {:?}",
        other.body
    );

    // Trusted hops are skipped from the right: here the nearest hop is the proxy
    // itself, so the client is the address before it — a fresh bucket.
    let chained = app
        .login_from(
            PROXY_PEER,
            Some("198.51.100.9, 127.0.0.1"),
            json!({ "email": "chain@example.org" }),
        )
        .await;
    assert_eq!(
        chained.status,
        StatusCode::FORBIDDEN,
        "the trusted hop is skipped, so this is a third bucket: {:?}",
        chained.body
    );
}

#[tokio::test]
async fn an_untrusted_peer_cannot_spoof_its_address_with_x_forwarded_for() {
    // No `PIGEON_TRUSTED_PROXIES`: today's behavior, and the safe default.
    let app = TestApp::new();
    // The code-less challenge is the right probe: it is exempt from the
    // account budget but still costs the *peer address* bucket, which is what
    // forged X-Forwarded-For headers must not refresh.
    for attempt in 0..MAX_LOGIN_FAILURES_PER_ADDRESS {
        let failed = app
            .login_from(
                TEST_PEER,
                Some(&format!("198.51.{}.{}", attempt / 250, attempt % 250 + 1)),
                json!({ "email": format!("spoof{attempt}@example.org") }),
            )
            .await;
        assert_eq!(
            failed.status,
            StatusCode::FORBIDDEN,
            "attempt {attempt}: {:?}",
            failed.body
        );
    }
    // A fresh forged header does not buy a fresh bucket: the peer address is the
    // key, so the next attempt is refused.
    let limited = app
        .login_from(
            TEST_PEER,
            Some("198.51.100.99"),
            json!({ "email": "spoof-final@example.org" }),
        )
        .await;
    limited.assert_problem(StatusCode::TOO_MANY_REQUESTS, "rate-limited");
}

#[tokio::test]
async fn login_failures_are_budgeted_per_account_not_only_per_address() {
    let app = TestApp::new();
    // A rejected *code* is what charges the account bucket: the code-less
    // challenge is exempt from it by design, so the probe must carry a code
    // that matches nothing.
    for attempt in 0..5 {
        let failed = app
            .login_from(
                TEST_PEER,
                None,
                json!({ "email": "a@example.org", "code": "000000" }),
            )
            .await;
        assert_eq!(
            failed.status,
            StatusCode::UNAUTHORIZED,
            "attempt {attempt}: {:?}",
            failed.body
        );
    }
    // `a@example.org` is now rate limited...
    let blocked = app
        .login_from(TEST_PEER, None, json!({ "email": "a@example.org" }))
        .await;
    blocked.assert_problem(StatusCode::TOO_MANY_REQUESTS, "rate-limited");

    // ...while another account from the very same address still gets an answer:
    // one user's typos must not lock everybody else out.
    let other = app
        .login_from(
            TEST_PEER,
            None,
            json!({ "email": "b@example.org", "code": "000000" }),
        )
        .await;
    assert_eq!(
        other.status,
        StatusCode::UNAUTHORIZED,
        "a different account keeps its own budget: {:?}",
        other.body
    );
}

// ---------------------------------------------------------------------------
// Gitea #39: the account budget is cleared by a successful login
// ---------------------------------------------------------------------------

/// A lockout that a real login ends: the account bucket is charged per failure,
/// and a **successful** login clears it (Gitea #39). Without the reset an
/// attacker's five guesses keep the mailbox locked for the rest of the window
/// even after the owner logged in successfully.
#[tokio::test]
async fn a_successful_login_clears_the_account_failure_budget() {
    let app = TestApp::new();
    // One failure short of the account budget.
    for attempt in 0..MAX_LOGIN_FAILURES - 1 {
        let failed = app
            .login(json!({ "email": "owner@example.com", "code": "000000" }))
            .await;
        assert_eq!(
            failed.status,
            StatusCode::UNAUTHORIZED,
            "attempt {attempt}: {:?}",
            failed.body
        );
    }

    // The owner logs in for real: this must clear the bucket.
    let token = app.bootstrap_token();
    let success = app
        .login(json!({ "email": "owner@example.com", "code": token }))
        .await;
    assert_eq!(success.status, StatusCode::OK, "{:?}", success.body);

    // Four more failures must all be answered `401`: the count restarted at zero
    // with the successful login. Without the reset the bucket would already hold
    // four, so the second of these would be the fifth and answer `429`.
    for attempt in 0..MAX_LOGIN_FAILURES - 1 {
        let after = app
            .login(json!({ "email": "owner@example.com", "code": "000000" }))
            .await;
        assert_eq!(
            after.status,
            StatusCode::UNAUTHORIZED,
            "attempt {attempt} after the successful login: a successful login resets the \
             account budget, got {:?}",
            after.body
        );
    }
}

// ---------------------------------------------------------------------------
// Gitea #14: alias / catch-all listings batch their reads
// ---------------------------------------------------------------------------

/// Seed `count` sender aliases on `example.com`, each assigned to three accounts.
///
/// Returns the alias count. Written through the store (not the API) because the
/// listing under test is the read side.
fn seed_aliases(app: &TestApp, count: usize) -> usize {
    let mut accounts = Vec::new();
    for name in ["alice", "bob", "carol"] {
        let address = EmailAddress::parse(&format!("{name}@example.com")).expect("address");
        // `seed_aliases` is called more than once by a test; an existing account is
        // reused instead of failing the seeding.
        let account_id = match app.state.store.get_account_by_email(&address.normalized()) {
            Ok(Some(account_id)) => account_id,
            Ok(None) => app.state.store.create_account(&address).expect("account"),
            Err(error) => panic!("account lookup: {error}"),
        };
        accounts.push(account_id);
    }
    // Aliases are named from the current count so a second call adds new ones.
    let offset = app.state.store.list_aliases().expect("aliases").len();
    for index in 0..count {
        let address =
            EmailAddress::parse(&format!("sales-{}@example.com", offset + index)).expect("address");
        let alias_id = app
            .state
            .store
            .create_alias(&address, app.account_id)
            .expect("alias");
        for account_id in &accounts {
            app.state
                .store
                .assign_alias(alias_id, *account_id, app.account_id)
                .expect("assignment");
        }
    }
    count
}

impl TestApp {
    /// `GET path`, returning the response and how many ApiDb statements the
    /// request itself issued.
    ///
    /// A warm-up request runs first: the first authenticated request pays for the
    /// API-key lookup (`key_by_hash`/`touch_key`), and the verified-key cache then
    /// answers for 30 s. Without the warm-up the measurement would count the
    /// credential check instead of the listing.
    async fn measured_get(&self, path: &str, key: &str) -> (Response, u64) {
        let _ = self.get(path, Some(key)).await;
        let before = self.state.db.query_count();
        let response = self.get(path, Some(key)).await;
        (response, self.state.db.query_count() - before)
    }
}

#[tokio::test]
async fn the_alias_listing_issues_a_constant_number_of_queries() {
    let app = TestApp::new();
    seed_aliases(&app, 5);
    let (small, small_queries) = app.measured_get("/v1/aliases", &app.full_key).await;
    assert_eq!(small.status, StatusCode::OK, "{:?}", small.body);
    assert_eq!(small.body.as_array().expect("aliases").len(), 5);

    // Grow the listing twentyfold: the query count must not move (Gitea #14).
    seed_aliases(&app, 95);
    let (large, large_queries) = app.measured_get("/v1/aliases", &app.full_key).await;
    assert_eq!(large.status, StatusCode::OK, "{:?}", large.body);
    let listed = large.body.as_array().expect("aliases");
    assert_eq!(listed.len(), 100, "the whole page is still listed");
    assert_eq!(
        listed[0]["assignments"]
            .as_array()
            .expect("assignments")
            .len(),
        3,
        "every alias still carries its assignees: {:?}",
        listed[0]
    );
    assert_eq!(
        large_queries, small_queries,
        "the listing cost must not grow with the number of aliases ({small_queries} -> {large_queries})"
    );
    assert_eq!(
        large_queries, 3,
        "a listing is three batched reads (aliases, assignments, accounts), got {large_queries}"
    );
}

#[tokio::test]
async fn the_alias_listing_is_bounded() {
    let app = TestApp::new();
    seed_aliases(&app, 150);

    // No `limit`: the documented page size, not every alias of the deployment.
    let page = app.get("/v1/aliases", Some(&app.full_key)).await;
    assert_eq!(page.status, StatusCode::OK, "{:?}", page.body);
    assert_eq!(
        page.body.as_array().expect("aliases").len(),
        100,
        "an unbounded listing is a memory and latency problem at scale"
    );

    // An explicit limit and offset page through the same list.
    let first = app.get("/v1/aliases?limit=10", Some(&app.full_key)).await;
    assert_eq!(first.body.as_array().expect("aliases").len(), 10);
    let second = app
        .get("/v1/aliases?limit=10&offset=10", Some(&app.full_key))
        .await;
    assert_eq!(second.body.as_array().expect("aliases").len(), 10);
    assert_ne!(
        first.body[0]["id"], second.body[0]["id"],
        "offset must move the window"
    );

    // Out-of-range limits are refused the way every other listing refuses them.
    let refused = app.get("/v1/aliases?limit=0", Some(&app.full_key)).await;
    refused.assert_problem(StatusCode::UNPROCESSABLE_ENTITY, "validation");
}

#[tokio::test]
async fn the_catchall_listing_issues_a_constant_number_of_queries() {
    let app = TestApp::new();
    // One rule per domain, each with the owner as its only assignee; the listing
    // must not run one assignee query and one account query per rule.
    for index in 0..20 {
        let domain = format!("d{index}.example");
        app.state
            .store
            .set_catchall(&domain, CatchallAction::Route)
            .expect("rule");
        app.state
            .store
            .assign_catchall(&domain, app.account_id, app.account_id)
            .expect("assignee");
    }
    let (listed, queries) = app.measured_get("/v1/catchall", &app.full_key).await;
    assert_eq!(listed.status, StatusCode::OK, "{:?}", listed.body);
    assert_eq!(listed.body.as_array().expect("rules").len(), 20);
    assert_eq!(
        listed.body[0]["assignments"][0]["email"], "owner@example.com",
        "the assignee address is still resolved"
    );
    assert_eq!(
        queries, 2,
        "20 rules are two batched reads (assignees, accounts), got {queries}"
    );
}

// ---------------------------------------------------------------------------
// Gitea #15: the daily-quota count is served by an index
// ---------------------------------------------------------------------------

/// `EXPLAIN QUERY PLAN` details of one statement.
fn query_plan(conn: &rusqlite::Connection, sql: &str) -> Vec<String> {
    let mut statement = conn
        .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
        .expect("prepare plan");
    statement
        .query_map([1_i64], |row| row.get::<_, String>(3))
        .expect("plan rows")
        .collect::<rusqlite::Result<Vec<_>>>()
        .expect("plan")
}

#[test]
fn the_daily_quota_count_is_served_by_the_direction_index() {
    let app = TestApp::new();
    let conn = raw_connection(&app.path);
    // One statement serves both quota paths (Gitea #34), so one plan is the whole
    // plan.
    let plan = query_plan(&conn, pigeon_api::db::QUOTA_COUNT_SQL);
    assert!(
        plan.iter()
            .any(|step| step.contains("idx_messages_account_direction_created")),
        "the quota count must use the (account_id, direction, created_at) index: {plan:?}"
    );
    assert!(
        !plan.iter().any(|step| step.contains("SCAN messages")),
        "the quota count must not scan the messages table: {plan:?}"
    );

    // The assertion is index-sensitive: without the index the plan falls back to
    // walking the account's rows, which is the defect.
    conn.execute_batch("DROP INDEX idx_messages_account_direction_created")
        .expect("drop index");
    let plan = query_plan(&conn, pigeon_api::db::QUOTA_COUNT_SQL);
    assert!(
        !plan
            .iter()
            .any(|step| step.contains("idx_messages_account_direction_created")),
        "dropping the index must change the plan, otherwise the test proves nothing: {plan:?}"
    );
}

// ---------------------------------------------------------------------------
// Gitea #22: a 500 never echoes storage internals
// ---------------------------------------------------------------------------

#[tokio::test]
async fn an_internal_failure_answers_an_opaque_reference_instead_of_the_error() {
    let app = TestApp::new();
    inject_failure(&app.path, "api_messages", None);

    let failed = app
        .post("/v1/emails", Some(&app.full_key), valid_send())
        .await;
    assert_eq!(
        failed.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{:?}",
        failed.body
    );
    let detail = failed.body["detail"].as_str().expect("detail");
    assert!(
        detail.starts_with("internal error (ref: ref_"),
        "the client gets an opaque reference: {detail}"
    );
    assert_eq!(
        detail.matches("ref_").count(),
        1,
        "exactly one reference id: {detail}"
    );
    let lowered = detail.to_lowercase();
    for leaked in [
        "sqlite",
        "table",
        "column",
        "constraint",
        "trigger",
        "injected storage failure",
    ] {
        assert!(
            !lowered.contains(leaked),
            "the 500 detail must not leak {leaked:?}: {detail}"
        );
    }
    // The reference is short, so it fits a support ticket.
    let reference = detail
        .trim_start_matches("internal error (ref: ")
        .trim_end_matches(')');
    assert!(
        (8..=32).contains(&reference.trim_start_matches("ref_").len()),
        "the reference must be a compact id: {reference}"
    );
}

// ---------------------------------------------------------------------------
// Gitea #23: the 404 fallback survives any merge order
// ---------------------------------------------------------------------------

#[tokio::test]
async fn unknown_paths_answer_404_whatever_the_merge_order() {
    let app = TestApp::new();

    // Today's order.
    let current = app.get("/nonexistent", None).await;
    assert_eq!(
        current.status,
        StatusCode::NOT_FOUND,
        "an unknown path is a 404, never a 401: {:?}",
        current.body
    );

    // A `protected(...)` group merged last: with `route_layer` the auth middleware
    // covers only its own routes, so the fallback still answers 404 (Gitea #23).
    let reordered =
        pigeon_api::build_router(app.state.clone(), pigeon_api::MergeOrder::ProtectedLast);
    for key in [None, Some(app.full_key.as_str())] {
        let response = reordered
            .clone()
            .oneshot(build(Method::GET, "/nonexistent", key, None, &[]))
            .await
            .expect("router call");
        assert_eq!(
            response.status(),
            StatusCode::NOT_FOUND,
            "an unknown path must stay a 404 when a protected group merges last \
             (key present: {})",
            key.is_some()
        );
    }
}
