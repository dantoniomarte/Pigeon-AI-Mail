//! Contract coverage: `openapi.yaml` against the live router.
//!
//! Two directions, both of which CI could not see before this test existed:
//!
//! * **No phantom paths** — every path in the spec must be routed by
//!   [`pigeon_api::router`]. A spec path that answers `404` describes an
//!   endpoint that does not exist.
//! * **No undocumented routes** — every `.route("…")` in
//!   `crates/pigeon-api/src/lib.rs` must appear in the spec. A live route that
//!   is absent from the spec is a contract gap (one of them, `GET /v1/instance`,
//!   is load-bearing for the shipped webmail).
//!
//! # Why the spec is parsed by hand
//!
//! The workspace has no YAML parser dependency, and adding one for a test is not
//! worth the supply-chain cost. The scan below is deliberately narrow: it reads
//! only the `paths:` block and only the two indentation levels it needs
//! (2-space path keys, 4-space operation keys). It fails loudly if the block
//! shape changes instead of silently returning nothing, and both tests assert a
//! plausible minimum count so a broken scan cannot pass vacuously.
//!
//! # Existence probing
//!
//! An unauthenticated request to a protected route answers `401`, which already
//! proves the path is routed. The public WKD endpoints are the exception: they
//! answer `404` for an address this instance does not serve, so a `404` there
//! does not distinguish "not routed" from "no such key". Every path is therefore
//! also probed with a method the spec does not declare for it, which axum
//! answers with `405 Method Not Allowed` when — and only when — the path is
//! routed.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::Router;
use pigeon_api::{ApiConfig, AppState};
use pigeon_crypto::MasterKey;
use tempfile::TempDir;
use tower::ServiceExt;

/// Master key for the suite: nothing is sealed, it only has to open the store.
const TEST_MASTER_KEY: [u8; 32] = [0x24; 32];

/// The spec paths are read from the repository root, two levels above this
/// crate (`crates/pigeon-api`).
fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("repository root")
        .to_path_buf()
}

/// Path key -> the operation methods the spec declares for it (lowercase).
///
/// Pragmatic YAML scan, documented above: `paths:` at column 0, path keys at
/// 2-space indentation, operation keys at 4-space indentation.
fn spec_paths() -> BTreeMap<String, BTreeSet<String>> {
    let text = std::fs::read_to_string(repo_root().join("openapi.yaml"))
        .expect("openapi.yaml is readable from the repository root");
    let mut paths: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut in_paths = false;
    let mut current: Option<String> = None;
    for line in text.lines() {
        if !in_paths {
            if line == "paths:" {
                in_paths = true;
            }
            continue;
        }
        // A non-indented, non-blank line ends the block.
        if !line.starts_with(' ') {
            if !line.trim().is_empty() {
                break;
            }
            continue;
        }
        let Some(rest) = line.strip_prefix("  ") else {
            continue;
        };
        if let Some(operation) = rest.strip_prefix("  ") {
            // 4-space indentation: an operation (or a deeper key, ignored).
            if operation.starts_with(' ') {
                continue;
            }
            let key = operation.trim().trim_end_matches(':');
            if matches!(
                key,
                "get" | "put" | "post" | "delete" | "options" | "head" | "patch" | "trace"
            ) {
                let path = current
                    .as_ref()
                    .expect("an operation always follows its path key");
                paths
                    .entry(path.clone())
                    .or_default()
                    .insert(key.to_string());
            }
            continue;
        }
        if rest.starts_with('/') {
            let key = rest.trim().trim_end_matches(':').trim_matches('"');
            current = Some(key.to_string());
            paths.entry(key.to_string()).or_default();
        }
    }
    assert!(
        paths.len() >= 40,
        "spec scan found only {} paths — the parser no longer understands openapi.yaml's shape",
        paths.len()
    );
    paths
}

/// Every path string literal passed to `.route(…)` in the router source.
///
/// Scans for `.route(` (which does not match `.route_layer(`), then the next
/// string literal — the call sites are either single-line or a wrapped
/// `.route(\n    "/path",` so the first quote after the call is the path.
fn router_paths() -> BTreeSet<String> {
    let source = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/lib.rs"))
        .expect("crates/pigeon-api/src/lib.rs is readable");
    let mut routes = BTreeSet::new();
    let mut cursor = 0;
    while let Some(offset) = source[cursor..].find(".route(") {
        let start = cursor + offset + ".route(".len();
        let Some(open) = source[start..].find('"').map(|i| start + i) else {
            break;
        };
        let Some(close) = source[open + 1..].find('"').map(|i| open + 1 + i) else {
            break;
        };
        routes.insert(source[open + 1..close].to_string());
        cursor = close + 1;
    }
    assert!(
        routes.len() >= 40,
        "router scan found only {} routes — the scan no longer understands lib.rs",
        routes.len()
    );
    routes
}

struct TestApp {
    // Dropping the tempdir deletes the database the state holds open.
    _dir: TempDir,
    router: Router,
}

fn test_app() -> TestApp {
    let dir = tempfile::tempdir().expect("tempdir");
    let state = AppState::open(
        dir.path().join("pigeon.db"),
        MasterKey::parse(&TEST_MASTER_KEY).expect("master key"),
        ApiConfig::default(),
    )
    .expect("state");
    let router = pigeon_api::router(state);
    TestApp { _dir: dir, router }
}

/// Replace `{param}` placeholders with a literal so the URI can be requested.
fn concrete(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    let mut in_param = false;
    for ch in path.chars() {
        match ch {
            '{' => {
                in_param = true;
                out.push('x');
            }
            '}' => in_param = false,
            _ if !in_param => out.push(ch),
            _ => {}
        }
    }
    out
}

fn method_of(name: &str) -> Method {
    match name {
        "get" => Method::GET,
        "post" => Method::POST,
        "put" => Method::PUT,
        "patch" => Method::PATCH,
        "delete" => Method::DELETE,
        "head" => Method::HEAD,
        "options" => Method::OPTIONS,
        other => panic!("unexpected operation key {other}"),
    }
}

async fn probe(app: &Router, method: Method, uri: &str) -> StatusCode {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .body(Body::empty())
        .expect("request");
    app.clone()
        .oneshot(request)
        .await
        .expect("router call")
        .status()
}

/// Direction 1: no spec path is a phantom.
#[tokio::test]
async fn every_spec_path_is_routed() {
    let paths = spec_paths();
    let app = test_app();
    let mut failures = Vec::new();
    for (path, methods) in &paths {
        let uri = concrete(path);
        // A method the spec does not declare for this path: a routed path
        // answers 405, an unrouted one 404.
        let undeclared = ["post", "patch", "delete", "put", "get"]
            .into_iter()
            .find(|candidate| !methods.contains(*candidate))
            .expect("no path declares every method");
        let status = probe(&app.router, method_of(undeclared), &uri).await;
        if status == StatusCode::NOT_FOUND {
            failures.push(format!(
                "{path}: probe {undeclared} {uri} answered 404 — the spec documents a path the router does not serve"
            ));
            continue;
        }
        // The documented methods must also be routed. The public WKD endpoints
        // legitimately answer 404 for an address this instance does not serve,
        // so they are covered by the probe above only.
        if path.starts_with("/.well-known/") {
            continue;
        }
        for method in methods {
            let status = probe(&app.router, method_of(method), &uri).await;
            if status == StatusCode::NOT_FOUND {
                failures.push(format!(
                    "{path}: documented {method} {uri} answered 404 — the operation is not routed"
                ));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "openapi.yaml documents paths/operations the router does not serve:\n  {}",
        failures.join("\n  ")
    );
}

/// Direction 2: no live route is missing from the spec.
#[test]
fn every_router_route_is_documented() {
    let spec = spec_paths();
    let missing: Vec<String> = router_paths()
        .into_iter()
        .filter(|route| !spec.contains_key(route))
        .collect();
    assert!(
        missing.is_empty(),
        "crates/pigeon-api/src/lib.rs routes absent from openapi.yaml: {missing:?}"
    );
}
