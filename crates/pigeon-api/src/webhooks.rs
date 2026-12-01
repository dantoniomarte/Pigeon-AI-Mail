//! Webhook delivery engine: the funnel hooks, the payload, the signature and the
//! retrying POST.
//!
//! `docs/API.md` ("Webhooks") is the contract this module implements: six event
//! names, `X-Pigeon-Signature`/`X-Pigeon-Timestamp` over `"<ts>.<raw_body>"`,
//! a 300 s replay window, ten retries on an exponential 1 min → 6 h schedule, and
//! no delivery at all for sandbox sends. The CRUD half lives in
//! [`crate::handlers::webhooks`]; this module owns everything that happens after a
//! message changes state.
//!
//! # One funnel, never a stalled mail path
//!
//! The delivery pipeline (SMTP worker, inbound server) must not wait on a
//! webhook. So [`WebhookEmitter::emit`] does exactly one thing: a bounded
//! `try_send` on a 1024-slot channel ([`DEFAULT_QUEUE_DEPTH`]). It never blocks,
//! never returns an error and never reads the database. Everything else — the
//! account lookup, the payload, the signature, DNS, TLS, retries — happens in the
//! dispatcher's own task, so a receiver that is slow, broken or hostile costs the
//! mail path nothing. A full channel drops the event with a `warn`: a monitoring
//! notification is worth less than a delivery.
//!
//! # Which events exist
//!
//! [`event_kind`] maps the store's event vocabulary onto the six documented
//! names, and returns `None` for everything else — `queued`, `scheduled`,
//! `cancelled` and any future kind. `email.delivered` is deliberately **not**
//! produced: nothing in this tree observes delivery into a foreign mailbox, and
//! inventing it would be a lie in a monitoring feed (it stays reserved in the
//! contract).
//!
//! # Delivery, retries and isolation
//!
//! Per matching webhook: `POST` the payload, then classify the answer — `2xx`
//! done, `408`/`429`/`5xx` and transport failures retry, any other `4xx` drops the
//! delivery (a receiver that says "no" is not going to change its mind). Retries
//! sleep on [`WebhookConfig::retry_schedule`], which defaults to the documented
//! 1 min → 6 h ladder and is injectable so tests do not sleep for hours. Every
//! attempt is bounded by a wall-clock deadline and by a shared
//! [`Semaphore`] of [`WebhookConfig::max_concurrency`] POSTs.
//!
//! Nothing on the mail path reads a delivery outcome, so a webhook can never
//! change whether mail is delivered. Pending retries live in this process only:
//! **a restart drops them** (documented in `docs/API.md`; the durable alternative
//! is a `webhook_deliveries` table, tracked in `docs/ROADMAP.md`).
//!
//! # The SSRF boundary is at dispatch, not at registration
//!
//! Registration cannot resolve a host reliably (and a host that resolves to a
//! public address today can resolve to `127.0.0.1` a minute later), so the guard
//! lives where the address actually exists: `wkd::resolve` once, drop every address
//! that is not a public unicast one ([`is_public_ip`]), and connect to exactly the
//! surviving list — never to a second resolution of the same name. That closes
//! DNS rebinding, which a registration-time check cannot. An empty list after
//! filtering is a refusal, not a fallback.
//!
//! `PIGEON_WEBHOOK_ALLOW_PRIVATE_TARGETS` (default `false`) is the operator's
//! "trust my network" switch: it permits private/loopback targets **and** `http://`
//! URLs, which is what a LAN receiver (n8n, Node-RED, a home automation bridge)
//! needs.

use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use pigeon_crypto::MasterKey;
use tokio::sync::{mpsc, Semaphore};

use crate::db::{ApiDb, WebhookTarget};
use crate::problem::{validation, FieldError, Problem};
use crate::time;

/// Largest payload this engine will send. A `Event` for one message is a few
/// hundred bytes; anything near this bound means the row is not what this code
/// wrote, so the delivery is dropped instead of shipped (fail closed).
pub const MAX_PAYLOAD_BYTES: usize = 8 * 1024;

/// Slots in the emit channel. Sized so a burst of a few thousand events queues
/// without dropping, while a stuck dispatcher still costs bounded memory.
pub const DEFAULT_QUEUE_DEPTH: usize = 1024;

/// Concurrent webhook POSTs across all events.
pub const DEFAULT_CONCURRENCY: usize = 8;

/// Wall-clock budget for one delivery attempt: resolve, connect, TLS, request and
/// response.
pub const DEFAULT_ATTEMPT_DEADLINE: Duration = Duration::from_secs(10);

/// The documented retry ladder, in seconds: 1 min, 2, 4, 8, 16, 32, 64, 128, 256
/// min, 6 h (`docs/API.md`: "exponential 1 min → 6 h, then dropped"). Ten entries
/// are ten retries: the first attempt happens immediately and each entry buys one
/// more, so an event is POSTed at most eleven times.
pub const DEFAULT_RETRY_SCHEDULE_SECS: [u64; 10] =
    [60, 120, 240, 480, 960, 1920, 3840, 7680, 15_360, 21_600];

/// Longest accepted delivery URL (`docs/API.md`).
pub const MAX_URL_LEN: usize = 2048;

/// Minimum length of a caller-supplied signing secret.
pub const MIN_SECRET_LEN: usize = 32;

/// Largest response body read from a receiver. The body is discarded (only the
/// status matters), so this only bounds what a hostile receiver can make the
/// server buffer.
/// The response is discarded after the status line, but `read_with_deadline`
/// reads to EOF (`Connection: close` in the request guarantees one) — the cap
/// only bounds memory. 64 KiB so a well-behaved receiver with a large body is
/// classified by its status, not misread as a transport failure (security
/// review of #8).
const MAX_RESPONSE_BYTES: usize = 64 * 1024;

/// One message-state change worth telling a subscriber about.
///
/// `kind` is the **store's** event kind (`email.deferred`, …), not the delivered
/// name: mapping happens in the dispatcher ([`event_kind`]), so the funnels stay
/// one line and an unknown kind fails closed in one place.
#[derive(Debug, Clone, Copy)]
pub struct WebhookEvent<'a> {
    /// Row id of the message whose state changed.
    pub message_id: i64,
    /// The store's event kind.
    pub kind: &'static str,
    /// The detail the store recorded for the event (the payload's `reason`).
    pub detail: &'a str,
}

/// A sink for message-state changes.
///
/// Production wires [`WebhookDispatcher`]; tests and the default builders use
/// [`NoWebhooks`]. The implementation must be cheap and non-blocking: it is
/// called on the mail path, between a delivery verdict and the queue write.
pub trait WebhookEmitter: Send + Sync {
    /// Hand `event` to the delivery side. Never blocks, never fails.
    fn emit(&self, event: WebhookEvent<'_>);
}

/// The emitter that does nothing — the default for every builder.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoWebhooks;

impl WebhookEmitter for NoWebhooks {
    fn emit(&self, _event: WebhookEvent<'_>) {}
}

/// Delivery tuning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebhookConfig {
    /// Sleeps between retries, in order. Its length is the number of retries.
    pub retry_schedule: Vec<Duration>,
    /// Wall-clock budget per attempt.
    pub attempt_deadline: Duration,
    /// Concurrent POSTs.
    pub max_concurrency: usize,
    /// Emit-channel depth.
    pub queue_depth: usize,
    /// `PIGEON_WEBHOOK_ALLOW_PRIVATE_TARGETS`: permit private/loopback targets
    /// and `http://` URLs.
    pub allow_private_targets: bool,
}

impl Default for WebhookConfig {
    fn default() -> Self {
        Self {
            retry_schedule: DEFAULT_RETRY_SCHEDULE_SECS
                .iter()
                .map(|seconds| Duration::from_secs(*seconds))
                .collect(),
            attempt_deadline: DEFAULT_ATTEMPT_DEADLINE,
            max_concurrency: DEFAULT_CONCURRENCY,
            queue_depth: DEFAULT_QUEUE_DEPTH,
            allow_private_targets: false,
        }
    }
}

impl WebhookConfig {
    /// Total POSTs per webhook per event: the immediate attempt plus one per
    /// schedule entry.
    pub fn max_attempts(&self) -> usize {
        self.retry_schedule.len() + 1
    }
}

/// The event as it crosses the channel: owned, because [`WebhookEmitter::emit`]
/// is called with borrowed data on the mail path.
#[derive(Debug, Clone)]
struct QueuedEvent {
    message_id: i64,
    kind: &'static str,
    detail: String,
}

/// The delivery engine's handle. Holding one keeps the dispatcher task alive.
pub struct WebhookDispatcher {
    tx: mpsc::Sender<QueuedEvent>,
}

impl std::fmt::Debug for WebhookDispatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The channel and the master key are not interesting and must not print.
        f.debug_struct("WebhookDispatcher").finish_non_exhaustive()
    }
}

impl WebhookDispatcher {
    /// Start the delivery task and return its handle.
    ///
    /// Must be called inside a Tokio runtime: the task lives for the life of the
    /// process (a dropped sender ends it).
    pub fn spawn(db: Arc<ApiDb>, master_key: Arc<MasterKey>, config: WebhookConfig) -> Arc<Self> {
        let (tx, mut rx) = mpsc::channel(config.queue_depth);
        let config = Arc::new(config);
        let permits = Arc::new(Semaphore::new(config.max_concurrency));
        tokio::spawn(async move {
            while let Some(event) = rx.recv().await {
                let db = Arc::clone(&db);
                let master_key = Arc::clone(&master_key);
                let config = Arc::clone(&config);
                let permits = Arc::clone(&permits);
                // One task per event, so a slow receiver cannot delay the events
                // behind it. The semaphore bounds the POSTs, not the tasks.
                tokio::spawn(async move {
                    deliver(db, master_key, config, permits, event).await;
                });
            }
        });
        Arc::new(Self { tx })
    }
}

impl WebhookEmitter for WebhookDispatcher {
    fn emit(&self, event: WebhookEvent<'_>) {
        let queued = QueuedEvent {
            message_id: event.message_id,
            kind: event.kind,
            detail: event.detail.to_string(),
        };
        if let Err(error) = self.tx.try_send(queued) {
            // `Full` is the documented trade (drop, never stall the mail path);
            // `Closed` means the process is shutting down.
            tracing::warn!(
                message_id = event.message_id,
                kind = event.kind,
                %error,
                "webhook event dropped: the delivery queue is not accepting events"
            );
        }
    }
}

// ---------------------------------------------------------------- kind mapping

/// The documented event name for a store event kind, or `None`.
///
/// Fail closed: an unknown kind (or one the contract does not publish, such as
/// `queued`/`scheduled`/`cancelled`) is not delivered. `email.delivered` has no
/// mapping on purpose — see the module docs.
pub fn event_kind(store_kind: &str) -> Option<&'static str> {
    Some(match store_kind {
        "email.sent" => "email.sent",
        "email.deferred" => "email.delivery_delayed",
        "email.bounced" => "email.bounced",
        "email.failed" => "email.failed",
        "email.received" => "email.received",
        _ => return None,
    })
}

// -------------------------------------------------------------------- payload

/// The `Event` schema (`openapi.yaml`): `{type, created_at, data}`, nothing else.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Event {
    /// The documented event name.
    #[serde(rename = "type")]
    pub kind: String,
    /// When the delivery was built (ISO 8601, UTC).
    pub created_at: String,
    /// The message facts.
    pub data: EventData,
}

/// The `EventData` schema. Every member is optional in the contract, and the
/// ones this engine does not know are **omitted**, never emitted as `null`.
///
/// `mx`, `code`, `hard` and `auth` are not filled: the funnel detail is a single
/// opaque string, the SMTP verdict is not persisted in a structured form, and the
/// authentication verdicts of an inbound message are not stored on the row. They
/// stay reserved in the contract rather than being guessed.
#[derive(Debug, Clone, serde::Serialize)]
pub struct EventData {
    /// `eml_…` — outbound sends.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_id: Option<String>,
    /// `msg_…` — stored copies (inbound, or delivered locally).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message_id: Option<String>,
    /// Envelope sender.
    pub from_addr: String,
    /// Envelope recipients, always the array form.
    pub to: Vec<String>,
    /// Subject as stored.
    pub subject: String,
    /// The store's event detail, verbatim.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Build the payload for one event from the message facts.
///
/// The `eml_`/`msg_` split follows the message direction: an outbound send is
/// addressed by its lifecycle id, a stored copy by its message id — which is
/// exactly the id the API and the mailbox use for it.
pub fn build_event(kind: &str, target: &WebhookTarget, detail: &str) -> Event {
    let public_id = target.public_id.clone();
    let (email_id, message_id) = match (public_id, target.direction.as_str()) {
        (Some(id), "out") => (Some(id), None),
        (Some(id), _) => (None, Some(id)),
        (None, _) => (None, None),
    };
    Event {
        kind: kind.to_string(),
        created_at: time::iso_now(),
        data: EventData {
            email_id,
            message_id,
            from_addr: target.from_addr.clone(),
            to: target.to_addrs.clone(),
            subject: target.subject.clone(),
            reason: (!detail.is_empty()).then(|| detail.to_string()),
        },
    }
}

// ----------------------------------------------------------- response handling

/// What one attempt's answer means for the delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttemptOutcome {
    /// `2xx`: the receiver has it.
    Delivered,
    /// Transient: try again on the schedule.
    Retry,
    /// Permanent: the receiver refused this delivery; do not retry.
    Dropped,
}

/// Classify an HTTP status.
///
/// `2xx` is delivery; `408`, `429` and `5xx` are transient; any other `4xx` is a
/// refusal (a bad URL, a revoked subscription — retrying changes nothing). A
/// `1xx`/`3xx` answer is not part of the contract: this client does not follow
/// redirects (that would re-open the SSRF hole the address filter closes), so it
/// is treated as a failure the operator must see.
pub fn classify_status(status: u16) -> AttemptOutcome {
    match status {
        200..=299 => AttemptOutcome::Delivered,
        408 | 429 => AttemptOutcome::Retry,
        500..=599 => AttemptOutcome::Retry,
        400..=499 => AttemptOutcome::Dropped,
        _ => AttemptOutcome::Retry,
    }
}

// ------------------------------------------------------------- SSRF guard

/// True when `ip` is a globally routable unicast address.
///
/// Everything else is refused: loopback, RFC 1918 private space, link-local,
/// unique-local (`fc00::/7`), CGNAT (`100.64/10`), `0.0.0.0/8`, multicast,
/// broadcast, the unspecified addresses, documentation ranges and IPv4-mapped
/// IPv6 (judged by the IPv4 address it carries). The filter is deliberately
/// blunt: a webhook receiver has no business on any of them, and a false
/// rejection is visible (the delivery is logged) while a false acceptance is an
/// SSRF primitive.
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_public_v4(v4),
            None => is_public_v6(v6),
        },
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
        // 0.0.0.0/8 ("this network").
        || octets[0] == 0
        // 100.64.0.0/10 (carrier-grade NAT).
        || (octets[0] == 100 && (64..=127).contains(&octets[1])))
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    let segments = ip.segments();
    // fc00::/7 — unique-local (the IPv6 equivalent of RFC 1918).
    if (segments[0] & 0xfe00) == 0xfc00 {
        return false;
    }
    // fe80::/10 link-local and the deprecated fec0::/10 site-local.
    if (segments[0] & 0xffc0) == 0xfe80 || (segments[0] & 0xffc0) == 0xfec0 {
        return false;
    }
    true
}

// ------------------------------------------------------------- URL handling

/// A delivery URL, split into what the transport needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryUrl {
    /// `https` when true, `http` when false.
    pub tls: bool,
    /// Host to resolve (no brackets, no port).
    pub host: String,
    /// Port, defaulting to the scheme's.
    pub port: u16,
    /// Path plus query, always starting with `/`.
    pub path: String,
}

impl DeliveryUrl {
    /// Parse a stored URL. Refuses anything that is not `http`/`https`, because a
    /// row could have been written by an older build or by hand.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let (scheme, rest) = raw
            .split_once("://")
            .ok_or_else(|| format!("{raw:?} is not an absolute URL"))?;
        let tls = match scheme.to_ascii_lowercase().as_str() {
            "https" => true,
            "http" => false,
            other => return Err(format!("{raw:?} uses {other}, not http or https")),
        };
        let (authority, path) = match rest.find('/') {
            Some(index) => (&rest[..index], rest[index..].to_string()),
            None => (rest, "/".to_string()),
        };
        if authority.contains('@') {
            return Err(format!("{raw:?} carries user info"));
        }
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => (
                host.to_string(),
                port.parse::<u16>()
                    .map_err(|_| format!("{raw:?} has an invalid port"))?,
            ),
            _ => (authority.to_string(), if tls { 443 } else { 80 }),
        };
        // An IPv6 literal arrives bracketed; the resolver wants it bare.
        let host = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(&host)
            .to_string();
        if host.is_empty() {
            return Err(format!("{raw:?} has no host"));
        }
        Ok(Self {
            tls,
            host,
            port,
            path,
        })
    }

    /// Value of the `Host:` header: the authority as written, port included when
    /// it is not the scheme's default.
    fn host_header(&self) -> String {
        let default = if self.tls { 443 } else { 80 };
        if self.port == default {
            self.host.clone()
        } else if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

// --------------------------------------------------------- registration rules

/// Validate a delivery URL (`POST /v1/webhooks`).
///
/// `https://` is always accepted. `http://` is accepted only when
/// `allow_private_targets` is on (`PIGEON_WEBHOOK_ALLOW_PRIVATE_TARGETS`): the
/// flag exists for LAN receivers, and a public receiver in the clear would leak
/// every event body to the network. Address filtering happens at dispatch
/// ([`is_public_ip`]), not here — registration cannot resolve reliably, and a
/// name that resolves publicly today can resolve privately later.
pub fn validate_url(raw: &str, allow_private_targets: bool) -> Result<String, Problem> {
    let url = raw.trim();
    let mut errors = Vec::new();
    if url.is_empty() {
        errors.push(FieldError::with_code("url", "required", "url is required"));
    } else if url.len() > MAX_URL_LEN {
        errors.push(FieldError::with_code(
            "url",
            "too-long",
            format!(
                "url is {} characters, above the {MAX_URL_LEN} limit",
                url.len()
            ),
        ));
    } else if url.starts_with("http://") && !allow_private_targets {
        errors.push(FieldError::with_code(
            "url",
            "invalid",
            "url must be an https:// URL: a receiver in the clear leaks every event body \
             (set PIGEON_WEBHOOK_ALLOW_PRIVATE_TARGETS=on for a LAN receiver)",
        ));
    } else if !(url.starts_with("https://") || url.starts_with("http://")) {
        errors.push(FieldError::with_code(
            "url",
            "invalid",
            "url must be an absolute http:// or https:// URL",
        ));
    } else if url.chars().any(char::is_whitespace) {
        errors.push(FieldError::with_code(
            "url",
            "invalid",
            "url must not contain whitespace",
        ));
    } else if DeliveryUrl::parse(url).is_err() {
        errors.push(FieldError::with_code(
            "url",
            "invalid",
            "url must name a host and an optional port, with no user info",
        ));
    }
    if errors.is_empty() {
        Ok(url.to_string())
    } else {
        Err(validation(errors))
    }
}

/// Validate a subscription list against the contract, dropping duplicates.
pub fn validate_events(events: &[String]) -> Result<Vec<String>, Problem> {
    let mut errors = Vec::new();
    if events.is_empty() {
        errors.push(FieldError::with_code(
            "events",
            "required",
            "at least one event is required",
        ));
    }
    let mut validated: Vec<String> = Vec::with_capacity(events.len());
    for (index, event) in events.iter().enumerate() {
        if !crate::models::WEBHOOK_EVENTS.contains(&event.as_str()) {
            errors.push(FieldError::with_code(
                format!("events[{index}]"),
                "invalid",
                format!(
                    "{event:?} is not one of {}",
                    crate::models::WEBHOOK_EVENTS.join(", ")
                ),
            ));
        } else if !validated.contains(event) {
            validated.push(event.clone());
        }
    }
    if errors.is_empty() {
        Ok(validated)
    } else {
        Err(validation(errors))
    }
}

/// Validate a caller-supplied signing secret.
///
/// The HTTP handler and the MCP `manage_webhooks` tool both call this (and
/// [`generate_secret`]) so the two creation paths cannot drift again.
pub fn validate_secret(raw: &str) -> Result<String, Problem> {
    let secret = raw.trim();
    let valid = secret.len() >= MIN_SECRET_LEN
        && secret
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-');
    if valid {
        Ok(secret.to_string())
    } else {
        Err(validation(vec![FieldError::with_code(
            "secret",
            "invalid",
            format!("secret must be at least {MIN_SECRET_LEN} characters of [A-Za-z0-9_-]"),
        )]))
    }
}

/// A fresh signing secret (`whsec_` + 43 base64url chars).
///
/// One entry point for both creation paths, so an MCP-created webhook can be
/// verified by the documented formula exactly like an HTTP-created one.
pub fn generate_secret() -> String {
    pigeon_crypto::generate_webhook_secret()
}

// --------------------------------------------------------------- the POST

/// The addresses this delivery may connect to, after the public-address filter.
///
/// The list is resolved **once**: the caller connects to these exact addresses, so
/// a name that answers with a public address here and a private one on a second
/// lookup (DNS rebinding) never reaches the private one.
fn permitted_addresses(
    url: &DeliveryUrl,
    allow_private_targets: bool,
) -> Result<Vec<SocketAddr>, String> {
    let resolved = crate::wkd::resolve(&url.host, url.port)?;
    if allow_private_targets {
        return Ok(resolved);
    }
    let permitted: Vec<SocketAddr> = resolved
        .into_iter()
        .filter(|address| is_public_ip(address.ip()))
        .collect();
    if permitted.is_empty() {
        return Err(format!(
            "{} resolves only to non-public addresses",
            url.host
        ));
    }
    Ok(permitted)
}

/// Whether dispatch may POST to this URL under the current flag (security
/// review of #8). The address filter below refuses private targets when the
/// flag is off; this refuses the *scheme* — a row registered under a
/// flag-on process must not keep shipping plaintext from a public address
/// after the operator turns the flag off.
fn dispatch_scheme_allowed(url: &DeliveryUrl, allow_private_targets: bool) -> bool {
    url.tls || allow_private_targets
}

/// The raw request bytes for one attempt.
fn request_bytes(url: &DeliveryUrl, timestamp: i64, signature: &str, body: &[u8]) -> Vec<u8> {
    let head = format!(
        "POST {path} HTTP/1.1\r\n\
         Host: {host}\r\n\
         User-Agent: pigeon-mail/webhooks\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {length}\r\n\
         {signature_header}: {signature}\r\n\
         {timestamp_header}: {timestamp}\r\n\
         Connection: close\r\n\r\n",
        path = url.path,
        host = url.host_header(),
        length = body.len(),
        signature_header = pigeon_crypto::WEBHOOK_SIGNATURE_HEADER,
        timestamp_header = pigeon_crypto::WEBHOOK_TIMESTAMP_HEADER,
    );
    let mut request = head.into_bytes();
    request.extend_from_slice(body);
    request
}

/// One POST: connect to the filtered addresses and return the status code.
fn post_once(
    url: &DeliveryUrl,
    request: &[u8],
    deadline: Instant,
    allow_private_targets: bool,
) -> Result<u16, String> {
    let addresses = permitted_addresses(url, allow_private_targets)?;
    let stream = crate::wkd::connect_any(&addresses, deadline)?;
    let raw = if url.tls {
        crate::wkd::tls_request(&url.host, stream, request, deadline, MAX_RESPONSE_BYTES)?
    } else {
        // The flag is on and the operator asked for plain HTTP: the same deadline
        // reader and the same parser, without a TLS layer.
        let mut stream = stream;
        stream
            .write_all(request)
            .map_err(|error| format!("cannot send the request: {error}"))?;
        let bytes = crate::wkd::read_with_deadline(&mut stream, MAX_RESPONSE_BYTES, deadline)?;
        String::from_utf8(bytes).map_err(|_| "the response is not UTF-8/HTTP".to_string())?
    };
    let (status, _body) = crate::wkd::parse_head(&raw)?;
    Ok(status)
}

// ------------------------------------------------------------ the delivery

/// One webhook a payload goes to.
struct PlannedTarget {
    id: String,
    url: String,
    secret: String,
}

/// Everything one event needs, built on the blocking pool.
struct Planned {
    kind: &'static str,
    payload: Vec<u8>,
    targets: Vec<PlannedTarget>,
}

/// Resolve one event into a payload and its recipients. Runs on the blocking
/// pool (every call is `rusqlite`).
fn plan(
    db: &ApiDb,
    master_key: &MasterKey,
    event: &QueuedEvent,
) -> Result<Option<Planned>, String> {
    let Some(kind) = event_kind(event.kind) else {
        return Ok(None);
    };
    let Some(target) = db
        .webhook_target_for_message(event.message_id)
        .map_err(|error| error.to_string())?
    else {
        // The message row is gone (a purge between the event and the delivery).
        return Ok(None);
    };
    if target.sandbox {
        // Defence in depth: sandbox sends are never enqueued, so nothing should
        // reach here. `docs/API.md` is unambiguous anyway.
        tracing::debug!(
            message_id = event.message_id,
            "sandbox send: no webhook delivery"
        );
        return Ok(None);
    }
    let Some(account_id) = target.account_id else {
        return Ok(None);
    };
    let webhooks = db
        .list_webhooks(account_id)
        .map_err(|error| error.to_string())?;
    let matching: Vec<_> = webhooks
        .into_iter()
        .filter(|hook| hook.events.iter().any(|subscribed| subscribed == kind))
        .collect();
    if matching.is_empty() {
        return Ok(None);
    }
    let payload = serde_json::to_vec(&build_event(kind, &target, &event.detail))
        .map_err(|error| format!("cannot serialize the webhook payload: {error}"))?;
    if payload.len() > MAX_PAYLOAD_BYTES {
        tracing::error!(
            message_id = event.message_id,
            kind,
            bytes = payload.len(),
            "webhook payload is above the {MAX_PAYLOAD_BYTES} byte limit: dropping the delivery"
        );
        return Ok(None);
    }
    let mut targets = Vec::with_capacity(matching.len());
    for hook in matching {
        match db.webhook_secret(master_key, account_id, &hook.public_id) {
            Ok(Some(secret)) => targets.push(PlannedTarget {
                id: hook.public_id,
                url: hook.url,
                secret,
            }),
            Ok(None) => tracing::warn!(
                webhook = %hook.public_id,
                "webhook disappeared before its delivery"
            ),
            Err(error) => tracing::error!(
                webhook = %hook.public_id,
                %error,
                "could not open the webhook secret: skipping this delivery"
            ),
        }
    }
    Ok(Some(Planned {
        kind,
        payload,
        targets,
    }))
}

/// Deliver one event to every matching webhook of its account.
async fn deliver(
    db: Arc<ApiDb>,
    master_key: Arc<MasterKey>,
    config: Arc<WebhookConfig>,
    permits: Arc<Semaphore>,
    event: QueuedEvent,
) {
    let message_id = event.message_id;
    let planned = tokio::task::spawn_blocking(move || plan(&db, &master_key, &event)).await;
    let planned = match planned {
        Ok(Ok(planned)) => planned,
        Ok(Err(error)) => {
            tracing::warn!(message_id, %error, "webhook delivery could not be prepared");
            return;
        }
        Err(error) => {
            tracing::error!(message_id, %error, "webhook planning task failed");
            return;
        }
    };
    let Some(planned) = planned else {
        return;
    };
    for target in planned.targets {
        deliver_one(&config, &permits, planned.kind, &planned.payload, target).await;
    }
}

/// POST one payload to one webhook, retrying on the configured schedule.
async fn deliver_one(
    config: &WebhookConfig,
    permits: &Semaphore,
    kind: &str,
    payload: &[u8],
    target: PlannedTarget,
) {
    let url = match DeliveryUrl::parse(&target.url) {
        Ok(url) => url,
        Err(error) => {
            tracing::warn!(webhook = %target.id, %error, "webhook URL is not usable");
            return;
        }
    };
    // The scheme rule is enforced at dispatch too, not only at registration
    // (security review of #8): a row registered while the private-targets
    // flag was on must not keep shipping plaintext after the operator turns
    // the flag off. Terminal, not retried — the condition cannot clear
    // mid-process.
    if !dispatch_scheme_allowed(&url, config.allow_private_targets) {
        tracing::warn!(
            webhook = %target.id,
            "plaintext webhook target refused at dispatch: PIGEON_WEBHOOK_ALLOW_PRIVATE_TARGETS is off"
        );
        return;
    }
    let max_attempts = config.max_attempts();
    let mut attempt = 0usize;
    loop {
        attempt += 1;
        // A fresh timestamp per attempt: retries are minutes (and up to six hours)
        // apart, so reusing the first one would put every retry outside the
        // receiver's 300 s replay window.
        let timestamp = time::now_unix();
        let signature = pigeon_crypto::webhook_signature(&target.secret, timestamp, payload);
        let request = request_bytes(&url, timestamp, &signature, payload);
        let started = Instant::now();
        let deadline = started + config.attempt_deadline;
        let allow_private_targets = config.allow_private_targets;
        let attempt_url = url.clone();
        let answer = {
            // The permit bounds concurrent POSTs; it is released while the
            // delivery sleeps, so a waiting retry does not hold a slot.
            let Ok(_permit) = permits.acquire().await else {
                return;
            };
            tokio::task::spawn_blocking(move || {
                post_once(&attempt_url, &request, deadline, allow_private_targets)
            })
            .await
        };
        let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let last_attempt = attempt >= max_attempts;
        let outcome = match answer {
            Ok(Ok(status)) => {
                let outcome = classify_status(status);
                match outcome {
                    AttemptOutcome::Delivered => tracing::info!(
                        webhook = %target.id,
                        kind,
                        attempt,
                        status,
                        elapsed_ms,
                        body_bytes = payload.len(),
                        "webhook delivered"
                    ),
                    AttemptOutcome::Dropped => tracing::warn!(
                        webhook = %target.id,
                        kind,
                        attempt,
                        status,
                        elapsed_ms,
                        body_bytes = payload.len(),
                        "webhook refused this delivery: not retrying"
                    ),
                    AttemptOutcome::Retry => {
                        if last_attempt {
                            tracing::error!(
                                webhook = %target.id,
                                kind,
                                attempt,
                                status,
                                elapsed_ms,
                                body_bytes = payload.len(),
                                "webhook delivery failed on the last attempt: dropping it"
                            );
                        } else {
                            tracing::warn!(
                                webhook = %target.id,
                                kind,
                                attempt,
                                status,
                                elapsed_ms,
                                body_bytes = payload.len(),
                                "webhook delivery will be retried"
                            );
                        }
                    }
                }
                outcome
            }
            other => {
                let error = match other {
                    Ok(Err(error)) => error,
                    Err(error) => format!("delivery task failed: {error}"),
                    Ok(Ok(_)) => unreachable!("handled above"),
                };
                if last_attempt {
                    tracing::error!(
                        webhook = %target.id,
                        kind,
                        attempt,
                        elapsed_ms,
                        body_bytes = payload.len(),
                        %error,
                        "webhook transport failed on the last attempt: dropping it"
                    );
                } else {
                    tracing::warn!(
                        webhook = %target.id,
                        kind,
                        attempt,
                        elapsed_ms,
                        body_bytes = payload.len(),
                        %error,
                        "webhook transport failed: will be retried"
                    );
                }
                AttemptOutcome::Retry
            }
        };
        match outcome {
            AttemptOutcome::Delivered | AttemptOutcome::Dropped => return,
            AttemptOutcome::Retry => {
                if last_attempt {
                    return;
                }
                let delay = config.retry_schedule[attempt - 1];
                tokio::time::sleep(delay).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target() -> WebhookTarget {
        WebhookTarget {
            account_id: Some(7),
            sandbox: false,
            public_id: Some("eml_0000000000000001".to_string()),
            direction: "out".to_string(),
            from_addr: "dana@pigeonmail.dev".to_string(),
            to_addrs: vec!["carol@example.org".to_string()],
            subject: "Invoice #2041 paid".to_string(),
        }
    }

    #[test]
    fn the_retry_schedule_is_the_documented_ladder() {
        let schedule: Vec<u64> = WebhookConfig::default()
            .retry_schedule
            .iter()
            .map(|delay| delay.as_secs())
            .collect();
        assert_eq!(schedule.len(), 10, "ten retries, as documented");
        assert_eq!(schedule, DEFAULT_RETRY_SCHEDULE_SECS.to_vec());
        assert_eq!(schedule[0], 60, "the first retry is one minute later");
        assert_eq!(schedule[9], 21_600, "the last retry is six hours later");
        assert!(
            schedule[..9].windows(2).all(|pair| pair[1] == pair[0] * 2),
            "the ladder doubles up to the ceiling: {schedule:?}"
        );
        assert!(
            schedule[9] <= schedule[8] * 2,
            "the last entry is clamped to the six-hour ceiling, not doubled again"
        );
        assert_eq!(WebhookConfig::default().max_attempts(), 11);
    }

    #[test]
    fn kinds_map_to_the_contract_and_fail_closed() {
        assert_eq!(event_kind("email.sent"), Some("email.sent"));
        assert_eq!(
            event_kind("email.deferred"),
            Some("email.delivery_delayed"),
            "the store says `deferred`; the contract says `delivery_delayed`"
        );
        assert_eq!(event_kind("email.bounced"), Some("email.bounced"));
        assert_eq!(event_kind("email.failed"), Some("email.failed"));
        assert_eq!(event_kind("email.received"), Some("email.received"));
        for unpublished in [
            "queued",
            "scheduled",
            "cancelled",
            "email.delivered",
            "email.exploded",
            "",
        ] {
            assert_eq!(
                event_kind(unpublished),
                None,
                "{unpublished:?} must not reach a subscriber"
            );
        }
    }

    #[test]
    fn the_payload_is_exactly_the_contract_shape() {
        let event = build_event("email.sent", &target(), "mx=1 code=250 ok");
        let json: serde_json::Value =
            serde_json::from_slice(&serde_json::to_vec(&event).expect("serialize"))
                .expect("valid json");
        let mut keys: Vec<&str> = json
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(keys, vec!["created_at", "data", "type"], "{json}");
        assert_eq!(json["type"], "email.sent");
        assert!(
            json["created_at"].as_str().expect("string").ends_with('Z'),
            "ISO 8601 UTC: {json}"
        );

        let data = json["data"].as_object().expect("data object");
        let mut data_keys: Vec<&str> = data.keys().map(String::as_str).collect();
        data_keys.sort_unstable();
        assert_eq!(
            data_keys,
            vec!["email_id", "from_addr", "reason", "subject", "to"],
            "no `mx`/`code`/`hard`/`auth`, and no `message_id` on an outbound send"
        );
        assert_eq!(data["email_id"], "eml_0000000000000001");
        assert_eq!(data["from_addr"], "dana@pigeonmail.dev");
        assert_eq!(data["to"][0], "carol@example.org", "the array form");
        assert_eq!(data["reason"], "mx=1 code=250 ok");

        // A stored copy is addressed by its message id instead.
        let stored = WebhookTarget {
            public_id: Some("msg_0000002a".to_string()),
            direction: "in".to_string(),
            sandbox: false,
            ..target()
        };
        let json = serde_json::to_value(build_event("email.received", &stored, "")).expect("json");
        assert_eq!(json["data"]["message_id"], "msg_0000002a");
        assert!(
            json["data"].get("email_id").is_none(),
            "absent, never null: {json}"
        );
        assert!(
            json["data"].get("reason").is_none(),
            "an empty detail is omitted: {json}"
        );
    }

    #[test]
    fn only_public_unicast_addresses_are_allowed() {
        let public: [&str; 5] = [
            "8.8.8.8",
            "1.1.1.1",
            "93.184.216.34",
            "2001:4860:4860::8888",
            "2606:2800:220:1:248:1893:25c8:1946",
        ];
        for address in public {
            let ip: IpAddr = address.parse().expect("ip");
            assert!(is_public_ip(ip), "{address} is a public address");
        }
        let refused: [&str; 17] = [
            "127.0.0.1",        // loopback
            "127.10.0.1",       // loopback, whole 127/8
            "10.0.0.1",         // RFC 1918
            "172.16.0.1",       // RFC 1918
            "192.168.1.1",      // RFC 1918
            "169.254.1.1",      // link-local
            "100.64.0.1",       // CGNAT
            "0.0.0.0",          // unspecified
            "0.1.2.3",          // 0/8
            "224.0.0.1",        // multicast
            "255.255.255.255",  // broadcast
            "192.0.2.5",        // documentation
            "::1",              // IPv6 loopback
            "::",               // IPv6 unspecified
            "fe80::1",          // IPv6 link-local
            "fc00::1",          // IPv6 unique-local
            "::ffff:127.0.0.1", // IPv4-mapped loopback
        ];
        for address in refused {
            let ip: IpAddr = address.parse().expect("ip");
            assert!(!is_public_ip(ip), "{address} must be refused");
        }
        // IPv4-mapped IPv6 is judged by the address it carries.
        let mapped: IpAddr = "::ffff:8.8.8.8".parse().expect("ip");
        assert!(is_public_ip(mapped));
        let mapped_private: IpAddr = "::ffff:10.0.0.1".parse().expect("ip");
        assert!(!is_public_ip(mapped_private));
    }

    #[test]
    fn responses_are_classified_by_what_the_receiver_means() {
        assert_eq!(classify_status(200), AttemptOutcome::Delivered);
        assert_eq!(classify_status(202), AttemptOutcome::Delivered);
        assert_eq!(classify_status(204), AttemptOutcome::Delivered);
        assert_eq!(classify_status(408), AttemptOutcome::Retry);
        assert_eq!(classify_status(429), AttemptOutcome::Retry);
        assert_eq!(classify_status(500), AttemptOutcome::Retry);
        assert_eq!(classify_status(503), AttemptOutcome::Retry);
        assert_eq!(classify_status(400), AttemptOutcome::Dropped);
        assert_eq!(classify_status(401), AttemptOutcome::Dropped);
        assert_eq!(classify_status(404), AttemptOutcome::Dropped);
        assert_eq!(classify_status(410), AttemptOutcome::Dropped);
        // Not part of the contract: never followed, so it is a visible failure.
        assert_eq!(classify_status(301), AttemptOutcome::Retry);
    }

    #[test]
    fn urls_are_parsed_into_scheme_host_port_and_path() {
        let parsed = DeliveryUrl::parse("https://example.com/hook?x=1").expect("parses");
        assert_eq!(
            parsed,
            DeliveryUrl {
                tls: true,
                host: "example.com".to_string(),
                port: 443,
                path: "/hook?x=1".to_string(),
            }
        );
        assert_eq!(parsed.host_header(), "example.com");
        let plain = DeliveryUrl::parse("http://127.0.0.1:8080").expect("parses");
        assert!(!plain.tls);
        assert_eq!(plain.port, 8080);
        assert_eq!(plain.path, "/");
        assert_eq!(plain.host_header(), "127.0.0.1:8080");
        let v6 = DeliveryUrl::parse("http://[::1]:9000/hook").expect("parses");
        assert_eq!(v6.host, "::1");
        assert_eq!(v6.port, 9000);
        assert_eq!(v6.host_header(), "[::1]:9000");
        for bad in [
            "ftp://example.com/hook",
            "example.com/hook",
            "https://user:pass@example.com/",
            "https:///hook",
        ] {
            assert!(DeliveryUrl::parse(bad).is_err(), "{bad:?} must be refused");
        }
    }

    #[test]
    fn dispatch_refuses_a_plaintext_target_once_the_flag_is_off() {
        // Security review of #8: the scheme rule is enforced at DISPATCH too,
        // not only at registration — a row created while the private-targets
        // flag was on must not keep shipping plaintext after the operator
        // turns it off. The gap needs a public address (the private case is
        // already refused by the address filter), so the pin is on the pure
        // predicate, not the network path.
        let http_url = DeliveryUrl::parse("http://webhook.invalid/hook").expect("parses");
        let https_url = DeliveryUrl::parse("https://webhook.invalid/hook").expect("parses");
        assert!(
            dispatch_scheme_allowed(&https_url, false),
            "https is always fine"
        );
        assert!(
            dispatch_scheme_allowed(&http_url, true),
            "the flag on is the operator asking for plain HTTP"
        );
        assert!(
            !dispatch_scheme_allowed(&http_url, false),
            "plaintext to a public target must be refused at dispatch"
        );
    }

    #[test]
    fn registration_requires_https_unless_private_targets_are_allowed() {
        assert_eq!(
            validate_url(" https://example.com/hook ", false).expect("https"),
            "https://example.com/hook"
        );
        // The flag off: a LAN receiver over plain HTTP is refused (D3/D7).
        let error = validate_url("http://localhost:8080/hook", false).unwrap_err();
        assert_eq!(error.status, 422);
        assert_eq!(
            error.errors.as_ref().expect("fields")[0].code.as_deref(),
            Some("invalid")
        );
        // The flag on: the operator asked for it.
        assert_eq!(
            validate_url("http://localhost:8080/hook", true).expect("LAN receiver"),
            "http://localhost:8080/hook"
        );
        assert!(validate_url("https://example.com/hook", true).is_ok());
        for bad in [
            "",
            "example.com/hook",
            "ftp://example.com",
            "https://exa mple.com",
            "https://user:pass@example.com/",
        ] {
            assert!(
                validate_url(bad, false).is_err(),
                "{bad:?} must be rejected"
            );
        }
        assert!(validate_url(
            &format!("https://example.com/{}", "a".repeat(MAX_URL_LEN)),
            false
        )
        .is_err());
    }

    #[test]
    fn events_come_from_the_contract_list_and_are_deduplicated() {
        let events = validate_events(&[
            "email.sent".to_string(),
            "email.sent".to_string(),
            "email.bounced".to_string(),
        ])
        .expect("valid");
        assert_eq!(events, vec!["email.sent", "email.bounced"]);
        assert!(validate_events(&[]).is_err());
        let error = validate_events(&["email.exploded".to_string()]).unwrap_err();
        assert_eq!(error.errors.as_ref().unwrap()[0].field, "events[0]");
    }

    #[test]
    fn supplied_secrets_are_format_checked_and_the_generator_matches() {
        assert!(validate_secret(&"a".repeat(32)).is_ok());
        assert!(validate_secret(&"a".repeat(31)).is_err());
        assert!(validate_secret("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!").is_err());
        let generated = generate_secret();
        assert!(generated.starts_with("whsec_"));
        assert_eq!(generated.len(), 6 + 43);
        assert!(validate_secret(&generated).is_ok());
    }

    /// The signature a receiver recomputes from the documented formula must match
    /// the header this engine sends — the request bytes are the contract.
    #[test]
    fn the_request_carries_the_documented_signature_headers() {
        let url = DeliveryUrl::parse("https://example.com/hook").expect("parses");
        let body = br#"{"type":"email.sent"}"#;
        let timestamp = 1_700_000_000i64;
        let signature = pigeon_crypto::webhook_signature("whsec_req", timestamp, body);
        let request = request_bytes(&url, timestamp, &signature, body);
        let text = String::from_utf8(request).expect("ascii request");

        assert!(text.starts_with("POST /hook HTTP/1.1\r\n"), "{text}");
        assert!(text.contains("\r\nHost: example.com\r\n"), "{text}");
        assert!(text.contains("\r\nContent-Type: application/json\r\n"));
        assert!(text.contains(&format!("\r\nX-Pigeon-Signature: {signature}\r\n")));
        assert!(text.contains(&format!("\r\nX-Pigeon-Timestamp: {timestamp}\r\n")));
        assert!(text.contains(&format!("\r\nContent-Length: {}\r\n", body.len())));
        // The body follows the blank line, byte for byte — the signature covers
        // exactly these bytes.
        let (_, sent_body) = text.split_once("\r\n\r\n").expect("header terminator");
        assert_eq!(sent_body.as_bytes(), body);
        assert!(pigeon_crypto::verify_webhook_signature(
            "whsec_req",
            timestamp,
            sent_body.as_bytes(),
            &signature,
            timestamp
        ));
    }
}
