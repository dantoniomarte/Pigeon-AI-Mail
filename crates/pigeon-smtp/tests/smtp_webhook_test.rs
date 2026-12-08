//! Webhook delivery, end to end.
//!
//! A real [`QueueWorker`] drains a real queue row and a real receiver on loopback
//! gets the POST; the receiver verifies the signature with the formula
//! `docs/API.md` documents. Nothing here stubs the engine: the only test-only
//! knob is [`WebhookConfig`]'s retry schedule (milliseconds instead of the
//! production minutes-to-hours ladder) and the private-target flag, which is what
//! lets the engine talk to a loopback receiver at all.
//!
//! The point of the suite is the isolation contract: a webhook that fails (or is
//! slow, or is down) must not change what happens to the mail.

mod support;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use pigeon_api::webhooks::{WebhookConfig, WebhookDispatcher, WebhookEmitter, WebhookEvent};
use pigeon_core::StartTlsMode;
use pigeon_smtp::dns::{LookupFuture, MxRecord, MxResolver, MxSource};
use pigeon_smtp::worker::StoreDkimKeys;
use pigeon_smtp::{
    DeliveryConfig, InboundSmtpServer, OutboundSmtpClient, QueueWorker, ServerConfig, WorkerConfig,
};
use store::Storage;
use support::{start_inbound, FakeMx, RawClient, TestEnv};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// A resolver that always answers with loopback, so no test needs DNS.
struct FixedMxSource {
    records: Vec<MxRecord>,
}

impl MxSource for FixedMxSource {
    fn mx_records<'a>(&'a self, _domain: &'a str) -> LookupFuture<'a, Vec<MxRecord>> {
        let records = self.records.clone();
        Box::pin(async move { Ok(records) })
    }
}

fn client_for(fake: &FakeMx) -> OutboundSmtpClient {
    let resolver = MxResolver::new(FixedMxSource {
        records: vec![MxRecord::new(10, "127.0.0.1")],
    })
    .with_test_port(fake.address.port());
    OutboundSmtpClient::new(
        resolver,
        DeliveryConfig {
            starttls: StartTlsMode::Opportunistic,
            timeout: Duration::from_secs(5),
            ..DeliveryConfig::default()
        },
    )
}

fn worker(env: &TestEnv, client: OutboundSmtpClient) -> QueueWorker {
    QueueWorker::new(
        Arc::clone(&env.store),
        Arc::clone(&env.db),
        Arc::clone(&env.master_key),
        Arc::new(client),
        Arc::new(StoreDkimKeys::new(
            Arc::clone(&env.store),
            Arc::clone(&env.master_key),
        )),
        WorkerConfig {
            worker_id: "webhook-test".to_string(),
            poll_interval: Duration::from_millis(10),
            ..WorkerConfig::default()
        },
    )
}

/// The engine as the tests need it: fast retries, loopback receivers allowed.
fn config() -> WebhookConfig {
    WebhookConfig {
        retry_schedule: vec![Duration::from_millis(20); 3],
        attempt_deadline: Duration::from_secs(5),
        allow_private_targets: true,
        ..WebhookConfig::default()
    }
}

/// One request as the receiver saw it.
#[derive(Debug, Clone)]
struct Received {
    signature: String,
    timestamp: String,
    body: Vec<u8>,
    /// Diagnostics for issue #55: who connected and what the head actually was.
    peer: Option<std::net::SocketAddr>,
    head: String,
}

impl Received {
    /// Verify with the documented formula and the 300 s replay window.
    fn verifies(&self, secret: &str) -> bool {
        let Ok(timestamp) = self.timestamp.parse::<i64>() else {
            return false;
        };
        pigeon_crypto::verify_webhook_signature(
            secret,
            timestamp,
            &self.body,
            &self.signature,
            pigeon_api::time::now_unix(),
        )
    }

    /// The timestamp is genuinely covered by the MAC: shifting it by one second
    /// must make the same signature invalid. This is the property the shared
    /// verifier cannot prove on its own (sender and verifier would agree on a
    /// formula that ignored the timestamp).
    fn binds_the_timestamp(&self, secret: &str) -> bool {
        let Ok(timestamp) = self.timestamp.parse::<i64>() else {
            return false;
        };
        !pigeon_crypto::verify_webhook_signature(
            secret,
            timestamp + 1,
            &self.body,
            &self.signature,
            timestamp + 1,
        )
    }

    fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body).expect("the payload is JSON")
    }
}

/// A webhook receiver on loopback that answers with a scripted status per request
/// (`200` once the script is exhausted) and records what it got.
struct Receiver {
    address: SocketAddr,
    requests: Arc<AtomicUsize>,
    received: Arc<Mutex<Vec<Received>>>,
}

impl Receiver {
    async fn start(statuses: Vec<u16>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        let requests = Arc::new(AtomicUsize::new(0));
        let received = Arc::new(Mutex::new(Vec::new()));
        let script = Arc::new(Mutex::new(statuses));
        let counter = Arc::clone(&requests);
        let log = Arc::clone(&received);
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let counter = Arc::clone(&counter);
                let log = Arc::clone(&log);
                let script = Arc::clone(&script);
                tokio::spawn(async move {
                    let Some(request) = read_request(&mut stream).await else {
                        return;
                    };
                    // Diagnostics for issue #55: every request is logged with
                    // its peer and raw head, so foreign connections stay
                    // visible.
                    eprintln!(
                        "[receiver] request from {:?}: head {:?}",
                        request.peer, request.head
                    );
                    // Issue #55, root cause: this machine runs background
                    // services that probe every loopback port with unsigned
                    // `GET /` requests (observed: `Go-http-client/1.1`, empty
                    // body, once via the IP and once via `localhost`). They
                    // are not webhook deliveries; counting them raced the
                    // assertions under load. A webhook delivery is always a
                    // signed POST to /hook — everything else gets a 200 and
                    // is not counted.
                    let is_webhook_delivery = request.head.starts_with("POST ")
                        && request.signature.starts_with("sha256=");
                    if !is_webhook_delivery {
                        let _ = stream
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                        return;
                    }
                    counter.fetch_add(1, Ordering::SeqCst);
                    log.lock().expect("lock").push(request);
                    let status = {
                        let mut script = script.lock().expect("lock");
                        if script.is_empty() {
                            200
                        } else {
                            script.remove(0)
                        }
                    };
                    let answer = format!(
                        "HTTP/1.1 {status} X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = stream.write_all(answer.as_bytes()).await;
                });
            }
        });
        Self {
            address,
            requests,
            received,
        }
    }

    fn url(&self) -> String {
        format!("http://{}/hook", self.address)
    }

    fn requests(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }

    fn received(&self) -> Vec<Received> {
        self.received.lock().expect("lock").clone()
    }

    /// The received request bodies (each webhook payload carries the message
    /// id): failure diagnostics telling which event was delivered and how
    /// many times (issue #55).
    fn bodies(&self) -> Vec<String> {
        self.received()
            .iter()
            .map(|r| String::from_utf8_lossy(&r.body).into_owned())
            .collect()
    }

    /// Wait until the receiver has seen `count` requests.
    async fn wait_for(&self, count: usize) {
        let started = Instant::now();
        while self.requests() < count {
            assert!(
                started.elapsed() < Duration::from_secs(20),
                "the receiver saw {} of {count} requests",
                self.requests()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Wait until no new request has arrived for `quiet` — a latched stability
    /// window (issue #55): a fixed sleep races the engine under full-suite load,
    /// while a quiet period far longer than the retry schedule proves the count
    /// is final before the assertion reads it.
    async fn wait_quiet(&self, quiet: Duration) {
        let started = Instant::now();
        let mut last_change = Instant::now();
        let mut last_count = self.requests();
        loop {
            assert!(
                started.elapsed() < Duration::from_secs(20),
                "the receiver never went quiet: {} requests and counting",
                self.requests()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
            let count = self.requests();
            if count != last_count {
                last_count = count;
                last_change = Instant::now();
            } else if last_change.elapsed() >= quiet {
                return;
            }
        }
    }
}

/// Read one HTTP request (head plus `Content-Length` body) off `stream`.
async fn read_request(stream: &mut TcpStream) -> Option<Received> {
    let mut buffer: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(position) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buffer[..position]).into_owned();
            let mut length = 0usize;
            let mut signature = String::new();
            let mut timestamp = String::new();
            for line in head.split("\r\n").skip(1) {
                let Some((name, value)) = line.split_once(':') else {
                    continue;
                };
                let value = value.trim();
                match name.to_ascii_lowercase().as_str() {
                    "content-length" => length = value.parse().unwrap_or(0),
                    "x-pigeon-signature" => signature = value.to_string(),
                    "x-pigeon-timestamp" => timestamp = value.to_string(),
                    _ => {}
                }
            }
            let start = position + 4;
            while buffer.len() < start + length {
                let read = stream.read(&mut chunk).await.ok()?;
                if read == 0 {
                    return None;
                }
                buffer.extend_from_slice(&chunk[..read]);
            }
            return Some(Received {
                signature,
                timestamp,
                body: buffer[start..start + length].to_vec(),
                peer: stream.peer_addr().ok(),
                head: head.clone(),
            });
        }
        let read = stream.read(&mut chunk).await.ok()?;
        if read == 0 {
            return None;
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
}

fn secret() -> String {
    format!("whsec_{}", "s".repeat(43))
}

/// The isolation proof: the receiver fails twice, the engine retries, and the
/// queue row is settled `sent` with its `email.sent` event **before** any of that
/// matters to the mail.
#[tokio::test]
async fn a_failing_receiver_retries_without_holding_the_mail() {
    let env = TestEnv::new();
    let account_id = env.account("dana@pigeonmail.dev");
    let (message_id, public_id) = env.queue_outbound(
        account_id,
        "dana@pigeonmail.dev",
        &["carol@example.org"],
        "Isolation",
        "the mail does not care",
    );
    let receiver = Receiver::start(vec![500, 500]).await;
    let secret = secret();
    env.db
        .create_webhook(
            &env.master_key,
            account_id,
            &receiver.url(),
            &["email.sent".to_string()],
            &secret,
        )
        .expect("create webhook");
    let dispatcher =
        WebhookDispatcher::spawn(Arc::clone(&env.db), Arc::clone(&env.master_key), config());
    let fake = FakeMx::start(false).await;
    let worker = worker(&env, client_for(&fake)).with_webhooks(dispatcher);

    let settled = worker.drain(10).await.expect("drain");
    assert_eq!(settled, 1, "one job was due");

    // --- the mail path already finished, and it is not waiting on the webhook --
    assert_eq!(
        env.queue_rows_for(message_id),
        0,
        "a failing webhook must not leave the job queued"
    );
    let kinds: Vec<String> = env
        .store
        .list_events(message_id)
        .expect("events")
        .into_iter()
        .map(|(kind, _, _)| kind)
        .collect();
    assert!(
        kinds.iter().any(|kind| kind == "email.sent"),
        "the lifecycle event is recorded regardless of the webhook: {kinds:?}"
    );
    assert_eq!(fake.count(), 1, "the mail was delivered once");

    // --- and the delivery still happened, on the retry schedule --------------
    receiver.wait_for(3).await;
    let received = receiver.received();
    assert_eq!(received.len(), 3, "two 5xx answers then a 2xx");
    for (index, request) in received.iter().enumerate() {
        assert!(
            request.verifies(&secret),
            "attempt {} must carry a signature the documented verifier accepts: {request:?}",
            index + 1
        );
        assert!(
            request.binds_the_timestamp(&secret),
            "the signature must cover the timestamp, not just the body: {request:?}"
        );
        assert_eq!(
            request.json(),
            received[0].json(),
            "every attempt carries the same payload"
        );
    }
    let payload = received[2].json();
    assert_eq!(payload["type"], "email.sent");
    assert_eq!(
        payload["data"]["email_id"], public_id,
        "an outbound send is addressed by its eml_ id"
    );
    assert_eq!(payload["data"]["from_addr"], "dana@pigeonmail.dev");
    assert_eq!(payload["data"]["to"][0], "carol@example.org");
}

/// A receiver that never accepts is dropped after the schedule is spent — and the
/// mail is still delivered.
#[tokio::test]
async fn a_receiver_that_never_accepts_is_dropped_after_the_schedule() {
    let env = TestEnv::new();
    let account_id = env.account("dana@pigeonmail.dev");
    let (message_id, _public_id) = env.queue_outbound(
        account_id,
        "dana@pigeonmail.dev",
        &["carol@example.org"],
        "Never accepts",
        "body",
    );
    let receiver = Receiver::start(vec![503; 16]).await;
    env.db
        .create_webhook(
            &env.master_key,
            account_id,
            &receiver.url(),
            &["email.sent".to_string()],
            &secret(),
        )
        .expect("create webhook");
    let dispatcher =
        WebhookDispatcher::spawn(Arc::clone(&env.db), Arc::clone(&env.master_key), config());
    let fake = FakeMx::start(false).await;
    let worker = worker(&env, client_for(&fake)).with_webhooks(dispatcher);

    assert_eq!(worker.drain(10).await.expect("drain"), 1);
    assert_eq!(env.queue_rows_for(message_id), 0);

    // The injected schedule has three entries: the immediate attempt plus three
    // retries, then the delivery is dropped.
    receiver.wait_for(4).await;
    // Latched stability (issue #55): instead of a fixed sleep, wait until no new
    // request arrives for a window far longer than the whole retry schedule
    // (3 × 20 ms), then pin the final count.
    receiver.wait_quiet(Duration::from_secs(1)).await;
    assert_eq!(
        receiver.requests(),
        4,
        "the engine stops at the end of the schedule instead of retrying forever; bodies: {:?}",
        receiver.bodies()
    );
    assert!(
        env.store
            .list_events(message_id)
            .expect("events")
            .iter()
            .any(|(kind, _, _)| kind == "email.sent"),
        "the mail verdict never depended on the webhook"
    );
}

/// An inbound message reaches the receiving account's webhook as
/// `email.received`, addressed by its `msg_` id.
#[tokio::test]
async fn an_inbound_message_reaches_the_receiving_accounts_webhook() {
    let env = TestEnv::new();
    let account_id = env.account("carol@example.com");
    let receiver = Receiver::start(vec![]).await;
    let secret = secret();
    env.db
        .create_webhook(
            &env.master_key,
            account_id,
            &receiver.url(),
            &["email.received".to_string()],
            &secret,
        )
        .expect("create webhook");
    let dispatcher =
        WebhookDispatcher::spawn(Arc::clone(&env.db), Arc::clone(&env.master_key), config());
    let server = Arc::new(
        InboundSmtpServer::new(
            Arc::clone(&env.store),
            Arc::clone(&env.db),
            Arc::clone(&env.master_key),
            ServerConfig::default(),
        )
        .with_webhooks(dispatcher),
    );
    let (address, stop) = start_inbound(server).await;

    let mut client = RawClient::connect(address).await;
    assert_eq!(client.read_reply().await.0, 220);
    assert_eq!(client.ehlo("sender.example").await.0, 250);
    assert_eq!(client.send("MAIL FROM:<dana@example.org>").await.0, 250);
    assert_eq!(client.send("RCPT TO:<carol@example.com>").await.0, 250);
    assert_eq!(client.send("DATA").await.0, 354);
    let message = concat!(
        "From: Dana <dana@example.org>\r\n",
        "To: carol@example.com\r\n",
        "Subject: Webhook me\r\n",
        "Date: Fri, 06 Nov 2026 00:00:00 +0000\r\n",
        "Message-ID: <wh1@example.org>\r\n",
        "\r\n",
        "hello from the outside\r\n",
    );
    let (code, text) = client.data(message).await;
    assert_eq!(code, 250, "{text}");
    assert_eq!(client.send("QUIT").await.0, 221);
    let _ = stop.send(());

    receiver.wait_for(1).await;
    let received = receiver.received();
    let request = received.first().expect("one delivery");
    assert!(
        request.verifies(&secret),
        "the inbound delivery is signed like any other"
    );
    let payload = request.json();
    assert_eq!(payload["type"], "email.received");
    let message_id = payload["data"]["message_id"]
        .as_str()
        .expect("a stored copy is addressed by its msg_ id");
    assert!(message_id.starts_with("msg_"), "{payload}");
    assert!(
        payload["data"].get("email_id").is_none(),
        "no eml_ id on an inbound message: {payload}"
    );
    assert_eq!(payload["data"]["from_addr"], "dana@example.org");
    assert_eq!(payload["data"]["subject"], "Webhook me");
    assert!(
        payload["data"]["reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("dana@example.org")),
        "the funnel detail rides along as `reason`: {payload}"
    );
}

/// Defence in depth (`docs/API.md`: sandbox sends never emit delivery webhooks):
/// the dispatcher drops a sandbox message even if an event reaches it.
#[tokio::test]
async fn a_sandbox_send_never_reaches_a_receiver() {
    let env = TestEnv::new();
    let account_id = env.account("dana@pigeonmail.dev");
    let (message_id, _public_id) = env.queue_outbound(
        account_id,
        "dana@pigeonmail.dev",
        &["carol@example.org"],
        "Sandbox",
        "never delivered",
    );
    // The send path never enqueues a sandbox message; this row simulates a bug
    // upstream that does, which is what the dispatcher's own check guards.
    let conn = rusqlite::Connection::open(&env.db_path).expect("open db");
    conn.execute(
        "UPDATE api_messages SET sandbox = 1 WHERE message_id = ?1",
        [message_id],
    )
    .expect("mark the row sandbox");
    drop(conn);

    let receiver = Receiver::start(vec![]).await;
    env.db
        .create_webhook(
            &env.master_key,
            account_id,
            &receiver.url(),
            &["email.sent".to_string()],
            &secret(),
        )
        .expect("create webhook");
    let dispatcher =
        WebhookDispatcher::spawn(Arc::clone(&env.db), Arc::clone(&env.master_key), config());
    // A control event proves the dispatcher actually processed this batch: it
    // is emitted after the sandbox one and must be the ONLY request the receiver
    // sees (issue #55 — the old fixed sleep could not tell "the guard works"
    // from "the dispatcher never got to the event under load").
    let (control_id, control_public_id) = env.queue_outbound(
        account_id,
        "dana@pigeonmail.dev",
        &["carol@example.org"],
        "Control",
        "delivered to the receiver",
    );
    dispatcher.emit(WebhookEvent {
        message_id,
        kind: "email.sent",
        detail: "sandbox",
    });
    dispatcher.emit(WebhookEvent {
        message_id: control_id,
        kind: "email.sent",
        detail: "control",
    });
    receiver.wait_for(1).await;
    receiver.wait_quiet(Duration::from_secs(1)).await;
    let bodies = receiver.bodies();
    assert_eq!(
        receiver.requests(),
        1,
        "a sandbox send must never reach a receiver; the control event must; bodies: {bodies:?}"
    );
    // Identity, not just the count (issue #79): the one counted delivery must
    // be the control event — the sandbox message's id must not be the one the
    // receiver saw.
    assert!(
        bodies
            .iter()
            .any(|b| b.contains(control_public_id.as_str())),
        "the counted delivery is not the control event: {bodies:?}"
    );
}

/// The public-address filter is applied at **dispatch**, not only at
/// registration: a loopback URL that made it into the table (an older row, a
/// direct database write, a registration under a flag that was later turned off)
/// is still refused while the flag is off.
#[tokio::test]
async fn a_loopback_target_is_refused_at_dispatch_without_the_flag() {
    let env = TestEnv::new();
    let account_id = env.account("dana@pigeonmail.dev");
    let (message_id, _public_id) = env.queue_outbound(
        account_id,
        "dana@pigeonmail.dev",
        &["carol@example.org"],
        "No flag",
        "body",
    );
    let receiver = Receiver::start(vec![]).await;
    env.db
        .create_webhook(
            &env.master_key,
            account_id,
            &receiver.url(),
            &["email.sent".to_string()],
            &secret(),
        )
        .expect("create webhook");
    let dispatcher = WebhookDispatcher::spawn(
        Arc::clone(&env.db),
        Arc::clone(&env.master_key),
        WebhookConfig {
            allow_private_targets: false,
            ..config()
        },
    );
    dispatcher.emit(WebhookEvent {
        message_id,
        kind: "email.sent",
        detail: "loopback is not public",
    });
    // Latched stability (issue #55): the refusal happens at dispatch, before any
    // connection; wait out a window far longer than the whole retry schedule
    // before pinning the zero.
    receiver.wait_quiet(Duration::from_secs(1)).await;
    assert_eq!(
        receiver.requests(),
        0,
        "a loopback target must be refused when private targets are not allowed; bodies: {:?}",
        receiver.bodies()
    );
}

/// The payload never carries cc or bcc. `messages.to_addrs` is the **envelope**
/// (to + cc + bcc); the webhook reads the `To:` list from the lifecycle row, so a
/// subscriber cannot be used to read a recipient the client never disclosed.
#[tokio::test]
async fn the_payload_never_carries_a_bcc_recipient() {
    let env = TestEnv::new();
    let account_id = env.account("dana@pigeonmail.dev");
    let (message_id, _public_id) = env.queue_outbound(
        account_id,
        "dana@pigeonmail.dev",
        &["carol@example.org"],
        "Blind copy",
        "body",
    );
    // The envelope as the send path writes it: the visible recipient plus a bcc.
    let conn = rusqlite::Connection::open(&env.db_path).expect("open db");
    conn.execute(
        "UPDATE messages SET to_addrs = ?2 WHERE id = ?1",
        rusqlite::params![message_id, r#"["carol@example.org","hidden@example.net"]"#],
    )
    .expect("envelope with a bcc");
    drop(conn);

    let receiver = Receiver::start(vec![]).await;
    env.db
        .create_webhook(
            &env.master_key,
            account_id,
            &receiver.url(),
            &["email.sent".to_string()],
            &secret(),
        )
        .expect("create webhook");
    let dispatcher =
        WebhookDispatcher::spawn(Arc::clone(&env.db), Arc::clone(&env.master_key), config());
    dispatcher.emit(WebhookEvent {
        message_id,
        kind: "email.sent",
        detail: "bcc guard",
    });

    receiver.wait_for(1).await;
    let received = receiver.received();
    let payload = received[0].json();
    assert_eq!(
        payload["data"]["to"],
        serde_json::json!(["carol@example.org"]),
        "the bcc recipient must never reach a webhook: {payload}"
    );
}
