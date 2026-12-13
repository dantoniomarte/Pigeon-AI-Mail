//! Outbound delivery: the worker claims a queued message, resolves the MX,
//! delivers to a fake MX server and settles the queue row.

mod support;

use std::sync::Arc;
use std::time::Duration;

use pigeon_core::StartTlsMode;
use pigeon_dkim::{verify_message, DkimKeyPair};
use pigeon_smtp::dns::{LookupFuture, MxRecord, MxResolver, MxSource};
use pigeon_smtp::worker::StoreDkimKeys;
use pigeon_smtp::{
    DeliveryConfig, OutboundSmtpClient, QueueWorker, Result as SmtpResult, WorkerConfig,
};
use store::Storage;
use support::{base64_body, FakeMx, FakeMxScript, TestEnv};

/// A resolver that always answers with the same records, so no test needs DNS.
struct FixedMxSource {
    records: Vec<MxRecord>,
}

impl MxSource for FixedMxSource {
    fn mx_records<'a>(&'a self, _domain: &'a str) -> LookupFuture<'a, Vec<MxRecord>> {
        let records = self.records.clone();
        Box::pin(async move { Ok(records) })
    }
}

fn client_for(fake: &FakeMx, starttls: StartTlsMode) -> OutboundSmtpClient {
    let resolver = MxResolver::new(FixedMxSource {
        records: vec![MxRecord::new(10, "127.0.0.1")],
    })
    .with_test_port(fake.address.port());
    OutboundSmtpClient::new(
        resolver,
        DeliveryConfig {
            starttls,
            timeout: Duration::from_secs(5),
            ..DeliveryConfig::default()
        },
    )
}

/// A client that relays every message through `relay`, resolving no MX at all.
fn relay_client_for(relay: &FakeMx, starttls: StartTlsMode) -> OutboundSmtpClient {
    let resolver = MxResolver::new(FixedMxSource {
        records: vec![MxRecord::new(10, "127.0.0.1")],
    })
    // A relay resolves nothing; port 1 keeps a stray lookup from listening.
    .with_test_port(1);
    OutboundSmtpClient::new(
        resolver,
        DeliveryConfig {
            starttls,
            timeout: Duration::from_secs(5),
            relay: Some(("127.0.0.1".to_string(), relay.address.port())),
            ..DeliveryConfig::default()
        },
    )
}

fn worker(env: &TestEnv, client: OutboundSmtpClient, worker_id: &str) -> QueueWorker {
    QueueWorker::new(
        Arc::clone(&env.store),
        Arc::clone(&env.db),
        Arc::clone(&env.master_key),
        Arc::new(client),
        // The production source: this database has no `dkim_keys` rows in most
        // tests, so those messages go out unsigned exactly as they would in a
        // deployment that has not added a domain.
        Arc::new(StoreDkimKeys::new(
            Arc::clone(&env.store),
            Arc::clone(&env.master_key),
        )),
        WorkerConfig {
            worker_id: worker_id.to_string(),
            poll_interval: Duration::from_millis(10),
            ..WorkerConfig::default()
        },
    )
}

/// Split a delivered message into unfolded headers and its body, mirroring
/// `pigeon_smtp::server::parse_message` (which is crate-private) so the
/// verifier sees the same bytes the signer did.
fn split_message(raw: &str) -> (Vec<(String, String)>, String) {
    let (header_block, body) = raw
        .split_once("\r\n\r\n")
        .unwrap_or_else(|| panic!("no header/body separator in {raw:?}"));
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in header_block.split("\r\n") {
        if line.is_empty() {
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some((_, value)) = headers.last_mut() {
                value.push(' ');
                value.push_str(line.trim());
            }
            continue;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_string(), value.trim().to_string()));
        }
    }
    (headers, body.to_string())
}

#[tokio::test]
async fn queued_message_is_delivered_and_recorded_as_sent() {
    let env = TestEnv::new();
    let account_id = env.account("dana@pigeonmail.dev");
    let (message_id, public_id) = env.queue_outbound(
        account_id,
        "dana@pigeonmail.dev",
        &["carol@example.org", "dave@example.net"],
        "Invoice #2041 paid",
        "Thanks for your business!",
    );
    let fake = FakeMx::start(false).await;
    let worker = worker(
        &env,
        client_for(&fake, StartTlsMode::Opportunistic),
        "test-1",
    );

    let settled = worker.drain(10).await.expect("drain");
    assert_eq!(settled, 1, "one job was due");

    // --- the peers received the exact stored MIME ---------------------------
    // Routing is per recipient domain (issue #70), so a message with two domains
    // reaches the fake MX in two transactions, each carrying one recipient.
    assert_eq!(fake.count(), 2, "one transaction per recipient domain");
    let delivered = fake.delivered();
    assert!(
        delivered.contains("Subject: Invoice #2041 paid"),
        "{delivered}"
    );
    assert!(
        delivered.contains("Thanks for your business!"),
        "{delivered}"
    );
    assert!(
        delivered.contains("From: dana@pigeonmail.dev"),
        "{delivered}"
    );
    let mut recipients = fake.recipient_sets();
    recipients.sort();
    assert_eq!(
        recipients,
        vec![
            vec!["carol@example.org".to_string()],
            vec!["dave@example.net".to_string()]
        ],
        "each transaction carries only its own domain's recipient"
    );

    // --- the queue row is gone, the lifecycle says sent ---------------------
    assert_eq!(
        env.queue_rows_for(message_id),
        0,
        "a delivered job is settled, not left behind its lease"
    );
    let email = env
        .db
        .email_by_public_id(account_id, &public_id)
        .expect("email row")
        .expect("email row present");
    assert_eq!(email.status, "sent");

    let events = env.store.list_events(message_id).expect("events");
    let sent = events
        .iter()
        .find(|(kind, _, _)| kind == "email.sent")
        .expect("an email.sent event");
    assert!(sent.1.contains("code=250"), "{}", sent.1);
    assert!(sent.1.contains("127.0.0.1"), "{}", sent.1);
}

#[tokio::test]
async fn required_starttls_fails_when_the_peer_does_not_offer_it() {
    let env = TestEnv::new();
    let account_id = env.account("dana@pigeonmail.dev");
    let (message_id, public_id) = env.queue_outbound(
        account_id,
        "dana@pigeonmail.dev",
        &["carol@example.org"],
        "needs TLS",
        "body",
    );
    // The peer advertises no STARTTLS: a `required` client must refuse to send.
    let fake = FakeMx::start(false).await;
    let worker = worker(&env, client_for(&fake, StartTlsMode::Required), "test-2");

    assert_eq!(worker.drain(10).await.expect("drain"), 1);
    assert_eq!(fake.count(), 0, "nothing may be sent in clear text");

    let events = env.store.list_events(message_id).expect("events");
    let failed = events
        .iter()
        .find(|(kind, _, _)| kind == "email.failed")
        .expect("an email.failed event");
    assert!(
        failed.1.contains("STARTTLS is required"),
        "the reason must name the policy: {}",
        failed.1
    );
    assert_eq!(
        env.queue_rows_for(message_id),
        0,
        "a refused send is settled"
    );
    let email = env
        .db
        .email_by_public_id(account_id, &public_id)
        .expect("email row")
        .expect("email row present");
    assert_eq!(email.status, "failed");
}

#[tokio::test]
async fn a_hard_bounce_suppresses_the_recipient_and_stops_retrying() {
    let env = TestEnv::new();
    let account_id = env.account("dana@pigeonmail.dev");
    let (message_id, public_id) = env.queue_outbound(
        account_id,
        "dana@pigeonmail.dev",
        &["gone@example.org"],
        "hello gone",
        "body",
    );
    let fake = FakeMx::start_rejecting_recipients(false).await;
    let worker = worker(
        &env,
        client_for(&fake, StartTlsMode::Opportunistic),
        "test-3",
    );

    assert_eq!(worker.drain(10).await.expect("drain"), 1);

    let events = env.store.list_events(message_id).expect("events");
    let bounced = events
        .iter()
        .find(|(kind, _, _)| kind == "email.bounced")
        .expect("an email.bounced event");
    assert!(bounced.1.contains("550"), "{}", bounced.1);

    let (suppressed, total) = env
        .db
        .suppression_page(account_id, 10, 0)
        .expect("suppressions");
    assert_eq!(
        total, 1,
        "the hard-bounced recipient is suppressed: {suppressed:?}"
    );
    assert_eq!(suppressed[0].address, "gone@example.org");
    assert!(suppressed[0].reason.contains("hard bounce"));

    // The job is finished, not re-queued: a 5xx is permanent.
    assert!(env
        .store
        .queue_claim("after", 300)
        .expect("claim")
        .is_none());
    let email = env
        .db
        .email_by_public_id(account_id, &public_id)
        .expect("email row")
        .expect("email row present");
    assert_eq!(email.status, "bounced");
}

/// The send path cannot know about a suppression added after the message was
/// queued, so the worker re-checks before delivery: the recipient is skipped with
/// an `email.suppressed` event, no SMTP transaction is opened and the worker does
/// not write a suppression of its own.
#[tokio::test]
async fn a_recipient_suppressed_after_enqueue_is_skipped_without_an_smtp_attempt() {
    let env = TestEnv::new();
    let account_id = env.account("dana@pigeonmail.dev");
    let (message_id, public_id) = env.queue_outbound(
        account_id,
        "dana@pigeonmail.dev",
        &["a@example.org"],
        "already suppressed",
        "body",
    );
    // Added *after* the send was accepted: only the delivery-time check sees it.
    let recipient = pigeon_core::EmailAddress::parse("a@example.org").expect("address");
    env.db
        .insert_suppressions(account_id, &[recipient], "complaint", Some("manual"))
        .expect("suppress");

    let fake = FakeMx::start(false).await;
    let worker = worker(
        &env,
        client_for(&fake, StartTlsMode::Opportunistic),
        "test-suppressed",
    );
    assert_eq!(worker.drain(10).await.expect("drain"), 1);

    assert_eq!(
        fake.count(),
        0,
        "a suppressed recipient must never open an SMTP transaction"
    );

    let events = env.store.list_events(message_id).expect("events");
    let suppressed: Vec<_> = events
        .iter()
        .filter(|(kind, _, _)| kind == "email.suppressed")
        .collect();
    assert_eq!(
        suppressed.len(),
        1,
        "exactly one suppression event: {events:?}"
    );
    assert!(
        suppressed[0].1.contains("a@example.org"),
        "the event names the skipped recipient: {}",
        suppressed[0].1
    );
    assert!(
        !events.iter().any(|(kind, _, _)| kind == "email.bounced"),
        "a suppressed recipient was never attempted, so it cannot bounce: {events:?}"
    );

    // No suppression write: the pre-existing row keeps its reason and source.
    let (rows, total) = env
        .db
        .suppression_page(account_id, 10, 0)
        .expect("suppressions");
    assert_eq!(
        total, 1,
        "the worker must not add a suppression of its own: {rows:?}"
    );
    assert_eq!(rows[0].reason, "complaint");
    assert_eq!(rows[0].source.as_deref(), Some("manual"));

    assert_eq!(
        env.queue_rows_for(message_id),
        0,
        "the skipped job is settled"
    );
    let email = env
        .db
        .email_by_public_id(account_id, &public_id)
        .expect("email row")
        .expect("email row present");
    assert_eq!(
        email.status, "failed",
        "nothing was delivered, so the lifecycle must not claim `sent`"
    );
}

/// Suppression is per recipient, not per message: the sibling on another domain
/// is still delivered, and only the suppressed mailbox is skipped.
#[tokio::test]
async fn a_mixed_recipient_list_delivers_the_unsuppressed_siblings() {
    let env = TestEnv::new();
    let account_id = env.account("dana@pigeonmail.dev");
    let (message_id, _public_id) = env.queue_outbound(
        account_id,
        "dana@pigeonmail.dev",
        &["a@example.org", "carol@example.net"],
        "one is suppressed",
        "body",
    );
    let recipient = pigeon_core::EmailAddress::parse("a@example.org").expect("address");
    env.db
        .insert_suppressions(account_id, &[recipient], "complaint", Some("manual"))
        .expect("suppress");

    let fake = FakeMx::start(false).await;
    let worker = worker(
        &env,
        client_for(&fake, StartTlsMode::Opportunistic),
        "test-mixed-suppressed",
    );
    assert_eq!(worker.drain(10).await.expect("drain"), 1);

    assert_eq!(
        fake.count(),
        1,
        "only the unsuppressed recipient is attempted"
    );
    assert_eq!(
        fake.recipient_sets(),
        vec![vec!["carol@example.net".to_string()]],
        "the suppressed recipient never reaches RCPT TO"
    );
    let events = env.store.list_events(message_id).expect("events");
    assert_eq!(
        events
            .iter()
            .filter(|(kind, _, _)| kind == "email.suppressed")
            .count(),
        1,
        "{events:?}"
    );
    assert!(
        events.iter().any(|(kind, _, _)| kind == "email.sent"),
        "the delivered sibling still settles the job as sent: {events:?}"
    );
}

/// Gitea #159 (WP8 S3): the worker re-reads the suppression list on **every**
/// attempt, so a job retried after a sibling recipient deferred used to append a
/// fresh `email.suppressed` event each time. One suppressed recipient now keeps
/// one event for the message, and a blind-copy recipient is never named — the
/// timeline is a response like any other (`docs/API.md`: bcc never appears in
/// one).
#[tokio::test]
async fn a_retry_keeps_one_suppression_event_and_never_names_a_blind_copy() {
    let env = TestEnv::new();
    let account_id = env.account("dana@pigeonmail.dev");
    let (message_id, _public_id) = env.queue_outbound(
        account_id,
        "dana@pigeonmail.dev",
        &["carol@example.net"],
        "one hidden recipient, one deferral",
        "body",
    );
    // The bcc lives on the **envelope** only; the header lists never carry it.
    append_envelope_only_recipient(&env, message_id, "hidden@example.org");
    let recipient = pigeon_core::EmailAddress::parse("hidden@example.org").expect("address");
    env.db
        .insert_suppressions(account_id, &[recipient], "complaint", Some("manual"))
        .expect("suppress");

    // The first transaction is answered `451` after `DATA`: the visible sibling
    // defers, the job comes back for a retry, and the suppression check runs a
    // second time — the exact shape that used to duplicate the event.
    let fake = FakeMx::start_deferring(1, false).await;
    let worker = worker(
        &env,
        client_for(&fake, StartTlsMode::Opportunistic),
        "test-suppression-retry",
    );

    assert_eq!(worker.drain(10).await.expect("drain"), 1);
    let events = env.store.list_events(message_id).expect("events");
    assert!(
        events.iter().any(|(kind, _, _)| kind == "email.deferred"),
        "the visible sibling defers on the first attempt: {events:?}"
    );
    assert_eq!(
        events
            .iter()
            .filter(|(kind, _, _)| kind == "email.suppressed")
            .count(),
        1,
        "the first attempt records the skip once: {events:?}"
    );

    env.make_queue_due(message_id);
    assert_eq!(worker.drain(10).await.expect("drain"), 1);

    let events = env.store.list_events(message_id).expect("events");
    assert_eq!(
        events
            .iter()
            .filter(|(kind, _, _)| kind == "email.suppressed")
            .count(),
        1,
        "a retry must not repeat the same suppressed recipient: {events:?}"
    );
    assert!(
        events.iter().any(|(kind, _, _)| kind == "email.sent"),
        "the deferred sibling is delivered on the retry: {events:?}"
    );
    for (kind, detail, _) in &events {
        assert!(
            !detail.to_ascii_lowercase().contains("hidden@example.org"),
            "{kind} must not name a blind copy: {detail}"
        );
    }
    assert_eq!(
        fake.recipient_sets(),
        vec![vec!["carol@example.net".to_string()]],
        "the blind copy never reaches RCPT TO"
    );
    assert!(
        !fake
            .delivered()
            .to_ascii_lowercase()
            .contains("hidden@example.org"),
        "and never reaches the wire"
    );
}

/// Put `address` on the stored **envelope only** — the shape `POST /v1/emails`
/// writes for a `bcc` recipient: `messages.to_addrs` is what the worker delivers
/// to (`crates/pigeon-api/src/handlers/send.rs`), while
/// `api_messages.to_addrs`/`cc_addrs` are the header lists a client may see.
/// `TestEnv::queue_outbound` has no bcc argument, so the envelope is widened here
/// instead of duplicating the sealing helper.
fn append_envelope_only_recipient(env: &TestEnv, message_id: i64, address: &str) {
    let conn = rusqlite::Connection::open(&env.db_path).expect("open db");
    let raw: String = conn
        .query_row(
            "SELECT to_addrs FROM messages WHERE id = ?1",
            [message_id],
            |row| row.get(0),
        )
        .expect("the envelope column");
    let mut recipients: Vec<String> = serde_json::from_str(&raw).expect("decode the envelope");
    recipients.push(address.to_string());
    conn.execute(
        "UPDATE messages SET to_addrs = ?2 WHERE id = ?1",
        rusqlite::params![
            message_id,
            serde_json::to_string(&recipients).expect("encode")
        ],
    )
    .expect("widen the envelope");
}

/// A transient failure to read the suppression list must not lose the message:
/// the attempt stops (compliance gate), but the queue row is re-armed with
/// backoff exactly like a DNS/MX failure, so a later attempt still delivers.
#[tokio::test]
async fn a_suppression_lookup_failure_defers_and_the_retry_delivers() {
    let env = TestEnv::new();
    let account_id = env.account("dana@pigeonmail.dev");
    let (message_id, public_id) = env.queue_outbound(
        account_id,
        "dana@pigeonmail.dev",
        &["carol@example.org"],
        "lookup failure",
        "body",
    );
    let fake = FakeMx::start(false).await;
    let worker = worker(
        &env,
        client_for(&fake, StartTlsMode::Opportunistic),
        "test-suppression-lookup-failure",
    );

    // Make the lookup itself fail: the table is the only input it reads.
    let conn = rusqlite::Connection::open(&env.db_path).expect("open db");
    conn.execute_batch("DROP TABLE api_suppressions")
        .expect("drop the suppression table");

    assert_eq!(worker.drain(10).await.expect("drain"), 1);
    assert_eq!(
        fake.count(),
        0,
        "nothing may be sent when the suppression list cannot be read"
    );
    assert_eq!(
        env.queue_rows_for(message_id),
        1,
        "the job is re-armed for a retry, never completed"
    );
    let attempts: i64 = conn
        .query_row(
            "SELECT attempts FROM queue WHERE message_id = ?1",
            [message_id],
            |row| row.get(0),
        )
        .expect("the retry row still exists");
    assert!(attempts >= 1, "the failed attempt is counted: {attempts}");
    let events = env.store.list_events(message_id).expect("events");
    assert!(
        events.iter().any(|(kind, _, _)| kind == "email.deferred"),
        "the transient failure is recorded as deferred: {events:?}"
    );
    assert!(
        !events.iter().any(|(kind, _, _)| kind == "email.failed"),
        "a transient lookup failure must not fail the message: {events:?}"
    );
    let email = env
        .db
        .email_by_public_id(account_id, &public_id)
        .expect("email row")
        .expect("email row present");
    assert_eq!(
        email.status, "queued",
        "the lifecycle is not settled failed"
    );

    // Restore the lookup and make the backoff due: the same job now delivers.
    conn.execute_batch(
        "CREATE TABLE api_suppressions (
            id           INTEGER PRIMARY KEY,
            account_id   INTEGER NOT NULL,
            address      TEXT NOT NULL,
            address_norm TEXT NOT NULL,
            reason       TEXT NOT NULL,
            source       TEXT NULL,
            created_at   TEXT NOT NULL DEFAULT (datetime('now')),
            UNIQUE (account_id, address_norm)
        );",
    )
    .expect("restore the suppression table");
    drop(conn);
    env.make_queue_due(message_id);

    assert_eq!(worker.drain(10).await.expect("drain"), 1);
    assert_eq!(fake.count(), 1, "the retry delivers once the lookup works");
    assert_eq!(env.queue_rows_for(message_id), 0);
    let email = env
        .db
        .email_by_public_id(account_id, &public_id)
        .expect("email row")
        .expect("email row present");
    assert_eq!(email.status, "sent");
}

#[tokio::test]
async fn a_deferred_delivery_is_requeued_with_backoff() {
    let env = TestEnv::new();
    let account_id = env.account("dana@pigeonmail.dev");
    let (message_id, _public_id) = env.queue_outbound(
        account_id,
        "dana@pigeonmail.dev",
        &["carol@example.org"],
        "try later",
        "body",
    );
    // Nothing is listening on the port the fake MX *would* use: the connect
    // fails, which is the transient case.
    let fake = FakeMx::start(false).await;
    let address = fake.address;
    drop(fake);
    let resolver = MxResolver::new(FixedMxSource {
        records: vec![MxRecord::new(10, "127.0.0.1")],
    })
    .with_test_port(address.port());
    let client = OutboundSmtpClient::new(
        resolver,
        DeliveryConfig {
            starttls: StartTlsMode::Opportunistic,
            timeout: Duration::from_millis(500),
            ..DeliveryConfig::default()
        },
    );
    let worker = worker(&env, client, "test-4");

    assert_eq!(worker.drain(10).await.expect("drain"), 1);

    let events = env.store.list_events(message_id).expect("events");
    assert!(
        events.iter().any(|(kind, _, _)| kind == "email.deferred"),
        "a connection failure defers: {events:?}"
    );
    // The row is still there, held back by the backoff it just received, so it is
    // not immediately claimable again.
    assert!(
        env.store
            .queue_claim("after", 300)
            .expect("claim")
            .is_none(),
        "the backoff must keep the job out of the next poll"
    );
}

#[tokio::test]
async fn a_message_without_a_wrapped_key_is_failed_permanently() {
    let env = TestEnv::new();
    let account_id = env.account("dana@pigeonmail.dev");
    // A message inserted straight into `store`, with no `api_messages` sibling:
    // its content key does not exist, so the body can never be opened.
    let message_id = env.store.reserve_message_id().expect("reserve");
    let aad = format!("account:{account_id}:message:{message_id}");
    let key = pigeon_crypto::generate_content_key();
    env.store
        .insert_message(
            store::NewMessage {
                account_id,
                direction: pigeon_core::Direction::Out,
                from_addr: pigeon_core::EmailAddress::parse("dana@pigeonmail.dev").expect("from"),
                to_addrs: vec![pigeon_core::EmailAddress::parse("carol@example.org").expect("to")],
                subject: "no key".to_string(),
                sealed_body: pigeon_crypto::seal_content(&key, b"body", aad.as_bytes())
                    .expect("seal"),
                idempotency_key: None,
                delivered_for: None,
            },
            message_id,
        )
        .expect("insert");
    env.store.queue_enqueue(message_id, 0).expect("queue");

    let fake = FakeMx::start(false).await;
    let worker = worker(
        &env,
        client_for(&fake, StartTlsMode::Opportunistic),
        "test-5",
    );
    assert_eq!(worker.drain(10).await.expect("drain"), 1);

    assert_eq!(fake.count(), 0, "nothing could be delivered");
    let events = env.store.list_events(message_id).expect("events");
    let failed = events
        .iter()
        .find(|(kind, _, _)| kind == "email.failed")
        .expect("an email.failed event");
    assert!(
        failed.1.contains("wrapped content key") || failed.1.contains("disappeared"),
        "{}",
        failed.1
    );
}

/// The signing path end to end: a key in the store for the `From:` domain is
/// unsealed, rebuilt and used, and the delivered message carries a signature that
/// **verifies** against the very TXT record the API hands the operator.
#[tokio::test]
async fn a_stored_domain_key_signs_the_delivered_message() -> SmtpResult<()> {
    let env = TestEnv::new();
    let account_id = env.account("dana@pigeonmail.dev");
    env.queue_outbound(
        account_id,
        "dana@pigeonmail.dev",
        &["carol@example.org"],
        "signed",
        "body",
    );

    // Seed the store exactly as `POST /v1/domains` does: generate, export
    // PKCS#8, seal under the master key, publish the DNS record.
    let key = DkimKeyPair::generate("pigeon", "pigeonmail.dev")?;
    let dns_record = key.public_key_dns_record();
    let pkcs8 = key.to_pkcs8_der()?;
    let wrapped = pigeon_api::dkim::seal_private_key(&env.master_key, "pigeonmail.dev", &pkcs8)
        .expect("seal the private key");
    env.store
        .put_dkim_key("pigeonmail.dev", key.selector(), &wrapped, &dns_record)
        .expect("store the dkim key");

    let fake = FakeMx::start(false).await;
    let worker = worker(
        &env,
        client_for(&fake, StartTlsMode::Opportunistic),
        "test-6",
    );
    assert_eq!(worker.drain(10).await.expect("drain"), 1);

    let delivered = fake.delivered();
    assert!(
        delivered.starts_with("DKIM-Signature: v=1; a=rsa-sha256"),
        "the signature must be the first header: {delivered}"
    );
    assert!(delivered.contains("d=pigeonmail.dev"), "{delivered}");
    assert!(delivered.contains("s=pigeon;"), "{delivered}");

    // The signature must actually verify against the published record — not just
    // look like one.
    let (headers, body) = split_message(&delivered);
    let signature = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("DKIM-Signature"))
        .map(|(_, value)| value.clone())
        .expect("a DKIM-Signature header");
    // Only the fields the signature covers; the signature itself is reconstructed
    // from the tag list, never taken from the message.
    let signed: Vec<(String, String)> = headers
        .into_iter()
        .filter(|(name, _)| !name.eq_ignore_ascii_case("DKIM-Signature"))
        .collect();
    let result = verify_message(&signature, &signed, &body, |name| {
        (name == "pigeon._domainkey.pigeonmail.dev").then(|| dns_record.clone())
    })
    .expect("verification runs");
    assert!(result.passed, "reason: {:?}", result.reason);
    assert_eq!(result.domain, "pigeonmail.dev");
    assert_eq!(result.selector, "pigeon");
    Ok(())
}

/// A domain the server holds no key for is delivered **unsigned** and the job
/// still succeeds: signing is a policy, not a delivery prerequisite.
#[tokio::test]
async fn a_domain_without_a_stored_key_is_delivered_unsigned() -> SmtpResult<()> {
    let env = TestEnv::new();
    let account_id = env.account("dana@pigeonmail.dev");
    let (message_id, _) = env.queue_outbound(
        account_id,
        "dana@pigeonmail.dev",
        &["carol@example.org"],
        "unsigned",
        "body",
    );
    // A key for a *different* domain must not be used for this one.
    let other = DkimKeyPair::generate("pigeon", "somewhere-else.example")?;
    let pkcs8 = other.to_pkcs8_der()?;
    let wrapped =
        pigeon_api::dkim::seal_private_key(&env.master_key, "somewhere-else.example", &pkcs8)
            .expect("seal");
    env.store
        .put_dkim_key(
            "somewhere-else.example",
            other.selector(),
            &wrapped,
            &other.public_key_dns_record(),
        )
        .expect("store the other domain's key");

    let fake = FakeMx::start(false).await;
    let worker = worker(
        &env,
        client_for(&fake, StartTlsMode::Opportunistic),
        "test-7",
    );
    assert_eq!(worker.drain(10).await.expect("drain"), 1);

    let delivered = fake.delivered();
    assert!(delivered.starts_with("From: "), "{delivered}");
    assert!(
        !delivered.contains("DKIM-Signature"),
        "an unmanaged domain must not be signed with another domain's key: {delivered}"
    );
    // Delivery still succeeded.
    let events = env.store.list_events(message_id).expect("events");
    assert!(
        events.iter().any(|(kind, _, _)| kind == "email.sent"),
        "{events:?}"
    );
    Ok(())
}

/// A key that exists but cannot be unsealed is a permanent failure, never a
/// silent unsigned downgrade.
#[tokio::test]
async fn an_unusable_stored_key_fails_the_job_instead_of_sending_unsigned() -> SmtpResult<()> {
    let env = TestEnv::new();
    let account_id = env.account("dana@pigeonmail.dev");
    let (message_id, _) = env.queue_outbound(
        account_id,
        "dana@pigeonmail.dev",
        &["carol@example.org"],
        "broken key",
        "body",
    );
    // Sealed under a *different* master key: the domain looks managed but the
    // blob cannot be opened here.
    let other_master = pigeon_crypto::MasterKey::parse(&[0x11; 32]).expect("other master key");
    let key = DkimKeyPair::generate("pigeon", "pigeonmail.dev")?;
    let wrapped =
        pigeon_api::dkim::seal_private_key(&other_master, "pigeonmail.dev", &key.to_pkcs8_der()?)
            .expect("seal");
    env.store
        .put_dkim_key("pigeonmail.dev", key.selector(), &wrapped, "v=DKIM1")
        .expect("store");

    let fake = FakeMx::start(false).await;
    let worker = worker(
        &env,
        client_for(&fake, StartTlsMode::Opportunistic),
        "test-8",
    );
    assert_eq!(worker.drain(10).await.expect("drain"), 1);

    assert_eq!(fake.count(), 0, "nothing may be delivered unsigned");
    let events = env.store.list_events(message_id).expect("events");
    let failed = events
        .iter()
        .find(|(kind, _, _)| kind == "email.failed")
        .expect("an email.failed event");
    assert!(failed.1.contains("unusable"), "{}", failed.1);
    Ok(())
}

#[tokio::test]
async fn recipient_hosted_locally_is_stored_without_an_smtp_round_trip() {
    let env = TestEnv::new();
    let dana = env.account("dana@pigeonmail.dev");
    let bob = env.account("bob@localrelay.dev");
    let (message_id, public_id) = env.queue_outbound(
        dana,
        "dana@pigeonmail.dev",
        &["bob@localrelay.dev"],
        "internal hello",
        "no MX hop needed",
    );
    let fake = FakeMx::start(false).await;
    let worker = worker(
        &env,
        client_for(&fake, StartTlsMode::Opportunistic),
        "local-1",
    );

    let settled = worker.drain(10).await.expect("drain");
    assert_eq!(settled, 1, "one job was due");

    // The recipient lives on this deployment: no MX may ever be contacted
    // (issue #100 - self-delivery must not re-enter through :25).
    assert_eq!(fake.count(), 0, "a local recipient must not reach any MX");

    // Sender lifecycle: sent, queue settled.
    assert_eq!(env.queue_rows_for(message_id), 0, "job is settled");
    let email = env
        .db
        .email_by_public_id(dana, &public_id)
        .expect("email row")
        .expect("email row present");
    assert_eq!(email.status, "sent");

    // The recipient holds an inbound copy, sealed and decryptable.
    let rows = env.store.list_messages(bob, 10, 0).expect("listing");
    assert_eq!(rows.len(), 1, "one local copy for the recipient: {rows:?}");
    let row = &rows[0];
    assert_eq!(row.direction, pigeon_core::Direction::In);
    assert_eq!(row.from_addr.to_string(), "dana@pigeonmail.dev");
    assert_eq!(row.subject, "internal hello");
    let body = env.open_body(bob, row.id);
    assert!(body.contains("no MX hop needed"), "{body}");

    // The event trail says how it was delivered.
    let events = env.store.list_events(message_id).expect("events");
    let sent = events
        .iter()
        .find(|(kind, _, _)| kind == "email.sent")
        .expect("an email.sent event");
    assert!(sent.1.contains("locally"), "{}", sent.1);
}

#[tokio::test]
async fn mixed_recipients_store_the_local_copy_and_mail_the_remote_one() {
    let env = TestEnv::new();
    let dana = env.account("dana@pigeonmail.dev");
    let bob = env.account("bob@localrelay.dev");
    let (message_id, _public_id) = env.queue_outbound(
        dana,
        "dana@pigeonmail.dev",
        &["bob@localrelay.dev", "carol@example.org"],
        "mixed delivery",
        "one local, one remote",
    );
    let fake = FakeMx::start(false).await;
    let worker = worker(
        &env,
        client_for(&fake, StartTlsMode::Opportunistic),
        "local-2",
    );

    let settled = worker.drain(10).await.expect("drain");
    assert_eq!(settled, 1);

    // Only the remote recipient traversed SMTP, carrying only its own domain.
    assert_eq!(fake.count(), 1, "one remote transaction only");
    let recipients = fake.recipient_sets();
    assert_eq!(
        recipients,
        vec![vec!["carol@example.org".to_string()]],
        "the local recipient never rode the SMTP transaction"
    );

    // Both verdicts are terminal: the job is settled as sent.
    assert_eq!(env.queue_rows_for(message_id), 0);
    let rows = env.store.list_messages(bob, 10, 0).expect("listing");
    assert_eq!(rows.len(), 1, "the local copy exists: {rows:?}");
    assert_eq!(rows[0].subject, "mixed delivery");
    let body = env.open_body(bob, rows[0].id);
    assert!(body.contains("one local, one remote"), "{body}");
}

/// A multipart document with one base64 file part, for the worker's local path.
fn mime_with_attachment(payload: &[u8]) -> String {
    format!(
        "From: Dana <dana@pigeonmail.dev>\r\n\
         To: bob@localrelay.dev, ghost@localrelay.dev\r\n\
         Subject: attachment, delivered locally\r\n\
         Date: Fri, 06 Nov 2026 00:00:00 +0000\r\n\
         Message-ID: <local-att-1@pigeonmail.dev>\r\n\
         MIME-Version: 1.0\r\n\
         Content-Type: multipart/mixed; boundary=\"rel\"\r\n\
         \r\n\
         --rel\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         \r\n\
         see attached\r\n\
         --rel\r\n\
         Content-Type: application/pdf; name=\"invoice.pdf\"\r\n\
         Content-Transfer-Encoding: base64\r\n\
         Content-Disposition: attachment; filename=\"invoice.pdf\"\r\n\
         \r\n\
         {}\r\n\
         --rel--\r\n",
        base64_body(payload)
    )
}

/// Gitea #150: a retried local delivery replays the already-written group (the
/// documented issue #9 shape: a domain holding a hosted recipient **and** a
/// remote one). The replay must not write the message or its attachments twice.
#[tokio::test]
async fn a_replayed_local_delivery_does_not_duplicate_attachments() {
    let env = TestEnv::new();
    let dana = env.account("dana@pigeonmail.dev");
    let bob = env.account("bob@localrelay.dev");
    let payload: Vec<u8> = (0..=255u8).cycle().take(512).collect();
    // One domain, two resolutions: `bob` is hosted here (a sealed copy is owed),
    // `ghost` is not (it goes to the MX flow). The mixed domain is never locally
    // terminal, so the retry re-runs the copy and must replay it in place.
    let (message_id, _public_id) = env.queue_outbound_mime(
        dana,
        "dana@pigeonmail.dev",
        &["bob@localrelay.dev", "ghost@localrelay.dev"],
        "attachment, delivered locally",
        &mime_with_attachment(&payload),
    );
    // The remote sibling defers once, which is what buys the second attempt.
    let fake = FakeMx::start_deferring(1, false).await;
    let worker = worker(
        &env,
        client_for(&fake, StartTlsMode::Opportunistic),
        "local-att-replay",
    );

    assert_eq!(worker.drain(10).await.expect("drain"), 1);
    let rows = env.store.list_messages(bob, 10, 0).expect("listing");
    assert_eq!(rows.len(), 1, "the local copy exists: {rows:?}");
    let stored_id = rows[0].id;
    let attachments = env.attachments(stored_id);
    assert_eq!(attachments.len(), 1, "one attachment row: {attachments:?}");
    let attachment_id = attachments[0].attachment_id;
    let sealed = env.attachment_row(stored_id, attachment_id).sealed_content;
    assert_eq!(env.open_attachment(bob, stored_id, attachment_id), payload);

    env.make_queue_due(message_id);
    assert_eq!(worker.drain(10).await.expect("drain"), 1);

    let rows = env.store.list_messages(bob, 10, 0).expect("listing");
    assert_eq!(rows.len(), 1, "the replay wrote no second copy: {rows:?}");
    assert_eq!(rows[0].id, stored_id, "the same row replayed");
    let attachments = env.attachments(stored_id);
    assert_eq!(
        attachments.len(),
        1,
        "no duplicate rows for a replayed group: {attachments:?}"
    );
    assert_eq!(attachments[0].attachment_id, attachment_id);
    assert_eq!(
        env.attachment_row(stored_id, attachment_id).sealed_content,
        sealed,
        "the replayed copy keeps its original sealed blob"
    );
    assert_eq!(env.attachment_scan_flags(stored_id), (1, 0));
}

/// Issue #106: a relay that demands `AUTH` answers `530` to `MAIL FROM`. This
/// client speaks no `AUTH` (`PIGEON_SMTP_OUT_ADDR` is documented as the outbound
/// address, not as a submission login), so the reply is an operator /
/// configuration error — never a recipient fault. It must defer the job without
/// suppressing anybody.
#[tokio::test]
async fn a_relay_demanding_authentication_defers_without_suppressing_anyone() {
    let env = TestEnv::new();
    let account_id = env.account("dana@pigeonmail.dev");
    let (message_id, public_id) = env.queue_outbound(
        account_id,
        "dana@pigeonmail.dev",
        &["carol@example.org", "dave@example.net"],
        "relay needs auth",
        "body",
    );
    let relay = FakeMx::start_scripted(
        false,
        FakeMxScript::refusing_sender("530 5.7.0 Authentication required"),
    )
    .await;
    let worker = worker(
        &env,
        relay_client_for(&relay, StartTlsMode::Opportunistic),
        "test-530",
    );

    assert_eq!(worker.drain(10).await.expect("drain"), 1);
    assert_eq!(relay.count(), 0, "nothing was accepted by the relay");

    // The relay did receive the envelope sender; no recipient was offered after
    // the authentication demand (every later command would fail the same way).
    let commands = relay.commands();
    assert!(
        commands
            .iter()
            .any(|command| command.to_ascii_uppercase().starts_with("MAIL FROM")),
        "the relay saw MAIL FROM: {commands:?}"
    );
    assert!(
        !commands
            .iter()
            .any(|command| command.to_ascii_uppercase().starts_with("RCPT")),
        "no recipient is offered to a relay that wants authentication: {commands:?}"
    );

    // Deferred, never bounced — and not a single suppression.
    let events = env.store.list_events(message_id).expect("events");
    assert!(
        events.iter().any(|(kind, _, _)| kind == "email.deferred"),
        "a 530 is a deferral: {events:?}"
    );
    assert!(
        !events.iter().any(|(kind, _, _)| kind == "email.bounced"),
        "an authentication demand is never a bounce: {events:?}"
    );
    let (suppressed, total) = env
        .db
        .suppression_page(account_id, 10, 0)
        .expect("suppressions");
    assert_eq!(
        total, 0,
        "an operator misconfiguration suppresses no recipient: {suppressed:?}"
    );

    assert_eq!(
        env.queue_rows_for(message_id),
        1,
        "the job stays queued for the retry"
    );
    let email = env
        .db
        .email_by_public_id(account_id, &public_id)
        .expect("email row")
        .expect("email row present");
    assert_eq!(email.status, "deferred");
}

/// Issue #107: a `5xx` to `MAIL FROM` is sender-side (a receiver blocklist, an SPF
/// failure), so it must not be attributed to any recipient: the job defers with
/// **no recipients attached** and nothing is suppressed. Only a `RCPT`-phase `5xx`
/// may suppress.
#[tokio::test]
async fn a_mail_from_rejection_defers_and_suppresses_nobody() {
    let env = TestEnv::new();
    let account_id = env.account("dana@pigeonmail.dev");
    let (message_id, public_id) = env.queue_outbound(
        account_id,
        "dana@pigeonmail.dev",
        &["carol@example.org", "dave@example.org"],
        "sender rejected",
        "body",
    );
    let fake = FakeMx::start_scripted(
        false,
        FakeMxScript::refusing_sender("550 5.7.1 sender rejected by policy"),
    )
    .await;
    let worker = worker(
        &env,
        client_for(&fake, StartTlsMode::Opportunistic),
        "test-550-mail-from",
    );

    assert_eq!(worker.drain(10).await.expect("drain"), 1);
    assert_eq!(fake.count(), 0, "nothing was delivered");

    // The recipients were never offered: the refusal was about the sender.
    let commands = fake.commands();
    assert!(
        !commands
            .iter()
            .any(|command| command.to_ascii_uppercase().starts_with("RCPT")),
        "no recipient is offered when MAIL FROM was refused: {commands:?}"
    );

    // The verdict is a deferral with no recipients attached, so the suppression
    // list is untouched and the queue retries once the blocklist expires.
    let events = env.store.list_events(message_id).expect("events");
    assert!(
        events.iter().any(|(kind, _, _)| kind == "email.deferred"),
        "a MAIL FROM 5xx defers: {events:?}"
    );
    assert!(
        !events.iter().any(|(kind, _, _)| kind == "email.bounced"),
        "a sender-side refusal never bounces a recipient: {events:?}"
    );
    let (suppressed, total) = env
        .db
        .suppression_page(account_id, 10, 0)
        .expect("suppressions");
    assert_eq!(
        total, 0,
        "no RCPT ever got a 5xx, so nothing may be suppressed: {suppressed:?}"
    );

    assert_eq!(
        env.queue_rows_for(message_id),
        1,
        "the job stays queued for the retry"
    );
    let email = env
        .db
        .email_by_public_id(account_id, &public_id)
        .expect("email row")
        .expect("email row present");
    assert_eq!(email.status, "deferred");
}
