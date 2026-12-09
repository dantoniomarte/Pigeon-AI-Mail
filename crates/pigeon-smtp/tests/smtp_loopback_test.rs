//! The money test: a raw TCP client speaks ESMTP to the inbound server and the
//! message lands sealed in SQLite, openable with the master key.
//!
//! Nothing here uses the client in `pigeon-smtp`: the test drives the wire
//! format by hand, so a regression in the state machine cannot be hidden by a
//! matching regression in the client.

mod support;

use std::sync::Arc;

use pigeon_core::types::CatchallAction;
use pigeon_core::{Direction, EmailAddress};
use pigeon_crypto::{ENVELOPE_VERSION, MIN_BLOB_LEN};
use pigeon_smtp::{InboundSmtpServer, ServerConfig};
use store::Storage;
use support::{start_inbound, RawClient, TestEnv};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// Every row in `messages`, whatever its account.
///
/// `Storage` deliberately exposes no "count everything" call, and "nothing was
/// stored" is exactly the assertion a refused transaction needs.
fn stored_message_count(env: &TestEnv) -> i64 {
    let conn = rusqlite::Connection::open(&env.db_path).expect("open db");
    conn.query_row("SELECT COUNT(*) FROM messages", [], |row| row.get(0))
        .expect("count messages")
}

/// One raw `\r\n`-terminated line, byte for byte.
///
/// The reply sanitization fix (issue #111) is about the bytes on the socket, so
/// these tests read them without the lossy `String` decoding [`RawClient`] uses.
async fn read_raw_line(stream: &mut TcpStream, buffer: &mut Vec<u8>) -> Vec<u8> {
    loop {
        if let Some(position) = buffer.windows(2).position(|pair| pair == b"\r\n") {
            return buffer.drain(..position + 2).collect();
        }
        let mut chunk = [0u8; 1024];
        let read = stream.read(&mut chunk).await.expect("read");
        assert_ne!(read, 0, "peer closed the connection unexpectedly");
        buffer.extend_from_slice(&chunk[..read]);
    }
}

/// One complete (possibly multi-line) reply, raw bytes including every CRLF.
async fn read_raw_reply(stream: &mut TcpStream, buffer: &mut Vec<u8>) -> Vec<u8> {
    let mut reply = Vec::new();
    loop {
        let line = read_raw_line(stream, buffer).await;
        assert!(line.len() >= 5, "reply line too short: {line:?}");
        // `NNN-` continues the reply, `NNN ` ends it (RFC 5321 §4.2.1).
        let last = line.get(3) == Some(&b' ');
        reply.extend_from_slice(&line);
        if last {
            return reply;
        }
    }
}

#[tokio::test]
async fn inbound_message_is_stored_sealed_and_decryptable_with_the_master_key() {
    let env = TestEnv::new();
    let account_id = env.account("carol@example.com");
    let server = Arc::new(InboundSmtpServer::new(
        Arc::clone(&env.store),
        Arc::clone(&env.db),
        Arc::clone(&env.master_key),
        ServerConfig::default(),
    ));
    let (address, stop) = start_inbound(server).await;

    let mut client = RawClient::connect(address).await;
    let (code, banner) = client.read_reply().await;
    assert_eq!(code, 220, "{banner}");
    assert!(banner.contains("ESMTP"), "{banner}");

    let (code, capabilities) = client.ehlo("sender.example").await;
    assert_eq!(code, 250);
    assert!(capabilities.contains("SIZE 36700160"), "{capabilities}");
    assert!(capabilities.contains("8BITMIME"), "{capabilities}");
    // v0.1 cannot terminate SMTP TLS, so the capability is not advertised
    // (issue #99): advertising it made `required`-mode peers fail terminally.
    assert!(!capabilities.contains("STARTTLS"), "{capabilities}");

    assert_eq!(client.send("MAIL FROM:<dana@example.org>").await.0, 250);
    assert_eq!(client.send("RCPT TO:<carol@example.com>").await.0, 250);
    assert_eq!(client.send("DATA").await.0, 354);

    let message = concat!(
        "From: Dana <dana@example.org>\r\n",
        "To: carol@example.com\r\n",
        "Subject: Hello Pigeon\r\n",
        "Date: Fri, 06 Nov 2026 00:00:00 +0000\r\n",
        "Message-ID: <abc123@example.org>\r\n",
        "\r\n",
        "hello from the outside\r\n",
    );
    let (code, text) = client.data(message).await;
    assert_eq!(code, 250, "{text}");
    assert!(text.contains("queued as"), "{text}");
    assert_eq!(client.send("QUIT").await.0, 221);

    // --- stored, as an inbound message for the owning account ----------------
    let rows = env.store.list_messages(account_id, 10, 0).expect("listing");
    assert_eq!(rows.len(), 1, "exactly one inbound message: {rows:?}");
    let row = &rows[0];
    assert_eq!(row.direction, Direction::In);
    assert_eq!(row.from_addr.to_string(), "dana@example.org");
    assert_eq!(
        row.to_addrs,
        vec![EmailAddress::parse("carol@example.com").expect("address")]
    );
    assert_eq!(row.subject, "Hello Pigeon");

    // --- sealed, not plaintext ----------------------------------------------
    let stored = env.store.get_message(row.id).expect("message body");
    assert_eq!(
        stored.sealed_body[0], ENVELOPE_VERSION,
        "the stored body must be a versioned sealed envelope"
    );
    assert!(stored.sealed_body.len() > MIN_BLOB_LEN);
    assert!(
        !contains(&stored.sealed_body, b"hello from the outside"),
        "plaintext must never reach the database"
    );

    // --- decryptable with the master key ------------------------------------
    let body = env.open_body(account_id, row.id);
    assert!(
        body.contains("Hello Pigeon"),
        "opened body keeps the headers: {body}"
    );
    assert!(
        body.contains("hello from the outside"),
        "opened body keeps the payload: {body}"
    );
    assert!(
        body.starts_with(
            "Received: from sender.example ([127.0.0.1]) by pigeon.local with ESMTP id "
        ),
        "the stored copy carries our Received trace header: {body}"
    );

    // --- inbound event -------------------------------------------------------
    let events = env.store.list_events(row.id).expect("events");
    let received = events
        .iter()
        .find(|(kind, _, _)| kind == "email.received")
        .expect("an email.received event");
    assert!(received.1.contains("dana@example.org"), "{}", received.1);
    assert!(
        received.1.contains("dkim:none"),
        "v0.1 records the unevaluated verdicts honestly: {}",
        received.1
    );

    let _ = stop.send(());
}

#[tokio::test]
async fn inbound_content_language_is_captured_and_sanitized() {
    let env = TestEnv::new();
    let account_id = env.account("carol@example.com");
    let server = Arc::new(InboundSmtpServer::new(
        Arc::clone(&env.store),
        Arc::clone(&env.db),
        Arc::clone(&env.master_key),
        ServerConfig::default(),
    ));
    let (address, stop) = start_inbound(server).await;

    let mut client = RawClient::connect(address).await;
    assert_eq!(client.read_reply().await.0, 220);
    assert_eq!(client.ehlo("sender.example").await.0, 250);

    // `Content-Language` is sender-controlled and lands in an HTML attribute in
    // the reader, so ingest applies the same rule the frame does: keep only tag
    // characters, cap the length, and treat "nothing left" as no language.
    let junk = "x".repeat(40);
    let cases = [
        ("lang es", "Content-Language: es-AR\r\n", Some("es-AR")),
        ("lang absent", "", None),
        ("lang control", "Content-Language: es\tAR\r\n", Some("esAR")),
        (
            "lang junk",
            "Content-Language: <script>alert(1)</script>\r\n",
            Some("scriptalert1script"),
        ),
        // RFC 3282 allows a comma-separated list; the first tag is the primary
        // language, not a concatenation of the whole list.
        (
            "lang list",
            "Content-Language: es-AR, en\r\n",
            Some("es-AR"),
        ),
    ];

    for (subject, header, _expected) in &cases {
        assert_eq!(client.send("MAIL FROM:<dana@example.org>").await.0, 250);
        assert_eq!(client.send("RCPT TO:<carol@example.com>").await.0, 250);
        assert_eq!(client.send("DATA").await.0, 354);
        let message =
            format!("From: dana@example.org\r\nSubject: {subject}\r\n{header}\r\nbody\r\n");
        let (code, text) = client.data(&message).await;
        assert_eq!(code, 250, "{subject}: {text}");
    }

    // The over-long header is a separate case because its expected value is
    // derived from the cap, not spelled out twice.
    assert_eq!(client.send("MAIL FROM:<dana@example.org>").await.0, 250);
    assert_eq!(client.send("RCPT TO:<carol@example.com>").await.0, 250);
    assert_eq!(client.send("DATA").await.0, 354);
    let message = format!(
        "From: dana@example.org\r\nSubject: lang long\r\nContent-Language: {junk}\r\n\r\nbody\r\n"
    );
    assert_eq!(client.data(&message).await.0, 250);

    let rows = env.store.list_messages(account_id, 10, 0).expect("listing");
    let lang_of = |subject: &str| {
        rows.iter()
            .find(|row| row.subject == subject)
            .unwrap_or_else(|| panic!("no row for {subject:?}: {rows:?}"))
            .lang
            .clone()
    };
    for (subject, _header, expected) in &cases {
        assert_eq!(lang_of(subject).as_deref(), *expected, "{subject}");
    }
    assert_eq!(
        lang_of("lang long").as_deref(),
        Some(&junk[..35]),
        "a hostile over-long value is capped to 35 tag characters"
    );

    let _ = stop.send(());
}

#[tokio::test]
async fn a_message_for_an_unknown_mailbox_is_rejected_with_550() {
    // `example.com` is hosted here (carol lives on it) but `nobody` is not an
    // address of it: the refusal is per address, not per domain.
    let env = TestEnv::new();
    env.account("carol@example.com");
    let server = Arc::new(InboundSmtpServer::new(
        Arc::clone(&env.store),
        Arc::clone(&env.db),
        Arc::clone(&env.master_key),
        ServerConfig::default(),
    ));
    let (address, stop) = start_inbound(server).await;

    let mut client = RawClient::connect(address).await;
    assert_eq!(client.read_reply().await.0, 220);
    assert_eq!(client.ehlo("sender.example").await.0, 250);
    assert_eq!(client.send("MAIL FROM:<dana@example.org>").await.0, 250);
    // The refusal happens at RCPT time (issue #112), before the body is read.
    let (code, text) = client.send("RCPT TO:<nobody@example.com>").await;
    assert_eq!(code, 550, "{text}");
    assert!(text.contains("no such mailbox"), "{text}");
    // No accepted recipient: DATA is a sequence error, not a 35 MiB upload.
    assert_eq!(client.send("DATA").await.0, 503);
    assert_eq!(client.send("QUIT").await.0, 221);
    assert_eq!(stored_message_count(&env), 0);

    let _ = stop.send(());
}

#[tokio::test]
async fn a_remote_recipient_is_refused_at_rcpt_time_and_data_is_never_started() {
    // Issue #112: a recipient nobody hosts used to be accepted with 250 and
    // dropped after the whole body had been uploaded.
    let env = TestEnv::new();
    env.account("carol@example.com");
    let server = Arc::new(InboundSmtpServer::new(
        Arc::clone(&env.store),
        Arc::clone(&env.db),
        Arc::clone(&env.master_key),
        ServerConfig::default(),
    ));
    let (address, stop) = start_inbound(server).await;

    let mut client = RawClient::connect(address).await;
    assert_eq!(client.read_reply().await.0, 220);
    assert_eq!(client.ehlo("sender.example").await.0, 250);
    assert_eq!(client.send("MAIL FROM:<dana@example.org>").await.0, 250);
    let (code, text) = client.send("RCPT TO:<nobody@example.invalid>").await;
    assert_eq!(code, 550, "{text}");
    assert!(text.contains("5.1.1"), "{text}");

    // With no accepted recipient, DATA must not open the data phase: 503/554,
    // never 354.
    let (data_code, data_text) = client.send("DATA").await;
    assert!(
        data_code == 503 || data_code == 554,
        "DATA after a refused RCPT: {data_code} {data_text}"
    );
    assert_eq!(client.send("QUIT").await.0, 221);
    assert_eq!(stored_message_count(&env), 0);

    let _ = stop.send(());
}

#[tokio::test]
async fn the_ehlo_reply_never_carries_control_bytes_from_the_argument() {
    // Issue #111: the greeting line echoed the raw argument while only
    // `self.helo` was sanitized, so control bytes a client can send reached the
    // socket. 0x01 and 0x7F are not whitespace, so the parser keeps them inside
    // `argument`; the reply must not.
    let env = TestEnv::new();
    let server = Arc::new(InboundSmtpServer::new(
        Arc::clone(&env.store),
        Arc::clone(&env.db),
        Arc::clone(&env.master_key),
        ServerConfig::default(),
    ));
    let (address, stop) = start_inbound(server).await;

    let mut stream = TcpStream::connect(address).await.expect("connect");
    let mut buffer = Vec::new();
    let banner = read_raw_line(&mut stream, &mut buffer).await;
    assert!(banner.starts_with(b"220 "), "{banner:?}");

    stream
        .write_all(b"EHLO x\x01\x7fy\r\n")
        .await
        .expect("write");
    stream.flush().await.expect("flush");
    let reply = read_raw_reply(&mut stream, &mut buffer).await;

    // The only byte range that may reach the socket is the CRLF terminator.
    for byte in &reply {
        assert!(
            !(*byte < 0x20 && !matches!(*byte, b'\r' | b'\n')),
            "control byte {byte:#04x} in the EHLO reply: {reply:?}"
        );
        assert_ne!(*byte, 0x7f, "DEL in the EHLO reply: {reply:?}");
    }
    let text = String::from_utf8(reply).expect("the reply is ASCII");
    // The visible part of the argument still greets the client.
    assert!(
        text.starts_with("250-pigeon.local Hello xy\r\n"),
        "{text:?}"
    );

    // A plain `HELO` formats its own reply line: the same rule applies.
    stream.write_all(b"HELO y\x02z\r\n").await.expect("write");
    stream.flush().await.expect("flush");
    let reply = read_raw_reply(&mut stream, &mut buffer).await;
    for byte in &reply {
        assert!(
            !(*byte < 0x20 && !matches!(*byte, b'\r' | b'\n')),
            "control byte {byte:#04x} in the HELO reply: {reply:?}"
        );
        assert_ne!(*byte, 0x7f, "DEL in the HELO reply: {reply:?}");
    }
    let text = String::from_utf8(reply).expect("the reply is ASCII");
    assert!(
        text.starts_with("250 pigeon.local Hello yz\r\n"),
        "{text:?}"
    );

    let _ = stop.send(());
}

#[tokio::test]
async fn a_mixed_transaction_rejects_only_the_remote_recipients() {
    // Issue #112: the sending MTA must learn that the remote recipients were
    // refused (so it can bounce them) while the local copy is still delivered.
    let env = TestEnv::new();
    let carol = env.account("carol@example.com");
    let server = Arc::new(InboundSmtpServer::new(
        Arc::clone(&env.store),
        Arc::clone(&env.db),
        Arc::clone(&env.master_key),
        ServerConfig::default(),
    ));
    let (address, stop) = start_inbound(server).await;

    let mut client = RawClient::connect(address).await;
    assert_eq!(client.read_reply().await.0, 220);
    assert_eq!(client.ehlo("sender.example").await.0, 250);
    assert_eq!(client.send("MAIL FROM:<dana@example.org>").await.0, 250);
    assert_eq!(client.send("RCPT TO:<carol@example.com>").await.0, 250);
    let (remote_a, text) = client.send("RCPT TO:<dave@remote.example>").await;
    assert_eq!(remote_a, 550, "{text}");
    let (remote_b, text) = client.send("RCPT TO:<erin@other.example>").await;
    assert_eq!(remote_b, 550, "{text}");
    // A refused recipient does not end the transaction.
    assert_eq!(client.send("DATA").await.0, 354);
    let (code, text) = client
        .data("From: dana@example.org\r\nSubject: mixed\r\n\r\nbody\r\n")
        .await;
    assert_eq!(code, 250, "{text}");
    assert_eq!(client.send("QUIT").await.0, 221);

    let rows = env.store.list_messages(carol, 10, 0).expect("listing");
    assert_eq!(rows.len(), 1, "exactly one stored copy: {rows:?}");
    assert_eq!(
        rows[0].to_addrs,
        vec![EmailAddress::parse("carol@example.com").expect("address")],
        "the stored envelope carries only the accepted recipient"
    );
    assert_eq!(stored_message_count(&env), 1);

    let _ = stop.send(());
}

#[tokio::test]
async fn a_store_failure_during_rcpt_resolution_is_a_451_never_a_550() {
    // A transient store outage must be remembered by the sender as "try again",
    // never as a permanent "no such mailbox" (issue #112).
    #[derive(Debug)]
    struct BrokenCatchall;

    impl pigeon_smtp::server::CatchallSource for BrokenCatchall {
        fn rule_for(&self, _domain: &str) -> pigeon_smtp::Result<Option<store::CatchallRuleRow>> {
            Err(pigeon_smtp::SmtpError::Config(
                "the catch-all lookup failed".to_string(),
            ))
        }

        fn assignees_for(
            &self,
            _domain: &str,
        ) -> pigeon_smtp::Result<Vec<store::CatchallAssignmentRow>> {
            panic!("no rule resolved, so no assignees are looked up")
        }
    }

    let env = TestEnv::new();
    let server = Arc::new(
        InboundSmtpServer::new(
            Arc::clone(&env.store),
            Arc::clone(&env.db),
            Arc::clone(&env.master_key),
            ServerConfig::default(),
        )
        .with_catchall(Arc::new(BrokenCatchall)),
    );
    let (address, stop) = start_inbound(server).await;

    let mut client = RawClient::connect(address).await;
    assert_eq!(client.read_reply().await.0, 220);
    assert_eq!(client.ehlo("sender.example").await.0, 250);
    assert_eq!(client.send("MAIL FROM:<dana@example.org>").await.0, 250);
    let (code, text) = client.send("RCPT TO:<nobody@example.invalid>").await;
    assert_eq!(code, 451, "{text}");
    assert!(text.contains("4.3.0"), "{text}");
    // The session survives the deferral: the sender retries the same command.
    assert_eq!(client.send("RCPT TO:<nobody@example.invalid>").await.0, 451);
    assert_eq!(client.send("QUIT").await.0, 221);
    assert_eq!(stored_message_count(&env), 0);

    let _ = stop.send(());
}

#[tokio::test]
async fn a_catchall_discard_domain_still_answers_250_to_rcpt() {
    // Anti-enumeration: `discard` accepts and drops, so the sender cannot tell
    // a discarded address from a delivered one (issue #112 must keep it).
    let env = TestEnv::new();
    env.store
        .set_catchall("example.invalid", CatchallAction::Discard)
        .expect("catch-all rule");
    let server = Arc::new(InboundSmtpServer::new(
        Arc::clone(&env.store),
        Arc::clone(&env.db),
        Arc::clone(&env.master_key),
        ServerConfig::default(),
    ));
    let (address, stop) = start_inbound(server).await;

    let mut client = RawClient::connect(address).await;
    assert_eq!(client.read_reply().await.0, 220);
    assert_eq!(client.ehlo("sender.example").await.0, 250);
    assert_eq!(client.send("MAIL FROM:<dana@example.org>").await.0, 250);
    let (code, text) = client.send("RCPT TO:<ghost@example.invalid>").await;
    assert_eq!(code, 250, "{text}");
    assert_eq!(client.send("DATA").await.0, 354);
    let (code, text) = client.data("Subject: discard\r\n\r\nbody\r\n").await;
    assert_eq!(code, 250, "{text}");
    assert_eq!(client.send("QUIT").await.0, 221);
    assert_eq!(stored_message_count(&env), 0);

    let _ = stop.send(());
}

#[tokio::test]
async fn starttls_is_not_advertised_but_still_refused_with_454() {
    let env = TestEnv::new();
    let server = Arc::new(InboundSmtpServer::new(
        Arc::clone(&env.store),
        Arc::clone(&env.db),
        Arc::clone(&env.master_key),
        ServerConfig::default(),
    ));
    let (address, stop) = start_inbound(server).await;

    let mut client = RawClient::connect(address).await;
    assert_eq!(client.read_reply().await.0, 220);
    assert_eq!(client.ehlo("sender.example").await.0, 250);
    let (code, text) = client.send("STARTTLS").await;
    assert_eq!(code, 454, "{text}");
    assert!(text.contains("TLS not available"), "{text}");
    // The session survives the refusal: a client that insists on TLS hangs up
    // itself, and one that accepts clear text can continue.
    assert_eq!(client.send("NOOP").await.0, 250);

    let _ = stop.send(());
}

#[tokio::test]
async fn one_message_for_two_local_accounts_is_stored_for_each_of_them() {
    let env = TestEnv::new();
    let carol = env.account("carol@example.com");
    let dave = env.account("dave@example.org");
    let server = Arc::new(InboundSmtpServer::new(
        Arc::clone(&env.store),
        Arc::clone(&env.db),
        Arc::clone(&env.master_key),
        ServerConfig::default(),
    ));
    let (address, stop) = start_inbound(server).await;

    let mut client = RawClient::connect(address).await;
    assert_eq!(client.read_reply().await.0, 220);
    assert_eq!(client.ehlo("sender.example").await.0, 250);
    assert_eq!(client.send("MAIL FROM:<dana@example.org>").await.0, 250);
    assert_eq!(client.send("RCPT TO:<carol@example.com>").await.0, 250);
    assert_eq!(client.send("RCPT TO:<dave@example.org>").await.0, 250);
    assert_eq!(client.send("DATA").await.0, 354);
    assert_eq!(
        client
            .data("Subject: both\r\nFrom: dana@example.org\r\n\r\nto both\r\n")
            .await
            .0,
        250
    );

    // Each account gets its own sealed copy, with only its own recipient in the
    // envelope: one account must not learn who else received the message.
    assert_eq!(
        env.store.list_messages(carol, 10, 0).expect("carol").len(),
        1
    );
    assert_eq!(env.store.list_messages(dave, 10, 0).expect("dave").len(), 1);
    let carol_row = &env.store.list_messages(carol, 10, 0).expect("carol")[0];
    assert_eq!(carol_row.to_addrs.len(), 1);
    assert!(env.open_body(carol, carol_row.id).contains("to both"));

    let _ = stop.send(());
}
