//! Outbound reply hardening (Gitea #109, #110).
//!
//! Two properties are pinned here:
//!
//! * a multiline reply is bounded in **count** and **total size**, not only per
//!   line, so a peer streaming `250-` lines cannot grow client memory until the
//!   attempt budget expires (#109);
//! * reply text is remote-controlled and lands in the event log and in webhook
//!   payloads, so control characters (ANSI escapes among them) are stripped and
//!   the text truncated before it can reach either (#110).

mod support;

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use pigeon_core::{EmailAddress, StartTlsMode};
use pigeon_smtp::dns::{LookupFuture, MxRecord, MxResolver, MxSource};
use pigeon_smtp::{DeliveryConfig, DeliveryStatus, OutboundSmtpClient};
use support::{FakeMx, FakeMxScript};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// A resolver that always answers with the same record, so no test needs DNS.
struct FixedMxSource {
    records: Vec<MxRecord>,
}

impl MxSource for FixedMxSource {
    fn mx_records<'a>(&'a self, _domain: &'a str) -> LookupFuture<'a, Vec<MxRecord>> {
        let records = self.records.clone();
        Box::pin(async move { Ok(records) })
    }
}

/// A client that dials `port` with a short command timeout.
///
/// The timeout is what makes the pre-fix failure observable: an unbounded
/// multiline reply is still being awaited when the timeout fires, and the test
/// can tell that apart from the reply-wide cap it requires.
fn client_for_port(port: u16) -> OutboundSmtpClient {
    let resolver = MxResolver::new(FixedMxSource {
        records: vec![MxRecord::new(10, "127.0.0.1")],
    })
    .with_test_port(port);
    OutboundSmtpClient::new(
        resolver,
        DeliveryConfig {
            starttls: StartTlsMode::Opportunistic,
            timeout: Duration::from_millis(500),
            ..DeliveryConfig::default()
        },
    )
}

fn envelope() -> (EmailAddress, Vec<EmailAddress>) {
    (
        EmailAddress::parse("owner@example.com").expect("from"),
        vec![EmailAddress::parse("peer@example.net").expect("to")],
    )
}

/// Read one CRLF-terminated command line from a raw peer socket.
async fn read_command(stream: &mut TcpStream) -> bool {
    let mut byte = [0u8; 1];
    loop {
        match stream.read(&mut byte).await {
            Ok(0) | Err(_) => return false,
            Ok(_) if byte[0] == b'\n' => return true,
            Ok(_) => {}
        }
    }
}

/// A peer whose `EHLO` answer is `lines` continuation lines and never a
/// terminator.
///
/// Every line stays below the per-line limit, so the only thing that can end the
/// read before the per-command timeout is a reply-wide bound.
async fn start_unterminated_reply_peer(
    lines: usize,
    filler: usize,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind reply peer");
    let address = listener.local_addr().expect("reply peer address");
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _peer)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                if stream
                    .write_all(b"220 endless.test ESMTP\r\n")
                    .await
                    .is_err()
                {
                    return;
                }
                if !read_command(&mut stream).await {
                    return;
                }
                for index in 0..lines {
                    let mut line = format!("250-{index:04} ");
                    line.push_str(&"x".repeat(filler));
                    line.push_str("\r\n");
                    if stream.write_all(line.as_bytes()).await.is_err() {
                        return;
                    }
                }
                // Never terminate the reply: an unbounded reader waits here until
                // its timeout, which is exactly what the cap removes.
                let mut sink = [0u8; 64];
                while matches!(stream.read(&mut sink).await, Ok(read) if read > 0) {}
            });
        }
    });
    (address, handle)
}

/// Gitea #109: a peer streaming more continuation lines than the reply cap allows
/// is a protocol error that defers, not an unbounded `Vec<String>`.
#[tokio::test]
async fn a_reply_with_too_many_lines_is_a_protocol_error() {
    let (address, _peer) = start_unterminated_reply_peer(2_000, 32).await;
    let client = client_for_port(address.port());
    let (from, recipients) = envelope();

    let result = client
        .deliver(
            &from,
            &recipients,
            b"Subject: hi\r\n\r\nbody\r\n",
            Instant::now() + Duration::from_secs(5),
        )
        .await
        .expect("a protocol violation is a verdict, not a transport error");

    assert_eq!(
        result.status,
        DeliveryStatus::Deferred,
        "a reply above the line cap defers the job: {result:?}"
    );
    assert_eq!(result.code, 421, "the transient deferral code: {result:?}");
    assert!(
        result.message.contains("smtp protocol error"),
        "the verdict must name the violation, not a timeout: {}",
        result.message
    );
    assert!(
        result.message.contains("reply lines"),
        "the verdict must name the line cap: {}",
        result.message
    );
}

/// Gitea #109: the total-size cap is independent of the line cap, so a peer can
/// exceed neither budget alone.
#[tokio::test]
async fn a_reply_above_the_total_size_limit_is_a_protocol_error() {
    // 200 lines, each below the 16 KiB per-line limit: only the reply-wide byte
    // budget can end this reply.
    let (address, _peer) = start_unterminated_reply_peer(200, 1_024).await;
    let client = client_for_port(address.port());
    let (from, recipients) = envelope();

    let result = client
        .deliver(
            &from,
            &recipients,
            b"Subject: hi\r\n\r\nbody\r\n",
            Instant::now() + Duration::from_secs(5),
        )
        .await
        .expect("a protocol violation is a verdict, not a transport error");

    assert_eq!(
        result.status,
        DeliveryStatus::Deferred,
        "a reply above the size cap defers the job: {result:?}"
    );
    assert!(
        result.message.contains("total size limit"),
        "the verdict must name the size cap, not a timeout: {}",
        result.message
    );
}

/// Gitea #110: reply text is remote-controlled and reaches the event log and the
/// webhook payload, so control characters are stripped and the text truncated
/// before it becomes `DeliveryResult::message`.
#[tokio::test]
async fn hostile_reply_text_is_sanitized_and_truncated_before_it_becomes_the_message() {
    // An ANSI colour sequence (ESC is a control character) plus more printable
    // text than the message may carry, split across two reply lines: the cap has
    // to cover the joined text, not only one line.
    let hostile = format!(
        "250-2.0.0 ok \u{1b}[31mREJECTED\u{1b}[0m {}\r\n250 second {}",
        "A".repeat(1_100),
        "B".repeat(1_100)
    );
    let fake = FakeMx::start_scripted(false, FakeMxScript::accepting_data_with(&hostile)).await;
    let client = client_for_port(fake.address.port());
    let (from, recipients) = envelope();

    let result = client
        .deliver(
            &from,
            &recipients,
            b"Subject: hi\r\n\r\nbody\r\n",
            Instant::now() + Duration::from_secs(5),
        )
        .await
        .expect("the fake MX accepts the message");

    assert_eq!(result.status, DeliveryStatus::Sent, "{result:?}");
    assert!(
        !result.message.as_bytes().contains(&0x1b),
        "the ESC byte must never reach the event log: {:?}",
        result.message
    );
    assert!(
        !result.message.chars().any(char::is_control),
        "reply text must carry no control characters: {:?}",
        result.message
    );
    assert!(
        result.message.len() <= 512,
        "reply text is truncated before it becomes the message: {} bytes",
        result.message.len()
    );
    assert!(
        result.message.contains("REJECTED"),
        "printable reply text is preserved: {:?}",
        result.message
    );
    assert!(
        !result.message.contains('B'),
        "the cap covers the joined reply text: {:?}",
        result.message
    );
    assert_eq!(fake.count(), 1, "the transaction was accepted");
}
