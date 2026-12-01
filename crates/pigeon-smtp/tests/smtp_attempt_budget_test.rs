//! One delivery attempt is bounded by an overall wall-clock budget.
//!
//! The claim lease ([`pigeon_smtp::DEFAULT_LEASE_SECS`]) is only provably safe if
//! an attempt can never outlive it: a worker past its lease gets its job reclaimed
//! and — through the orphan dead-letter arm — settled as dead while the original
//! worker is still mid-transaction (Gitea #33). The per-command timeout alone does
//! not bound an attempt, because one attempt spans many commands (and, for a
//! multi-domain message, many transactions). Hence the attempt budget
//! ([`pigeon_smtp::DELIVERY_ATTEMPT_BUDGET_SECS`]) enforced here, and the invariant
//! test next to the two constants in `worker.rs`.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use pigeon_core::{EmailAddress, StartTlsMode};
use pigeon_smtp::dns::{LookupFuture, MxRecord, MxResolver, MxSource};
use pigeon_smtp::{DeliveryConfig, DeliveryStatus, OutboundSmtpClient};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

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

/// A resolver whose lookup takes far longer than any attempt budget.
///
/// How a real resolver bounds its own queries is its own implementation detail;
/// this fake models a stalled one so the **outer** attempt budget is the only
/// thing that can end the attempt.
struct SlowMxSource {
    delay: Duration,
    records: Vec<MxRecord>,
}

impl MxSource for SlowMxSource {
    fn mx_records<'a>(&'a self, _domain: &'a str) -> LookupFuture<'a, Vec<MxRecord>> {
        let records = self.records.clone();
        let delay = self.delay;
        Box::pin(async move {
            tokio::time::sleep(delay).await;
            Ok(records)
        })
    }
}

/// A peer that drips its greeting **one byte at a time** and never sends a
/// terminator: every single read returns quickly, so a per-read (or per-command)
/// timeout never fires and only an overall attempt budget can end the attempt.
async fn start_drip_peer() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind drip peer");
    let address = listener.local_addr().expect("drip peer address");
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _peer)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                // 53 bytes at 10 ms each: far longer than the budget the test
                // injects, and no CRLF anywhere, so the client is still waiting for
                // its banner when the budget runs out.
                for byte in b"220 drip.test ESMTP drip drip drip drip drip drip drip" {
                    if stream.write_all(&[*byte]).await.is_err() {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                // Hold the socket open: an EOF would end the attempt for the wrong
                // reason.
                let mut sink = [0u8; 64];
                loop {
                    match stream.read(&mut sink).await {
                        Ok(0) | Err(_) => return,
                        Ok(_) => {}
                    }
                }
            });
        }
    });
    (address, handle)
}

/// Gitea #33: a stalled peer yields a **retryable deferral** at the attempt
/// budget, not a hang and not a per-command timeout.
///
/// The budget is injected (300 ms) instead of waiting out
/// [`pigeon_smtp::DELIVERY_ATTEMPT_BUDGET_SECS`]: the deadline is a parameter of
/// `deliver`, which is exactly what makes it testable. The per-command timeout is
/// deliberately larger (5 s), so an attempt that ignores the deadline takes five
/// seconds and fails the elapsed assertion.
#[tokio::test]
async fn a_drip_feeding_peer_cannot_outlive_the_attempt_budget() {
    let (address, _peer) = start_drip_peer().await;
    let resolver = MxResolver::new(FixedMxSource {
        records: vec![MxRecord::new(10, "127.0.0.1")],
    })
    .with_test_port(address.port());
    let client = OutboundSmtpClient::new(
        resolver,
        DeliveryConfig {
            starttls: StartTlsMode::Required,
            timeout: Duration::from_secs(5),
            ..DeliveryConfig::default()
        },
    );
    let from = EmailAddress::parse("owner@example.com").expect("from");
    let recipients = [EmailAddress::parse("peer@example.net").expect("to")];

    let budget = Duration::from_millis(300);
    let started = Instant::now();
    let result = client
        .deliver(
            &from,
            &recipients,
            b"Subject: hi\r\n\r\nbody\r\n",
            Instant::now() + budget,
        )
        .await
        .expect("a stalled peer is a deferral, not a transport error");
    let elapsed = started.elapsed();

    assert_eq!(
        result.status,
        DeliveryStatus::Deferred,
        "a stalled peer must defer (retry), never bounce: {result:?}"
    );
    assert_eq!(result.code, 421, "the transient deferral code: {result:?}");
    assert!(
        elapsed >= budget,
        "the attempt must not abandon a live peer before the budget is spent: {elapsed:?}"
    );
    assert!(
        elapsed < budget + Duration::from_secs(2),
        "the attempt must end at the attempt budget, not at the per-command timeout: {elapsed:?}"
    );
    assert!(
        result.message.contains("budget"),
        "the verdict must name the attempt budget, not a per-command timeout: {}",
        result.message
    );
    // The headline, not just an embedded tail: when the budget is what ended the
    // attempt, an operator reading the deferral must see that first, not "no mail
    // exchanger accepted the connection".
    assert!(
        result.message.starts_with("delivery attempt budget"),
        "the budget must be the headline of the verdict, got: {}",
        result.message
    );
    assert!(
        !result
            .message
            .contains("no mail exchanger accepted the connection"),
        "the verdict must not lead with a refusal the peer never gave: {}",
        result.message
    );
}

/// MX resolution is a wire operation of the attempt, so the attempt budget bounds
/// it too (Gitea #33).
///
/// A resolver that stalls must not push a live attempt past the budget — and past
/// the claim lease — before the first byte of SMTP is even spoken: the attempt ends
/// with the transient budget deferral, within the budget.
#[tokio::test]
async fn a_stalled_mx_lookup_cannot_outlive_the_attempt_budget() {
    let resolver = MxResolver::new(SlowMxSource {
        delay: Duration::from_secs(30),
        records: vec![MxRecord::new(10, "127.0.0.1")],
    });
    let client = OutboundSmtpClient::new(
        resolver,
        DeliveryConfig {
            starttls: StartTlsMode::Required,
            // Far larger than the injected budget: an attempt that ignored the
            // deadline would take thirty seconds and fail the elapsed assertion.
            timeout: Duration::from_secs(60),
            ..DeliveryConfig::default()
        },
    );
    let from = EmailAddress::parse("owner@example.com").expect("from");
    let recipients = [EmailAddress::parse("peer@example.net").expect("to")];

    let budget = Duration::from_millis(300);
    let started = Instant::now();
    // The guard turns a resolver the budget does not bound into a failure instead
    // of a hung test binary.
    let result = tokio::time::timeout(
        Duration::from_secs(10),
        client.deliver(
            &from,
            &recipients,
            b"Subject: hi\r\n\r\nbody\r\n",
            Instant::now() + budget,
        ),
    )
    .await
    .expect("the attempt must end at the budget, not when the resolver gives up")
    .expect("a stalled lookup is a deferral, not a transport error");
    let elapsed = started.elapsed();

    assert_eq!(
        result.status,
        DeliveryStatus::Deferred,
        "a stalled lookup must defer (retry), never bounce: {result:?}"
    );
    assert_eq!(result.code, 421, "the transient deferral code: {result:?}");
    assert!(
        elapsed >= budget,
        "the attempt must not abandon a live lookup before the budget is spent: {elapsed:?}"
    );
    assert!(
        elapsed < budget + Duration::from_secs(2),
        "the attempt must end at the attempt budget, not when the resolver gives up: {elapsed:?}"
    );
    assert!(
        result.message.contains("resolving MX for example.net"),
        "the verdict must name MX resolution: {}",
        result.message
    );
    assert!(
        result.message.contains("budget"),
        "the verdict must name the attempt budget: {}",
        result.message
    );
}

/// A peer that speaks the whole pre-`DATA` dialogue in clear text, answers `354`
/// to `DATA`, reads **part** of the message, and then goes quiet: the final `250`
/// never comes. Every command up to `DATA` is answered immediately, so no
/// per-command timeout fires before the `DATA` phase; only the attempt budget can
/// end an attempt that stalls inside it.
async fn start_mid_data_silent_peer() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mid-data peer");
    let address = listener.local_addr().expect("mid-data peer address");
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _peer)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                if stream
                    .write_all(b"220 mid-data.test ESMTP\r\n")
                    .await
                    .is_err()
                {
                    return;
                }
                let mut chunk = [0u8; 1024];
                // Banner already sent; now EHLO, MAIL, RCPT and DATA, each
                // answered the moment its command arrives. No STARTTLS in the
                // capability list, so the client (opportunistic) stays in clear
                // text and reaches `DATA` with no handshake in the way.
                for reply in [
                    "250 mid-data.test\r\n",
                    "250 2.1.0 sender ok\r\n",
                    "250 2.1.5 recipient ok\r\n",
                    "354 go ahead\r\n",
                ] {
                    let Ok(read) = stream.read(&mut chunk).await else {
                        return;
                    };
                    if read == 0 {
                        return;
                    }
                    if stream.write_all(reply.as_bytes()).await.is_err() {
                        return;
                    }
                }
                // Consume part of the message and then stop reading: the client is
                // left inside the `DATA` write / the wait for the final reply.
                let _ = stream.read(&mut chunk).await;
                // Hold the socket open and stay silent: an EOF would end the
                // attempt for the wrong reason (a protocol error, not the budget).
                tokio::time::sleep(Duration::from_secs(60)).await;
            });
        }
    });
    (address, handle)
}

/// Gitea #51: the attempt budget bounds the `DATA` phase, not just the commands
/// that precede it.
///
/// A peer that answers the banner, `EHLO`, `MAIL`, `RCPT` and `354` and then goes
/// quiet leaves the attempt inside `DATA` — the message write and the wait for the
/// final `250`. Nothing before that point was slow, and the per-command timeout is
/// deliberately far larger than the injected budget, so only the attempt budget can
/// end this attempt.
#[tokio::test]
async fn a_peer_that_goes_silent_mid_data_cannot_outlive_the_attempt_budget() {
    let (address, _peer) = start_mid_data_silent_peer().await;
    let resolver = MxResolver::new(FixedMxSource {
        records: vec![MxRecord::new(10, "127.0.0.1")],
    })
    .with_test_port(address.port());
    let client = OutboundSmtpClient::new(
        resolver,
        DeliveryConfig {
            // The peer advertises no STARTTLS: opportunistic mode keeps the
            // dialogue in clear text, so the `DATA` phase is reached directly.
            starttls: StartTlsMode::Opportunistic,
            // Far larger than the injected budget: a `DATA` phase the budget does
            // not bound takes five seconds and fails the elapsed assertion.
            timeout: Duration::from_secs(5),
            ..DeliveryConfig::default()
        },
    );
    let from = EmailAddress::parse("owner@example.com").expect("from");
    let recipients = [EmailAddress::parse("peer@example.net").expect("to")];

    // Large enough that a peer which stopped reading cannot absorb the whole
    // message into its socket buffers: the client is then blocked inside the
    // `DATA` write itself, not only in the reply wait that follows it.
    let mut mime = Vec::with_capacity(8 * 1024 * 1024 + 32);
    mime.extend_from_slice(b"Subject: hi\r\n\r\n");
    while mime.len() < 8 * 1024 * 1024 {
        mime.extend_from_slice(b"0123456789abcdef0123456789abcdef\r\n");
    }

    let budget = Duration::from_millis(300);
    let started = Instant::now();
    // The guard turns a `DATA` phase the budget does not bound into a failure
    // instead of a hung test binary.
    let result = tokio::time::timeout(
        Duration::from_secs(10),
        client.deliver(&from, &recipients, &mime, Instant::now() + budget),
    )
    .await
    .expect("the attempt must end at the budget, not wait for the final reply forever")
    .expect("a peer that goes silent mid-DATA is a deferral, not a transport error");
    let elapsed = started.elapsed();

    assert_eq!(
        result.status,
        DeliveryStatus::Deferred,
        "a peer that stalls mid-DATA must defer (retry), never bounce: {result:?}"
    );
    assert_eq!(result.code, 421, "the transient deferral code: {result:?}");
    assert!(
        elapsed >= budget,
        "the attempt must not abandon a live peer before the budget is spent: {elapsed:?}"
    );
    assert!(
        elapsed < budget + Duration::from_secs(2),
        "the DATA phase must end at the attempt budget, not at the per-command timeout: {elapsed:?}"
    );
    assert!(
        result.message.contains("budget"),
        "the verdict must name the attempt budget, not a per-command timeout: {}",
        result.message
    );
    assert!(
        result.message.starts_with("delivery attempt budget"),
        "the budget must be the headline of the verdict, got: {}",
        result.message
    );
    assert!(
        !result
            .message
            .contains("no mail exchanger accepted the connection"),
        "the verdict must not lead with a refusal the peer never gave: {}",
        result.message
    );
    // Whichever half of the `DATA` phase the budget caught first, the verdict has
    // to name it: the message write, or the wait for the final reply.
    assert!(
        result.message.contains("writing to the peer")
            || result.message.contains("waiting for a reply"),
        "the verdict must name the DATA-phase operation the budget ended: {}",
        result.message
    );
}

/// A relay (smarthost) that accepts the TCP connection and then never sends its
/// banner. Nothing but the attempt budget can end the attempt: the connection is
/// established, so no connect error fires, and no command was ever sent.
async fn start_silent_relay_peer() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind silent relay");
    let address = listener.local_addr().expect("silent relay address");
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _peer)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                // Hold the socket open without ever greeting: an EOF would end the
                // attempt for the wrong reason (a protocol error, not the budget).
                let mut sink = [0u8; 64];
                loop {
                    match stream.read(&mut sink).await {
                        Ok(0) | Err(_) => return,
                        Ok(_) => {}
                    }
                }
            });
        }
    });
    (address, handle)
}

/// Gitea #51: the relay (smarthost) path is an attempt like any other, so the
/// attempt budget bounds it too.
///
/// `deliver` enters the relay branch **instead of** the per-domain MX path, so a
/// deadline the relay branch dropped would only show up here: the attempt must end
/// with the transient budget deferral, within the budget, and its verdict must be
/// the relay's own (one group, not domain-scoped).
#[tokio::test]
async fn a_stalled_relay_cannot_outlive_the_attempt_budget() {
    let (address, _relay) = start_silent_relay_peer().await;
    // A relay is a single destination: no MX lookup happens, so this resolver is
    // never consulted (a delivery that resolved one would dial port 25 and fail
    // differently).
    let resolver = MxResolver::new(FixedMxSource {
        records: Vec::new(),
    });
    let client = OutboundSmtpClient::new(
        resolver,
        DeliveryConfig {
            starttls: StartTlsMode::Required,
            // Far larger than the injected budget: a relay path the budget does not
            // bound waits five seconds for the banner and fails the elapsed
            // assertion.
            timeout: Duration::from_secs(5),
            relay: Some(("127.0.0.1".to_string(), address.port())),
            ..DeliveryConfig::default()
        },
    );
    let from = EmailAddress::parse("owner@example.com").expect("from");
    let recipients = [EmailAddress::parse("peer@example.net").expect("to")];

    let budget = Duration::from_millis(300);
    let started = Instant::now();
    // The guard turns a relay path the budget does not bound into a failure instead
    // of a hung test binary.
    let result = tokio::time::timeout(
        Duration::from_secs(10),
        client.deliver(
            &from,
            &recipients,
            b"Subject: hi\r\n\r\nbody\r\n",
            Instant::now() + budget,
        ),
    )
    .await
    .expect("the attempt must end at the budget, not wait for the relay forever")
    .expect("a stalled relay is a deferral, not a transport error");
    let elapsed = started.elapsed();

    assert_eq!(
        result.status,
        DeliveryStatus::Deferred,
        "a stalled relay must defer (retry), never bounce: {result:?}"
    );
    assert_eq!(result.code, 421, "the transient deferral code: {result:?}");
    assert!(
        elapsed >= budget,
        "the attempt must not abandon a live relay before the budget is spent: {elapsed:?}"
    );
    assert!(
        elapsed < budget + Duration::from_secs(2),
        "the relay path must end at the attempt budget, not at the per-command timeout: {elapsed:?}"
    );
    assert!(
        result.message.contains("budget"),
        "the verdict must name the attempt budget, not a per-command timeout: {}",
        result.message
    );
    assert!(
        result.message.starts_with("delivery attempt budget"),
        "the budget must be the headline of the verdict, got: {}",
        result.message
    );
    assert!(
        !result
            .message
            .contains("no mail exchanger accepted the connection"),
        "the verdict must not lead with a refusal the relay never gave: {}",
        result.message
    );
    // The relay branch is the one that ran: a relay is not domain-scoped, so the
    // attempt carries exactly one group with an empty domain.
    assert_eq!(
        result.groups.len(),
        1,
        "the relay path is one transaction for every recipient: {result:?}"
    );
    assert!(
        result.groups[0].domain.is_empty(),
        "the relay group is not domain-scoped: {result:?}"
    );
}

/// A peer that accepts the TCP connection, answers `EHLO`, answers `220 READY` to
/// `STARTTLS`, and then goes quiet: it reads the TLS `ClientHello` and never
/// answers it. Only the handshake bound can end this attempt.
async fn start_starttls_then_silent_peer() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind silent peer");
    let address = listener.local_addr().expect("silent peer address");
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _peer)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                if stream
                    .write_all(b"220 silent.test ESMTP\r\n")
                    .await
                    .is_err()
                {
                    return;
                }
                let mut chunk = [0u8; 1024];
                loop {
                    let Ok(read) = stream.read(&mut chunk).await else {
                        return;
                    };
                    if read == 0 {
                        return;
                    }
                    let line = String::from_utf8_lossy(&chunk[..read]).to_string();
                    if line.starts_with("EHLO") {
                        if stream
                            .write_all(b"250-silent.test\r\n250 STARTTLS\r\n")
                            .await
                            .is_err()
                        {
                            return;
                        }
                    } else if line.starts_with("STARTTLS") {
                        if stream.write_all(b"220 READY\r\n").await.is_err() {
                            return;
                        }
                        // Quiet from here on: read the TLS handshake bytes and
                        // never answer them.
                        loop {
                            match stream.read(&mut chunk).await {
                                Ok(0) | Err(_) => return,
                                Ok(_) => {}
                            }
                        }
                    } else {
                        return;
                    }
                }
            });
        }
    });
    (address, handle)
}

/// The TLS handshake is a wire operation with no timeout of its own, so the attempt
/// budget is the only thing that keeps a peer that opens a socket and then goes
/// quiet from holding the claim past its lease (Gitea #33).
#[tokio::test]
async fn a_silent_peer_after_starttls_cannot_outlive_the_attempt_budget() {
    let (address, _peer) = start_starttls_then_silent_peer().await;
    let resolver = MxResolver::new(FixedMxSource {
        records: vec![MxRecord::new(10, "127.0.0.1")],
    })
    .with_test_port(address.port());
    let client = OutboundSmtpClient::new(
        resolver,
        DeliveryConfig {
            starttls: StartTlsMode::Required,
            // Far larger than the injected budget: an unbounded handshake takes this
            // long (or forever) and fails the elapsed assertion.
            timeout: Duration::from_secs(30),
            ..DeliveryConfig::default()
        },
    );
    let from = EmailAddress::parse("owner@example.com").expect("from");
    let recipients = [EmailAddress::parse("peer@example.net").expect("to")];

    let budget = Duration::from_millis(300);
    let started = Instant::now();
    // The guard turns an unbounded handshake into a failure instead of a hung test
    // binary.
    let result = tokio::time::timeout(
        Duration::from_secs(10),
        client.deliver(
            &from,
            &recipients,
            b"Subject: hi\r\n\r\nbody\r\n",
            Instant::now() + budget,
        ),
    )
    .await
    .expect("the attempt must end at the budget, not wait for the handshake forever")
    .expect("a silent peer is a deferral, not a transport error");
    let elapsed = started.elapsed();

    assert_eq!(
        result.status,
        DeliveryStatus::Deferred,
        "a silent peer must defer (retry), never bounce: {result:?}"
    );
    assert_eq!(result.code, 421, "the transient deferral code: {result:?}");
    assert!(
        elapsed < budget + Duration::from_secs(2),
        "the handshake must end at the attempt budget: {elapsed:?}"
    );
    assert!(
        result.message.contains("budget"),
        "the verdict must name the attempt budget: {}",
        result.message
    );
    assert!(
        result.message.contains("TLS handshake"),
        "the verdict must name the handshake the budget ended: {}",
        result.message
    );
}
