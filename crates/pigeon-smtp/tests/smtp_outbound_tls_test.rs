//! Outbound STARTTLS: the peer certificate and the no-downgrade rule.
//!
//! Gitea #104: the outbound client used to accept any server certificate, so
//! `STARTTLS` proved a handshake, not the identity of the MX. Gitea #108: when a
//! peer advertised `STARTTLS` and then refused it, opportunistic mode continued
//! in plaintext. Both tests drive the **public** [`OutboundSmtpClient`] against a
//! loopback fake MX.

mod support;

use std::time::{Duration, Instant};

use pigeon_core::{EmailAddress, StartTlsMode};
use pigeon_smtp::dns::{LookupFuture, MxRecord, MxResolver, MxSource};
use pigeon_smtp::{DeliveryConfig, DeliveryResult, DeliveryStatus, OutboundSmtpClient};
use support::{FakeMx, TlsFakeMx};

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

fn client(port: u16, config: DeliveryConfig) -> OutboundSmtpClient {
    let resolver = MxResolver::new(FixedMxSource {
        records: vec![MxRecord::new(10, "127.0.0.1")],
    })
    .with_test_port(port);
    OutboundSmtpClient::new(resolver, config)
}

fn config(starttls: StartTlsMode) -> DeliveryConfig {
    DeliveryConfig {
        starttls,
        timeout: Duration::from_secs(5),
        ..DeliveryConfig::default()
    }
}

const MIME: &[u8] =
    b"From: dana@pigeonmail.dev\r\nTo: carol@example.org\r\nSubject: outbound TLS\r\n\r\nbody\r\n";

async fn deliver(client: &OutboundSmtpClient) -> DeliveryResult {
    let from = EmailAddress::parse("dana@pigeonmail.dev").expect("from");
    let recipients = [EmailAddress::parse("carol@example.org").expect("to")];
    client
        .deliver(
            &from,
            &recipients,
            MIME,
            Instant::now() + Duration::from_secs(5),
        )
        .await
        .expect("an SMTP verdict, not a transport panic")
}

/// Gitea #104 T1: the default policy verifies the chain and the hostname, so a
/// self-signed MX certificate cannot carry mail.
#[tokio::test]
async fn a_self_signed_peer_certificate_is_rejected_by_default() {
    let fake = TlsFakeMx::start().await;
    let result = deliver(&client(fake.address.port(), config(StartTlsMode::Required))).await;

    assert!(
        matches!(
            result.status,
            DeliveryStatus::Deferred | DeliveryStatus::Failed
        ),
        "a certificate no CA vouches for must not carry mail: {result:?}"
    );
    assert_eq!(
        fake.count(),
        0,
        "nothing may be accepted over an unverified channel"
    );
    let commands = fake.commands();
    assert!(
        !commands
            .iter()
            .any(|line| line.to_ascii_uppercase().starts_with("MAIL")),
        "MAIL FROM must not follow a failed verification: {commands:?}"
    );
}

/// Gitea #104 T2: `PIGEON_SMTP_OUT_TLS=insecure` is the explicit escape hatch,
/// so it must keep working against the same unverifiable peer.
#[tokio::test]
async fn the_insecure_escape_hatch_still_delivers_to_an_unverifiable_peer() {
    let fake = TlsFakeMx::start().await;
    let config = DeliveryConfig {
        tls_verification: pigeon_core::config::OutboundTlsVerification::Insecure,
        ..config(StartTlsMode::Required)
    };
    let result = deliver(&client(fake.address.port(), config)).await;

    assert_eq!(result.status, DeliveryStatus::Sent, "{result:?}");
    assert_eq!(
        fake.count(),
        1,
        "PIGEON_SMTP_OUT_TLS=insecure must keep delivering"
    );
    assert!(
        fake.delivered().contains("Subject: outbound TLS"),
        "{}",
        fake.delivered()
    );
}

/// Gitea #108 T3: a peer that advertises `STARTTLS` and then answers `454` is a
/// downgrade attempt (RFC 3207 §4 / RFC 7435). The delivery must defer — retry
/// later or try the next MX — and never send the envelope in plaintext.
#[tokio::test]
async fn a_peer_that_advertises_starttls_then_refuses_it_is_deferred() {
    // `FakeMx::start(true)` advertises STARTTLS in EHLO and answers 454 to the
    // command, exactly the downgrade shape this issue is about.
    let fake = FakeMx::start(true).await;
    let result = deliver(&client(
        fake.address.port(),
        config(StartTlsMode::Opportunistic),
    ))
    .await;

    assert_eq!(
        result.status,
        DeliveryStatus::Deferred,
        "an advertised-then-refused upgrade must defer instead of sending in plaintext: {result:?}"
    );
    assert_eq!(fake.count(), 0, "nothing may be delivered in plaintext");
    let commands = fake.commands();
    assert!(
        !commands
            .iter()
            .any(|line| line.to_ascii_uppercase().starts_with("MAIL")),
        "MAIL FROM must never follow a refused upgrade in opportunistic mode: {commands:?}"
    );
}

/// Gitea #108 T4: a peer that never advertised `STARTTLS` is still the ordinary
/// opportunistic case, and it must keep delivering in plaintext.
#[tokio::test]
async fn a_peer_that_never_advertises_starttls_still_gets_plaintext() {
    let fake = FakeMx::start(false).await;
    let result = deliver(&client(
        fake.address.port(),
        config(StartTlsMode::Opportunistic),
    ))
    .await;

    assert_eq!(result.status, DeliveryStatus::Sent, "{result:?}");
    assert_eq!(fake.count(), 1, "the plaintext fallback must keep working");
}
