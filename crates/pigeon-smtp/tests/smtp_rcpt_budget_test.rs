//! Per-connection budget for refused `RCPT TO` commands (Gitea issue #139).
//!
//! Since #112 every `RCPT TO` is resolved against the store (mailbox, sender
//! alias and catch-all lookups on the blocking pool), but only **accepted**
//! recipients counted toward [`pigeon_smtp::MAX_RECIPIENTS`]. An unauthenticated
//! client could therefore send [`pigeon_smtp::MAX_COMMANDS`] `RCPT` commands for
//! non-existent addresses on one connection, each costing several SQLite
//! lookups, without ever tripping a limit. These tests pin the closing rule:
//! every 5xx at `RCPT` counts toward a per-connection budget, and once it is
//! spent the next `RCPT` is answered with `421 4.7.0 too many refused
//! recipients` and the connection is closed — **before** another recipient is
//! resolved.
//!
//! The counter is per connection, not per transaction: `RSET` clears the
//! envelope but must not give the client a fresh refusal budget.

mod support;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use pigeon_smtp::server::{CatchallSource, StoreCatchall};
use pigeon_smtp::{InboundSmtpServer, ServerConfig, MAX_REFUSED_RECIPIENTS};
use store::{CatchallAssignmentRow, CatchallRuleRow, Storage};
use support::{start_inbound, RawClient, TestEnv};

/// How many refused recipients one connection may spend before it is closed.
///
/// The production bucket ([`MAX_REFUSED_RECIPIENTS`]) is 50, the same number as
/// [`pigeon_smtp::MAX_RECIPIENTS`]: a transaction can never be larger than the
/// budget, so a normal mixed transaction still fits in one connection (S2).
const REFUSED_BUDGET: usize = MAX_REFUSED_RECIPIENTS;

/// A catch-all source that counts the store's resolution work.
///
/// For a recipient that is not a mailbox and not an alias, the resolver asks the
/// catch-all source for the domain — one lookup per attempted resolution. The
/// counter is therefore how many recipients the connection made the store
/// resolve, which is exactly the cost the budget must cap.
#[derive(Debug)]
struct CountingCatchall {
    inner: StoreCatchall,
    lookups: Arc<AtomicUsize>,
}

impl CountingCatchall {
    fn new(env: &TestEnv) -> Self {
        Self {
            inner: StoreCatchall::new(Arc::clone(&env.store)),
            lookups: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn lookups(&self) -> usize {
        self.lookups.load(Ordering::SeqCst)
    }
}

impl CatchallSource for CountingCatchall {
    fn rule_for(&self, domain: &str) -> pigeon_smtp::Result<Option<CatchallRuleRow>> {
        self.lookups.fetch_add(1, Ordering::SeqCst);
        self.inner.rule_for(domain)
    }

    fn assignees_for(&self, domain: &str) -> pigeon_smtp::Result<Vec<CatchallAssignmentRow>> {
        self.inner.assignees_for(domain)
    }
}

fn server(env: &TestEnv, catchall: Arc<CountingCatchall>) -> Arc<InboundSmtpServer> {
    Arc::new(
        InboundSmtpServer::new(
            Arc::clone(&env.store),
            Arc::clone(&env.db),
            Arc::clone(&env.master_key),
            ServerConfig::default(),
        )
        .with_catchall(catchall),
    )
}

fn message(subject: &str) -> String {
    format!("Subject: {subject}\r\nFrom: dana@example.org\r\n\r\nbody\r\n")
}

/// T1 (issue #139): a connection that only ever asks for unknown recipients is
/// closed at the budget, and the store resolves no more addresses.
///
/// The 51st `RCPT` is answered with `421` and the connection closes; the store
/// saw at most the budgeted number of resolutions, so the abuse path of
/// #112 (up to [`pigeon_smtp::MAX_COMMANDS`] blocking-pool resolutions per
/// connection) is gone.
#[tokio::test]
async fn fifty_refused_recipients_close_the_connection_with_421() {
    let env = TestEnv::new();
    let catchall = Arc::new(CountingCatchall::new(&env));
    let (address, stop) = start_inbound(server(&env, Arc::clone(&catchall))).await;

    let mut client = RawClient::connect(address).await;
    assert_eq!(client.read_reply().await.0, 220);
    assert_eq!(client.ehlo("sender.example").await.0, 250);
    assert_eq!(client.send("MAIL FROM:<dana@example.org>").await.0, 250);

    for index in 0..REFUSED_BUDGET {
        let (code, text) = client
            .send(&format!("RCPT TO:<ghost{index:02}@example.com>"))
            .await;
        assert_eq!(code, 550, "refusal {index} is a 5xx at RCPT: {text}");
    }

    let (code, text) = client
        .send(&format!("RCPT TO:<ghost{REFUSED_BUDGET:02}@example.com>"))
        .await;
    assert_eq!(
        code, 421,
        "the RCPT that would exceed the refused budget must close the session: {text}"
    );
    assert!(
        text.contains("too many refused recipients"),
        "the close must name the refused-recipient budget: {text}"
    );
    assert!(
        client.at_eof().await,
        "the 421 must be followed by a close, not by more commands"
    );
    assert!(
        catchall.lookups() <= REFUSED_BUDGET,
        "the server must stop resolving recipients at the budget, not at MAX_COMMANDS: {} lookups",
        catchall.lookups()
    );

    let _ = stop.send(());
}

/// T2 (S2): a normal mixed transaction is unaffected.
///
/// A few refused recipients followed by one hosted mailbox still reaches `354`
/// and queues the message; the accepted recipient is counted only toward
/// [`pigeon_smtp::MAX_RECIPIENTS`], never toward the refused budget.
#[tokio::test]
async fn a_mixed_transaction_with_refusals_still_delivers() {
    let env = TestEnv::new();
    let carol = env.account("carol@example.com");
    let (address, stop) = start_inbound(server(&env, Arc::new(CountingCatchall::new(&env)))).await;

    let mut client = RawClient::connect(address).await;
    assert_eq!(client.read_reply().await.0, 220);
    assert_eq!(client.ehlo("sender.example").await.0, 250);
    assert_eq!(client.send("MAIL FROM:<dana@example.org>").await.0, 250);

    for ghost in [
        "nobody1@example.com",
        "nobody2@example.com",
        "nobody3@example.com",
    ] {
        let (code, text) = client.send(&format!("RCPT TO:<{ghost}>")).await;
        assert_eq!(code, 550, "{ghost} is not hosted here: {text}");
    }
    let (code, text) = client.send("RCPT TO:<carol@example.com>").await;
    assert_eq!(code, 250, "the hosted recipient is accepted: {text}");

    assert_eq!(client.send("DATA").await.0, 354);
    let (code, text) = client.data(&message("mixed")).await;
    assert_eq!(code, 250, "{text}");
    assert!(text.contains("queued"), "{text}");

    let inbox = env
        .store
        .list_folder(carol, pigeon_core::MessageFolder::Inbox, 10, 0)
        .expect("inbox");
    assert_eq!(inbox.len(), 1, "the accepted recipient received the copy");
    assert_eq!(inbox[0].subject, "mixed");

    let _ = stop.send(());
}

/// T3: `RSET` does not reset the refused-recipient counter.
///
/// The budget belongs to the connection: a client that keeps starting new
/// transactions must not buy 50 free resolutions per `RSET`. Here 25 refusals
/// before the reset plus 25 after exhaust it, so the next `RCPT` is the 421.
#[tokio::test]
async fn rset_does_not_reset_the_refused_recipient_budget() {
    let env = TestEnv::new();
    let (address, stop) = start_inbound(server(&env, Arc::new(CountingCatchall::new(&env)))).await;

    let mut client = RawClient::connect(address).await;
    assert_eq!(client.read_reply().await.0, 220);
    assert_eq!(client.ehlo("sender.example").await.0, 250);
    assert_eq!(client.send("MAIL FROM:<dana@example.org>").await.0, 250);

    for index in 0..REFUSED_BUDGET / 2 {
        let (code, text) = client
            .send(&format!("RCPT TO:<before{index:02}@example.com>"))
            .await;
        assert_eq!(code, 550, "{text}");
    }

    assert_eq!(client.send("RSET").await.0, 250, "RSET clears the envelope");
    assert_eq!(
        client.send("MAIL FROM:<dana@example.org>").await.0,
        250,
        "the transaction restarts cleanly"
    );

    for index in 0..REFUSED_BUDGET / 2 {
        let (code, text) = client
            .send(&format!("RCPT TO:<after{index:02}@example.com>"))
            .await;
        assert_eq!(
            code, 550,
            "RSET must not refund the budget; refusal {index} after the reset: {text}"
        );
    }

    let (code, text) = client.send("RCPT TO:<one-more@example.com>").await;
    assert_eq!(
        code, 421,
        "the budget is per connection, so RSET must not reset it: {text}"
    );
    assert!(text.contains("too many refused recipients"), "{text}");
    assert!(client.at_eof().await, "the 421 closes the connection");

    let _ = stop.send(());
}
