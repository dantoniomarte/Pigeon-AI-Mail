//! Inbound mail must capture the RFC 5322 `To:`/`Cc:` header recipients.
//!
//! The envelope (`messages.to_addrs`) says who received the copy — for one
//! account's copy that is that account's own address. Reply-all needs the
//! *header* recipients instead: everyone the sender actually addressed. The
//! lifecycle row (`api_messages`) carries both as two additional columns, and
//! Bcc is deliberately nowhere: only the `To:` and `Cc:` headers are parsed,
//! never the envelope, so a blind-copy recipient can never leak into a view.

mod support;

use std::sync::Arc;

use pigeon_smtp::{InboundSmtpServer, ServerConfig};
use store::Storage;
use support::{start_inbound, RawClient, TestEnv};

async fn deliver(env: &TestEnv, rcpt: &str, message: &str) -> (i64, i64) {
    let account_id = env.account(rcpt);
    let server = Arc::new(InboundSmtpServer::new(
        Arc::clone(&env.store),
        Arc::clone(&env.db),
        Arc::clone(&env.master_key),
        ServerConfig::default(),
    ));
    let (address, stop) = start_inbound(server).await;

    let mut client = RawClient::connect(address).await;
    let (_code, _banner) = client.read_reply().await;
    assert_eq!(client.ehlo("sender.example").await.0, 250);
    assert_eq!(client.send("MAIL FROM:<dana@example.org>").await.0, 250);
    assert_eq!(client.send(&format!("RCPT TO:<{rcpt}>")).await.0, 250);
    assert_eq!(client.send("DATA").await.0, 354);
    let (code, text) = client.data(message).await;
    assert_eq!(code, 250, "{text}");
    assert_eq!(client.send("QUIT").await.0, 221);
    let _ = stop.send(());

    let rows = env.store.list_messages(account_id, 10, 0).expect("listing");
    assert_eq!(rows.len(), 1, "exactly one inbound message: {rows:?}");
    (account_id, rows[0].id)
}

#[tokio::test]
async fn inbound_to_and_cc_headers_are_captured_on_the_lifecycle_row() {
    let env = TestEnv::new();
    let (account_id, message_id) = deliver(
        &env,
        "carol@example.com",
        concat!(
            "From: Dana <dana@example.org>\r\n",
            "To: \"Public, Carol\" <carol@example.net>, Alice <alice@example.net>, ",
            "bob@example.net, not-an-address\r\n",
            "Cc: Dana <dana@example.org>\r\n",
            "Subject: group mail\r\n",
            "\r\n",
            "hello everyone\r\n",
        ),
    )
    .await;

    let stored = env
        .db
        .message_by_row_id(account_id, message_id)
        .expect("stored message")
        .expect("message exists");

    // Header recipients: quoted display names survive the comma split, the
    // `<addr-spec>` form wins over the display name, and an entry that is not
    // a parseable address is dropped rather than stored as garbage. Stored in
    // the normalized (case-folded) form, matching `EmailAddress::normalized`.
    assert_eq!(
        stored.header_to_addrs,
        Some(vec![
            "carol@example.net".to_string(),
            "alice@example.net".to_string(),
            "bob@example.net".to_string(),
        ]),
        "the To: header recipients are captured in order"
    );
    assert_eq!(
        stored.header_cc_addrs,
        Some(vec!["dana@example.org".to_string()]),
        "the Cc: header recipients are captured"
    );

    // The envelope stays the envelope: this copy's own recipient only, so the
    // delivery record keeps its meaning and Bcc stays internal.
    let row = env.store.get_message(message_id).expect("message row");
    assert_eq!(row.to_addrs.len(), 1, "{:?}", row.to_addrs);
    assert_eq!(row.to_addrs[0].to_string(), "carol@example.com");
}

#[tokio::test]
async fn inbound_message_without_cc_header_leaves_the_column_null() {
    let env = TestEnv::new();
    let (account_id, message_id) = deliver(
        &env,
        "carol@example.com",
        concat!(
            "From: Dana <dana@example.org>\r\n",
            "To: carol@example.com\r\n",
            "Subject: solo\r\n",
            "\r\n",
            "just you\r\n",
        ),
    )
    .await;

    let stored = env
        .db
        .message_by_row_id(account_id, message_id)
        .expect("stored message")
        .expect("message exists");
    assert_eq!(
        stored.header_to_addrs,
        Some(vec!["carol@example.com".to_string()]),
        "a plain To: header still yields its recipient"
    );
    assert!(
        stored.header_cc_addrs.is_none(),
        "no Cc: header means no captured Cc, never an invented empty list"
    );
}

#[tokio::test]
async fn inbound_over_cap_to_header_stores_at_most_max_recipients() {
    // Issue #71: a folded To: header with 60 parseable addresses (each DATA line
    // under the 1000-byte limit, like a real crafted message) stores exactly the
    // cap — the excess is deliberately discarded, in header order for the prefix.
    let env = TestEnv::new();
    let addrs: Vec<String> = (0..60).map(|i| format!("r{i:02}@example.net")).collect();
    let mut header = String::from("To: ");
    for (i, addr) in addrs.iter().enumerate() {
        if i > 0 {
            header.push_str(", ");
        }
        if header.len() > 800 {
            header.push_str("\r\n ");
        }
        header.push_str(addr);
    }
    let (account_id, message_id) = deliver(
        &env,
        "carol@example.com",
        &format!("From: Dana <dana@example.org>\r\n{header}\r\nSubject: big to\r\n\r\nhello\r\n",),
    )
    .await;

    let stored = env
        .db
        .message_by_row_id(account_id, message_id)
        .expect("stored message")
        .expect("message exists");
    let stored_to = stored.header_to_addrs.expect("capture");
    assert_eq!(
        stored_to.len(),
        pigeon_smtp::MAX_RECIPIENTS,
        "stored header recipients are capped at the envelope limit"
    );
    assert_eq!(
        stored_to[0], "r00@example.net",
        "order kept for the kept prefix"
    );
    assert_eq!(stored_to[49], "r49@example.net");
}
