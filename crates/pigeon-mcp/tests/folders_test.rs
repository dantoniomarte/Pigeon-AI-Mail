//! End-to-end: an agent files the mail it just sent.
//!
//! `send_email` answers with a lifecycle `eml_…` id; that is the id an agent
//! holds immediately after sending, so `move_message` and `mark_read` must
//! accept it (Gitea #54, R2) — the same id `get_message`/`export_message`
//! already resolve. The tools are driven through [`pigeon_mcp::tools::dispatch`]
//! against a real `SqliteStorage` and the real send pipeline: no stubs.

use std::sync::Arc;

use pigeon_core::{Direction, EmailAddress};
use pigeon_crypto::MasterKey;
use pigeon_mcp::{tools, McpState};
use serde_json::{json, Value};
use store::{NewMessage, SqliteStorage, Storage};

/// The bootstrap account every MCP tool acts as (`aux::DEFAULT_ACCOUNT_ID`).
const ACTOR_EMAIL: &str = "admin@pigeon.local";

fn state() -> (
    tempfile::TempDir,
    McpState,
    Arc<SqliteStorage>,
    Arc<pigeon_api::db::ApiDb>,
) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("pigeon.db");

    let store = Arc::new(SqliteStorage::open(&path).expect("open store"));
    let account = EmailAddress::parse(ACTOR_EMAIL).expect("account address");
    let account_id = store.create_account(&account).expect("create account");
    assert_eq!(account_id, 1, "the bootstrap account is account 1");
    let api_db = Arc::new(pigeon_api::db::ApiDb::open(&path).expect("test api db"));
    let state = McpState {
        store: Arc::clone(&store),
        master_key: Arc::new(MasterKey::parse(&[0xb7u8; 32]).expect("master key")),
        api_db: Arc::clone(&api_db),
        db_path: path.clone(),
    };
    (dir, state, store, api_db)
}

async fn call(state: &McpState, name: &str, args: Value) -> Value {
    let text = tools::dispatch(name, &args, state)
        .await
        .unwrap_or_else(|error| panic!("{name} failed: {error}"));
    serde_json::from_str(&text)
        .unwrap_or_else(|error| panic!("{name} did not return JSON: {error} in {text}"))
}

/// Send one message through the real pipeline and return the `eml_…` id the
/// tool answered with — the id an agent holds on the next turn.
async fn send_one(state: &McpState) -> String {
    let sent = call(
        state,
        "send_email",
        json!({
            "to": ["peer@example.org"],
            "subject": "file me",
            "text": "sent through the real pipeline"
        }),
    )
    .await;
    assert_eq!(sent["status"], "queued", "{sent}");
    let email_id = sent["id"].as_str().expect("eml id").to_string();
    assert!(email_id.starts_with("eml_"), "{sent}");
    email_id
}

/// Store one sealed inbound message for `account_id` (a bare row, no lifecycle
/// row needed: the derived `msg_…` id resolves straight to it).
fn seed_inbound(state: &McpState, account_id: i64, subject: &str) -> i64 {
    let reserved = state.store.reserve_message_id().expect("reserve id");
    let aad = format!("account:{account_id}:message:{reserved}");
    let content_key = pigeon_crypto::generate_content_key();
    let document = format!("Subject: {subject}\r\n\r\nbody {subject}\r\n");
    let sealed = pigeon_crypto::seal_content(&content_key, document.as_bytes(), aad.as_bytes())
        .expect("seal body");
    state
        .store
        .insert_message(
            NewMessage {
                account_id,
                direction: Direction::In,
                from_addr: EmailAddress::parse("friend@example.org").expect("sender"),
                to_addrs: vec![EmailAddress::parse("admin@pigeon.local").expect("recipient")],
                subject: subject.to_string(),
                sealed_body: sealed,
                idempotency_key: None,
                delivered_for: None,
            },
            reserved,
        )
        .expect("insert message")
}

/// Gitea #54 S9 acceptance: the send → move → mark read flow works with the id
/// `send_email` returns. Before R2 both tools parsed that id as a derived row
/// id, so the lifecycle `eml_…` form named a nonexistent row and the agent had
/// no way to file the mail it had just sent.
#[tokio::test]
async fn an_agent_moves_and_marks_the_id_send_email_returned() {
    let (_dir, state, _store, _api_db) = state();
    let email_id = send_one(&state).await;

    // Baseline: outbound mail is filed in `sent` and starts unread.
    let before = call(&state, "get_message", json!({ "id": email_id })).await;
    assert_eq!(before["folder"], "sent", "{before}");
    assert_eq!(before["read"], false, "{before}");

    // Move it with the id the send answered with.
    let moved = call(
        &state,
        "move_message",
        json!({ "message_id": email_id, "folder": "trash" }),
    )
    .await;
    assert_eq!(moved["folder"], "trash", "{moved}");
    let read_back = call(&state, "get_message", json!({ "id": email_id })).await;
    assert_eq!(
        read_back["folder"], "trash",
        "the move must land on the message the eml_ id names: {read_back}"
    );

    // Mark it read with the same id, then unread again.
    let marked = call(
        &state,
        "mark_read",
        json!({ "message_id": email_id, "read": true }),
    )
    .await;
    assert_eq!(marked["read"], true, "{marked}");
    assert_eq!(marked["folder"], "trash", "{marked}");
    let read_back = call(&state, "get_message", json!({ "id": email_id })).await;
    assert_eq!(read_back["read"], true, "{read_back}");

    let unread = call(
        &state,
        "mark_read",
        json!({ "message_id": email_id, "read": false }),
    )
    .await;
    assert_eq!(unread["read"], false, "{unread}");
    let read_back = call(&state, "get_message", json!({ "id": email_id })).await;
    assert_eq!(read_back["read"], false, "{read_back}");
}

/// The mailbox `msg_…` form keeps working: R2 widens the accepted ids, it does
/// not replace the one `list_messages` hands out.
#[tokio::test]
async fn the_derived_msg_id_still_moves_and_marks_a_message() {
    let (_dir, state, _store, _api_db) = state();
    let email_id = send_one(&state).await;
    let view = call(&state, "get_message", json!({ "id": email_id })).await;
    let msg_id = view["id"].as_str().expect("msg_ id").to_string();
    assert!(msg_id.starts_with("msg_"), "{view}");

    let moved = call(
        &state,
        "move_message",
        json!({ "message_id": msg_id, "folder": "spam" }),
    )
    .await;
    assert_eq!(moved["folder"], "spam", "{moved}");
    let marked = call(
        &state,
        "mark_read",
        json!({ "message_id": msg_id, "read": true }),
    )
    .await;
    assert_eq!(marked["read"], true, "{marked}");
    let read_back = call(&state, "get_message", json!({ "id": msg_id })).await;
    assert_eq!(read_back["folder"], "spam", "{read_back}");
    assert_eq!(read_back["read"], true, "{read_back}");
}

/// Ownership is the seam that must not move: widening the accepted id shapes
/// must never let one account file another account's mail. Both id forms are
/// covered — a derived `msg_…` row id, and a lifecycle `eml_…` id that belongs
/// to a different account.
#[tokio::test]
async fn a_move_or_mark_never_crosses_accounts() {
    let (_dir, state, store, api_db) = state();
    let other = EmailAddress::parse("member@example.org").expect("address");
    let other_id = store.create_account(&other).expect("second account");
    assert_ne!(other_id, 1, "the second account is not the actor");

    // A bare row on another account, addressable by its derived msg_ id.
    let row = seed_inbound(&state, other_id, "not yours");
    let msg_id = pigeon_mcp::aux::message_public_id(row);
    let move_error = tools::dispatch(
        "move_message",
        &json!({ "message_id": msg_id, "folder": "trash" }),
        &state,
    )
    .await
    .expect_err("another account's message must never move");
    assert!(
        move_error.contains("another account"),
        "the refusal must name the ownership rule: {move_error}"
    );
    let mark_error = tools::dispatch(
        "mark_read",
        &json!({ "message_id": msg_id, "read": true }),
        &state,
    )
    .await
    .expect_err("another account's message must never be marked");
    assert!(
        mark_error.contains("another account"),
        "the refusal must name the ownership rule: {mark_error}"
    );

    // A lifecycle row on another account, addressable by its eml_ id. The
    // lifecycle lookup is scoped to the actor, so this id must not resolve at
    // all — and the ownership check still stands behind it.
    let lifecycle_id = pigeon_api::ids::gen(pigeon_api::ids::EML);
    api_db
        .insert_email(&pigeon_api::db::NewEmail {
            account_id: other_id,
            message_id: row,
            public_id: lifecycle_id.clone(),
            status: "received".to_string(),
            to_addrs: vec!["member@example.org".to_string()],
            cc_addrs: Vec::new(),
            header_to_addrs: None,
            header_cc_addrs: None,
            tags: Vec::new(),
            sandbox: false,
            e2e: "tls_only".to_string(),
            // No wrapped content key: this row exists only to be named by an
            // id, and nothing here may ever be decrypted through the actor.
            wrapped_key: Vec::new(),
        })
        .expect("lifecycle row");
    for tool in ["move_message", "mark_read"] {
        let args = if tool == "move_message" {
            json!({ "message_id": lifecycle_id, "folder": "trash" })
        } else {
            json!({ "message_id": lifecycle_id, "read": true })
        };
        tools::dispatch(tool, &args, &state)
            .await
            .err()
            .unwrap_or_else(|| panic!("{tool} must refuse another account's eml_ id"));
    }

    // Nothing moved, nothing was marked.
    let stored = store.get_message(row).expect("the row is still there");
    assert_eq!(stored.account_id, other_id);
    assert_eq!(stored.folder.as_str(), "inbox");
    assert!(stored.read_at.is_none(), "{stored:?}");
}
