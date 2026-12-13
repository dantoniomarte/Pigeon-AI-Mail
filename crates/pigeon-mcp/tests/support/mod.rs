//! Shared fixture for the MCP integration tests.
//!
//! One tempdir database with what `pigeon keygen` leaves behind: the bootstrap
//! account (id 1, the account every tool acts as), the API's auxiliary
//! connection against the same file, and the same master key the binary would
//! load. Nothing is stubbed: the tools run against real rows and real sealing.

use std::sync::Arc;

use pigeon_core::{Direction, EmailAddress};
use pigeon_crypto::MasterKey;
use pigeon_mcp::{tools, McpState};
use serde_json::Value;
use store::{NewMessage, SqliteStorage, Storage};

/// The bootstrap account every MCP tool acts as (`aux::DEFAULT_ACCOUNT_ID`).
pub const ACTOR_EMAIL: &str = "admin@pigeon.local";

/// A tempdir database plus the state the tools need.
pub struct Fixture {
    /// Keeps the database file alive for the whole test.
    _dir: tempfile::TempDir,
    pub state: McpState,
    pub store: Arc<SqliteStorage>,
    pub api_db: Arc<pigeon_api::db::ApiDb>,
}

impl Fixture {
    /// The bootstrap deployment: account 1 exists, nothing else does.
    pub fn new() -> Self {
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
            db_path: path,
        };
        Self {
            _dir: dir,
            state,
            store,
            api_db,
        }
    }

    /// Create another mailbox, the way an organization member would exist.
    pub fn account(&self, email: &str) -> i64 {
        let address = EmailAddress::parse(email).expect("account address");
        self.store.create_account(&address).expect("create account")
    }

    /// Store one inbound message exactly the way the receive path does: reserve
    /// the id, seal the document under it, wrap the content key, insert the row
    /// and its lifecycle row.
    ///
    /// No attachment rows and no scan marker: this is a message that arrived
    /// before inbound extraction existed (Gitea #150 S10).
    pub fn seed_inbound(&self, account_id: i64, document: &[u8]) -> i64 {
        let reserved = self.store.reserve_message_id().expect("reserve id");
        let aad = format!("account:{account_id}:message:{reserved}");
        let content_key = pigeon_crypto::generate_content_key();
        let sealed =
            pigeon_crypto::seal_content(&content_key, document, aad.as_bytes()).expect("seal body");
        let wrapped = self
            .state
            .master_key
            .wrap_content_key(&content_key, aad.as_bytes())
            .expect("wrap key");
        let (_, recipient) = self.store.get_account(account_id).expect("account");
        self.store
            .insert_message(
                NewMessage {
                    account_id,
                    direction: Direction::In,
                    from_addr: EmailAddress::parse("billing@example.net").expect("sender"),
                    to_addrs: vec![recipient.clone()],
                    subject: "received fixture".to_string(),
                    sealed_body: sealed,
                    idempotency_key: None,
                    delivered_for: None,
                },
                reserved,
            )
            .expect("insert message");
        self.api_db
            .insert_email(&pigeon_api::db::NewEmail {
                account_id,
                message_id: reserved,
                public_id: pigeon_mcp::aux::message_public_id(reserved),
                status: "received".to_string(),
                to_addrs: vec![recipient.to_string()],
                cc_addrs: Vec::new(),
                header_to_addrs: None,
                header_cc_addrs: None,
                tags: Vec::new(),
                sandbox: false,
                e2e: "tls_only".to_string(),
                wrapped_key: wrapped,
            })
            .expect("lifecycle row");
        reserved
    }
}

/// Call one tool and parse its JSON payload, failing with the tool's own message.
pub async fn call(state: &McpState, name: &str, args: Value) -> Value {
    let text = tools::dispatch(name, &args, state)
        .await
        .unwrap_or_else(|error| panic!("{name} failed: {error}"));
    serde_json::from_str(&text)
        .unwrap_or_else(|error| panic!("{name} did not return JSON: {error} in {text}"))
}
