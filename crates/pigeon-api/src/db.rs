//! Auxiliary SQL layer for the API surface the `store` crate does not expose
//! yet.
//!
//! # Why this module exists
//!
//! `store` owns the `Storage` trait (ADR 0002) and this PR's edit surface does
//! not include it. It covers what the send pipeline needs — accounts, API-key
//! creation/lookup, message insert, queue claims, events, templates by name —
//! but not the read/admin surface the REST contract exposes: listing and
//! patching API keys, cancelling a queue row, paginating emails and inbound
//! messages, attachments, domains, webhooks and suppressions.
//!
//! Rather than fake that state in memory (an API key that disappears on restart
//! is a production incident, not a v0.1 shortcut), [`ApiDb`] opens a **second
//! connection to the same SQLite file** and owns exactly those statements. It
//! reads the tables `store` migrated (`messages`, `queue`, `events`, `api_keys`,
//! `templates`, `attachments`) and adds its own `api_*` tables for state that
//! has no home in the current schema.
//!
//! **Follow-up (tracked in `docs/ROADMAP.md`):** every method here belongs on the
//! `Storage` trait; folding them in removes this module and restores the single
//! persistence seam for the whole server. Message bodies still never appear as
//! plaintext in this layer: reads return the sealed blob, and only the crypto
//! crate opens it.
//!
//! Concurrency: one connection behind a `Mutex`, WAL, and a busy timeout match
//! the store's own profile, so the two connections never deadlock on each other.

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use pigeon_core::{ApiKeyScope, EmailAddress};
use pigeon_crypto::MasterKey;
use rusqlite::types::Value;
use rusqlite::{params, params_from_iter, Connection, OptionalExtension, Row, TransactionBehavior};
use store::{AliasAssignmentRow, CatchallAssignmentRow, SenderAliasRow};

use crate::models::{ApiKeyPatch, TemplatePatch};
use crate::time::iso_from_sqlite;

/// Tables and indexes this layer owns. Idempotent, applied on every open.
///
/// The `api_` prefix distinguishes these from the schema `store` migrates and
/// keeps the two migration lists independent: neither crate has to know the
/// other's order.
const API_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS api_messages (
    message_id  INTEGER PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
    account_id  INTEGER NOT NULL,
    public_id   TEXT NOT NULL UNIQUE,
    status      TEXT NOT NULL,
    to_addrs    TEXT NOT NULL DEFAULT '[]',
    cc_addrs    TEXT NOT NULL DEFAULT '[]',
    -- RFC 5322 `To:`/`Cc:` header recipients captured at inbound ingest
    -- (normalized, `EmailAddress::parse`-validated). NULL on rows that predate
    -- capture and on outbound rows (whose `to_addrs`/`cc_addrs` already carry
    -- the header values the sender submitted). Never populated from the
    -- envelope: Bcc recipients cannot leak through these columns.
    header_to_addrs TEXT NULL,
    header_cc_addrs TEXT NULL,
    tags        TEXT NOT NULL DEFAULT '[]',
    sandbox     INTEGER NOT NULL DEFAULT 0,
    e2e         TEXT NOT NULL DEFAULT 'tls_only',
    wrapped_key BLOB NULL
);
CREATE INDEX IF NOT EXISTS idx_api_messages_account
    ON api_messages (account_id, message_id DESC);

CREATE TABLE IF NOT EXISTS api_key_meta (
    key_id       INTEGER PRIMARY KEY REFERENCES api_keys(id) ON DELETE CASCADE,
    public_id    TEXT NOT NULL UNIQUE,
    sandbox      INTEGER NOT NULL DEFAULT 0,
    last_used_at TEXT NULL
);

CREATE TABLE IF NOT EXISTS api_domains (
    public_id      TEXT PRIMARY KEY,
    account_id     INTEGER NOT NULL,
    name           TEXT NOT NULL,
    verified       INTEGER NOT NULL DEFAULT 0,
    checked_at     TEXT NULL,
    dkim_selector  TEXT NOT NULL,
    -- Retained for schema compatibility with files created before the DKIM
    -- reconciliation; both are written empty and never read. The signing
    -- identity (selector, sealed private key, published TXT record) lives in
    -- `dkim_keys`, which is domain-scoped so every account serving the domain
    -- shares one identity.
    dkim_public_key TEXT NOT NULL,
    dkim_private_key TEXT NOT NULL,
    created_at     TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE (account_id, name)
);

CREATE TABLE IF NOT EXISTS api_webhooks (
    public_id  TEXT PRIMARY KEY,
    account_id INTEGER NOT NULL,
    url        TEXT NOT NULL,
    -- Retired: the signing secret used to live here in the clear. Rows written
    -- today store '' (the column is NOT NULL on files created by earlier builds)
    -- and only `webhook_secret`'s legacy fallback ever reads it.
    secret     TEXT NOT NULL,
    -- The signing secret, sealed under `aad::webhook(public_id)` with the same
    -- envelope the DKIM private keys use. NULL only on rows that predate it.
    secret_sealed BLOB NULL,
    events     TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_api_webhooks_account ON api_webhooks (account_id);

CREATE TABLE IF NOT EXISTS api_suppressions (
    id           INTEGER PRIMARY KEY,
    account_id   INTEGER NOT NULL,
    address      TEXT NOT NULL,
    address_norm TEXT NOT NULL,
    reason       TEXT NOT NULL,
    source       TEXT NULL,
    created_at   TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE (account_id, address_norm)
);
"#;

/// One outbound email, joined with its lifecycle and queue state.
#[derive(Debug, Clone)]
pub struct EmailRow {
    pub message_id: i64,
    pub public_id: String,
    pub status: String,
    pub from_addr: String,
    pub to_addrs: Vec<String>,
    pub cc_addrs: Vec<String>,
    pub subject: String,
    pub tags: Vec<String>,
    pub sandbox: bool,
    pub e2e: String,
    pub wrapped_key: Option<Vec<u8>>,
    pub created_at: String,
    pub queue_status: Option<String>,
    pub queue_attempts: i64,
    pub queue_run_after: Option<i64>,
    pub last_event: Option<String>,
}

/// Columns [`ApiDb::email_page`] and [`ApiDb::email_by_public_id`] select, in the
/// order [`ApiDb::map_email`] reads them. Kept in one place so the two queries
/// cannot drift apart.
const EMAIL_SELECT: &str = "\
SELECT m.id, a.public_id, a.status, m.from_addr, a.to_addrs, a.cc_addrs, m.subject, \
       a.tags, a.sandbox, a.e2e, a.wrapped_key, m.created_at, \
       q.status, COALESCE(q.attempts, 0), q.run_after, \
       (SELECT MAX(e.created_at) FROM events e WHERE e.message_id = m.id) \
  FROM messages m \
  JOIN api_messages a ON a.message_id = m.id \
  LEFT JOIN queue q ON q.message_id = m.id";

/// A stored message, sealed body included, resolved for one account.
#[derive(Debug, Clone)]
pub struct StoredMessage {
    pub message_id: i64,
    pub public_id: String,
    pub direction: String,
    pub from_addr: String,
    pub to_addrs: Vec<String>,
    pub subject: String,
    pub sealed_body: Vec<u8>,
    pub created_at: String,
    pub wrapped_key: Option<Vec<u8>>,
    /// Address this copy was delivered for, when it is not the account's own (a
    /// sender alias or a catch-all local part). `None` on ordinary mail.
    pub delivered_for: Option<String>,
    /// The message's RFC 3282 `Content-Language`, normalized at ingest. `None`
    /// when the sender declared none.
    pub lang: Option<String>,
    /// Read marker (the reader's mark-read toggle needs the current state).
    pub read: bool,
    /// RFC 5322 `To:` header recipients captured at ingest, normalized.
    /// `None` on rows that predate capture and on outbound rows.
    pub header_to_addrs: Option<Vec<String>>,
    /// RFC 5322 `Cc:` header recipients captured at ingest, normalized.
    /// `None` on rows that predate capture and on outbound rows.
    pub header_cc_addrs: Option<Vec<String>>,
}

/// One attachment row.
#[derive(Debug, Clone)]
pub struct AttachmentRow {
    pub attachment_id: i64,
    pub public_id: String,
    pub filename: String,
    pub size: i64,
    /// 0-based position of the part in its message (the AAD binds it).
    pub ordinal: i64,
    /// The part's media type (Gitea #150 S5). The sealed blob holds bytes, not
    /// headers, so this is the only record of what the part is.
    pub content_type: String,
    pub sealed_content: Vec<u8>,
}

/// A message's attachment scan bookkeeping (`0023`, Gitea #150).
///
/// Read as one value because the two halves answer one question: "has a scan
/// already run over this document, and did it drop anything?" A lazy extraction
/// must not re-parse a scanned message, and a reader must be able to say the
/// message arrived incomplete.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttachmentScan {
    /// Whether an attachment scan ran to completion. A message with zero
    /// attachments is scanned too: this is a completed-scan marker, not a "has
    /// attachments" flag.
    pub extracted: bool,
    /// Parts the size policy dropped (Gitea #150 R3).
    pub skipped_parts: i64,
}

/// The content type a part gets when the writer has nothing better to say.
///
/// It matches the default of `0023`'s `attachments.content_type` and the type
/// the outbound MIME renderer uses for every part, so a row written without a
/// declared type still describes itself truthfully.
pub const DEFAULT_ATTACHMENT_CONTENT_TYPE: &str = "application/octet-stream";

/// One attachment row a lazy extraction writes (`0023`, Gitea #150).
///
/// Borrowed on purpose: the scan already holds the decoded bytes and the sealed
/// envelope of every part, and cloning them into owned fields would double the
/// peak memory of a message whose parts may be 35 MiB decoded in total.
#[derive(Debug, Clone, Copy)]
pub struct NewAttachmentRow<'a> {
    /// Position in the message's attachment sequence (never renumbered).
    pub ordinal: i64,
    pub filename: &'a str,
    /// Decoded byte length, which is what a reader lists.
    pub size: i64,
    /// The part's media type, stored because the sealed blob cannot carry it.
    pub content_type: &'a str,
    /// The part body sealed under `aad::attachment` for this row.
    pub sealed_content: &'a [u8],
}

/// One template row.
#[derive(Debug, Clone)]
pub struct TemplateRow {
    pub template_id: i64,
    pub public_id: String,
    pub name: String,
    /// Short human description; empty when the template was stored without one.
    pub description: String,
    pub subject: String,
    pub html: String,
    pub text: String,
    pub updated_at: String,
}

/// One managed domain row.
#[derive(Debug, Clone)]
pub struct DomainRow {
    pub public_id: String,
    pub name: String,
    pub verified: bool,
    pub checked_at: Option<String>,
    pub dkim_selector: String,
}

/// One webhook row.
///
/// `secret` carries the **plaintext** signing secret and is therefore populated
/// only by [`ApiDb::create_webhook`] — the one response that may show it. Every
/// read path leaves it `None`; the delivery engine asks [`ApiDb::webhook_secret`]
/// for the sealed blob instead, so no listing ever holds a usable signing key.
#[derive(Debug, Clone)]
pub struct WebhookRow {
    pub public_id: String,
    pub url: String,
    pub events: Vec<String>,
    pub secret: Option<String>,
    pub created_at: String,
}

/// Everything one webhook delivery needs to know about a message.
///
/// One row: the lifecycle half (`api_messages`) supplies the account and the
/// `eml_`/`msg_` public id, the message half supplies the envelope and subject.
/// `sandbox` is carried so the delivery engine can drop sandbox sends without a
/// second query (`docs/API.md`: sandbox sends never emit delivery webhooks).
#[derive(Debug, Clone)]
pub struct WebhookTarget {
    /// Owning account, or `None` when the message has no lifecycle row.
    pub account_id: Option<i64>,
    /// Sandbox send: accepted and stored, never delivered, never webhooked.
    pub sandbox: bool,
    /// `eml_…` for an outbound send, `msg_…` for a stored copy.
    pub public_id: Option<String>,
    /// `out` or `in`.
    pub direction: String,
    pub from_addr: String,
    pub to_addrs: Vec<String>,
    pub subject: String,
}

/// One suppression row.
#[derive(Debug, Clone)]
pub struct SuppressionRow {
    pub address: String,
    pub reason: String,
    pub source: Option<String>,
    pub created_at: String,
}

/// One API key, metadata only — the hash never leaves `store`.
#[derive(Debug, Clone)]
pub struct KeyRow {
    pub key_id: i64,
    pub public_id: String,
    pub name: String,
    pub scopes: Vec<ApiKeyScope>,
    pub revoked: bool,
    pub sandbox: bool,
    pub last_used_at: Option<String>,
    pub created_at: String,
}

/// The values written when an email is accepted.
#[derive(Debug, Clone)]
pub struct NewEmail {
    pub account_id: i64,
    pub message_id: i64,
    pub public_id: String,
    pub status: String,
    /// `To:` recipients only. The envelope in `messages.to_addrs` also carries
    /// cc and bcc, which must never be echoed back to a client.
    pub to_addrs: Vec<String>,
    pub cc_addrs: Vec<String>,
    /// RFC 5322 `To:` header recipients captured at inbound ingest
    /// (normalized). `None` on outbound rows and rows that predate capture.
    pub header_to_addrs: Option<Vec<String>>,
    /// RFC 5322 `Cc:` header recipients captured at inbound ingest
    /// (normalized). `None` on outbound rows and rows that predate capture.
    pub header_cc_addrs: Option<Vec<String>>,
    pub tags: Vec<String>,
    pub sandbox: bool,
    pub e2e: String,
    pub wrapped_key: Vec<u8>,
}

/// Outcome of [`ApiDb::insert_email_within_quota`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendReservation {
    /// The lifecycle row was inserted: this send is inside the daily quota.
    Reserved,
    /// The quota is already spent. Carries the count the decision was made on, so
    /// the caller can report the same `used`/`limit` pair the pre-check would.
    QuotaExceeded { used: i64 },
}

/// The daily-quota count, run by **both** quota paths ([`ApiDb::daily_outbound_count`]
/// and [`ApiDb::insert_email_within_quota`]).
///
/// One statement, one `used` semantics: *outbound messages created today (UTC)
/// that own a lifecycle row*. The pre-check and the reservation therefore cannot
/// report different numbers for the same account (Gitea #34). Public so the
/// EXPLAIN test in `tests/api_test.rs` runs the **same** statement the hot path
/// runs instead of a copy that can drift (Gitea #15).
pub const QUOTA_COUNT_SQL: &str = "\
SELECT COUNT(*) FROM messages m JOIN api_messages a ON a.message_id = m.id \
  WHERE m.account_id = ?1 AND m.direction = 'out' \
    AND m.created_at >= datetime('now', 'start of day')";

/// Largest `IN (…)` list this layer builds in one statement.
///
/// SQLite's default `SQLITE_MAX_VARIABLE_NUMBER` is 999 on older builds (32766 on
/// new ones), so a batched listing chunks its ids well below either bound instead
/// of failing on a large page.
const MAX_IN_PARAMS: usize = 900;

/// `items` split into statement-sized chunks.
fn chunks<T>(items: &[T]) -> impl Iterator<Item = &[T]> {
    items.chunks(MAX_IN_PARAMS)
}

/// `?, ?, ?` for an `IN (…)` list of `count` parameters.
fn placeholders(count: usize) -> String {
    vec!["?"; count].join(", ")
}

/// Auxiliary SQL against the shared Pigeon database.
pub struct ApiDb {
    conn: Mutex<Connection>,
    /// Statements executed through this connection, for the N+1 regression
    /// tests (Gitea #14): a listing must issue a constant number of queries, not
    /// one per row. Counting here rather than in a test hook keeps the number
    /// honest — it is incremented by the same lock every statement takes.
    queries: AtomicU64,
}

impl ApiDb {
    /// Open a second connection to the same file `store` uses and make sure the
    /// `api_*` tables exist.
    pub fn open(path: impl AsRef<Path>) -> store::Result<Self> {
        let conn = Connection::open(path)?;
        conn.busy_timeout(Duration::from_secs(5))?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.execute_batch(API_SCHEMA)?;
        // `api_webhooks.secret_sealed` arrived after the table shipped (v0.1.2), and
        // this layer has no versioned migration mechanism — `API_SCHEMA` is
        // `CREATE TABLE IF NOT EXISTS` only, so it cannot add a column to a file
        // that already has the table. The guarded ALTER is what upgrades such a
        // file; on a fresh file the CREATE above already declared the column and
        // this is a no-op. A failure here is loud (every open path), which is the
        // right trade: the alternative is a delivery engine with no secret column.
        if !column_exists(&conn, "api_webhooks", "secret_sealed")? {
            conn.execute_batch("ALTER TABLE api_webhooks ADD COLUMN secret_sealed BLOB NULL")?;
        }
        // Same guarded-ALTER pattern for the header-recipient capture (reply-all):
        // `API_SCHEMA`'s CREATE only helps fresh files.
        if !column_exists(&conn, "api_messages", "header_to_addrs")? {
            conn.execute_batch("ALTER TABLE api_messages ADD COLUMN header_to_addrs TEXT NULL")?;
        }
        if !column_exists(&conn, "api_messages", "header_cc_addrs")? {
            conn.execute_batch("ALTER TABLE api_messages ADD COLUMN header_cc_addrs TEXT NULL")?;
        }
        Ok(Self {
            conn: Mutex::new(conn),
            queries: AtomicU64::new(0),
        })
    }

    /// Statements this connection has executed since it was opened.
    ///
    /// A listing handler reads it before and after its work: the difference is
    /// the query count of that request (the N+1 regression guard of Gitea #14).
    pub fn query_count(&self) -> u64 {
        self.queries.load(Ordering::Relaxed)
    }

    /// Lock the connection, recovering from a poisoned mutex: every statement is
    /// its own transaction, so the connection is still usable.
    fn lock(&self) -> MutexGuard<'_, Connection> {
        self.queries.fetch_add(1, Ordering::Relaxed);
        self.conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// `SELECT 1` — the readiness probe's storage check.
    pub fn ping(&self) -> store::Result<()> {
        let conn = self.lock();
        conn.query_row("SELECT 1", [], |row| row.get::<_, i64>(0))?;
        Ok(())
    }

    /// Resolve an account by its normalized email address.
    pub fn account_id_by_email(&self, email_norm: &str) -> store::Result<Option<i64>> {
        let conn = self.lock();
        Ok(conn
            .query_row(
                "SELECT id FROM accounts WHERE email_norm = ?1",
                [email_norm],
                |row| row.get(0),
            )
            .optional()?)
    }

    // ---------------------------------------------------------------- emails

    /// Record the lifecycle side of a freshly inserted message.
    pub fn insert_email(&self, email: &NewEmail) -> store::Result<()> {
        let inserted = self.insert_email_if_absent(email)?;
        if !inserted {
            // A fresh message id can never already own a lifecycle row: reaching
            // this branch means two different messages were handed the same id,
            // which the `store` seam rules out by construction. Report it instead
            // of silently keeping the older row.
            return Err(store::StoreError::Conflict);
        }
        Ok(())
    }

    /// Record the lifecycle side of a message **if it has none yet**; returns
    /// whether the row was inserted.
    ///
    /// The replay-tolerant sibling of [`ApiDb::insert_email`], for a caller that
    /// can legitimately re-run the write: local delivery stores one copy per
    /// `(account, delivered_for)` group under a deterministic idempotency key, so
    /// a retried delivery replays a group that may already have its lifecycle row
    /// (`crates/pigeon-smtp/src/local.rs`). `false` means "this message already has
    /// a lifecycle row", which is a completed group, never an error.
    ///
    /// The conflict target is the primary key, i.e. the message id: that is the
    /// identity of a lifecycle row. A duplicate `public_id` for a *different*
    /// message is still an error, because it would make two emails share one API
    /// id.
    pub fn insert_email_if_absent(&self, email: &NewEmail) -> store::Result<bool> {
        let conn = self.lock();
        let inserted = conn.execute(
            "INSERT INTO api_messages
                (message_id, account_id, public_id, status, to_addrs, cc_addrs,
                 header_to_addrs, header_cc_addrs, tags, sandbox, e2e, wrapped_key)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
             ON CONFLICT (message_id) DO NOTHING",
            params![
                email.message_id,
                email.account_id,
                email.public_id,
                email.status,
                encode_list(&email.to_addrs),
                encode_list(&email.cc_addrs),
                email.header_to_addrs.as_ref().map(|v| encode_list(v)),
                email.header_cc_addrs.as_ref().map(|v| encode_list(v)),
                encode_list(&email.tags),
                i64::from(email.sandbox),
                email.e2e,
                email.wrapped_key
            ],
        )?;
        Ok(inserted > 0)
    }

    /// Page outbound emails, newest first, optionally filtered by lifecycle
    /// status and tag. Returns `(rows, total_matching)`.
    pub fn email_page(
        &self,
        account_id: i64,
        limit: i64,
        offset: i64,
        status: Option<&str>,
        tag: Option<&str>,
    ) -> store::Result<(Vec<EmailRow>, i64)> {
        let mut filters = String::from(" WHERE m.account_id = ?1 AND m.direction = 'out'");
        let mut values = vec![Value::Integer(account_id)];
        if let Some(status) = status {
            values.push(Value::Text(status.to_string()));
            filters.push_str(&format!(" AND a.status = ?{}", values.len()));
        }
        if let Some(tag) = tag {
            values.push(Value::Text(tag.to_string()));
            filters.push_str(&format!(
                " AND EXISTS (SELECT 1 FROM json_each(a.tags) WHERE json_each.value = ?{})",
                values.len()
            ));
        }

        let conn = self.lock();
        let total: i64 = conn.query_row(
            &format!(
                "SELECT COUNT(*) FROM messages m JOIN api_messages a \
                 ON a.message_id = m.id{filters}"
            ),
            params_from_iter(values.iter()),
            |row| row.get(0),
        )?;

        values.push(Value::Integer(limit));
        let limit_index = values.len();
        values.push(Value::Integer(offset));
        let offset_index = values.len();
        let sql = format!(
            "{EMAIL_SELECT}{filters} ORDER BY m.id DESC LIMIT ?{limit_index} OFFSET ?{offset_index}"
        );
        let mut statement = conn.prepare(&sql)?;
        let rows = statement
            .query_map(params_from_iter(values.iter()), map_email)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok((rows, total))
    }

    /// Load one outbound email by its public id.
    pub fn email_by_public_id(
        &self,
        account_id: i64,
        public_id: &str,
    ) -> store::Result<Option<EmailRow>> {
        let conn = self.lock();
        Ok(conn
            .query_row(
                &format!("{EMAIL_SELECT} WHERE m.account_id = ?1 AND a.public_id = ?2"),
                params![account_id, public_id],
                map_email,
            )
            .optional()?)
    }

    /// Flip the lifecycle status of an email; `false` when no row matched.
    pub fn set_email_status(
        &self,
        account_id: i64,
        public_id: &str,
        status: &str,
    ) -> store::Result<bool> {
        let conn = self.lock();
        let updated = conn.execute(
            "UPDATE api_messages SET status = ?3 WHERE account_id = ?1 AND public_id = ?2",
            params![account_id, public_id, status],
        )?;
        Ok(updated > 0)
    }

    /// Lifecycle status and current folder of one message's row, if a
    /// lifecycle row exists (`None` when the message has none — SMTP-inbound
    /// rows without one, or the row already went with a hard delete).
    pub fn email_status_and_folder_for_message(
        &self,
        message_id: i64,
    ) -> store::Result<Option<(String, String)>> {
        let conn = self.lock();
        Ok(conn
            .query_row(
                "SELECT a.status, m.folder FROM api_messages a
                  JOIN messages m ON m.id = a.message_id
                  WHERE m.id = ?1",
                [message_id],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()?)
    }

    /// Record the lifecycle row of a send **only if** the account is still inside
    /// its daily quota, atomically.
    ///
    /// Count and insert run in one `BEGIN IMMEDIATE` transaction on this
    /// connection, so two concurrent sends cannot both read the same remaining
    /// quota and both insert. The pre-check in the handler stays as the fast-fail
    /// a client sees early; this is the reservation that decides (issue #18).
    ///
    /// What is counted is [`QUOTA_COUNT_SQL`], the **same** statement
    /// [`ApiDb::daily_outbound_count`] runs: outbound messages created today (UTC)
    /// that own a lifecycle row. Two consequences worth naming:
    ///
    /// * a send's **own** `messages` row is already committed when this runs, and
    ///   the join is what keeps it (and any concurrent send's in-flight row) out of
    ///   the count — otherwise a burst would reject sends the quota allows;
    /// * a send that was compensated (or a bare row with no lifecycle row) does
    ///   **not** count on either path, so a pre-check `402` and this `402` report
    ///   the same `used` (Gitea #34). Cancelled and failed sends keep their
    ///   lifecycle row and therefore keep counting. A draft never reaches this
    ///   table (`drafts` is its own table).
    pub fn insert_email_within_quota(
        &self,
        email: &NewEmail,
        limit: i64,
    ) -> store::Result<SendReservation> {
        let mut conn = self.lock();
        // `IMMEDIATE`, not the default `DEFERRED`: the write lock is taken before
        // the count, so no other writer can slip a lifecycle row in between the
        // count and the insert.
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let used: i64 = tx.query_row(QUOTA_COUNT_SQL, [email.account_id], |row| row.get(0))?;
        if used >= limit {
            // Dropping `tx` rolls back; nothing was written.
            return Ok(SendReservation::QuotaExceeded { used });
        }
        tx.execute(
            "INSERT INTO api_messages
                (message_id, account_id, public_id, status, to_addrs, cc_addrs,
                 header_to_addrs, header_cc_addrs, tags, sandbox, e2e, wrapped_key)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                email.message_id,
                email.account_id,
                email.public_id,
                email.status,
                encode_list(&email.to_addrs),
                encode_list(&email.cc_addrs),
                email.header_to_addrs.as_ref().map(|v| encode_list(v)),
                email.header_cc_addrs.as_ref().map(|v| encode_list(v)),
                encode_list(&email.tags),
                i64::from(email.sandbox),
                email.e2e,
                email.wrapped_key
            ],
        )?;
        tx.commit()?;
        Ok(SendReservation::Reserved)
    }

    /// Number of outbound emails this account has **accepted** today (UTC), for
    /// the daily quota.
    ///
    /// A fast-fail pre-check only: the authoritative reservation is
    /// [`ApiDb::insert_email_within_quota`], which counts and inserts atomically
    /// (issue #18). It runs the **same** statement the reservation does
    /// ([`QUOTA_COUNT_SQL`]), so both quota paths answer the same `used` for the
    /// same account and a client never sees the number go backwards between a
    /// pre-check `402` and a reservation `402` (Gitea #34).
    pub fn daily_outbound_count(&self, account_id: i64) -> store::Result<i64> {
        let conn = self.lock();
        Ok(conn.query_row(QUOTA_COUNT_SQL, [account_id], |row| row.get(0))?)
    }

    /// Public id already bound to an idempotency key, if any.
    pub fn email_id_by_idempotency(
        &self,
        account_id: i64,
        key: &str,
    ) -> store::Result<Option<String>> {
        let conn = self.lock();
        let found = conn
            .query_row(
                "SELECT a.public_id FROM messages m
                   JOIN api_messages a ON a.message_id = m.id
                  WHERE m.account_id = ?1 AND m.idempotency_key = ?2",
                params![account_id, key],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        Ok(found)
    }

    /// Public id of a message that already exists, preferring the stored id and
    /// falling back to the derived one (a replay can land between the winner's
    /// insert and its lifecycle row).
    pub fn public_id_for_message(&self, message_id: i64) -> store::Result<Option<String>> {
        let conn = self.lock();
        let stored = conn
            .query_row(
                "SELECT public_id FROM api_messages WHERE message_id = ?1",
                [message_id],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        Ok(stored.or_else(|| Some(crate::ids::derived(crate::ids::EML, message_id))))
    }

    /// Cancel: drop the queue row and mark the email cancelled.
    pub fn cancel_email(&self, account_id: i64, public_id: &str) -> store::Result<bool> {
        let conn = self.lock();
        let message_id: Option<i64> = conn
            .query_row(
                "SELECT message_id FROM api_messages WHERE account_id = ?1 AND public_id = ?2",
                params![account_id, public_id],
                |row| row.get(0),
            )
            .optional()?;
        let Some(message_id) = message_id else {
            return Ok(false);
        };
        conn.execute("DELETE FROM queue WHERE message_id = ?1", [message_id])?;
        conn.execute(
            "UPDATE api_messages SET status = 'cancelled'
              WHERE message_id = ?1",
            [message_id],
        )?;
        Ok(true)
    }

    // -------------------------------------------------------------- messages

    /// Resolve a public `msg_`/`eml_` id to the row id it points at, scoped to
    /// one account.
    ///
    /// Same resolution order as [`ApiDb::message_by_public_id`]: the id stored
    /// in `api_messages` wins, and a derived `<prefix><hex>` id is the fallback
    /// for rows the SMTP pipeline wrote without a lifecycle row. Folder and read
    /// state live in `messages` (the `store` crate's seam), so every mutation
    /// resolves the id here first and then hands the row id to `store`.
    ///
    /// The derived fallback is **account-checked** before it is returned: a
    /// derived id is `<prefix><row id>`, so without the check any account could
    /// name another account's row and mutate it. A missing row and a foreign row
    /// both resolve to `None`, which the handlers report as the same `404`.
    pub fn message_id_by_public_id(
        &self,
        account_id: i64,
        public_id: &str,
    ) -> store::Result<Option<i64>> {
        let conn = self.lock();
        let stored: Option<i64> = conn
            .query_row(
                "SELECT message_id FROM api_messages WHERE account_id = ?1 AND public_id = ?2",
                params![account_id, public_id],
                |row| row.get(0),
            )
            .optional()?;
        if stored.is_some() {
            return Ok(stored);
        }
        let Some(derived) = parse_derived(public_id, crate::ids::MSG) else {
            return Ok(None);
        };
        let owned: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM messages WHERE id = ?1 AND account_id = ?2)",
            params![derived, account_id],
            |row| row.get(0),
        )?;
        Ok(owned.then_some(derived))
    }

    /// Drop the lifecycle row of a hard-deleted message.
    ///
    /// The foreign key already cascades this delete, but the API removes the row
    /// explicitly so the operation does not depend on `PRAGMA foreign_keys`
    /// being on for whichever connection happens to run it. Returns how many
    /// rows were removed (zero when the cascade got there first).
    pub fn delete_api_message(&self, message_id: i64) -> store::Result<usize> {
        let conn = self.lock();
        Ok(conn.execute(
            "DELETE FROM api_messages WHERE message_id = ?1",
            [message_id],
        )?)
    }

    /// Load one message (either direction) by its public id, sealed body
    /// included.
    pub fn message_by_public_id(
        &self,
        account_id: i64,
        public_id: &str,
    ) -> store::Result<Option<StoredMessage>> {
        let conn = self.lock();
        let message_id: Option<i64> = conn
            .query_row(
                "SELECT message_id FROM api_messages WHERE account_id = ?1 AND public_id = ?2",
                params![account_id, public_id],
                |row| row.get(0),
            )
            .optional()?;
        let message_id = match message_id {
            Some(id) => id,
            None => match parse_derived(public_id, crate::ids::MSG) {
                Some(id) => id,
                None => return Ok(None),
            },
        };
        let message = conn
            .query_row(
                "SELECT m.id, m.direction, m.from_addr, m.to_addrs, m.subject,
                        m.sealed_body, m.created_at, a.wrapped_key, m.delivered_for, m.read_at, m.lang,
                        a.header_to_addrs, a.header_cc_addrs
                   FROM messages m
                   LEFT JOIN api_messages a ON a.message_id = m.id
                  WHERE m.id = ?1 AND m.account_id = ?2",
                params![message_id, account_id],
                map_stored_message,
            )
            .optional()?;
        Ok(message.map(|mut message| {
            message.public_id = public_id.to_string();
            message
        }))
    }

    /// Load one stored message by its internal row id (same ownership checks
    /// as [`Self::message_by_public_id`], for callers that resolved the row
    /// through another route — the `eml_` lifecycle id, for instance).
    pub fn message_by_row_id(
        &self,
        account_id: i64,
        message_id: i64,
    ) -> store::Result<Option<StoredMessage>> {
        let conn = self.lock();
        let message = conn
            .query_row(
                "SELECT m.id, m.direction, m.from_addr, m.to_addrs, m.subject, \
                        m.sealed_body, m.created_at, a.wrapped_key, m.delivered_for, m.read_at, m.lang, \
                        a.header_to_addrs, a.header_cc_addrs \
                   FROM messages m \
                   LEFT JOIN api_messages a ON a.message_id = m.id \
                  WHERE m.id = ?1 AND m.account_id = ?2",
                params![message_id, account_id],
                map_stored_message,
            )
            .optional()?;
        Ok(message.map(|mut message| {
            message.public_id = crate::ids::derived(crate::ids::MSG, message_id);
            message
        }))
    }

    // ----------------------------------------------------------- attachments

    /// Store one sealed attachment blob; returns the row id.
    ///
    /// `ordinal` is the part's position in its message and it is part of the
    /// AAD the blob was sealed under (`aad::attachment`), so it is stored with
    /// the row instead of being re-derived from the row id: inbound extraction
    /// numbers the parts as it parses them, and a part skipped by the size
    /// policy still consumes its number (Gitea #150).
    ///
    /// `content_type` is the part's own media type, stored because the sealed
    /// blob cannot carry it (Gitea #150 S5).
    pub fn insert_attachment(
        &self,
        message_id: i64,
        ordinal: i64,
        filename: &str,
        size: i64,
        content_type: &str,
        sealed_content: &[u8],
    ) -> store::Result<i64> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO attachments (message_id, ordinal, filename, size, content_type, sealed_content)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                message_id,
                ordinal,
                filename,
                size,
                content_type,
                sealed_content
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Insert an attachment row the way a pre-`0023` writer did: no ordinal, no
    /// content type.
    ///
    /// Test-only: nothing in the shipped code may write such a row, but the rows
    /// an upgraded database still holds are exactly this shape, and the lazy
    /// extraction has to behave on them (Gitea #150).
    #[cfg(test)]
    pub(crate) fn insert_legacy_attachment(
        &self,
        message_id: i64,
        filename: &str,
        size: i64,
        sealed_content: &[u8],
    ) -> store::Result<i64> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO attachments (message_id, filename, size, sealed_content)
             VALUES (?1, ?2, ?3, ?4)",
            params![message_id, filename, size, sealed_content],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Record that a message's attachment scan is complete.
    ///
    /// `messages.attachments_extracted` is a *completed scan* marker, not a
    /// "has attachments" flag (Gitea #150): a message with no parts is scanned
    /// just as much as one with five. The outbound send path knows its parts up
    /// front and writes them with the message, so it marks the row as soon as
    /// they are written; inbound rows are marked by the lazy extraction that
    /// reads their sealed document.
    pub fn mark_attachments_extracted(&self, message_id: i64) -> store::Result<usize> {
        let conn = self.lock();
        Ok(conn.execute(
            "UPDATE messages SET attachments_extracted = 1 WHERE id = ?1",
            [message_id],
        )?)
    }

    /// Record a completed inbound attachment scan and its skipped-part count.
    ///
    /// The pair a scan produces, written together so the two can never describe
    /// different scans: `attachments_extracted` says the scan ran to completion
    /// (a message with zero attachments is scanned just as much as one with
    /// five), and `skipped_parts` says how many parts the size policy dropped
    /// (Gitea #150 R3). The outbound send path knows every part up front and has
    /// no policy to apply, so it keeps using
    /// [`Self::mark_attachments_extracted`].
    pub fn record_attachment_scan(
        &self,
        message_id: i64,
        skipped_parts: i64,
    ) -> store::Result<usize> {
        let conn = self.lock();
        Ok(conn.execute(
            "UPDATE messages SET attachments_extracted = 1, skipped_parts = ?2 WHERE id = ?1",
            params![message_id, skipped_parts],
        )?)
    }

    /// The attachment scan bookkeeping of one message, or `None` when the row is
    /// gone.
    ///
    /// This is the question a lazy extraction has to ask before it parses a
    /// stored document again ("has a scan already completed, and did it drop
    /// anything?"), so it is read as one value instead of two lookups that could
    /// disagree.
    pub fn attachment_scan(&self, message_id: i64) -> store::Result<Option<AttachmentScan>> {
        let conn = self.lock();
        Ok(conn
            .query_row(
                "SELECT attachments_extracted, skipped_parts FROM messages WHERE id = ?1",
                [message_id],
                |row| {
                    Ok(AttachmentScan {
                        extracted: row.get::<_, i64>(0)? == 1,
                        skipped_parts: row.get(1)?,
                    })
                },
            )
            .optional()?)
    }

    /// Drop every attachment of a message; returns how many rows were removed.
    ///
    /// Only the rollback path of a failed send calls this (the `ON DELETE
    /// CASCADE` from `messages` would take the rows anyway): it names the step
    /// explicitly so a rollback does not depend on `PRAGMA foreign_keys` being on
    /// for whichever connection runs the delete.
    pub fn delete_attachments(&self, message_id: i64) -> store::Result<usize> {
        let conn = self.lock();
        Ok(conn.execute(
            "DELETE FROM attachments WHERE message_id = ?1",
            [message_id],
        )?)
    }

    /// Attachments of a message, metadata only (no blobs).
    ///
    /// Ordered by the **effective ordinal**: the stored value, or — for a row
    /// written before `0023` — the legacy id-derived one (count of same-message
    /// rows with a smaller id). A listing and a download therefore agree on the
    /// same position, which is what the AAD binds.
    pub fn attachments_for(&self, message_id: i64) -> store::Result<Vec<AttachmentRow>> {
        let conn = self.lock();
        let mut statement = conn.prepare(
            "SELECT a.id, a.filename, a.size, a.content_type,
                    COALESCE(a.ordinal,
                             (SELECT COUNT(*) FROM attachments b
                               WHERE b.message_id = a.message_id AND b.id < a.id))
                      AS effective_ordinal
               FROM attachments a WHERE a.message_id = ?1
              ORDER BY effective_ordinal, a.id",
        )?;
        let rows = statement
            .query_map([message_id], |row| {
                let id: i64 = row.get(0)?;
                Ok(AttachmentRow {
                    attachment_id: id,
                    public_id: crate::ids::derived(crate::ids::ATC, id),
                    filename: row.get(1)?,
                    size: row.get(2)?,
                    content_type: row.get(3)?,
                    ordinal: row.get(4)?,
                    sealed_content: Vec::new(),
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// One attachment, blob included.
    ///
    /// `ordinal` is the same effective ordinal [`Self::attachments_for`] lists,
    /// because it is the value the download path binds into the AAD.
    pub fn attachment(
        &self,
        message_id: i64,
        attachment_id: i64,
    ) -> store::Result<Option<AttachmentRow>> {
        let conn = self.lock();
        Ok(conn
            .query_row(
                "SELECT a.id, a.filename, a.size, a.content_type, a.sealed_content,
                        COALESCE(a.ordinal,
                                 (SELECT COUNT(*) FROM attachments b
                                   WHERE b.message_id = a.message_id AND b.id < a.id))
                   FROM attachments a
                  WHERE a.message_id = ?1 AND a.id = ?2",
                params![message_id, attachment_id],
                |row| {
                    let id: i64 = row.get(0)?;
                    Ok(AttachmentRow {
                        attachment_id: id,
                        public_id: crate::ids::derived(crate::ids::ATC, id),
                        filename: row.get(1)?,
                        size: row.get(2)?,
                        content_type: row.get(3)?,
                        sealed_content: row.get(4)?,
                        ordinal: row.get(5)?,
                    })
                },
            )
            .optional()?)
    }

    /// Persist one completed lazy extraction: the rows, the completion marker and
    /// the skipped count, in one transaction.
    ///
    /// Idempotent by construction (Gitea #150 S10): the rows go in with
    /// `ON CONFLICT (message_id, ordinal) DO NOTHING` against `0023`'s partial
    /// unique index, and nothing is written at all when the message is already
    /// marked scanned — the completed scan owns the rows and the count. Two
    /// readers that decrypt the same historical message at the same time
    /// therefore produce one row set: whoever commits first owns it, and the
    /// other sees `0` inserts while its own read still lists those rows.
    ///
    /// `BEGIN IMMEDIATE`, not the default deferred: the marker read and the
    /// writes decide together, and a deferred transaction that upgraded late
    /// could fail with `SQLITE_BUSY` after doing the work.
    ///
    /// Returns how many rows this call inserted.
    pub fn store_attachment_scan(
        &self,
        message_id: i64,
        parts: &[NewAttachmentRow<'_>],
        skipped_parts: i64,
    ) -> store::Result<usize> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let extracted: Option<i64> = tx
            .query_row(
                "SELECT attachments_extracted FROM messages WHERE id = ?1",
                [message_id],
                |row| row.get(0),
            )
            .optional()?;
        // Row gone (`None`) or already scanned (`Some(1)`): there is nothing to
        // record, and the marker that is already there is the truth.
        if extracted != Some(0) {
            return Ok(0);
        }
        let mut inserted = 0usize;
        {
            let mut statement = tx.prepare(
                "INSERT INTO attachments
                    (message_id, ordinal, filename, size, content_type, sealed_content)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT (message_id, ordinal) WHERE ordinal IS NOT NULL DO NOTHING",
            )?;
            for part in parts {
                inserted += statement.execute(params![
                    message_id,
                    part.ordinal,
                    part.filename,
                    part.size,
                    part.content_type,
                    part.sealed_content
                ])?;
            }
        }
        tx.execute(
            "UPDATE messages SET attachments_extracted = 1, skipped_parts = ?2 WHERE id = ?1",
            params![message_id, skipped_parts],
        )?;
        tx.commit()?;
        Ok(inserted)
    }

    // ------------------------------------------------------------- templates

    /// Insert a template; a duplicate `(account, name)` is `Conflict`.
    pub fn create_template(
        &self,
        account_id: i64,
        name: &str,
        description: &str,
        subject: &str,
        html: &str,
        text: &str,
    ) -> store::Result<i64> {
        let conn = self.lock();
        match conn.execute(
            "INSERT INTO templates (account_id, name, description, subject_tpl, html_tpl, text_tpl)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![account_id, name, description, subject, html, text],
        ) {
            Ok(_) => Ok(conn.last_insert_rowid()),
            Err(error) if is_unique_violation(&error) => Err(store::StoreError::Conflict),
            Err(error) => Err(error.into()),
        }
    }

    /// Every template of an account, newest first.
    pub fn list_templates(&self, account_id: i64) -> store::Result<Vec<TemplateRow>> {
        let conn = self.lock();
        let mut statement = conn.prepare(
            "SELECT id, name, description, subject_tpl, html_tpl, text_tpl, updated_at
               FROM templates WHERE account_id = ?1 ORDER BY id DESC",
        )?;
        let rows = statement
            .query_map([account_id], map_template)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Load one template by public id.
    pub fn template_by_public_id(
        &self,
        account_id: i64,
        public_id: &str,
    ) -> store::Result<Option<TemplateRow>> {
        let Some(template_id) = parse_derived(public_id, crate::ids::TPL) else {
            return Ok(None);
        };
        let conn = self.lock();
        Ok(conn
            .query_row(
                "SELECT id, name, description, subject_tpl, html_tpl, text_tpl, updated_at
                   FROM templates WHERE account_id = ?1 AND id = ?2",
                params![account_id, template_id],
                map_template,
            )
            .optional()?)
    }

    /// Apply a partial update; `None` when the template does not exist.
    pub fn update_template(
        &self,
        account_id: i64,
        template_id: i64,
        patch: &TemplatePatch,
    ) -> store::Result<Option<TemplateRow>> {
        let conn = self.lock();
        let existing = conn
            .query_row(
                "SELECT id, name, description, subject_tpl, html_tpl, text_tpl, updated_at
                   FROM templates WHERE account_id = ?1 AND id = ?2",
                params![account_id, template_id],
                map_template,
            )
            .optional()?;
        let Some(existing) = existing else {
            return Ok(None);
        };
        let name = patch.name.as_deref().unwrap_or(&existing.name);
        let description = patch
            .description
            .as_deref()
            .unwrap_or(&existing.description);
        let subject = patch.subject.as_deref().unwrap_or(&existing.subject);
        let html = patch.html.as_deref().unwrap_or(&existing.html);
        let text = patch.text.as_deref().unwrap_or(&existing.text);
        match conn.execute(
            "UPDATE templates
                SET name = ?3, description = ?4, subject_tpl = ?5, html_tpl = ?6,
                    text_tpl = ?7, updated_at = datetime('now')
              WHERE account_id = ?1 AND id = ?2",
            params![
                account_id,
                template_id,
                name,
                description,
                subject,
                html,
                text
            ],
        ) {
            Ok(_) => {}
            Err(error) if is_unique_violation(&error) => return Err(store::StoreError::Conflict),
            Err(error) => return Err(error.into()),
        }
        Ok(conn
            .query_row(
                "SELECT id, name, description, subject_tpl, html_tpl, text_tpl, updated_at
                   FROM templates WHERE account_id = ?1 AND id = ?2",
                params![account_id, template_id],
                map_template,
            )
            .optional()?)
    }

    /// Delete a template; `false` when it did not exist.
    pub fn delete_template(&self, account_id: i64, template_id: i64) -> store::Result<bool> {
        let conn = self.lock();
        let removed = conn.execute(
            "DELETE FROM templates WHERE account_id = ?1 AND id = ?2",
            params![account_id, template_id],
        )?;
        Ok(removed > 0)
    }

    // --------------------------------------------------------------- domains

    /// Insert a domain unless the account already has that name, then return the
    /// stored row.
    ///
    /// The DKIM keys this row used to carry are gone: only the selector is
    /// recorded here, and the key material lives in `dkim_keys` keyed by domain
    /// name (see migration `0006` in `store`). The two legacy key columns are
    /// still written — with empty strings — because files created by earlier
    /// builds declare them `NOT NULL`; nothing reads them.
    pub fn upsert_domain(
        &self,
        public_id: &str,
        account_id: i64,
        name: &str,
        selector: &str,
    ) -> store::Result<DomainRow> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO api_domains
                (public_id, account_id, name, verified, dkim_selector,
                 dkim_public_key, dkim_private_key)
             VALUES (?1, ?2, ?3, 0, ?4, '', '')
             ON CONFLICT (account_id, name) DO NOTHING",
            params![public_id, account_id, name, selector],
        )?;
        Ok(conn.query_row(
            "SELECT public_id, name, verified, checked_at, dkim_selector
               FROM api_domains WHERE account_id = ?1 AND name = ?2",
            params![account_id, name],
            map_domain,
        )?)
    }

    /// Domains of an account, oldest first.
    pub fn list_domains(&self, account_id: i64) -> store::Result<Vec<DomainRow>> {
        let conn = self.lock();
        let mut statement = conn.prepare(
            "SELECT public_id, name, verified, checked_at, dkim_selector
               FROM api_domains WHERE account_id = ?1 ORDER BY created_at, name",
        )?;
        let rows = statement
            .query_map([account_id], map_domain)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Load one domain by public id.
    pub fn domain_by_public_id(
        &self,
        account_id: i64,
        public_id: &str,
    ) -> store::Result<Option<DomainRow>> {
        let conn = self.lock();
        Ok(conn
            .query_row(
                "SELECT public_id, name, verified, checked_at, dkim_selector
                   FROM api_domains WHERE account_id = ?1 AND public_id = ?2",
                params![account_id, public_id],
                map_domain,
            )
            .optional()?)
    }

    /// Record a verification attempt. DNS checking itself is v0.2, so the
    /// verified flag is written as `false` until that lands.
    pub fn touch_domain_checked(&self, account_id: i64, public_id: &str) -> store::Result<()> {
        let conn = self.lock();
        conn.execute(
            "UPDATE api_domains SET checked_at = datetime('now')
              WHERE account_id = ?1 AND public_id = ?2",
            params![account_id, public_id],
        )?;
        Ok(())
    }

    // -------------------------------------------------------------- webhooks

    /// Insert a webhook, sealing its signing secret under the master key.
    ///
    /// The plaintext comes back in [`WebhookRow::secret`] — the only moment it
    /// exists outside the sealed blob — and the legacy `secret` column is written
    /// empty, so a database dump no longer contains a usable signing secret. The
    /// blob is bound to `aad::webhook(public_id)`: copying it onto another row
    /// fails authentication instead of handing over a working secret.
    pub fn create_webhook(
        &self,
        master_key: &MasterKey,
        account_id: i64,
        url: &str,
        events: &[String],
        secret: &str,
    ) -> store::Result<WebhookRow> {
        let public_id = crate::ids::gen(crate::ids::WHK);
        let sealed = crate::dkim::seal_blob(
            master_key,
            &crate::aad::webhook(&public_id),
            secret.as_bytes(),
        )?;
        let conn = self.lock();
        conn.execute(
            "INSERT INTO api_webhooks (public_id, account_id, url, secret, secret_sealed, events)
             VALUES (?1, ?2, ?3, '', ?4, ?5)",
            params![public_id, account_id, url, sealed, encode_list(events)],
        )?;
        let mut row = conn.query_row(
            "SELECT public_id, url, events, created_at
               FROM api_webhooks WHERE public_id = ?1",
            [&public_id],
            map_webhook,
        )?;
        row.secret = Some(secret.to_string());
        Ok(row)
    }

    /// Webhooks of an account, oldest first.
    ///
    /// Never opens a secret: [`WebhookRow::secret`] is always `None` here.
    pub fn list_webhooks(&self, account_id: i64) -> store::Result<Vec<WebhookRow>> {
        let conn = self.lock();
        let mut statement = conn.prepare(
            "SELECT public_id, url, events, created_at
               FROM api_webhooks WHERE account_id = ?1 ORDER BY created_at, public_id",
        )?;
        let rows = statement
            .query_map([account_id], map_webhook)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Load one webhook by public id.
    ///
    /// Never opens a secret: [`WebhookRow::secret`] is always `None` here.
    pub fn webhook_by_public_id(
        &self,
        account_id: i64,
        public_id: &str,
    ) -> store::Result<Option<WebhookRow>> {
        let conn = self.lock();
        Ok(conn
            .query_row(
                "SELECT public_id, url, events, created_at
                   FROM api_webhooks WHERE account_id = ?1 AND public_id = ?2",
                params![account_id, public_id],
                map_webhook,
            )
            .optional()?)
    }

    /// The signing secret of one webhook, opened for a delivery.
    ///
    /// Prefers the sealed blob, which is bound to `aad::webhook(public_id)` and
    /// needs the master key. A row written before sealing carries the legacy
    /// plaintext column instead: it is returned with a `warn` naming the `whk_` id,
    /// because a plaintext secret in a database dump is a signing key anyone who
    /// reads it can use — the operator's fix is to create a fresh webhook.
    pub fn webhook_secret(
        &self,
        master_key: &MasterKey,
        account_id: i64,
        public_id: &str,
    ) -> store::Result<Option<String>> {
        let stored = {
            let conn = self.lock();
            conn.query_row(
                "SELECT secret_sealed, secret
                   FROM api_webhooks WHERE account_id = ?1 AND public_id = ?2",
                params![account_id, public_id],
                |row| Ok((row.get::<_, Option<Vec<u8>>>(0)?, row.get::<_, String>(1)?)),
            )
            .optional()?
        };
        let Some((sealed, legacy)) = stored else {
            return Ok(None);
        };
        let Some(blob) = sealed else {
            tracing::warn!(
                webhook = %public_id,
                "webhook secret is stored in plaintext (a row written before sealing); \
                 create a new webhook to rotate it into a sealed one"
            );
            return Ok(Some(legacy));
        };
        let opened = crate::dkim::open_blob(master_key, &crate::aad::webhook(public_id), &blob)?;
        String::from_utf8(opened).map(Some).map_err(|_| {
            store::StoreError::Corrupt(format!("webhook {public_id} secret is not UTF-8"))
        })
    }

    /// The message facts one webhook delivery needs: owning account, sandbox
    /// flag and the payload fields, in **one** statement.
    ///
    /// `None` when the message row does not exist. A message without a lifecycle
    /// row comes back with `account_id: None`: there is no account to deliver to,
    /// so the engine drops it instead of guessing.
    ///
    /// The recipient list is `api_messages.to_addrs` (the `To:` header), **not**
    /// `messages.to_addrs`: the latter is the envelope and also carries cc and bcc,
    /// which must never leave the server — a webhook is a client like any other.
    pub fn webhook_target_for_message(
        &self,
        message_id: i64,
    ) -> store::Result<Option<WebhookTarget>> {
        let conn = self.lock();
        Ok(conn
            .query_row(
                "SELECT a.account_id, a.sandbox, a.public_id, m.direction, m.from_addr,
                        a.to_addrs, m.subject
                   FROM messages m
                   LEFT JOIN api_messages a ON a.message_id = m.id
                  WHERE m.id = ?1",
                [message_id],
                |row| {
                    Ok(WebhookTarget {
                        account_id: row.get::<_, Option<i64>>(0)?,
                        sandbox: row.get::<_, Option<i64>>(1)?.unwrap_or(0) != 0,
                        public_id: row.get::<_, Option<String>>(2)?,
                        direction: row.get(3)?,
                        from_addr: row.get(4)?,
                        to_addrs: row
                            .get::<_, Option<String>>(5)?
                            .map(|raw| decode_list(&raw))
                            .unwrap_or_default(),
                        subject: row.get(6)?,
                    })
                },
            )
            .optional()?)
    }

    /// Test/ops debugging aid: raw queue rows, newest first.
    pub fn queue_rows_debug(&self) -> store::Result<Vec<String>> {
        let conn = self.lock();
        let mut statement = conn.prepare(
            "SELECT id, message_id, status, run_after, claim_token
               FROM queue ORDER BY id DESC LIMIT 10",
        )?;
        let rows = statement
            .query_map([], |row| {
                Ok(format!(
                    "queue id={} message={} status={} run_after={} claim={}",
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, Option<String>>(4)?.unwrap_or_default(),
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Delete a webhook; `false` when it did not exist.
    pub fn delete_webhook(&self, account_id: i64, public_id: &str) -> store::Result<bool> {
        let conn = self.lock();
        let removed = conn.execute(
            "DELETE FROM api_webhooks WHERE account_id = ?1 AND public_id = ?2",
            params![account_id, public_id],
        )?;
        Ok(removed > 0)
    }

    // ---------------------------------------------------------- suppressions

    /// Insert suppressions, ignoring addresses already suppressed. Returns the
    /// number of new rows.
    pub fn insert_suppressions(
        &self,
        account_id: i64,
        addresses: &[EmailAddress],
        reason: &str,
        source: Option<&str>,
    ) -> store::Result<usize> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let mut inserted = 0;
        {
            let mut statement = tx.prepare(
                "INSERT INTO api_suppressions
                    (account_id, address, address_norm, reason, source)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT (account_id, address_norm) DO NOTHING",
            )?;
            for address in addresses {
                inserted += statement.execute(params![
                    account_id,
                    address.to_string(),
                    address.normalized(),
                    reason,
                    source
                ])?;
            }
        }
        tx.commit()?;
        Ok(inserted)
    }

    /// Page suppressions, oldest first.
    pub fn suppression_page(
        &self,
        account_id: i64,
        limit: i64,
        offset: i64,
    ) -> store::Result<(Vec<SuppressionRow>, i64)> {
        let conn = self.lock();
        let total: i64 = conn.query_row(
            "SELECT COUNT(*) FROM api_suppressions WHERE account_id = ?1",
            [account_id],
            |row| row.get(0),
        )?;
        let mut statement = conn.prepare(
            "SELECT address, reason, source, created_at FROM api_suppressions
              WHERE account_id = ?1 ORDER BY id LIMIT ?2 OFFSET ?3",
        )?;
        let rows = statement
            .query_map(params![account_id, limit, offset], |row| {
                Ok(SuppressionRow {
                    address: row.get(0)?,
                    reason: row.get(1)?,
                    source: row.get(2)?,
                    created_at: iso_from_sqlite(&row.get::<_, String>(3)?),
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok((rows, total))
    }

    /// Remove one suppression by its normalized address.
    pub fn delete_suppression(&self, account_id: i64, address_norm: &str) -> store::Result<bool> {
        let conn = self.lock();
        let removed = conn.execute(
            "DELETE FROM api_suppressions WHERE account_id = ?1 AND address_norm = ?2",
            params![account_id, address_norm],
        )?;
        Ok(removed > 0)
    }

    // -------------------------------------------------------- alias listings

    /// One bounded page of sender aliases, oldest first.
    ///
    /// `account_id` narrows the page to the aliases assigned to that account (the
    /// compose box's "what may I send as" query); `None` is the whole deployment
    /// (the admin listing). The page is bounded on purpose: the previous unbounded
    /// `list_aliases` loaded every alias of the instance into memory on every page
    /// load (Gitea #14).
    pub fn alias_page(
        &self,
        account_id: Option<i64>,
        limit: i64,
        offset: i64,
    ) -> store::Result<Vec<SenderAliasRow>> {
        let conn = self.lock();
        let map = |row: &Row<'_>| {
            Ok(SenderAliasRow {
                id: row.get(0)?,
                address: row.get(1)?,
                domain: row.get(2)?,
                created_by: row.get(3)?,
                created_at: row.get(4)?,
            })
        };
        let rows = match account_id {
            Some(account_id) => {
                let mut statement = conn.prepare(
                    "SELECT id, address, domain, created_by, created_at FROM sender_aliases
                      WHERE id IN (
                          SELECT alias_id FROM sender_alias_assignments WHERE account_id = ?1
                      )
                      ORDER BY id LIMIT ?2 OFFSET ?3",
                )?;
                let collected = statement
                    .query_map(params![account_id, limit, offset], map)?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                drop(statement);
                collected
            }
            None => {
                let mut statement = conn.prepare(
                    "SELECT id, address, domain, created_by, created_at FROM sender_aliases
                      ORDER BY id LIMIT ?1 OFFSET ?2",
                )?;
                let collected = statement
                    .query_map(params![limit, offset], map)?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                drop(statement);
                collected
            }
        };
        Ok(rows)
    }

    /// Every assignment of `alias_ids`, in one query per chunk of ids.
    ///
    /// The listing path used to run one query per alias and one account lookup per
    /// assignment — hundreds of statements, each serialized behind the single
    /// storage mutex (Gitea #14).
    pub fn alias_assignments_for(
        &self,
        alias_ids: &[i64],
    ) -> store::Result<Vec<AliasAssignmentRow>> {
        let conn = self.lock();
        let mut rows = Vec::new();
        for chunk in chunks(alias_ids) {
            let placeholders = placeholders(chunk.len());
            let mut statement = conn.prepare(&format!(
                "SELECT alias_id, account_id, assigned_by, created_at
                   FROM sender_alias_assignments
                  WHERE alias_id IN ({placeholders})
                  ORDER BY alias_id, account_id"
            ))?;
            let mapped = statement
                .query_map(params_from_iter(chunk.iter()), |row| {
                    Ok(AliasAssignmentRow {
                        alias_id: row.get(0)?,
                        account_id: row.get(1)?,
                        assigned_by: row.get(2)?,
                        created_at: row.get(3)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            rows.extend(mapped);
        }
        Ok(rows)
    }

    /// The addresses of `account_ids`, keyed by id, in one query per chunk.
    ///
    /// A missing id is simply absent from the map: an account deleted between the
    /// two queries must not fail the listing, exactly as the per-row lookup
    /// tolerated it before.
    pub fn accounts_by_id(
        &self,
        account_ids: &[i64],
    ) -> store::Result<std::collections::HashMap<i64, String>> {
        let conn = self.lock();
        let mut accounts = std::collections::HashMap::new();
        for chunk in chunks(account_ids) {
            let placeholders = placeholders(chunk.len());
            let mut statement = conn.prepare(&format!(
                "SELECT id, email FROM accounts WHERE id IN ({placeholders})"
            ))?;
            let mapped = statement
                .query_map(params_from_iter(chunk.iter()), |row| {
                    Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            accounts.extend(mapped);
        }
        Ok(accounts)
    }

    // ---------------------------------------------------- catch-all listings

    /// Every assignee of `domains`, in one query per chunk of domains.
    ///
    /// Same batching as [`ApiDb::alias_assignments_for`]: the catch-all listing
    /// ran one assignee query per rule (Gitea #14).
    pub fn catchall_assignments_for_domains(
        &self,
        domains: &[String],
    ) -> store::Result<Vec<CatchallAssignmentRow>> {
        let conn = self.lock();
        let mut rows = Vec::new();
        for chunk in chunks(domains) {
            let placeholders = placeholders(chunk.len());
            let mut statement = conn.prepare(&format!(
                "SELECT id, domain, account_id, assigned_by, paused, created_at
                   FROM catchall_assignments
                  WHERE domain IN ({placeholders})
                  ORDER BY id"
            ))?;
            let mapped = statement
                .query_map(params_from_iter(chunk.iter()), |row| {
                    Ok(CatchallAssignmentRow {
                        id: row.get(0)?,
                        domain: row.get(1)?,
                        account_id: row.get(2)?,
                        assigned_by: row.get(3)?,
                        paused: row.get::<_, i64>(4)? != 0,
                        created_at: row.get(5)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            rows.extend(mapped);
        }
        Ok(rows)
    }

    // ------------------------------------------------------------- API keys

    /// Resolve a key by its stored Argon2id hash (auth path).
    pub fn key_by_hash(&self, account_id: i64, hash: &str) -> store::Result<Option<KeyRow>> {
        let conn = self.lock();
        Ok(conn
            .query_row(
                "SELECT k.id, COALESCE(m.public_id, ''), k.name, k.scopes,
                        k.revoked_at, COALESCE(m.sandbox, 0), m.last_used_at, k.created_at
                   FROM api_keys k
                   LEFT JOIN api_key_meta m ON m.key_id = k.id
                  WHERE k.account_id = ?1 AND k.hash = ?2
                  ORDER BY k.id DESC",
                params![account_id, hash],
                map_key,
            )
            .optional()?)
    }

    /// Record the metadata row for a key created through `store`.
    pub fn create_key_meta(
        &self,
        key_id: i64,
        public_id: &str,
        sandbox: bool,
    ) -> store::Result<()> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO api_key_meta (key_id, public_id, sandbox) VALUES (?1, ?2, ?3)",
            params![key_id, public_id, i64::from(sandbox)],
        )?;
        Ok(())
    }

    /// Keys of an account, newest first.
    pub fn list_keys(&self, account_id: i64) -> store::Result<Vec<KeyRow>> {
        let conn = self.lock();
        let mut statement = conn.prepare(
            "SELECT k.id, COALESCE(m.public_id, ''), k.name, k.scopes,
                    k.revoked_at, COALESCE(m.sandbox, 0), m.last_used_at, k.created_at
               FROM api_keys k
               LEFT JOIN api_key_meta m ON m.key_id = k.id
              WHERE k.account_id = ?1 ORDER BY k.id DESC",
        )?;
        let rows = statement
            .query_map([account_id], map_key)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Load one key by public id.
    pub fn key_by_public_id(
        &self,
        account_id: i64,
        public_id: &str,
    ) -> store::Result<Option<KeyRow>> {
        let conn = self.lock();
        Ok(conn
            .query_row(
                "SELECT k.id, COALESCE(m.public_id, ''), k.name, k.scopes,
                        k.revoked_at, COALESCE(m.sandbox, 0), m.last_used_at, k.created_at
                   FROM api_keys k
                   LEFT JOIN api_key_meta m ON m.key_id = k.id
                  WHERE k.account_id = ?1 AND m.public_id = ?2",
                params![account_id, public_id],
                map_key,
            )
            .optional()?)
    }

    /// Apply a partial key update; `None` when the key does not exist.
    pub fn patch_key(
        &self,
        account_id: i64,
        public_id: &str,
        patch: &ApiKeyPatch,
    ) -> store::Result<Option<KeyRow>> {
        let Some(existing) = self.key_by_public_id(account_id, public_id)? else {
            return Ok(None);
        };
        {
            // Scoped so the connection guard is released before the reload at
            // the end: `std::sync::Mutex` is not reentrant.
            let conn = self.lock();
            if let Some(name) = patch.name.as_deref() {
                conn.execute(
                    "UPDATE api_keys SET name = ?3 WHERE account_id = ?1 AND id = ?2",
                    params![account_id, existing.key_id, name],
                )?;
            }
            if let Some(revoked) = patch.revoked {
                if revoked {
                    conn.execute(
                        "UPDATE api_keys SET revoked_at = datetime('now')
                          WHERE account_id = ?1 AND id = ?2 AND revoked_at IS NULL",
                        params![account_id, existing.key_id],
                    )?;
                } else {
                    conn.execute(
                        "UPDATE api_keys SET revoked_at = NULL
                          WHERE account_id = ?1 AND id = ?2",
                        params![account_id, existing.key_id],
                    )?;
                }
            }
            if let Some(sandbox) = patch.sandbox {
                conn.execute(
                    "INSERT INTO api_key_meta (key_id, public_id, sandbox)
                     VALUES (?1, ?2, ?3)
                     ON CONFLICT (key_id) DO UPDATE SET sandbox = excluded.sandbox",
                    params![existing.key_id, existing.public_id, i64::from(sandbox)],
                )?;
            }
        }
        self.key_by_public_id(account_id, public_id)
    }

    /// Delete a key; returns its row id when one was removed.
    pub fn delete_key(&self, account_id: i64, public_id: &str) -> store::Result<Option<i64>> {
        let conn = self.lock();
        let key_id: Option<i64> = conn
            .query_row(
                "SELECT k.id FROM api_keys k
                   JOIN api_key_meta m ON m.key_id = k.id
                  WHERE k.account_id = ?1 AND m.public_id = ?2",
                params![account_id, public_id],
                |row| row.get(0),
            )
            .optional()?;
        let Some(key_id) = key_id else {
            return Ok(None);
        };
        conn.execute(
            "DELETE FROM api_keys WHERE account_id = ?1 AND id = ?2",
            params![account_id, key_id],
        )?;
        Ok(Some(key_id))
    }

    /// Record the last successful authentication for a key.
    pub fn touch_key(&self, key_id: i64) -> store::Result<()> {
        let conn = self.lock();
        conn.execute(
            "UPDATE api_key_meta SET last_used_at = datetime('now') WHERE key_id = ?1",
            [key_id],
        )?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Row mappers and helpers
// ---------------------------------------------------------------------------

fn map_email(row: &Row<'_>) -> rusqlite::Result<EmailRow> {
    Ok(EmailRow {
        message_id: row.get(0)?,
        public_id: row.get(1)?,
        status: row.get(2)?,
        from_addr: row.get(3)?,
        to_addrs: decode_list(&row.get::<_, String>(4)?),
        cc_addrs: decode_list(&row.get::<_, String>(5)?),
        subject: row.get(6)?,
        tags: decode_list(&row.get::<_, String>(7)?),
        sandbox: row.get::<_, i64>(8)? != 0,
        e2e: row.get(9)?,
        wrapped_key: row.get(10)?,
        created_at: iso_from_sqlite(&row.get::<_, String>(11)?),
        queue_status: row.get(12)?,
        queue_attempts: row.get(13)?,
        queue_run_after: row.get(14)?,
        last_event: row
            .get::<_, Option<String>>(15)?
            .map(|value| iso_from_sqlite(&value)),
    })
}

fn map_stored_message(row: &Row<'_>) -> rusqlite::Result<StoredMessage> {
    let message_id: i64 = row.get(0)?;
    Ok(StoredMessage {
        message_id,
        // Overwritten by the caller that knows which id was requested.
        public_id: crate::ids::derived(crate::ids::MSG, message_id),
        direction: row.get(1)?,
        from_addr: row.get(2)?,
        to_addrs: decode_list(&row.get::<_, String>(3)?),
        subject: row.get(4)?,
        sealed_body: row.get(5)?,
        created_at: iso_from_sqlite(&row.get::<_, String>(6)?),
        wrapped_key: row.get(7)?,
        delivered_for: row.get(8)?,
        read: row.get::<_, Option<String>>(9)?.is_some(),
        lang: row.get(10)?,
        header_to_addrs: row
            .get::<_, Option<String>>(11)?
            .map(|raw| decode_list(&raw)),
        header_cc_addrs: row
            .get::<_, Option<String>>(12)?
            .map(|raw| decode_list(&raw)),
    })
}

fn map_template(row: &Row<'_>) -> rusqlite::Result<TemplateRow> {
    let template_id: i64 = row.get(0)?;
    Ok(TemplateRow {
        template_id,
        public_id: crate::ids::derived(crate::ids::TPL, template_id),
        name: row.get(1)?,
        description: row.get(2)?,
        subject: row.get(3)?,
        html: row.get(4)?,
        text: row.get(5)?,
        updated_at: iso_from_sqlite(&row.get::<_, String>(6)?),
    })
}

fn map_domain(row: &Row<'_>) -> rusqlite::Result<DomainRow> {
    Ok(DomainRow {
        public_id: row.get(0)?,
        name: row.get(1)?,
        verified: row.get::<_, i64>(2)? != 0,
        checked_at: row
            .get::<_, Option<String>>(3)?
            .map(|value| iso_from_sqlite(&value)),
        dkim_selector: row.get(4)?,
    })
}

fn map_webhook(row: &Row<'_>) -> rusqlite::Result<WebhookRow> {
    Ok(WebhookRow {
        public_id: row.get(0)?,
        url: row.get(1)?,
        events: decode_list(&row.get::<_, String>(2)?),
        // Never read here: the sealed blob needs the master key and the listings
        // must not carry a signing secret (`docs/API.md`). `create_webhook` sets
        // the plaintext on the row it returns.
        secret: None,
        created_at: iso_from_sqlite(&row.get::<_, String>(3)?),
    })
}

/// True when `table` already declares `column`.
///
/// `PRAGMA table_info` cannot take a bound parameter, and the two callers pass
/// literals from this file, so the `format!` builds a statement this module owns
/// rather than anything a client supplied.
fn column_exists(conn: &Connection, table: &str, column: &str) -> rusqlite::Result<bool> {
    let mut statement = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        if row.get::<_, String>(1)? == column {
            return Ok(true);
        }
    }
    Ok(false)
}

fn map_key(row: &Row<'_>) -> rusqlite::Result<KeyRow> {
    let scopes: String = row.get(3)?;
    Ok(KeyRow {
        key_id: row.get(0)?,
        public_id: row.get(1)?,
        name: row.get(2)?,
        scopes: scopes
            .split(',')
            .filter(|scope| !scope.is_empty())
            // An unknown stored scope is dropped rather than failing the whole
            // listing: `store` already rejects such a key at auth time.
            .filter_map(|scope| ApiKeyScope::parse(scope).ok())
            .collect(),
        revoked: row.get::<_, Option<String>>(4)?.is_some(),
        sandbox: row.get::<_, i64>(5)? != 0,
        last_used_at: row
            .get::<_, Option<String>>(6)?
            .map(|value| iso_from_sqlite(&value)),
        created_at: iso_from_sqlite(&row.get::<_, String>(7)?),
    })
}

/// Encode a list as JSON — the same discipline `store` uses for `to_addrs`:
/// no separator to get wrong, corrupt content fails to decode.
fn encode_list(items: &[String]) -> String {
    serde_json::to_string(items).unwrap_or_else(|_| "[]".to_string())
}

/// Decode a JSON list, degrading to empty and logging when the column no longer
/// holds what this crate wrote.
fn decode_list(raw: &str) -> Vec<String> {
    match serde_json::from_str::<Vec<String>>(raw) {
        Ok(items) => items,
        Err(error) => {
            tracing::warn!(%error, "api_* column is not a JSON string array; treating as empty");
            Vec::new()
        }
    }
}

/// Parse a `<prefix><8 hex>` id back into its row id.
fn parse_derived(public_id: &str, prefix: &str) -> Option<i64> {
    let suffix = public_id.strip_prefix(prefix)?;
    i64::from_str_radix(suffix, 16).ok()
}

/// True only for a *unique* violation (`SQLITE_CONSTRAINT_UNIQUE` /
/// `SQLITE_CONSTRAINT_PRIMARYKEY`). Other constraint failures — a foreign key
/// pointing at a missing account, a NOT NULL — are real bugs and must surface as
/// server errors, not be reported to the client as a duplicate name.
fn is_unique_violation(error: &rusqlite::Error) -> bool {
    const SQLITE_CONSTRAINT_PRIMARYKEY: i32 = 1555;
    const SQLITE_CONSTRAINT_UNIQUE: i32 = 2067;
    matches!(
        error,
        rusqlite::Error::SqliteFailure(e, _)
            if e.code == rusqlite::ErrorCode::ConstraintViolation
                && (e.extended_code == SQLITE_CONSTRAINT_UNIQUE
                    || e.extended_code == SQLITE_CONSTRAINT_PRIMARYKEY)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use store::{SqliteStorage, Storage};
    use tempfile::TempDir;

    fn master_key() -> MasterKey {
        MasterKey::parse(&[3u8; 32]).expect("master key")
    }

    /// Temp database with the `store` schema and accounts 1..=3, which the
    /// foreign keys on `messages`/`templates` require.
    fn fixture() -> (TempDir, ApiDb) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("api.db");
        // The base schema (`templates`, `messages`, ...) belongs to `store`; open
        // it first, exactly as `AppState::open` does.
        let store = SqliteStorage::open(&path).expect("store migrations");
        for email in ["one@example.com", "two@example.com", "three@example.com"] {
            store
                .create_account(&EmailAddress::parse(email).expect("address"))
                .expect("account");
        }
        let db = ApiDb::open(&path).expect("open api db");
        (dir, db)
    }

    #[test]
    fn opening_twice_is_idempotent() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("api.db");
        SqliteStorage::open(&path).expect("store migrations");
        let first = ApiDb::open(&path).expect("open");
        drop(first);
        let second = ApiDb::open(&path).expect("reopen");
        second.ping().expect("ping");
    }

    #[test]
    fn message_id_resolution_is_scoped_to_the_account() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("api.db");
        let store = SqliteStorage::open(&path).expect("store migrations");
        let owner = store
            .create_account(&EmailAddress::parse("owner@example.com").expect("address"))
            .expect("owner");
        let stranger = store
            .create_account(&EmailAddress::parse("stranger@example.com").expect("address"))
            .expect("stranger");
        let reserved = store.reserve_message_id().expect("reserve");
        let mut sealed = vec![0u8; pigeon_crypto::MIN_BLOB_LEN];
        sealed[0] = pigeon_crypto::ENVELOPE_VERSION;
        store
            .insert_message(
                store::NewMessage {
                    account_id: owner,
                    direction: pigeon_core::Direction::In,
                    from_addr: EmailAddress::parse("peer@example.net").expect("address"),
                    to_addrs: vec![EmailAddress::parse("owner@example.com").expect("address")],
                    subject: "hi".to_string(),
                    sealed_body: sealed,
                    idempotency_key: None,
                    delivered_for: None,
                },
                reserved,
            )
            .expect("insert");
        let db = ApiDb::open(&path).expect("open api db");

        let derived = crate::ids::derived(crate::ids::MSG, reserved);
        assert_eq!(
            db.message_id_by_public_id(owner, &derived)
                .expect("resolve"),
            Some(reserved)
        );
        assert_eq!(
            db.message_id_by_public_id(stranger, &derived)
                .expect("resolve other account"),
            None,
            "a derived id must never address another account's row"
        );
        assert_eq!(
            db.message_id_by_public_id(owner, "msg_00ffffff")
                .expect("resolve missing"),
            None
        );
        assert_eq!(
            db.message_id_by_public_id(owner, "not-an-id")
                .expect("resolve junk"),
            None
        );

        // A stored public id resolves through `api_messages`, and the lifecycle
        // row can be dropped explicitly once the message is gone.
        db.insert_email(&NewEmail {
            account_id: owner,
            message_id: reserved,
            public_id: "eml_0000beef".to_string(),
            status: "queued".to_string(),
            to_addrs: vec!["peer@example.net".to_string()],
            cc_addrs: Vec::new(),
            header_to_addrs: None,
            header_cc_addrs: None,

            tags: Vec::new(),
            sandbox: false,
            e2e: "tls_only".to_string(),
            wrapped_key: vec![1, 2, 3],
        })
        .expect("insert lifecycle row");
        assert_eq!(
            db.message_id_by_public_id(owner, "eml_0000beef")
                .expect("resolve stored"),
            Some(reserved)
        );
        assert_eq!(
            db.delete_api_message(reserved).expect("delete lifecycle"),
            1
        );
        assert_eq!(
            db.delete_api_message(reserved).expect("delete twice"),
            0,
            "deleting an already-removed lifecycle row is not an error"
        );
        assert_eq!(
            db.message_id_by_public_id(owner, "eml_0000beef")
                .expect("resolve after delete"),
            None
        );
    }

    #[test]
    fn derived_ids_round_trip() {
        for prefix in [crate::ids::TPL, crate::ids::MSG, crate::ids::ATC] {
            for id in [1_i64, 7, 4096] {
                let public = crate::ids::derived(prefix, id);
                assert_eq!(parse_derived(&public, prefix), Some(id));
            }
        }
        assert_eq!(parse_derived("tpl_not-hex", crate::ids::TPL), None);
        assert_eq!(parse_derived("msg_00000001", crate::ids::TPL), None);
    }

    #[test]
    fn json_lists_round_trip_and_degrade() {
        let items = vec!["a@b.co".to_string(), "c@d.co".to_string()];
        assert_eq!(decode_list(&encode_list(&items)), items);
        assert!(decode_list("not json").is_empty());
        assert!(decode_list("{}").is_empty());
        assert!(decode_list("[]").is_empty());
    }

    /// Insert one inbound message row directly: the attachment tests only need
    /// a parent id for the foreign key.
    fn seed_message(db: &ApiDb, account_id: i64) -> i64 {
        let conn = db.lock();
        conn.execute(
            "INSERT INTO messages (account_id, direction, from_addr, to_addrs, subject, sealed_body)
             VALUES (?1, 'in', 'peer@example.net', '[\"owner@example.com\"]', 'hi', x'00')",
            [account_id],
        )
        .expect("insert message");
        conn.last_insert_rowid()
    }

    #[test]
    fn attachments_are_read_by_their_stored_ordinal() {
        // Gitea #150 S3: the ordinal is part of the AAD the blob was sealed under,
        // so a read has to take it from the row instead of re-deriving it from the
        // insertion order. Inbound extraction numbers the parts as it parses them,
        // and a part dropped by the size policy still consumes its number.
        let (_dir, db) = fixture();
        let message_id = seed_message(&db, 1);

        // Deliberately out of order: ordinal 1 is written first, ordinal 0 second.
        db.insert_attachment(
            message_id,
            1,
            "second.bin",
            2,
            DEFAULT_ATTACHMENT_CONTENT_TYPE,
            b"sealed-two",
        )
        .expect("insert second");
        db.insert_attachment(
            message_id,
            0,
            "first.bin",
            1,
            DEFAULT_ATTACHMENT_CONTENT_TYPE,
            b"sealed-one",
        )
        .expect("insert first");

        let rows = db.attachments_for(message_id).expect("list");
        assert_eq!(
            rows.iter()
                .map(|row| (row.filename.as_str(), row.ordinal))
                .collect::<Vec<_>>(),
            vec![("first.bin", 0), ("second.bin", 1)],
            "the listing follows the stored ordinal, not the row id"
        );

        // The download path returns the same value it binds into the AAD.
        let second = db
            .attachment(message_id, rows[1].attachment_id)
            .expect("read")
            .expect("row exists");
        assert_eq!(second.filename, "second.bin");
        assert_eq!(second.ordinal, 1);
    }

    #[test]
    fn attachment_content_type_round_trips() {
        // Gitea #150 S5: the sealed blob holds bytes, not headers, so the part's
        // media type is stored with the row and both reads return it unchanged.
        let (_dir, db) = fixture();
        let message_id = seed_message(&db, 1);
        db.insert_attachment(
            message_id,
            0,
            "report.pdf",
            9,
            "application/pdf",
            b"sealed-pdf",
        )
        .expect("insert typed attachment");
        db.insert_attachment(
            message_id,
            1,
            "blob.bin",
            4,
            "application/x-custom",
            b"sealed-bin",
        )
        .expect("insert second typed attachment");

        let rows = db.attachments_for(message_id).expect("list");
        assert_eq!(
            rows.iter()
                .map(|row| (row.filename.as_str(), row.content_type.as_str()))
                .collect::<Vec<_>>(),
            vec![
                ("report.pdf", "application/pdf"),
                ("blob.bin", "application/x-custom")
            ],
            "the listing returns the stored content type of every part"
        );

        let blob = db
            .attachment(message_id, rows[1].attachment_id)
            .expect("read")
            .expect("row exists");
        assert_eq!(blob.content_type, "application/x-custom");
    }

    #[test]
    fn an_attachment_scan_records_completion_and_skipped_parts_together() {
        // Gitea #150: the marker and the skip count are one scan result, written
        // by one statement, so a reader can never see "scanned" with a stale
        // count. `skipped_parts` is a fact about *this* scan, not a counter to
        // accumulate into.
        let (_dir, db) = fixture();
        let message_id = seed_message(&db, 1);
        assert_eq!(
            db.attachment_scan(message_id).expect("read scan"),
            Some(AttachmentScan {
                extracted: false,
                skipped_parts: 0
            }),
            "a freshly received row waits for its scan"
        );

        db.record_attachment_scan(message_id, 2)
            .expect("record scan");
        assert_eq!(
            db.attachment_scan(message_id).expect("read scan"),
            Some(AttachmentScan {
                extracted: true,
                skipped_parts: 2
            }),
            "a completed scan that dropped two parts says both"
        );

        db.record_attachment_scan(message_id, 0)
            .expect("record scan again");
        assert_eq!(
            db.attachment_scan(message_id).expect("read scan"),
            Some(AttachmentScan {
                extracted: true,
                skipped_parts: 0
            }),
            "a later scan overwrites the count instead of adding to it"
        );

        assert_eq!(
            db.attachment_scan(message_id + 999).expect("read missing"),
            None,
            "an absent message has no scan to report"
        );
    }

    #[test]
    fn a_completed_scan_owns_its_rows_and_count() {
        // Gitea #150 S10: two readers can decrypt the same historical message at
        // the same time. The one that commits first records the scan; the other
        // must write nothing, so its (necessarily) identical rows never replace
        // the stored ones and the count keeps describing one scan.
        let (_dir, db) = fixture();
        let message_id = seed_message(&db, 1);
        let part = NewAttachmentRow {
            ordinal: 0,
            filename: "winner.bin",
            size: 3,
            content_type: "application/octet-stream",
            sealed_content: b"sealed-winner",
        };

        assert_eq!(
            db.store_attachment_scan(message_id, &[part], 1)
                .expect("first scan"),
            1
        );
        let loser = NewAttachmentRow {
            filename: "loser.bin",
            ..part
        };
        assert_eq!(
            db.store_attachment_scan(message_id, &[loser], 9)
                .expect("replayed scan"),
            0,
            "a completed scan is not written again"
        );
        let rows = db.attachments_for(message_id).expect("rows");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].filename, "winner.bin");
        assert_eq!(
            db.attachment_scan(message_id).expect("read scan"),
            Some(AttachmentScan {
                extracted: true,
                skipped_parts: 1
            }),
            "the stored count is the one the first scan recorded"
        );

        // The same call on a message that is gone writes nothing and is not an
        // error: the row was deleted between the read and the write.
        assert_eq!(
            db.store_attachment_scan(message_id + 999, &[part], 0)
                .expect("missing row"),
            0
        );
    }

    #[test]
    fn a_pre_0023_attachment_keeps_its_id_derived_ordinal() {
        // A row written before the ordinal column existed stores NULL. The read
        // path falls back to the derivation the old code used (count of
        // same-message rows with a smaller id), so the legacy blob keeps the AAD
        // it was sealed under and stays readable next to newer rows.
        let (_dir, db) = fixture();
        let message_id = seed_message(&db, 1);
        db.insert_attachment(
            message_id,
            0,
            "first.bin",
            1,
            DEFAULT_ATTACHMENT_CONTENT_TYPE,
            b"sealed-one",
        )
        .expect("insert first");
        db.insert_attachment(
            message_id,
            1,
            "second.bin",
            2,
            DEFAULT_ATTACHMENT_CONTENT_TYPE,
            b"sealed-two",
        )
        .expect("insert second");
        let legacy_id = {
            let conn = db.lock();
            conn.execute(
                "INSERT INTO attachments (message_id, filename, size, sealed_content)
                 VALUES (?1, 'legacy.bin', 3, x'00')",
                [message_id],
            )
            .expect("insert legacy row");
            conn.last_insert_rowid()
        };

        let rows = db.attachments_for(message_id).expect("list legacy");
        assert_eq!(
            rows.iter()
                .map(|row| (row.filename.as_str(), row.ordinal))
                .collect::<Vec<_>>(),
            vec![("first.bin", 0), ("second.bin", 1), ("legacy.bin", 2)],
            "a NULL ordinal keeps the id-derived value and stays readable"
        );
        let legacy = db
            .attachment(message_id, legacy_id)
            .expect("read legacy")
            .expect("row exists");
        assert_eq!(legacy.ordinal, 2);
        assert_eq!(
            legacy.content_type, DEFAULT_ATTACHMENT_CONTENT_TYPE,
            "a row written without a content type gets the column default"
        );
    }

    #[test]
    fn templates_conflict_on_duplicate_name() {
        let (_dir, db) = fixture();
        db.create_template(1, "welcome", "First contact", "Hi", "<p>hi</p>", "hi")
            .expect("first insert");
        let error = db
            .create_template(1, "welcome", "First contact", "Hi", "<p>hi</p>", "hi")
            .expect_err("duplicate name");
        assert!(matches!(error, store::StoreError::Conflict));
        // A different account may reuse the name.
        db.create_template(2, "welcome", "First contact", "Hi", "<p>hi</p>", "hi")
            .expect("other account");
    }

    #[test]
    fn template_update_and_delete_are_scoped_to_the_account() {
        let (_dir, db) = fixture();
        let id = db
            .create_template(1, "welcome", "First contact", "Hi", "<p>hi</p>", "hi")
            .expect("insert");
        let patch = TemplatePatch {
            subject: Some("Hello".to_string()),
            ..TemplatePatch::default()
        };
        let updated = db
            .update_template(1, id, &patch)
            .expect("update")
            .expect("exists");
        assert_eq!(updated.subject, "Hello");
        assert_eq!(updated.name, "welcome");
        assert_eq!(updated.description, "First contact");
        assert!(db
            .update_template(2, id, &patch)
            .expect("update other account")
            .is_none());
        assert!(!db.delete_template(2, id).expect("delete other"));
        assert!(db.delete_template(1, id).expect("delete"));
        assert!(!db.delete_template(1, id).expect("delete twice"));
    }

    #[test]
    fn suppressions_deduplicate_per_account() {
        let (_dir, db) = fixture();
        let addresses = vec![
            EmailAddress::parse("A@Example.com").expect("address"),
            EmailAddress::parse("a@example.com").expect("address"),
        ];
        assert_eq!(
            db.insert_suppressions(1, &addresses, "manual", None)
                .expect("insert"),
            1,
            "the same address differing only in local-part case is one row"
        );
        assert_eq!(
            db.insert_suppressions(1, &addresses, "manual", None)
                .expect("reinsert"),
            0
        );
        let (rows, total) = db.suppression_page(1, 10, 0).expect("page");
        assert_eq!(total, 1);
        assert_eq!(rows.len(), 1);
        assert!(rows[0].created_at.ends_with('Z'));
        assert!(db.delete_suppression(1, "a@example.com").expect("delete"));
        assert!(!db.delete_suppression(1, "a@example.com").expect("again"));
        assert_eq!(db.suppression_page(1, 10, 0).expect("page").1, 0);
    }

    #[test]
    fn domains_are_unique_per_account_and_keep_their_selector() {
        let (_dir, db) = fixture();
        let first = db
            .upsert_domain("dom_first", 1, "example.com", "pigeon")
            .expect("insert");
        let second = db
            .upsert_domain("dom_second", 1, "example.com", "pigeon")
            .expect("upsert is idempotent");
        assert_eq!(first.public_id, second.public_id);
        assert!(!second.verified);
        assert_eq!(second.dkim_selector, "pigeon");
        assert_eq!(db.list_domains(1).expect("list").len(), 1);
        assert!(db
            .domain_by_public_id(1, &first.public_id)
            .expect("get")
            .is_some());
        assert!(db
            .domain_by_public_id(2, &first.public_id)
            .expect("get")
            .is_none());
    }

    #[test]
    fn webhooks_round_trip_with_their_secret() {
        let (_dir, db) = fixture();
        let master = master_key();
        let events = vec!["email.sent".to_string()];
        let created = db
            .create_webhook(&master, 1, "https://example.com/hook", &events, "whsec_x")
            .expect("create");
        assert_eq!(created.secret.as_deref(), Some("whsec_x"));
        assert!(created.public_id.starts_with(crate::ids::WHK));
        let listed = db.list_webhooks(1).expect("list");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].events, events);
        assert_eq!(
            listed[0].secret, None,
            "a listing must never carry a signing secret"
        );
        assert!(db.delete_webhook(1, &created.public_id).expect("delete"));
        assert!(!db
            .delete_webhook(1, &created.public_id)
            .expect("delete again"));
    }

    /// The secret is sealed at rest: the legacy column is empty, the blob does not
    /// contain the plaintext, and only the right AAD (this webhook's id) opens it.
    #[test]
    fn a_webhook_secret_is_sealed_and_bound_to_its_id() {
        let (_dir, db) = fixture();
        let master = master_key();
        let created = db
            .create_webhook(&master, 1, "https://example.com/hook", &[], "whsec_sealed")
            .expect("create");

        let (legacy, sealed): (String, Option<Vec<u8>>) = {
            let conn = db.lock();
            conn.query_row(
                "SELECT secret, secret_sealed FROM api_webhooks WHERE public_id = ?1",
                [&created.public_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .expect("read raw row")
        };
        assert_eq!(legacy, "", "new rows never write the plaintext column");
        let sealed = sealed.expect("the secret is sealed");
        assert!(
            !sealed
                .windows(b"whsec_sealed".len())
                .any(|window| window == b"whsec_sealed"),
            "the blob must not contain the plaintext"
        );

        assert_eq!(
            db.webhook_secret(&master, 1, &created.public_id)
                .expect("open")
                .as_deref(),
            Some("whsec_sealed")
        );
        // Another account, or another master key, cannot open it.
        assert!(db
            .webhook_secret(&master, 2, &created.public_id)
            .expect("no row for account 2")
            .is_none());
        let other = MasterKey::parse(&[9u8; 32]).expect("other key");
        assert!(db.webhook_secret(&other, 1, &created.public_id).is_err());
    }

    /// A row written before sealing keeps working: the plaintext column is the
    /// fallback, and a blob copied onto another webhook's row is rejected.
    #[test]
    fn a_legacy_plaintext_secret_still_signs_and_a_transplanted_blob_does_not() {
        let (_dir, db) = fixture();
        let master = master_key();
        let created = db
            .create_webhook(&master, 1, "https://example.com/hook", &[], "whsec_legacy")
            .expect("create");
        // Rewrite the row the way a pre-sealing build wrote it.
        {
            let conn = db.lock();
            conn.execute(
                "UPDATE api_webhooks SET secret = ?2, secret_sealed = NULL WHERE public_id = ?1",
                params![created.public_id, "whsec_legacy"],
            )
            .expect("downgrade the row");
        }
        assert_eq!(
            db.webhook_secret(&master, 1, &created.public_id)
                .expect("open legacy")
                .as_deref(),
            Some("whsec_legacy")
        );

        // Sealed for webhook A, moved onto webhook B: the AAD refuses to open it.
        let other = db
            .create_webhook(&master, 1, "https://example.com/other", &[], "whsec_other")
            .expect("create other");
        {
            let conn = db.lock();
            let blob: Vec<u8> = conn
                .query_row(
                    "SELECT secret_sealed FROM api_webhooks WHERE public_id = ?1",
                    [&other.public_id],
                    |row| row.get(0),
                )
                .expect("blob");
            conn.execute(
                "UPDATE api_webhooks SET secret_sealed = ?2 WHERE public_id = ?1",
                params![created.public_id, blob],
            )
            .expect("transplant");
        }
        assert!(
            db.webhook_secret(&master, 1, &created.public_id).is_err(),
            "a blob sealed for another whk_ id must not open"
        );
    }

    /// The column the delivery engine reads is added to a file that predates it.
    #[test]
    fn opening_a_pre_sealing_database_adds_the_sealed_column() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("legacy.db");
        SqliteStorage::open(&path).expect("store migrations");
        {
            // The table exactly as v0.1.2 created it: no `secret_sealed`.
            let conn = Connection::open(&path).expect("open");
            conn.execute_batch(
                "CREATE TABLE api_webhooks (
                     public_id  TEXT PRIMARY KEY,
                     account_id INTEGER NOT NULL,
                     url        TEXT NOT NULL,
                     secret     TEXT NOT NULL,
                     events     TEXT NOT NULL,
                     created_at TEXT NOT NULL DEFAULT (datetime('now'))
                 );
                 INSERT INTO api_webhooks (public_id, account_id, url, secret, events)
                 VALUES ('whk_0000000000000001', 1, 'https://example.com/hook',
                         'whsec_plain', '[\"email.sent\"]');",
            )
            .expect("legacy schema");
        }

        let db = ApiDb::open(&path).expect("open upgrades the schema");
        assert_eq!(
            db.webhook_secret(&master_key(), 1, "whk_0000000000000001")
                .expect("legacy row reads")
                .as_deref(),
            Some("whsec_plain"),
            "the pre-sealing row keeps signing through the plaintext fallback"
        );
        // Idempotent: a second open must not fail on an existing column.
        drop(db);
        ApiDb::open(&path).expect("reopen");
    }

    // ------------------------------------------- issue #18 (the quota is atomic)

    /// An outbound message row this account already owns, waiting for its
    /// lifecycle row — exactly the state the send path is in when it reserves.
    fn pending_outbound(store: &SqliteStorage, account_id: i64) -> i64 {
        let reserved = store.reserve_message_id().expect("reserve id");
        let mut sealed = vec![0u8; pigeon_crypto::MIN_BLOB_LEN];
        sealed[0] = pigeon_crypto::ENVELOPE_VERSION;
        store
            .insert_message(
                store::NewMessage {
                    account_id,
                    direction: pigeon_core::Direction::Out,
                    from_addr: EmailAddress::parse("owner@example.com").expect("address"),
                    to_addrs: vec![EmailAddress::parse("peer@example.net").expect("address")],
                    subject: "quota".to_string(),
                    sealed_body: sealed,
                    idempotency_key: None,
                    delivered_for: None,
                },
                reserved,
            )
            .expect("insert outbound message");
        reserved
    }

    fn lifecycle(message_id: i64, account_id: i64) -> NewEmail {
        NewEmail {
            account_id,
            message_id,
            public_id: format!("eml_quota{message_id:06}"),
            status: "queued".to_string(),
            to_addrs: vec!["peer@example.net".to_string()],
            cc_addrs: Vec::new(),
            header_to_addrs: None,
            header_cc_addrs: None,

            tags: Vec::new(),
            sandbox: false,
            e2e: "tls_only".to_string(),
            wrapped_key: vec![1, 2, 3],
        }
    }

    /// The second reservation re-counts **inside its own transaction**, so it sees
    /// the row the first one committed. A count taken before the transaction (the
    /// old check-then-act shape) would still read zero.
    #[test]
    fn the_quota_reservation_recounts_inside_its_transaction() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("api.db");
        let store = SqliteStorage::open(&path).expect("store");
        let owner = store
            .create_account(&EmailAddress::parse("owner@example.com").expect("address"))
            .expect("owner");
        let first = pending_outbound(&store, owner);
        let second = pending_outbound(&store, owner);

        let db = ApiDb::open(&path).expect("api db");
        assert_eq!(
            db.insert_email_within_quota(&lifecycle(first, owner), 1)
                .expect("first reservation"),
            SendReservation::Reserved
        );
        assert_eq!(
            db.insert_email_within_quota(&lifecycle(second, owner), 1)
                .expect("second reservation"),
            SendReservation::QuotaExceeded { used: 1 },
            "the second send must see the row the first one committed"
        );
        assert_eq!(
            db.daily_outbound_count(owner).expect("count"),
            1,
            "the pre-check counts the same set the reservation does: both message \
             rows exist, only one of them was accepted"
        );
        assert_eq!(
            accepted_send_count(&db, owner),
            1,
            "the reservation counts accepted sends, not bare message rows"
        );
    }

    /// Gitea #34: the pre-check and the reservation count the same set, so the two
    /// `402` paths can never report different `used` values.
    ///
    /// The fixture holds one accepted send (message + lifecycle) and one outbound
    /// message row with **no** lifecycle row — a compensated or still in-flight
    /// send. The reservation's `JOIN` has always excluded that row; the pre-check
    /// counted it, which is what made `used` jump between the two refusals.
    #[test]
    fn the_precheck_and_the_reservation_report_the_same_used() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("api.db");
        let store = SqliteStorage::open(&path).expect("store");
        let owner = store
            .create_account(&EmailAddress::parse("owner@example.com").expect("address"))
            .expect("owner");
        let accepted = pending_outbound(&store, owner);
        let db = ApiDb::open(&path).expect("api db");
        db.insert_email(&lifecycle(accepted, owner))
            .expect("seed accepted send");
        let bare = pending_outbound(&store, owner);

        // One accepted send spends the whole (limit = 1) quota.
        let limit = 1;
        let precheck = db.daily_outbound_count(owner).expect("count");
        assert_eq!(
            precheck, 1,
            "a bare message row with no lifecycle row is not an accepted send"
        );
        assert_eq!(
            precheck,
            accepted_send_count(&db, owner),
            "the pre-check must count exactly what the reservation counts"
        );

        // Both refusal paths report the number the pre-check reported.
        assert_eq!(
            db.insert_email_within_quota(&lifecycle(bare, owner), limit)
                .expect("reservation"),
            SendReservation::QuotaExceeded { used: precheck },
            "the reservation's 402 must report the same used as the pre-check's"
        );
    }

    /// Count through the same predicate the reservation uses.
    fn accepted_send_count(db: &ApiDb, account_id: i64) -> i64 {
        let conn = db.lock();
        conn.query_row(QUOTA_COUNT_SQL, [account_id], |row| row.get(0))
            .expect("count accepted sends")
    }

    /// One slot left, two concurrent sends: exactly one is admitted (issue #18).
    ///
    /// Two real connections on one file, released together by a barrier. The
    /// count and the insert are one `IMMEDIATE` transaction, so the loser blocks on
    /// the write lock, then re-counts and finds the winner's row.
    #[test]
    fn the_quota_reservation_admits_exactly_one_concurrent_send() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("api.db");
        let store = SqliteStorage::open(&path).expect("store");
        let owner = store
            .create_account(&EmailAddress::parse("owner@example.com").expect("address"))
            .expect("owner");

        // One send was accepted earlier today, so exactly one slot is left.
        let limit = 2;
        let accepted = pending_outbound(&store, owner);
        {
            let db = ApiDb::open(&path).expect("api db");
            db.insert_email(&lifecycle(accepted, owner))
                .expect("seed accepted send");
        }

        let first = pending_outbound(&store, owner);
        let second = pending_outbound(&store, owner);
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let mut handles = Vec::new();
        for message_id in [first, second] {
            let path = path.clone();
            let barrier = std::sync::Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                // A connection of its own: the race is between two writers, not
                // between two calls on one handle.
                let db = ApiDb::open(&path).expect("api db");
                barrier.wait();
                db.insert_email_within_quota(&lifecycle(message_id, owner), limit)
                    .expect("reservation")
            }));
        }
        let outcomes: Vec<SendReservation> = handles
            .into_iter()
            .map(|handle| handle.join().expect("thread"))
            .collect();

        assert_eq!(
            outcomes
                .iter()
                .filter(|outcome| **outcome == SendReservation::Reserved)
                .count(),
            1,
            "one slot left must admit exactly one send: {outcomes:?}"
        );
        assert_eq!(
            outcomes
                .iter()
                .filter(|outcome| matches!(outcome, SendReservation::QuotaExceeded { .. }))
                .count(),
            1,
            "the other send must be refused, not admitted: {outcomes:?}"
        );
        let db = ApiDb::open(&path).expect("api db");
        assert_eq!(
            accepted_send_count(&db, owner),
            limit,
            "the account must end the burst exactly at its quota, not above it"
        );
    }
}
