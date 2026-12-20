//! Storage contract tests: every one runs against a fresh database file in its
//! own tempdir, so ordering and leakage between tests are impossible.
//!
//! The sealed-body tests are the important ones: they document that the store
//! never sees plaintext, that the AAD binding really ties a blob to its account
//! and message id, and that a blob which is not an envelope never lands in the
//! database.

use std::collections::HashSet;
use std::path::PathBuf;

use pigeon_core::types::{CatchallAction, OrgRole};
use pigeon_core::{ApiKeyScope, Direction, EmailAddress, MessageFolder};
use pigeon_crypto::{
    generate_api_key, generate_content_key, hash_api_key, open_content, seal_content,
    verify_api_key, CryptoError, MasterKey, ENVELOPE_VERSION, MIN_BLOB_LEN,
};
use rusqlite::params;
use tempfile::TempDir;

use crate::storage::{
    invitation_kdf, invitation_token_prefix, list_folder_after_sql, list_folder_sql,
    INVITATION_PREFIX_LEN, PRUNE_SMTP_REJECTIONS_SQL, QUEUE_CLAIM_SQL,
};
use crate::{
    DeadJob, FolderCursor, NewDraft, NewMessage, NewSmtpRejection, SqliteStorage, Storage,
    StoreError, MAX_PAGE_LIMIT, MAX_SMTP_REJECTION_PRUNE, MIGRATIONS,
    SMTP_REJECTION_RETENTION_DAYS,
};

/// One content key for the whole suite: the store never handles keys, so the
/// tests only need *a* key that seals and opens.
const TEST_KEY: [u8; 32] = [0x2a; 32];

struct Fixture {
    // Kept alive for the test's duration: dropping it removes the database.
    _dir: TempDir,
    path: PathBuf,
    storage: SqliteStorage,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("pigeon.db");
    let storage = SqliteStorage::open(&path).expect("open store");
    Fixture {
        _dir: dir,
        path,
        storage,
    }
}

fn addr(raw: &str) -> EmailAddress {
    EmailAddress::parse(raw).expect("test address parses")
}

fn new_account(storage: &SqliteStorage) -> i64 {
    storage
        .create_account(&addr("owner@example.com"))
        .expect("create account")
}

/// AAD the service is expected to seal with: account plus message id.
fn message_aad(account_id: i64, message_id: i64) -> String {
    format!("account:{account_id}:message:{message_id}")
}

fn sealed_body(account_id: i64, message_id: i64, plaintext: &[u8]) -> Vec<u8> {
    seal_content(
        &TEST_KEY,
        plaintext,
        message_aad(account_id, message_id).as_bytes(),
    )
    .expect("seal test body")
}

/// A received message: the shape most fixtures want, since the folder follows
/// the direction (`in` → `inbox`). Outbound fixtures use
/// [`new_outbound_message`] instead.
fn new_message(account_id: i64, reserved_id: i64, idempotency_key: Option<&str>) -> NewMessage {
    NewMessage {
        account_id,
        direction: Direction::In,
        from_addr: addr("owner@example.com"),
        to_addrs: vec![addr("peer@example.net")],
        subject: "hello".to_string(),
        sealed_body: sealed_body(account_id, reserved_id, b"Subject: hi\r\n\r\nbody"),
        idempotency_key: idempotency_key.map(str::to_string),
        delivered_for: None,
    }
}

/// A message this account sent, which the store must file in `sent`.
fn new_outbound_message(
    account_id: i64,
    reserved_id: i64,
    idempotency_key: Option<&str>,
) -> NewMessage {
    NewMessage {
        direction: Direction::Out,
        ..new_message(account_id, reserved_id, idempotency_key)
    }
}

/// Reserve an id, seal a body with it and insert: the whole write sequence a
/// service performs.
fn insert(storage: &SqliteStorage, account_id: i64, key: Option<&str>) -> i64 {
    let reserved = storage.reserve_message_id().expect("reserve id");
    storage
        .insert_message(new_message(account_id, reserved, key), reserved)
        .expect("insert message")
}

fn seed_message(storage: &SqliteStorage, account_id: i64) -> i64 {
    insert(storage, account_id, None)
}

fn count(storage: &SqliteStorage, sql: &str) -> i64 {
    let conn = storage.raw_conn();
    conn.query_row(sql, [], |row| row.get(0)).expect(sql)
}

/// The same counter over a connection the test opened itself (upgrade tests).
fn count_raw(conn: &rusqlite::Connection, sql: &str) -> i64 {
    conn.query_row(sql, [], |row| row.get(0)).expect(sql)
}

// ------------------------------------------------------------- open / migrations

#[test]
fn migrations_are_idempotent_across_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pigeon.db");

    let storage = SqliteStorage::open(&path).unwrap();
    let account_id = new_account(&storage);
    assert_eq!(
        count(&storage, "SELECT COUNT(*) FROM _migrations"),
        MIGRATIONS.len() as i64
    );
    drop(storage);

    // Re-opening runs the migration pass again; it must neither fail nor
    // duplicate rows, and existing data must survive.
    let reopened = SqliteStorage::open(&path).unwrap();
    assert_eq!(
        count(&reopened, "SELECT COUNT(*) FROM _migrations"),
        MIGRATIONS.len() as i64
    );
    let (id, email) = reopened.get_account(account_id).unwrap();
    assert_eq!(id, account_id);
    assert_eq!(email, addr("owner@example.com"));
}

#[test]
fn simultaneous_open_of_a_fresh_file_succeeds() {
    const OPENERS: usize = 6;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("fresh.db");

    // Every opener races the same cold file: the WAL switch, `_migrations`
    // creation and the migration pass itself. All of them must win or wait;
    // none may fail with "already exists" or "database is locked".
    let handles: Vec<_> = (0..OPENERS)
        .map(|opener| {
            let path = path.clone();
            std::thread::spawn(move || {
                SqliteStorage::open(&path).map(|storage| {
                    storage.create_account(&addr(&format!("racer{opener}@example.com")))
                })
            })
        })
        .collect();

    for handle in handles {
        let opened = handle.join().expect("opener thread must not panic");
        let created = opened.expect("every opener must get a usable store");
        assert!(created.expect("each opener inserts its own account") > 0);
    }

    let storage = SqliteStorage::open(&path).unwrap();
    assert_eq!(
        count(&storage, "SELECT COUNT(*) FROM _migrations"),
        MIGRATIONS.len() as i64,
        "the migration set must be recorded exactly once"
    );
    assert_eq!(
        count(&storage, "SELECT COUNT(*) FROM accounts"),
        OPENERS as i64
    );
}

#[test]
fn open_applies_the_durability_pragmas() {
    let fixture = fixture();
    let conn = fixture.storage.raw_conn();
    let journal: String = conn
        .query_row("PRAGMA journal_mode", [], |row| row.get(0))
        .unwrap();
    assert_eq!(journal.to_ascii_lowercase(), "wal");
    let foreign_keys: i64 = conn
        .query_row("PRAGMA foreign_keys", [], |row| row.get(0))
        .unwrap();
    assert_eq!(foreign_keys, 1, "FK enforcement must be on");
    // synchronous: 0=OFF, 1=NORMAL, 2=FULL.
    let synchronous: i64 = conn
        .query_row("PRAGMA synchronous", [], |row| row.get(0))
        .unwrap();
    assert_eq!(synchronous, 2, "queue durability needs synchronous=FULL");
}

#[test]
fn schema_carries_the_queue_retry_and_idempotency_columns() {
    let fixture = fixture();
    let account_id = new_account(&fixture.storage);
    let message_id = seed_message(&fixture.storage, account_id);

    let conn = fixture.storage.raw_conn();
    for (table, column) in [
        ("queue", "max_attempts"),
        ("queue", "status"),
        ("queue", "claimed_by"),
        ("messages", "idempotency_key"),
    ] {
        let exists: bool = conn
            .query_row(
                &format!(
                    "SELECT EXISTS(SELECT 1 FROM pragma_table_info('{table}') WHERE name = ?1)"
                ),
                [column],
                |row| row.get(0),
            )
            .unwrap();
        assert!(exists, "{table}.{column} must exist");
    }

    let indexes: Vec<String> = conn
        .prepare(
            "SELECT name FROM sqlite_master
              WHERE type = 'index' AND tbl_name = 'queue' AND name LIKE 'idx_%'",
        )
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert!(
        indexes.iter().any(|name| name == "idx_queue_claim"),
        "live claim index missing: {indexes:?}"
    );
    assert!(
        !indexes.iter().any(|name| name == "idx_queue_claimable"),
        "the superseded partial index must be gone: {indexes:?}"
    );

    // CHECKs must reject values the domain cannot represent.
    let bad_status = conn.execute(
        "UPDATE messages SET status = 'bogus' WHERE id = ?1",
        [message_id],
    );
    assert!(bad_status.is_err(), "messages.status CHECK must reject");
    let bad_direction = conn.execute(
        "UPDATE messages SET direction = 'sideways' WHERE id = ?1",
        [message_id],
    );
    assert!(
        bad_direction.is_err(),
        "messages.direction CHECK must reject"
    );
}

// --------------------------------------------------------------------- accounts

#[test]
fn duplicate_account_email_is_a_conflict() {
    let fixture = fixture();
    let first = new_account(&fixture.storage);
    assert!(first > 0);

    let err = fixture
        .storage
        .create_account(&addr("owner@example.com"))
        .unwrap_err();
    assert!(matches!(err, StoreError::Conflict), "got {err}");
    assert_eq!(count(&fixture.storage, "SELECT COUNT(*) FROM accounts"), 1);
}

#[test]
fn get_account_reports_missing_rows() {
    let fixture = fixture();
    let err = fixture.storage.get_account(404).unwrap_err();
    assert!(matches!(err, StoreError::NotFound), "got {err}");
}

// --------------------------------------------------------------------- api keys

#[test]
fn api_key_roundtrip_and_revoked_keys_are_skipped() {
    let fixture = fixture();
    let account_id = new_account(&fixture.storage);
    let api_key = generate_api_key();
    let prefix = "pk_roundtrip";
    let hash = hash_api_key(&api_key).unwrap();

    let key_id = fixture
        .storage
        .put_api_key(
            account_id,
            "ci",
            prefix,
            &hash,
            &[ApiKeyScope::Send, ApiKeyScope::Read],
        )
        .unwrap();
    assert!(key_id > 0);

    let candidates = fixture.storage.find_api_key_by_prefix(prefix).unwrap();
    assert_eq!(candidates.len(), 1);
    let (found_account, found_hash, scopes) = candidates.into_iter().next().unwrap();
    assert_eq!(found_account, account_id);
    assert_eq!(scopes, vec![ApiKeyScope::Send, ApiKeyScope::Read]);
    assert!(
        verify_api_key(&api_key, &found_hash),
        "stored hash must verify the issued key"
    );
    assert!(!verify_api_key("pk_wrong", &found_hash));

    assert!(fixture
        .storage
        .find_api_key_by_prefix("pk_missing")
        .unwrap()
        .is_empty());

    // v1 exposes no revoke endpoint yet; revoke through SQL and check lookup.
    fixture
        .storage
        .raw_conn()
        .execute(
            "UPDATE api_keys SET revoked_at = datetime('now') WHERE id = ?1",
            [key_id],
        )
        .unwrap();
    assert!(
        fixture
            .storage
            .find_api_key_by_prefix(prefix)
            .unwrap()
            .is_empty(),
        "revoked keys must not authenticate"
    );
}

#[test]
fn api_key_prefix_lookup_returns_every_live_candidate() {
    let fixture = fixture();
    let first = new_account(&fixture.storage);
    let second = fixture
        .storage
        .create_account(&addr("other@example.com"))
        .unwrap();
    // Prefixes are short and collision-prone by design; the plaintext key is
    // not stored, so the caller must be able to verify against all candidates.
    fixture
        .storage
        .put_api_key(first, "a", "pk_shared", "phc-one", &[ApiKeyScope::Send])
        .unwrap();
    fixture
        .storage
        .put_api_key(second, "b", "pk_shared", "phc-two", &[ApiKeyScope::Full])
        .unwrap();

    let candidates = fixture.storage.find_api_key_by_prefix("pk_shared").unwrap();
    assert_eq!(
        candidates.len(),
        2,
        "no LIMIT 1: both live keys are returned"
    );
    assert_eq!(candidates[0].0, second, "newest first");
    assert_eq!(candidates[1].0, first);

    // An unparsable scope is corrupt data, not a silently dropped permission.
    fixture
        .storage
        .raw_conn()
        .execute(
            "UPDATE api_keys SET scopes = 'admin' WHERE account_id = ?1",
            [first],
        )
        .unwrap();
    let err = fixture
        .storage
        .find_api_key_by_prefix("pk_shared")
        .unwrap_err();
    assert!(matches!(err, StoreError::Corrupt(_)), "got {err}");
}

// --------------------------------------------------------------------- messages

#[test]
fn message_ids_are_reserved_before_insert() {
    let fixture = fixture();
    let account_id = new_account(&fixture.storage);

    let first = fixture.storage.reserve_message_id().unwrap();
    assert_eq!(first, 1);
    assert_eq!(
        fixture
            .storage
            .insert_message(new_message(account_id, first, None), first)
            .unwrap(),
        first,
        "insert must use the reserved id"
    );

    let second = fixture.storage.reserve_message_id().unwrap();
    assert_eq!(second, 2);
    assert_eq!(
        fixture
            .storage
            .insert_message(new_message(account_id, second, None), second)
            .unwrap(),
        second
    );

    // A reservation that is never inserted burns the id: AUTOINCREMENT never
    // reissues it, which is what keeps a sealed blob bound to one id forever.
    let burned = fixture.storage.reserve_message_id().unwrap();
    assert_eq!(burned, 3);
    assert_eq!(fixture.storage.reserve_message_id().unwrap(), 4);
}

#[test]
fn heavy_concurrent_reservations_keep_ids_and_aad_aligned() {
    const THREADS: usize = 8;
    const PER_THREAD: usize = 8;

    let fixture = fixture();
    let account_id = new_account(&fixture.storage);

    let handles: Vec<_> = (0..THREADS)
        .map(|_| {
            let path = fixture.path.clone();
            std::thread::spawn(move || {
                let storage = SqliteStorage::open(&path).expect("open worker connection");
                let mut ids = Vec::with_capacity(PER_THREAD);
                for _ in 0..PER_THREAD {
                    let reserved = storage.reserve_message_id().expect("reserve id");
                    let inserted = storage
                        .insert_message(new_message(account_id, reserved, None), reserved)
                        .expect("insert reserved id");
                    ids.push((reserved, inserted));
                }
                ids
            })
        })
        .collect();

    let mut ids = Vec::with_capacity(THREADS * PER_THREAD);
    for handle in handles {
        ids.extend(handle.join().expect("worker thread must not panic"));
    }
    assert_eq!(ids.len(), THREADS * PER_THREAD);
    for (reserved, inserted) in &ids {
        assert_eq!(
            reserved, inserted,
            "the row id must be the id the body was sealed with"
        );
    }
    let unique: HashSet<i64> = ids.iter().map(|(reserved, _)| *reserved).collect();
    assert_eq!(unique.len(), ids.len(), "no id may be handed out twice");

    // Every stored blob opens under the AAD derived from its own row, and only
    // that one.
    for id in &unique {
        let row = fixture.storage.get_message(*id).expect("row exists");
        let bound = message_aad(account_id, *id);
        assert_eq!(
            open_content(&TEST_KEY, &row.sealed_body, bound.as_bytes()).unwrap(),
            b"Subject: hi\r\n\r\nbody"
        );
        let other = message_aad(account_id, id + 1);
        assert!(
            open_content(&TEST_KEY, &row.sealed_body, other.as_bytes()).is_err(),
            "a blob must not open under another message id"
        );
    }
    assert_eq!(
        count(&fixture.storage, "SELECT COUNT(*) FROM messages"),
        ids.len() as i64
    );
}

#[test]
fn sealed_body_roundtrip_binds_to_account_and_message_id() {
    let fixture = fixture();
    let account_id = new_account(&fixture.storage);
    let content_key = generate_content_key();

    // The service seals first, with the reserved id as associated data.
    let message_id = fixture.storage.reserve_message_id().unwrap();
    let aad = message_aad(account_id, message_id);
    let sealed = seal_content(&content_key, b"Subject: hi\r\n\r\nbody", aad.as_bytes()).unwrap();
    assert_ne!(sealed, b"Subject: hi\r\n\r\nbody");

    let inserted = fixture
        .storage
        .insert_message(
            NewMessage {
                account_id,
                direction: Direction::Out,
                from_addr: addr("owner@example.com"),
                to_addrs: vec![addr("peer@example.net"), addr("cc@example.org")],
                subject: "hello".to_string(),
                sealed_body: sealed.clone(),
                idempotency_key: None,
                delivered_for: None,
            },
            message_id,
        )
        .unwrap();
    assert_eq!(inserted, message_id, "reserved id must survive the insert");

    let row = fixture.storage.get_message(message_id).unwrap();
    assert_eq!(row.id, message_id);
    assert_eq!(row.account_id, account_id);
    assert_eq!(row.direction, Direction::Out);
    assert_eq!(row.from_addr, addr("owner@example.com"));
    assert_eq!(
        row.to_addrs,
        vec![addr("peer@example.net"), addr("cc@example.org")]
    );
    assert_eq!(row.subject, "hello");
    assert_eq!(row.status, "stored");
    assert!(!row.created_at.is_empty());
    assert_eq!(
        row.sealed_body, sealed,
        "store returns the sealed blob as-is"
    );

    // The caller can only open it with the right key *and* the right context.
    let plain = open_content(&content_key, &row.sealed_body, aad.as_bytes()).unwrap();
    assert_eq!(plain, b"Subject: hi\r\n\r\nbody");
    let other_aad = message_aad(account_id, message_id + 1);
    assert!(
        open_content(&content_key, &row.sealed_body, other_aad.as_bytes()).is_err(),
        "a blob must not open under another message context"
    );
}

#[test]
fn insert_message_rejects_anything_that_is_not_a_sealed_envelope() {
    let fixture = fixture();
    let account_id = new_account(&fixture.storage);
    let valid = sealed_body(account_id, 1, b"body");
    let mut future = valid.clone();
    future[0] = ENVELOPE_VERSION.wrapping_add(1);
    let cases: [(&str, Vec<u8>); 4] = [
        ("empty", Vec::new()),
        ("plaintext", b"Subject: hi\r\n\r\nhello".to_vec()),
        ("truncated", valid[..MIN_BLOB_LEN - 1].to_vec()),
        ("unknown envelope version", future),
    ];

    for (label, body) in cases {
        let reserved = fixture.storage.reserve_message_id().unwrap();
        let message = NewMessage {
            sealed_body: body,
            ..new_message(account_id, reserved, None)
        };
        let err = fixture
            .storage
            .insert_message(message, reserved)
            .unwrap_err();
        assert!(
            matches!(err, StoreError::InvalidSealedBody(_)),
            "{label}: got {err}"
        );
    }
    assert_eq!(
        count(&fixture.storage, "SELECT COUNT(*) FROM messages"),
        0,
        "a rejected body must never be stored"
    );
}

#[test]
fn a_body_sealed_for_one_account_does_not_open_for_another() {
    let fixture = fixture();
    let alice = fixture
        .storage
        .create_account(&addr("alice@example.com"))
        .unwrap();
    let bob = fixture
        .storage
        .create_account(&addr("bob@example.com"))
        .unwrap();

    // Alice's message: sealed with Alice's account in the AAD.
    let alice_id = fixture.storage.reserve_message_id().unwrap();
    let body = sealed_body(alice, alice_id, b"Subject: secret\r\n\r\ntop");
    fixture
        .storage
        .insert_message(
            NewMessage {
                account_id: alice,
                sealed_body: body.clone(),
                ..new_message(alice, alice_id, None)
            },
            alice_id,
        )
        .unwrap();

    // Now transplant the same blob onto Bob's account. The store cannot detect
    // this — it has no key — but the AAD binding must make it unopenable there.
    let bob_id = fixture.storage.reserve_message_id().unwrap();
    let transplanted = fixture
        .storage
        .insert_message(
            NewMessage {
                account_id: bob,
                sealed_body: body,
                ..new_message(bob, bob_id, None)
            },
            bob_id,
        )
        .unwrap();
    let row = fixture.storage.get_message(transplanted).unwrap();
    let err = open_content(
        &TEST_KEY,
        &row.sealed_body,
        message_aad(bob, transplanted).as_bytes(),
    )
    .unwrap_err();
    assert!(matches!(err, CryptoError::Decrypt), "got {err}");

    // The original still opens under Alice's context.
    let original = fixture.storage.get_message(alice_id).unwrap();
    assert_eq!(
        open_content(
            &TEST_KEY,
            &original.sealed_body,
            message_aad(alice, alice_id).as_bytes()
        )
        .unwrap(),
        b"Subject: secret\r\n\r\ntop"
    );
}

#[test]
fn a_repeated_idempotency_key_returns_the_same_message() {
    let fixture = fixture();
    let account_id = new_account(&fixture.storage);

    let first = insert(&fixture.storage, account_id, Some("submission-42"));
    let replay = insert(&fixture.storage, account_id, Some("submission-42"));
    assert_eq!(replay, first, "a replay must return the stored id");
    assert_eq!(
        count(&fixture.storage, "SELECT COUNT(*) FROM messages"),
        1,
        "a replay must not insert a second row"
    );

    // The key is scoped per account: another account may reuse the same string.
    let other = fixture
        .storage
        .create_account(&addr("other@example.com"))
        .unwrap();
    let other_id = insert(&fixture.storage, other, Some("submission-42"));
    assert_ne!(other_id, first);
    assert_eq!(count(&fixture.storage, "SELECT COUNT(*) FROM messages"), 2);

    // Messages without a key never deduplicate.
    let unkeyed_first = insert(&fixture.storage, account_id, None);
    let unkeyed_second = insert(&fixture.storage, account_id, None);
    assert_ne!(unkeyed_first, unkeyed_second);
}

#[test]
fn list_messages_pages_newest_first_without_bodies() {
    let fixture = fixture();
    let account_id = new_account(&fixture.storage);
    let other_account = fixture
        .storage
        .create_account(&addr("other@example.com"))
        .unwrap();
    let first = seed_message(&fixture.storage, account_id);
    let second = seed_message(&fixture.storage, account_id);
    seed_message(&fixture.storage, other_account);

    let all = fixture.storage.list_messages(account_id, 10, 0).unwrap();
    assert_eq!(all.len(), 2, "list is scoped to one account");
    assert_eq!(all[0].id, second, "newest first");
    assert_eq!(all[1].id, first);
    assert!(
        all.iter().all(|m| m.sealed_body.is_empty()),
        "listing must not load bodies"
    );
    assert_eq!(all[0].to_addrs, vec![addr("peer@example.net")]);
    assert_eq!(all[0].subject, "hello");

    let page = fixture.storage.list_messages(account_id, 1, 1).unwrap();
    assert_eq!(page.len(), 1);
    assert_eq!(page[0].id, first);
    assert!(fixture
        .storage
        .list_messages(account_id, 10, 99)
        .unwrap()
        .is_empty());
}

#[test]
fn list_messages_clamps_the_limit_into_the_page_bounds() {
    let fixture = fixture();
    let account_id = new_account(&fixture.storage);
    for _ in 0..3 {
        seed_message(&fixture.storage, account_id);
    }

    // Below the bounds clamps up to one row instead of failing or returning an
    // empty page: an out-of-range page size must not hide the mailbox.
    for limit in [0, -1, i64::MIN] {
        let page = fixture.storage.list_messages(account_id, limit, 0).unwrap();
        assert_eq!(page.len(), 1, "limit {limit} must clamp to 1");
    }
    assert_eq!(
        fixture
            .storage
            .list_messages(account_id, 2, 0)
            .unwrap()
            .len(),
        2,
        "an in-range limit is honoured as-is"
    );

    // Above the bound clamps down to MAX_PAGE_LIMIT: no unbounded page.
    for limit in [MAX_PAGE_LIMIT + 1, i64::MAX] {
        let page = fixture.storage.list_messages(account_id, limit, 0).unwrap();
        assert_eq!(page.len(), 3, "limit {limit} clamps to {MAX_PAGE_LIMIT}");
    }
    assert_eq!(
        fixture
            .storage
            .list_messages(account_id, MAX_PAGE_LIMIT, 0)
            .unwrap()
            .len(),
        3
    );
}

#[test]
fn corrupt_rows_degrade_in_listings_but_fail_single_reads() {
    let fixture = fixture();
    let account_id = new_account(&fixture.storage);
    let healthy = seed_message(&fixture.storage, account_id);
    let broken = seed_message(&fixture.storage, account_id);

    // The old comma-joined form is exactly what the JSON reader must reject.
    fixture
        .storage
        .raw_conn()
        .execute(
            "UPDATE messages SET to_addrs = 'peer@example.net,cc@example.org' WHERE id = ?1",
            [broken],
        )
        .unwrap();

    let listed = fixture.storage.list_messages(account_id, 10, 0).unwrap();
    assert_eq!(listed.len(), 2, "a corrupt row must not hide the page");
    assert_eq!(listed[0].id, broken);
    assert_eq!(listed[0].status, "corrupt_row");
    assert!(listed[0].to_addrs.is_empty());
    assert_eq!(listed[0].subject, "hello", "identity columns survive");
    assert_eq!(listed[1].id, healthy);
    assert_eq!(listed[1].status, "stored");

    let err = fixture.storage.get_message(broken).unwrap_err();
    assert!(matches!(err, StoreError::Corrupt(_)), "got {err}");

    // An undecodable direction degrades the same way. The CHECK constraint
    // blocks this through normal SQL, so the test relaxes it for the statement
    // that simulates a hand-edited file (or a legacy row written before the
    // CHECK existed).
    {
        let conn = fixture.storage.raw_conn();
        conn.pragma_update(None, "ignore_check_constraints", "ON")
            .unwrap();
        conn.execute(
            "UPDATE messages SET direction = 'sideways' WHERE id = ?1",
            [broken],
        )
        .unwrap();
        conn.pragma_update(None, "ignore_check_constraints", "OFF")
            .unwrap();
    }
    let listed = fixture.storage.list_messages(account_id, 10, 0).unwrap();
    assert_eq!(listed[0].status, "corrupt_row");
    let err = fixture.storage.get_message(broken).unwrap_err();
    assert!(matches!(err, StoreError::Corrupt(_)), "got {err}");
}

#[test]
fn get_message_reports_missing_rows() {
    let fixture = fixture();
    let err = fixture.storage.get_message(1234).unwrap_err();
    assert!(matches!(err, StoreError::NotFound), "got {err}");
}

// -------------------------------------------------------------------- folders

#[test]
fn the_folder_column_and_check_are_in_the_schema() {
    let fixture = fixture();
    let account_id = new_account(&fixture.storage);
    let message_id = seed_message(&fixture.storage, account_id);

    let conn = fixture.storage.raw_conn();
    for column in ["folder", "read_at"] {
        let exists: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM pragma_table_info('messages') WHERE name = ?1)",
                [column],
                |row| row.get(0),
            )
            .unwrap();
        assert!(exists, "messages.{column} must exist");
    }

    // The CHECK keeps the column inside the closed set the domain can represent,
    // so an out-of-set value can only come from a hand-edited file.
    let bad_folder = conn.execute(
        "UPDATE messages SET folder = 'archive' WHERE id = ?1",
        [message_id],
    );
    assert!(bad_folder.is_err(), "messages.folder CHECK must reject");
}

#[test]
fn list_folder_uses_the_folder_index() {
    let fixture = fixture();
    let conn = fixture.storage.raw_conn();
    let mut stmt = conn
        .prepare(&format!("EXPLAIN QUERY PLAN {}", list_folder_sql()))
        .unwrap();
    let plan: Vec<String> = stmt
        .query_map(params![1_i64, "inbox", 10_i64, 0_i64], |row| {
            row.get::<_, String>(3)
        })
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert!(
        plan.iter()
            .any(|step| step.contains("idx_messages_folder_created")),
        "the listing must use idx_messages_folder_created (created_at DESC, issue #140): {plan:?}"
    );
    assert!(
        !plan.iter().any(|step| step.contains("SCAN messages")),
        "the listing must not scan the messages table: {plan:?}"
    );
    assert!(
        !plan.iter().any(|step| step.contains("TEMP B-TREE")),
        "the index must supply the ORDER BY, not a sort: {plan:?}"
    );
}

/// The export's keyset page must cost the same as the listing it replaced: one
/// index range on `idx_messages_folder_created`, no table scan and no sort
/// (issue #12).
#[test]
fn list_folder_after_uses_the_folder_index() {
    let fixture = fixture();
    let conn = fixture.storage.raw_conn();
    let mut stmt = conn
        .prepare(&format!("EXPLAIN QUERY PLAN {}", list_folder_after_sql()))
        .unwrap();
    let plan: Vec<String> = stmt
        .query_map(
            params![1_i64, "inbox", "2026-11-30 10:00:00", 10_i64, 10_i64],
            |row| row.get::<_, String>(3),
        )
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert!(
        plan.iter()
            .any(|step| step.contains("idx_messages_folder_created")),
        "the keyset page must use idx_messages_folder_created: {plan:?}"
    );
    assert!(
        !plan.iter().any(|step| step.contains("SCAN messages")),
        "the keyset page must not scan the messages table: {plan:?}"
    );
    assert!(
        !plan.iter().any(|step| step.contains("TEMP B-TREE")),
        "the index must supply the ORDER BY, not a sort: {plan:?}"
    );
}

#[test]
fn received_messages_start_in_the_inbox_unread() {
    let fixture = fixture();
    let account_id = new_account(&fixture.storage);
    let message_id = seed_message(&fixture.storage, account_id);

    let row = fixture.storage.get_message(message_id).unwrap();
    assert_eq!(
        row.folder,
        MessageFolder::Inbox,
        "received mail belongs in the inbox"
    );
    assert_eq!(row.read_at, None, "a fresh message is unread");

    // The listing agrees with the single read: both decode the same columns.
    let listed = fixture.storage.list_messages(account_id, 10, 0).unwrap();
    assert_eq!(listed[0].folder, MessageFolder::Inbox);
    assert_eq!(listed[0].read_at, None);
}

/// The RFC 3282 `Content-Language` captured at ingest lives on the row and is
/// read back through **both** SELECT paths: the single-message read and the
/// listing mapper (they keep separate column lists, so a column added to one and
/// not the other would silently disagree). The seam itself must also enforce
/// the documented tag shape: a hostile or malformed value passed straight to
/// `insert_message_with_lang` is stored sanitized, not verbatim.
#[test]
fn message_language_round_trips_through_single_read_and_listing() {
    let fixture = fixture();
    let account_id = new_account(&fixture.storage);

    let tagged = fixture.storage.reserve_message_id().unwrap();
    let tagged_id = fixture
        .storage
        .insert_message_with_lang(new_message(account_id, tagged, None), tagged, Some("es-AR"))
        .unwrap();

    let untagged = fixture.storage.reserve_message_id().unwrap();
    let untagged_id = fixture
        .storage
        .insert_message(new_message(account_id, untagged, None), untagged)
        .unwrap();

    assert_eq!(
        fixture
            .storage
            .get_message(tagged_id)
            .unwrap()
            .lang
            .as_deref(),
        Some("es-AR"),
        "the single read must carry the language"
    );
    assert_eq!(
        fixture.storage.get_message(untagged_id).unwrap().lang,
        None,
        "a message without Content-Language stays NULL"
    );

    let listed = fixture.storage.list_messages(account_id, 10, 0).unwrap();
    let by_id = |id: i64| listed.iter().find(|row| row.id == id).expect("listed row");
    assert_eq!(
        by_id(tagged_id).lang.as_deref(),
        Some("es-AR"),
        "the listing must carry the language"
    );
    assert_eq!(
        by_id(untagged_id).lang,
        None,
        "the listing must keep a missing language NULL"
    );
}

/// R1-001/R3-003 (native review of #67): the seam is public, so it must hold
/// the documented invariant itself — the lang column only ever carries a
/// sanitized BCP-47-ish tag (first tag of a comma list, [A-Za-z0-9-], 35-char
/// cap), never the raw sender-controlled header — even for a caller that
/// skipped the ingest sanitizer.
#[test]
fn insert_message_with_lang_sanitizes_the_tag_at_the_seam() {
    let fixture = fixture();
    let account_id = new_account(&fixture.storage);

    let under_cap = "a-".repeat(15); // 30 chars, under the 35 cap
    let over_cap = "x".repeat(40); // the cap truncates to 35
    let cases = [
        (
            "hostile markup",
            Some("<script>alert(1)</script>"),
            Some("scriptalert1script"),
        ),
        ("comma list", Some("es-AR, en"), Some("es-AR")),
        ("control chars", Some("es\tAR"), Some("esAR")),
        (
            "under cap passes through",
            Some(under_cap.as_str()),
            Some(under_cap.as_str()),
        ),
        (
            "over cap truncates",
            Some(over_cap.as_str()),
            Some(&over_cap[..35]),
        ),
        ("blank", Some("   "), None),
        ("clean value passes through", Some("es-AR"), Some("es-AR")),
    ];
    for (name, raw, expected) in cases {
        let reserved = fixture.storage.reserve_message_id().unwrap();
        let id = fixture
            .storage
            .insert_message_with_lang(new_message(account_id, reserved, None), reserved, raw)
            .unwrap_or_else(|e| panic!("{name}: insert failed: {e}"));
        assert_eq!(
            fixture.storage.get_message(id).unwrap().lang.as_deref(),
            expected,
            "{name}: the seam must store the sanitized tag, not the raw header"
        );
    }
}

/// The folder is derived from the direction at insert time, so an outbound copy
/// is in `sent` from the moment it is stored — not in the inbox waiting for
/// somebody to move it.
#[test]
fn outbound_messages_are_stored_in_the_sent_folder() {
    let fixture = fixture();
    let account_id = new_account(&fixture.storage);
    let reserved = fixture.storage.reserve_message_id().expect("reserve id");
    let sent = fixture
        .storage
        .insert_message(new_outbound_message(account_id, reserved, None), reserved)
        .expect("insert outbound");

    assert_eq!(
        fixture.storage.get_message(sent).unwrap().folder,
        MessageFolder::Sent,
        "an outbound message is a sent copy"
    );

    let sent_rows = fixture
        .storage
        .list_folder(account_id, MessageFolder::Sent, 10, 0)
        .unwrap();
    assert_eq!(
        sent_rows.iter().map(|row| row.id).collect::<Vec<_>>(),
        vec![sent],
        "the sent listing must contain it"
    );

    assert!(
        fixture
            .storage
            .list_folder(account_id, MessageFolder::Inbox, 10, 0)
            .unwrap()
            .is_empty(),
        "it must not be filed in the inbox"
    );
    assert_eq!(
        fixture
            .storage
            .count_folder(account_id, MessageFolder::Inbox)
            .unwrap(),
        0
    );
    assert_eq!(
        fixture
            .storage
            .count_folder(account_id, MessageFolder::Sent)
            .unwrap(),
        1
    );
}

#[test]
fn set_message_folder_roundtrips_and_is_scoped_to_one_message() {
    let fixture = fixture();
    let account_id = new_account(&fixture.storage);
    let moved = seed_message(&fixture.storage, account_id);
    let untouched = seed_message(&fixture.storage, account_id);

    for folder in MessageFolder::all() {
        fixture.storage.set_message_folder(moved, *folder).unwrap();
        assert_eq!(
            fixture.storage.get_message(moved).unwrap().folder,
            *folder,
            "moving to {folder} must be readable back"
        );
    }

    assert_eq!(
        fixture.storage.get_message(untouched).unwrap().folder,
        MessageFolder::Inbox,
        "the other message must not move with it"
    );

    let err = fixture
        .storage
        .set_message_folder(999_999, MessageFolder::Spam)
        .unwrap_err();
    assert!(matches!(err, StoreError::NotFound), "got {err}");
}

#[test]
fn list_folder_filters_and_pages_per_folder() {
    let fixture = fixture();
    let account_id = new_account(&fixture.storage);
    let other_account = fixture
        .storage
        .create_account(&addr("other@example.com"))
        .unwrap();

    let inbox_first = seed_message(&fixture.storage, account_id);
    let inbox_second = seed_message(&fixture.storage, account_id);
    let spam = seed_message(&fixture.storage, account_id);
    fixture
        .storage
        .set_message_folder(spam, MessageFolder::Spam)
        .unwrap();
    let foreign = seed_message(&fixture.storage, other_account);

    let inbox = fixture
        .storage
        .list_folder(account_id, MessageFolder::Inbox, 10, 0)
        .unwrap();
    assert_eq!(
        inbox.iter().map(|row| row.id).collect::<Vec<_>>(),
        vec![inbox_second, inbox_first],
        "newest first, and only this account's inbox"
    );

    let spam_rows = fixture
        .storage
        .list_folder(account_id, MessageFolder::Spam, 10, 0)
        .unwrap();
    assert_eq!(spam_rows.len(), 1);
    assert_eq!(spam_rows[0].id, spam);
    assert_eq!(spam_rows[0].folder, MessageFolder::Spam);

    // Empty folders page to nothing instead of failing.
    for empty in [MessageFolder::Sent, MessageFolder::Trash] {
        assert!(fixture
            .storage
            .list_folder(account_id, empty, 10, 0)
            .unwrap()
            .is_empty());
    }

    // Paging works per folder, not per account.
    let page = fixture
        .storage
        .list_folder(account_id, MessageFolder::Inbox, 1, 1)
        .unwrap();
    assert_eq!(page.len(), 1);
    assert_eq!(page[0].id, inbox_first);

    // Issue #140: the listing orders by created_at DESC, not by id DESC —
    // a message whose row id is older but whose created_at is newer (the
    // quarantine-then-move pattern) must list first.
    {
        let conn = fixture.storage.raw_conn();
        conn.execute(
            "UPDATE messages SET created_at = '2999-12-31 23:59:59' WHERE id = ?1",
            rusqlite::params![inbox_first],
        )
        .expect("update created_at");
    }
    let reordered = fixture
        .storage
        .list_folder(account_id, MessageFolder::Inbox, 10, 0)
        .unwrap();
    assert_eq!(
        reordered.iter().map(|row| row.id).collect::<Vec<_>>(),
        vec![inbox_first, inbox_second],
        "created_at DESC wins over id DESC (issue #140)"
    );

    // The other account's message is invisible in both folders of this one.
    assert!(fixture
        .storage
        .list_folder(account_id, MessageFolder::Inbox, 10, 0)
        .unwrap()
        .iter()
        .all(|row| row.id != foreign));

    // `list_messages` still spans every folder (backward-compatible).
    assert_eq!(
        fixture
            .storage
            .list_messages(account_id, 10, 0)
            .unwrap()
            .len(),
        3
    );
}

/// Issue #12: a folder backup pages through the folder while rows are being
/// deleted underneath it (the trash purge every six hours, a user cleaning up).
/// OFFSET pagination over that mutating set silently **skips** messages: deleting
/// a row the backup already archived shifts every later page one position left.
#[test]
fn folder_paging_does_not_skip_rows_when_one_is_deleted_between_pages() {
    let fixture = fixture();
    let account_id = new_account(&fixture.storage);
    // Ten rows with distinct creation times, so the order is total and the
    // expectation does not depend on the id tie-break.
    let ids: Vec<i64> = (0..10)
        .map(|_| seed_message(&fixture.storage, account_id))
        .collect();
    {
        let conn = fixture.storage.raw_conn();
        for (index, id) in ids.iter().enumerate() {
            conn.execute(
                "UPDATE messages SET created_at = ?2 WHERE id = ?1",
                rusqlite::params![id, format!("2026-11-30 10:00:{index:02}")],
            )
            .expect("craft created_at");
        }
    }

    // Page 1: newest first.
    let page1 = fixture
        .storage
        .list_folder(account_id, MessageFolder::Inbox, 4, 0)
        .unwrap();
    assert_eq!(
        page1.iter().map(|row| row.id).collect::<Vec<_>>(),
        vec![ids[9], ids[8], ids[7], ids[6]],
        "newest first"
    );

    // The purge deletes a row the backup already streamed, i.e. one from page 1.
    fixture.storage.delete_message(ids[9]).unwrap();

    // What the old OFFSET page 2 returns: it skips ids[5], because deleting a row
    // of page 1 shifted the whole listing one position left. This is the silent
    // data loss the issue reports.
    let offset_page2: Vec<i64> = fixture
        .storage
        .list_folder(account_id, MessageFolder::Inbox, 4, 4)
        .unwrap()
        .iter()
        .map(|row| row.id)
        .collect();
    assert_eq!(
        offset_page2,
        vec![ids[4], ids[3], ids[2], ids[1]],
        "OFFSET pagination skips a message that was in the folder the whole time"
    );

    // What the export does instead: continue after the last row it archived.
    let cursor = FolderCursor::after(page1.last().expect("page 1 has rows"));
    let page2 = fixture
        .storage
        .list_folder_after(account_id, MessageFolder::Inbox, 4, Some(&cursor))
        .unwrap();
    assert_eq!(
        page2.iter().map(|row| row.id).collect::<Vec<_>>(),
        vec![ids[5], ids[4], ids[3], ids[2]],
        "the second page must continue after the last archived row: no message may be skipped"
    );

    // Paging on to the end (as the export does) yields exactly the surviving set:
    // nothing skipped, nothing duplicated.
    let mut seen: Vec<i64> = page1
        .iter()
        .map(|row| row.id)
        .chain(page2.iter().map(|row| row.id))
        .collect();
    let mut next = Some(FolderCursor::after(page2.last().expect("page 2 has rows")));
    while let Some(current) = next.take() {
        let page = fixture
            .storage
            .list_folder_after(account_id, MessageFolder::Inbox, 4, Some(&current))
            .unwrap();
        if page.is_empty() {
            break;
        }
        seen.extend(page.iter().map(|row| row.id));
        next = Some(FolderCursor::after(page.last().expect("non-empty page")));
    }
    seen.sort_unstable();
    let surviving: Vec<i64> = ids.iter().copied().filter(|id| *id != ids[9]).collect();
    assert!(
        surviving.iter().all(|id| seen.contains(id)),
        "every message that was in the folder for the whole export must be archived: {seen:?}"
    );
    let mut deduped = seen.clone();
    deduped.dedup();
    assert_eq!(deduped, seen, "no message may be archived twice: {seen:?}");
    assert_eq!(
        seen.len(),
        surviving.len() + 1,
        "the archive holds every surviving message plus the one deleted after it was archived"
    );
}

/// The tie-break: rows written in the same second share a `created_at`, so the
/// cursor must be `(created_at, id)` — an id-only or created_at-only cursor would
/// loop or skip.
#[test]
fn folder_paging_by_cursor_breaks_ties_on_id() {
    let fixture = fixture();
    let account_id = new_account(&fixture.storage);
    let ids: Vec<i64> = (0..7)
        .map(|_| seed_message(&fixture.storage, account_id))
        .collect();
    {
        let conn = fixture.storage.raw_conn();
        conn.execute(
            "UPDATE messages SET created_at = '2026-11-30 10:00:00' WHERE account_id = ?1",
            rusqlite::params![account_id],
        )
        .expect("one timestamp for every row");
    }

    let mut seen: Vec<i64> = Vec::new();
    let mut cursor: Option<FolderCursor> = None;
    loop {
        let page = fixture
            .storage
            .list_folder_after(account_id, MessageFolder::Inbox, 3, cursor.as_ref())
            .unwrap();
        if page.is_empty() {
            break;
        }
        seen.extend(page.iter().map(|row| row.id));
        cursor = Some(FolderCursor::after(page.last().expect("non-empty page")));
    }

    let mut expected = ids.clone();
    expected.reverse();
    assert_eq!(
        seen, expected,
        "paging with a cursor must return every row once, newest id first"
    );
}

#[test]
fn count_folder_counts_one_account_and_folder() {
    let fixture = fixture();
    let account_id = new_account(&fixture.storage);
    let other_account = fixture
        .storage
        .create_account(&addr("other@example.com"))
        .unwrap();

    assert_eq!(
        fixture
            .storage
            .count_folder(account_id, MessageFolder::Inbox)
            .unwrap(),
        0,
        "an empty mailbox counts zero, not an error"
    );

    seed_message(&fixture.storage, account_id);
    let trashed = seed_message(&fixture.storage, account_id);
    fixture
        .storage
        .set_message_folder(trashed, MessageFolder::Trash)
        .unwrap();
    seed_message(&fixture.storage, other_account);

    assert_eq!(
        fixture
            .storage
            .count_folder(account_id, MessageFolder::Inbox)
            .unwrap(),
        1
    );
    assert_eq!(
        fixture
            .storage
            .count_folder(account_id, MessageFolder::Trash)
            .unwrap(),
        1
    );
    assert_eq!(
        fixture
            .storage
            .count_folder(account_id, MessageFolder::Spam)
            .unwrap(),
        0
    );
    assert_eq!(
        fixture
            .storage
            .count_folder(other_account, MessageFolder::Inbox)
            .unwrap(),
        1,
        "counts never leak across accounts"
    );
}

/// The sidebar badges need the unread half, not only the totals: one query must
/// answer both, and the two halves must count independently.
#[test]
fn count_folder_with_unread_splits_read_and_unread_rows() {
    let fixture = fixture();
    let account_id = new_account(&fixture.storage);
    let other_account = fixture
        .storage
        .create_account(&addr("other@example.com"))
        .unwrap();

    assert_eq!(
        fixture
            .storage
            .count_folder_with_unread(account_id, MessageFolder::Inbox)
            .unwrap(),
        (0, 0),
        "an empty folder is zero total and zero unread, not an error"
    );

    // Inbox: two deliveries still unread, one the owner already opened.
    let unread_a = seed_message(&fixture.storage, account_id);
    let unread_b = seed_message(&fixture.storage, account_id);
    let read_one = seed_message(&fixture.storage, account_id);
    fixture.storage.set_message_read(read_one, true).unwrap();

    // Trash: one trashed message that had been read, one never opened.
    let trashed_read = seed_message(&fixture.storage, account_id);
    fixture
        .storage
        .set_message_read(trashed_read, true)
        .unwrap();
    fixture
        .storage
        .set_message_folder(trashed_read, MessageFolder::Trash)
        .unwrap();
    let trashed_unread = seed_message(&fixture.storage, account_id);
    fixture
        .storage
        .set_message_folder(trashed_unread, MessageFolder::Trash)
        .unwrap();

    // Another account's rows must never leak into either half.
    seed_message(&fixture.storage, other_account);

    assert_eq!(
        fixture
            .storage
            .count_folder_with_unread(account_id, MessageFolder::Inbox)
            .unwrap(),
        (3, 2),
        "total and unread are counted independently"
    );
    assert_eq!(
        fixture
            .storage
            .count_folder_with_unread(account_id, MessageFolder::Trash)
            .unwrap(),
        (2, 1),
        "read state follows the message into the trash"
    );
    assert_eq!(
        fixture
            .storage
            .count_folder_with_unread(other_account, MessageFolder::Inbox)
            .unwrap(),
        (1, 1),
        "counts never leak across accounts, unread included"
    );

    // Reading the remaining inbox rows moves only the unread half.
    fixture.storage.set_message_read(unread_a, true).unwrap();
    fixture.storage.set_message_read(unread_b, true).unwrap();
    assert_eq!(
        fixture
            .storage
            .count_folder_with_unread(account_id, MessageFolder::Inbox)
            .unwrap(),
        (3, 0),
        "totals survive a read pass; only the unread half changes"
    );
}

#[test]
fn set_message_read_stamps_and_clears_the_timestamp() {
    let fixture = fixture();
    let account_id = new_account(&fixture.storage);
    let message_id = seed_message(&fixture.storage, account_id);

    fixture.storage.set_message_read(message_id, true).unwrap();
    let read_at = fixture
        .storage
        .get_message(message_id)
        .unwrap()
        .read_at
        .expect("read marks a timestamp");
    assert!(!read_at.is_empty());

    // Idempotent: re-marking read keeps the first timestamp, so "when they read
    // it" stays truthful across repeated opens.
    fixture.storage.set_message_read(message_id, true).unwrap();
    assert_eq!(
        fixture.storage.get_message(message_id).unwrap().read_at,
        Some(read_at)
    );

    fixture.storage.set_message_read(message_id, false).unwrap();
    assert_eq!(
        fixture.storage.get_message(message_id).unwrap().read_at,
        None,
        "unread clears the timestamp"
    );

    let err = fixture.storage.set_message_read(999_999, true).unwrap_err();
    assert!(matches!(err, StoreError::NotFound), "got {err}");
}

#[test]
fn delete_message_removes_the_row_and_its_children() {
    let fixture = fixture();
    let account_id = new_account(&fixture.storage);
    let doomed = seed_message(&fixture.storage, account_id);
    let survivor = seed_message(&fixture.storage, account_id);
    fixture
        .storage
        .record_event(doomed, "received", "stored")
        .unwrap();
    fixture.storage.queue_enqueue(doomed, 0).unwrap();

    fixture.storage.delete_message(doomed).unwrap();
    assert!(matches!(
        fixture.storage.get_message(doomed).unwrap_err(),
        StoreError::NotFound
    ));
    assert_eq!(count(&fixture.storage, "SELECT COUNT(*) FROM messages"), 1);
    assert_eq!(
        count(&fixture.storage, "SELECT COUNT(*) FROM events"),
        0,
        "events cascade with the message"
    );
    assert_eq!(
        count(&fixture.storage, "SELECT COUNT(*) FROM queue"),
        0,
        "queue rows cascade with the message"
    );
    assert_eq!(fixture.storage.get_message(survivor).unwrap().id, survivor);

    let err = fixture.storage.delete_message(doomed).unwrap_err();
    assert!(matches!(err, StoreError::NotFound), "got {err}");
}

#[test]
fn empty_folder_returns_its_count_and_only_clears_that_folder_and_account() {
    let fixture = fixture();
    let account_id = new_account(&fixture.storage);
    let other_account = fixture
        .storage
        .create_account(&addr("other@example.com"))
        .unwrap();

    let first = seed_message(&fixture.storage, account_id);
    let second = seed_message(&fixture.storage, account_id);
    for id in [first, second] {
        fixture
            .storage
            .set_message_folder(id, MessageFolder::Trash)
            .unwrap();
    }
    let kept = seed_message(&fixture.storage, account_id);
    let foreign_trash = seed_message(&fixture.storage, other_account);
    fixture
        .storage
        .set_message_folder(foreign_trash, MessageFolder::Trash)
        .unwrap();

    assert_eq!(
        fixture
            .storage
            .empty_folder(account_id, MessageFolder::Trash)
            .unwrap(),
        2,
        "the count is the number of rows actually deleted"
    );
    assert_eq!(
        fixture
            .storage
            .count_folder(account_id, MessageFolder::Trash)
            .unwrap(),
        0
    );
    assert_eq!(
        fixture.storage.get_message(kept).unwrap().folder,
        MessageFolder::Inbox,
        "an inbox message survives emptying trash"
    );
    assert!(
        fixture.storage.get_message(foreign_trash).is_ok(),
        "another account's trash is untouched"
    );

    // Emptying an already-empty folder is a zero, not an error: the API answers
    // idempotently.
    assert_eq!(
        fixture
            .storage
            .empty_folder(account_id, MessageFolder::Trash)
            .unwrap(),
        0
    );
}

// ------------------------------------------------------- trash retention

/// Rewrite `messages.trashed_at` to `now + offset` (days), the state the purge
/// path is supposed to act on. The store only ever writes `datetime('now')`, so
/// a test that needs "41 days ago" has to craft it. `offset` is a SQLite
/// modifier such as `'-41 days'`.
fn craft_trashed_at(storage: &SqliteStorage, message_id: i64, offset: &str) -> String {
    let conn = storage.raw_conn();
    conn.execute(
        "UPDATE messages SET trashed_at = datetime('now', ?2) WHERE id = ?1",
        params![message_id, offset],
    )
    .expect("craft trashed_at");
    conn.query_row(
        "SELECT trashed_at FROM messages WHERE id = ?1",
        [message_id],
        |row| row.get(0),
    )
    .expect("read back trashed_at")
}

fn trashed_at(storage: &SqliteStorage, message_id: i64) -> Option<String> {
    storage
        .raw_conn()
        .query_row(
            "SELECT trashed_at FROM messages WHERE id = ?1",
            [message_id],
            |row| row.get(0),
        )
        .expect("read trashed_at")
}

#[test]
fn trash_retention_defaults_to_30_days_and_roundtrips() {
    let fixture = fixture();
    let account_id = new_account(&fixture.storage);

    assert_eq!(
        fixture.storage.get_trash_retention(account_id).unwrap(),
        30,
        "an account that never opened settings still has a bounded trash"
    );

    for days in [0_i64, 1, 90, 365] {
        fixture
            .storage
            .set_trash_retention(account_id, days)
            .unwrap();
        assert_eq!(
            fixture.storage.get_trash_retention(account_id).unwrap(),
            days,
            "{days} must round-trip"
        );
    }

    // Out of range is refused, and the stored value is untouched: a rejected
    // write must not be a half-write.
    for bad in [-1_i64, 366, 100_000] {
        let error = fixture
            .storage
            .set_trash_retention(account_id, bad)
            .unwrap_err();
        assert!(
            matches!(error, StoreError::InvalidArgument(_)),
            "{bad} must be refused, got {error}"
        );
        assert_eq!(
            fixture.storage.get_trash_retention(account_id).unwrap(),
            365
        );
    }

    // An unknown account is `NotFound` in both directions, never a default.
    assert!(matches!(
        fixture.storage.get_trash_retention(999_999).unwrap_err(),
        StoreError::NotFound
    ));
    assert!(matches!(
        fixture.storage.set_trash_retention(999_999, 7).unwrap_err(),
        StoreError::NotFound
    ));
}

#[test]
fn moving_into_the_trash_stamps_the_clock_and_leaving_clears_it() {
    let fixture = fixture();
    let account_id = new_account(&fixture.storage);
    let message_id = seed_message(&fixture.storage, account_id);

    assert_eq!(
        trashed_at(&fixture.storage, message_id),
        None,
        "a message in the inbox has no trash clock"
    );

    fixture
        .storage
        .set_message_folder(message_id, MessageFolder::Trash)
        .unwrap();
    let stamp =
        trashed_at(&fixture.storage, message_id).expect("entering the trash stamps the clock");
    assert!(!stamp.is_empty());

    // Re-moving to the trash keeps the first arrival: a client cannot reset its
    // own countdown by re-patching `folder=trash`.
    fixture
        .storage
        .set_message_folder(message_id, MessageFolder::Trash)
        .unwrap();
    assert_eq!(trashed_at(&fixture.storage, message_id), Some(stamp));

    // Restoring the message stops the countdown.
    fixture
        .storage
        .set_message_folder(message_id, MessageFolder::Inbox)
        .unwrap();
    assert_eq!(
        trashed_at(&fixture.storage, message_id),
        None,
        "leaving the trash clears the clock"
    );

    // ... and a later trip to the trash starts a fresh one.
    fixture
        .storage
        .set_message_folder(message_id, MessageFolder::Trash)
        .unwrap();
    assert!(trashed_at(&fixture.storage, message_id).is_some());
}

#[test]
fn purge_expired_trash_deletes_only_expired_trash_of_one_account() {
    let fixture = fixture();
    let account_id = new_account(&fixture.storage);
    let other_account = fixture
        .storage
        .create_account(&addr("other@example.com"))
        .unwrap();
    fixture.storage.set_trash_retention(account_id, 30).unwrap();

    // Old trash of this account: expired.
    let expired = seed_message(&fixture.storage, account_id);
    fixture
        .storage
        .set_message_folder(expired, MessageFolder::Trash)
        .unwrap();
    craft_trashed_at(&fixture.storage, expired, "-41 days");

    // Fresh trash of this account: must survive.
    let fresh = seed_message(&fixture.storage, account_id);
    fixture
        .storage
        .set_message_folder(fresh, MessageFolder::Trash)
        .unwrap();
    craft_trashed_at(&fixture.storage, fresh, "-2 days");

    // Every other folder, however old, is out of scope for this path.
    let inbox = seed_message(&fixture.storage, account_id);
    craft_trashed_at(&fixture.storage, inbox, "-400 days");
    let sent = seed_message(&fixture.storage, account_id);
    fixture
        .storage
        .set_message_folder(sent, MessageFolder::Sent)
        .unwrap();
    craft_trashed_at(&fixture.storage, sent, "-400 days");
    let spam = seed_message(&fixture.storage, account_id);
    fixture
        .storage
        .set_message_folder(spam, MessageFolder::Spam)
        .unwrap();
    craft_trashed_at(&fixture.storage, spam, "-400 days");

    // Another account's expired trash belongs to that account's policy.
    let foreign = seed_message(&fixture.storage, other_account);
    fixture
        .storage
        .set_message_folder(foreign, MessageFolder::Trash)
        .unwrap();
    craft_trashed_at(&fixture.storage, foreign, "-400 days");

    assert_eq!(
        fixture.storage.purge_expired_trash(account_id).unwrap(),
        1,
        "exactly the expired trash row of this account goes"
    );
    assert!(matches!(
        fixture.storage.get_message(expired).unwrap_err(),
        StoreError::NotFound
    ));
    for survivor in [fresh, inbox, sent, spam, foreign] {
        assert!(
            fixture.storage.get_message(survivor).is_ok(),
            "message {survivor} must survive"
        );
    }
    assert_eq!(fixture.storage.count_trash(account_id).unwrap(), 1);

    // A second run is idempotent: nothing left to purge.
    assert_eq!(fixture.storage.purge_expired_trash(account_id).unwrap(), 0);
}

#[test]
fn purge_expired_trash_keeps_everything_when_retention_is_zero() {
    let fixture = fixture();
    let account_id = new_account(&fixture.storage);
    fixture.storage.set_trash_retention(account_id, 0).unwrap();

    let ancient = seed_message(&fixture.storage, account_id);
    fixture
        .storage
        .set_message_folder(ancient, MessageFolder::Trash)
        .unwrap();
    craft_trashed_at(&fixture.storage, ancient, "-4000 days");

    assert_eq!(
        fixture.storage.purge_expired_trash(account_id).unwrap(),
        0,
        "0 means keep forever, not expire everything"
    );
    assert!(fixture.storage.get_message(ancient).is_ok());

    // The worker's work list agrees: this account opted out.
    assert!(!fixture
        .storage
        .accounts_with_trash_purge()
        .unwrap()
        .contains(&account_id));
}

#[test]
fn purge_skips_trash_whose_clock_never_started() {
    let fixture = fixture();
    let account_id = new_account(&fixture.storage);
    let legacy = seed_message(&fixture.storage, account_id);
    fixture
        .storage
        .set_message_folder(legacy, MessageFolder::Trash)
        .unwrap();
    // A row that predates migration 0012: in the trash, but never stamped.
    fixture
        .storage
        .raw_conn()
        .execute(
            "UPDATE messages SET trashed_at = NULL WHERE id = ?1",
            [legacy],
        )
        .unwrap();

    assert_eq!(
        fixture.storage.purge_expired_trash(account_id).unwrap(),
        0,
        "an upgrade must not delete mail whose countdown never started"
    );
    assert!(fixture.storage.get_message(legacy).is_ok());
}

#[test]
fn accounts_with_trash_purge_lists_only_enabled_accounts() {
    let fixture = fixture();
    let enabled = new_account(&fixture.storage);
    let disabled = fixture
        .storage
        .create_account(&addr("keep@example.com"))
        .unwrap();
    fixture.storage.set_trash_retention(disabled, 0).unwrap();

    assert_eq!(
        fixture.storage.accounts_with_trash_purge().unwrap(),
        vec![enabled],
        "a fresh account is enabled by default; `0` opts out"
    );
}

// ------------------------------------------------------------------------ queue

#[test]
fn queue_claim_returns_one_exclusive_job() {
    let fixture = fixture();
    let account_id = new_account(&fixture.storage);
    let message_id = seed_message(&fixture.storage, account_id);
    let job_id = fixture.storage.queue_enqueue(message_id, 0).unwrap();

    let claimed = fixture
        .storage
        .queue_claim("worker-a", 60)
        .unwrap()
        .expect("a due job must be claimable");
    assert_eq!(claimed.id, job_id);
    assert_eq!(claimed.message_id, message_id);
    assert_eq!(claimed.attempts, 1);
    assert_eq!(claimed.claimed_by, "worker-a");
    assert_eq!(claimed.claim_token.len(), 32, "hex of 16 random bytes");
    assert!(claimed.claim_token.chars().all(|c| c.is_ascii_hexdigit()));

    assert!(
        fixture
            .storage
            .queue_claim("worker-b", 60)
            .unwrap()
            .is_none(),
        "a claimed job must not be handed to a second worker"
    );
}

#[test]
fn queue_claim_uses_the_live_index() {
    let fixture = fixture();
    let conn = fixture.storage.raw_conn();
    let mut stmt = conn
        .prepare(&format!("EXPLAIN QUERY PLAN {QUEUE_CLAIM_SQL}"))
        .unwrap();
    let plan: Vec<String> = stmt
        .query_map(params!["token", "worker-a", 60_i64], |row| {
            row.get::<_, String>(3)
        })
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert!(
        plan.iter().any(|step| step.contains("idx_queue_claim")),
        "the claim must use idx_queue_claim: {plan:?}"
    );
    assert!(
        !plan.iter().any(|step| step.contains("SCAN queue")),
        "the claim must not scan the queue table: {plan:?}"
    );
}

#[test]
fn queue_respects_run_after() {
    let fixture = fixture();
    let account_id = new_account(&fixture.storage);
    let message_id = seed_message(&fixture.storage, account_id);
    let far_future = i64::from(u32::MAX) * 4;
    fixture
        .storage
        .queue_enqueue(message_id, far_future)
        .unwrap();

    assert!(fixture
        .storage
        .queue_claim("worker-a", 60)
        .unwrap()
        .is_none());
}

#[test]
fn queue_fail_backs_off_then_allows_reclaim() {
    let fixture = fixture();
    let account_id = new_account(&fixture.storage);
    let message_id = seed_message(&fixture.storage, account_id);
    let job_id = fixture.storage.queue_enqueue(message_id, 0).unwrap();

    let claimed = fixture
        .storage
        .queue_claim("worker-a", 60)
        .unwrap()
        .unwrap();
    fixture
        .storage
        .queue_fail(&claimed.claim_token, "421 try later", 3600)
        .unwrap();

    assert!(
        fixture
            .storage
            .queue_claim("worker-a", 60)
            .unwrap()
            .is_none(),
        "a failed job must stay unclaimable until its backoff elapses"
    );
    {
        let conn = fixture.storage.raw_conn();
        let (run_after, last_error, token, attempts, status): (
            i64,
            String,
            Option<String>,
            i64,
            String,
        ) = conn
            .query_row(
                "SELECT run_after, last_error, claim_token, attempts, status
                   FROM queue WHERE id = ?1",
                [job_id],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .unwrap();
        assert!(run_after > 0, "backoff must move run_after forward");
        assert_eq!(last_error, "421 try later");
        assert_eq!(token, None, "fail must release the claim token");
        assert_eq!(attempts, 1);
        assert_eq!(status, "ready", "attempts remain, so the job is not dead");
    }

    // Simulate the backoff elapsing rather than sleeping in a test.
    fixture
        .storage
        .raw_conn()
        .execute("UPDATE queue SET run_after = 0 WHERE id = ?1", [job_id])
        .unwrap();
    let claimed_again = fixture
        .storage
        .queue_claim("worker-b", 60)
        .unwrap()
        .unwrap();
    assert_eq!(claimed_again.id, job_id);
    assert_eq!(claimed_again.attempts, 2);
    assert_eq!(
        claimed_again.claimed_by, "worker-b",
        "a new claim records its own worker"
    );
    assert_ne!(
        claimed_again.claim_token, claimed.claim_token,
        "every claim uses a fresh token"
    );
    // Claiming clears the error from the previous attempt.
    let cleared: Option<String> = fixture
        .storage
        .raw_conn()
        .query_row(
            "SELECT last_error FROM queue WHERE id = ?1",
            [job_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(cleared, None);
}

#[test]
fn queue_complete_removes_the_job() {
    let fixture = fixture();
    let account_id = new_account(&fixture.storage);
    let message_id = seed_message(&fixture.storage, account_id);
    fixture.storage.queue_enqueue(message_id, 0).unwrap();

    let claimed = fixture
        .storage
        .queue_claim("worker-a", 60)
        .unwrap()
        .unwrap();
    fixture
        .storage
        .queue_complete(&claimed.claim_token)
        .unwrap();
    assert_eq!(count(&fixture.storage, "SELECT COUNT(*) FROM queue"), 0);
    assert!(fixture
        .storage
        .queue_claim("worker-a", 60)
        .unwrap()
        .is_none());

    // A token that no longer owns a job is rejected, not silently ignored.
    let err = fixture
        .storage
        .queue_complete(&claimed.claim_token)
        .unwrap_err();
    assert!(matches!(err, StoreError::QueueClaim(_)), "got {err}");
}

#[test]
fn queue_stale_lease_can_be_reclaimed() {
    let fixture = fixture();
    let account_id = new_account(&fixture.storage);
    let message_id = seed_message(&fixture.storage, account_id);
    let job_id = fixture.storage.queue_enqueue(message_id, 0).unwrap();

    let claimed = fixture
        .storage
        .queue_claim("worker-a", 60)
        .unwrap()
        .unwrap();
    assert_eq!(claimed.id, job_id);

    // Simulate a worker that died mid-delivery: its claim is older than the
    // lease, so another worker must be able to take the job over.
    fixture
        .storage
        .raw_conn()
        .execute(
            "UPDATE queue SET claimed_at = claimed_at - 600 WHERE id = ?1",
            [job_id],
        )
        .unwrap();
    let recovered = fixture
        .storage
        .queue_claim("worker-b", 60)
        .unwrap()
        .expect("an expired lease must be reclaimable");
    assert_eq!(recovered.id, job_id);
    assert_eq!(recovered.attempts, 2);
    assert_eq!(recovered.claimed_by, "worker-b");
    assert_ne!(recovered.claim_token, claimed.claim_token);

    // The worker that lost the lease can no longer report on the job.
    let err = fixture
        .storage
        .queue_fail(&claimed.claim_token, "late failure", 0)
        .unwrap_err();
    assert!(matches!(err, StoreError::QueueClaim(_)), "got {err}");
}

#[test]
fn queue_reclaims_a_crashed_final_attempt_and_dead_letters_it() {
    let fixture = fixture();
    let account_id = new_account(&fixture.storage);
    let message_id = seed_message(&fixture.storage, account_id);
    let job_id = fixture.storage.queue_enqueue(message_id, 0).unwrap();
    let max_attempts: i64 = fixture
        .storage
        .raw_conn()
        .query_row(
            "SELECT max_attempts FROM queue WHERE id = ?1",
            [job_id],
            |row| row.get(0),
        )
        .unwrap();

    // A worker that died holding its **final** attempt: the row has spent every
    // attempt it had, its claim token belongs to a process that no longer
    // exists, and the lease has long expired. Written straight to the row so the
    // test does not sleep through a lease.
    fixture
        .storage
        .raw_conn()
        .execute(
            "UPDATE queue
                SET attempts = max_attempts,
                    claim_token = 'orphaned',
                    claimed_by = 'dead-worker',
                    claimed_at = unixepoch() - 99999
              WHERE id = ?1",
            [job_id],
        )
        .unwrap();

    // Lease expiry is the queue's crash recovery, so the orphan must come back:
    // without that reclaim no live worker can dead-letter it, because
    // `queue_fail` — the only writer of `status = 'dead'` — needs a live token.
    let reclaimed = fixture
        .storage
        .queue_claim("fresh-worker", 300)
        .unwrap()
        .expect("an expired claim at max_attempts must be reclaimable");
    assert_eq!(reclaimed.id, job_id);
    assert_eq!(reclaimed.max_attempts, max_attempts);
    assert_eq!(
        reclaimed.attempts,
        max_attempts + 1,
        "the reclaim is one more attempt, so the row overspends its budget"
    );
    assert!(
        reclaimed.attempts >= reclaimed.max_attempts,
        "the reclaim carries no delivery budget left, which is how the worker \
         recognises an orphan and dead-letters it instead of delivering"
    );

    // Dead-lettering is the only terminal state left for a spent job, and it must
    // be visible in the operator's replay list.
    let reason = "worker died holding the final attempt; dead-lettered on reclaim";
    fixture
        .storage
        .queue_fail(&reclaimed.claim_token, reason, 0)
        .unwrap();
    assert_eq!(
        fixture.storage.list_dead(10).unwrap(),
        vec![DeadJob {
            message_id,
            last_error: reason.to_string(),
            attempts: max_attempts + 1,
        }],
        "a crashed final attempt must end in the dead-letter list, never in limbo"
    );
    assert!(
        fixture
            .storage
            .queue_claim("fresh-worker", 300)
            .unwrap()
            .is_none(),
        "a dead-lettered job is never claimable again"
    );
}

#[test]
fn queue_dead_letters_a_job_after_max_attempts() {
    let fixture = fixture();
    let account_id = new_account(&fixture.storage);
    let message_id = seed_message(&fixture.storage, account_id);
    fixture.storage.queue_enqueue(message_id, 0).unwrap();
    let max_attempts: i64 = fixture
        .storage
        .raw_conn()
        .query_row("SELECT max_attempts FROM queue", [], |row| row.get(0))
        .unwrap();
    assert!(max_attempts > 1, "the default retry budget must be usable");

    for attempt in 1..=max_attempts {
        let claimed = fixture
            .storage
            .queue_claim("worker-a", 60)
            .unwrap()
            .unwrap_or_else(|| panic!("attempt {attempt} must be claimable"));
        assert_eq!(claimed.attempts, attempt);
        // Zero backoff: the job is due again as soon as it is released.
        fixture
            .storage
            .queue_fail(&claimed.claim_token, "451 greylisted", 0)
            .unwrap();
    }

    assert!(
        fixture
            .storage
            .queue_claim("worker-a", 60)
            .unwrap()
            .is_none(),
        "an exhausted job must never be claimed again"
    );
    assert_eq!(
        fixture.storage.list_dead(10).unwrap(),
        vec![DeadJob {
            message_id,
            last_error: "451 greylisted".to_string(),
            attempts: max_attempts,
        }],
        "the dead letter keeps the last error and the attempt count"
    );
    assert!(fixture.storage.list_dead(0).unwrap().len() <= 1);
}

// -------------------------------------------------------------- events / audit

#[test]
fn events_are_listed_in_insertion_order() {
    let fixture = fixture();
    let account_id = new_account(&fixture.storage);
    let message_id = seed_message(&fixture.storage, account_id);

    fixture
        .storage
        .record_event(message_id, "queued", "run_after=0")
        .unwrap();
    fixture
        .storage
        .record_event(message_id, "sent", "250 2.0.0 OK")
        .unwrap();
    fixture
        .storage
        .record_event(message_id, "delivered", "")
        .unwrap();

    let events = fixture.storage.list_events(message_id).unwrap();
    assert_eq!(events.len(), 3);
    let kinds: Vec<&str> = events.iter().map(|(kind, _, _)| kind.as_str()).collect();
    assert_eq!(kinds, vec!["queued", "sent", "delivered"]);
    assert_eq!(events[1].1, "250 2.0.0 OK");
    assert!(
        events.iter().all(|(_, _, at)| !at.is_empty()),
        "timestamps come from the database clock"
    );

    let other_message = seed_message(&fixture.storage, account_id);
    assert!(fixture
        .storage
        .list_events(other_message)
        .unwrap()
        .is_empty());

    // An empty event kind is not a representable event.
    let err = fixture
        .storage
        .record_event(message_id, "", "no kind")
        .unwrap_err();
    assert!(matches!(err, StoreError::Sqlite(_)), "got {err}");
}

#[test]
fn audit_appends_one_row_per_action() {
    let fixture = fixture();
    fixture
        .storage
        .audit("ops@example.com", "api_key.create", "name=ci")
        .unwrap();
    fixture
        .storage
        .audit("ops@example.com", "api_key.revoke", "id=1")
        .unwrap();
    assert_eq!(count(&fixture.storage, "SELECT COUNT(*) FROM audit"), 2);
}

// --------------------------------------------------------- totp / templates

#[test]
fn totp_secret_upserts_per_account() {
    let fixture = fixture();
    let account_id = new_account(&fixture.storage);
    assert_eq!(fixture.storage.get_totp_secret(account_id).unwrap(), None);

    fixture
        .storage
        .set_totp_secret(account_id, b"wrapped-v1")
        .unwrap();
    assert_eq!(
        fixture.storage.get_totp_secret(account_id).unwrap(),
        Some(b"wrapped-v1".to_vec())
    );

    fixture
        .storage
        .set_totp_secret(account_id, b"wrapped-v2")
        .unwrap();
    assert_eq!(
        fixture.storage.get_totp_secret(account_id).unwrap(),
        Some(b"wrapped-v2".to_vec())
    );
    assert_eq!(
        count(&fixture.storage, "SELECT COUNT(*) FROM totp_secrets"),
        1,
        "one secret per account"
    );
}

#[test]
fn templates_are_unique_per_account_and_name() {
    let fixture = fixture();
    let account_id = new_account(&fixture.storage);
    let other_account = fixture
        .storage
        .create_account(&addr("other@example.com"))
        .unwrap();
    assert_eq!(
        fixture.storage.get_template(account_id, "welcome").unwrap(),
        None
    );

    fixture
        .storage
        .put_template(account_id, "welcome", "Hi {{name}}", "<p>Hi</p>", "Hi")
        .unwrap();
    fixture
        .storage
        .put_template(account_id, "welcome", "Hello {{name}}", "<p>Hey</p>", "Hey")
        .unwrap();
    let template = fixture
        .storage
        .get_template(account_id, "welcome")
        .unwrap()
        .expect("template exists");
    assert_eq!(template.account_id, account_id);
    assert_eq!(template.name, "welcome");
    assert_eq!(template.subject_tpl, "Hello {{name}}");
    assert_eq!(template.html_tpl, "<p>Hey</p>");
    assert_eq!(template.text_tpl, "Hey");
    assert!(!template.updated_at.is_empty());
    assert_eq!(
        count(&fixture.storage, "SELECT COUNT(*) FROM templates"),
        1,
        "re-putting the same name must update, not duplicate"
    );

    // Same name, different account: a separate row.
    fixture
        .storage
        .put_template(other_account, "welcome", "Other", "", "")
        .unwrap();
    assert_eq!(count(&fixture.storage, "SELECT COUNT(*) FROM templates"), 2);
    assert_eq!(
        fixture
            .storage
            .get_template(other_account, "welcome")
            .unwrap()
            .unwrap()
            .subject_tpl,
        "Other"
    );
}

#[test]
fn templates_store_a_description_and_stay_unlimited() {
    let fixture = fixture();
    let account_id = new_account(&fixture.storage);

    for index in 0..40 {
        fixture
            .storage
            .put_template_with_description(
                account_id,
                &format!("template-{index}"),
                &format!("What template {index} is for"),
                "Hi {{name}}",
                "<p>Hi {{name}}</p>",
                "Hi {{name}}",
            )
            .unwrap();
    }
    let template = fixture
        .storage
        .get_template(account_id, "template-7")
        .unwrap()
        .expect("template exists");
    assert_eq!(template.description, "What template 7 is for");
    assert_eq!(
        count(
            &fixture.storage,
            &format!("SELECT COUNT(*) FROM templates WHERE account_id = {account_id}")
        ),
        40,
        "creating templates must never hit a cap"
    );

    // Re-putting the same name updates in place, description included.
    fixture
        .storage
        .put_template_with_description(account_id, "template-7", "Rewritten", "Hi", "", "")
        .unwrap();
    let updated = fixture
        .storage
        .get_template(account_id, "template-7")
        .unwrap()
        .expect("template exists");
    assert_eq!(updated.description, "Rewritten");
    assert_eq!(
        count(&fixture.storage, "SELECT COUNT(*) FROM templates"),
        40
    );

    // The description-less form still works and leaves an empty description.
    fixture
        .storage
        .put_template(account_id, "plain", "Hi", "", "")
        .unwrap();
    assert_eq!(
        fixture
            .storage
            .get_template(account_id, "plain")
            .unwrap()
            .expect("template exists")
            .description,
        ""
    );
}

// ---------------------------------------------------------------- drafts

fn new_draft(subject: &str) -> NewDraft {
    NewDraft {
        from_addr: "Dana <dana@example.com>".to_string(),
        to_addrs: vec!["carol@example.org".to_string()],
        cc_addrs: Vec::new(),
        bcc_addrs: vec!["secret@example.org".to_string()],
        subject: Some(subject.to_string()),
        body_html: Some("<p>still writing</p>".to_string()),
        body_text: Some("still writing".to_string()),
        attachments: vec![serde_json::json!({"filename": "notes.txt", "content": "aGVsbG8="})],
        tags: vec!["billing".to_string()],
    }
}

#[test]
fn drafts_are_created_updated_listed_and_deleted() {
    let fixture = fixture();
    let account_id = new_account(&fixture.storage);
    let other_account = fixture
        .storage
        .create_account(&addr("other@example.com"))
        .unwrap();

    assert_eq!(fixture.storage.count_drafts(account_id).unwrap(), 0);
    let draft_id = fixture
        .storage
        .create_draft(account_id, "drf_0000000000000001", &new_draft("First"))
        .unwrap();
    assert!(draft_id > 0);

    let stored = fixture
        .storage
        .get_draft("drf_0000000000000001", account_id)
        .unwrap()
        .expect("draft exists");
    assert_eq!(stored.public_id, "drf_0000000000000001");
    assert_eq!(stored.subject.as_deref(), Some("First"));
    assert_eq!(stored.body_html.as_deref(), Some("<p>still writing</p>"));
    assert_eq!(stored.to_addrs, vec!["carol@example.org".to_string()]);
    assert_eq!(stored.bcc_addrs, vec!["secret@example.org".to_string()]);
    assert_eq!(stored.tags, vec!["billing".to_string()]);
    assert_eq!(
        stored.attachments[0]["filename"], "notes.txt",
        "attachment JSON round-trips untouched"
    );
    assert!(!stored.updated_at.is_empty());

    // A draft is account-scoped: another account cannot read or replace it.
    assert!(fixture
        .storage
        .get_draft("drf_0000000000000001", other_account)
        .unwrap()
        .is_none());
    assert!(!fixture
        .storage
        .update_draft("drf_0000000000000001", other_account, &new_draft("Hijack"))
        .unwrap());
    assert!(!fixture
        .storage
        .delete_draft("drf_0000000000000001", other_account)
        .unwrap());

    // Updating replaces the contents and bumps `updated_at`.
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let mut updated_draft = new_draft("Renamed");
    updated_draft.to_addrs = vec!["erin@example.org".to_string()];
    updated_draft.attachments = Vec::new();
    assert!(fixture
        .storage
        .update_draft("drf_0000000000000001", account_id, &updated_draft)
        .unwrap());
    let updated = fixture
        .storage
        .get_draft("drf_0000000000000001", account_id)
        .unwrap()
        .expect("draft exists");
    assert_eq!(updated.subject.as_deref(), Some("Renamed"));
    assert_eq!(updated.to_addrs, vec!["erin@example.org".to_string()]);
    assert!(
        updated.attachments.is_empty(),
        "an update replaces the list"
    );
    assert!(
        updated.updated_at > stored.updated_at,
        "{} must be newer than {}",
        updated.updated_at,
        stored.updated_at
    );

    // Listing is newest-save first and paginates.
    fixture
        .storage
        .create_draft(account_id, "drf_0000000000000002", &new_draft("Second"))
        .unwrap();
    let listed = fixture.storage.list_drafts(account_id, 10, 0).unwrap();
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0].public_id, "drf_0000000000000002");
    let page = fixture.storage.list_drafts(account_id, 1, 0).unwrap();
    assert_eq!(page.len(), 1, "limit is honoured");
    assert_eq!(page[0].public_id, "drf_0000000000000002");
    assert_eq!(
        fixture
            .storage
            .list_drafts(other_account, 10, 0)
            .unwrap()
            .len(),
        0,
        "another account sees nothing"
    );
    assert_eq!(fixture.storage.count_drafts(account_id).unwrap(), 2);

    assert!(fixture
        .storage
        .delete_draft("drf_0000000000000001", account_id)
        .unwrap());
    assert!(!fixture
        .storage
        .delete_draft("drf_0000000000000001", account_id)
        .unwrap());
    assert!(fixture
        .storage
        .get_draft("drf_0000000000000001", account_id)
        .unwrap()
        .is_none());
    assert_eq!(fixture.storage.count_drafts(account_id).unwrap(), 1);
}

/// The migrations really created what this feature needs.
#[test]
fn migration_0007_and_0008_created_the_drafts_table_and_the_description_column() {
    let fixture = fixture();
    assert_eq!(count(&fixture.storage, "SELECT COUNT(*) FROM drafts"), 0);
    assert!(
        MIGRATIONS
            .iter()
            .any(|m| m.contains("CREATE TABLE IF NOT EXISTS drafts")),
        "migration 0007 must create the drafts table"
    );
    assert!(
        MIGRATIONS
            .iter()
            .any(|m| m.contains("ALTER TABLE templates ADD COLUMN description")),
        "migration 0008 must add the description column"
    );
    // The column is queryable and defaults to an empty string, so a row written
    // without it (as an older build would) still reads back.
    let account_id = new_account(&fixture.storage);
    let conn = fixture.storage.raw_conn();
    conn.execute(
        "INSERT INTO templates (account_id, name, subject_tpl, html_tpl, text_tpl)
         VALUES (?1, 'legacy', '', '', '')",
        params![account_id],
    )
    .unwrap();
    let description: String = conn
        .query_row(
            "SELECT description FROM templates WHERE name = 'legacy'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(description, "");
}

// ------------------------------------------------------- sessions / 2fa enrollment

#[test]
fn accounts_are_found_by_normalized_email() {
    let fixture = fixture();
    let account_id = new_account(&fixture.storage);

    assert_eq!(
        fixture
            .storage
            .get_account_by_email("owner@example.com")
            .unwrap(),
        Some(account_id)
    );
    assert_eq!(
        fixture
            .storage
            .get_account_by_email("nobody@example.com")
            .unwrap(),
        None
    );
}

#[test]
fn sessions_are_looked_up_live_and_die_on_expiry_or_revocation() {
    let fixture = fixture();
    let account_id = new_account(&fixture.storage);

    let expires_at = fixture
        .storage
        .create_session("sess_0000000000000001", account_id, "phc$hash", 3600)
        .unwrap();
    assert!(!expires_at.is_empty(), "the row owns its expiry stamp");

    let row = fixture
        .storage
        .get_session_by_id("sess_0000000000000001")
        .unwrap()
        .expect("live session");
    assert_eq!(row.account_id, account_id);
    assert_eq!(row.token_hash, "phc$hash");
    assert_eq!(row.expires_at, expires_at);
    assert!(!row.created_at.is_empty());

    // Unknown ids are absent, not an error.
    assert_eq!(
        fixture
            .storage
            .get_session_by_id("sess_deadbeefdeadbeef")
            .unwrap(),
        None
    );

    // A session that has already expired is invisible to lookup, which is what
    // makes "no row" mean "not authenticated".
    fixture
        .storage
        .create_session("sess_0000000000000002", account_id, "phc$old", 0)
        .unwrap();
    assert_eq!(
        fixture
            .storage
            .get_session_by_id("sess_0000000000000002")
            .unwrap(),
        None,
        "an expired session must not authenticate"
    );

    fixture
        .storage
        .revoke_session("sess_0000000000000001")
        .unwrap();
    assert_eq!(
        fixture
            .storage
            .get_session_by_id("sess_0000000000000001")
            .unwrap(),
        None
    );
    assert!(matches!(
        fixture.storage.revoke_session("sess_0000000000000001"),
        Err(StoreError::NotFound)
    ));
    assert_eq!(
        count(&fixture.storage, "SELECT COUNT(*) FROM sessions"),
        2,
        "revocation marks the row, it does not delete it"
    );
}

#[test]
fn one_account_can_revoke_every_session_but_the_current_one() {
    let fixture = fixture();
    let account_id = new_account(&fixture.storage);
    let other_account = fixture
        .storage
        .create_account(&addr("other@example.com"))
        .unwrap();
    for id in [
        "sess_0000000000000001",
        "sess_0000000000000002",
        "sess_0000000000000003",
    ] {
        fixture
            .storage
            .create_session(id, account_id, "phc$hash", 3600)
            .unwrap();
    }
    fixture
        .storage
        .create_session("sess_0000000000000009", other_account, "phc$hash", 3600)
        .unwrap();

    let revoked = fixture
        .storage
        .revoke_all_account_sessions(account_id, Some("sess_0000000000000001"))
        .unwrap();
    assert_eq!(revoked, 2);
    assert!(
        fixture
            .storage
            .get_session_by_id("sess_0000000000000001")
            .unwrap()
            .is_some(),
        "the session that asked to revoke the others keeps working"
    );
    assert_eq!(
        count(
            &fixture.storage,
            "SELECT COUNT(*) FROM sessions WHERE revoked_at IS NOT NULL"
        ),
        2
    );
    assert!(
        fixture
            .storage
            .get_session_by_id("sess_0000000000000009")
            .unwrap()
            .is_some(),
        "another account's sessions are untouched"
    );

    // Without an exception every session of the account goes.
    assert_eq!(
        fixture
            .storage
            .revoke_all_account_sessions(account_id, None)
            .unwrap(),
        1
    );
    assert_eq!(
        fixture
            .storage
            .get_session_by_id("sess_0000000000000001")
            .unwrap(),
        None
    );
}

#[test]
fn totp_enrollment_upserts_and_only_confirms_with_codes() {
    let fixture = fixture();
    let account_id = new_account(&fixture.storage);
    assert_eq!(
        fixture.storage.get_totp_enrollment(account_id).unwrap(),
        None
    );

    fixture
        .storage
        .set_totp_enrollment(account_id, b"wrapped-secret")
        .unwrap();
    let enrollment = fixture
        .storage
        .get_totp_enrollment(account_id)
        .unwrap()
        .expect("enrollment row");
    assert_eq!(enrollment.secret_wrapped, b"wrapped-secret".to_vec());
    assert!(
        !enrollment.confirmed,
        "a fresh enrollment is not active yet"
    );
    assert_eq!(enrollment.last_used_step, None);
    assert!(enrollment.recovery_codes.is_empty());
    assert_eq!(enrollment.enrolled_at, None);

    // Re-enrolling replaces the secret and drops any earlier confirmation.
    fixture
        .storage
        .set_totp_enrollment(account_id, b"wrapped-secret-v2")
        .unwrap();
    assert_eq!(
        fixture
            .storage
            .get_totp_enrollment(account_id)
            .unwrap()
            .unwrap()
            .secret_wrapped,
        b"wrapped-secret-v2".to_vec()
    );
    assert_eq!(
        count(&fixture.storage, "SELECT COUNT(*) FROM totp_enrollments"),
        1
    );

    fixture
        .storage
        .confirm_totp(
            account_id,
            &["phc$code1".to_string(), "phc$code2".to_string()],
            500,
        )
        .unwrap();
    let confirmed = fixture
        .storage
        .get_totp_enrollment(account_id)
        .unwrap()
        .expect("confirmed row");
    assert!(confirmed.confirmed);
    assert_eq!(confirmed.last_used_step, Some(500));
    assert_eq!(
        confirmed.recovery_codes,
        vec!["phc$code1".to_string(), "phc$code2".to_string()]
    );
    assert!(
        confirmed.enrolled_at.is_some(),
        "confirmation stamps the enrollment"
    );

    // Confirming without an enrollment in progress is a missing row, not a
    // silent success.
    let untouched = fixture
        .storage
        .create_account(&addr("other@example.com"))
        .unwrap();
    assert!(matches!(
        fixture.storage.confirm_totp(untouched, &[], 1),
        Err(StoreError::NotFound)
    ));
}

#[test]
fn last_used_step_rejects_replays_atomically() {
    let fixture = fixture();
    let account_id = new_account(&fixture.storage);
    fixture
        .storage
        .set_totp_enrollment(account_id, b"wrapped-secret")
        .unwrap();
    fixture.storage.confirm_totp(account_id, &[], 100).unwrap();

    assert!(
        !fixture.storage.set_totp_last_step(account_id, 100).unwrap(),
        "the step already used must be refused"
    );
    assert!(!fixture.storage.set_totp_last_step(account_id, 99).unwrap());
    assert!(fixture.storage.set_totp_last_step(account_id, 101).unwrap());
    assert_eq!(
        fixture
            .storage
            .get_totp_enrollment(account_id)
            .unwrap()
            .unwrap()
            .last_used_step,
        Some(101)
    );
    assert!(!fixture.storage.set_totp_last_step(account_id, 101).unwrap());
    assert!(fixture.storage.set_totp_last_step(account_id, 102).unwrap());
}

#[test]
fn recovery_codes_burn_exactly_once() {
    let fixture = fixture();
    let account_id = new_account(&fixture.storage);
    fixture
        .storage
        .set_totp_enrollment(account_id, b"wrapped-secret")
        .unwrap();
    fixture
        .storage
        .confirm_totp(
            account_id,
            &[
                "phc$one".to_string(),
                "phc$two".to_string(),
                "phc$three".to_string(),
            ],
            1,
        )
        .unwrap();

    assert!(fixture.storage.burn_recovery_code(account_id, 1).unwrap());
    assert_eq!(
        fixture
            .storage
            .get_totp_enrollment(account_id)
            .unwrap()
            .unwrap()
            .recovery_codes,
        vec!["phc$one".to_string(), "phc$three".to_string()],
        "only the used code is removed"
    );

    assert!(
        !fixture.storage.burn_recovery_code(account_id, 7).unwrap(),
        "an out-of-range index burns nothing"
    );
    // The array shrank, so the surviving codes keep burning by index until it
    // is empty; an empty list has nothing left to spend.
    assert!(fixture.storage.burn_recovery_code(account_id, 1).unwrap());
    assert!(fixture.storage.burn_recovery_code(account_id, 0).unwrap());
    assert!(
        !fixture.storage.burn_recovery_code(account_id, 0).unwrap(),
        "a burned-out list must reject rather than echo success"
    );
    assert_eq!(
        fixture
            .storage
            .get_totp_enrollment(account_id)
            .unwrap()
            .unwrap()
            .recovery_codes,
        Vec::<String>::new()
    );
    assert_eq!(
        count(&fixture.storage, "SELECT COUNT(*) FROM totp_enrollments"),
        1
    );
}

#[test]
fn revoking_totp_removes_the_enrollment() {
    let fixture = fixture();
    let account_id = new_account(&fixture.storage);
    fixture
        .storage
        .set_totp_enrollment(account_id, b"wrapped-secret")
        .unwrap();
    fixture.storage.confirm_totp(account_id, &[], 1).unwrap();

    fixture.storage.revoke_totp(account_id).unwrap();
    assert_eq!(
        fixture.storage.get_totp_enrollment(account_id).unwrap(),
        None
    );
    assert_eq!(
        count(&fixture.storage, "SELECT COUNT(*) FROM totp_enrollments"),
        0
    );
    // Revoking nothing is a no-op, not an error: disable must be idempotent.
    fixture.storage.revoke_totp(account_id).unwrap();
}

// --------------------------------------------------------------- dkim keys

/// AAD the service uses for a domain's sealed private key: `pigeon-api`'s
/// `aad::dkim_key`. Pinned here as a literal on purpose — the store test must
/// not import the API crate, and the string is a wire format.
fn dkim_aad(domain: &str) -> String {
    format!("dkim:{domain}")
}

/// The store's job is narrow: hand back exactly the wrapped bytes it was given,
/// so the caller's seal/unseal roundtrip survives persistence. This seals a
/// PKCS#8 private key under the master key, stores it, reads it back and unseals
/// it — the whole path the worker runs on every send.
#[test]
fn dkim_key_roundtrips_sealed_under_the_master_key() {
    let fixture = fixture();
    let master = MasterKey::parse(&[3u8; 32]).expect("master key");
    let domain = "example.com";
    let aad = dkim_aad(domain);
    let pkcs8 = b"pretend-this-is-a-pkcs8-private-key";
    let dns = "v=DKIM1; k=rsa; p=QUJD";

    // Seal the private key with a fresh content key and wrap that key under the
    // master key: the store never sees plaintext key material.
    let content_key = generate_content_key();
    let sealed = seal_content(&content_key, pkcs8, aad.as_bytes()).expect("seal");
    let wrapped = master
        .wrap_content_key(&content_key, aad.as_bytes())
        .expect("wrap");

    fixture
        .storage
        .put_dkim_key(domain, "pigeon", &sealed, dns)
        .expect("put");

    let (selector, stored, stored_dns) = fixture
        .storage
        .get_dkim_key(domain)
        .expect("get")
        .expect("the row exists");
    assert_eq!(selector, "pigeon");
    assert_eq!(stored_dns, dns);
    assert_eq!(stored, sealed, "the store must not alter the wrapped blob");

    // Unseal: the bytes that come back out are the bytes that went in.
    let unwrapped_key = master
        .unwrap_content_key(&wrapped, aad.as_bytes())
        .expect("unwrap");
    let opened = open_content(&unwrapped_key, &stored, aad.as_bytes()).expect("open");
    assert_eq!(opened, pkcs8);
}

#[test]
fn dkim_key_for_an_unknown_domain_is_none_not_an_error() {
    let fixture = fixture();
    assert!(fixture
        .storage
        .get_dkim_key("nobody.example")
        .expect("lookup is not an error")
        .is_none());
    assert!(fixture.storage.list_dkim_keys().expect("list").is_empty());
}

/// Keys are domain-scoped: putting the same domain twice rotates the single row
/// (a second identity for one selector would make the public record flap).
#[test]
fn putting_the_same_domain_rotates_the_existing_row() {
    let fixture = fixture();
    fixture
        .storage
        .put_dkim_key("example.com", "pigeon", b"old", "v=DKIM1; p=OLD")
        .expect("first put");
    fixture
        .storage
        .put_dkim_key("example.com", "pigeon2", b"new", "v=DKIM1; p=NEW")
        .expect("second put");

    let (selector, wrapped, dns) = fixture
        .storage
        .get_dkim_key("example.com")
        .expect("get")
        .expect("row");
    assert_eq!(selector, "pigeon2", "the selector rotates with the key");
    assert_eq!(wrapped, b"new");
    assert_eq!(dns, "v=DKIM1; p=NEW");
    assert_eq!(
        fixture.storage.list_dkim_keys().expect("list").len(),
        1,
        "one row per domain, never two identities"
    );
}

#[test]
fn dkim_keys_are_isolated_per_domain_and_listed_oldest_first() {
    let fixture = fixture();
    for (domain, dns) in [("a.example", "v=DKIM1; p=A"), ("b.example", "v=DKIM1; p=B")] {
        fixture
            .storage
            .put_dkim_key(domain, "pigeon", domain.as_bytes(), dns)
            .expect("put");
    }

    assert_eq!(
        fixture
            .storage
            .get_dkim_key("a.example")
            .expect("get")
            .expect("row")
            .2,
        "v=DKIM1; p=A"
    );
    assert_eq!(
        fixture
            .storage
            .get_dkim_key("b.example")
            .expect("get")
            .expect("row")
            .2,
        "v=DKIM1; p=B"
    );

    let listed = fixture.storage.list_dkim_keys().expect("list");
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0].0, "a.example");
    assert_eq!(listed[1].0, "b.example");
    // The listing carries no key material.
    assert_eq!(listed[0].1, "pigeon");
    assert_eq!(listed[0].2, "v=DKIM1; p=A");
}

/// The migration really created the table (a fresh file gets it, and reopening
/// does not re-run it).
#[test]
fn the_dkim_keys_table_and_its_unique_domain_exist() {
    let fixture = fixture();
    assert_eq!(count(&fixture.storage, "SELECT COUNT(*) FROM dkim_keys"), 0);
    assert!(
        MIGRATIONS
            .iter()
            .any(|m| m.contains("CREATE TABLE IF NOT EXISTS dkim_keys")),
        "migration 0006 must create the table"
    );
    let unique = count(
        &fixture.storage,
        "SELECT COUNT(*) FROM pragma_index_list('dkim_keys') WHERE \"unique\" = 1",
    );
    assert!(unique >= 1, "domain must be unique");
}

// ---------------------------------------------------------------------------
// Multi-tenant: organizations, roles, invitations and catch-all rules
// ---------------------------------------------------------------------------

#[test]
fn the_multi_tenant_migration_adds_orgs_invitations_and_catchall_rules() {
    let fixture = fixture();
    for table in ["orgs", "invitations", "catchall_rules"] {
        assert_eq!(
            count(&fixture.storage, &format!("SELECT COUNT(*) FROM {table}")),
            0,
            "{table} must exist and be empty on a fresh database"
        );
    }
    // The three columns `0009` adds to `accounts`, with the defaults that keep an
    // existing single account working: personal workspace (`org_id IS NULL`) and
    // role `owner`.
    let account_id = new_account(&fixture.storage);
    let row: (Option<i64>, String, String) = fixture
        .storage
        .raw_conn()
        .query_row(
            "SELECT org_id, role, display_name FROM accounts WHERE id = ?1",
            [account_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .expect("account columns");
    assert_eq!(row, (None, "owner".to_string(), String::new()));
    assert!(MIGRATIONS
        .iter()
        .any(|m| m.contains("CREATE TABLE IF NOT EXISTS orgs")));
    assert!(MIGRATIONS
        .iter()
        .any(|m| m.contains("CREATE TABLE IF NOT EXISTS invitations")));
    assert!(MIGRATIONS
        .iter()
        .any(|m| m.contains("CREATE TABLE IF NOT EXISTS catchall_rules")));
}

#[test]
fn orgs_are_created_listed_renamed_and_deleted_only_when_empty() {
    let fixture = fixture();
    let account_id = new_account(&fixture.storage);

    let org_id = fixture
        .storage
        .create_org("Acme")
        .expect("create organization");
    assert_eq!(fixture.storage.get_org(org_id).expect("load").name, "Acme");
    assert_eq!(fixture.storage.list_orgs().expect("list").len(), 1);
    assert!(
        !fixture
            .storage
            .get_org(org_id)
            .expect("load")
            .created_at
            .is_empty(),
        "the database stamps the creation time"
    );

    fixture
        .storage
        .rename_org(org_id, "  Acme Corp  ")
        .expect("rename");
    assert_eq!(
        fixture.storage.get_org(org_id).expect("load").name,
        "Acme Corp",
        "names are trimmed"
    );

    // An empty name is refused, never repaired.
    assert!(matches!(
        fixture.storage.rename_org(org_id, "   "),
        Err(StoreError::InvalidArgument(_))
    ));
    assert!(matches!(
        fixture.storage.create_org(""),
        Err(StoreError::InvalidArgument(_))
    ));
    assert!(matches!(
        fixture.storage.get_org(org_id + 1),
        Err(StoreError::NotFound)
    ));
    assert!(matches!(
        fixture.storage.rename_org(org_id + 1, "Ghost"),
        Err(StoreError::NotFound)
    ));

    // Membership is what keeps the organization alive.
    fixture
        .storage
        .create_member_account(&addr("dana@example.com"), "Dana", org_id, OrgRole::Member)
        .expect("member");
    assert!(matches!(
        fixture.storage.delete_org(org_id),
        Err(StoreError::Conflict)
    ));

    // Move the only member out (a personal workspace) and the delete succeeds.
    fixture
        .storage
        .raw_conn()
        .execute(
            "UPDATE accounts SET org_id = NULL WHERE org_id = ?1",
            [org_id],
        )
        .expect("detach members");
    fixture
        .storage
        .delete_org(org_id)
        .expect("delete empty org");
    assert!(fixture.storage.list_orgs().expect("list").is_empty());
    assert!(matches!(
        fixture.storage.delete_org(org_id),
        Err(StoreError::NotFound)
    ));
    // The account itself survived: deleting a team never deletes mailboxes.
    let (_, email) = fixture.storage.get_account(account_id).expect("account");
    assert_eq!(email.to_string(), "owner@example.com");
}

#[test]
fn org_listings_are_scoped_to_the_caller_and_ordered() {
    let fixture = fixture();
    let owner = new_account(&fixture.storage);
    let other = fixture
        .storage
        .create_account(&addr("other@example.com"))
        .expect("account");

    let first = fixture.storage.create_org("First").expect("org");
    let second = fixture.storage.create_org("Second").expect("org");
    fixture
        .storage
        .raw_conn()
        .execute(
            "UPDATE accounts SET org_id = ?2 WHERE id = ?1",
            params![owner, second],
        )
        .expect("join second");

    assert_eq!(
        fixture
            .storage
            .list_orgs_for_account(owner)
            .expect("listing")
            .iter()
            .map(|org| org.id)
            .collect::<Vec<_>>(),
        vec![second]
    );
    assert!(
        fixture
            .storage
            .list_orgs_for_account(other)
            .expect("listing")
            .is_empty(),
        "an account with no organization belongs to none"
    );
    assert_eq!(
        fixture.storage.list_orgs().expect("all").len(),
        2,
        "the operator listing sees every organization, including the empty one"
    );
    assert_eq!(
        fixture
            .storage
            .get_account_membership(owner)
            .expect("membership"),
        (Some(second), OrgRole::Owner),
        "the migration's default role is owner"
    );
    assert_eq!(
        fixture
            .storage
            .get_account_membership(other)
            .expect("membership"),
        (None, OrgRole::Owner),
        "a personal workspace is owned by its only account"
    );
    assert!(matches!(
        fixture.storage.get_account_membership(owner + other + 100),
        Err(StoreError::NotFound)
    ));
    assert!(fixture.storage.get_org(first).is_ok());
}

#[test]
fn member_accounts_join_their_org_in_the_same_insert() {
    let fixture = fixture();
    let org_id = fixture.storage.create_org("Acme").expect("org");
    let member = fixture
        .storage
        .create_member_account(
            &addr("Dana@Example.com"),
            "  Dana  ",
            org_id,
            OrgRole::Admin,
        )
        .expect("member");

    let members = fixture.storage.list_org_accounts(org_id).expect("members");
    assert_eq!(members.len(), 1);
    assert_eq!(members[0].account_id, member);
    assert_eq!(members[0].org_id, Some(org_id));
    assert_eq!(members[0].role, OrgRole::Admin);
    assert_eq!(members[0].display_name, "Dana", "display names are trimmed");
    assert_eq!(
        members[0].email, "Dana@example.com",
        "the stored address keeps the local part's case and lowercases the domain"
    );

    // The address stays globally unique: one mailbox, one account.
    assert!(matches!(
        fixture.storage.create_member_account(
            &addr("dana@example.com"),
            "Duplicate",
            org_id,
            OrgRole::Member
        ),
        Err(StoreError::Conflict)
    ));
    assert!(matches!(
        fixture.storage.create_member_account(
            &addr("new@example.com"),
            "New",
            org_id + 100,
            OrgRole::Member
        ),
        Err(StoreError::NotFound)
    ));
}

#[test]
fn roles_change_but_the_last_owner_of_an_org_stays_owner() {
    let fixture = fixture();
    let org_id = fixture.storage.create_org("Acme").expect("org");
    let first = fixture
        .storage
        .create_member_account(&addr("one@example.com"), "One", org_id, OrgRole::Owner)
        .expect("owner");
    let second = fixture
        .storage
        .create_member_account(&addr("two@example.com"), "Two", org_id, OrgRole::Member)
        .expect("member");

    assert!(matches!(
        fixture.storage.set_account_role(first, OrgRole::Admin),
        Err(StoreError::Conflict)
    ));
    assert_eq!(
        fixture
            .storage
            .get_account_membership(first)
            .expect("role")
            .1,
        OrgRole::Owner,
        "the refused demotion changed nothing"
    );

    // Promoting a second owner makes the demotion legal.
    fixture
        .storage
        .set_account_role(second, OrgRole::Owner)
        .expect("promote");
    fixture
        .storage
        .set_account_role(first, OrgRole::Admin)
        .expect("demote the first owner now that another owner exists");
    assert_eq!(
        fixture
            .storage
            .get_account_membership(first)
            .expect("role")
            .1,
        OrgRole::Admin
    );

    // Setting the role an account already holds is a no-op success.
    fixture
        .storage
        .set_account_role(first, OrgRole::Admin)
        .expect("idempotent");

    // A personal workspace is not an organization, so there is no team to leave
    // without an owner: the guard only protects real organizations, which is what
    // makes "create a team and become its owner" a legal move.
    let solo = new_account(&fixture.storage);
    fixture
        .storage
        .set_account_role(solo, OrgRole::Member)
        .expect("a personal workspace has no owner to strand");
    assert!(matches!(
        fixture
            .storage
            .set_account_role(solo + second + 100, OrgRole::Member),
        Err(StoreError::NotFound)
    ));

    fixture
        .storage
        .set_account_display_name(first, "  First Owner  ")
        .expect("display name");
    assert_eq!(
        fixture.storage.list_org_accounts(org_id).expect("members")[0].display_name,
        "First Owner"
    );
    assert!(matches!(
        fixture
            .storage
            .set_account_display_name(solo + second + 100, "Ghost"),
        Err(StoreError::NotFound)
    ));
}

#[test]
fn invitations_are_created_with_a_one_time_token_and_burn_on_accept() {
    let fixture = fixture();
    let org_id = fixture.storage.create_org("Acme").expect("org");
    let inviter = fixture
        .storage
        .create_member_account(&addr("owner@acme.com"), "Owner", org_id, OrgRole::Owner)
        .expect("owner");
    let invited = addr("dana@acme.com");

    let token = fixture
        .storage
        .create_invitation(org_id, &invited, OrgRole::Member, inviter)
        .expect("invitation");
    assert_eq!(token.len(), 43, "32 random bytes as unpadded base64url");
    assert!(
        token
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
        "base64url alphabet only: {token}"
    );

    // The hash, not the token, is what landed in the row.
    let stored: String = fixture
        .storage
        .raw_conn()
        .query_row("SELECT token_hash FROM invitations", [], |row| row.get(0))
        .expect("hash");
    assert_ne!(stored, token);
    assert!(stored.starts_with("$argon2"), "{stored}");

    let found = fixture
        .storage
        .get_invitation_by_token(&token)
        .expect("lookup")
        .expect("the pending invitation is found");
    assert_eq!(found.email, "dana@acme.com");
    assert_eq!(found.role, OrgRole::Member);
    assert_eq!(found.org_id, org_id);
    assert!(found.is_pending());
    assert!(
        fixture
            .storage
            .get_invitation_by_token("not-a-token")
            .expect("lookup")
            .is_none(),
        "an unknown token finds nothing"
    );
    assert!(fixture
        .storage
        .get_invitation_by_token("   ")
        .expect("lookup")
        .is_none());

    // Accepting burns the invitation and attaches the account.
    let account = fixture
        .storage
        .create_account(&invited)
        .expect("account exists before accepting");
    fixture
        .storage
        .accept_invitation(found.id, account)
        .expect("accept");
    assert_eq!(
        fixture
            .storage
            .get_account_membership(account)
            .expect("membership"),
        (Some(org_id), OrgRole::Member)
    );
    assert!(fixture
        .storage
        .get_invitation_by_token(&token)
        .expect("lookup")
        .is_none());
    assert!(matches!(
        fixture.storage.accept_invitation(found.id, account),
        Err(StoreError::Conflict)
    ));
    let listed = fixture.storage.list_invitations(org_id).expect("list");
    assert_eq!(listed.len(), 1);
    assert!(!listed[0].is_pending(), "the burned row keeps its history");
}

#[test]
fn a_wrong_invitation_token_costs_one_argon2_verification() {
    // Gitea #121: redemption used to Argon2-verify the presented token against
    // every live invitation (up to `MAX_INVITATION_SCAN`), so one unauthenticated
    // login could buy 256 KDFs. The prefix lookup makes a wrong token cost at
    // most one verify, however many invitations are pending.
    let fixture = fixture();
    let org_id = fixture.storage.create_org("Acme").expect("org");
    let inviter = fixture
        .storage
        .create_member_account(&addr("owner@acme.com"), "Owner", org_id, OrgRole::Owner)
        .expect("owner");
    let mut tokens = Vec::new();
    for index in 0..50 {
        let invited = addr(&format!("member{index}@acme.com"));
        tokens.push(
            fixture
                .storage
                .create_invitation(org_id, &invited, OrgRole::Member, inviter)
                .expect("invitation"),
        );
    }

    // The worst case for the prefixed path: the wrong token keeps a live prefix,
    // so the single candidate row really has to be hashed.
    let mut wrong = tokens[0].clone();
    let last = wrong.pop().expect("token is not empty");
    wrong.push(if last == 'A' { 'B' } else { 'A' });
    assert_eq!(
        invitation_token_prefix(&wrong),
        invitation_token_prefix(&tokens[0]),
        "the wrong token still carries a live lookup prefix"
    );

    invitation_kdf::reset();
    assert!(fixture
        .storage
        .get_invitation_by_token(&wrong)
        .expect("lookup")
        .is_none());
    assert_eq!(
        invitation_kdf::calls(),
        1,
        "one candidate row, one Argon2id verify"
    );

    // A token whose prefix matches nothing does not hash at all.
    invitation_kdf::reset();
    assert!(fixture
        .storage
        .get_invitation_by_token("not-a-real-invitation-token")
        .expect("lookup")
        .is_none());
    assert_eq!(
        invitation_kdf::calls(),
        0,
        "an unknown prefix resolves no candidate"
    );
}

#[test]
fn migration_0022_adds_the_invitation_prefix_and_legacy_tokens_still_redeem() {
    // A database created by an earlier build: migrations `0001`-`0021` applied,
    // with a pending invitation written before the prefix column existed. The
    // upgrade must add the column without stranding that token (bounded legacy
    // fallback), and invitations minted afterwards must store the prefix so the
    // lookup stays one row and one hash (Gitea #121 S2/S3).
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("legacy.db");
    let conn = rusqlite::Connection::open(&path).expect("open legacy db");
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS _migrations (
            id   INTEGER PRIMARY KEY,
            name TEXT UNIQUE NOT NULL
        )",
    )
    .expect("_migrations");
    // `MIGRATIONS[21]` is `0022`; everything before it is the pre-upgrade shape.
    for (index, sql) in MIGRATIONS.iter().enumerate().take(21) {
        conn.execute_batch(sql).expect("apply pre-0022 migration");
        conn.execute(
            "INSERT INTO _migrations (id, name) VALUES (?1, ?2)",
            params![(index + 1) as i64, format!("m{:04}", index + 1)],
        )
        .expect("record pre-0022 migration");
    }
    conn.execute_batch(
        "INSERT INTO accounts (email, email_norm) VALUES ('owner@acme.com', 'owner@acme.com');
         INSERT INTO orgs (name) VALUES ('Acme');",
    )
    .expect("legacy rows");
    let legacy_token = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    assert_eq!(legacy_token.len(), 43);
    conn.execute(
        "INSERT INTO invitations (org_id, email, role, token_hash, invited_by, expires_at)
         VALUES (1, 'dana@acme.com', 'member', ?1, 1, datetime('now', '+7 days'))",
        [hash_api_key(legacy_token).expect("hash")],
    )
    .expect("legacy invitation");
    assert_eq!(
        count_raw(
            &conn,
            "SELECT COUNT(*) FROM pragma_table_info('invitations') WHERE name = 'token_prefix'"
        ),
        0,
        "the pre-0022 shape has no prefix column"
    );

    // The upgrade itself: exactly the `0022` batch, recorded the way the runner
    // records it.
    conn.execute_batch(MIGRATIONS[21]).expect("apply 0022");
    conn.execute(
        "INSERT INTO _migrations (id, name) VALUES (22, 'm0022')",
        [],
    )
    .expect("record 0022");
    drop(conn);

    // The upgraded file opens through the normal store, with the column and the
    // partial index the prefix lookup needs.
    let storage = SqliteStorage::open(&path).expect("open upgraded db");
    assert_eq!(
        count(
            &storage,
            "SELECT COUNT(*) FROM pragma_table_info('invitations') WHERE name = 'token_prefix'"
        ),
        1,
        "`0022` adds the prefix column"
    );
    assert_eq!(
        count(
            &storage,
            "SELECT COUNT(*) FROM pragma_index_list('invitations') \
              WHERE name = 'idx_invitations_prefix'"
        ),
        1,
        "the partial prefix index exists"
    );

    // The token minted before the upgrade still redeems through the bounded
    // fallback scan.
    let found = storage
        .get_invitation_by_token(legacy_token)
        .expect("lookup")
        .expect("a NULL-prefix row still redeems after the upgrade");
    assert_eq!(found.email, "dana@acme.com");
    assert!(storage
        .get_invitation_by_token("another-wrong-token")
        .expect("lookup")
        .is_none());

    // New invitations always carry the prefix: it is derived from the token, and
    // the token itself never lands in the row.
    let token = storage
        .create_invitation(1, &addr("erin@acme.com"), OrgRole::Member, 1)
        .expect("invitation");
    let stored: Option<String> = storage
        .raw_conn()
        .query_row(
            "SELECT token_prefix FROM invitations WHERE email = 'erin@acme.com'",
            [],
            |row| row.get(0),
        )
        .expect("prefix");
    assert_eq!(
        stored.as_deref(),
        Some(invitation_token_prefix(&token)),
        "the stored prefix is derived from the token, not the token"
    );
    assert_eq!(stored.as_deref(), Some(&token[..INVITATION_PREFIX_LEN]));
    assert_ne!(stored.as_deref(), Some(token.as_str()));
    assert!(storage
        .get_invitation_by_token(&token)
        .expect("lookup")
        .is_some());

    // Re-inviting replaces the prefix along with the hash, and the old token is
    // gone.
    let replacement = storage
        .create_invitation(1, &addr("erin@acme.com"), OrgRole::Admin, 1)
        .expect("re-invitation");
    let rotated: Option<String> = storage
        .raw_conn()
        .query_row(
            "SELECT token_prefix FROM invitations WHERE email = 'erin@acme.com'",
            [],
            |row| row.get(0),
        )
        .expect("rotated prefix");
    assert_eq!(
        rotated.as_deref(),
        Some(invitation_token_prefix(&replacement))
    );
    assert!(storage
        .get_invitation_by_token(&token)
        .expect("lookup")
        .is_none());
}

#[test]
fn migration_0023_backfills_attachment_ordinals_and_defaults_skipped_parts() {
    // A database created by an earlier build: migrations `0001`-`0022` applied,
    // with attachment rows written before the ordinal column existed. Their
    // ordinal was derived at read time from the row id, and it is part of the AAD
    // the blob was sealed under, so the upgrade has to store exactly that
    // derivation or every legacy attachment stops opening (Gitea #150 S2/S3).
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("legacy.db");
    let conn = rusqlite::Connection::open(&path).expect("open legacy db");
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS _migrations (
            id   INTEGER PRIMARY KEY,
            name TEXT UNIQUE NOT NULL
        )",
    )
    .expect("_migrations");
    // `MIGRATIONS[22]` is `0023`; everything before it is the pre-upgrade shape.
    for (index, sql) in MIGRATIONS.iter().enumerate().take(22) {
        conn.execute_batch(sql).expect("apply pre-0023 migration");
        conn.execute(
            "INSERT INTO _migrations (id, name) VALUES (?1, ?2)",
            params![(index + 1) as i64, format!("m{:04}", index + 1)],
        )
        .expect("record pre-0023 migration");
    }
    conn.execute_batch(
        "INSERT INTO accounts (id, email, email_norm)
              VALUES (1, 'owner@example.com', 'owner@example.com');
         INSERT INTO messages
             (id, account_id, direction, from_addr, to_addrs, subject, sealed_body)
              VALUES (1, 1, 'in', 'peer@example.net', '[\"owner@example.com\"]', 'a', x'00'),
                     (2, 1, 'in', 'peer@example.net', '[\"owner@example.com\"]', 'b', x'00'),
                     -- Outbound: written by the send path together with its parts.
                     (3, 1, 'out', 'owner@example.com', '[\"peer@example.net\"]', 'c', x'00');
         -- Two messages, so the derivation has to be scoped per message: the
         -- first row of message 2 is ordinal 0 although three rows precede it.
         INSERT INTO attachments (id, message_id, filename, size, sealed_content)
              VALUES (10, 1, 'first.bin', 1, x'00'),
                     (11, 1, 'second.bin', 2, x'00'),
                     (12, 1, 'third.bin', 3, x'00'),
                     (20, 2, 'other.bin', 4, x'00');",
    )
    .expect("legacy rows");
    assert_eq!(
        count_raw(
            &conn,
            "SELECT COUNT(*) FROM pragma_table_info('attachments') WHERE name = 'ordinal'"
        ),
        0,
        "the pre-0023 shape has no ordinal column"
    );
    assert_eq!(
        count_raw(
            &conn,
            "SELECT COUNT(*) FROM pragma_table_info('attachments') WHERE name = 'content_type'"
        ),
        0,
        "the pre-0023 shape has no content_type column"
    );

    // The upgrade itself: exactly the `0023` batch, recorded the way the runner
    // records it.
    let migration_0023 = MIGRATIONS.get(22).expect("0023 is the next migration");
    conn.execute_batch(migration_0023).expect("apply 0023");
    conn.execute(
        "INSERT INTO _migrations (id, name) VALUES (23, 'm0023')",
        [],
    )
    .expect("record 0023");
    drop(conn);

    // The upgraded file opens through the normal store, with the column, the
    // partial unique index and the received-message counter.
    let storage = SqliteStorage::open(&path).expect("open upgraded db");
    assert_eq!(
        count(
            &storage,
            "SELECT COUNT(*) FROM pragma_table_info('attachments') WHERE name = 'ordinal'"
        ),
        1,
        "`0023` adds the ordinal column"
    );
    assert_eq!(
        count(
            &storage,
            "SELECT COUNT(*) FROM pragma_table_info('attachments') WHERE name = 'content_type'"
        ),
        1,
        "`0023` adds the attachment content type"
    );
    assert_eq!(
        count(
            &storage,
            "SELECT COUNT(*) FROM pragma_index_list('attachments') \
              WHERE name = 'idx_attachments_message_ordinal' AND partial = 1"
        ),
        1,
        "the ordinal uniqueness index exists and is partial"
    );
    assert_eq!(
        count(
            &storage,
            "SELECT COUNT(*) FROM pragma_table_info('messages') WHERE name = 'skipped_parts'"
        ),
        1,
        "`0023` adds the received-message skipped-part counter"
    );
    assert_eq!(
        count(
            &storage,
            "SELECT COUNT(*) FROM pragma_table_info('messages') \
              WHERE name = 'attachments_extracted'"
        ),
        1,
        "`0023` adds the lazy attachment-extraction marker"
    );

    // The backfill reproduces the derivation the read path used: the nth row of a
    // message, in id order, is ordinal n - 1.
    let ordinals: Vec<(i64, i64)> = {
        let conn = storage.raw_conn();
        let mut statement = conn
            .prepare("SELECT id, ordinal FROM attachments ORDER BY id")
            .expect("prepare ordinals");
        statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .expect("query ordinals")
            .collect::<rusqlite::Result<Vec<_>>>()
            .expect("ordinals")
    };
    assert_eq!(
        ordinals,
        vec![(10, 0), (11, 1), (12, 2), (20, 0)],
        "the backfill is per message and follows row id order"
    );
    assert_eq!(
        count(
            &storage,
            "SELECT COUNT(*) FROM attachments WHERE ordinal IS NULL"
        ),
        0,
        "every legacy row is backfilled, so no read has to use the fallback"
    );

    // The content type is metadata nothing recorded before `0023`, and every
    // legacy part was rendered as `application/octet-stream`: the default is the
    // one truthful value, so no legacy row claims a type it never had
    // (Gitea #150 S5).
    let content_types: Vec<(i64, String)> = {
        let conn = storage.raw_conn();
        let mut statement = conn
            .prepare("SELECT id, content_type FROM attachments ORDER BY id")
            .expect("prepare content types");
        statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .expect("query content types")
            .collect::<rusqlite::Result<Vec<_>>>()
            .expect("content types")
    };
    assert_eq!(
        content_types,
        vec![
            (10, "application/octet-stream".to_string()),
            (11, "application/octet-stream".to_string()),
            (12, "application/octet-stream".to_string()),
            (20, "application/octet-stream".to_string()),
        ],
        "legacy rows get the default content type"
    );

    // `skipped_parts` defaults to 0 on every message stored before the upgrade;
    // nothing was dropped, and the size policy only exists from here on.
    assert_eq!(
        count(
            &storage,
            "SELECT COUNT(*) FROM messages WHERE skipped_parts <> 0"
        ),
        0,
        "pre-0023 messages claim no skipped part"
    );

    // `attachments_extracted` is a *completed scan* marker, and its backfill can
    // tell the two directions apart (`direction` has been NOT NULL with a CHECK
    // since `0001`): an outbound message was stored together with its parts by
    // the send path, an inbound one has not been scanned yet and keeps the
    // default for the lazy extraction.
    let markers: Vec<(i64, i64)> = {
        let conn = storage.raw_conn();
        let mut statement = conn
            .prepare("SELECT id, attachments_extracted FROM messages ORDER BY id")
            .expect("prepare markers");
        statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .expect("query markers")
            .collect::<rusqlite::Result<Vec<_>>>()
            .expect("markers")
    };
    assert_eq!(
        markers,
        vec![(1, 0), (2, 0), (3, 1)],
        "outbound rows are marked scanned; inbound rows wait for lazy extraction"
    );
}

#[test]
fn expired_invitations_are_never_redeemable() {
    let fixture = fixture();
    let org_id = fixture.storage.create_org("Acme").expect("org");
    let inviter = fixture
        .storage
        .create_member_account(&addr("owner@acme.com"), "Owner", org_id, OrgRole::Owner)
        .expect("owner");
    let token = fixture
        .storage
        .create_invitation(org_id, &addr("late@acme.com"), OrgRole::Member, inviter)
        .expect("invitation");
    let invitation_id = fixture.storage.list_invitations(org_id).expect("list")[0].id;

    // Push the expiry into the past, exactly as a week of waiting would.
    fixture
        .storage
        .raw_conn()
        .execute(
            "UPDATE invitations SET expires_at = datetime('now', '-1 second') WHERE id = ?1",
            [invitation_id],
        )
        .expect("expire");

    assert!(fixture
        .storage
        .get_invitation_by_token(&token)
        .expect("lookup")
        .is_none());
    let account = fixture
        .storage
        .create_account(&addr("late@acme.com"))
        .expect("account");
    assert!(matches!(
        fixture.storage.accept_invitation(invitation_id, account),
        Err(StoreError::Conflict)
    ));
    assert_eq!(
        fixture
            .storage
            .get_account_membership(account)
            .expect("membership"),
        (None, OrgRole::Owner),
        "the account stayed in its personal workspace"
    );
}

#[test]
fn re_inventing_an_address_replaces_the_pending_token() {
    let fixture = fixture();
    let org_id = fixture.storage.create_org("Acme").expect("org");
    let inviter = fixture
        .storage
        .create_member_account(&addr("owner@acme.com"), "Owner", org_id, OrgRole::Owner)
        .expect("owner");

    let first = fixture
        .storage
        .create_invitation(org_id, &addr("dana@acme.com"), OrgRole::Member, inviter)
        .expect("first invitation");
    let second = fixture
        .storage
        .create_invitation(org_id, &addr("Dana@Acme.com"), OrgRole::Admin, inviter)
        .expect("second invitation");

    assert_ne!(first, second);
    assert_eq!(
        fixture
            .storage
            .list_invitations(org_id)
            .expect("list")
            .len(),
        1,
        "one pending invitation per address and organization"
    );
    assert!(fixture
        .storage
        .get_invitation_by_token(&first)
        .expect("lookup")
        .is_none());
    let current = fixture
        .storage
        .get_invitation_by_token(&second)
        .expect("lookup")
        .expect("the replacement is live");
    assert_eq!(current.role, OrgRole::Admin);

    // Deleting is scoped to the organization.
    assert!(!fixture
        .storage
        .delete_invitation(org_id + 1, current.id)
        .expect("scoped delete"));
    assert!(fixture
        .storage
        .delete_invitation(org_id, current.id)
        .expect("delete"));
    assert!(fixture
        .storage
        .list_invitations(org_id)
        .expect("list")
        .is_empty());
}

#[test]
fn invitations_never_grant_ownership_and_never_move_a_foreign_account() {
    let fixture = fixture();
    let org_id = fixture.storage.create_org("Acme").expect("org");
    let inviter = fixture
        .storage
        .create_member_account(&addr("owner@acme.com"), "Owner", org_id, OrgRole::Owner)
        .expect("owner");

    assert!(matches!(
        fixture
            .storage
            .create_invitation(org_id, &addr("boss@acme.com"), OrgRole::Owner, inviter),
        Err(StoreError::InvalidArgument(_))
    ));
    assert!(matches!(
        fixture.storage.create_invitation(
            org_id + 100,
            &addr("nobody@acme.com"),
            OrgRole::Member,
            inviter
        ),
        Err(StoreError::NotFound)
    ));

    // An account that already serves another team is not silently moved.
    let other_org = fixture.storage.create_org("Other").expect("org");
    let elsewhere = fixture
        .storage
        .create_member_account(&addr("dana@other.com"), "Dana", other_org, OrgRole::Member)
        .expect("member");
    let token = fixture
        .storage
        .create_invitation(org_id, &addr("dana@other.com"), OrgRole::Admin, inviter)
        .expect("invitation");
    let invitation = fixture
        .storage
        .get_invitation_by_token(&token)
        .expect("lookup")
        .expect("pending");
    assert!(matches!(
        fixture.storage.accept_invitation(invitation.id, elsewhere),
        Err(StoreError::Conflict)
    ));
}

#[test]
fn org_domains_are_claimed_verified_listed_and_deleted() {
    let fixture = fixture();
    let acme = fixture.storage.create_org("Acme").expect("org");
    let other = fixture.storage.create_org("Other").expect("org");

    let created = fixture
        .storage
        .create_org_domain(acme, "  Acme.COM.  ")
        .expect("claim");
    assert_eq!(
        created.name, "acme.com",
        "the stored name is the lowercased, dot-trimmed form a lookup will use"
    );
    assert_eq!(created.org_id, acme);
    assert!(!created.verified, "a fresh claim is unverified");
    assert!(
        !created.verification_token.is_empty(),
        "the claim carries the token the org publishes in DNS"
    );
    assert!(!created.created_at.is_empty());

    // The lookup is by name alone: a domain is claimed by one organization, not
    // one per organization, and the claim has to be visible to a would-be
    // second claimant.
    let found = fixture
        .storage
        .get_org_domain("ACME.com")
        .expect("lookup")
        .expect("claimed");
    assert_eq!(found.id, created.id);
    assert!(fixture
        .storage
        .get_org_domain("nobody.example")
        .expect("lookup")
        .is_none());

    // A second claim of the same name — from any organization — is a conflict.
    assert!(matches!(
        fixture.storage.create_org_domain(other, "acme.com"),
        Err(StoreError::Conflict)
    ));
    // An unknown organization is a not-found, never an orphan row.
    assert!(matches!(
        fixture
            .storage
            .create_org_domain(acme + 100, "ghost.example"),
        Err(StoreError::NotFound)
    ));
    // An empty name is refused, never repaired.
    assert!(matches!(
        fixture.storage.create_org_domain(acme, "   "),
        Err(StoreError::InvalidArgument(_))
    ));

    fixture
        .storage
        .create_org_domain(other, "other.example")
        .expect("second organization's claim");
    assert_eq!(
        fixture.storage.list_org_domains(acme).expect("list").len(),
        1
    );
    let other_domains = fixture.storage.list_org_domains(other).expect("list");
    assert_eq!(other_domains.len(), 1);
    assert_eq!(other_domains[0].name, "other.example");

    // Verification is org-scoped: another organization cannot verify a claim it
    // does not own, and the miss is reported instead of silently doing nothing.
    // The write is also token-guarded: the caller must pass the token its lookup
    // returned (see verifying_a_claim_requires_the_token_that_was_looked_up).
    assert!(matches!(
        fixture
            .storage
            .mark_org_domain_verified(other, "acme.com", "whatever"),
        Err(StoreError::NotFound)
    ));
    let claim = fixture
        .storage
        .get_org_domain("ACME.com")
        .expect("lookup")
        .expect("claimed");
    fixture
        .storage
        .mark_org_domain_verified(acme, "ACME.com", &claim.verification_token)
        .expect("verify");
    assert!(
        fixture
            .storage
            .get_org_domain("acme.com")
            .expect("lookup")
            .expect("claimed")
            .verified
    );
    assert!(
        !fixture.storage.list_org_domains(other).expect("list")[0].verified,
        "verifying one claim never verifies another organization's"
    );

    // Deleting is org-scoped too, and reports whether it removed anything.
    assert!(!fixture
        .storage
        .delete_org_domain(other, "acme.com")
        .expect("delete miss"));
    assert!(fixture
        .storage
        .delete_org_domain(acme, "acme.com")
        .expect("delete"));
    assert!(fixture
        .storage
        .get_org_domain("acme.com")
        .expect("lookup")
        .is_none());
}

#[test]
fn the_org_domain_table_enforces_lowercase_uniqueness_and_cascade() {
    let fixture = fixture();
    let org_id = fixture.storage.create_org("Acme").expect("org");
    fixture
        .storage
        .create_org_domain(org_id, "acme.com")
        .expect("claim");

    // The schema itself refuses a mixed-case name: the store normalizes on write,
    // and a row written around the store must not create a second identity for
    // one domain.
    let raw = fixture.storage.raw_conn();
    let mixed = raw.execute(
        "INSERT INTO org_domains (org_id, name, verification_token) VALUES (?1, 'MixedCase.com', 'x')",
        [org_id],
    );
    assert!(mixed.is_err(), "a mixed-case name must violate the CHECK");
    let duplicate = raw.execute(
        "INSERT INTO org_domains (org_id, name, verification_token) VALUES (?1, 'acme.com', 'y')",
        [org_id],
    );
    assert!(
        duplicate.is_err(),
        "the name is unique across organizations"
    );
    drop(raw);

    // The claim dies with its organization: a deleted team must not leave a
    // domain bound to a row that no longer exists.
    fixture
        .storage
        .delete_org(org_id)
        .expect("delete empty org");
    assert_eq!(
        count(&fixture.storage, "SELECT COUNT(*) FROM org_domains"),
        0,
        "ON DELETE CASCADE removes the claims of a deleted organization"
    );
    assert!(MIGRATIONS
        .iter()
        .any(|m| m.contains("CREATE TABLE IF NOT EXISTS org_domains")));
}

#[test]
fn catchall_rules_upsert_by_domain() {
    let fixture = fixture();
    new_account(&fixture.storage);

    assert!(fixture
        .storage
        .get_catchall("Example.com")
        .expect("lookup")
        .is_none());
    fixture
        .storage
        .set_catchall("Example.COM", CatchallAction::Route)
        .expect("route rule");
    let rule = fixture
        .storage
        .get_catchall("example.com")
        .expect("lookup")
        .expect("the rule is found by lowercase domain");
    assert_eq!(rule.action, CatchallAction::Route);

    // Upsert: the domain is the identity.
    fixture
        .storage
        .set_catchall("example.com", CatchallAction::Discard)
        .expect("replace with discard");
    assert_eq!(fixture.storage.list_catchalls().expect("list").len(), 1);
    let rule = fixture
        .storage
        .get_catchall("example.com")
        .expect("lookup")
        .expect("still one rule");
    assert_eq!(rule.action, CatchallAction::Discard);

    assert!(matches!(
        fixture
            .storage
            .set_catchall("not a domain", CatchallAction::Discard),
        Err(StoreError::InvalidArgument(_))
    ));

    fixture
        .storage
        .delete_catchall("EXAMPLE.com")
        .expect("delete");
    assert!(matches!(
        fixture.storage.delete_catchall("example.com"),
        Err(StoreError::NotFound)
    ));
}

#[test]
fn catchall_assignments_are_multi_assignee_and_pausable() {
    let fixture = fixture();
    let first = new_account(&fixture.storage);
    let second = fixture
        .storage
        .create_account(&addr("second@example.com"))
        .expect("second account");
    fixture
        .storage
        .set_catchall("example.com", CatchallAction::Route)
        .expect("rule");

    fixture
        .storage
        .assign_catchall("Example.COM", first, first)
        .expect("first assignee");
    fixture
        .storage
        .assign_catchall("example.com", second, first)
        .expect("second assignee");
    // Assigning the same person twice is a conflict, not a second copy.
    assert!(matches!(
        fixture
            .storage
            .assign_catchall("example.com", second, first),
        Err(StoreError::Conflict)
    ));
    // An unknown account cannot hold a catch-all.
    assert!(matches!(
        fixture
            .storage
            .assign_catchall("example.com", second + 100, first),
        Err(StoreError::NotFound)
    ));

    let assignees = fixture
        .storage
        .catchall_assignees("example.com")
        .expect("assignees");
    assert_eq!(assignees.len(), 2, "both accounts hold the catch-all");
    assert!(assignees.iter().all(|row| !row.paused));
    assert_eq!(
        fixture
            .storage
            .catchall_assignments_for_account(second)
            .expect("own assignments")
            .len(),
        1
    );

    // One member pausing their copy leaves the other one receiving.
    fixture
        .storage
        .set_catchall_paused("example.com", second, true)
        .expect("pause");
    let assignees = fixture
        .storage
        .catchall_assignees("example.com")
        .expect("assignees");
    assert_eq!(
        assignees
            .iter()
            .filter(|row| !row.paused)
            .map(|row| row.account_id)
            .collect::<Vec<_>>(),
        vec![first],
        "a paused member must not appear among the live recipients"
    );
    assert!(
        fixture
            .storage
            .get_catchall_assignment("example.com", second)
            .expect("lookup")
            .expect("assigned")
            .paused,
        "the paused flag is what the inbound resolver reads"
    );

    // An admin force-resume is the same column, and pausing somebody who is not
    // assigned is a 404 rather than an invented row.
    fixture
        .storage
        .set_catchall_paused("example.com", second, false)
        .expect("resume");
    assert!(matches!(
        fixture
            .storage
            .set_catchall_paused("example.com", 9_999, true),
        Err(StoreError::NotFound)
    ));

    // Removing one assignment stops their delivery only.
    fixture
        .storage
        .unassign_catchall("example.com", first)
        .expect("unassign");
    assert_eq!(
        fixture
            .storage
            .catchall_assignees("example.com")
            .expect("assignees")
            .len(),
        1
    );
    assert!(matches!(
        fixture.storage.unassign_catchall("example.com", first),
        Err(StoreError::NotFound)
    ));

    // Deleting the rule takes its assignments with it: a grant that can never
    // fire would be a lie in the admin listing.
    fixture
        .storage
        .delete_catchall("example.com")
        .expect("delete rule");
    assert!(fixture
        .storage
        .list_catchall_assignments()
        .expect("list")
        .is_empty());
}

#[test]
fn sender_aliases_can_have_several_holders_and_never_shadow_a_mailbox() {
    let fixture = fixture();
    let holder = fixture
        .storage
        .create_account(&addr("founder@example.com"))
        .expect("holder account");
    let second = fixture
        .storage
        .create_account(&addr("second@example.com"))
        .expect("second account");

    let alias = fixture
        .storage
        .create_alias(&addr("sales@example.com"), holder)
        .expect("alias");
    let stored = fixture
        .storage
        .get_alias(alias)
        .expect("lookup")
        .expect("alias exists");
    assert_eq!(stored.address, "sales@example.com");
    assert_eq!(stored.domain, "example.com");
    assert_eq!(stored.created_by, holder);
    assert_eq!(fixture.storage.list_aliases().expect("list").len(), 1);
    assert_eq!(
        fixture
            .storage
            .get_alias_by_address("Sales@Example.COM")
            .expect("lookup")
            .expect("found by lowercase address")
            .id,
        alias
    );

    // Collisions: an existing alias, and an address that belongs to an account.
    assert!(matches!(
        fixture
            .storage
            .create_alias(&addr("sales@example.com"), holder),
        Err(StoreError::Conflict)
    ));
    // An alias over an account's own mailbox would shadow it.
    assert!(matches!(
        fixture
            .storage
            .create_alias(&addr("founder@example.com"), holder),
        Err(StoreError::InvalidArgument(_))
    ));
    // An alias on a domain this deployment does not serve could never work.
    assert!(matches!(
        fixture
            .storage
            .create_alias(&addr("sales@elsewhere.example"), holder),
        Err(StoreError::InvalidArgument(_))
    ));
    assert!(fixture
        .storage
        .is_address_taken("sales@example.com")
        .expect("taken"));
    assert!(fixture
        .storage
        .is_address_taken("sales@example.com")
        .expect("taken"));
    assert!(!fixture
        .storage
        .is_address_taken("nobody@example.com")
        .expect("free"));

    // Several holders, each receiving a copy; assigning twice is a conflict.
    fixture
        .storage
        .assign_alias(alias, holder, holder)
        .expect("assign holder");
    fixture
        .storage
        .assign_alias(alias, second, holder)
        .expect("assign second");
    assert!(matches!(
        fixture.storage.assign_alias(alias, second, holder),
        Err(StoreError::Conflict)
    ));
    assert_eq!(
        fixture
            .storage
            .accounts_for_alias("sales@example.com")
            .expect("holders"),
        vec![holder, second]
    );
    assert_eq!(
        fixture
            .storage
            .aliases_for_account(second)
            .expect("own aliases")
            .iter()
            .map(|row| row.id)
            .collect::<Vec<_>>(),
        vec![alias]
    );
    assert_eq!(
        fixture
            .storage
            .alias_assignments(alias)
            .expect("assignments")
            .len(),
        2
    );

    // A user may hold several aliases.
    let marketing = fixture
        .storage
        .create_alias(&addr("marketing@example.com"), holder)
        .expect("second alias");
    fixture
        .storage
        .assign_alias(marketing, holder, holder)
        .expect("assign marketing");
    assert_eq!(
        fixture
            .storage
            .aliases_for_account(holder)
            .expect("own aliases")
            .len(),
        2
    );

    // Revoking one assignment stops future delivery only.
    fixture
        .storage
        .unassign_alias(alias, second)
        .expect("unassign");
    assert_eq!(
        fixture
            .storage
            .accounts_for_alias("sales@example.com")
            .expect("holders"),
        vec![holder]
    );
    assert!(matches!(
        fixture.storage.unassign_alias(alias, second),
        Err(StoreError::NotFound)
    ));

    fixture.storage.delete_alias(alias).expect("delete");
    assert!(fixture
        .storage
        .alias_assignments(alias)
        .expect("assignments")
        .is_empty());
    assert!(matches!(
        fixture.storage.delete_alias(alias),
        Err(StoreError::NotFound)
    ));
}

#[test]
fn an_account_can_never_take_a_sender_alias_address() {
    let fixture = fixture();
    let owner = new_account(&fixture.storage);
    fixture
        .storage
        .create_alias(&addr("sales@example.com"), owner)
        .expect("alias");
    let accounts_before = count(&fixture.storage, "SELECT COUNT(*) FROM accounts");

    // Both creation paths refuse it: a mailbox on a shared address would divert
    // that alias's mail into one inbox and stop delivering to every holder.
    assert!(matches!(
        fixture
            .storage
            .create_account(&addr("Sales@Example.com")),
        Err(StoreError::AliasShadow(address)) if address == "sales@example.com"
    ));
    let org_id = fixture.storage.create_org("Acme").expect("org");
    assert!(matches!(
        fixture.storage.create_member_account(
            &addr("sales@example.com"),
            "Sales",
            org_id,
            OrgRole::Member
        ),
        Err(StoreError::AliasShadow(_))
    ));
    assert_eq!(
        count(&fixture.storage, "SELECT COUNT(*) FROM accounts"),
        accounts_before,
        "a refused creation must not leave a half-made account"
    );
    assert!(
        fixture
            .storage
            .get_account_by_email("sales@example.com")
            .expect("lookup")
            .is_none(),
        "the alias address still belongs to no mailbox"
    );
    // The alias is untouched: its holder list is exactly what it was.
    assert!(fixture
        .storage
        .accounts_for_alias("sales@example.com")
        .expect("holders")
        .is_empty());
    assert!(fixture
        .storage
        .is_address_taken("sales@example.com")
        .expect("taken"));

    // The reverse direction still holds too: an existing mailbox cannot become an
    // alias (the pair of guards is what makes the collision impossible).
    assert!(matches!(
        fixture
            .storage
            .create_alias(&addr("owner@example.com"), owner),
        Err(StoreError::InvalidArgument(_))
    ));
}

#[test]
fn a_catchall_assignment_requires_an_existing_rule_and_persists_nothing_otherwise() {
    let fixture = fixture();
    let account = new_account(&fixture.storage);

    // No rule for the domain yet: the assignee could never receive anything, so
    // the call fails and — crucially — writes nothing.
    assert!(matches!(
        fixture
            .storage
            .assign_catchall("example.com", account, account),
        Err(StoreError::NotFound)
    ));
    assert_eq!(
        count(
            &fixture.storage,
            "SELECT COUNT(*) FROM catchall_assignments"
        ),
        0,
        "a refused assignment must not leave a row behind"
    );
    assert!(fixture
        .storage
        .catchall_assignees("example.com")
        .expect("assignees")
        .is_empty());
    assert!(fixture
        .storage
        .list_catchall_assignments()
        .expect("list")
        .is_empty());

    // With the rule in place the same call succeeds, which proves the check is
    // the rule and not some other rejection.
    fixture
        .storage
        .set_catchall("example.com", CatchallAction::Route)
        .expect("rule");
    fixture
        .storage
        .assign_catchall("example.com", account, account)
        .expect("assign");
    assert_eq!(
        count(
            &fixture.storage,
            "SELECT COUNT(*) FROM catchall_assignments"
        ),
        1
    );
}

#[test]
fn migration_0014_backfills_a_legacy_single_target_catchall() {
    // A database created by an earlier build: migrations `0001`-`0013` applied,
    // with a `catchall_rules` row that still carries `target_account_id`. The
    // upgrade has to move that target into `catchall_assignments`, or an
    // upgraded deployment would silently stop receiving its catch-all mail.
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("legacy.db");
    let conn = rusqlite::Connection::open(&path).expect("open legacy db");
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS _migrations (
            id   INTEGER PRIMARY KEY,
            name TEXT UNIQUE NOT NULL
        )",
    )
    .expect("_migrations");
    // `MIGRATIONS[13]` is `0014`; everything before it is the pre-upgrade shape.
    for (index, sql) in MIGRATIONS.iter().enumerate().take(13) {
        conn.execute_batch(sql).expect("apply pre-0014 migration");
        conn.execute(
            "INSERT INTO _migrations (id, name) VALUES (?1, ?2)",
            params![(index + 1) as i64, format!("m{:04}", index + 1)],
        )
        .expect("record pre-0014 migration");
    }
    // Two mailboxes of the domain and the legacy single-target rule.
    conn.execute_batch(
        "INSERT INTO accounts (email, email_norm) VALUES ('ops@example.com', 'ops@example.com');
         INSERT INTO accounts (email, email_norm) VALUES ('lead@example.com', 'lead@example.com');",
    )
    .expect("legacy accounts");
    let ops_id: i64 = conn
        .query_row(
            "SELECT id FROM accounts WHERE email = 'ops@example.com'",
            [],
            |row| row.get(0),
        )
        .expect("ops id");
    conn.execute(
        "INSERT INTO catchall_rules (domain, action, target_account_id)
         VALUES ('example.com', 'route', ?1)",
        [ops_id],
    )
    .expect("legacy rule");

    // The upgrade itself: exactly the `0014` statement batch, recorded the way the
    // runner records it.
    conn.execute_batch(MIGRATIONS[13]).expect("apply 0014");
    conn.execute(
        "INSERT INTO _migrations (id, name) VALUES (14, 'm0014')",
        [],
    )
    .expect("record 0014");

    let backfilled: Vec<(String, i64, i64)> = {
        let mut statement = conn
            .prepare(
                "SELECT domain, account_id, paused FROM catchall_assignments ORDER BY account_id",
            )
            .expect("prepare");
        statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .expect("query")
            .collect::<rusqlite::Result<Vec<_>>>()
            .expect("rows")
    };
    assert_eq!(
        backfilled,
        vec![("example.com".to_string(), ops_id, 0)],
        "the legacy target becomes one unpaused assignment"
    );
    assert_eq!(
        count_raw(&conn, "SELECT COUNT(*) FROM catchall_assignments"),
        1,
        "a single-target rule backfills exactly one row"
    );

    // And the store opens the upgraded file without replaying anything, with the
    // backfilled assignment visible through the normal API.
    let storage = SqliteStorage::open(&path).expect("open upgraded db");
    let assignees = storage
        .catchall_assignees("example.com")
        .expect("assignees");
    assert_eq!(assignees.len(), 1);
    assert_eq!(assignees[0].account_id, ops_id);
    assert!(!assignees[0].paused);
    assert_eq!(storage.list_catchalls().expect("rules").len(), 1);
}

#[test]
fn the_alias_and_catchall_migrations_are_additive() {
    let fixture = fixture();
    for table in [
        "sender_aliases",
        "sender_alias_assignments",
        "catchall_assignments",
    ] {
        assert_eq!(
            count(&fixture.storage, &format!("SELECT COUNT(*) FROM {table}")),
            0,
            "{table} must exist and be empty on a fresh database"
        );
    }
    // An ordinary message carries no delivery marker: the column is NULL, and
    // that is what keeps the webmail grouping honest.
    let account_id = new_account(&fixture.storage);
    let message_id = fixture.storage.reserve_message_id().expect("reserve");
    fixture
        .storage
        .insert_message(new_message(account_id, message_id, None), message_id)
        .expect("insert");
    assert_eq!(
        fixture
            .storage
            .get_message(message_id)
            .expect("row")
            .delivered_for,
        None
    );
    // The marker is normalized on write, so the grouping key cannot fork on case.
    let marked_id = fixture.storage.reserve_message_id().expect("reserve");
    let mut marked = new_message(account_id, marked_id, None);
    marked.delivered_for = Some("Sales@Example.COM".to_string());
    fixture
        .storage
        .insert_message(marked, marked_id)
        .expect("insert marked");
    assert_eq!(
        fixture
            .storage
            .get_message(marked_id)
            .expect("row")
            .delivered_for
            .as_deref(),
        Some("sales@example.com")
    );
    assert!(MIGRATIONS
        .iter()
        .any(|m| m.contains("CREATE TABLE IF NOT EXISTS sender_aliases")));
    assert!(MIGRATIONS
        .iter()
        .any(|m| m.contains("CREATE TABLE IF NOT EXISTS catchall_assignments")));
}

/// Every outbound message written before the fix sits in the inbox; the `0018`
/// backfill is what repairs an already-deployed database.
#[test]
fn migration_0018_backfills_outbound_messages_into_the_sent_folder() {
    // A database created by an earlier build: migrations `0001`-`0017` applied and
    // rows already stored with the folder column's default.
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("legacy.db");
    let conn = rusqlite::Connection::open(&path).expect("open legacy db");
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS _migrations (
            id   INTEGER PRIMARY KEY,
            name TEXT UNIQUE NOT NULL
        )",
    )
    .expect("_migrations");
    // `MIGRATIONS[17]` is `0018`; everything before it is the pre-upgrade shape.
    for (index, sql) in MIGRATIONS.iter().enumerate().take(17) {
        conn.execute_batch(sql).expect("apply pre-0018 migration");
        conn.execute(
            "INSERT INTO _migrations (id, name) VALUES (?1, ?2)",
            params![(index + 1) as i64, format!("m{:04}", index + 1)],
        )
        .expect("record pre-0018 migration");
    }
    conn.execute_batch(
        "INSERT INTO accounts (id, email, email_norm)
              VALUES (1, 'owner@example.com', 'owner@example.com');
         -- What the pre-fix write path produced: an outbound copy in the inbox.
         INSERT INTO messages
             (id, account_id, direction, from_addr, to_addrs, subject, sealed_body, folder)
              VALUES (1, 1, 'out', 'owner@example.com', '[\"peer@example.net\"]', 'a', x'00', 'inbox');
         -- Received mail must not move, alias/catch-all copies included.
         INSERT INTO messages
             (id, account_id, direction, from_addr, to_addrs, subject, sealed_body, folder,
              delivered_for)
              VALUES (2, 1, 'in', 'peer@example.net', '[\"owner@example.com\"]', 'b', x'00', 'inbox',
                      'sales@example.com');
         -- A sent copy the user already filed elsewhere keeps that decision.
         INSERT INTO messages
             (id, account_id, direction, from_addr, to_addrs, subject, sealed_body, folder)
              VALUES (3, 1, 'out', 'owner@example.com', '[\"peer@example.net\"]', 'c', x'00', 'trash');",
    )
    .expect("legacy messages");

    // The upgrade itself: exactly the `0018` statement batch, recorded the way the
    // runner records it.
    conn.execute_batch(MIGRATIONS[17]).expect("apply 0018");
    conn.execute(
        "INSERT INTO _migrations (id, name) VALUES (18, 'm0018')",
        [],
    )
    .expect("record 0018");

    let folders: Vec<(i64, String)> = {
        let mut statement = conn
            .prepare("SELECT id, folder FROM messages ORDER BY id")
            .expect("prepare");
        statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .expect("query")
            .collect::<rusqlite::Result<Vec<_>>>()
            .expect("rows")
    };
    assert_eq!(
        folders,
        vec![
            (1, "sent".to_string()),
            (2, "inbox".to_string()),
            (3, "trash".to_string()),
        ],
        "outbound copies move to sent; inbound and user-filed rows stay put"
    );

    // The upgraded file opens through the normal store and lists accordingly.
    let storage = SqliteStorage::open(&path).expect("open upgraded db");
    assert_eq!(
        storage
            .list_folder(1, MessageFolder::Sent, 10, 0)
            .expect("sent")
            .iter()
            .map(|row| row.id)
            .collect::<Vec<_>>(),
        vec![1]
    );
    assert_eq!(
        storage
            .list_folder(1, MessageFolder::Inbox, 10, 0)
            .expect("inbox")
            .iter()
            .map(|row| row.id)
            .collect::<Vec<_>>(),
        vec![2]
    );
}

#[test]
fn deactivating_a_member_revokes_sessions_and_api_keys_but_keeps_the_row() {
    let fixture = fixture();
    let org_id = fixture.storage.create_org("Acme").expect("org");
    let member = fixture
        .storage
        .create_member_account(&addr("dana@acme.com"), "Dana", org_id, OrgRole::Member)
        .expect("member");

    fixture
        .storage
        .create_session("sess_0000000000000001", member, "phc$hash", 3600)
        .expect("session");
    fixture
        .storage
        .put_api_key(
            member,
            "agent",
            "pk_prefix",
            "phc$hash",
            &[ApiKeyScope::Full],
        )
        .expect("api key");

    fixture
        .storage
        .deactivate_account(member)
        .expect("deactivate");

    assert!(
        fixture
            .storage
            .get_session_by_id("sess_0000000000000001")
            .expect("lookup")
            .is_none(),
        "every session is revoked"
    );
    assert!(
        fixture
            .storage
            .find_api_key_by_prefix("pk_prefix")
            .expect("lookup")
            .is_empty(),
        "every API key is revoked"
    );
    // The row survives so the mailbox, its addresses and its history do too.
    let (id, email) = fixture.storage.get_account(member).expect("account");
    assert_eq!(id, member);
    assert_eq!(email.to_string(), "dana@acme.com");
    assert_eq!(
        fixture
            .storage
            .list_org_accounts(org_id)
            .expect("members")
            .len(),
        1
    );

    // Re-running it changes nothing and unknown ids are reported.
    fixture
        .storage
        .deactivate_account(member)
        .expect("idempotent");
    assert!(matches!(
        fixture.storage.deactivate_account(member + 100),
        Err(StoreError::NotFound)
    ));
}

// ---------------------------------------------------------------------------
// Layer-3 OpenPGP keys
// ---------------------------------------------------------------------------

/// Two accounts on one domain each get **their own** key row: unlike
/// `dkim_keys` (domain-scoped), a mailbox identity is per account, so sealing
/// "to an address" can never hand one person's mail to another.
#[test]
fn pgp_keys_are_per_account_and_resolve_by_address() {
    let fixture = fixture();
    let first = fixture
        .storage
        .create_account(&addr("carol@example.com"))
        .expect("account");
    let second = fixture
        .storage
        .create_account(&addr("dave@example.com"))
        .expect("account");

    fixture
        .storage
        .put_pgp_key(
            first,
            "-----BEGIN PGP PUBLIC KEY BLOCK-----\nA\n",
            b"sealed-a",
            "FPR-A",
        )
        .expect("put first");
    fixture
        .storage
        .put_pgp_key(
            second,
            "-----BEGIN PGP PUBLIC KEY BLOCK-----\nB\n",
            b"sealed-b",
            "FPR-B",
        )
        .expect("put second");

    let row = fixture
        .storage
        .get_pgp_key(first)
        .expect("get")
        .expect("row");
    assert_eq!(row.account_id, first);
    assert_eq!(row.fingerprint, "FPR-A");
    assert_eq!(row.private_sealed, b"sealed-a");
    assert!(
        !row.created_at.is_empty(),
        "the row records when it was made"
    );

    // The published lookup is by address, because that is what WKD asks with.
    assert_eq!(
        fixture
            .storage
            .get_pgp_public_by_email("carol@example.com")
            .expect("lookup")
            .expect("published"),
        (
            "-----BEGIN PGP PUBLIC KEY BLOCK-----\nA\n".to_string(),
            "FPR-A".to_string()
        )
    );
    assert_eq!(
        fixture
            .storage
            .get_pgp_public_by_email("dave@example.com")
            .expect("lookup")
            .expect("published")
            .1,
        "FPR-B"
    );

    // An address that is not an account here publishes nothing at all — a sender
    // alias has several owners and no identity of its own.
    assert!(fixture
        .storage
        .get_pgp_public_by_email("nobody@example.com")
        .expect("lookup")
        .is_none());
    assert!(fixture
        .storage
        .get_pgp_public_by_email("someone@elsewhere.example")
        .expect("lookup")
        .is_none());
}

#[test]
fn putting_a_pgp_key_twice_rotates_the_single_row() {
    let fixture = fixture();
    let account = new_account(&fixture.storage);
    fixture
        .storage
        .put_pgp_key(account, "old-public", b"old-sealed", "OLD-FPR")
        .expect("first put");
    fixture
        .storage
        .put_pgp_key(account, "new-public", b"new-sealed", "NEW-FPR")
        .expect("rotation");

    let row = fixture
        .storage
        .get_pgp_key(account)
        .expect("get")
        .expect("row");
    assert_eq!(row.public_armored, "new-public");
    assert_eq!(row.private_sealed, b"new-sealed");
    assert_eq!(row.fingerprint, "NEW-FPR");
}

#[test]
fn put_pgp_key_rejects_empty_material_and_unknown_accounts() {
    let fixture = fixture();
    let account = new_account(&fixture.storage);
    assert!(matches!(
        fixture.storage.put_pgp_key(account, "", b"sealed", "FPR"),
        Err(StoreError::InvalidArgument(_))
    ));
    assert!(matches!(
        fixture.storage.put_pgp_key(account, "public", b"", "FPR"),
        Err(StoreError::InvalidArgument(_))
    ));
    assert!(matches!(
        fixture
            .storage
            .put_pgp_key(account, "public", b"sealed", ""),
        Err(StoreError::InvalidArgument(_))
    ));
    assert!(matches!(
        fixture
            .storage
            .put_pgp_key(account + 99, "public", b"sealed", "FPR"),
        Err(StoreError::NotFound)
    ));
}

/// The pin never rotates: a later, different key is recorded as a mismatch and
/// the originally trusted key keeps being used.
#[test]
fn a_peer_key_pin_is_never_silently_rotated() {
    let fixture = fixture();
    fixture
        .storage
        .pin_pgp_peer_key("carol@example.org", "FPR-1", "armored-1", "pigeon-pgp")
        .expect("pin");
    let pinned = fixture
        .storage
        .get_pgp_peer_key("carol@example.org")
        .expect("get")
        .expect("row");
    assert_eq!(pinned.fingerprint, "FPR-1");
    assert!(
        pinned.pin_status.is_none(),
        "a first pin has no verdict yet: it has not been re-checked"
    );
    assert!(pinned.last_checked_at.is_none());

    // Re-seeing the same key records a confirmation, and the timestamp is a real
    // timestamp rather than a smuggled verdict.
    fixture
        .storage
        .pin_pgp_peer_key("carol@example.org", "FPR-1", "armored-1", "pigeon-pgp")
        .expect("re-check");
    let rechecked = fixture
        .storage
        .get_pgp_peer_key("carol@example.org")
        .expect("get")
        .expect("row");
    assert_eq!(rechecked.pin_status.as_deref(), Some("match"));
    let checked_at = rechecked.last_checked_at.clone().expect("checked at");
    assert_eq!(
        checked_at.matches(':').count(),
        2,
        "last_checked_at is an SQLite datetime (HH:MM:SS), not a verdict: {checked_at:?}"
    );
    assert!(
        !checked_at.starts_with("match") && !checked_at.starts_with("mismatch"),
        "the verdict belongs in pin_status: {checked_at:?}"
    );

    // A different key at the same address is reported, not adopted.
    fixture
        .storage
        .pin_pgp_peer_key("carol@example.org", "FPR-2", "armored-2", "wkd-advanced")
        .expect("mismatch");
    let row = fixture
        .storage
        .get_pgp_peer_key("carol@example.org")
        .expect("get")
        .expect("row");
    assert_eq!(row.fingerprint, "FPR-1", "the pin wins");
    assert_eq!(row.public_armored, "armored-1");
    assert_eq!(row.pin_status.as_deref(), Some("mismatch:FPR-2"));
    assert_eq!(row.source, "pigeon-pgp", "the original source is kept");
}

/// The operator's recovery path: deleting the pin re-opens trust on first use.
#[test]
fn deleting_a_pin_reopens_first_use_and_refuses_a_rotated_key_only_once() {
    let fixture = fixture();
    fixture
        .storage
        .pin_pgp_peer_key("carol@example.org", "FPR-1", "armored-1", "pigeon-pgp")
        .expect("pin");
    fixture
        .storage
        .pin_pgp_peer_key("carol@example.org", "FPR-2", "armored-2", "pigeon-pgp")
        .expect("mismatch");
    assert_eq!(
        fixture
            .storage
            .get_pgp_peer_key("carol@example.org")
            .expect("get")
            .expect("row")
            .pin_status
            .as_deref(),
        Some("mismatch:FPR-2")
    );

    assert!(
        fixture
            .storage
            .delete_pgp_peer_key("carol@example.org")
            .expect("delete"),
        "the pin existed"
    );
    assert!(fixture
        .storage
        .get_pgp_peer_key("carol@example.org")
        .expect("get")
        .is_none());

    // Deleting again is a no-op that reports "nothing removed", so an operator can
    // re-run the command safely.
    assert!(!fixture
        .storage
        .delete_pgp_peer_key("carol@example.org")
        .expect("second delete"));

    // Clearing the pin lets the new key be adopted on the next contact, with a
    // clean status: this is a trust reset, not a rotation.
    fixture
        .storage
        .pin_pgp_peer_key("carol@example.org", "FPR-2", "armored-2", "pigeon-pgp")
        .expect("re-pin");
    let row = fixture
        .storage
        .get_pgp_peer_key("carol@example.org")
        .expect("get")
        .expect("row");
    assert_eq!(row.fingerprint, "FPR-2");
    assert!(row.pin_status.is_none());
}

/// Two concurrent first uses converge on one identity: the loser re-reads the
/// winner's row instead of replacing it.
#[test]
fn insert_pgp_key_if_absent_is_the_race_free_first_use_primitive() {
    let fixture = fixture();
    let account = new_account(&fixture.storage);

    assert!(
        fixture
            .storage
            .insert_pgp_key_if_absent(account, "public-a", b"sealed-a", "FPR-A")
            .expect("first insert"),
        "the first key is stored"
    );
    assert!(
        !fixture
            .storage
            .insert_pgp_key_if_absent(account, "public-b", b"sealed-b", "FPR-B")
            .expect("second insert"),
        "a second candidate must not overwrite an existing identity"
    );
    let row = fixture
        .storage
        .get_pgp_key(account)
        .expect("get")
        .expect("row");
    assert_eq!(row.fingerprint, "FPR-A");
    assert_eq!(row.public_armored, "public-a");

    // Rotation is the *other* primitive and still replaces the row.
    fixture
        .storage
        .put_pgp_key(account, "public-c", b"sealed-c", "FPR-C")
        .expect("rotate");
    assert_eq!(
        fixture
            .storage
            .get_pgp_key(account)
            .expect("get")
            .expect("row")
            .fingerprint,
        "FPR-C"
    );
}

/// `delivered_domains` records terminal per-domain verdicts so a retry can skip
/// them, and it refuses to write to a claim this worker no longer owns.
#[test]
fn queue_delivered_domains_accumulate_and_are_claim_scoped() {
    let fixture = fixture();
    let account = new_account(&fixture.storage);
    let message_id = fixture.storage.reserve_message_id().expect("reserve");
    let key = generate_content_key();
    fixture
        .storage
        .insert_message(
            NewMessage {
                account_id: account,
                direction: Direction::Out,
                from_addr: addr("owner@example.com"),
                to_addrs: vec![addr("carol@example.org"), addr("dave@example.net")],
                subject: "hi".to_string(),
                sealed_body: seal_content(
                    &key,
                    b"body",
                    message_aad(account, message_id).as_bytes(),
                )
                .expect("seal"),
                idempotency_key: None,
                delivered_for: None,
            },
            message_id,
        )
        .expect("insert");
    fixture.storage.queue_enqueue(message_id, 0).expect("queue");

    let job = fixture
        .storage
        .queue_claim("worker", 300)
        .expect("claim")
        .expect("job");
    assert!(
        job.delivered_domains.is_empty(),
        "a first attempt has delivered to nothing"
    );

    // A smarthost delivery is not domain-scoped: an empty name must be ignored.
    fixture
        .storage
        .queue_mark_domains_delivered(&job.claim_token, &["".to_string()])
        .expect("empty is ignored");

    fixture
        .storage
        .queue_mark_domains_delivered(&job.claim_token, &["Example.ORG".to_string()])
        .expect("mark");
    fixture
        .storage
        .queue_mark_domains_delivered(
            &job.claim_token,
            &["example.org".to_string(), "example.net".to_string()],
        )
        .expect("mark more");

    fixture
        .storage
        .queue_fail(&job.claim_token, "example.net deferred", 0)
        .expect("fail");
    let retried = fixture
        .storage
        .queue_claim("worker", 300)
        .expect("claim")
        .expect("due again");
    assert_eq!(
        retried.delivered_domains,
        vec!["example.org".to_string(), "example.net".to_string()],
        "the domains survive the retry, lowercased and de-duplicated"
    );

    // A token that owns nothing is rejected instead of writing a stale row.
    assert!(matches!(
        fixture
            .storage
            .queue_mark_domains_delivered("not-a-live-token", &["example.org".to_string()]),
        Err(StoreError::QueueClaim(_))
    ));
}

#[test]
fn peer_pins_are_per_address_and_reject_empty_material() {
    let fixture = fixture();
    assert!(fixture
        .storage
        .get_pgp_peer_key("carol@example.org")
        .expect("get")
        .is_none());
    assert!(matches!(
        fixture
            .storage
            .pin_pgp_peer_key("carol@example.org", "", "armored", "pigeon-pgp"),
        Err(StoreError::InvalidArgument(_))
    ));

    fixture
        .storage
        .pin_pgp_peer_key("carol@example.org", "FPR-1", "armored-1", "pigeon-pgp")
        .expect("pin one");
    fixture
        .storage
        .pin_pgp_peer_key("dave@example.net", "FPR-2", "armored-2", "pigeon-pgp")
        .expect("pin two");
    assert_eq!(
        fixture
            .storage
            .get_pgp_peer_key("dave@example.net")
            .expect("get")
            .expect("row")
            .fingerprint,
        "FPR-2"
    );
}

/// The sealed private key roundtrips through the store's BLOB column byte for
/// byte: this crate must never be the thing that mangles key material.
#[test]
fn a_sealed_private_key_roundtrips_through_the_database() {
    let fixture = fixture();
    let account = new_account(&fixture.storage);
    let master = MasterKey::parse(&TEST_KEY).expect("master key");
    let secret =
        b"-----BEGIN PGP PRIVATE KEY BLOCK-----\nsecret\n-----END PGP PRIVATE KEY BLOCK-----\n";
    let content_key = generate_content_key();
    let sealed_body = seal_content(&content_key, secret, b"pgp:1").expect("seal");
    let wrapped = master
        .wrap_content_key(&content_key, b"pgp:1")
        .expect("wrap");
    let mut blob = Vec::new();
    blob.extend_from_slice(&(wrapped.len() as u32).to_be_bytes());
    blob.extend_from_slice(&wrapped);
    blob.extend_from_slice(&sealed_body);

    fixture
        .storage
        .put_pgp_key(account, "public-armored", &blob, "FPR")
        .expect("put");
    let stored = fixture
        .storage
        .get_pgp_key(account)
        .expect("get")
        .expect("row")
        .private_sealed;
    assert_eq!(stored, blob);

    // And the envelope still opens under the same master key with the AAD the
    // API layer uses.
    let wrapped_len = u32::from_be_bytes(stored[..4].try_into().expect("length prefix")) as usize;
    let opened_key = master
        .unwrap_content_key(&stored[4..4 + wrapped_len], b"pgp:1")
        .expect("unwrap");
    let opened = open_content(&opened_key, &stored[4 + wrapped_len..], b"pgp:1").expect("open");
    assert_eq!(opened, secret);
    assert!(
        open_content(&opened_key, &stored[4 + wrapped_len..], b"pgp:2").is_err(),
        "the AAD binds the key to its account"
    );
}

#[test]
fn verifying_a_claim_requires_the_token_that_was_looked_up() {
    // Review advisories R3-001 / R4-002: the write that records the verdict is
    // conditional on the token the lookup returned, so a claim deleted and
    // re-created while DNS was being checked is never marked verified.
    let fixture = fixture();
    let acme = fixture.storage.create_org("Acme").expect("org");
    let first = fixture
        .storage
        .create_org_domain(acme, "acme.com")
        .expect("claim");

    // A token that is not the one the lookup returned writes nothing.
    let written = fixture
        .storage
        .mark_org_domain_verified(acme, "acme.com", "a-token-that-never-was")
        .expect("cas verdict");
    assert!(!written, "a foreign token never verifies a claim");
    let row = fixture
        .storage
        .get_org_domain("acme.com")
        .expect("lookup")
        .expect("claim");
    assert!(!row.verified, "the claim stays unverified");

    // The token the caller actually looked up is the only key that verifies.
    let written = fixture
        .storage
        .mark_org_domain_verified(acme, "acme.com", &first.verification_token)
        .expect("cas verdict");
    assert!(written, "the looked-up token verifies the claim");
    let row = fixture
        .storage
        .get_org_domain("acme.com")
        .expect("lookup")
        .expect("claim");
    assert!(row.verified);

    // A re-created claim (fresh token) is not verifiable with the old proof.
    fixture
        .storage
        .delete_org_domain(acme, "acme.com")
        .expect("release");
    let second = fixture
        .storage
        .create_org_domain(acme, "acme.com")
        .expect("re-claim");
    let written = fixture
        .storage
        .mark_org_domain_verified(acme, "acme.com", &first.verification_token)
        .expect("cas verdict");
    assert!(!written, "the previous claim's token verifies nothing");
    let row = fixture
        .storage
        .get_org_domain("acme.com")
        .expect("lookup")
        .expect("claim");
    assert!(!row.verified);
    assert_ne!(
        first.verification_token, second.verification_token,
        "a re-created claim carries a fresh token"
    );
}

#[test]
fn the_account_org_name_lookup_answers_in_one_query() {
    // Review advisory R3-002: membership and name resolve together, so a
    // concurrent organization deletion cannot split the answer.
    let fixture = fixture();
    let acme = fixture.storage.create_org("Acme").expect("org");
    let account = fixture
        .storage
        .create_account(&addr("member@example.com"))
        .expect("account");

    // A personal workspace answers None, not an error.
    let org = fixture
        .storage
        .get_account_org_name(account)
        .expect("lookup");
    assert!(org.is_none(), "no membership: {org:?}");

    fixture
        .storage
        .set_account_org(account, Some(acme), OrgRole::Member)
        .expect("join");
    let (org_id, name) = fixture
        .storage
        .get_account_org_name(account)
        .expect("lookup")
        .expect("member of Acme");
    assert_eq!(org_id, acme);
    assert_eq!(name, "Acme");

    // An unknown account is NotFound, never a silent None.
    assert!(matches!(
        fixture.storage.get_account_org_name(999_999),
        Err(StoreError::NotFound)
    ));
}

#[test]
fn an_unverified_claim_expires_after_seven_days_and_frees_the_domain() {
    // Issue #1 (review advisory R1-001): a pending claim that is never verified
    // would hold its domain hostage forever — the UNIQUE name answers 409 to
    // every other organization, and only the claimant could release it.
    // Unverified claims therefore expire after 7 days and free the domain;
    // verified claims never expire.
    let fixture = fixture();
    let acme = fixture.storage.create_org("Acme").expect("org");
    let created = fixture
        .storage
        .create_org_domain(acme, "acme.com")
        .expect("claim");

    // Age the claim past the TTL, exactly as a week of waiting would.
    fixture
        .storage
        .raw_conn()
        .execute(
            "UPDATE org_domains SET created_at = datetime('now', '-8 days') WHERE id = ?1",
            [created.id],
        )
        .expect("age the claim");

    // Any read sweeps it: the ghost is gone from listings and lookups.
    let listed = fixture.storage.list_org_domains(acme).expect("list");
    assert!(
        listed.is_empty(),
        "an expired pending claim must be swept: {listed:?}"
    );
    assert!(fixture
        .storage
        .get_org_domain("acme.com")
        .expect("lookup")
        .is_none());

    // The domain is free again: another organization can claim it.
    let other = fixture.storage.create_org("Other").expect("org");
    let reclaimed = fixture
        .storage
        .create_org_domain(other, "acme.com")
        .expect("the expired claim must not block a new claimant");
    assert_eq!(reclaimed.org_id, other);

    // A VERIFIED claim never expires, however old it gets.
    let fresh = fixture
        .storage
        .create_org_domain(acme, "fresh.com")
        .expect("claim");
    fixture
        .storage
        .mark_org_domain_verified(acme, "fresh.com", &fresh.verification_token)
        .expect("verify");
    fixture
        .storage
        .raw_conn()
        .execute(
            "UPDATE org_domains SET created_at = datetime('now', '-30 days') WHERE id = ?1",
            [fresh.id],
        )
        .expect("age far past the TTL");
    let survived = fixture.storage.list_org_domains(acme).expect("list");
    assert_eq!(
        survived.len(),
        1,
        "a verified claim never expires: {survived:?}"
    );
    assert_eq!(survived[0].name, "fresh.com");
}

#[test]
fn a_young_unverified_claim_survives_the_sweep() {
    // The TTL sweeps only claims older than 7 days: a claim in its first week
    // is a legitimate pending intent, not a hostage. This is the half the
    // previous test could not distinguish (a purge-without-TTL mutation stayed
    // green there).
    let fixture = fixture();
    let acme = fixture.storage.create_org("Acme").expect("org");
    let young = fixture
        .storage
        .create_org_domain(acme, "acme.com")
        .expect("claim");
    fixture
        .storage
        .raw_conn()
        .execute(
            "UPDATE org_domains SET created_at = datetime('now', '-1 day') WHERE id = ?1",
            [young.id],
        )
        .expect("age one day");

    let listed = fixture.storage.list_org_domains(acme).expect("list");
    assert_eq!(listed.len(), 1, "a young claim must survive the sweep");
    assert!(!listed[0].verified);
}

// ------------------------------------------------------ inbound SMTP rejections

fn smtp_rejection(rcpt_to: &str, peer_ip: &str) -> NewSmtpRejection {
    NewSmtpRejection {
        peer_ip: peer_ip.to_string(),
        helo: Some("sender.example".to_string()),
        mail_from: Some("dana@example.org".to_string()),
        rcpt_to: Some(rcpt_to.to_string()),
        code: 550,
        reason: "5.1.1 no such mailbox here".to_string(),
        policy: "local_resolution".to_string(),
    }
}

#[test]
fn migration_0024_adds_the_smtp_rejections_table_to_an_existing_database() {
    // A database created by an earlier build: migrations `0001`-`0023` applied.
    // The upgrade must add the durable rejection table without disturbing
    // existing mail (Gitea #198).
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("legacy.db");
    let conn = rusqlite::Connection::open(&path).expect("open legacy db");
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS _migrations (
            id   INTEGER PRIMARY KEY,
            name TEXT UNIQUE NOT NULL
        )",
    )
    .expect("_migrations");
    // `MIGRATIONS[23]` is `0024`; everything before it is the pre-upgrade shape.
    for (index, sql) in MIGRATIONS.iter().enumerate().take(23) {
        conn.execute_batch(sql).expect("apply pre-0024 migration");
        conn.execute(
            "INSERT INTO _migrations (id, name) VALUES (?1, ?2)",
            params![(index + 1) as i64, format!("m{:04}", index + 1)],
        )
        .expect("record pre-0024 migration");
    }
    conn.execute_batch(
        "INSERT INTO accounts (id, email, email_norm)
              VALUES (1, 'owner@example.com', 'owner@example.com');",
    )
    .expect("legacy account");
    assert_eq!(
        count_raw(
            &conn,
            "SELECT COUNT(*) FROM sqlite_master
              WHERE type = 'table' AND name = 'smtp_rejections'"
        ),
        0,
        "the pre-0024 shape has no rejection table"
    );

    // The upgrade itself: exactly the `0024` batch, recorded the way the runner
    // records it.
    let migration_0024 = MIGRATIONS.get(23).expect("0024 is the next migration");
    conn.execute_batch(migration_0024).expect("apply 0024");
    conn.execute(
        "INSERT INTO _migrations (id, name) VALUES (24, 'm0024')",
        [],
    )
    .expect("record 0024");
    drop(conn);

    let storage = SqliteStorage::open(&path).expect("open upgraded db");
    assert_eq!(
        count(
            &storage,
            "SELECT COUNT(*) FROM sqlite_master
              WHERE type = 'table' AND name = 'smtp_rejections'"
        ),
        1,
        "`0024` creates the smtp_rejections table"
    );
    for column in [
        "created_at",
        "peer_ip",
        "helo",
        "mail_from",
        "rcpt_to",
        "code",
        "reason",
        "policy",
    ] {
        assert_eq!(
            count(
                &storage,
                &format!(
                    "SELECT COUNT(*) FROM pragma_table_info('smtp_rejections') WHERE name = '{column}'"
                )
            ),
            1,
            "smtp_rejections must carry `{column}`"
        );
    }
    let (id, email) = storage.get_account(1).expect("legacy account survives");
    assert_eq!(id, 1);
    assert_eq!(email, addr("owner@example.com"));
    assert_eq!(count(&storage, "SELECT COUNT(*) FROM smtp_rejections"), 0);
}

#[test]
fn smtp_rejections_retention_prunes_rows_older_than_the_window_on_insert() {
    let fixture = fixture();
    let old = fixture
        .storage
        .record_smtp_rejection(&smtp_rejection("ghost@example.com", "203.0.113.7"))
        .expect("record old rejection");
    let fresh = fixture
        .storage
        .record_smtp_rejection(&smtp_rejection("ghost@example.com", "203.0.113.8"))
        .expect("record fresh rejection");

    // Age the first row past the retention window, straight in SQLite: the
    // store has no "backdate" seam and the sweep compares created_at.
    fixture
        .storage
        .raw_conn()
        .execute(
            "UPDATE smtp_rejections SET created_at = datetime('now', ?1) WHERE id = ?2",
            params![format!("-{} days", SMTP_REJECTION_RETENTION_DAYS + 1), old],
        )
        .expect("age old row");

    // The next insert prunes expired rows as part of the bounded write path.
    let newest = fixture
        .storage
        .record_smtp_rejection(&smtp_rejection("ghost@example.com", "203.0.113.9"))
        .expect("record newest rejection");
    assert_eq!(
        count(
            &fixture.storage,
            &format!("SELECT COUNT(*) FROM smtp_rejections WHERE id = {old}")
        ),
        0,
        "rows older than the retention window are pruned on insert"
    );
    assert_eq!(
        count(
            &fixture.storage,
            &format!("SELECT COUNT(*) FROM smtp_rejections WHERE id = {fresh}")
        ),
        1,
        "rows inside the window survive"
    );
    assert_eq!(
        count(
            &fixture.storage,
            &format!("SELECT COUNT(*) FROM smtp_rejections WHERE id = {newest}")
        ),
        1,
        "the new row is stored"
    );
}

#[test]
fn smtp_rejection_prune_deletes_at_most_the_cap_per_call() {
    let fixture = fixture();
    for index in 0..3 {
        fixture
            .storage
            .record_smtp_rejection(&smtp_rejection(
                "ghost@example.com",
                &format!("203.0.113.{index}"),
            ))
            .expect("record rejection");
    }
    fixture
        .storage
        .raw_conn()
        .execute(
            "UPDATE smtp_rejections SET created_at = datetime('now', ?1)",
            params![format!("-{} days", SMTP_REJECTION_RETENTION_DAYS + 1)],
        )
        .expect("age rows");

    let first = fixture
        .storage
        .prune_smtp_rejections(SMTP_REJECTION_RETENTION_DAYS, 2)
        .expect("prune");
    assert_eq!(first, 2, "one prune pass stops at max_rows");
    assert_eq!(
        count(&fixture.storage, "SELECT COUNT(*) FROM smtp_rejections"),
        1
    );
    let second = fixture
        .storage
        .prune_smtp_rejections(SMTP_REJECTION_RETENTION_DAYS, MAX_SMTP_REJECTION_PRUNE)
        .expect("prune");
    assert_eq!(second, 1);
    assert_eq!(
        count(&fixture.storage, "SELECT COUNT(*) FROM smtp_rejections"),
        0
    );
}

#[test]
fn a_prune_failure_does_not_lose_the_new_rejection_row() {
    // R1-002: the retention sweep is housekeeping, the row is the product. A
    // transient failure to delete an expired row must never cost the refusal
    // the operator came for.
    let fixture = fixture();
    let expired = fixture
        .storage
        .record_smtp_rejection(&smtp_rejection("ghost@example.com", "203.0.113.7"))
        .expect("record expired rejection");
    fixture
        .storage
        .raw_conn()
        .execute(
            "UPDATE smtp_rejections SET created_at = datetime('now', ?1) WHERE id = ?2",
            params![
                format!("-{} days", SMTP_REJECTION_RETENTION_DAYS + 1),
                expired
            ],
        )
        .expect("age the row");

    // Make the sweep fail while the insert keeps working: a trigger aborts every
    // delete on the table, which is exactly the injected fault this test needs.
    fixture
        .storage
        .raw_conn()
        .execute_batch(
            "CREATE TRIGGER reject_the_prune BEFORE DELETE ON smtp_rejections
             BEGIN SELECT RAISE(ABORT, 'the prune is blocked'); END;",
        )
        .expect("install the failing sweep");

    let fresh = fixture
        .storage
        .record_smtp_rejection(&smtp_rejection("ghost@example.com", "203.0.113.9"))
        .expect("a prune failure must not fail the insert");

    assert_eq!(
        count(
            &fixture.storage,
            &format!("SELECT COUNT(*) FROM smtp_rejections WHERE id = {fresh}")
        ),
        1,
        "the new row is stored even though the sweep failed"
    );
    assert_eq!(
        count(
            &fixture.storage,
            &format!("SELECT COUNT(*) FROM smtp_rejections WHERE id = {expired}")
        ),
        1,
        "the expired row survives when the sweep cannot delete it"
    );
}

#[test]
fn smtp_rejection_prune_is_bounded_in_work_not_only_in_rows() {
    // R1-002: the row cap bounds what one pass deletes, not what it scans. The
    // sweep must therefore be an ordered range scan over `created_at` (at most
    // `max_rows` index entries), never a scan of the expired backlog followed by
    // a sort of it: that cost grows with every refusal the table has accumulated.
    let fixture = fixture();
    let plan: Vec<String> = {
        let conn = fixture.storage.raw_conn();
        let mut stmt = conn
            .prepare(&format!("EXPLAIN QUERY PLAN {PRUNE_SMTP_REJECTIONS_SQL}"))
            .expect("prepare the plan query");
        stmt.query_map(
            params![
                format!("-{} days", SMTP_REJECTION_RETENTION_DAYS),
                MAX_SMTP_REJECTION_PRUNE
            ],
            |row| row.get::<_, String>(3),
        )
        .expect("query the plan")
        .collect::<rusqlite::Result<Vec<_>>>()
        .expect("read the plan")
    };

    assert!(
        plan.iter()
            .any(|step| step.contains("idx_smtp_rejections_created_at")),
        "the sweep must be served by the created_at index: {plan:?}"
    );
    assert!(
        !plan.iter().any(|step| step.contains("TEMP B-TREE")),
        "the sweep must not sort the expired backlog: {plan:?}"
    );
}

#[test]
fn smtp_rejections_lookup_returns_the_row_for_a_recipient() {
    let fixture = fixture();
    let id = fixture
        .storage
        .record_smtp_rejection(&NewSmtpRejection {
            peer_ip: "203.0.113.7".to_string(),
            helo: Some("sender.example".to_string()),
            mail_from: Some("dana@example.org".to_string()),
            rcpt_to: Some("Ghost@example.com".to_string()),
            code: 550,
            reason: "5.1.1 no such mailbox here".to_string(),
            policy: "local_resolution".to_string(),
        })
        .expect("record rejection");
    fixture
        .storage
        .record_smtp_rejection(&smtp_rejection("other@example.com", "203.0.113.8"))
        .expect("record other rejection");

    let rows = fixture
        .storage
        .list_smtp_rejections("ghost@example.com", 10)
        .expect("lookup");
    assert_eq!(rows.len(), 1, "only the matching recipient is returned");
    let row = &rows[0];
    assert_eq!(row.id, id);
    assert_eq!(row.peer_ip, "203.0.113.7");
    assert_eq!(row.helo.as_deref(), Some("sender.example"));
    assert_eq!(row.mail_from.as_deref(), Some("dana@example.org"));
    assert_eq!(row.rcpt_to.as_deref(), Some("Ghost@example.com"));
    assert_eq!(row.code, 550);
    assert_eq!(row.reason, "5.1.1 no such mailbox here");
    assert_eq!(row.policy, "local_resolution");
    assert!(!row.created_at.is_empty());

    // The lookup folds ASCII case on the local part, like every address lookup.
    assert_eq!(
        fixture
            .storage
            .list_smtp_rejections("GHOST@EXAMPLE.COM", 10)
            .expect("lookup")
            .len(),
        1
    );
    assert!(fixture
        .storage
        .list_smtp_rejections("nobody@example.com", 10)
        .expect("lookup")
        .is_empty());
}
