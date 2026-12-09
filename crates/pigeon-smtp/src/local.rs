//! Local-recipient resolution and storage, shared by the inbound SMTP server
//! and the delivery worker (issue #100).
//!
//! Before this module the two paths disagreed: the inbound server resolved
//! recipients against the store (mailbox → sender alias → catch-all rule) and
//! sealed a copy per account, while the outbound worker always opened an SMTP
//! transaction to the recipient's MX — even when that MX was its own server.
//! Self-delivery then depended on hairpin NAT, container DNS and the outbound
//! STARTTLS policy, and failed terminally whenever any of those five layers
//! shifted. Both callers now share this module: one resolver, one storage
//! path, one behavior.

use std::collections::{BTreeMap, BTreeSet};

use pigeon_api::db::ApiDb;
use pigeon_api::handlers::wkd::INBOUND_E2E;
use pigeon_api::webhooks::{WebhookEmitter, WebhookEvent};
use pigeon_core::types::CatchallAction;
use pigeon_core::{Direction, EmailAddress};
use pigeon_crypto::MasterKey;
use store::{
    sanitize_lang_tag, CatchallAssignmentRow, CatchallRuleRow, NewMessage, SqliteStorage, Storage,
};

use crate::error::{Result, SmtpError};
use crate::server::{decode_rfc2047, parse_message, CatchallSource, MAX_RECIPIENTS};

/// How one recipient resolved against this deployment.
#[derive(Debug, Clone)]
pub(crate) enum LocalResolution {
    /// The address belongs to the account itself.
    Direct(i64),
    /// The address is a sender alias: every holder gets a sealed copy marked
    /// with the address it arrived for.
    Alias(Vec<i64>),
    /// The domain's catch-all route assigns the message to these (unpaused)
    /// accounts, each marked with the address it arrived for.
    Catchall(Vec<i64>),
    /// A catch-all `discard` rule accepts and drops: terminal for the sender,
    /// nothing stored.
    DiscardRule,
    /// A catch-all `route` rule whose every assignee is paused: accepted and
    /// dropped, same outcome as `DiscardRule` but a distinct cause an operator
    /// needs to see in logs.
    DiscardRouteAllPaused,
    /// Not hosted here: the recipient belongs in the remote MX flow.
    NotLocal,
}

/// Resolve `recipient` in the documented order: exact mailbox, then sender
/// alias, then the domain's catch-all rule.
/// Resolve every recipient in one pass, memoizing per-domain rule/assignee
/// lookups and per-alias holder lookups so a message with N recipients on one
/// catch-all domain costs one rule lookup + one assignee lookup, not N of each
/// (issue #105 R1: the base ingest loop had these caches; the shared extraction
/// dropped them).
pub(crate) fn resolve_all_local(
    store: &SqliteStorage,
    db: &ApiDb,
    catchall: &dyn CatchallSource,
    recipients: &[EmailAddress],
) -> Result<Vec<(EmailAddress, LocalResolution)>> {
    let mut rules: BTreeMap<String, Option<CatchallRuleRow>> = BTreeMap::new();
    let mut assignees: BTreeMap<String, Vec<CatchallAssignmentRow>> = BTreeMap::new();
    let mut alias_holders: BTreeMap<String, Vec<i64>> = BTreeMap::new();
    let mut results = Vec::with_capacity(recipients.len());
    for recipient in recipients {
        let resolution = resolve_local_with_caches(
            store,
            db,
            catchall,
            recipient,
            &mut rules,
            &mut assignees,
            &mut alias_holders,
        )?;
        results.push((recipient.clone(), resolution));
    }
    Ok(results)
}

fn resolve_local_with_caches(
    store: &SqliteStorage,
    db: &ApiDb,
    catchall: &dyn CatchallSource,
    recipient: &EmailAddress,
    rules: &mut BTreeMap<String, Option<CatchallRuleRow>>,
    assignees: &mut BTreeMap<String, Vec<CatchallAssignmentRow>>,
    alias_holders: &mut BTreeMap<String, Vec<i64>>,
) -> Result<LocalResolution> {
    if let Some(account_id) = db
        .account_id_by_email(&recipient.normalized())
        .map_err(SmtpError::from)?
    {
        return Ok(LocalResolution::Direct(account_id));
    }
    let normalized = recipient.normalized();
    if !alias_holders.contains_key(&normalized) {
        let holders = store
            .accounts_for_alias(&normalized)
            .map_err(SmtpError::from)?;
        alias_holders.insert(normalized.clone(), holders);
    }
    let holders = alias_holders
        .get(&normalized)
        .map(Vec::as_slice)
        .unwrap_or_default();
    if !holders.is_empty() {
        return Ok(LocalResolution::Alias(holders.to_vec()));
    }
    let domain = recipient.domain().to_string();
    if !rules.contains_key(&domain) {
        let rule = catchall.rule_for(&domain)?;
        rules.insert(domain.clone(), rule);
    }
    match rules.get(&domain).and_then(Option::as_ref) {
        Some(rule) if rule.action == CatchallAction::Route => {
            if !assignees.contains_key(&domain) {
                let rows = catchall.assignees_for(&domain)?;
                assignees.insert(domain.clone(), rows);
            }
            let live: Vec<i64> = assignees
                .get(&domain)
                .map(Vec::as_slice)
                .unwrap_or_default()
                .iter()
                .filter(|row| !row.paused)
                .map(|row| row.account_id)
                .collect();
            if live.is_empty() {
                // A route rule with every assignee paused accepts and drops,
                // exactly like `discard`: the domain is configured to take
                // catch-all mail, so refusing it would turn a member's holiday
                // switch into a delivery failure for the sender.
                Ok(LocalResolution::DiscardRouteAllPaused)
            } else {
                Ok(LocalResolution::Catchall(live))
            }
        }
        // Anti-enumeration: accepted, then dropped.
        Some(_) => Ok(LocalResolution::DiscardRule),
        None => Ok(LocalResolution::NotLocal),
    }
}

/// Whether the deployment accepts `RCPT TO` for a recipient that resolved this
/// way, which is the question the inbound server must answer *before* `DATA`
/// (issue #112).
///
/// Every outcome except [`LocalResolution::NotLocal`] is a "yes". A catch-all
/// `discard` rule and an all-paused `route` are accepted **and dropped**: that is
/// the anti-enumeration answer, because a sender that can tell a refused address
/// from an accepted one can map the deployment's mailboxes.
pub(crate) fn accepts_recipient(resolution: &LocalResolution) -> bool {
    !matches!(resolution, LocalResolution::NotLocal)
}

/// One sealed copy to write: who receives it, and under which shared-address
/// marker. `via` is the event fragment the mailbox owner reads to tell "own
/// address" (empty) from "shared alias" (` via=alias`) and from "catch-all
/// route" (` via=catchall`).
#[derive(Debug, Clone)]
pub(crate) struct LocalCopy {
    pub account_id: i64,
    pub delivered_for: Option<String>,
    pub via: &'static str,
    pub recipient: EmailAddress,
}

/// The message being delivered locally: the envelope sender, the trace fragment
/// the `email.received` event carries, and the exact bytes to seal.
pub(crate) struct LocalDocument<'a> {
    pub from: &'a EmailAddress,
    pub origin: &'a str,
    pub bytes: &'a [u8],
}

/// What makes a local-delivery **retry** idempotent, and where the per-domain
/// terminal record is written.
///
/// Present only on the worker path: the inbound server has no queue row and no
/// retry, so it stores each copy under a fresh id (a duplicate SMTP delivery is
/// still a second message, exactly as before).
pub(crate) struct LocalRetry<'a> {
    /// The queue job's message id. It is stable across every attempt of one
    /// delivery, which is what lets a replayed group resolve to the row an
    /// earlier attempt already wrote (issue #9).
    pub job_message_id: i64,
    /// The live claim token: the domains this delivery finishes are recorded on
    /// its queue row, so the next attempt targets only what is outstanding.
    pub claim_token: &'a str,
    /// The distinct domains that still owe a **remote** delivery in this job.
    ///
    /// Resolution is per recipient, so one domain can hold a hosted recipient
    /// (a sealed copy is owed) *and* an unknown one (it goes to the remote MX
    /// flow). Such a mixed domain is not locally terminal: marking it here would
    /// let the next attempt's domain-scoped retry filter drop the remote
    /// recipient and settle the job as `email.sent` while it was never delivered
    /// (issue #35). Only the SMTP verdict path marks these domains; a retry
    /// re-runs the copies, which replay under their idempotency key instead of
    /// duplicating (issue #9).
    pub remote_domains: &'a BTreeSet<String>,
}

/// Seal and store one inbound copy per `(account, delivered_for)` group —
/// the exact storage path the inbound server uses: the `messages` row, the
/// `api_messages` row the API read path opens bodies from, and the
/// `email.received` event. Two recipients that resolve to the same account
/// and marker share one sealed body; the body is the document verbatim (for
/// the worker: the prepared, DKIM-signed MIME, the same bytes a remote MX
/// would have received). Returns the stored message ids in group order.
///
/// **A retried delivery writes each group exactly once.** Every group carries a
/// deterministic idempotency key derived from `retry`
/// (`local:<job>:<account>:<marker>`), and `Storage::insert_message` resolves a
/// replayed key to the row already stored instead of inserting a second copy, so
/// a group an earlier attempt finished is recognised and left alone. A group the
/// earlier attempt only *half* wrote (message row committed, lifecycle row not)
/// is discarded and written again — that body is sealed under a row id whose
/// content key never reached `api_messages`, so it could never be opened.
/// Each domain is marked terminal on the queue row as soon as its **last** group
/// is written, so a retry normally does not even revisit a finished domain. That
/// marking is per domain, not per group: the retry filter is domain-scoped, so
/// marking a domain while one of its recipients is still unwritten would silently
/// drop that recipient. A domain is locally terminal only when it owes **no**
/// remote delivery in this job ([`LocalRetry::remote_domains`]): a mixed domain
/// settles through its SMTP verdict, and its copies are replayed idempotently on
/// a retry (issue #35).
pub(crate) fn store_local_copies(
    store: &SqliteStorage,
    db: &ApiDb,
    master_key: &MasterKey,
    // Where the `email.received` events go (webhooks). Both callers — the
    // inbound server and the delivery worker — pass their own emitter.
    webhooks: &dyn WebhookEmitter,
    document: LocalDocument<'_>,
    copies: &[LocalCopy],
    retry: Option<&LocalRetry<'_>>,
) -> Result<Vec<i64>> {
    let LocalDocument {
        from,
        origin,
        bytes,
    } = document;
    let parsed = parse_message(bytes);
    let subject = decode_rfc2047(parsed.header("Subject").unwrap_or_default());
    // RFC 3282 `Content-Language`. The value is sender-controlled and ends up in
    // an HTML attribute (the reader frame's `<html lang>`), so it is normalized
    // here to the same BCP-47-ish tag the webmail accepts; absent or empty is
    // `None`, never a guessed language. Computed once: every copy of one
    // document shares the language of that document.
    let lang = parsed
        .header("Content-Language")
        .and_then(sanitize_lang_tag);
    // RFC 5322 recipients as the sender wrote them, for reply-all. Parsed once
    // per document: every copy shares the same original headers. Only the
    // `To:`/`Cc:` headers are read — never the envelope — so a blind-copy
    // recipient cannot leak into any view. Stored case-folded so a client can
    // dedup addresses case-insensitively.
    let header_to = header_recipients(parsed.addresses("To"));
    let header_cc = header_recipients(parsed.addresses("Cc"));

    let mut per_account: BTreeMap<(i64, Option<String>), Vec<&LocalCopy>> = BTreeMap::new();
    for copy in copies {
        per_account
            .entry((copy.account_id, copy.delivered_for.clone()))
            .or_default()
            .push(copy);
    }

    // How many groups each hosted domain still owes. A domain becomes terminal
    // when this reaches zero, i.e. when its last recipient is stored.
    let mut pending: BTreeMap<String, usize> = BTreeMap::new();
    for group in per_account.values() {
        for domain in group_domains(group) {
            *pending.entry(domain).or_insert(0) += 1;
        }
    }

    let mut stored_ids = Vec::new();
    for ((account_id, delivered_for), group) in per_account {
        let via = group[0].via;
        let recipients: Vec<EmailAddress> =
            group.iter().map(|copy| copy.recipient.clone()).collect();
        // Deterministic per `(job, account, marker)`: a retry of the same job
        // presents the same key for the same group, so the insert replays instead
        // of writing a second copy.
        let idempotency_key = retry.map(|retry| {
            format!(
                "local:{}:{}:{}",
                retry.job_message_id,
                account_id,
                delivered_for.as_deref().unwrap_or("-")
            )
        });
        let mut copy = insert_sealed_copy(
            store,
            master_key,
            account_id,
            from,
            &recipients,
            &subject,
            bytes,
            idempotency_key.clone(),
            delivered_for.clone(),
            lang.as_deref(),
        )?;
        if copy.wrapped_key.is_none() {
            // The key replayed: an earlier attempt of this job already wrote this
            // group's message row.
            if db
                .email_status_and_folder_for_message(copy.message_id)
                .map_err(SmtpError::from)?
                .is_some()
            {
                // The group is complete: message row and lifecycle row are both
                // there, so a retry writes nothing for it and cannot duplicate it.
                // (The `email.received` event is written after the lifecycle row;
                // an attempt that died in between leaves the group complete and
                // that audit line missing, which is the cheaper loss.)
                stored_ids.push(copy.message_id);
                mark_finished_domains(store, retry, &mut pending, &group);
                continue;
            }
            // Half-written: the message row landed, the lifecycle row that holds
            // the wrapped content key did not. That body is sealed under *its* id
            // and its content key is gone, so the copy can never be opened — drop
            // it and write the group again (the key is free once the row is gone).
            store
                .delete_message(copy.message_id)
                .map_err(SmtpError::from)?;
            copy = insert_sealed_copy(
                store,
                master_key,
                account_id,
                from,
                &recipients,
                &subject,
                bytes,
                idempotency_key,
                delivered_for,
                lang.as_deref(),
            )?;
            if copy.wrapped_key.is_none() {
                return Err(SmtpError::Protocol(format!(
                    "local copy for account {account_id} replayed twice: the group cannot be \
                     completed without duplicating it"
                )));
            }
        }
        let Some(wrapped_key) = copy.wrapped_key else {
            unreachable!("both branches above guarantee a fresh insert");
        };
        let stored_id = copy.message_id;

        // The wrapped content key lives in `api_messages` (the API's read path
        // opens bodies from there). Without this row the body would be
        // unrecoverable, so a failure here is a failure of the whole copy. Written
        // *if absent*: the group is fresh by construction here, and the tolerant
        // form keeps a concurrent completion from failing the attempt.
        db.insert_email_if_absent(&pigeon_api::db::NewEmail {
            account_id,
            message_id: stored_id,
            public_id: pigeon_api::ids::derived(pigeon_api::ids::MSG, stored_id),
            status: "received".to_string(),
            to_addrs: recipients.iter().map(ToString::to_string).collect(),
            cc_addrs: Vec::new(),
            // Captured from the document's own `To:`/`Cc:` headers (never the
            // envelope), so reply-all can address everyone the sender included.
            header_to_addrs: header_to.clone(),
            header_cc_addrs: header_cc.clone(),
            tags: Vec::new(),
            sandbox: false,
            // The copy is sealed at rest by the receiving server — identical
            // semantics to an inbound accept, transport differences aside
            // (local delivery never crosses a network at all).
            e2e: INBOUND_E2E.as_str().to_string(),
            wrapped_key,
        })?;

        // Recorded on the row so a mailbox owner can tell "this arrived because I
        // own the address" from "this arrived for a shared alias" and from "the
        // domain routes unknown addresses here".
        let delivered = match &group[0].delivered_for {
            Some(address) => format!(" delivered_for={address}"),
            None => String::new(),
        };
        let detail = format!("from={from} {origin}{via}{delivered}");
        store.record_event(stored_id, "email.received", &detail)?;
        // Same funnel rule as the delivery worker: after the store write, one
        // non-blocking hand-off, no outcome read back.
        webhooks.emit(WebhookEvent {
            message_id: stored_id,
            kind: "email.received",
            detail: &detail,
        });
        stored_ids.push(stored_id);
        mark_finished_domains(store, retry, &mut pending, &group);
    }
    Ok(stored_ids)
}

/// One stored copy: the row id that now holds the body, and the content key to
/// store for it.
struct SealedCopy {
    message_id: i64,
    /// `Some` when this call wrote the row. `None` means the idempotency key
    /// replayed an existing row: the body on disk was sealed under **that** row's
    /// id by the attempt that wrote it, and its content key belongs to that
    /// attempt, not to this one.
    wrapped_key: Option<Vec<u8>>,
}

/// Reserve an id, seal `document` under it and insert the message row.
#[allow(clippy::too_many_arguments)]
fn insert_sealed_copy(
    store: &SqliteStorage,
    master_key: &MasterKey,
    account_id: i64,
    from: &EmailAddress,
    recipients: &[EmailAddress],
    subject: &str,
    document: &[u8],
    idempotency_key: Option<String>,
    delivered_for: Option<String>,
    lang: Option<&str>,
) -> Result<SealedCopy> {
    // The id is reserved first so the body can be sealed with it as AAD; the row
    // then either carries that id or does not exist. A replay burns the reserved id
    // (`AUTOINCREMENT` never reissues it), which is why the *returned* id — not the
    // reserved one — is what the caller stores.
    let message_id = store.reserve_message_id()?;
    let message_aad = format!("account:{account_id}:message:{message_id}");
    let content_key = pigeon_crypto::generate_content_key();
    let wrapped_key = master_key
        .wrap_content_key(&content_key, message_aad.as_bytes())
        .map_err(store::StoreError::from)?;
    let sealed_body = pigeon_crypto::seal_content(&content_key, document, message_aad.as_bytes())
        .map_err(store::StoreError::from)?;
    let stored_id = store
        .insert_message_with_lang(
            NewMessage {
                account_id,
                direction: Direction::In,
                from_addr: from.clone(),
                to_addrs: recipients.to_vec(),
                subject: subject.to_string(),
                sealed_body,
                idempotency_key,
                delivered_for,
            },
            message_id,
            lang,
        )
        .map_err(SmtpError::from)?;
    Ok(SealedCopy {
        message_id: stored_id,
        wrapped_key: (stored_id == message_id).then_some(wrapped_key),
    })
}

/// Normalize parsed header addresses to the stored form (case-folded specs).
/// `None` when the header was absent or held no parseable address: no capture,
/// never an invented empty list.
///
/// Capped at [`MAX_RECIPIENTS`] (50), the envelope's own per-message limit: a
/// crafted `To:`/`Cc:` can otherwise carry millions of parseable addresses that
/// would be serialized whole into the lifecycle columns and echoed back by the
/// API (issue #71). Reply-all metadata is best-effort, so the excess is
/// deliberately discarded — the kept prefix preserves header order and delivery
/// is unaffected; only this metadata view is truncated.
fn header_recipients(addresses: Vec<EmailAddress>) -> Option<Vec<String>> {
    let normalized: Vec<String> = addresses
        .into_iter()
        .map(|address| address.normalized())
        .take(MAX_RECIPIENTS)
        .collect();
    (!normalized.is_empty()).then_some(normalized)
}

/// Record `group`'s domains as terminal once no group of theirs is left.
///
/// Per **domain**, not per group: the retry filter is domain-scoped, so marking a
/// domain while one of its recipients is still unwritten would silently drop that
/// recipient. Failing to record it is not fatal for this attempt — the group key
/// keeps a replay exactly-once — but it is what makes the next attempt redo work,
/// so it is an error line.
///
/// A domain is locally terminal only when it owes **no** remote delivery in this
/// job, so a domain in [`LocalRetry::remote_domains`] is never pushed to
/// `finished`, no matter how many of its copies are done (issue #35). Its pending
/// count still decrements — the count is only the internal "last copy written"
/// trigger, not the decision — and the domain settles when the SMTP verdict for
/// its remote recipients arrives. Marking it here instead would remove it from the
/// next attempt's domain-scoped retry filter, the remote recipients would never be
/// offered again, and the job would complete as `email.sent` without them.
fn mark_finished_domains(
    store: &SqliteStorage,
    retry: Option<&LocalRetry<'_>>,
    pending: &mut BTreeMap<String, usize>,
    group: &[&LocalCopy],
) {
    let Some(retry) = retry else {
        return;
    };
    let mut finished: Vec<String> = Vec::new();
    for domain in group_domains(group) {
        let remaining = pending
            .get_mut(&domain)
            .expect("every group domain was counted before the loop");
        *remaining -= 1;
        // A mixed domain (hosted recipients here, remote ones in the same job)
        // owes a delivery that only the SMTP verdict can settle.
        if *remaining == 0 && !retry.remote_domains.contains(&domain) {
            finished.push(domain);
        }
    }
    if finished.is_empty() {
        return;
    }
    if let Err(error) = store.queue_mark_domains_delivered(retry.claim_token, &finished) {
        tracing::error!(
            %error,
            domains = ?finished,
            "could not record the locally-delivered domains; the next attempt will replay them \
             (idempotently) instead of skipping them"
        );
    }
}

/// The distinct recipient domains one group writes a copy for.
fn group_domains(group: &[&LocalCopy]) -> Vec<String> {
    let mut domains: Vec<String> = group
        .iter()
        .map(|copy| copy.recipient.domain().to_string())
        .collect();
    domains.sort();
    domains.dedup();
    domains
}

#[cfg(test)]
mod tests {
    use pigeon_api::db::ApiDb;
    use pigeon_core::types::CatchallAction;
    use pigeon_core::EmailAddress;
    use store::{SqliteStorage, Storage};

    use super::header_recipients;
    use crate::server::MAX_RECIPIENTS;

    #[test]
    fn header_recipients_are_normalized_and_none_when_absent() {
        let parsed = crate::server::parse_message(
            b"To: Alice <ALICE@Example.net>, bob@example.net\r\n\r\nbody",
        );
        assert_eq!(
            header_recipients(parsed.addresses("To")),
            Some(vec![
                "alice@example.net".to_string(),
                "bob@example.net".to_string(),
            ]),
            "addresses are case-folded, in header order"
        );
        assert_eq!(
            header_recipients(parsed.addresses("Cc")),
            None,
            "an absent header is no capture, never an invented empty list"
        );
        assert_eq!(header_recipients(Vec::new()), None);
    }

    #[test]
    fn header_recipients_truncates_an_over_cap_header_at_max_recipients() {
        // Issue #71: a crafted header can carry millions of parseable addresses;
        // the stored capture is capped at the envelope's own per-message limit.
        let addresses: Vec<String> = (0..60).map(|i| format!("rcpt{i:02}@example.net")).collect();
        let message = format!("To: {}\r\n\r\nbody", addresses.join(", "));
        let parsed = crate::server::parse_message(message.as_bytes());

        let stored = header_recipients(parsed.addresses("To")).expect("capture");
        assert_eq!(
            stored.len(),
            MAX_RECIPIENTS,
            "capped at the envelope limit, the 51st+ deliberately discarded"
        );
        assert_eq!(
            stored[0], "rcpt00@example.net",
            "header order kept for the prefix"
        );
        assert_eq!(stored[MAX_RECIPIENTS - 1], "rcpt49@example.net");
        assert!(
            !stored.contains(&"rcpt50@example.net".to_string()),
            "nothing past the cap is stored"
        );
    }

    /// Minimal in-memory store for the resolver tests.
    struct TestSetup {
        _dir: tempfile::TempDir,
        store: SqliteStorage,
        db: ApiDb,
        catchall: crate::server::StoreCatchall,
    }

    impl TestSetup {
        fn new() -> Self {
            let dir = tempfile::tempdir().expect("tempdir");
            let path = dir.path().join("test.db");
            let store = SqliteStorage::open(&path).expect("store");
            let db = ApiDb::open(&path).expect("db");
            let catchall = crate::server::StoreCatchall::new(std::sync::Arc::new(
                SqliteStorage::open(&path).expect("store2"),
            ));
            Self {
                _dir: dir,
                store,
                db,
                catchall,
            }
        }

        fn addr(email: &str) -> EmailAddress {
            EmailAddress::parse(email).expect("address")
        }
    }

    fn resolve(setup: &TestSetup, email: &str) -> crate::local::LocalResolution {
        let recipient = TestSetup::addr(email);
        crate::local::resolve_all_local(&setup.store, &setup.db, &setup.catchall, &[recipient])
            .expect("resolve")
            .remove(0)
            .1
    }

    #[test]
    fn direct_resolution_for_an_existing_account() {
        let setup = TestSetup::new();
        let account = setup
            .store
            .create_account(&TestSetup::addr("alice@example.com"))
            .expect("account");
        assert!(matches!(
            resolve(&setup, "alice@example.com"),
            crate::local::LocalResolution::Direct(id) if id == account
        ));
    }

    #[test]
    fn alias_resolution_when_no_mailbox() {
        let setup = TestSetup::new();
        // An alias may only live on a served domain (one with an account on
        // it), so the holder is on the same domain as the alias it holds.
        let holder = setup
            .store
            .create_account(&TestSetup::addr("bob@example.com"))
            .expect("holder");
        let alias = setup
            .store
            .create_alias(&TestSetup::addr("sales@example.com"), holder)
            .expect("alias");
        setup
            .store
            .assign_alias(alias, holder, holder)
            .expect("assign");
        assert!(matches!(
            resolve(&setup, "sales@example.com"),
            crate::local::LocalResolution::Alias(holders) if holders == vec![holder]
        ));
    }

    #[test]
    fn not_local_when_no_mailbox_no_alias_no_catchall() {
        let setup = TestSetup::new();
        assert!(matches!(
            resolve(&setup, "nobody@example.com"),
            crate::local::LocalResolution::NotLocal
        ));
    }

    /// The two accept-and-drop causes are distinct variants: an operator must
    /// be able to tell a `discard` rule from a route whose assignees are all
    /// paused (issue #105 R2: the collapsed log arm lost that distinction).
    #[test]
    fn discard_rule_and_all_paused_route_are_distinct_causes() {
        let setup = TestSetup::new();
        let assignee = setup
            .store
            .create_account(&TestSetup::addr("carol@paused.com"))
            .expect("assignee");
        setup
            .store
            .set_catchall("paused.com", CatchallAction::Route)
            .expect("route rule");
        setup
            .store
            .assign_catchall("paused.com", assignee, assignee)
            .expect("assignee");
        setup
            .store
            .set_catchall_paused("paused.com", assignee, true)
            .expect("pause");
        setup
            .store
            .set_catchall("drop.com", CatchallAction::Discard)
            .expect("discard rule");

        assert!(matches!(
            resolve(&setup, "unknown@paused.com"),
            crate::local::LocalResolution::DiscardRouteAllPaused
        ));
        assert!(matches!(
            resolve(&setup, "unknown@drop.com"),
            crate::local::LocalResolution::DiscardRule
        ));
    }

    #[test]
    fn catchall_route_resolves_to_unpaused_assignees() {
        let setup = TestSetup::new();
        let a = setup
            .store
            .create_account(&TestSetup::addr("a@route.com"))
            .expect("a");
        let b = setup
            .store
            .create_account(&TestSetup::addr("b@route.com"))
            .expect("b");
        setup
            .store
            .set_catchall("route.com", CatchallAction::Route)
            .expect("rule");
        setup
            .store
            .assign_catchall("route.com", a, a)
            .expect("assign a");
        setup
            .store
            .assign_catchall("route.com", b, b)
            .expect("assign b");
        setup
            .store
            .set_catchall_paused("route.com", b, true)
            .expect("pause b");
        assert!(matches!(
            resolve(&setup, "unknown@route.com"),
            crate::local::LocalResolution::Catchall(live) if live == vec![a]
        ));
    }

    #[test]
    fn resolve_all_local_produces_the_same_results_as_individual_calls() {
        let setup = TestSetup::new();
        let a = setup
            .store
            .create_account(&TestSetup::addr("a@example.com"))
            .expect("a");
        let _b = setup
            .store
            .create_account(&TestSetup::addr("b@example.com"))
            .expect("b");
        setup
            .store
            .set_catchall("drop.com", CatchallAction::Discard)
            .expect("rule");
        let recipients: Vec<EmailAddress> =
            ["a@example.com", "b@example.com", "x@drop.com", "x@else.org"]
                .iter()
                .map(|s| TestSetup::addr(s))
                .collect();
        let batch =
            crate::local::resolve_all_local(&setup.store, &setup.db, &setup.catchall, &recipients)
                .expect("batch");
        assert_eq!(batch.len(), 4);
        assert!(matches!(batch[0].1, crate::local::LocalResolution::Direct(id) if id == a));
        assert!(matches!(
            batch[1].1,
            crate::local::LocalResolution::Direct(_)
        ));
        assert!(matches!(
            batch[2].1,
            crate::local::LocalResolution::DiscardRule
        ));
        assert!(matches!(
            batch[3].1,
            crate::local::LocalResolution::NotLocal
        ));
    }
}
