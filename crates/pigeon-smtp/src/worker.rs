//! The outbound queue worker.
//!
//! Loop, every [`DEFAULT_POLL_INTERVAL`]:
//!
//! 1. `queue_claim` one due job (atomic, lease [`DEFAULT_LEASE_SECS`]),
//! 2. unseal the stored MIME with the master key,
//! 3. sign it with the `From:` domain's DKIM key, when this server holds one,
//! 4. hand the bytes to [`crate::client::OutboundSmtpClient`],
//! 5. record the verdict and settle the queue row:
//!
//! | verdict | queue | event |
//! |---|---|---|
//! | `Sent` | `queue_complete` | `email.sent` |
//! | `Deferred` | `queue_fail` + exponential backoff | `email.deferred` |
//! | `Bounced` (hard) | `queue_complete` + suppression | `email.bounced` |
//! | local failure | `queue_complete` | `email.failed` |
//!
//! Before any attempt, recipients on the sending account's suppression list are
//! skipped with an `email.suppressed` event: the list can grow after the message
//! was queued, so the send path's refusal is not enough (`docs/API.md`
//! "Suppressions"). A job whose every outstanding recipient is suppressed
//! completes as `failed` without opening a connection.
//!
//! Two rules shape that event (Gitea #159):
//!
//! * **one event per recipient, not per attempt** — the list is re-read on every
//!   attempt, so a job retried because a *sibling* recipient deferred would
//!   otherwise append the same line each time. [`QueueWorker::record_suppression_events`]
//!   reads the timeline first and writes only what is not there yet.
//! * **a blind copy is never named** — the envelope carries bcc, and bcc never
//!   appears in a response; the timeline (and the webhook payload built from its
//!   detail) is one. Only recipients the lifecycle row exposes as `To:`/`Cc:` are
//!   named, and a hidden one is identified by its stable slot in the envelope.
//!
//! # The claim lease provably outlives one attempt
//!
//! The lease ([`DEFAULT_LEASE_SECS`], 300 s) only protects a live worker if no
//! attempt can outlive it: past the lease the job is reclaimable, and the orphan
//! arm settles a reclaim as a **dead letter** — while the original worker is still
//! mid-transaction and its eventual settlement is token-rejected. A per-command
//! timeout does not bound an attempt (one attempt speaks many commands, and a
//! multi-domain message runs one transaction per domain), so the client enforces an
//! overall attempt budget instead
//! ([`crate::client::DELIVERY_ATTEMPT_BUDGET_SECS`], 240 s) over **every** operation
//! that can block — each MX lookup, the connect, the TLS handshake and every command
//! — and this module asserts `DEFAULT_LEASE_SECS > DELIVERY_ATTEMPT_BUDGET_SECS`
//! (`tests::the_claim_lease_outlives_a_whole_delivery_attempt`, derived from the
//! two constants the code uses). The invariant is checked, not assumed (Gitea
//! #33).
//!
//! This **changes attempt semantics for a stalled peer**: previously one command
//! could hold the attempt for the per-command timeout (120 s) and the attempt as a
//! whole was unbounded across commands and domains; now the whole attempt is capped
//! at 240 s. A peer (or an MX resolver) that runs the budget out yields the same
//! transient timeout a slow command does, so the job **defers and retries** with
//! backoff — it is never bounced and never hangs.
//!
//! # Why a bounce completes the job instead of failing it
//!
//! `Storage::queue_fail` re-arms a job until `max_attempts` is spent, because its
//! only terminal state is the dead-letter list. A `5xx` is permanent by
//! definition, so re-sending it would be wrong — and would delay the
//! `email.bounced` event by hours. The bounce is therefore recorded as the final
//! event and the queue row is dropped; surfacing bounced jobs in the dead-letter
//! listing needs a `status = 'bounced'` terminal state in `store` (tracked in
//! `docs/ROADMAP.md`).
//!
//! # Delivery is per recipient domain, and a retry duplicates in exactly one crash window
//!
//! [`crate::client::OutboundSmtpClient::deliver`] opens one SMTP transaction per
//! recipient domain, because MX records belong to the recipient's domain (issue
//! #70). The queue still holds **one row per message**, so the worker sees the
//! aggregate verdict: a message whose recipients span `example.org` (accepted)
//! and `example.net` (deferred) stays queued, and a `5xx` suppresses only the
//! addresses that actually bounced — never the whole recipient list.
//!
//! "Actually bounced" is exact, not per domain: suppression is derived from
//! [`crate::client::DeliveryResult::recipients_with`], which matches the
//! **per-recipient** `RCPT TO` verdicts only. A sibling the same MX accepted is
//! still delivered, and the rest of the vocabulary never suppresses at all — a
//! `MAIL FROM` refusal (a receiver blocklist, an SPF failure at the receiver) and
//! an authentication demand (`530`/`535` from a relay this client cannot
//! authenticate to) defer the job with **no recipient attached**, and a
//! `DATA`-phase rejection blames the message rather than a mailbox (Gitea
//! #105–#107).
//!
//! The dangerous half of that shape is the **retry**. Re-sending the whole message
//! would deliver a second copy to the domain that already accepted it, so every
//! domain that reached a terminal verdict in an attempt is recorded on the queue
//! row ([`store::Storage::queue_mark_domains_delivered`]) and the next attempt
//! filters them out before calling the client. A domain is terminal when it
//! answered `2xx`, `5xx` or a local refusal; only a deferral keeps it outstanding.
//! Once nothing is outstanding the job is settled, and a job whose every domain is
//! already delivered is completed without opening a connection at all. Every
//! ordinary retry path — deferral, backoff, worker restart — is therefore
//! exactly-once.
//!
//! A domain is locally terminal only when it owes **no** remote delivery in the
//! job: resolution is per recipient, so one domain can hold a hosted recipient (a
//! sealed copy) *and* an unknown one (the remote MX flow). Marking such a mixed
//! domain when its last local copy is written would remove it from the next
//! attempt's domain-scoped retry filter, and the unknown recipient would never be
//! offered again (issue #35). Mixed domains therefore settle only through their
//! SMTP verdict; the copies are replayed idempotently on the retry.
//!
//! The verdict is committed *after* the remote MX answers `2xx`, though, so a
//! process that dies inside that window (accepted, not yet recorded) leaves the
//! domain outstanding and the retry re-sends to a domain whose MX already took the
//! message. That window is at-least-once and cannot be closed over SMTP — the
//! receiving side has no idempotency token to deduplicate against. It is the only
//! such window (`docs/e2ee-model.md`, layer 2). Locally-hosted recipients are not
//! exposed to it at all: their copies are written under a deterministic
//! idempotency key, so a retried local delivery replays instead of duplicating
//! (issue #9).
//!
//! # DKIM keys
//!
//! Signing keys are **per sending domain**, so the worker looks one up for every
//! outbound message instead of holding a single configured key: [`DkimKeySource`]
//! is the seam, and [`StoreDkimKeys`] is the production implementation that reads
//! `store`'s `dkim_keys` row for the `From:` domain and unseals it under the
//! master key.
//!
//! Two outcomes are both normal:
//!
//! * **a key is found** — the message is signed with it and delivered;
//! * **no key is found** — the domain is not managed here (a relay, a customer
//!   domain this instance does not hold), so the message goes out unsigned and an
//!   `info` line records it. This is a configuration state, not a fault, which is
//!   why it is not a `warn`: a self-hosted instance with one account would
//!   otherwise log a warning on every single delivery.
//!
//! A key that exists but cannot be used — a wrapped blob sealed under another
//! master key, a truncated row — is **not** a silent downgrade: it fails the job
//! as a permanent error. Sending unsigned after a failed unseal would hide a
//! broken key behind plausible-looking mail, and DMARC would report the domain as
//! unsigned while the operator believes it is signed.
//!
//! # Rebuilding the key pair on every send
//!
//! [`pigeon_dkim::DkimKeyPair::from_pkcs8_der`] parses PKCS#8 on each delivery.
//! That is deliberate and cheap: RSA *parsing* is a DER decode (microseconds),
//! whereas RSA *generation* is the expensive operation and happens once, when the
//! domain is added. Caching parsed keys would buy almost nothing and would mean
//! holding private key material in memory for the life of the process.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use pigeon_api::db::ApiDb;
use pigeon_api::dkim::open_private_key;
use pigeon_api::handlers::suppressions::suppressed_recipients;
use pigeon_api::webhooks::{NoWebhooks, WebhookEmitter, WebhookEvent};
use pigeon_core::EmailAddress;
use pigeon_crypto::MasterKey;
use pigeon_dkim::DkimKeyPair;
use store::{ClaimedJob, SqliteStorage, Storage};

use crate::client::{DeliveryResult, DeliveryStatus, OutboundSmtpClient};
use crate::error::{Result, SmtpError};
use crate::server::parse_message;

/// How long to wait between polls when the queue is empty.
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(5);
/// Claim lease: a worker that dies holding a job blocks it for at most this long.
///
/// It must exceed one whole delivery attempt
/// ([`crate::client::DELIVERY_ATTEMPT_BUDGET_SECS`]), otherwise a live worker can
/// still be mid-attempt when its claim expires: the job is reclaimed, the orphan
/// arm dead-letters it, and the original worker's settlement is token-rejected —
/// a premature dead letter of a delivery that may succeed moments later (Gitea
/// #33). The relation is asserted by
/// `tests::the_claim_lease_outlives_a_whole_delivery_attempt`, from these two
/// constants, so it cannot silently invert.
pub const DEFAULT_LEASE_SECS: u64 = 300;

/// Retry schedule in seconds, indexed by attempts already spent:
/// 30s, 1m, 2m, 5m, 15m, 1h, 24h — the last entry repeats for every further
/// attempt, and `store` dead-letters the job once `max_attempts` is reached.
pub const BACKOFF_SCHEDULE_SECS: [u64; 7] = [30, 60, 120, 300, 900, 3600, 86_400];

/// Backoff before the retry that follows `attempts` spent attempts.
///
/// `attempts` is at least 1 for a claimed job (the claim increments it), so a
/// first failure waits [`BACKOFF_SCHEDULE_SECS`]`[0]`; zero or negative input is
/// clamped to the same first entry, and anything past the schedule is clamped to
/// the 24-hour ceiling.
pub fn backoff_secs(attempts: i64) -> u64 {
    let index = usize::try_from(attempts.max(1) - 1).unwrap_or(usize::MAX);
    BACKOFF_SCHEDULE_SECS[index.min(BACKOFF_SCHEDULE_SECS.len() - 1)]
}

/// Where [`QueueWorker`] gets the DKIM key for a sending domain.
///
/// The seam exists so the delivery loop never reaches into storage itself: a test
/// can serve a key from anywhere, and the production implementation is
/// [`StoreDkimKeys`].
///
/// `Ok(None)` means "this domain has no key here", which is a normal state and
/// produces unsigned mail. `Err` means a key exists but is unusable, which the
/// worker treats as permanent — see the module docs.
pub trait DkimKeySource: Send + Sync {
    /// The signing key for `domain`, or `None` when the domain is not managed.
    fn key_for(&self, domain: &str) -> Result<Option<DkimKeyPair>>;
}

/// The production [`DkimKeySource`]: `store`'s `dkim_keys` row, unsealed under
/// the master key.
///
/// Lookups are by domain name because that is what DKIM resolves: the selector
/// plus the `From:` domain is all a verifier needs, and the store enforces one
/// identity per domain.
pub struct StoreDkimKeys {
    store: Arc<SqliteStorage>,
    master_key: Arc<MasterKey>,
}

impl StoreDkimKeys {
    /// Build a source over the shared store and master key.
    pub fn new(store: Arc<SqliteStorage>, master_key: Arc<MasterKey>) -> Self {
        Self { store, master_key }
    }
}

impl DkimKeySource for StoreDkimKeys {
    fn key_for(&self, domain: &str) -> Result<Option<DkimKeyPair>> {
        let Some((selector, wrapped, _public_dns)) = self.store.get_dkim_key(domain)? else {
            return Ok(None);
        };
        let pkcs8_der = open_private_key(&self.master_key, domain, &wrapped)?;
        Ok(Some(DkimKeyPair::from_pkcs8_der(
            selector, domain, &pkcs8_der,
        )?))
    }
}

impl std::fmt::Debug for StoreDkimKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never render the master key or a decrypted key.
        f.debug_struct("StoreDkimKeys").finish_non_exhaustive()
    }
}

/// Worker tuning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerConfig {
    /// Label stored in `queue.claimed_by`, for observability.
    pub worker_id: String,
    /// Claim lease in seconds.
    pub lease_secs: u64,
    /// Idle poll interval.
    pub poll_interval: Duration,
}

impl Default for WorkerConfig {
    fn default() -> Self {
        Self {
            // Two servers sharing one database must not look like one worker in
            // the queue rows; the pid is enough to tell them apart in logs.
            worker_id: format!("pigeon-smtp-{}", std::process::id()),
            lease_secs: DEFAULT_LEASE_SECS,
            poll_interval: DEFAULT_POLL_INTERVAL,
        }
    }
}

/// The delivery worker.
pub struct QueueWorker {
    store: Arc<SqliteStorage>,
    db: Arc<ApiDb>,
    master_key: Arc<MasterKey>,
    client: Arc<OutboundSmtpClient>,
    dkim: Arc<dyn DkimKeySource>,
    /// Where lifecycle events go (webhooks). [`NoWebhooks`] until a caller opts
    /// in, so a test or an embedded worker pays nothing for the feature.
    webhooks: Arc<dyn WebhookEmitter>,
    config: WorkerConfig,
}

impl QueueWorker {
    /// Build a worker.
    ///
    /// `dkim` supplies the signing key for each message's `From:` domain; the
    /// binary wires [`StoreDkimKeys`], and tests may inject any other source.
    pub fn new(
        store: Arc<SqliteStorage>,
        db: Arc<ApiDb>,
        master_key: Arc<MasterKey>,
        client: Arc<OutboundSmtpClient>,
        dkim: Arc<dyn DkimKeySource>,
        config: WorkerConfig,
    ) -> Self {
        Self {
            store,
            db,
            master_key,
            client,
            dkim,
            webhooks: Arc::new(NoWebhooks),
            config,
        }
    }

    /// Send this worker's lifecycle events to `webhooks`.
    ///
    /// Opt-in on purpose: the default is [`NoWebhooks`], so every existing caller
    /// (tests, an embedded worker) keeps working and only the binary wires the
    /// delivery engine. The emitter is expected to be non-blocking — see
    /// [`WebhookEmitter`].
    pub fn with_webhooks(mut self, webhooks: Arc<dyn WebhookEmitter>) -> Self {
        self.webhooks = webhooks;
        self
    }

    /// Poll until `shutdown` resolves.
    ///
    /// A claimed job is always finished before the loop looks at the shutdown
    /// signal again: dropping a claim mid-delivery would only block the message
    /// until the lease expires.
    pub async fn run<F>(self, shutdown: F)
    where
        F: std::future::Future<Output = ()> + Send,
    {
        tokio::pin!(shutdown);
        let mut idle = true;
        loop {
            if idle {
                tokio::select! {
                    () = &mut shutdown => {
                        tracing::info!("smtp queue worker shutting down");
                        return;
                    }
                    () = tokio::time::sleep(self.config.poll_interval) => {}
                }
            }

            let claimed = tokio::select! {
                () = &mut shutdown => {
                    tracing::info!("smtp queue worker shutting down");
                    return;
                }
                claimed = self.claim_one() => claimed,
            };

            match claimed {
                Ok(Some(job)) => {
                    idle = false;
                    if let Err(error) = self.process(job).await {
                        // The queue row is settled by `process`; an error here is
                        // only a bookkeeping failure worth a log line.
                        tracing::error!(%error, "queue job could not be settled");
                    }
                }
                Ok(None) => idle = true,
                Err(error) => {
                    tracing::error!(%error, "queue claim failed");
                    idle = true;
                }
            }
        }
    }

    /// Drain up to `max_jobs` due jobs. Returns how many were settled.
    ///
    /// This is the deterministic entry point for tests and for a one-shot
    /// `pigeon` invocation: no sleeping, no shutdown future.
    pub async fn drain(&self, max_jobs: usize) -> Result<usize> {
        let mut settled = 0;
        while settled < max_jobs {
            match self.claim_one().await? {
                Some(job) => {
                    self.process(job).await?;
                    settled += 1;
                }
                None => break,
            }
        }
        Ok(settled)
    }

    /// Claim at most one job without blocking the runtime.
    async fn claim_one(&self) -> Result<Option<ClaimedJob>> {
        let store = Arc::clone(&self.store);
        let worker_id = self.config.worker_id.clone();
        let lease_secs = self.config.lease_secs;
        let job = tokio::task::spawn_blocking(move || store.queue_claim(&worker_id, lease_secs))
            .await
            .map_err(|error| SmtpError::Protocol(format!("claim task failed: {error}")))??;
        Ok(job)
    }

    /// Unseal, sign, deliver and settle one job.
    async fn process(&self, job: ClaimedJob) -> Result<()> {
        // Issue #4: a claim can be a **reclaim** of a claim that expired while it
        // held the final attempt — that worker died and never settled, so no live
        // token exists to dead-letter the row. `queue_claim` hands such a job
        // back with `attempts > max_attempts`; settle it here, before `prepare`,
        // so it lands in the dead-letter list instead of sitting unreachable
        // forever (not claimable, not `dead`, invisible to `list_dead`).
        //
        // The boundary is exact, and it is `>`, not `>=`: the claim increments
        // `attempts` and `RETURNING` reports the post-increment value, so a
        // **fresh** job claimed for its final permitted attempt arrives as
        // `attempts == max_attempts` and must still be delivered. Only a reclaim
        // of an expired claim taken at the maximum overspends the budget, arriving
        // as `attempts == max_attempts + 1`.
        if job.attempts > job.max_attempts {
            let detail = "worker died holding the final attempt; dead-lettered on reclaim";
            tracing::warn!(
                message_id = job.message_id,
                attempts = job.attempts,
                max_attempts = job.max_attempts,
                "reclaimed a job whose final attempt was already spent: dead-lettering it"
            );
            // Mirror the existing final-failure path exactly: it records
            // `email.deferred` and lets `queue_fail` flip the row to `dead`. That
            // path writes the lifecycle row to "deferred" only when a delivery
            // verdict produced that status; a reclaim has no verdict (and no
            // prepared message), so — like the transport-error and
            // prepare-transient paths that also dead-letter — it writes none.
            self.record_event(job.message_id, "email.deferred", detail)
                .await;
            return self.fail(&job, detail).await;
        }

        let prepared = {
            let store = Arc::clone(&self.store);
            let db = Arc::clone(&self.db);
            let master_key = Arc::clone(&self.master_key);
            let dkim = Arc::clone(&self.dkim);
            let message_id = job.message_id;
            tokio::task::spawn_blocking(move || {
                prepare(&store, &db, &master_key, dkim.as_ref(), message_id)
            })
            .await
            .map_err(|error| SmtpError::Protocol(format!("prepare task failed: {error}")))?
        };

        let prepared = match prepared {
            Ok(prepared) => prepared,
            Err(PrepareError::Permanent(reason)) => {
                tracing::error!(message_id = job.message_id, %reason, "message cannot be delivered");
                self.record_event(job.message_id, "email.failed", &reason)
                    .await;
                return self.complete(&job, "undeliverable message").await;
            }
            Err(PrepareError::Transient(reason)) => {
                tracing::warn!(message_id = job.message_id, %reason, "message is not ready yet");
                self.record_event(job.message_id, "email.deferred", &reason)
                    .await;
                return self.fail(&job, &reason).await;
            }
        };

        // Retry safety: an earlier attempt may already have delivered to some of
        // these domains. Delivering to them again is duplicate mail, so they are
        // filtered out before the client ever opens a connection.
        let mut outstanding: Vec<EmailAddress> = prepared
            .recipients
            .iter()
            .filter(|recipient| {
                !job.delivered_domains
                    .iter()
                    .any(|delivered| delivered.eq_ignore_ascii_case(recipient.domain()))
            })
            .cloned()
            .collect();
        if outstanding.is_empty() {
            tracing::info!(
                message_id = job.message_id,
                delivered = ?job.delivered_domains,
                "every recipient domain was already delivered: settling without a connection"
            );
            self.settle_status(&prepared, "sent").await;
            self.record_event(
                job.message_id,
                "email.sent",
                "every recipient domain was delivered by an earlier attempt",
            )
            .await;
            return self.complete(&job, "already delivered").await;
        }

        // S2: the suppression list can grow after a message was queued, so the
        // send path's early gate is not enough. Re-read it here, before any local
        // copy or SMTP transaction; a suppressed recipient is skipped (never
        // retried) and leaves an event, but never a new suppression row. Unlike
        // `accept`, only the offending mailbox is dropped: the caller already
        // chose to queue this message, and the remaining recipients still go out.
        let suppressed = match self.suppressed(prepared.account_id, &outstanding).await {
            Ok(suppressed) => suppressed,
            Err(reason) => {
                // Cannot prove the recipients are allowed. Sending would defeat
                // the compliance control, so defer instead of guessing.
                tracing::error!(
                    message_id = job.message_id,
                    %reason,
                    "could not read the suppression list"
                );
                self.record_event(job.message_id, "email.deferred", &reason)
                    .await;
                return self.fail(&job, &reason).await;
            }
        };
        if !suppressed.is_empty() {
            let suppressed_set: BTreeSet<String> = suppressed.iter().cloned().collect();
            let details: Vec<String> = suppressed
                .iter()
                .map(|address| prepared.suppression_detail(address))
                .collect();
            self.record_suppression_events(job.message_id, &details)
                .await;
            outstanding.retain(|recipient| !suppressed_set.contains(&recipient.normalized()));
            if outstanding.is_empty() {
                tracing::info!(
                    message_id = job.message_id,
                    suppressed = suppressed.len(),
                    "every recipient is suppressed: settling without a connection"
                );
                self.settle_status(&prepared, "failed").await;
                return self.complete(&job, "suppressed").await;
            }
        }

        // Issue #100: recipients hosted by this deployment are stored directly
        // through the same sealed-copy path the inbound server uses; only the
        // rest are handed to the MX flow. Self-delivery therefore never
        // re-enters through :25 — no hairpin NAT, no container DNS, no TLS
        // policy interplay. Resolution runs on the blocking pool like
        // `prepare`, because every call is `rusqlite`.
        let prepared = Arc::new(prepared);
        let (local_copies, dropped_domains, remote, remote_domains) = {
            let store = Arc::clone(&self.store);
            let db = Arc::clone(&self.db);
            let outstanding = outstanding.clone();
            tokio::task::spawn_blocking(move || {
                let catchall = crate::server::StoreCatchall::new(Arc::clone(&store));
                let mut copies: Vec<crate::local::LocalCopy> = Vec::new();
                let mut dropped_domains: Vec<String> = Vec::new();
                let mut remote: Vec<EmailAddress> = Vec::new();
                let resolutions =
                    crate::local::resolve_all_local(&store, &db, &catchall, &outstanding)?;
                for (recipient, resolution) in resolutions {
                    let domain = recipient.domain().to_string();
                    match resolution {
                        crate::local::LocalResolution::Direct(account_id) => {
                            copies.push(crate::local::LocalCopy {
                                account_id,
                                delivered_for: None,
                                via: "",
                                recipient: recipient.clone(),
                            });
                        }
                        crate::local::LocalResolution::Alias(holders) => {
                            for account_id in holders {
                                copies.push(crate::local::LocalCopy {
                                    account_id,
                                    delivered_for: Some(recipient.normalized()),
                                    via: " via=alias",
                                    recipient: recipient.clone(),
                                });
                            }
                        }
                        crate::local::LocalResolution::Catchall(assignees) => {
                            for account_id in assignees {
                                copies.push(crate::local::LocalCopy {
                                    account_id,
                                    delivered_for: Some(recipient.normalized()),
                                    via: " via=catchall",
                                    recipient: recipient.clone(),
                                });
                            }
                        }
                        crate::local::LocalResolution::DiscardRule
                        | crate::local::LocalResolution::DiscardRouteAllPaused => {
                            // Accepted and deliberately dropped: terminal without
                            // a single write, so the domain is marked below.
                            dropped_domains.push(domain)
                        }
                        crate::local::LocalResolution::NotLocal => remote.push(recipient),
                    }
                }
                // Issue #35: resolution is per recipient, so a domain can hold a
                // hosted recipient *and* an unknown one. Every domain that still
                // owes a remote delivery in this job is collected here, because
                // neither local-terminal marking path may settle it: the copies
                // and the discards are only *part* of what the domain is owed.
                let remote_domains: BTreeSet<String> = remote
                    .iter()
                    .map(|recipient| recipient.domain().to_string())
                    .collect();
                Ok::<_, SmtpError>((copies, dropped_domains, remote, remote_domains))
            })
            .await
            .map_err(|error| SmtpError::Protocol(format!("local split task failed: {error}")))??
        };

        if !local_copies.is_empty() {
            let stored = {
                let store = Arc::clone(&self.store);
                let db = Arc::clone(&self.db);
                let master_key = Arc::clone(&self.master_key);
                let prepared = Arc::clone(&prepared);
                let copies = local_copies.clone();
                let job_message_id = job.message_id;
                let claim_token = job.claim_token.clone();
                let remote_domains = remote_domains.clone();
                let webhooks = Arc::clone(&self.webhooks);
                tokio::task::spawn_blocking(move || {
                    let retry = crate::local::LocalRetry {
                        job_message_id,
                        claim_token: &claim_token,
                        remote_domains: &remote_domains,
                    };
                    crate::local::store_local_copies(
                        &store,
                        &db,
                        &master_key,
                        webhooks.as_ref(),
                        crate::local::LocalDocument {
                            from: &prepared.from,
                            origin: "origin=local-delivery auth=none",
                            bytes: &prepared.mime,
                        },
                        &copies,
                        Some(&retry),
                    )
                })
                .await
                .map_err(|error| {
                    SmtpError::Protocol(format!("local storage task failed: {error}"))
                })??
            };
            tracing::info!(
                message_id = job.message_id,
                copies = stored.len(),
                "local recipients stored without an SMTP hop (issue #100)"
            );
        }

        // Only now is a discarded recipient's domain terminal. Resolution is per
        // **recipient**, so one domain can mix hosted recipients (a sealed copy is
        // owed) with discarded ones (a `discard` catch-all): no domain is terminal
        // until every owed copy of that domain is written. Marking earlier would
        // let a failure or a crash inside the copy window make the retry filter the
        // whole domain out (`delivered_domains`) and silently lose the hosted
        // recipient's copy. A pure-discard domain is marked here too — after the
        // copy set, which for it is empty — and a failed copy attempt returns `Err`
        // with **nothing** marked, so the retry re-resolves (a discard is
        // deterministic and idempotent: dropping the same recipient again costs
        // nothing) and re-attempts the copies. The per-domain marking inside
        // `store_local_copies` covers the domains the copies themselves finish;
        // this call covers the domains that owe no copy at all.
        //
        // Issue #35: the same rule extends to a domain that also owes a **remote**
        // delivery. A domain mixing a discarded recipient with an unknown one is
        // not terminal either — marking it here would drop its remote recipients
        // from the next attempt's domain-scoped retry filter and complete the job
        // as `email.sent` with them undelivered. Such a mixed domain settles only
        // through the SMTP verdict for its remote recipients; the discards are
        // re-resolved on the retry, which costs nothing.
        let dropped_domains: Vec<String> = dropped_domains
            .into_iter()
            .filter(|domain| !remote_domains.contains(domain))
            .collect();
        if !dropped_domains.is_empty() {
            self.mark_domains_delivered(&job, &dropped_domains).await;
        }

        if remote.is_empty() {
            tracing::info!(message_id = job.message_id, "email sent (local delivery)");
            self.record_event(
                job.message_id,
                "email.sent",
                "delivered locally: recipients are hosted by this deployment, no SMTP hop",
            )
            .await;
            self.settle_status(&prepared, "sent").await;
            return self.complete(&job, "delivered locally").await;
        }

        // Issue #100 contract: `remote` holds ONLY recipients whose domain is
        // not hosted by this deployment. Every locally-hosted recipient was
        // already written above as a sealed local copy (or deliberately
        // discarded per the domain's catch-all rule) and marked terminal on
        // the queue row; `remote.is_empty()` above settles all-local jobs
        // without any SMTP transaction. If this split is ever removed,
        // self-delivery re-enters through :25 and the message MIME leaves the
        // deployment toward whatever DNS names as the hosted domain's MX; the
        // local-delivery integration tests (recipient_hosted_locally…,
        // mixed_recipients…) pin that this never happens.
        // One attempt, one deadline: the client bounds the MX lookup, every command
        // and the TLS handshake by what is left of it, so an attempt can never
        // outlive `DELIVERY_ATTEMPT_BUDGET_SECS` — and therefore never the claim
        // lease, which the invariant test below asserts is larger (Gitea #33).
        let deadline = self.client.attempt_deadline();
        let result = self
            .client
            .deliver(&prepared.from, &remote, &prepared.mime, deadline)
            .await;

        let result = match result {
            Ok(result) => result,
            Err(error) => {
                // Resolution/transport problems are transient: retry.
                let reason = error.to_string();
                tracing::warn!(message_id = job.message_id, %reason, "delivery attempt failed");
                self.record_event(job.message_id, "email.deferred", &reason)
                    .await;
                return self.fail(&job, &reason).await;
            }
        };

        // Record what this attempt finished, *before* deciding what to do next: a
        // crash right after `queue_fail` must not lose the fact that some domains
        // already received the message.
        self.record_delivered_domains(&job, &result).await;

        let detail = format!(
            "mx={} code={} {}",
            result.mx_host, result.code, result.message
        );
        match result.status {
            DeliveryStatus::Sent => {
                tracing::info!(message_id = job.message_id, %detail, "email sent");
                self.record_event(job.message_id, "email.sent", &detail)
                    .await;
                self.settle_status(&prepared, "sent").await;
                self.complete(&job, "delivered").await
            }
            DeliveryStatus::Deferred => {
                tracing::info!(message_id = job.message_id, %detail, "delivery deferred");
                self.record_event(job.message_id, "email.deferred", &detail)
                    .await;
                self.settle_status(&prepared, "deferred").await;
                self.fail(&job, &detail).await
            }
            DeliveryStatus::Bounced => {
                tracing::warn!(message_id = job.message_id, %detail, "delivery bounced");
                self.record_event(job.message_id, "email.bounced", &detail)
                    .await;
                self.settle_status(&prepared, "bounced").await;
                // Only the domains that answered `5xx`: another recipient domain
                // of the same message may have accepted it.
                self.suppress(&prepared, &result, &detail).await;
                self.complete(&job, "bounced").await
            }
            DeliveryStatus::Failed => {
                tracing::error!(message_id = job.message_id, %detail, "delivery refused locally");
                self.record_event(job.message_id, "email.failed", &detail)
                    .await;
                self.settle_status(&prepared, "failed").await;
                self.complete(&job, "local failure").await
            }
        }
    }

    /// Persist the recipient domains this attempt finished for good.
    ///
    /// Only domains with a **terminal** verdict are recorded: `Deferred` means the
    /// domain is still owed the message, so it must stay outstanding. A relay
    /// delivery reports an empty domain name and is skipped by the store, because a
    /// smarthost is not domain-scoped — recording it would make the retry believe
    /// there is nothing left to send.
    async fn record_delivered_domains(&self, job: &ClaimedJob, result: &DeliveryResult) {
        let domains: Vec<String> = result
            .groups
            .iter()
            .filter(|group| group.result.status != DeliveryStatus::Deferred)
            .map(|group| group.domain.clone())
            .filter(|domain| !domain.is_empty())
            .collect();
        if domains.is_empty() {
            return;
        }
        self.mark_domains_delivered(job, &domains).await;
    }

    /// Record `domains` as terminal on this job's queue row.
    ///
    /// Runs on the blocking pool: `store` is a blocking `rusqlite` handle, and the
    /// seam's contract (`store::storage`) is that async callers wrap every call in
    /// `spawn_blocking` — this write takes the queue's write lock and fsyncs
    /// (`synchronous=FULL`), which a reactor thread may not do (issue #17).
    ///
    /// A failure is logged, never fatal: the delivery verdict is what this attempt
    /// owed, and since local copies carry a deterministic idempotency key a lost
    /// marking makes the next attempt replay work, not duplicate it (issue #9).
    async fn mark_domains_delivered(&self, job: &ClaimedJob, domains: &[String]) {
        let store = Arc::clone(&self.store);
        let claim_token = job.claim_token.clone();
        let domains = domains.to_vec();
        let written = tokio::task::spawn_blocking(move || {
            store.queue_mark_domains_delivered(&claim_token, &domains)
        })
        .await
        .map_err(|error| SmtpError::Protocol(format!("domain record task failed: {error}")))
        .and_then(|result| result.map_err(SmtpError::Store));
        if let Err(error) = written {
            // Losing this write is not fatal for *this* attempt, but it is what
            // makes the next attempt redo work it had already finished.
            tracing::error!(
                %error,
                message_id = job.message_id,
                "could not record the delivered domains; the next attempt will replay them"
            );
        }
    }

    /// Record an event, logging (never failing) when the write fails: the
    /// delivery verdict is more important than its audit trail.
    ///
    /// Runs on the blocking pool: `store` is a blocking `rusqlite` handle and the
    /// seam's contract (`store::storage`) is that async callers wrap every call in
    /// `spawn_blocking`. With `synchronous=FULL` this write fsyncs, which is not
    /// something a reactor thread may do.
    async fn record_event(&self, message_id: i64, kind: &'static str, detail: &str) {
        let store = Arc::clone(&self.store);
        let event_kind = kind.to_string();
        let event_detail = detail.to_string();
        let written = tokio::task::spawn_blocking(move || {
            store.record_event(message_id, &event_kind, &event_detail)
        })
        .await
        .map_err(|error| SmtpError::Protocol(format!("event task failed: {error}")))
        .and_then(|result| result.map_err(SmtpError::Store));
        if let Err(error) = written {
            tracing::error!(%error, message_id, kind, "could not record delivery event");
        }
        // The event is emitted whether or not the audit write landed: the mail
        // path already reached this verdict, and `emit` cannot block or fail.
        self.webhooks.emit(WebhookEvent {
            message_id,
            kind,
            detail,
        });
    }

    /// Record `email.suppressed` once per recipient, however many attempts the job
    /// makes.
    ///
    /// The delivery-time gate re-reads the suppression list on **every** attempt, so
    /// a job that comes back because a sibling recipient deferred used to append the
    /// same event again (Gitea #159). The recipient identity in that check is the
    /// detail string itself, which is why a withheld (bcc) recipient is labelled by
    /// its envelope slot: the label is stable across attempts and unique within the
    /// message, without ever naming the address.
    async fn record_suppression_events(&self, message_id: i64, details: &[String]) {
        let store = Arc::clone(&self.store);
        let recorded = tokio::task::spawn_blocking(move || store.list_events(message_id))
            .await
            .map_err(|error| SmtpError::Protocol(format!("event read task failed: {error}")))
            .and_then(|result| result.map_err(SmtpError::Store));
        let already: BTreeSet<String> = match recorded {
            Ok(events) => events
                .into_iter()
                .filter(|(kind, _, _)| kind == "email.suppressed")
                .map(|(_, detail, _)| detail)
                .collect(),
            Err(error) => {
                // Without the timeline a retry cannot be told from a first attempt.
                // A repeated event is the lesser evil: dropping the record of a
                // skipped recipient would hide the compliance decision outright.
                tracing::warn!(
                    %error,
                    message_id,
                    "could not read the timeline; a repeated email.suppressed event is possible"
                );
                BTreeSet::new()
            }
        };
        for detail in details {
            if already.contains(detail) {
                continue;
            }
            self.record_event(message_id, "email.suppressed", detail)
                .await;
        }
    }

    /// Mirror the verdict onto the API lifecycle row, when there is one.
    async fn settle_status(&self, prepared: &Prepared, status: &str) {
        let db = Arc::clone(&self.db);
        let account_id = prepared.account_id;
        let public_id = prepared.public_id.clone();
        let status = status.to_string();
        let written = tokio::task::spawn_blocking(move || {
            db.set_email_status(account_id, &public_id, &status)
        })
        .await
        .map_err(|error| SmtpError::Protocol(format!("status task failed: {error}")))
        .and_then(|result| result.map_err(SmtpError::Store));
        if let Err(error) = written {
            tracing::warn!(
                %error,
                public_id = %prepared.public_id,
                "could not update the email status"
            );
        }
    }

    /// The recipients this account has suppressed at delivery time.
    ///
    /// Runs on the blocking pool because `ApiDb` is a blocking `rusqlite`
    /// handle. A lookup failure is returned to the caller, which defers the job:
    /// delivering without being able to read the list would defeat the
    /// compliance control.
    async fn suppressed(
        &self,
        account_id: i64,
        recipients: &[EmailAddress],
    ) -> std::result::Result<Vec<String>, String> {
        let db = Arc::clone(&self.db);
        let recipients = recipients.to_vec();
        tokio::task::spawn_blocking(move || suppressed_recipients(&db, account_id, &recipients))
            .await
            .map_err(|error| format!("suppression lookup task failed: {error}"))?
            .map_err(|error| error.to_string())
    }

    /// Add hard-bounced recipients to the account's suppression list.
    ///
    /// Suppression is scoped to the sending account (the message owner), not to
    /// the domain: one account's bounce must not silence another account's mail.
    /// Recipients are taken from the **per-recipient** `RCPT TO` verdicts, so a
    /// single bounced address never suppresses a sibling recipient that was
    /// delivered — and a refusal that blames no mailbox (a `MAIL FROM` rejection, a
    /// relay's authentication demand, a `DATA`-phase rejection) suppresses
    /// nobody.
    async fn suppress(&self, prepared: &Prepared, result: &DeliveryResult, detail: &str) {
        let bounced = result.recipients_with(DeliveryStatus::Bounced);
        if bounced.is_empty() {
            return;
        }
        let db = Arc::clone(&self.db);
        let account_id = prepared.account_id;
        let reason = format!("hard bounce: {detail}");
        let written = tokio::task::spawn_blocking(move || {
            db.insert_suppressions(account_id, &bounced, &reason, Some("smtp"))
        })
        .await
        .map_err(|error| SmtpError::Protocol(format!("suppression task failed: {error}")))
        .and_then(|result| result.map_err(SmtpError::Store));
        if let Err(error) = written {
            tracing::warn!(%error, "could not record bounces as suppressions");
        }
    }

    async fn complete(&self, job: &ClaimedJob, reason: &str) -> Result<()> {
        let store = Arc::clone(&self.store);
        let claim_token = job.claim_token.clone();
        tokio::task::spawn_blocking(move || store.queue_complete(&claim_token))
            .await
            .map_err(|error| SmtpError::Protocol(format!("complete task failed: {error}")))?
            .map_err(|error| {
                tracing::error!(%error, message_id = job.message_id, reason, "queue_complete rejected");
                SmtpError::Store(error)
            })
    }

    /// Re-arm the job for a later attempt (`queue_fail` + backoff).
    ///
    /// This is the **deferred/retry** path used by transient DNS/MX and
    /// suppression-lookup failures, not the terminal local-failure settlement
    /// (`complete` after `email.failed`). `queue_fail` dead-letters only once
    /// `max_attempts` is spent.
    async fn fail(&self, job: &ClaimedJob, reason: &str) -> Result<()> {
        let backoff = backoff_secs(job.attempts);
        tracing::info!(
            message_id = job.message_id,
            attempts = job.attempts,
            backoff_secs = backoff,
            "re-queued for a later attempt"
        );
        let store = Arc::clone(&self.store);
        let claim_token = job.claim_token.clone();
        let last_error = reason.to_string();
        tokio::task::spawn_blocking(move || store.queue_fail(&claim_token, &last_error, backoff))
            .await
            .map_err(|error| SmtpError::Protocol(format!("fail task failed: {error}")))?
            .map_err(|error| {
                tracing::error!(%error, message_id = job.message_id, "queue_fail rejected");
                SmtpError::Store(error)
            })
    }
}

impl std::fmt::Debug for QueueWorker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QueueWorker")
            .field("config", &self.config)
            .field("dkim", &"injected source")
            .finish_non_exhaustive()
    }
}

/// A message ready to be put on the wire.
///
/// `recipients` is the **whole** envelope; [`QueueWorker::process`] filters out the
/// domains an earlier attempt already delivered to before handing it to the client.
struct Prepared {
    account_id: i64,
    public_id: String,
    from: EmailAddress,
    recipients: Vec<EmailAddress>,
    /// The envelope recipients the lifecycle row exposes as `To:`/`Cc:`, in
    /// normalized form.
    ///
    /// The envelope also carries **bcc**, and bcc never appears in a response: a
    /// suppression event may name a recipient only when it is in this set, and
    /// everything else is reported by its slot in [`Self::recipients`] instead.
    /// Empty for a message with no lifecycle row — then nothing is named, which is
    /// the safe direction.
    visible: BTreeSet<String>,
    /// Unsealed MIME, carrying a `DKIM-Signature` when the `From:` domain has a
    /// key in the store.
    mime: Vec<u8>,
}

impl Prepared {
    /// The timeline detail for one suppressed (normalized) recipient.
    ///
    /// A visible recipient is named, exactly as before. A hidden one arrived as a
    /// blind copy, so it is identified by its 1-based slot in the stored envelope:
    /// stable across retries (the envelope column never changes), unique within the
    /// message and free of the address.
    fn suppression_detail(&self, address: &str) -> String {
        if self.visible.contains(address) {
            return format!("{address} is on the suppression list; skipped before delivery");
        }
        // `0` is unreachable — the caller only asks about addresses it just read
        // from this envelope — but a label is better than a panic on the mail path.
        let slot = self
            .recipients
            .iter()
            .position(|recipient| recipient.normalized() == address)
            .map_or(0, |index| index + 1);
        format!(
            "blind-copy recipient {slot}/{} is on the suppression list; skipped before delivery \
             (the address is withheld: bcc never appears in a response)",
            self.recipients.len()
        )
    }
}

/// Why preparing a job failed, in terms of what the queue should do next.
enum PrepareError {
    /// Retrying cannot help (unreadable body, missing key material).
    Permanent(String),
    /// The database or a lock was unavailable; try again later.
    Transient(String),
}

impl From<store::StoreError> for PrepareError {
    fn from(error: store::StoreError) -> Self {
        match &error {
            // A row that no longer decodes is not going to start decoding.
            store::StoreError::Corrupt(_) | store::StoreError::NotFound => {
                PrepareError::Permanent(error.to_string())
            }
            _ => PrepareError::Transient(error.to_string()),
        }
    }
}

/// Load and open one stored message. Runs on the blocking pool.
fn prepare(
    store: &SqliteStorage,
    db: &ApiDb,
    master_key: &MasterKey,
    dkim: &dyn DkimKeySource,
    message_id: i64,
) -> std::result::Result<Prepared, PrepareError> {
    let row = store.get_message(message_id)?;
    let public_id = db
        .public_id_for_message(message_id)
        .map_err(PrepareError::from)?
        .ok_or_else(|| PrepareError::Permanent("message has no public id".to_string()))?;
    let stored = db
        .message_by_public_id(row.account_id, &public_id)
        .map_err(PrepareError::from)?
        .ok_or_else(|| PrepareError::Permanent(format!("message {public_id} disappeared")))?;
    let wrapped_key = stored.wrapped_key.ok_or_else(|| {
        PrepareError::Permanent(format!("message {public_id} has no wrapped content key"))
    })?;

    let message_aad = format!("account:{}:message:{message_id}", row.account_id);
    let content_key = master_key
        .unwrap_content_key(&wrapped_key, message_aad.as_bytes())
        .map_err(|error| {
            PrepareError::Permanent(format!("content key cannot be unwrapped: {error}"))
        })?;
    let mime = pigeon_crypto::open_content(&content_key, &row.sealed_body, message_aad.as_bytes())
        .map_err(|error| {
            PrepareError::Permanent(format!("sealed body cannot be opened: {error}"))
        })?;

    // Sign with the key for the *From:* domain — the domain a verifier will
    // resolve, and the only one whose key can legitimately sign this message.
    let from_domain = row.from_addr.domain().to_string();
    let mime = match dkim.key_for(&from_domain) {
        Ok(Some(key)) => sign_mime(&key, &mime)
            .map_err(|error| PrepareError::Permanent(format!("DKIM signing failed: {error}")))?,
        Ok(None) => {
            // Legitimate: this instance does not manage the domain, so there is
            // nothing to sign with. `info`, not `warn` — see the module docs.
            tracing::info!(
                message_id,
                from_domain,
                "no DKIM key for the sending domain; delivering unsigned"
            );
            mime
        }
        Err(error) => {
            // A key we hold but cannot use is a defect (wrong master key,
            // corrupt row). Failing loudly beats a silent unsigned downgrade.
            return Err(PrepareError::Permanent(format!(
                "DKIM key for {from_domain} is unusable: {error}"
            )));
        }
    };

    // Which envelope recipients a client is allowed to see, in normalized form: the
    // lifecycle row holds the `To:`/`Cc:` header lists, while the envelope above also
    // carries bcc (`crates/pigeon-api/src/handlers/send.rs`). A message without a
    // lifecycle row yields an empty set, so nothing is named — the safe direction.
    let visible: BTreeSet<String> = db
        .email_by_public_id(row.account_id, &public_id)
        .map_err(PrepareError::from)?
        .map(|email| {
            email
                .to_addrs
                .iter()
                .chain(email.cc_addrs.iter())
                .filter_map(|raw| EmailAddress::parse(raw.trim()).ok())
                .map(|address| address.normalized())
                .collect()
        })
        .unwrap_or_default();

    Ok(Prepared {
        account_id: row.account_id,
        public_id,
        from: row.from_addr,
        recipients: row.to_addrs,
        visible,
        mime,
    })
}

/// Add a `DKIM-Signature` header to `mime`, signing exactly the headers
/// `pigeon-dkim` supports (`From`, `To`, `Subject`, `Date`, `Message-ID`).
pub(crate) fn sign_mime(key: &DkimKeyPair, mime: &[u8]) -> Result<Vec<u8>> {
    let parsed = parse_message(mime);
    // The signer needs the values it canonicalizes; a message without them is a
    // generator bug, not a recipient problem, so it fails loudly.
    let pick = |name: &str| {
        parsed
            .header(name)
            .map(str::to_string)
            .ok_or_else(|| SmtpError::Dkim(pigeon_dkim::DkimError::MissingHeader(name.to_string())))
    };
    let from = pick("From")?;
    let to = pick("To")?;
    let subject = pick("Subject")?;
    let date = pick("Date")?;
    let message_id = pick("Message-ID")?;
    let body = String::from_utf8_lossy(&parsed.body);
    let signature =
        pigeon_dkim::sign_message(key, &from, &to, &subject, &date, &message_id, &body)?;

    let mut out = Vec::with_capacity(mime.len() + signature.len() + 32);
    out.extend_from_slice(b"DKIM-Signature: ");
    out.extend_from_slice(signature.as_bytes());
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(mime);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Gitea #33: the claim lease outlives a whole delivery attempt.
    ///
    /// This is the provable invariant the issue asks for, derived from the two
    /// constants the code actually uses: the client bounds one attempt by
    /// [`crate::client::DELIVERY_ATTEMPT_BUDGET_SECS`], so a live worker can never
    /// still be mid-attempt when [`DEFAULT_LEASE_SECS`] expires. Move either number
    /// the wrong way and this fails.
    #[test]
    fn the_claim_lease_outlives_a_whole_delivery_attempt() {
        // Read through bindings rather than the constants themselves: the invariant
        // is about the numbers the code uses, and this keeps the assertion a
        // runtime check with a readable failure message.
        let lease = DEFAULT_LEASE_SECS;
        let attempt = crate::client::DELIVERY_ATTEMPT_BUDGET_SECS;
        assert!(
            lease > attempt,
            "the claim lease ({lease}s) must exceed one delivery attempt ({attempt}s), \
             otherwise a live attempt can be reclaimed and dead-lettered mid-flight"
        );
        // The worker actually claims with this value; a config that drifts from the
        // constant would make the assertion above about the wrong number.
        assert_eq!(WorkerConfig::default().lease_secs, lease);
    }

    /// Gitea #159: the timeline may name a `To:`/`Cc:` recipient and must never
    /// name a blind copy, while two hidden recipients still keep distinct
    /// identities — the label doubles as the retry dedupe key.
    #[test]
    fn a_suppression_detail_names_visible_recipients_and_withholds_blind_copies() {
        let prepared = Prepared {
            account_id: 1,
            public_id: "eml_00000001".to_string(),
            from: EmailAddress::parse("dana@pigeonmail.dev").expect("from"),
            recipients: [
                "carol@example.net",
                "hidden@example.org",
                "second@example.org",
            ]
            .iter()
            .map(|raw| EmailAddress::parse(raw).expect("recipient"))
            .collect(),
            visible: std::iter::once("carol@example.net".to_string()).collect(),
            mime: Vec::new(),
        };

        assert_eq!(
            prepared.suppression_detail("carol@example.net"),
            "carol@example.net is on the suppression list; skipped before delivery",
            "a visible recipient is still named, exactly as before"
        );

        let hidden = prepared.suppression_detail("hidden@example.org");
        let sibling = prepared.suppression_detail("second@example.org");
        for detail in [&hidden, &sibling] {
            assert!(
                !detail.contains("hidden@example.org") && !detail.contains("second@example.org"),
                "a blind copy is never named: {detail}"
            );
        }
        assert!(
            hidden.contains("2/3") && sibling.contains("3/3"),
            "each hidden recipient keeps its own stable envelope slot: {hidden} / {sibling}"
        );
        assert_ne!(
            hidden, sibling,
            "the label is the dedupe identity, so two blind copies must differ"
        );
        // The same address always yields the same label: that is what makes a
        // retry skip the event instead of appending it again.
        assert_eq!(hidden, prepared.suppression_detail("hidden@example.org"));
    }

    #[test]
    fn backoff_follows_the_documented_schedule() {
        assert_eq!(backoff_secs(1), 30);
        assert_eq!(backoff_secs(2), 60);
        assert_eq!(backoff_secs(3), 120);
        assert_eq!(backoff_secs(4), 300);
        assert_eq!(backoff_secs(5), 900);
        assert_eq!(backoff_secs(6), 3600);
        assert_eq!(backoff_secs(7), 86_400);
    }

    #[test]
    fn backoff_is_clamped_at_both_ends() {
        assert_eq!(backoff_secs(0), 30, "a first failure waits the first step");
        assert_eq!(backoff_secs(-5), 30);
        assert_eq!(backoff_secs(8), 86_400);
        assert_eq!(backoff_secs(i64::MAX), 86_400);
    }

    #[test]
    fn dkim_signature_is_prepended_and_matches_the_signed_headers() {
        let key = DkimKeyPair::generate("mail", "example.com").expect("key");
        let mime = b"From: Dana <dana@example.com>\r\nTo: carol@example.net\r\nSubject: hi\r\nDate: Fri, 06 Nov 2026 00:00:00 +0000\r\nMessage-ID: <eml_1@example.com>\r\nMIME-Version: 1.0\r\n\r\nbody\r\n";
        let signed = sign_mime(&key, mime).expect("signs");
        let text = String::from_utf8(signed.clone()).expect("utf8");
        assert!(text.starts_with("DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed;"));
        assert!(text.contains("d=example.com; s=mail;"));
        assert!(text.contains("h=from:to:subject:date:message-id;"));
        assert!(text.contains("bh="));
        // The original bytes follow verbatim, so nothing the caller stored is
        // lost or reordered.
        assert!(text.contains("MIME-Version: 1.0\r\n\r\nbody\r\n"));
    }

    #[test]
    fn signing_a_message_without_the_signed_headers_is_an_error() {
        let key = DkimKeyPair::generate("mail", "example.com").expect("key");
        let error = sign_mime(&key, b"Subject: only\r\n\r\nbody").expect_err("missing From");
        assert!(matches!(
            error,
            SmtpError::Dkim(pigeon_dkim::DkimError::MissingHeader(name)) if name == "From"
        ));
    }

    #[test]
    fn worker_config_defaults_are_the_documented_ones() {
        let config = WorkerConfig::default();
        assert_eq!(config.lease_secs, 300);
        assert_eq!(config.poll_interval, Duration::from_secs(5));
        assert!(config.worker_id.starts_with("pigeon-smtp-"));
    }

    // ------------------------------------------------- issue #4 (orphan reclaim)

    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    use pigeon_api::db::NewEmail;

    /// An MX source that counts lookups, so a test can prove the worker never
    /// reached the network for a job it dead-lettered on reclaim.
    struct CountingMxSource {
        lookups: Arc<AtomicUsize>,
    }

    impl crate::dns::MxSource for CountingMxSource {
        fn mx_records<'a>(
            &'a self,
            _domain: &'a str,
        ) -> crate::dns::LookupFuture<'a, Vec<crate::dns::MxRecord>> {
            self.lookups.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(Vec::new()) })
        }
    }

    /// Queue one outbound message exactly as the API does (sealed body + email
    /// row), so `prepare` would succeed if the worker ever got that far.
    fn queue_outbound(store: &SqliteStorage, db: &ApiDb, master_key: &MasterKey) -> i64 {
        let from = EmailAddress::parse("dana@example.com").expect("from");
        let to_addrs = vec![EmailAddress::parse("carol@example.net").expect("to")];
        let account_id = store.create_account(&from).expect("account");
        let message_id = store.reserve_message_id().expect("reserve id");
        let aad = format!("account:{account_id}:message:{message_id}");
        let content_key = pigeon_crypto::generate_content_key();
        let wrapped_key = master_key
            .wrap_content_key(&content_key, aad.as_bytes())
            .expect("wrap key");
        let mime = format!(
            "From: {from}\r\nTo: {}\r\nSubject: orphan\r\nDate: Fri, 06 Nov 2026 00:00:00 +0000\r\nMessage-ID: <eml_{message_id}@example.com>\r\nMIME-Version: 1.0\r\n\r\nbody\r\n",
            to_addrs[0]
        );
        let sealed_body =
            pigeon_crypto::seal_content(&content_key, mime.as_bytes(), aad.as_bytes())
                .expect("seal body");
        store
            .insert_message(
                store::NewMessage {
                    account_id,
                    direction: pigeon_core::Direction::Out,
                    from_addr: from,
                    to_addrs: to_addrs.clone(),
                    subject: "orphan".to_string(),
                    sealed_body,
                    idempotency_key: None,
                    delivered_for: None,
                },
                message_id,
            )
            .expect("insert message");
        db.insert_email(&NewEmail {
            account_id,
            message_id,
            public_id: pigeon_api::ids::gen(pigeon_api::ids::EML),
            status: "queued".to_string(),
            to_addrs: to_addrs.iter().map(ToString::to_string).collect(),
            cc_addrs: Vec::new(),
            header_to_addrs: None,
            header_cc_addrs: None,

            tags: Vec::new(),
            sandbox: false,
            e2e: "tls_only".to_string(),
            wrapped_key,
        })
        .expect("insert email row");
        store.queue_enqueue(message_id, 0).expect("queue");
        message_id
    }

    #[tokio::test]
    async fn a_reclaimed_final_attempt_is_dead_lettered_without_a_delivery() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("pigeon.db");
        let store = Arc::new(SqliteStorage::open(&path).expect("store"));
        let db = Arc::new(ApiDb::open(&path).expect("api db"));
        let master_key = Arc::new(MasterKey::parse(&[7u8; 32]).expect("master key"));
        let message_id = queue_outbound(&store, &db, &master_key);

        // A worker that died holding the **final** attempt: every attempt spent,
        // the claim token belongs to a process that no longer exists, and the
        // lease has long expired.
        let conn = rusqlite::Connection::open(&path).expect("open db");
        conn.execute(
            "UPDATE queue
                SET attempts = max_attempts,
                    claim_token = 'orphaned',
                    claimed_by = 'dead-worker',
                    claimed_at = unixepoch() - 99999
              WHERE message_id = ?1",
            [message_id],
        )
        .expect("orphan the job");
        drop(conn);

        let lookups = Arc::new(AtomicUsize::new(0));
        let client = OutboundSmtpClient::new(
            crate::dns::MxResolver::new(CountingMxSource {
                lookups: Arc::clone(&lookups),
            }),
            crate::DeliveryConfig {
                timeout: Duration::from_secs(5),
                ..crate::DeliveryConfig::default()
            },
        );
        let worker = QueueWorker::new(
            Arc::clone(&store),
            Arc::clone(&db),
            Arc::clone(&master_key),
            Arc::new(client),
            Arc::new(StoreDkimKeys::new(
                Arc::clone(&store),
                Arc::clone(&master_key),
            )),
            WorkerConfig {
                worker_id: "fresh-worker".to_string(),
                poll_interval: Duration::from_millis(10),
                ..WorkerConfig::default()
            },
        );

        assert_eq!(
            worker.drain(1).await.expect("drain"),
            1,
            "the reclaimed orphan must be settled, not skipped"
        );
        assert_eq!(
            lookups.load(Ordering::SeqCst),
            0,
            "an orphan is dead-lettered on reclaim, without a delivery attempt"
        );
        let dead = store.list_dead(10).expect("dead letters");
        assert_eq!(
            dead.len(),
            1,
            "the orphan must be visible to the operator: {dead:?}"
        );
        assert_eq!(dead[0].message_id, message_id);
        assert!(
            dead[0]
                .last_error
                .contains("died holding the final attempt"),
            "the dead letter must name the situation: {:?}",
            dead[0].last_error
        );
        // Mirroring today's final-failure path: `queue_fail` after a real
        // delivery failure records `email.deferred`, and this is the same
        // terminal transition.
        let events = store.list_events(message_id).expect("events");
        assert!(
            events
                .iter()
                .any(|(kind, detail, _)| kind == "email.deferred"
                    && detail.contains("died holding the final attempt")),
            "the dead letter records the same event a real final failure does: {events:?}"
        );
    }

    // ------------------------------- issue #9 (a local-delivery retry is idempotent)

    /// Queue one outbound message whose recipients are **accounts of this
    /// deployment**, so the worker takes the local-delivery path and never opens
    /// an SMTP connection. Same shape as the API's accept path.
    fn queue_local_outbound(
        store: &SqliteStorage,
        db: &ApiDb,
        master_key: &MasterKey,
        to_addrs: &[EmailAddress],
    ) -> i64 {
        let from = EmailAddress::parse("dana@example.com").expect("from");
        let account_id = store.create_account(&from).expect("account");
        let message_id = store.reserve_message_id().expect("reserve id");
        let aad = format!("account:{account_id}:message:{message_id}");
        let content_key = pigeon_crypto::generate_content_key();
        let wrapped_key = master_key
            .wrap_content_key(&content_key, aad.as_bytes())
            .expect("wrap key");
        let mime = format!(
            "From: {from}\r\nTo: {}\r\nSubject: local\r\nDate: Fri, 06 Nov 2026 00:00:00 +0000\r\nMessage-ID: <eml_{message_id}@example.com>\r\nMIME-Version: 1.0\r\n\r\nbody\r\n",
            to_addrs
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        );
        let sealed_body =
            pigeon_crypto::seal_content(&content_key, mime.as_bytes(), aad.as_bytes())
                .expect("seal body");
        store
            .insert_message(
                store::NewMessage {
                    account_id,
                    direction: pigeon_core::Direction::Out,
                    from_addr: from,
                    to_addrs: to_addrs.to_vec(),
                    subject: "local".to_string(),
                    sealed_body,
                    idempotency_key: None,
                    delivered_for: None,
                },
                message_id,
            )
            .expect("insert message");
        db.insert_email(&NewEmail {
            account_id,
            message_id,
            public_id: pigeon_api::ids::gen(pigeon_api::ids::EML),
            status: "queued".to_string(),
            to_addrs: to_addrs.iter().map(ToString::to_string).collect(),
            cc_addrs: Vec::new(),
            header_to_addrs: None,
            header_cc_addrs: None,

            tags: Vec::new(),
            sandbox: false,
            e2e: "tls_only".to_string(),
            wrapped_key,
        })
        .expect("insert email row");
        store.queue_enqueue(message_id, 0).expect("queue");
        message_id
    }

    /// A worker whose MX source must never be consulted: every recipient in these
    /// tests is hosted here, so a lookup would mean the local-delivery split broke.
    fn local_worker(
        store: &Arc<SqliteStorage>,
        db: &Arc<ApiDb>,
        master_key: &Arc<MasterKey>,
    ) -> (QueueWorker, Arc<AtomicUsize>) {
        let lookups = Arc::new(AtomicUsize::new(0));
        let client = OutboundSmtpClient::new(
            crate::dns::MxResolver::new(CountingMxSource {
                lookups: Arc::clone(&lookups),
            }),
            crate::DeliveryConfig {
                timeout: Duration::from_secs(5),
                ..crate::DeliveryConfig::default()
            },
        );
        let worker = QueueWorker::new(
            Arc::clone(store),
            Arc::clone(db),
            Arc::clone(master_key),
            Arc::new(client),
            Arc::new(StoreDkimKeys::new(
                Arc::clone(store),
                Arc::clone(master_key),
            )),
            WorkerConfig {
                worker_id: "local-worker".to_string(),
                poll_interval: Duration::from_millis(10),
                ..WorkerConfig::default()
            },
        );
        (worker, lookups)
    }

    /// Make `table` reject the inserts `when` selects.
    ///
    /// A trigger, not a test-only knob: the failure the code under test sees is a
    /// real `SQLITE_CONSTRAINT` from the real database, indistinguishable from a
    /// full disk or a lock that outlived the busy timeout.
    fn inject_failure(path: &std::path::Path, table: &str, when: &str) {
        let conn = rusqlite::Connection::open(path).expect("open db");
        conn.execute_batch(&format!(
            "CREATE TRIGGER injected_failure_{table} BEFORE INSERT ON {table}\n\
             WHEN {when}\n\
             BEGIN SELECT RAISE(ABORT, 'injected storage failure'); END;"
        ))
        .expect("create injection trigger");
    }

    /// Clear the fault, the way a freed disk or a released lock would.
    fn clear_failure(path: &std::path::Path, table: &str) {
        let conn = rusqlite::Connection::open(path).expect("open db");
        conn.execute_batch(&format!("DROP TRIGGER injected_failure_{table}"))
            .expect("drop injection trigger");
    }

    /// Expire the claim on `message_id`'s queue row, so the next `drain` reclaims
    /// the job exactly as it would after a worker died mid-delivery.
    fn expire_claim(path: &std::path::Path, message_id: i64) {
        let conn = rusqlite::Connection::open(path).expect("open db");
        conn.execute(
            "UPDATE queue SET claimed_at = unixepoch() - 99999 WHERE message_id = ?1",
            [message_id],
        )
        .expect("expire claim");
    }

    /// `(account_id, delivered_for, copies)` for every stored local copy, read
    /// from the table: exactly-once is a row count, not a return value.
    fn local_copy_counts(path: &std::path::Path) -> Vec<(i64, String, i64)> {
        let conn = rusqlite::Connection::open(path).expect("open db");
        let mut statement = conn
            .prepare(
                "SELECT account_id, COALESCE(delivered_for, '-'), COUNT(*)\n\
                   FROM messages WHERE direction = 'in'\n\
                  GROUP BY 1, 2 ORDER BY 1, 2",
            )
            .expect("prepare copy counts");
        let counts = statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .expect("query copy counts")
            .collect::<rusqlite::Result<Vec<_>>>()
            .expect("read copy counts");
        counts
    }

    /// Whether the job still has a queue row (a settled job has none).
    fn queue_row_exists(path: &std::path::Path, message_id: i64) -> bool {
        let conn = rusqlite::Connection::open(path).expect("open db");
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM queue WHERE message_id = ?1",
                [message_id],
                |row| row.get(0),
            )
            .expect("count queue rows");
        count > 0
    }

    /// Domains the queue row already records as delivered.
    fn delivered_domains(path: &std::path::Path, message_id: i64) -> Vec<String> {
        let conn = rusqlite::Connection::open(path).expect("open db");
        let raw: Option<String> = conn
            .query_row(
                "SELECT delivered_domains FROM queue WHERE message_id = ?1",
                [message_id],
                |row| row.get(0),
            )
            .expect("read delivered domains");
        raw.map(|value| serde_json::from_str::<Vec<String>>(&value).expect("decode domains"))
            .unwrap_or_default()
    }

    /// One local copy per `(account, delivered_for)` group, and no more, after a
    /// mid-batch failure, a lease expiry and a retry (issue #9).
    ///
    /// The two recipients are on **different** hosted domains, so the first
    /// group's domain is finished before the second group fails: the retry must
    /// find it already recorded and leave it alone.
    #[tokio::test]
    async fn a_retry_after_a_mid_batch_failure_stores_every_group_once() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("pigeon.db");
        let store = Arc::new(SqliteStorage::open(&path).expect("store"));
        let db = Arc::new(ApiDb::open(&path).expect("api db"));
        let master_key = Arc::new(MasterKey::parse(&[7u8; 32]).expect("master key"));

        // Account ids decide the group order (the write loop walks them
        // ascending), so Alice is written first and Bob second.
        let alice = store
            .create_account(&EmailAddress::parse("alice@example.com").expect("addr"))
            .expect("alice");
        let bob = store
            .create_account(&EmailAddress::parse("bob@example.net").expect("addr"))
            .expect("bob");
        let job = queue_local_outbound(
            &store,
            &db,
            &master_key,
            &[
                EmailAddress::parse("alice@example.com").expect("addr"),
                EmailAddress::parse("bob@example.net").expect("addr"),
            ],
        );

        inject_failure(
            &path,
            "messages",
            &format!("NEW.account_id = {bob} AND NEW.direction = 'in'"),
        );
        let (worker, lookups) = local_worker(&store, &db, &master_key);
        let error = worker
            .drain(1)
            .await
            .expect_err("a mid-batch storage failure must surface as a failed attempt");
        assert!(
            error.to_string().contains("injected storage failure"),
            "the injected failure must be the cause: {error}"
        );
        assert_eq!(
            local_copy_counts(&path),
            vec![(alice, "-".to_string(), 1)],
            "the group that was written must survive, the one that failed must not exist"
        );
        assert_eq!(
            delivered_domains(&path, job),
            vec!["example.com".to_string()],
            "a finished domain is terminal as soon as its last group is written: the \
             retry must not have to revisit it"
        );

        // The fault clears; the claim expires (the worker died mid-delivery); the
        // job comes back for a second attempt.
        clear_failure(&path, "messages");
        expire_claim(&path, job);
        assert_eq!(worker.drain(1).await.expect("retry settles"), 1);

        assert_eq!(
            local_copy_counts(&path),
            vec![(alice, "-".to_string(), 1), (bob, "-".to_string(), 1)],
            "after a retry every (account, delivered_for) group exists exactly once"
        );
        assert!(
            !queue_row_exists(&path, job),
            "the retry stored the missing group, so the job is settled and its queue row is gone"
        );
        assert_eq!(
            lookups.load(Ordering::SeqCst),
            0,
            "every recipient is hosted here: the worker must not open a connection"
        );
    }

    /// The same, for a failure **inside** a group: the sealed message row exists
    /// but its lifecycle row does not, so the retry re-runs the group's writes.
    /// Both recipients share one hosted domain, which is what makes the
    /// per-group idempotency key — not the domain record — the thing that has to
    /// hold (issue #9).
    #[tokio::test]
    async fn a_retry_after_a_mid_group_failure_stores_the_group_once() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("pigeon.db");
        let store = Arc::new(SqliteStorage::open(&path).expect("store"));
        let db = Arc::new(ApiDb::open(&path).expect("api db"));
        let master_key = Arc::new(MasterKey::parse(&[7u8; 32]).expect("master key"));

        let alice = store
            .create_account(&EmailAddress::parse("alice@example.com").expect("addr"))
            .expect("alice");
        let bob = store
            .create_account(&EmailAddress::parse("bob@example.com").expect("addr"))
            .expect("bob");
        let job = queue_local_outbound(
            &store,
            &db,
            &master_key,
            &[
                EmailAddress::parse("alice@example.com").expect("addr"),
                EmailAddress::parse("bob@example.com").expect("addr"),
            ],
        );

        // Bob's lifecycle row cannot be written: his sealed message row is already
        // committed when this fails, the half-written group the key must close.
        inject_failure(&path, "api_messages", &format!("NEW.account_id = {bob}"));
        let (worker, _lookups) = local_worker(&store, &db, &master_key);
        worker
            .drain(1)
            .await
            .expect_err("a mid-group storage failure must surface as a failed attempt");

        assert_eq!(
            local_copy_counts(&path),
            vec![(alice, "-".to_string(), 1), (bob, "-".to_string(), 1)],
            "Bob's message row is committed even though his group failed"
        );
        assert!(
            delivered_domains(&path, job).is_empty(),
            "example.com still owes Bob his copy, so it must stay outstanding"
        );

        clear_failure(&path, "api_messages");
        expire_claim(&path, job);
        assert_eq!(worker.drain(1).await.expect("retry settles"), 1);

        assert_eq!(
            local_copy_counts(&path),
            vec![(alice, "-".to_string(), 1), (bob, "-".to_string(), 1)],
            "the replayed group must resolve to the row already stored, never a second copy"
        );
        let conn = rusqlite::Connection::open(&path).expect("open db");
        let lifecycle: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM api_messages WHERE account_id = ?1",
                [bob],
                |row| row.get(0),
            )
            .expect("count lifecycle rows");
        assert_eq!(
            lifecycle, 1,
            "the retry must complete Bob's half-written group, not fail on it again"
        );
        assert!(
            !queue_row_exists(&path, job),
            "the retry completed the half-written group, so the job is settled"
        );

        // The completed copy must be *readable*: the wrapped content key and the
        // sealed body have to agree on the row id. Completing the half-written
        // group by keeping the earlier attempt's body while storing this attempt's
        // key would leave a message nobody can open.
        let copy_id: i64 = conn
            .query_row(
                "SELECT id FROM messages WHERE account_id = ?1 AND direction = 'in'",
                [bob],
                |row| row.get(0),
            )
            .expect("bob's copy");
        let stored = db
            .message_by_public_id(
                bob,
                &pigeon_api::ids::derived(pigeon_api::ids::MSG, copy_id),
            )
            .expect("load the copy")
            .expect("the copy has a lifecycle row");
        let aad = format!("account:{bob}:message:{copy_id}");
        let content_key = master_key
            .unwrap_content_key(&stored.wrapped_key.expect("wrapped key"), aad.as_bytes())
            .expect("the wrapped key belongs to this row");
        let body = pigeon_crypto::open_content(&content_key, &stored.sealed_body, aad.as_bytes())
            .expect("the sealed body opens with the stored key");
        assert!(
            String::from_utf8_lossy(&body).contains("Subject: local"),
            "the retried copy must be the delivered message"
        );
    }

    // ------------------------ issue #4 (the orphan gate's boundary, not one below it)

    /// An MX source that answers with one loopback exchanger, counting lookups.
    ///
    /// Whether that exchanger is listening is the test's choice: a closed port makes
    /// an attempt fail fast, while a [`FakeMx`] on the resolver's test port makes it
    /// answer — either way the lookup counter proves the worker got that far.
    struct UnreachableMxSource {
        lookups: Arc<AtomicUsize>,
    }

    impl crate::dns::MxSource for UnreachableMxSource {
        fn mx_records<'a>(
            &'a self,
            _domain: &'a str,
        ) -> crate::dns::LookupFuture<'a, Vec<crate::dns::MxRecord>> {
            self.lookups.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(vec![crate::dns::MxRecord::new(0, "127.0.0.1")]) })
        }
    }

    /// A loopback port with nothing listening: a connection attempt is refused
    /// immediately, so a failing delivery fails fast instead of waiting out the
    /// delivery timeout.
    fn closed_loopback_port() -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind a loopback port");
        let port = listener.local_addr().expect("local addr").port();
        drop(listener);
        port
    }

    /// Make a queued job due now. A failed attempt re-arms `run_after` with the
    /// backoff schedule (30s for the first), which a test must not sleep through.
    fn make_due(path: &std::path::Path, message_id: i64) {
        let conn = rusqlite::Connection::open(path).expect("open db");
        conn.execute(
            "UPDATE queue SET run_after = 0 WHERE message_id = ?1",
            [message_id],
        )
        .expect("make the job due");
    }

    /// The attempt budget is exactly `max_attempts` real deliveries.
    ///
    /// `queue_claim` increments `attempts` and `RETURNING` reports the
    /// **post-increment** value, so a healthy job claimed for its final permitted
    /// attempt comes back with `attempts == max_attempts`. Only a reclaim of an
    /// expired claim taken at the maximum overspends to `max_attempts + 1`. The
    /// orphan gate therefore has to be `attempts > max_attempts`: with `>=` every
    /// job loses its last attempt to a false "worker died holding the final
    /// attempt" dead letter, without ever reaching the transport.
    #[tokio::test]
    async fn the_final_permitted_attempt_still_reaches_the_transport() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("pigeon.db");
        let store = Arc::new(SqliteStorage::open(&path).expect("store"));
        let db = Arc::new(ApiDb::open(&path).expect("api db"));
        let master_key = Arc::new(MasterKey::parse(&[7u8; 32]).expect("master key"));
        let message_id = queue_outbound(&store, &db, &master_key);

        let max_attempts: i64 = {
            let conn = rusqlite::Connection::open(&path).expect("open db");
            conn.query_row(
                "SELECT max_attempts FROM queue WHERE message_id = ?1",
                [message_id],
                |row| row.get(0),
            )
            .expect("read the attempt budget")
        };
        assert!(
            max_attempts >= 2,
            "the boundary only means something with more than one attempt: {max_attempts}"
        );

        let lookups = Arc::new(AtomicUsize::new(0));
        let client = OutboundSmtpClient::new(
            crate::dns::MxResolver::new(UnreachableMxSource {
                lookups: Arc::clone(&lookups),
            })
            .with_test_port(closed_loopback_port()),
            crate::DeliveryConfig {
                timeout: Duration::from_secs(5),
                ..crate::DeliveryConfig::default()
            },
        );
        let worker = QueueWorker::new(
            Arc::clone(&store),
            Arc::clone(&db),
            Arc::clone(&master_key),
            Arc::new(client),
            Arc::new(StoreDkimKeys::new(
                Arc::clone(&store),
                Arc::clone(&master_key),
            )),
            WorkerConfig {
                worker_id: "final-attempt-worker".to_string(),
                poll_interval: Duration::from_millis(10),
                ..WorkerConfig::default()
            },
        );

        for attempt in 1..=max_attempts {
            let before = lookups.load(Ordering::SeqCst);
            assert_eq!(
                worker
                    .drain(1)
                    .await
                    .expect("a deferred attempt is settled by queue_fail"),
                1,
                "attempt {attempt} of {max_attempts} must be claimed and settled"
            );
            assert_eq!(
                lookups.load(Ordering::SeqCst),
                before + 1,
                "attempt {attempt} of {max_attempts} must reach the transport: a job with budget \
                 left is delivered, never dead-lettered in advance"
            );
            let events = store.list_events(message_id).expect("events");
            assert!(
                events
                    .iter()
                    .all(|(_, detail, _)| !detail.contains("died holding the final attempt")),
                "attempt {attempt} of {max_attempts} is a live attempt, not an orphan reclaim: \
                 {events:?}"
            );
            if attempt < max_attempts {
                assert!(
                    store.list_dead(10).expect("dead letters").is_empty(),
                    "attempt {attempt} of {max_attempts} still has budget left: nothing may be \
                     dead-lettered yet"
                );
                make_due(&path, message_id);
            }
        }

        // The last permitted failure is the ordinary terminal one: `queue_fail`
        // flips the row to `dead` because the attempt budget is now spent.
        let dead = store.list_dead(10).expect("dead letters");
        assert_eq!(
            dead.len(),
            1,
            "the spent job is dead-lettered exactly once: {dead:?}"
        );
        assert_eq!(dead[0].message_id, message_id);
        assert_eq!(
            dead[0].attempts, max_attempts,
            "the dead letter records the budget the job actually spent"
        );
        assert!(
            !dead[0]
                .last_error
                .contains("died holding the final attempt"),
            "the terminal failure is the delivery verdict, not the orphan message: {:?}",
            dead[0].last_error
        );
        let deferred = store
            .list_events(message_id)
            .expect("events")
            .iter()
            .filter(|(kind, _, _)| kind == "email.deferred")
            .count();
        assert_eq!(
            deferred,
            usize::try_from(max_attempts).expect("attempt count fits"),
            "every attempt, the last included, recorded the ordinary deferral"
        );
    }

    // ------------- issue #9 (a domain is terminal only once every owed copy is written)

    /// A domain that hosts an account **and** discards its catch-all recipients is
    /// not terminal until the account's copy is written.
    ///
    /// Resolution is per recipient: `alice@example.com` is a mailbox, so a sealed
    /// copy is owed, while `bob@example.com` falls through to the domain's
    /// `discard` catch-all. Marking the domain delivered as soon as the discard
    /// resolves — before the copy exists — makes the retry filter the whole domain
    /// out, and Alice's copy is lost for good.
    #[tokio::test]
    async fn a_mixed_hosted_and_discarded_domain_loses_no_copy_on_a_retry() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("pigeon.db");
        let store = Arc::new(SqliteStorage::open(&path).expect("store"));
        let db = Arc::new(ApiDb::open(&path).expect("api db"));
        let master_key = Arc::new(MasterKey::parse(&[7u8; 32]).expect("master key"));

        let alice = store
            .create_account(&EmailAddress::parse("alice@example.com").expect("addr"))
            .expect("alice");
        // `bob@example.com` is nobody's mailbox and no alias holds it, so it falls
        // through to the domain's catch-all: accepted and deliberately dropped.
        store
            .set_catchall("example.com", pigeon_core::types::CatchallAction::Discard)
            .expect("discard rule");
        let job = queue_local_outbound(
            &store,
            &db,
            &master_key,
            &[
                EmailAddress::parse("alice@example.com").expect("addr"),
                EmailAddress::parse("bob@example.com").expect("addr"),
            ],
        );

        // The first attempt cannot write the copy: a real `SQLITE_CONSTRAINT` from
        // the real database, in the middle of the batch.
        inject_failure(&path, "messages", "NEW.direction = 'in'");
        let (worker, lookups) = local_worker(&store, &db, &master_key);
        worker
            .drain(1)
            .await
            .expect_err("an unwritable local copy must surface as a failed attempt");
        assert!(
            local_copy_counts(&path).is_empty(),
            "the failed attempt stored nothing: {:?}",
            local_copy_counts(&path)
        );

        // The fault clears; the claim expires (the worker died mid-delivery); the
        // job comes back for a second attempt.
        clear_failure(&path, "messages");
        expire_claim(&path, job);
        assert_eq!(worker.drain(1).await.expect("the retry settles"), 1);

        assert_eq!(
            local_copy_counts(&path),
            vec![(alice, "-".to_string(), 1)],
            "the retry must write Alice's copy: the domain still owed it, so the discard of \
             bob@example.com could not make it terminal"
        );
        assert!(
            !queue_row_exists(&path, job),
            "the retry wrote the copy the domain owed, so the job is settled"
        );
        assert_eq!(
            lookups.load(Ordering::SeqCst),
            0,
            "every recipient is hosted here: the worker must not open a connection"
        );

        // The copy has to be *openable*: the wrapped content key and the sealed
        // body must agree on the row id.
        let conn = rusqlite::Connection::open(&path).expect("open db");
        let copy_id: i64 = conn
            .query_row(
                "SELECT id FROM messages WHERE account_id = ?1 AND direction = 'in'",
                [alice],
                |row| row.get(0),
            )
            .expect("alice's copy");
        let stored = db
            .message_by_public_id(
                alice,
                &pigeon_api::ids::derived(pigeon_api::ids::MSG, copy_id),
            )
            .expect("load the copy")
            .expect("the copy has a lifecycle row");
        let aad = format!("account:{alice}:message:{copy_id}");
        let content_key = master_key
            .unwrap_content_key(&stored.wrapped_key.expect("wrapped key"), aad.as_bytes())
            .expect("the wrapped key belongs to this row");
        let body = pigeon_crypto::open_content(&content_key, &stored.sealed_body, aad.as_bytes())
            .expect("the sealed body opens with the stored key");
        assert!(
            String::from_utf8_lossy(&body).contains("Subject: local"),
            "the retried copy must be the delivered message"
        );
    }

    // ------------ issue #35 (a domain that owes a remote delivery is never locally terminal)

    /// A fake mail exchanger for one recipient domain.
    ///
    /// It speaks just enough ESMTP for [`OutboundSmtpClient`] to complete a
    /// transaction, records the envelope recipients of every **accepted** message,
    /// and can temporarily fail (`451` after `DATA`) its first `defer_first`
    /// transactions — the "deferred now, accepted on the retry" shape the retry has
    /// to survive. It deliberately does not advertise `STARTTLS`, so the client is
    /// configured for opportunistic delivery.
    struct FakeMx {
        port: u16,
        accepted: Arc<Mutex<Vec<Vec<String>>>>,
        /// Every greeting command (`EHLO`/`HELO`) verbatim, in arrival order:
        /// the wire evidence of how the client announced itself (issue #84).
        greetings: Arc<Mutex<Vec<String>>>,
        handle: tokio::task::JoinHandle<()>,
    }

    impl FakeMx {
        async fn start(defer_first: usize) -> Self {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind fake mx");
            let port = listener.local_addr().expect("fake mx address").port();
            let accepted = Arc::new(Mutex::new(Vec::new()));
            let greetings = Arc::new(Mutex::new(Vec::new()));
            let sink = Arc::clone(&accepted);
            let greetings_sink = Arc::clone(&greetings);
            // A mutex, not an atomic: the decrement is a read-modify-write and one
            // short critical section per connection costs nothing.
            let pending = Arc::new(Mutex::new(defer_first));
            let handle = tokio::spawn(async move {
                loop {
                    let Ok((stream, _peer)) = listener.accept().await else {
                        return;
                    };
                    let sink = Arc::clone(&sink);
                    let greetings = Arc::clone(&greetings_sink);
                    let pending = Arc::clone(&pending);
                    tokio::spawn(async move {
                        let defer_this = {
                            let mut left = pending.lock().expect("lock");
                            if *left > 0 {
                                *left -= 1;
                                true
                            } else {
                                false
                            }
                        };
                        serve_fake_session(stream, sink, greetings, defer_this).await;
                    });
                }
            });
            Self {
                port,
                accepted,
                greetings,
                handle,
            }
        }

        /// Number of messages accepted.
        fn count(&self) -> usize {
            self.accepted.lock().expect("lock").len()
        }

        /// The envelope recipients of every accepted transaction, in arrival order.
        fn recipient_sets(&self) -> Vec<Vec<String>> {
            self.accepted.lock().expect("lock").clone()
        }

        /// Every greeting command the client sent, verbatim.
        fn greetings(&self) -> Vec<String> {
            self.greetings.lock().expect("lock").clone()
        }
    }

    impl Drop for FakeMx {
        fn drop(&mut self) {
            self.handle.abort();
        }
    }

    async fn serve_fake_session(
        stream: tokio::net::TcpStream,
        accepted: Arc<Mutex<Vec<Vec<String>>>>,
        greetings: Arc<Mutex<Vec<String>>>,
        defer_data: bool,
    ) {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let (read_half, mut write_half) = stream.into_split();
        let mut reader = BufReader::new(read_half);
        if write_half
            .write_all(b"220 fake-mx.test ESMTP\r\n")
            .await
            .is_err()
        {
            return;
        }
        let mut recipients: Vec<String> = Vec::new();
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line).await {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
            let command = line.trim_end().to_string();
            let verb = command
                .split_once(' ')
                .map(|(verb, _)| verb)
                .unwrap_or(command.as_str())
                .to_ascii_uppercase();
            let response: String = match verb.as_str() {
                "EHLO" | "HELO" => {
                    greetings.lock().expect("lock").push(command.clone());
                    String::from("250-fake-mx.test greets you\r\n250 8BITMIME\r\n")
                }
                "NOOP" | "MAIL" => "250 2.0.0 Ok\r\n".to_string(),
                "RCPT" => {
                    recipients.push(
                        command
                            .split_once(':')
                            .map(|(_, rest)| rest.trim().trim_matches(['<', '>']).to_string())
                            .unwrap_or_default(),
                    );
                    "250 2.0.0 Ok\r\n".to_string()
                }
                // A temporary failure at the end of the transaction: the peer must
                // retry later, not bounce.
                "DATA" if defer_data => "451 4.3.2 try again later\r\n".to_string(),
                "DATA" => {
                    if write_half.write_all(b"354 go ahead\r\n").await.is_err() {
                        return;
                    }
                    loop {
                        let mut data_line = String::new();
                        match reader.read_line(&mut data_line).await {
                            Ok(0) | Err(_) => return,
                            Ok(_) => {}
                        }
                        if data_line == ".\r\n" || data_line == ".\n" {
                            break;
                        }
                    }
                    accepted.lock().expect("lock").push(recipients.clone());
                    "250 2.0.0 Ok: queued as fake\r\n".to_string()
                }
                "QUIT" => {
                    let _ = write_half.write_all(b"221 2.0.0 Bye\r\n").await;
                    return;
                }
                _ => "500 5.5.2 unrecognized\r\n".to_string(),
            };
            if write_half.write_all(response.as_bytes()).await.is_err() {
                return;
            }
        }
    }

    /// A domain that owes a **remote** delivery is never settled by its local copy
    /// (issue #35).
    ///
    /// Resolution is per recipient, so one domain can mix a hosted recipient (a
    /// sealed copy is owed) with an unknown one (it belongs in the remote MX flow).
    /// Marking the domain terminal when its last local copy is written removed it
    /// from the next attempt's domain-scoped retry filter: the unknown recipient was
    /// never offered again and the job completed as `email.sent` while it had never
    /// been delivered. The domain is now terminal only through its SMTP verdict, and
    /// the retry replays the copies idempotently instead of duplicating them.
    #[tokio::test]
    async fn a_mixed_hosted_and_remote_domain_settles_only_after_the_remote_verdict() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("pigeon.db");
        let store = Arc::new(SqliteStorage::open(&path).expect("store"));
        let db = Arc::new(ApiDb::open(&path).expect("api db"));
        let master_key = Arc::new(MasterKey::parse(&[7u8; 32]).expect("master key"));

        // One domain, two verdicts: `alice@mixed.test` is a mailbox here, so a sealed
        // copy is owed; `carol@mixed.test` is nobody's mailbox, no alias holds it and
        // the domain has **no** catch-all rule, so it is not local.
        let alice = store
            .create_account(&EmailAddress::parse("alice@mixed.test").expect("addr"))
            .expect("alice");
        let job = queue_local_outbound(
            &store,
            &db,
            &master_key,
            &[
                EmailAddress::parse("alice@mixed.test").expect("addr"),
                EmailAddress::parse("carol@mixed.test").expect("addr"),
            ],
        );

        // The remote exchanger defers its first transaction and accepts afterwards,
        // like a peer that is briefly too busy.
        let mx = FakeMx::start(1).await;
        let lookups = Arc::new(AtomicUsize::new(0));
        let client = OutboundSmtpClient::new(
            crate::dns::MxResolver::new(UnreachableMxSource {
                lookups: Arc::clone(&lookups),
            })
            .with_test_port(mx.port),
            crate::DeliveryConfig {
                starttls: pigeon_core::StartTlsMode::Opportunistic,
                timeout: Duration::from_secs(5),
                ..crate::DeliveryConfig::default()
            },
        );
        let worker = QueueWorker::new(
            Arc::clone(&store),
            Arc::clone(&db),
            Arc::clone(&master_key),
            Arc::new(client),
            Arc::new(StoreDkimKeys::new(
                Arc::clone(&store),
                Arc::clone(&master_key),
            )),
            WorkerConfig {
                worker_id: "mixed-domain-worker".to_string(),
                poll_interval: Duration::from_millis(10),
                ..WorkerConfig::default()
            },
        );

        // --- attempt 1: the copy is written, the remote transaction defers ------
        assert_eq!(
            worker
                .drain(1)
                .await
                .expect("a deferred attempt is settled by queue_fail"),
            1
        );
        assert_eq!(
            local_copy_counts(&path),
            vec![(alice, "-".to_string(), 1)],
            "alice's copy is written exactly once by the first attempt"
        );
        assert_eq!(
            lookups.load(Ordering::SeqCst),
            1,
            "the remote recipient's domain was resolved and attempted"
        );
        assert_eq!(mx.count(), 0, "the deferred transaction stored nothing");
        assert!(
            delivered_domains(&path, job).is_empty(),
            "mixed.test still owes a remote delivery, so it is not terminal: {:?}",
            delivered_domains(&path, job)
        );
        assert!(
            queue_row_exists(&path, job),
            "the deferred remote recipient keeps the job queued"
        );
        let events = store.list_events(job).expect("events");
        assert!(
            !events.iter().any(|(kind, _, _)| kind == "email.sent"),
            "the job must not be reported sent while carol@mixed.test was never \
             delivered: {events:?}"
        );

        // --- attempt 2: the remote transaction succeeds -------------------------
        make_due(&path, job);
        assert_eq!(worker.drain(1).await.expect("the retry settles"), 1);
        assert_eq!(
            mx.count(),
            1,
            "the retry delivered to the remote recipient: {:?}",
            mx.recipient_sets()
        );
        assert_eq!(
            mx.recipient_sets(),
            vec![vec!["carol@mixed.test".to_string()]],
            "only the remote recipient crosses the wire"
        );
        assert_eq!(
            lookups.load(Ordering::SeqCst),
            2,
            "the retry re-attempted the domain's remote delivery"
        );
        assert_eq!(
            local_copy_counts(&path),
            vec![(alice, "-".to_string(), 1)],
            "the replayed copy must not duplicate alice's mail"
        );
        assert!(
            !queue_row_exists(&path, job),
            "the copy and the remote delivery are both done: the job is settled"
        );
        let conn = rusqlite::Connection::open(&path).expect("open db");
        let status: String = conn
            .query_row(
                "SELECT status FROM api_messages WHERE message_id = ?1",
                [job],
                |row| row.get(0),
            )
            .expect("lifecycle status");
        assert_eq!(
            status, "sent",
            "the settled job is reported as sent only once both deliveries happened"
        );
    }

    // ------------ issue #84 (the outbound EHLO argument is operator-configurable)

    /// The configured `ehlo_name` is what the session actually announces on the
    /// wire, and the `pigeon-mail` literal never appears when a name is set.
    /// Strict receivers (RFC 2821 §4.1.1.1) reject a non-FQDN greeting before
    /// `RCPT TO`, so this is the exact acceptance criterion of the issue.
    #[tokio::test]
    async fn the_outbound_session_announces_the_configured_ehlo_name() {
        let mx = FakeMx::start(0).await;
        let client = OutboundSmtpClient::new(
            crate::dns::MxResolver::new(UnreachableMxSource {
                lookups: Arc::new(AtomicUsize::new(0)),
            }),
            crate::DeliveryConfig {
                ehlo_name: "mail.example.com".to_string(),
                starttls: pigeon_core::StartTlsMode::Opportunistic,
                timeout: Duration::from_secs(5),
                relay: Some(("127.0.0.1".to_string(), mx.port)),
                ..crate::DeliveryConfig::default()
            },
        );
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let result = client
            .deliver(
                &EmailAddress::parse("ventas@example.org").expect("addr"),
                &[EmailAddress::parse("carol@relay.test").expect("addr")],
                b"Subject: ehlo wire\r\n\r\nbody\r\n",
                deadline,
            )
            .await
            .expect("deliver through the relay");
        assert_eq!(result.status, DeliveryStatus::Sent);

        let greetings = mx.greetings();
        assert_eq!(
            greetings,
            vec!["EHLO mail.example.com"],
            "the session must announce the configured FQDN, and only that"
        );
        assert!(
            !greetings
                .iter()
                .any(|greeting| greeting.contains("pigeon-mail")),
            "the literal default must never reach the wire once a name is configured"
        );
    }

    /// With no name configured the honest fallback is the literal, announced
    /// verbatim: startup warns about it, but the transaction still completes
    /// against receivers that tolerate a non-FQDN greeting (issue #84 R2).
    #[tokio::test]
    async fn an_unconfigured_client_still_announces_the_literal_fallback() {
        let mx = FakeMx::start(0).await;
        let client = OutboundSmtpClient::new(
            crate::dns::MxResolver::new(UnreachableMxSource {
                lookups: Arc::new(AtomicUsize::new(0)),
            }),
            crate::DeliveryConfig {
                starttls: pigeon_core::StartTlsMode::Opportunistic,
                timeout: Duration::from_secs(5),
                relay: Some(("127.0.0.1".to_string(), mx.port)),
                ..crate::DeliveryConfig::default()
            },
        );
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let result = client
            .deliver(
                &EmailAddress::parse("ventas@example.org").expect("addr"),
                &[EmailAddress::parse("carol@relay.test").expect("addr")],
                b"Subject: ehlo fallback\r\n\r\nbody\r\n",
                deadline,
            )
            .await
            .expect("deliver through the relay");
        assert_eq!(result.status, DeliveryStatus::Sent);
        assert_eq!(
            mx.greetings(),
            vec!["EHLO pigeon-mail"],
            "without a configured name the session announces the fallback"
        );
    }
}
