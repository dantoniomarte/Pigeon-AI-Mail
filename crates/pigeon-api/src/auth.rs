//! Authentication and per-route scope enforcement.
//!
//! Two credentials authenticate a request, and both end up in one
//! [`AuthContext`]:
//!
//! * a **bearer API key** (`pk_…`), for machines; and
//! * a **session cookie** (`pigeon_session`), for the dashboard/webmail, carrying
//!   the same authority as a `full` key (so it satisfies `send`, `read` and
//!   `decrypt` too — `full` is the superset the scope model already defines).
//!
//! A session is verified by [`crate::session`]: the cookie names its own session
//! row, one primary-key lookup finds it, and one Argon2id comparison proves the
//! token. [`require_session`] is the stricter variant used by the session realm
//! itself (logout and the 2FA endpoints), which must *not* be reachable with an
//! API key: a machine credential that could disable 2FA would defeat it.
//!
//! The bearer story, in order:
//!
//! 1. **Format** — `Authorization: Bearer pk_…` must parse as an API key
//!    ([`pigeon_crypto::parse_api_key`]). This is pure string work, no database.
//! 2. **Lookup** — `store.find_api_key_by_prefix` returns every live candidate
//!    for the key's prefix (the plaintext is never stored, so more than one row
//!    can share a prefix).
//! 3. **Verify** — Argon2id against each candidate hash.
//! 4. **Scope** — the key must hold the route's required scope; `full` is a
//!    superset of `send`, `read` and `decrypt`. Failure is `403`, never a silent
//!    widening. The scopes are independent tiers, not levels: `read` alone reads
//!    metadata and ciphertext; plaintext needs `read` **plus** `decrypt` (a
//!    decrypt-only key is refused at the read gate — issue #79), and neither one
//!    borrows the other's authority (Gitea #74).
//! 5. **Rate limit** — one token per request from the per-account bucket.
//!
//! # Argon2id is a denial-of-service surface
//!
//! Verification costs ~19 MiB and tens of milliseconds of CPU **by design**, so
//! two controls sit in front of it (`SECURITY.md`):
//!
//! * a **verified-key cache** (30 s TTL) so a session pays the KDF once instead
//!   of per request, and
//! * a **per-IP failure budget** — a `HashMap<IpAddr, Vec<Instant>>` capped at
//!   [`MAX_VERIFY_FAILURES_PER_MINUTE`] — so an attacker who learned a valid
//!   prefix cannot burn CPU with wrong keys. Once an IP is over budget its
//!   attempts are refused with `429` *before* the KDF runs. Successful
//!   verifications never consume the budget; a client with a real key is not
//!   punished for typos elsewhere.
//!
//! A random key whose prefix matches nothing costs no KDF at all, which is why
//! the budget is charged on *failures* rather than on every attempt.
//!
//! # Behind a proxy the peer is the proxy
//!
//! The documented production topology puts a TLS terminator in front of `:8000`
//! (`docs/DEPLOY.md`), so the TCP peer of every request is that proxy: address
//! keyed budgets would collapse into one global bucket and five wrong logins
//! would lock out the instance. [`resolve_client_ip`] therefore believes
//! `X-Forwarded-For` **only** from a peer listed in `PIGEON_TRUSTED_PROXIES`
//! (empty by default), and the login budget is additionally charged to the
//! account being guessed at, so one mailbox's failures cannot lock out another
//! (Gitea #6).
//!
//! # The per-account login bucket is a lockout surface, so it self-heals
//!
//! Charging failures to the *account* is what makes a distributed TOTP guess
//! impractical, but it also lets five wrong codes from anywhere lock a known
//! mailbox for the rest of the window (Gitea #39). Two properties bound that:
//!
//! * a **successful login clears the account's bucket**
//!   ([`AuthState::clear_login_account`]), so an attacker's lockout ends the
//!   moment the owner gets in;
//! * the failure that **exhausts** the bucket is reported back to the caller
//!   ([`AuthState::admit_login_attempt`] for a login,
//!   [`AuthState::admit_account_attempt_hard`] for the step-up 2FA endpoints),
//!   which emits the `signal = "account_lockout"` warning — a mailbox filling its
//!   budget from rotating addresses is the multi-address-abuse signature an
//!   operator wants to see.
//!
//! # Admission is one locked decision
//!
//! Checking [`AuthState::over_login_account_budget`] and then charging the failure
//! was two locks with a gap between them: N concurrent guesses all read an
//! under-budget bucket before any of them charged it, so a burst verified N guesses
//! from a fresh budget instead of [`MAX_LOGIN_FAILURES`] (Gitea #121).
//! [`AuthState::admit_login_attempt`] decides and charges under one lock: an
//! admitted, code-bearing attempt already holds its failure slot, and its caller
//! must not charge again. The step-up 2FA endpoints use the same one-lock
//! admission through [`AuthState::admit_account_attempt_hard`], which reserves the
//! failure the same way but never degrades to the drip below (Gitea #166).
//!
//! # An exhausted budget is a slow drip, not a lockout
//!
//! Clearing on success is not enough on its own: a hard `429` once the bucket was
//! full meant five requests from anywhere denied the owner every attempt for the
//! rest of the window, and the self-heal above could never fire (Gitea #123).
//! [`AuthState::admit_login_attempt`] therefore degrades an exhausted account
//! budget to **one attempt per [`LOGIN_LOCKOUT_DRIP`]** instead: inside the
//! interval the answer is `429`, after it exactly one attempt is admitted and
//! charged again (so the spacing refills itself and no two guesses fit in one
//! interval). The owner's next correct code is at most half a minute away, while a
//! 6-digit guess is still capped at two attempts per minute. The per-address
//! ceiling keeps its hard `429` — it is the anti-spray limit, and it is what a
//! client with a genuine key never approaches.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::extract::{ConnectInfo, Request, State};
use axum::http::{header, Extensions, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use pigeon_core::{ApiKeyScope, IpCidr};
use store::Storage;

use crate::keys::key_prefix;
use crate::problem::{forbidden, unauthorized, Problem, ProblemType};
use crate::rate_limit::Permit;
use crate::session;
use crate::state::AppState;

/// Failed key verifications tolerated per IP per window.
pub const MAX_VERIFY_FAILURES_PER_MINUTE: usize = 5;
/// Length of the failure window.
pub const FAILURE_WINDOW: Duration = Duration::from_secs(60);
/// Failed logins / second-factor attempts tolerated per address per window.
pub const MAX_LOGIN_FAILURES: usize = 5;
/// Failed logins tolerated from one **client address** per window, across every
/// account it tries.
///
/// Higher than [`MAX_LOGIN_FAILURES`] on purpose. The per-account budget is what
/// stops a 6-digit TOTP guess (a million-code space needs far more than five
/// attempts); this one only stops one source from spraying thousands of
/// addresses, and it must not be low enough for a single user's typos to lock out
/// everybody else sharing their egress address (Gitea #6).
pub const MAX_LOGIN_FAILURES_PER_ADDRESS: usize = 25;
/// Length of the login failure window (15 minutes, as `openapi.yaml` states).
pub const LOGIN_FAILURE_WINDOW: Duration = Duration::from_secs(15 * 60);
/// Spacing between login attempts for an account whose own budget is exhausted
/// (Gitea #123).
///
/// Once a mailbox has spent [`MAX_LOGIN_FAILURES`], a third party must not be able
/// to deny its owner every attempt for the rest of the window, so the login
/// degrades to a slow drip instead of a hard lockout: at most one attempt per
/// account per this interval. Two per minute still makes a 6-digit guess
/// impractical (the account budget bounds the total and the drip bounds the
/// rate), while the owner's next correct code is at most half a minute away.
pub const LOGIN_LOCKOUT_DRIP: Duration = Duration::from_secs(30);
/// Namespace for a session token in the verified-credential cache.
pub(crate) const SESSION_CACHE_COOKIE_PREFIX: &str = "cookie:";
/// Above this many cached keys, the next insert prunes expired entries.
const CACHE_PRUNE_THRESHOLD: usize = 4096;

/// The authenticated caller, attached to the request as an extension.
///
/// Handlers never parse credentials themselves: if this extension is present,
/// the key was verified and the route's scope check passed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiKeyContext {
    /// Owning account.
    pub account_id: i64,
    /// `api_keys.id`, for metadata updates.
    pub key_id: i64,
    /// Public key id (`key_…`).
    pub public_id: String,
    /// Scopes the key holds.
    pub scopes: Vec<ApiKeyScope>,
    /// Sandbox keys accept sends but never deliver.
    pub sandbox: bool,
}

impl ApiKeyContext {
    /// True when the key satisfies `required`: either it holds that scope or it
    /// holds `full`.
    pub fn has_scope(&self, required: ApiKeyScope) -> bool {
        self.scopes.contains(&ApiKeyScope::Full) || self.scopes.contains(&required)
    }
}

/// What authenticated one request.
///
/// Handlers that need to tell a machine credential from a browser session match
/// on this; handlers that only need the account keep taking
/// [`ApiKeyContext`], which every variant can produce
/// ([`AuthContext::handler_context`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthContext {
    /// A verified `pk_…` API key.
    ApiKey(ApiKeyContext),
    /// A verified `pigeon_session` cookie.
    Session(SessionContext),
}

impl AuthContext {
    /// The account this request acts for.
    pub fn account_id(&self) -> i64 {
        match self {
            AuthContext::ApiKey(key) => key.account_id,
            AuthContext::Session(session) => session.account_id,
        }
    }

    /// True when the credential satisfies `required`.
    ///
    /// A session carries `full` authority — the scope model already defines
    /// `full` as a superset of `send`, `read` and `decrypt`, and a dashboard
    /// session *is* the account owner's own surface, so it satisfies every scope
    /// instead of silently failing on the narrower groups. That is also why the
    /// webmail keeps its plaintext reader after plaintext became its own scope.
    pub fn has_scope(&self, required: ApiKeyScope) -> bool {
        match self {
            AuthContext::ApiKey(key) => key.has_scope(required),
            AuthContext::Session(_) => true,
        }
    }

    /// The extension every protected handler already destructures.
    ///
    /// A session becomes a synthesized full-scope key context with `key_id = 0`
    /// (no key row exists) and a `session:<id>` public id, so audit rows say
    /// which kind of credential acted instead of pretending to be a key.
    pub fn handler_context(&self) -> ApiKeyContext {
        match self {
            AuthContext::ApiKey(key) => key.clone(),
            AuthContext::Session(session) => ApiKeyContext {
                account_id: session.account_id,
                key_id: 0,
                public_id: format!("session:{}", session.session_id),
                scopes: vec![ApiKeyScope::Full],
                sandbox: false,
            },
        }
    }
}

/// A dashboard/webmail session that authenticated the request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionContext {
    /// `sessions.id` (`sess_…`) — what logout revokes.
    pub session_id: String,
    /// Owning account.
    pub account_id: i64,
}

struct CachedKey {
    context: ApiKeyContext,
    inserted: Instant,
}

/// Per-bucket failure budget: at most `max` failures inside `window`.
///
/// Two instances live in [`AuthState`]: one for API-key verification (a minute,
/// because the KDF is the resource under attack) and one for logins and
/// second-factor attempts (fifteen minutes, as `openapi.yaml` documents).
///
/// A bucket key is a **named** key, not just an address: the login budget is
/// charged to the client address *and* to the account being guessed, so five
/// failures against one mailbox cannot lock out another (Gitea #6).
struct FailureBudget {
    max: usize,
    window: Duration,
    attempts: Mutex<HashMap<String, Vec<Instant>>>,
    /// Reservation id -> (bucket, instant) for exact refunds (review R3).
    reservations: Mutex<HashMap<u64, (String, Instant)>>,
    next_reservation: AtomicU64,
    /// When the drip last admitted a **code-bearing** attempt, per bucket (Gitea
    /// #123).
    ///
    /// Only a guess may write here (Gitea #168): a code-less `403 mfa-required`
    /// challenge verifies nothing, so letting it consume the slot made the
    /// documented "ask for the code, then send the code" flow refuse the real
    /// attempt for another full interval.
    ///
    /// Deliberately **not** part of `attempts`: a reservation paces the drip, it is
    /// not a failure, so counting it as one let a failed drip attempt fill the
    /// budget twice and keep a mailbox over budget after its real failures expired.
    drips: Mutex<HashMap<String, Instant>>,
    /// When the last code-less `403` challenge was admitted, per bucket (Gitea #168).
    challenges: Mutex<HashMap<String, Instant>>,
}

impl FailureBudget {
    fn new(max: usize, window: Duration) -> Self {
        Self {
            max,
            window,
            attempts: Mutex::new(HashMap::new()),
            reservations: Mutex::new(HashMap::new()),
            next_reservation: AtomicU64::new(0),
            drips: Mutex::new(HashMap::new()),
            challenges: Mutex::new(HashMap::new()),
        }
    }

    /// True when `bucket` already spent its budget inside the window.
    fn over_budget(&self, bucket: &str) -> bool {
        let mut attempts = self
            .attempts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let entries = attempts.entry(bucket.to_string()).or_default();
        entries.retain(|at| at.elapsed() < self.window);
        entries.len() >= self.max
    }

    /// Charge one failure to `bucket`.
    fn record(&self, bucket: &str) {
        let _ = self.charge(bucket);
    }

    /// Charge one failure to `bucket`, reporting the transition into exhaustion:
    /// `true` exactly once per bucket, on the failure that takes it to `max` (the
    /// false→true edge of [`Self::over_budget`]). The caller turns that edge into
    /// the operator-visible lockout signal (Gitea #39).
    fn record_exhausting(&self, bucket: &str) -> bool {
        self.charge(bucket)
    }

    /// Forget every failure recorded for `bucket`.
    ///
    /// Used by the login success path: a real login proves the account holder is
    /// present, so the guesses that piled up against their mailbox stop counting
    /// (Gitea #39). The window is the only other thing that clears a bucket.
    fn clear(&self, bucket: &str) {
        let mut attempts = self
            .attempts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        attempts.remove(bucket);
    }

    /// `None` when the attempt is refused, `Some(exhausted)` when it may run;
    /// `exhausted` is the false→true budget edge (Gitea #39). `charged` marks an
    /// attempt that counts as a failure (a code-bearing guess): its slot is
    /// reserved here, so N concurrent attempts cannot all pass the under-budget
    /// check before any failure is charged, and the caller must not charge it
    /// again. Only a charged attempt writes `drips`, so pacing never counts as a
    /// failure and a code-less challenge never consumes the slot (Gitea #168).
    fn admit(&self, bucket: &str, drip: Duration, charged: bool) -> Option<bool> {
        let mut attempts = self
            .attempts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let entries = attempts.entry(bucket.to_string()).or_default();
        entries.retain(|at| at.elapsed() < self.window);
        if entries.len() < self.max {
            if !charged {
                return Some(false);
            }
            // Reserve (and charge) this attempt's failure before verification.
            entries.push(Instant::now());
            return Some(entries.len() == self.max);
        }
        if !charged {
            // R4: pace the challenge on its own clock, never the code-bearing slot.
            let mut challenges = self
                .challenges
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if challenges.len() > 1024 {
                challenges.retain(|_, at| at.elapsed() < self.window);
            }
            // The drip's gate: the newest real failure or the previous challenge.
            let newest = entries
                .last()
                .copied()
                .into_iter()
                .chain(challenges.get(bucket).copied())
                .max();
            if newest.is_some_and(|at| at.elapsed() < drip) {
                return None;
            }
            challenges.insert(bucket.to_string(), Instant::now());
            return Some(false);
        }
        let mut drips = self
            .drips
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if drips.len() > 1024 {
            let window = self.window;
            drips.retain(|_, at| at.elapsed() < window);
        }
        // Measured from whichever came last — the newest real failure or the
        // previous admission — so a burst right after the budget fills is refused.
        let newest = entries
            .last()
            .copied()
            .into_iter()
            .chain(drips.get(bucket).copied())
            .max();
        if newest.is_some_and(|at| at.elapsed() < drip) {
            return None;
        }
        // Only a guess consumes the drip admission (Gitea #168). The code-less
        // `403 mfa-required` challenge is the documented first step of an enrolled
        // login, not an attempt at the code: pacing it here would let "ask for the
        // code, then send the code" burn the owner's only admission on the half of
        // the flow that proves nothing.
        if charged {
            drips.insert(bucket.to_string(), Instant::now());
            // One entry per attempt: the slot reserved here is this failure.
            entries.push(Instant::now());
        }
        Some(false)
    }

    /// The hard admission used by the step-up 2FA endpoints: `None` when the
    /// bucket is spent, otherwise the id of this attempt's reserved failure. The
    /// check and charge share one lock, so N concurrent guesses cannot all pass an
    /// under-budget check before any of them is charged (Gitea #166).
    ///
    /// Unlike [`Self::admit`], a spent bucket is a hard refusal: no drip is
    /// written and no later attempt is admitted until the window clears. The id
    /// lets the success path refund exactly this reservation (review R3).
    fn admit_hard(&self, bucket: &str) -> Option<u64> {
        let mut attempts = self
            .attempts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let entries = attempts.entry(bucket.to_string()).or_default();
        entries.retain(|at| at.elapsed() < self.window);
        if entries.len() >= self.max {
            return None;
        }
        // Reserve this attempt's failure before verification: the reservation is
        // what bounds a concurrent burst to one budget's worth of guesses.
        let instant = Instant::now();
        entries.push(instant);
        let id = self.next_reservation.fetch_add(1, Ordering::Relaxed);
        let mut reservations = self
            .reservations
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if reservations.len() > 1024 {
            reservations.retain(|_, (_, at)| at.elapsed() < self.window);
        }
        reservations.insert(id, (bucket.to_string(), instant));
        Some(id)
    }

    /// Return the failure reservation `reservation` if it is still charged.
    ///
    /// Paired with a charged [`Self::admit`] or [`Self::admit_hard`]: the slot was
    /// charged before verification, so the valid-code path releases it again and a
    /// success never consumes the budget. Refunds are by id, never the newest entry,
    /// so a stale reservation cannot discard another attempt's failure (review R3).
    fn refund(&self, reservation: u64) {
        let mut attempts = self
            .attempts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut reservations = self
            .reservations
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some((bucket, instant)) = reservations.remove(&reservation) else {
            return;
        };
        if let Some(entries) = attempts.get_mut(&bucket) {
            if let Some(position) = entries.iter().position(|at| *at == instant) {
                entries.remove(position);
            }
        }
    }

    /// The shared charge: `true` when this failure exhausted the bucket.
    fn charge(&self, bucket: &str) -> bool {
        let mut attempts = self
            .attempts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // Opportunistic sweep: the map only holds keys that failed recently, so
        // an interval task is unnecessary as long as entries expire on access.
        if attempts.len() > 1024 {
            let window = self.window;
            attempts.retain(|_, entries| {
                entries.retain(|at| at.elapsed() < window);
                !entries.is_empty()
            });
        }
        let entries = attempts.entry(bucket.to_string()).or_default();
        entries.retain(|at| at.elapsed() < self.window);
        entries.push(Instant::now());
        entries.len() == self.max
    }
}

/// Bucket key for a client address (`None` is its own bucket: a test harness or a
/// Unix socket has no address to attribute).
fn address_bucket(ip: Option<IpAddr>) -> String {
    match ip {
        Some(ip) => format!("ip:{ip}"),
        None => "ip:unknown".to_string(),
    }
}

/// Bucket key for the account a login is guessing at.
fn account_bucket(email: &str) -> String {
    format!("account:{}", email.trim().to_ascii_lowercase())
}

/// Verified-key cache plus the failure budgets.
pub struct AuthState {
    verified: Mutex<HashMap<String, CachedKey>>,
    api_key_failures: FailureBudget,
    login_failures: FailureBudget,
    login_failures_per_account: FailureBudget,
    /// [`LOGIN_LOCKOUT_DRIP`], in milliseconds.
    ///
    /// Atomic so [`AuthState::set_login_lockout_drip_interval`] can shorten it
    /// through the `Arc<AuthState>` the router holds: a test that had to sleep the
    /// production 30 s per drip would be a slow test, and a slow test is one that
    /// gets deleted.
    login_lockout_drip_ms: AtomicU64,
    ttl: Duration,
}

impl AuthState {
    /// Cache with the given TTL.
    pub fn new(ttl: Duration) -> Self {
        Self {
            verified: Mutex::new(HashMap::new()),
            api_key_failures: FailureBudget::new(MAX_VERIFY_FAILURES_PER_MINUTE, FAILURE_WINDOW),
            login_failures: FailureBudget::new(
                MAX_LOGIN_FAILURES_PER_ADDRESS,
                LOGIN_FAILURE_WINDOW,
            ),
            login_failures_per_account: FailureBudget::new(
                MAX_LOGIN_FAILURES,
                LOGIN_FAILURE_WINDOW,
            ),
            login_lockout_drip_ms: AtomicU64::new(
                u64::try_from(LOGIN_LOCKOUT_DRIP.as_millis()).unwrap_or(u64::MAX),
            ),
            ttl,
        }
    }

    /// The spacing between attempts for an account whose budget is exhausted.
    pub fn login_lockout_drip(&self) -> Duration {
        Duration::from_millis(self.login_lockout_drip_ms.load(Ordering::Relaxed))
    }

    /// Replace [`LOGIN_LOCKOUT_DRIP`] for this process.
    ///
    /// Only tests call this: they shorten the interval instead of sleeping the
    /// production 30 s, so the slow-drip behaviour is pinned by a fast test. The
    /// value is process state, never request input.
    pub fn set_login_lockout_drip_interval(&self, interval: Duration) {
        self.login_lockout_drip_ms.store(
            u64::try_from(interval.as_millis()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }

    /// Cache lifetime.
    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    /// Reuse a recently verified credential, if it is still inside the TTL.
    ///
    /// Keys and sessions share the cache because both are "a token that was
    /// proven to belong to an account"; session entries live under the
    /// [`SESSION_CACHE_COOKIE_PREFIX`] namespace so the two can never collide.
    pub fn cached(&self, token: &str) -> Option<ApiKeyContext> {
        let mut cache = self
            .verified
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match cache.get(token) {
            Some(entry) if entry.inserted.elapsed() < self.ttl => Some(entry.context.clone()),
            Some(_) => {
                cache.remove(token);
                None
            }
            None => None,
        }
    }

    /// Remember a successful verification.
    pub fn remember(&self, token: &str, context: ApiKeyContext) {
        let mut cache = self
            .verified
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if cache.len() > CACHE_PRUNE_THRESHOLD {
            let ttl = self.ttl;
            cache.retain(|_, entry| entry.inserted.elapsed() < ttl);
        }
        cache.insert(
            token.to_string(),
            CachedKey {
                context,
                inserted: Instant::now(),
            },
        );
    }

    /// Remember a verified session under `cache_key`.
    ///
    /// Only the account is cached; the session id travels inside the token, so a
    /// cache hit still reconstructs the exact [`SessionContext`] and nothing has
    /// to be invalidated when a *single* session is revoked — logging out calls
    /// [`AuthState::invalidate_all`], which drops it along with everything else.
    pub fn remember_session(&self, cache_key: &str, account_id: i64) {
        self.remember(
            cache_key,
            ApiKeyContext {
                account_id,
                key_id: 0,
                public_id: format!("session-cache:{account_id}"),
                scopes: vec![ApiKeyScope::Full],
                sandbox: false,
            },
        );
    }

    /// Drop every cached verification. Called when the caller mutates credential
    /// state (create/revoke/delete a key, log out, disable 2FA) so a revoked
    /// credential stops working immediately instead of at the next TTL expiry.
    pub fn invalidate_all(&self) {
        self.verified
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
    }

    /// Number of cached verifications (tests and metrics).
    pub fn cached_len(&self) -> usize {
        self.verified
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }

    /// True when `ip` already spent its API-key failure budget inside the window.
    pub fn over_budget(&self, ip: Option<IpAddr>) -> bool {
        self.api_key_failures.over_budget(&address_bucket(ip))
    }

    /// Charge one API-key failure to `ip`.
    pub fn record_failure(&self, ip: Option<IpAddr>) {
        self.api_key_failures.record(&address_bucket(ip));
    }

    /// True when `ip` already spent the login / second-factor budget of its
    /// address.
    ///
    /// This is the anti-spray ceiling ([`MAX_LOGIN_FAILURES_PER_ADDRESS`]), not
    /// the per-account one: five typos from a shared office address must not lock
    /// out the office.
    pub fn over_login_budget(&self, ip: Option<IpAddr>) -> bool {
        self.login_failures.over_budget(&address_bucket(ip))
    }

    /// Charge one failed login or second-factor attempt to `ip`.
    pub fn record_login_failure(&self, ip: Option<IpAddr>) {
        self.login_failures.record(&address_bucket(ip));
    }

    /// True when the account named by `email` already spent its own login budget
    /// ([`MAX_LOGIN_FAILURES`] per [`LOGIN_FAILURE_WINDOW`]), whatever address the
    /// attempts came from.
    pub fn over_login_account_budget(&self, email: &str) -> bool {
        self.login_failures_per_account
            .over_budget(&account_bucket(email))
    }

    /// `None` when a login attempt for `email` is refused **now**, `Some(exhausted)`
    /// when it may run (`exhausted` = the budget edge, Gitea #39). `charged` marks an
    /// attempt that counts as a failure: it is charged here, under the same lock as
    /// the budget check, so a concurrent burst verifies at most one budget's worth of
    /// guesses (Gitea #121) and the caller must not charge it again.
    ///
    /// Below the account budget the attempt always runs. Once the budget is
    /// exhausted the login does not hard-lock the mailbox, it degrades to a slow drip
    /// (Gitea #123): one attempt per [`LOGIN_LOCKOUT_DRIP`], reserved under the same
    /// lock, so an elapsed interval admits exactly one of N concurrent attempts.
    ///
    /// Existence-blind by construction: the decision is made from the normalized
    /// address string and the account's own history, before the store is asked
    /// whether the address exists at all.
    pub fn admit_login_attempt(&self, email: &str, charged: bool) -> Option<bool> {
        self.login_failures_per_account.admit(
            &account_bucket(email),
            self.login_lockout_drip(),
            charged,
        )
    }

    /// The step-up 2FA admission: `None` when the account's budget is spent,
    /// otherwise the id of this attempt's reserved failure. A code-bearing guess's
    /// failure slot is reserved here, under the same lock as the budget check, so a
    /// concurrent burst verifies at most one budget's worth of codes (Gitea #166)
    /// and the caller must not charge it again.
    ///
    /// This is the **hard** variant of [`AuthState::admit_login_attempt`]: a spent
    /// bucket is refused immediately and never drips. The login's drip (Gitea
    /// #123) exists so a third party cannot deny a mailbox's owner every attempt
    /// for the rest of the window; a step-up code is guessed inside an already
    /// authenticated session, so there is no owner to protect and no reason to
    /// reopen the budget.
    pub fn admit_account_attempt_hard(&self, email: &str) -> Option<u64> {
        self.login_failures_per_account
            .admit_hard(&account_bucket(email))
    }

    /// Charge one failed login to the account being guessed at, reporting whether
    /// **this** failure exhausted the account's budget (the false→true edge of
    /// [`AuthState::over_login_account_budget`]).
    ///
    /// The edge is what the login handler turns into the operator-visible
    /// `signal = "account_lockout"` warning: a mailbox whose budget fills up from
    /// rotating addresses is the distributed-guessing / targeted-lockout signature
    /// (Gitea #39). It fires once per window, not on every refused attempt.
    pub fn record_login_account_failure(&self, email: &str) -> bool {
        self.login_failures_per_account
            .record_exhausting(&account_bucket(email))
    }

    /// Return the failure reservation `reservation` if it is still charged.
    ///
    /// The step-up endpoints charge before verification (Gitea #166), so their
    /// valid-code path calls this to keep the documented behavior that a success
    /// costs nothing. Only that reservation is released; another attempt's failure
    /// stays (review R3).
    pub fn refund_login_account_failure(&self, reservation: u64) {
        self.login_failures_per_account.refund(reservation);
    }

    /// Forget every login failure recorded against `email`.
    ///
    /// Called on a successful login (Gitea #39): the owner proved the account is
    /// theirs, so a lockout an attacker caused ends here instead of holding the
    /// mailbox for the rest of the window.
    pub fn clear_login_account(&self, email: &str) {
        self.login_failures_per_account
            .clear(&account_bucket(email));
    }
}

/// The address of the TCP peer, when the transport reported one (tests and Unix
/// sockets have none, which is why the budgets accept `None` as its own bucket).
pub fn client_ip(extensions: &Extensions) -> Option<IpAddr> {
    extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0.ip())
}

/// The client address, resolving `X-Forwarded-For` **only** for a peer that is a
/// configured trusted proxy.
///
/// The trust check comes first and is the whole security story (Gitea #6):
///
/// * peer **not** in `trusted`: the peer address is the client, and the header is
///   ignored — an untrusted client that sets `X-Forwarded-For` must not be able to
///   pick its own budget bucket (or dodge it);
/// * peer **is** trusted: the header is walked right-to-left, skipping trusted
///   hops, and the first untrusted address is the client (the hop the nearest
///   proxy appended). If every hop is trusted, the leftmost is taken; if the
///   header is absent or malformed, the peer address stands.
///
/// Behind the documented TLS terminator every request arrives from the proxy, so
/// without this the per-address budgets would be one global bucket: five wrong
/// logins from anybody would lock out the instance.
pub fn resolve_client_ip(
    trusted: &[IpCidr],
    extensions: &Extensions,
    headers: &HeaderMap,
) -> Option<IpAddr> {
    let peer = client_ip(extensions)?;
    if !pigeon_core::net::is_trusted(trusted, peer) {
        return Some(peer);
    }
    let Some(forwarded) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) else {
        return Some(peer);
    };
    let hops = forwarded
        .split(',')
        .map(|hop| hop.trim().parse::<IpAddr>().ok())
        .collect::<Vec<_>>();
    if hops.is_empty() || hops.iter().any(Option::is_none) {
        // A header this server cannot read is not a client address: falling back
        // to the peer keeps the budget working instead of inventing a bucket.
        tracing::debug!(%forwarded, "ignoring a malformed X-Forwarded-For header");
        return Some(peer);
    }
    let hops = hops.into_iter().flatten().collect::<Vec<_>>();
    for hop in hops.iter().rev() {
        if !pigeon_core::net::is_trusted(trusted, *hop) {
            return Some(*hop);
        }
    }
    hops.first().copied().or(Some(peer))
}

/// Extractor form of [`resolve_client_ip`], for handlers that need the budget.
///
/// Infallible on purpose: a request without a known peer address (a unit test, a
/// Unix socket) is not an error, it just cannot be attributed to an address and
/// falls into the `None` bucket. The trusted-proxy list comes from the router's
/// state, so the extractor carries the same resolution the auth middleware uses.
pub struct ClientIp(pub Option<IpAddr>);

impl axum::extract::FromRequestParts<AppState> for ClientIp {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        Ok(ClientIp(resolve_client_ip(
            &state.config.trusted_proxies,
            &parts.extensions,
            &parts.headers,
        )))
    }
}

/// Middleware: authenticate the request and require `required`.
///
/// Layer it per scope group (`send`, `read`, `full`) so the scope a route needs
/// is declared once, next to the route, and cannot be forgotten inside a
/// handler. Either credential is accepted; the scope check decides what it may
/// do.
pub async fn authorize(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
    required: ApiKeyScope,
) -> Response {
    let ip = resolve_client_ip(
        &state.config.trusted_proxies,
        request.extensions(),
        request.headers(),
    );
    let auth = match credential(&state, request.headers(), ip) {
        Ok(auth) => auth,
        Err(problem) => return problem.into_response(),
    };
    if !auth.has_scope(required) {
        return forbidden(format!(
            "this credential does not hold the `{required}` scope required for this operation"
        ))
        .into_response();
    }
    let permit = match check_rate_limit(&state, auth.account_id()) {
        Ok(permit) => permit,
        Err(response) => return *response,
    };
    request.extensions_mut().insert(auth.handler_context());
    let mut response = next.run(request).await;
    apply_rate_headers(&mut response, &permit);
    response
}

/// Middleware: a live dashboard session is the only accepted credential.
///
/// The session realm (logout and everything under `/v1/account/2fa`) is
/// deliberately closed to API keys: a machine credential that could enroll or
/// disable the second factor would make 2FA decorative, and enrollment assumes a
/// human at a browser who can scan a QR code.
pub async fn require_session(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Response {
    let Some(token) = session::cookie_token(request.headers()).map(str::to_string) else {
        return unauthorized(
            "this endpoint needs a dashboard session: POST /v1/auth/login sets the `pigeon_session` \
             cookie, and API keys cannot act on the second factor",
        )
        .into_response();
    };
    let session = match session::authenticate(&state, &token) {
        Ok(session) => session,
        Err(problem) => return problem.into_response(),
    };
    let permit = match check_rate_limit(&state, session.account_id) {
        Ok(permit) => permit,
        Err(response) => return *response,
    };
    request.extensions_mut().insert(session);
    let mut response = next.run(request).await;
    apply_rate_headers(&mut response, &permit);
    response
}

/// Extract the token from `Authorization: Bearer <token>`.
///
/// The scheme is matched case-insensitively (RFC 7235 makes it case-insensitive)
/// and exactly one space separates it from the credentials.
pub fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("Bearer") {
        return None;
    }
    let token = token.trim();
    if token.is_empty() {
        return None;
    }
    Some(token)
}

/// Work out which credential the request presents.
///
/// The `Authorization` header wins when present: a client that sent a bearer
/// token asked to be judged as that key, and silently falling back to a cookie
/// would hide a broken key from it. A request with neither is a `401` that names
/// both accepted forms.
fn credential(
    state: &AppState,
    headers: &HeaderMap,
    ip: Option<IpAddr>,
) -> Result<AuthContext, Problem> {
    if let Some(token) = bearer_token(headers) {
        return resolve_api_key(state, token, ip).map(AuthContext::ApiKey);
    }
    if let Some(token) = session::cookie_token(headers) {
        return session::authenticate(state, token).map(AuthContext::Session);
    }
    Err(unauthorized(
        "missing credentials: send `Authorization: Bearer pk_...` for an API key, or the \
         `pigeon_session` cookie for a dashboard session",
    ))
}

fn resolve_api_key(
    state: &AppState,
    token: &str,
    ip: Option<IpAddr>,
) -> Result<ApiKeyContext, Problem> {
    if let Some(context) = state.auth.cached(token) {
        return Ok(context);
    }
    if state.auth.over_budget(ip) {
        return Err(Problem::new(
            StatusCode::TOO_MANY_REQUESTS,
            ProblemType::RateLimited,
            "too many failed API key attempts from this address; try again in a minute",
        )
        .with_retry_after(FAILURE_WINDOW.as_secs()));
    }

    // Cheap structural validation first: a malformed key never touches the KDF.
    if pigeon_crypto::parse_api_key(token).is_err() {
        return Err(unauthorized(
            "the bearer token is not a valid Pigeon API key (expected pk_ followed by 43 base64url characters)",
        ));
    }

    let candidates = state
        .store
        .find_api_key_by_prefix(key_prefix(token))
        .map_err(Problem::from)?;

    for (account_id, hash, scopes) in candidates {
        if !pigeon_crypto::verify_api_key(token, &hash) {
            continue;
        }
        let row = state
            .db
            .key_by_hash(account_id, &hash)
            .map_err(Problem::from)?;
        let (key_id, public_id, sandbox) = match row {
            Some(row) => (
                row.key_id,
                if row.public_id.is_empty() {
                    crate::ids::derived(crate::ids::KEY, row.key_id)
                } else {
                    row.public_id
                },
                row.sandbox,
            ),
            // A key written outside this API (an installer bootstrap) has no
            // metadata row yet; derive the id and default to non-sandbox.
            None => (0, crate::ids::derived(crate::ids::KEY, 0), false),
        };
        let context = ApiKeyContext {
            account_id,
            key_id,
            public_id,
            scopes,
            sandbox,
        };
        if key_id != 0 {
            // Observability only: a failure here must not fail the request.
            if let Err(error) = state.db.touch_key(key_id) {
                tracing::warn!(%error, key_id, "could not record last_used_at");
            }
        }
        state.auth.remember(token, context.clone());
        return Ok(context);
    }

    state.auth.record_failure(ip);
    Err(unauthorized("invalid API key"))
}

/// Take one token from the account's bucket, or build the `429` it owes.
///
/// The response is boxed because it is the `Err` variant of a `Result` that is
/// also used on the hot path; an unboxed `Response` would make every `Permit`
/// drag 128 bytes around (clippy's `result_large_err`).
fn check_rate_limit(state: &AppState, account_id: i64) -> Result<Permit, Box<Response>> {
    match state.limiter.check(account_id) {
        Ok(permit) => Ok(permit),
        Err(retry_after) => {
            let limit = state.config.rate_limit_rps;
            let mut response = Problem::new(
                StatusCode::TOO_MANY_REQUESTS,
                ProblemType::RateLimited,
                format!("sustained limit is {limit} requests/second"),
            )
            .with_retry_after(retry_after)
            .into_response();
            // The contract's 429 carries the same window headers as a success,
            // so a client can back off without guessing.
            let headers = response.headers_mut();
            insert_number(headers, "x-ratelimit-limit", u64::from(limit));
            insert_number(headers, "x-ratelimit-remaining", 0);
            insert_number(
                headers,
                "x-ratelimit-reset",
                crate::time::now_unix()
                    .saturating_add(retry_after as i64)
                    .max(0) as u64,
            );
            Err(Box::new(response))
        }
    }
}

fn apply_rate_headers(response: &mut Response, permit: &Permit) {
    let headers = response.headers_mut();
    insert_number(headers, "x-ratelimit-limit", u64::from(permit.limit));
    insert_number(
        headers,
        "x-ratelimit-remaining",
        u64::from(permit.remaining),
    );
    insert_number(headers, "x-ratelimit-reset", permit.reset_at.max(0) as u64);
}

fn insert_number(headers: &mut HeaderMap, name: &'static str, value: u64) {
    if let Ok(value) = HeaderValue::from_str(&value.to_string()) {
        headers.insert(name, value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn context(scopes: Vec<ApiKeyScope>) -> ApiKeyContext {
        ApiKeyContext {
            account_id: 1,
            key_id: 2,
            public_id: "key_0000000000000001".to_string(),
            scopes,
            sandbox: false,
        }
    }

    #[test]
    fn bearer_token_accepts_the_documented_header_and_rejects_junk() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer pk_abc"),
        );
        assert_eq!(bearer_token(&headers), Some("pk_abc"));

        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("bearer   pk_abc  "),
        );
        assert_eq!(bearer_token(&headers), Some("pk_abc"));

        for value in ["pk_abc", "Basic abc", "Bearer", "Bearer ", "Bearer \t"] {
            let mut headers = HeaderMap::new();
            headers.insert(header::AUTHORIZATION, HeaderValue::from_static(value));
            assert_eq!(bearer_token(&headers), None, "{value:?} must not parse");
        }

        assert_eq!(bearer_token(&HeaderMap::new()), None);
    }

    #[test]
    fn full_scope_satisfies_every_narrower_scope() {
        let full = context(vec![ApiKeyScope::Full]);
        assert!(full.has_scope(ApiKeyScope::Send));
        assert!(full.has_scope(ApiKeyScope::Read));
        assert!(full.has_scope(ApiKeyScope::Decrypt));
        assert!(full.has_scope(ApiKeyScope::Full));

        let send = context(vec![ApiKeyScope::Send]);
        assert!(send.has_scope(ApiKeyScope::Send));
        assert!(!send.has_scope(ApiKeyScope::Read));
        assert!(!send.has_scope(ApiKeyScope::Decrypt));
        assert!(!send.has_scope(ApiKeyScope::Full));

        let read = context(vec![ApiKeyScope::Read]);
        assert!(read.has_scope(ApiKeyScope::Read));
        assert!(!read.has_scope(ApiKeyScope::Send));
        assert!(
            !read.has_scope(ApiKeyScope::Decrypt),
            "plaintext is its own scope, not an extra meaning of `read`"
        );

        // The new tier is narrow in both directions: it opens content and
        // nothing else.
        let decrypt = context(vec![ApiKeyScope::Decrypt]);
        assert!(decrypt.has_scope(ApiKeyScope::Decrypt));
        assert!(!decrypt.has_scope(ApiKeyScope::Read));
        assert!(!decrypt.has_scope(ApiKeyScope::Send));
        assert!(!decrypt.has_scope(ApiKeyScope::Full));

        let read_decrypt = context(vec![ApiKeyScope::Read, ApiKeyScope::Decrypt]);
        assert!(read_decrypt.has_scope(ApiKeyScope::Read));
        assert!(read_decrypt.has_scope(ApiKeyScope::Decrypt));
        assert!(!read_decrypt.has_scope(ApiKeyScope::Full));
    }

    #[test]
    fn cache_hits_expire_and_can_be_invalidated() {
        let state = AuthState::new(Duration::from_millis(20));
        assert!(state.cached("token").is_none());
        state.remember("token", context(vec![ApiKeyScope::Read]));
        assert_eq!(
            state.cached("token"),
            Some(context(vec![ApiKeyScope::Read]))
        );
        assert_eq!(state.cached_len(), 1);

        std::thread::sleep(Duration::from_millis(30));
        assert!(state.cached("token").is_none(), "expired entry is dropped");
        assert_eq!(state.cached_len(), 0);

        state.remember("token", context(vec![ApiKeyScope::Read]));
        state.invalidate_all();
        assert!(state.cached("token").is_none());
    }

    #[test]
    fn failure_budget_is_per_ip_and_expires() {
        let state = AuthState::new(Duration::from_secs(1));
        let ip: Option<IpAddr> = Some(IpAddr::from([127, 0, 0, 1]));
        for _ in 0..MAX_VERIFY_FAILURES_PER_MINUTE {
            assert!(!state.over_budget(ip));
            state.record_failure(ip);
        }
        assert!(state.over_budget(ip), "budget is consumed");
        assert!(
            !state.over_budget(Some(IpAddr::from([10, 0, 0, 1]))),
            "another address keeps its own budget"
        );
    }

    #[test]
    fn cache_prunes_itself_under_load() {
        let state = AuthState::new(Duration::from_millis(1));
        for index in 0..CACHE_PRUNE_THRESHOLD + 10 {
            state.remember(&format!("token-{index}"), context(vec![ApiKeyScope::Read]));
        }
        std::thread::sleep(Duration::from_millis(5));
        state.remember("fresh", context(vec![ApiKeyScope::Read]));
        assert!(
            state.cached_len() < CACHE_PRUNE_THRESHOLD,
            "expired entries are swept once the cache grows"
        );
        assert!(state.cached("fresh").is_some());
    }

    fn extensions_with_peer(peer: &str) -> Extensions {
        let mut extensions = Extensions::new();
        extensions.insert(ConnectInfo(SocketAddr::new(
            peer.parse().expect("address"),
            4242,
        )));
        extensions
    }

    fn headers_with_forwarded(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_str(value).expect("header"),
        );
        headers
    }

    #[test]
    fn forwarded_for_is_ignored_from_an_untrusted_peer() {
        let extensions = extensions_with_peer("203.0.113.9");
        let headers = headers_with_forwarded("198.51.100.7");
        assert_eq!(
            resolve_client_ip(&[], &extensions, &headers),
            Some(IpAddr::from([203, 0, 113, 9])),
            "an untrusted header must not pick the bucket"
        );
    }

    #[test]
    fn forwarded_for_is_believed_from_a_trusted_proxy() {
        let trusted = [IpCidr::parse("127.0.0.1/32").expect("cidr")];
        let extensions = extensions_with_peer("127.0.0.1");

        assert_eq!(
            resolve_client_ip(
                &trusted,
                &extensions,
                &headers_with_forwarded("198.51.100.7")
            ),
            Some(IpAddr::from([198, 51, 100, 7]))
        );
        // Rightmost-to-left, skipping trusted hops: the hop the nearest proxy
        // appended is the client.
        assert_eq!(
            resolve_client_ip(
                &trusted,
                &extensions,
                &headers_with_forwarded("203.0.113.1, 127.0.0.1, 198.51.100.7")
            ),
            Some(IpAddr::from([198, 51, 100, 7]))
        );
        // Every hop trusted: the leftmost is all there is.
        let all_trusted = [IpCidr::parse("127.0.0.0/8").expect("cidr")];
        assert_eq!(
            resolve_client_ip(
                &all_trusted,
                &extensions,
                &headers_with_forwarded("127.0.0.1, 127.0.0.2")
            ),
            Some(IpAddr::from([127, 0, 0, 1]))
        );
    }

    #[test]
    fn a_missing_or_malformed_header_falls_back_to_the_peer() {
        let trusted = [IpCidr::parse("127.0.0.1/32").expect("cidr")];
        let extensions = extensions_with_peer("127.0.0.1");
        assert_eq!(
            resolve_client_ip(&trusted, &extensions, &HeaderMap::new()),
            Some(IpAddr::from([127, 0, 0, 1]))
        );
        for junk in ["", "not-an-ip", "198.51.100.7, garbage", "198.51.100.7:"] {
            assert_eq!(
                resolve_client_ip(&trusted, &extensions, &headers_with_forwarded(junk)),
                Some(IpAddr::from([127, 0, 0, 1])),
                "{junk:?} must not become a bucket"
            );
        }
    }

    #[test]
    fn login_budgets_are_charged_to_the_address_and_to_the_account() {
        let state = AuthState::new(Duration::from_secs(1));
        let ip: Option<IpAddr> = Some(IpAddr::from([198, 51, 100, 7]));
        for _ in 0..MAX_LOGIN_FAILURES {
            state.record_login_account_failure("a@example.org");
        }
        assert!(state.over_login_account_budget("a@example.org"));
        assert!(!state.over_login_account_budget("b@example.org"));
        assert!(
            !state.over_login_budget(ip),
            "five failures are well under the per-address spray ceiling"
        );

        // The ceiling still exists: one address cannot spray forever.
        for _ in 0..MAX_LOGIN_FAILURES_PER_ADDRESS {
            state.record_login_failure(ip);
        }
        assert!(state.over_login_budget(ip));
        assert!(
            !state.over_login_budget(Some(IpAddr::from([198, 51, 100, 8]))),
            "another address keeps its own ceiling"
        );
    }

    /// Gitea #39: a successful login clears the account's bucket, so an attacker's
    /// lockout ends when the owner gets in.
    #[test]
    fn a_successful_login_clears_the_account_bucket() {
        let state = AuthState::new(Duration::from_secs(1));
        for _ in 0..MAX_LOGIN_FAILURES - 1 {
            assert!(!state.record_login_account_failure("a@example.org"));
        }
        assert!(!state.over_login_account_budget("a@example.org"));

        // Without the clear, one more failure is the fifth and locks the account.
        state.clear_login_account("a@example.org");
        assert!(!state.over_login_account_budget("a@example.org"));

        // The count restarts at zero: the next failure is not the fifth.
        assert!(
            !state.record_login_account_failure("a@example.org"),
            "the first failure after a successful login must not exhaust the bucket"
        );
        assert!(
            !state.over_login_account_budget("a@example.org"),
            "four failures were cleared, so one new failure is nowhere near the budget"
        );
    }

    /// Gitea #39: the failure that **crosses** the threshold reports it, exactly
    /// once — that edge is what the login handler turns into the
    /// `signal = "account_lockout"` warning.
    #[test]
    fn the_failure_that_exhausts_the_account_budget_is_signalled_once() {
        let state = AuthState::new(Duration::from_secs(1));
        for failure in 1..MAX_LOGIN_FAILURES {
            assert!(
                !state.record_login_account_failure("a@example.org"),
                "failure {failure} of {MAX_LOGIN_FAILURES} is below the budget"
            );
            assert!(!state.over_login_account_budget("a@example.org"));
        }
        assert!(
            state.record_login_account_failure("a@example.org"),
            "the {MAX_LOGIN_FAILURES}th failure crosses the threshold and must signal"
        );
        assert!(state.over_login_account_budget("a@example.org"));
        assert!(
            !state.record_login_account_failure("a@example.org"),
            "the edge fires once, not on every further failure"
        );

        // The signal is per account: another mailbox is untouched.
        assert!(!state.record_login_account_failure("b@example.org"));
    }

    /// Gitea #123: once the account budget is spent the login is paced, not
    /// locked out. Inside the interval the attempt is refused; after it exactly
    /// one is admitted, and the failure it charges refills the spacing.
    #[test]
    fn an_exhausted_account_budget_degrades_to_a_slow_drip() {
        // Production-shaped state: the failure window itself stays
        // `LOGIN_FAILURE_WINDOW`, so no charged failure can age out under the
        // sleeps below however loaded the runner is.
        let state = AuthState::new(Duration::from_secs(60));
        state.set_login_lockout_drip_interval(Duration::from_millis(40));
        assert_eq!(state.login_lockout_drip(), Duration::from_millis(40));

        for _ in 0..MAX_LOGIN_FAILURES {
            state.record_login_account_failure("a@example.org");
        }
        // The fifth failure was charged a moment ago: the drip is closed.
        assert!(state.admit_login_attempt("a@example.org", true).is_none());
        // Another mailbox keeps its own budget, drip or not.
        assert!(state.admit_login_attempt("b@example.org", true).is_some());

        // After one interval the drip admits an attempt...
        std::thread::sleep(Duration::from_millis(60));
        assert!(state.admit_login_attempt("a@example.org", true).is_some());
        // ...and the admission reserved the slot: no second one in this interval.
        assert!(state.admit_login_attempt("a@example.org", true).is_none());

        // A successful login clears the bucket (Gitea #39), drip included.
        state.clear_login_account("a@example.org");
        assert!(state.admit_login_attempt("a@example.org", true).is_some());
        assert!(!state.over_login_account_budget("a@example.org"));
    }

    /// The drip is only ever reached from an exhausted bucket: below the limit the
    /// login is answered normally, however long the interval is.
    #[test]
    fn the_drip_only_applies_once_the_account_budget_is_exhausted() {
        let state = AuthState::new(Duration::from_secs(60));
        state.set_login_lockout_drip_interval(Duration::from_secs(60));
        for _ in 0..MAX_LOGIN_FAILURES - 1 {
            state.record_login_account_failure("a@example.org");
        }
        assert!(
            state.admit_login_attempt("a@example.org", true).is_some(),
            "one failure short of the budget is not throttled"
        );
        state.record_login_account_failure("a@example.org");
        assert!(state.admit_login_attempt("a@example.org", true).is_none());
    }

    /// Review finding R1/R3/R4-DRIP-RACE: admission must be **atomic**. An interval
    /// that just elapsed admitted every concurrent attempt that read the same stale
    /// timestamp, so N requests bought N guesses where the drip allows one.
    #[test]
    fn the_drip_admits_exactly_one_of_many_concurrent_attempts() {
        use std::sync::atomic::AtomicUsize;
        use std::sync::{Arc, Barrier};

        let state = Arc::new(AuthState::new(Duration::from_secs(60)));
        state.set_login_lockout_drip_interval(Duration::from_millis(40));
        for _ in 0..MAX_LOGIN_FAILURES {
            state.record_login_account_failure("a@example.org");
        }
        // Let the interval close, then release every thread at the same instant:
        // they all race for the same single admission.
        std::thread::sleep(Duration::from_millis(60));
        let threads = 16;
        let admitted = Arc::new(AtomicUsize::new(0));
        let start = Arc::new(Barrier::new(threads));
        let racers: Vec<_> = (0..threads)
            .map(|_| {
                let state = Arc::clone(&state);
                let admitted = Arc::clone(&admitted);
                let start = Arc::clone(&start);
                std::thread::spawn(move || {
                    start.wait();
                    if state.admit_login_attempt("a@example.org", true).is_some() {
                        admitted.fetch_add(1, Ordering::SeqCst);
                    }
                })
            })
            .collect();
        for racer in racers {
            racer.join().expect("admission thread");
        }
        assert_eq!(
            admitted.load(Ordering::SeqCst),
            1,
            "the drip admits one attempt per interval, never one per concurrent request"
        );
        // The winner reserved the slot, so the interval is closed again...
        assert!(state.admit_login_attempt("a@example.org", true).is_none());
        // ...and reopens on the next one.
        std::thread::sleep(Duration::from_millis(60));
        assert!(state.admit_login_attempt("a@example.org", true).is_some());
    }

    /// Gitea #166: the step-up admission is one locked decision and never drips.
    /// It reserves the failure before verification and returns its reservation id,
    /// so a spent bucket stays a hard refusal even after the login's drip interval.
    #[test]
    fn hard_account_admission_reserves_the_slot_and_never_drips() {
        let state = AuthState::new(Duration::from_secs(60));
        state.set_login_lockout_drip_interval(Duration::from_millis(1));
        let admit = |email: &str| state.admit_account_attempt_hard(email);
        for _ in 1..MAX_LOGIN_FAILURES {
            assert!(admit("a@example.org").is_some());
        }
        let fifth = admit("a@example.org").expect("fifth");
        // The bucket is spent: an elapsed drip interval reopens the login, never
        // this step-up admission.
        std::thread::sleep(Duration::from_millis(20));
        assert!(admit("a@example.org").is_none());
        // A successful verification refunds exactly the slot it reserved.
        state.refund_login_account_failure(fifth);
        assert!(admit("a@example.org").is_some());
    }

    /// Gitea #166 review R3: a refund removes exactly the reservation it names;
    /// a stale success refund (a concurrent login cleared the bucket) must not
    /// release another attempt's failure, and a missing id is a no-op.
    #[test]
    fn a_refund_removes_only_its_own_reservation() {
        let state = AuthState::new(Duration::from_secs(60));
        let admit = |email: &str| state.admit_account_attempt_hard(email);
        let budget = &state.login_failures_per_account;
        let first = admit("a@example.org").expect("first");
        let second = admit("a@example.org").expect("second");
        let bucket = account_bucket("a@example.org");
        let second_instant = {
            let attempts = budget.attempts.lock().expect("attempts");
            *attempts[&bucket].last().expect("second")
        };
        state.refund_login_account_failure(first);
        let attempts = budget.attempts.lock().expect("attempts");
        assert_eq!(attempts[&bucket], [second_instant]);
        drop(attempts);
        state.clear_login_account("a@example.org");
        let failure = admit("a@example.org").expect("failure");
        state.refund_login_account_failure(second); // stale: no-op
        for _ in 1..MAX_LOGIN_FAILURES {
            assert!(admit("a@example.org").is_some());
        }
        assert!(admit("a@example.org").is_none());
        state.refund_login_account_failure(failure);
        assert!(admit("a@example.org").is_some());
    }

    /// Gitea #166: a burst cannot buy more guesses than the budget. Every thread
    /// decides through the same lock, so exactly one budget's worth is admitted.
    #[test]
    fn hard_account_admission_bounds_a_concurrent_burst() {
        use std::sync::atomic::AtomicUsize;
        use std::sync::{Arc, Barrier};

        let state = Arc::new(AuthState::new(Duration::from_secs(60)));
        let threads = 32;
        let admitted = Arc::new(AtomicUsize::new(0));
        let start = Arc::new(Barrier::new(threads));
        let racers: Vec<_> = (0..threads)
            .map(|_| {
                let state = Arc::clone(&state);
                let admitted = Arc::clone(&admitted);
                let start = Arc::clone(&start);
                std::thread::spawn(move || {
                    start.wait();
                    if state.admit_account_attempt_hard("a@example.org").is_some() {
                        admitted.fetch_add(1, Ordering::SeqCst);
                    }
                })
            })
            .collect();
        for racer in racers {
            racer.join().expect("admission thread");
        }
        assert_eq!(
            admitted.load(Ordering::SeqCst),
            MAX_LOGIN_FAILURES,
            "concurrent attempts may verify at most one budget's worth of codes"
        );
    }

    /// CORRECTION-DRIP-RESERVATION-DOUBLE-COUNT: the drip's pacing reservation is
    /// not a failure. Kept inside the rolling `attempts` vector, an admitted
    /// code-less attempt left an extra entry, so the mailbox looked over budget
    /// after its real failures expired.
    #[test]
    fn a_drip_reservation_does_not_count_as_a_failure() {
        let window = Duration::from_millis(500);
        let drip = Duration::from_millis(300);
        let budget = FailureBudget::new(1, window);
        budget.record("a@example.org");
        assert!(budget.over_budget("a@example.org"), "the budget is spent");

        // A code-less attempt is paced, never charged: only `drips` is written.
        std::thread::sleep(Duration::from_millis(310));
        assert!(budget.admit("a@example.org", drip, false).is_some());

        // Once the real failure expires the bucket is empty again; a reservation
        // counted as a failure would hold it at `max` for another window.
        std::thread::sleep(Duration::from_millis(220));
        assert!(
            !budget.over_budget("a@example.org"),
            "a drip reservation is pacing, not a failure"
        );
    }

    /// Gitea #168: the code-less `403 mfa-required` challenge is not a guess, so it
    /// must not consume the drip admission. "Ask for the code, then send the code"
    /// is the documented client flow, and a challenge that spends the slot made its
    /// own follow-up answer `429` for another full interval (Gitea #168 R4).
    #[test]
    fn code_less_challenges_are_paced_without_consuming_the_drip() {
        let state = AuthState::new(Duration::from_secs(60));
        state.set_login_lockout_drip_interval(Duration::from_secs(2));
        for _ in 0..MAX_LOGIN_FAILURES {
            state.record_login_account_failure("a@example.org");
        }
        // Let the interval elapse: both gates are open.
        std::thread::sleep(Duration::from_millis(2100));
        assert_eq!(
            state.admit_login_attempt("a@example.org", false),
            Some(false),
            "the challenge is admitted (the caller answers 403, not 429)"
        );
        // Paced by its own clock: the next challenge is refused...
        assert!(
            state.admit_login_attempt("a@example.org", false).is_none(),
            "an exhausted bucket paces code-less challenges too (Gitea #168 R4)"
        );
        // ...and it consumed nothing: the guess that follows is admitted.
        assert!(
            state.admit_login_attempt("a@example.org", true).is_some(),
            "a code-less challenge must not spend the code-bearing attempt's admission"
        );
    }

    /// Review finding: admission must reserve the failure slot *before*
    /// verification. Without the reservation, N concurrent guesses from a fresh
    /// bucket all passed the under-budget check before any failure was charged, so
    /// a burst bought N verifications from a single budget (Gitea #121).
    #[test]
    fn a_fresh_bucket_admits_at_most_the_budget_under_concurrency() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Barrier};

        // Production-shaped state: the failure window itself stays
        // `LOGIN_FAILURE_WINDOW`, so the exact admission count cannot drift as
        // charged failures age out between the barrier and the last thread.
        let state = Arc::new(AuthState::new(Duration::from_secs(60)));
        let threads = 16;
        let admitted = Arc::new(AtomicUsize::new(0));
        let start = Arc::new(Barrier::new(threads));
        let racers: Vec<_> = (0..threads)
            .map(|_| {
                let state = Arc::clone(&state);
                let admitted = Arc::clone(&admitted);
                let start = Arc::clone(&start);
                std::thread::spawn(move || {
                    start.wait();
                    if state
                        .admit_login_attempt("burst@example.org", true)
                        .is_some()
                    {
                        admitted.fetch_add(1, Ordering::SeqCst);
                    }
                })
            })
            .collect();
        for racer in racers {
            racer.join().expect("admission thread");
        }
        assert_eq!(
            admitted.load(Ordering::SeqCst),
            MAX_LOGIN_FAILURES,
            "a burst from a fresh bucket may verify one budget's worth of guesses, not one per request"
        );
    }
}
