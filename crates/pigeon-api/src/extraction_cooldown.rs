//! Failure-class-aware cooldown for lazy attachment extraction (Gitea #192).
//!
//! One definition shared by the HTTP detail read (`pigeon-api`) and the MCP
//! tools (`pigeon-mcp`): a failed lazy attachment scan is remembered per
//! `(account_id, message_id)` for a window that depends on why it failed.
//!
//! # Why two windows
//!
//! A failed scan leaves the completion marker unset — it wrote nothing, so it
//! has nothing to mark — and that is what makes the next read retry. Without a
//! memo the retry pays the whole cost every time: a decrypted read would
//! decrypt, parse and re-seal up to 35 MiB of parts only to fail at the same
//! write.
//!
//! * **Permanent** failures (a corrupt row, a missing message, a schema
//!   conflict, any other SQLite error) will not heal by retrying immediately.
//!   The 60 s window keeps a reloading client from hammering the same failure
//!   while still letting a later authorized read retry.
//! * **Transient** failures (`SQLITE_BUSY`, a locked table, a read-only database
//!   while another process holds the write lock, or one of the exact SQLite
//!   lock/busy/read-only driver messages wrapped in [`StoreError::Corrupt`])
//!   usually clear within seconds. Holding the full 60 s window would hide
//!   attachments long after the store recovered, so a short 5 s window absorbs
//!   the burst of reads that hit the same failure and lets the next read retry
//!   almost immediately.
//!
//! In-process state, deliberately not a database column: it suppresses repeated
//! **work** after a failure, never a first attempt, and a process that restarts
//! may retry immediately.
//!
//! # Observability
//!
//! A read suppressed by an active window emits exactly one `tracing::debug!`
//! line carrying the message id, the failure class and the remaining window, so
//! an operator can tell "suppressed" from "nothing to extract" without a
//! warning per call. The failed attempt that opened the window logs the existing
//! `tracing::warn!` once per failed attempt.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use store::StoreError;

/// How long a transient store failure suppresses the next extraction attempt.
///
/// Long enough to absorb the burst of reads that hit the same lock or read-only
/// database, short enough that the next read retries as soon as the store
/// recovers.
pub const TRANSIENT_COOLDOWN: Duration = Duration::from_secs(5);

/// How long a permanent store failure suppresses the next extraction attempt.
///
/// Long enough that a client reloading a mailbox does not re-parse every
/// affected document, short enough that an operator-triggered retry eventually
/// happens without a restart.
pub const PERMANENT_COOLDOWN: Duration = Duration::from_secs(60);

/// Why a lazy extraction failed, and therefore how long its cooldown lasts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureClass {
    /// The store may heal on its own within seconds: SQLite busy/locked, a
    /// read-only database, or an exact lock/busy/read-only driver message
    /// wrapped in [`StoreError::Corrupt`].
    Transient,
    /// Everything else: the failure will not clear by retrying immediately.
    Permanent,
}

impl FailureClass {
    /// Classify one store error into the cooldown policy it selects.
    ///
    /// Only driver errors that name a lock or a read-only database are
    /// transient. A `Corrupt` message is transient only when the whole message
    /// is one of the exact SQLite lock/busy/read-only phrasings; a decode
    /// failure that merely contains a lock word stays permanent.
    pub fn classify(error: &StoreError) -> Self {
        match error {
            StoreError::Sqlite(error) => match error.sqlite_error_code() {
                Some(rusqlite::ErrorCode::DatabaseBusy)
                | Some(rusqlite::ErrorCode::DatabaseLocked)
                | Some(rusqlite::ErrorCode::ReadOnly) => Self::Transient,
                _ => Self::Permanent,
            },
            StoreError::Corrupt(message) if is_wrapped_transient_message(message) => {
                Self::Transient
            }
            _ => Self::Permanent,
        }
    }

    /// The window this class opens.
    pub fn cooldown(self) -> Duration {
        match self {
            Self::Transient => TRANSIENT_COOLDOWN,
            Self::Permanent => PERMANENT_COOLDOWN,
        }
    }

    /// The label the suppression log carries.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Transient => "transient",
            Self::Permanent => "permanent",
        }
    }
}

/// The exact SQLite driver messages that mean a transient lock or read-only
/// failure when they arrive wrapped in [`StoreError::Corrupt`].
///
/// The list is matched by whole-message equality (trimmed, ASCII
/// case-insensitive), never by substring: a `Corrupt` decode failure whose own
/// text merely contains "locked", "busy" or "readonly" (for example an
/// unknown schema value) is a permanent failure and must keep the 60 s window.
///
/// The branch stays instead of being dropped because `pigeon-mcp` builds a
/// wrapped lock failure as `StoreError::Corrupt("database is locked")` without a
/// direct rusqlite dependency; dropping it would make that transient failure
/// permanent.
const TRANSIENT_CORRUPT_MESSAGES: [&str; 4] = [
    "database is locked",
    "database table is locked",
    "database table is busy",
    "attempt to write a readonly database",
];

/// Whether a `Corrupt` message is actually a wrapped lock/busy/read-only error.
///
/// Most `Corrupt` errors are permanent decode failures. A few callers wrap an
/// exact SQLite driver message into a string; when the whole message is one of
/// those known phrasings, retrying soon is the same policy as the typed SQLite
/// codes.
fn is_wrapped_transient_message(message: &str) -> bool {
    let trimmed = message.trim();
    TRANSIENT_CORRUPT_MESSAGES
        .iter()
        .any(|known| trimmed.eq_ignore_ascii_case(known))
}

/// One remembered failure: when it happened and which window it opened.
#[derive(Debug, Clone, Copy)]
struct FailureRecord {
    failed_at: Instant,
    class: FailureClass,
}

/// The messages whose lazy extraction failed recently, and when.
///
/// Keyed by `(account_id, message_id)` so the same row id in another account
/// never inherits a window. One map lookup on reads that are already
/// succeeding.
static EXTRACTION_FAILURES: LazyLock<Mutex<HashMap<(i64, i64), FailureRecord>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// An active cooldown window that suppresses a read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActiveCooldown {
    /// Why the extraction failed and opened this window.
    pub class: FailureClass,
    /// How much of the window is left before the next read retries.
    pub remaining: Duration,
}

/// Whether `(account_id, message_id)` is still inside a cooldown window.
///
/// Emits exactly one `tracing::debug!` line per suppressed read: the message
/// id, the failure class and the remaining window. Returning `None` means the
/// caller may attempt the extraction again.
pub fn check(account_id: i64, message_id: i64) -> Option<ActiveCooldown> {
    let active = {
        // A poisoned memo must not fail a read: the cooldown is an optimisation,
        // so the read retries (and logs) exactly as it did before the memo
        // existed.
        let failures = EXTRACTION_FAILURES.lock().ok()?;
        let record = failures.get(&(account_id, message_id)).copied()?;
        let elapsed = record.failed_at.elapsed();
        let cooldown = record.class.cooldown();
        if elapsed >= cooldown {
            return None;
        }
        ActiveCooldown {
            class: record.class,
            remaining: cooldown - elapsed,
        }
    };
    tracing::debug!(
        account_id,
        message_id,
        failure_class = active.class.as_str(),
        remaining_ms = active.remaining.as_millis() as u64,
        "lazy attachment extraction suppressed by cooldown"
    );
    Some(active)
}

/// Open (or restart) the cooldown window for `(account_id, message_id)`.
///
/// `class` decides the window length. Expired entries are pruned on every
/// record so a long-lived process cannot grow the memo without bound; the
/// poison guard keeps a panic elsewhere from turning the optimisation into a
/// failed read (the read retries and logs as before).
pub fn record(account_id: i64, message_id: i64, class: FailureClass) {
    record_at(account_id, message_id, class, Instant::now());
}

/// [`record`] with the clock injected: tests backdate a window instead of
/// waiting for it to elapse.
#[doc(hidden)]
pub fn record_at(account_id: i64, message_id: i64, class: FailureClass, at: Instant) {
    let Ok(mut failures) = EXTRACTION_FAILURES.lock() else {
        return;
    };
    let now = Instant::now();
    failures.retain(|_, record| now.duration_since(record.failed_at) < record.class.cooldown());
    failures.insert(
        (account_id, message_id),
        FailureRecord {
            failed_at: at,
            class,
        },
    );
}

/// Close the cooldown window for `(account_id, message_id)`: the scan wrote, so
/// nothing is owed.
pub fn clear(account_id: i64, message_id: i64) {
    if let Ok(mut failures) = EXTRACTION_FAILURES.lock() {
        failures.remove(&(account_id, message_id));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sqlite_failure(code: i32) -> StoreError {
        StoreError::Sqlite(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(code),
            Some(format!("sqlite error {code}")),
        ))
    }

    #[test]
    fn transient_sqlite_codes_are_classified_transient() {
        // SQLITE_BUSY (5), SQLITE_LOCKED (6), SQLITE_READONLY (8).
        for code in [5, 6, 8] {
            assert_eq!(
                FailureClass::classify(&sqlite_failure(code)),
                FailureClass::Transient,
                "sqlite code {code} must open the short window"
            );
        }
    }

    #[test]
    fn other_sqlite_and_store_errors_are_permanent() {
        // SQLITE_CORRUPT (11), SQLITE_FULL (13), SQLITE_CONSTRAINT (19).
        for code in [11, 13, 19] {
            assert_eq!(
                FailureClass::classify(&sqlite_failure(code)),
                FailureClass::Permanent,
                "sqlite code {code} must keep the 60 s window"
            );
        }
        for error in [
            StoreError::NotFound,
            StoreError::Conflict,
            StoreError::Corrupt("the attachment row does not decode".to_string()),
        ] {
            assert_eq!(
                FailureClass::classify(&error),
                FailureClass::Permanent,
                "{error} must keep the 60 s window"
            );
        }
    }

    #[test]
    fn a_corrupt_wrapped_lock_message_is_transient() {
        for message in [
            "database is locked",
            "database table is busy",
            "attempt to write a readonly database",
        ] {
            assert_eq!(
                FailureClass::classify(&StoreError::Corrupt(message.to_string())),
                FailureClass::Transient,
                "{message:?} is a wrapped transient driver failure"
            );
        }
    }

    #[test]
    fn a_corrupt_message_that_merely_contains_a_lock_word_is_permanent() {
        for message in [
            "the attachment row is locked to an unknown schema",
            "corrupt row: unlocked state is not a valid value",
            "the field is busy being rewritten",
            "readonly flag is not a column",
            "read-only mode is not a column",
        ] {
            let error = StoreError::Corrupt(message.to_string());
            assert_eq!(
                FailureClass::classify(&error),
                FailureClass::Permanent,
                "{message:?} merely contains a lock word and must keep the 60 s window"
            );
            assert_eq!(
                FailureClass::classify(&error).cooldown(),
                PERMANENT_COOLDOWN,
                "{message:?} must keep the 60 s window"
            );
        }
    }

    #[test]
    fn the_two_windows_are_five_and_sixty_seconds() {
        assert_eq!(TRANSIENT_COOLDOWN, Duration::from_secs(5));
        assert_eq!(PERMANENT_COOLDOWN, Duration::from_secs(60));
        assert_eq!(FailureClass::Transient.cooldown(), TRANSIENT_COOLDOWN);
        assert_eq!(FailureClass::Permanent.cooldown(), PERMANENT_COOLDOWN);
        assert_eq!(FailureClass::Transient.as_str(), "transient");
        assert_eq!(FailureClass::Permanent.as_str(), "permanent");
    }

    #[test]
    fn a_transient_window_expires_after_five_seconds() {
        let account_id = 77_001;
        let message_id = 7_001;
        record_at(
            account_id,
            message_id,
            FailureClass::Transient,
            Instant::now() - Duration::from_secs(2),
        );
        let active = check(account_id, message_id).expect("2 s into a 5 s window");
        assert_eq!(active.class, FailureClass::Transient);
        assert!(active.remaining <= Duration::from_secs(3));
        assert!(active.remaining > Duration::from_secs(2));

        record_at(
            account_id,
            message_id,
            FailureClass::Transient,
            Instant::now() - Duration::from_secs(6),
        );
        assert!(
            check(account_id, message_id).is_none(),
            "6 s into a 5 s window must stop suppressing"
        );
        clear(account_id, message_id);
    }

    #[test]
    fn a_permanent_window_keeps_sixty_seconds() {
        let account_id = 77_002;
        let message_id = 7_002;
        record_at(
            account_id,
            message_id,
            FailureClass::Permanent,
            Instant::now() - Duration::from_secs(30),
        );
        let active = check(account_id, message_id).expect("30 s into a 60 s window");
        assert_eq!(active.class, FailureClass::Permanent);
        assert!(active.remaining <= Duration::from_secs(30));
        assert!(active.remaining > Duration::from_secs(29));

        record_at(
            account_id,
            message_id,
            FailureClass::Permanent,
            Instant::now() - Duration::from_secs(61),
        );
        assert!(
            check(account_id, message_id).is_none(),
            "61 s into a 60 s window must stop suppressing"
        );
        clear(account_id, message_id);
    }

    #[test]
    fn the_memo_is_keyed_by_account_and_message_and_cleared() {
        let account_id = 77_003;
        let message_id = 7_003;
        record(account_id, message_id, FailureClass::Permanent);

        assert!(check(account_id, message_id).is_some());
        assert!(check(account_id, message_id + 1).is_none());
        assert!(check(account_id + 1, message_id).is_none());

        clear(account_id, message_id);
        assert!(check(account_id, message_id).is_none());
    }
}
