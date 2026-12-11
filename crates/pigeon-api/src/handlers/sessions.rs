//! `POST /v1/auth/login` and `POST /v1/auth/logout` — the session realm.
//!
//! # What v0.1 login actually proves (be honest about it)
//!
//! There is **no password realm yet**. `POST /v1/auth/login` identifies the
//! account by email and, depending on what the account has, requires a code:
//!
//! * **2FA enrolled** — the code is mandatory, single-use, and rate-limited, so
//!   the account cannot be entered with the address alone. A TOTP code and a
//!   recovery code are both accepted here.
//! * **no 2FA, code present** — the code is read as a **bootstrap/invitation
//!   token** (`POST /v1/orgs/{id}/members` returns one when an admin creates a
//!   member; `POST /v1/orgs/{id}/invitations` returns one for somebody who already
//!   has an account). A token that matches no pending invitation for this address
//!   is a failed login, not a silent success: a code the server does not accept
//!   must never be indistinguishable from a correct one. Redeeming the token burns
//!   it and attaches the account to the organization.
//! * **no 2FA, no code** — rejected with 403 mfa-required. The earlier
//!   email-only shortcut was a session-issuance hole (anyone who knew the
//!   address could log in); every login now requires a code — the
//!   bootstrap/invitation token for accounts that have not enrolled TOTP.
//!
//! Passwords land together with the installer's admin bootstrap (hashed with
//! the same Argon2id the API keys use); this handler is where they will be
//! checked, and the `password` member of the request body is already accepted so
//! clients written against `openapi.yaml` do not break then. Until that ships,
//! an operator who wants a real second gate should enroll TOTP.
//!
//! # Failure accounting
//!
//! Every failed step — unknown address, wrong code, replayed code, burned recovery
//! code, rejected bootstrap token — is one failure against two budgets. A
//! code-bearing login is charged against the account bucket *before* the store
//! lookup and the Argon2id work it triggers (Gitea #121), inside the same locked
//! decision that admits it, so a wrong bootstrap token cannot spend CPU faster than
//! the budget allows and a concurrent burst cannot verify more guesses than the
//! budget permits:
//!
//! * the **account** budget ([`MAX_LOGIN_FAILURES`] per [`LOGIN_FAILURE_WINDOW`]):
//!   what makes guessing a 6-digit TOTP code impractical, and what keeps five
//!   failures for `a@x` from locking out `b@y` (Gitea #6);
//! * the **address** ceiling ([`MAX_LOGIN_FAILURES_PER_ADDRESS`] per window): a
//!   single source cannot spray thousands of addresses. It is deliberately higher
//!   than the account budget so that one user's typos do not lock out everybody
//!   behind the same NAT address, and it is keyed on the *client* address —
//!   `X-Forwarded-For` is believed only from a configured trusted proxy
//!   (`auth::resolve_client_ip`).
//!
//! Exhausting the account budget is **not** a hard lockout (Gitea #123). A hard
//! `429` there let anyone who knew a mailbox deny its owner every login for the
//! rest of the window with five requests — the self-heal below never fired,
//! because the legitimate login was refused before it could prove anything. An
//! exhausted bucket therefore degrades to a **slow drip**
//! ([`LOGIN_LOCKOUT_DRIP`], one attempt per account per interval): still `429`
//! inside the interval, an admitted attempt after it, and a wrong code that is
//! admitted is verified and rejected like any other guess. The per-address ceiling
//! is unchanged and stays a hard `429` — it is what stops one source from spraying.
//!
//! The **`403 mfa-required` challenge is exempt from the account budget**, and only
//! from that one: it is the documented first step of an enrolled login (right
//! password, no code yet), not a guessed credential, so charging it would lock a
//! mailbox out for *asking* — five code-less submissions with the correct password
//! would exhaust the account budget with nothing guessed and emit a false
//! `signal = "account_lockout"` page. It still costs the address ceiling, so the
//! challenge is not free to hammer. Every other failure charges both budgets.
//!
//! A successful login consumes nothing — and **clears** the account's failure
//! bucket (Gitea #39): the owner just proved the mailbox is theirs, so a lockout
//! an attacker triggered ends here instead of holding for the rest of the window.
//! The failure that exhausts the account bucket emits a structured
//! `signal = "account_lockout"` warning, the operator-visible signature of one
//! mailbox being guessed at from many addresses.

use std::time::Duration;

use axum::extract::{Extension, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use pigeon_core::EmailAddress;
use store::Storage;

use crate::auth::{
    ClientIp, SessionContext, LOGIN_FAILURE_WINDOW, MAX_LOGIN_FAILURES,
    MAX_LOGIN_FAILURES_PER_ADDRESS,
};
use crate::handlers::{blocking, ProblemJson};
use crate::models::{LoginRequest, SessionIssued};
use crate::problem::{internal, unauthorized, validation, FieldError, Problem, ProblemType};
use crate::session::{self, IssuedSession};
use crate::state::AppState;

/// The one `403 mfa-required` challenge document, byte-identical for every
/// address — known or not. Uniformity is the feature: a body that differs
/// between "unknown address" and "existing account" is an existence oracle
/// (OWASP Authentication Cheat Sheet).
const MFA_REQUIRED_DETAIL: &str = "this account requires a second factor: resend the TOTP code, a \
                                   recovery code, or the invitation/bootstrap token in `code`";

/// The one `401` rejection document for a code that matches nothing — same for
/// a wrong TOTP step, a burned or foreign recovery code, a spent invitation
/// token, and an address that does not exist. It keeps the word "replay" so
/// the replay test stays pinned, and it never says which kind of failure
/// happened, for the same oracle reason.
const SECOND_FACTOR_REJECTED_DETAIL: &str =
    "the code was not accepted (wrong code, expired step, a \
                                             replay of a code that was already used, or a code \
                                             that matches nothing)";

/// Build the shared code-less challenge problem.
fn mfa_required_challenge() -> Problem {
    Problem::new(
        StatusCode::FORBIDDEN,
        ProblemType::MfaRequired,
        MFA_REQUIRED_DETAIL,
    )
}

/// `POST /v1/auth/login` — identify the account, check 2FA, issue a session.
pub async fn login(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    ProblemJson(request): ProblemJson<LoginRequest>,
) -> Response {
    // The address ceiling first: it costs nothing and does not need the body.
    if state.auth.over_login_budget(ip) {
        return rate_limited();
    }
    let email = match EmailAddress::parse(request.email.trim()) {
        Ok(email) => email,
        Err(error) => {
            return validation(vec![FieldError::with_code(
                "email",
                "invalid",
                format!("email is not an address: {error}"),
            )])
            .into_response()
        }
    };
    let account = email.normalized();
    let code = request
        .code
        .map(|code| code.trim().to_string())
        .filter(|code| !code.is_empty());

    // The per-account budget, now that the account and its code are known: another
    // mailbox's failures never count here (Gitea #6). A code-bearing login is a
    // guessed credential, so its failure is charged *here*, inside the admission
    // that decides whether it may run (Gitea #121) — before the store lookup and
    // the Argon2id verification behind it (including the bounded legacy invitation
    // scan) — and the reservation is what stops a concurrent burst from verifying
    // more guesses than the budget allows. Gitea #123: exhausting the budget does
    // not hard-lock the mailbox (a third party knowing the address must not deny
    // the owner every attempt for the whole window), it degrades to a slow drip of
    // one attempt per interval. A successful login clears the bucket below, so the
    // early charge never counts against the owner.
    let charged = code.is_some();
    let Some(budget_exhausted) = state.auth.admit_login_attempt(&account, charged) else {
        return account_drip_limited(state.auth.login_lockout_drip());
    };

    let work = state.clone();
    let issued = blocking(move || login_blocking(&work, &email, code.as_deref())).await;
    match issued {
        Ok(session) => {
            // Gitea #39: a real login ends any lockout an attacker caused, so the
            // bucket is cleared on the success path (after the session is issued
            // and before the response is built).
            state.auth.clear_login_account(&account);
            session_response(&session)
        }
        Err(problem) => {
            // Count the failure before answering: the address ceiling is what
            // stops one source from spraying many accounts. The account bucket was
            // already reserved above when a code was present; a code-less failure
            // is the `403 mfa-required` challenge, the documented first step of an
            // enrolled login (right password, no code yet), which is exempt from
            // the account budget by design — charging it would lock the mailbox
            // out for asking. The lockout signal still fires on the failure that
            // exhausts the bucket, never on a login that succeeds right after the
            // early charge was taken.
            state.auth.record_login_failure(ip);
            if budget_exhausted {
                warn_account_lockout(&account);
            }
            problem.into_response()
        }
    }
}

/// Everything the login does that touches the database, off the async runtime.
fn login_blocking(
    state: &AppState,
    email: &EmailAddress,
    code: Option<&str>,
) -> Result<IssuedSession, Problem> {
    let Some(account_id) = state
        .store
        .get_account_by_email(&email.normalized())
        .map_err(Problem::from)?
    else {
        // Uniform, existence-blind responses: an unknown address gets exactly
        // the documents an existing one gets — the `403 mfa-required` challenge
        // without a code, the `401` rejection with one — so status, type and
        // body can never reveal whether the address exists. The dummy work in
        // `equalize_second_factor_work` keeps the unknown path from also being
        // the measurably fast path.
        if let Some(code) = code {
            session::equalize_second_factor_work(code);
            return Err(unauthorized(SECOND_FACTOR_REJECTED_DETAIL));
        }
        return Err(mfa_required_challenge());
    };

    let enrollment = state
        .store
        .get_totp_enrollment(account_id)
        .map_err(Problem::from)?;
    match enrollment.filter(|enrollment| enrollment.confirmed) {
        Some(enrollment) => {
            let Some(code) = code else {
                return Err(mfa_required_challenge());
            };
            if !session::consume_second_factor(state, account_id, &enrollment, code)? {
                return Err(unauthorized(SECOND_FACTOR_REJECTED_DETAIL));
            }
        }
        None => {
            // No TOTP: a bootstrap/invitation token is REQUIRED — the email
            // alone must never issue a session (owner security review: the
            // email-only shortcut let anyone knowing the address log in).
            let Some(code) = code else {
                return Err(mfa_required_challenge());
            };
            if !session::consume_bootstrap_token(state, account_id, &email.normalized(), code)? {
                return Err(unauthorized(SECOND_FACTOR_REJECTED_DETAIL));
            }
        }
    }

    session::issue(state, account_id)
}

/// `GET /v1/auth/check` — 204 when the session cookie is valid.
///
/// The cookie is HttpOnly, so the SPA cannot read it from JavaScript; this
/// endpoint is how the webmail learns a session still exists without paying
/// for a full data fetch.
pub async fn check(Extension(session): Extension<SessionContext>) -> Response {
    let _ = session;
    StatusCode::NO_CONTENT.into_response()
}

/// `POST /v1/auth/logout` — revoke the session the request came in with.
pub async fn logout(
    State(state): State<AppState>,
    Extension(session): Extension<SessionContext>,
) -> Response {
    let result = blocking(move || {
        state
            .store
            .revoke_session(&session.session_id)
            .map_err(Problem::from)?;
        // The verified-session cache would otherwise keep this cookie working
        // until the TTL expired.
        state.auth.invalidate_all();
        Ok(())
    })
    .await;
    match result {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(problem) => problem.into_response(),
    }
}

/// Attach the cookie and serialise the session the handler just minted.
fn session_response(session: &IssuedSession) -> Response {
    let body = SessionIssued {
        session_id: session.session_id.clone(),
        expires_at: session.expires_at.clone(),
        org_name: session.org_name.clone(),
    };
    let mut response = Json(body).into_response();
    // The cookie value is generated by this crate (base64url + `.`), so it is
    // always a valid header value; a failure here would be a bug worth a 500.
    match HeaderValue::from_str(&session.set_cookie()) {
        Ok(value) => {
            response.headers_mut().insert(header::SET_COOKIE, value);
            response
        }
        Err(error) => {
            internal(format!("could not build the session cookie: {error}")).into_response()
        }
    }
}

/// The operator-visible signal that one mailbox's login budget is exhausted.
///
/// Emitted on the **transition** only: the failure that takes the account bucket to
/// its limit, after which attempts on that mailbox are paced to one per drip
/// interval (Gitea #123). Reaching it from rotating source addresses is the
/// multi-address-abuse / targeted-lockout signature (Gitea #39) — the address
/// ceilings are what a botnet rotates past, so this line is the only place an
/// operator sees it. The account is named by its normalized address (never a
/// credential); `signal` is the stable field to alert
/// on.
pub(crate) fn warn_account_lockout(account: &str) {
    tracing::warn!(
        signal = "account_lockout",
        account = %account,
        max_failures = MAX_LOGIN_FAILURES,
        window_minutes = LOGIN_FAILURE_WINDOW.as_secs() / 60,
        "the login failure budget of one account is exhausted; further attempts for it are \
         paced to one per drip interval until the window expires or a successful login clears it"
    );
}

/// The `429` for a client address that spent its login budget.
///
/// `pub(crate)` because the 2FA handlers answer with the same problem: a guessed
/// code costs the same budget wherever it is guessed. A spent *account* budget does
/// not come here — it is paced by [`account_drip_limited`] (Gitea #123).
pub(crate) fn rate_limited() -> Response {
    Problem::new(
        StatusCode::TOO_MANY_REQUESTS,
        ProblemType::RateLimited,
        format!(
            "too many failed login attempts: at most {MAX_LOGIN_FAILURES_PER_ADDRESS} per {} \
             minutes are accepted from one address; an account that spends its \
             {MAX_LOGIN_FAILURES} failures has its attempts paced, not locked",
            LOGIN_FAILURE_WINDOW.as_secs() / 60
        ),
    )
    .with_retry_after(LOGIN_FAILURE_WINDOW.as_secs())
    .into_response()
}

/// The `429` for a login attempt inside an exhausted account's drip interval.
///
/// A separate document from [`rate_limited`] on purpose: this refusal is not "you
/// are out for the whole window", it is "one attempt every `drip`" (Gitea #123), so
/// `Retry-After` carries the interval instead of the window.
///
/// Both the message and the header are built from the **active** interval
/// ([`crate::auth::AuthState::login_lockout_drip`]), not the compile-time
/// [`crate::auth::LOGIN_LOCKOUT_DRIP`]: a process that configured a different interval must
/// advertise the one it actually enforces (Gitea #168). It is keyed on the
/// normalized address string, so an address that does not exist gets the
/// byte-identical document and the pacing never becomes an existence oracle.
fn account_drip_limited(drip: Duration) -> Response {
    // `Retry-After` is delay-seconds, rounded **up** (1500 ms -> 2 s), never 0.
    let seconds = u64::try_from(drip.as_millis().div_ceil(1000))
        .unwrap_or(u64::MAX)
        .max(1);
    Problem::new(
        StatusCode::TOO_MANY_REQUESTS,
        ProblemType::RateLimited,
        format!(
            "this mailbox has spent its login failure budget: attempts are paced to one every \
             {seconds} seconds until the {} minute window clears or a successful login resets it",
            LOGIN_FAILURE_WINDOW.as_secs() / 60
        ),
    )
    .with_retry_after(seconds)
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{AuthState, LOGIN_LOCKOUT_DRIP};

    /// `Retry-After` as the delay-seconds integer it advertises.
    fn retry_after_secs(response: &Response) -> u64 {
        response
            .headers()
            .get(header::RETRY_AFTER)
            .expect("a 429 from the login budgets carries Retry-After")
            .to_str()
            .expect("Retry-After is ASCII")
            .parse()
            .expect("Retry-After is delay-seconds")
    }

    /// Gitea #168: the drip refusal advertises the interval the process enforces,
    /// not the compile-time 30 s, and it is never the address ceiling's window.
    #[test]
    fn the_drip_refusal_advertises_the_active_interval() {
        let state = AuthState::new(Duration::from_secs(1));

        // Production default: 30 s, distinct from the 15-minute address window.
        assert_eq!(state.login_lockout_drip(), LOGIN_LOCKOUT_DRIP);
        assert_eq!(LOGIN_LOCKOUT_DRIP, Duration::from_secs(30));
        let production = account_drip_limited(state.login_lockout_drip());
        assert_eq!(retry_after_secs(&production), 30);

        // The address ceiling keeps the window, and the two documents differ.
        let address = rate_limited();
        assert_eq!(
            retry_after_secs(&address),
            LOGIN_FAILURE_WINDOW.as_secs(),
            "the address ceiling advertises the 15-minute window"
        );
        assert_ne!(
            retry_after_secs(&production),
            retry_after_secs(&address),
            "a spent account drip must not advertise the whole window"
        );

        // A configured interval is what the response advertises, and a fractional
        // one rounds **up**: 1500 ms cannot be advertised as 1 s.
        state.set_login_lockout_drip_interval(Duration::from_millis(1500));
        let configured = account_drip_limited(state.login_lockout_drip());
        assert_eq!(retry_after_secs(&configured), 2);
        assert_ne!(retry_after_secs(&configured), retry_after_secs(&production));
    }

    #[test]
    fn the_session_response_carries_the_cookie_and_the_body() {
        let session = IssuedSession {
            session_id: "sess_0000000000000001".to_string(),
            token: "sess_0000000000000001.abc".to_string(),
            expires_at: "2026-11-06T00:00:00Z".to_string(),
            org_name: Some("Acme".to_string()),
        };
        let body = SessionIssued {
            session_id: session.session_id.clone(),
            expires_at: session.expires_at.clone(),
            org_name: session.org_name.clone(),
        };
        let json = serde_json::to_string(&body).expect("serialize");
        assert!(json.contains("sess_0000000000000001"), "{json}");
        assert!(json.contains("2026-11-06T00:00:00Z"), "{json}");
        assert!(json.contains(r#""org_name":"Acme""#), "{json}");
        assert!(session.set_cookie().contains("HttpOnly"));
    }

    #[test]
    fn a_session_without_an_organization_serializes_an_explicit_null() {
        // Explicit null, not an absent key: the webmail has to tell "no
        // organization" from "the server did not say".
        let body = SessionIssued {
            session_id: "sess_0000000000000002".to_string(),
            expires_at: "2026-11-06T00:00:00Z".to_string(),
            org_name: None,
        };
        let json = serde_json::to_string(&body).expect("serialize");
        assert!(json.contains(r#""org_name":null"#), "{json}");
    }
}
