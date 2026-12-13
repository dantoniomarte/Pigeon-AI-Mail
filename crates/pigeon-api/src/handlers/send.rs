//! Send, list, inspect and cancel outbound email.
//!
//! `POST /v1/emails` is the endpoint the whole contract is built around, and its
//! order of operations is the interesting part:
//!
//! 1. **Quota** — checked before any work, so an over-quota account cannot make
//!    the server seal and store a message it will refuse. That check is a
//!    fast-fail; the authoritative decision is the atomic reservation that writes
//!    the lifecycle row (`ApiDb::insert_email_within_quota`), so a concurrent burst
//!    cannot overspend the daily quota by N−1.
//! 2. **Template render** — `template_id` + `variables` produce the body before
//!    validation, because validation is what decides whether a body exists.
//! 3. **Validation** — every field problem collected at once (`422` + `errors[]`).
//! 4. **Idempotency** — a repeated key returns `409 idempotent-replay` carrying
//!    the *original* id, never a second email.
//! 5. **Reserve → seal → insert** — the id is reserved first so the body can be
//!    sealed with `account:{account}:message:{id}` as AAD, then written with that
//!    same id (the `store` crate guarantees the two cannot diverge).
//! 6. **Queue** — `run_after` is now, or `scheduled_at` when it is in the future.
//!    A **sandbox** send stops before this step: it is accepted, stored and
//!    readable, but it is never enqueued, so the worker can never claim it and
//!    nothing is delivered (`docs/API.md` "Sandbox", Gitea #5).
//!
//! Steps 5 and 6 are three writes on two connections (`messages` and the queue on
//! `store`'s, `api_messages` on `db`'s), so they cannot share a transaction. A
//! failure between them is **compensated** before the `5xx` is answered: the
//! attachments, the lifecycle row and the message row are removed, so no send is
//! left `queued` without a queue row and the client's retry with the same
//! idempotency key is accepted instead of refused with `409`.
//!
//! Step 5 also decides the **payload protection** (layer 3, `docs/e2ee-model.md`):
//!
//! * every recipient's key was discovered (and one of them is external) → the MIME
//!   body is OpenPGP-sealed to those keys plus the sender's own, `e2e = sealed`;
//! * a recipient has no discoverable key, or every recipient is a local account of
//!   this instance → `tls_only` for the whole message (v1 is all-or-nothing: there
//!   is no per-recipient copy, so a mixed list cannot claim `sealed`);
//! * a recipient domain is on the operator's explicit override list →
//!   `plaintext_override`, logged, never a default.
//!
//! Sealing **never blocks delivery**: a discovery or seal failure downgrades the
//! message to `tls_only` and the send proceeds.
//!
//! The sealed body *is* the generated MIME: the worker transmits exactly those
//! bytes, and `?raw=true` hands the same bytes back to a sandbox caller.

use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use pigeon_core::{Direction, EmailAddress};
use store::{NewMessage, Storage};

use crate::auth::ApiKeyContext;
use crate::db::{EmailRow, NewEmail, SendReservation, DEFAULT_ATTACHMENT_CONTENT_TYPE};
use crate::handlers::suppressions::suppressed_recipients;
use crate::handlers::{
    blocking, bool_param, enum_param, int_param, opt_param, Params, ProblemJson,
};
use crate::models::{
    is_valid_tag, AttachmentPart, BatchRequest, BatchResult, BatchResults, DeferredView, E2e,
    EmailPage, EmailResponse, EmailStatus, EmailView, PageMeta, SendAccepted, SendRequest,
    TemplateRender, MAX_BATCH_ITEMS,
};
use crate::problem::{
    from_not_allowed, internal, not_found, validation, FieldError, Problem, ProblemType, Quota,
};
use crate::state::AppState;
use crate::{aad, ids, mime, pgp, templates, time, wkd};

/// Every lifecycle status, for `?status=` validation.
const STATUSES: [&str; 8] = [
    "queued",
    "scheduled",
    "sending",
    "sent",
    "deferred",
    "bounced",
    "failed",
    "cancelled",
];

/// `POST /v1/emails` — queue one email, `202 Accepted`.
pub async fn send_email(
    State(state): State<AppState>,
    Extension(context): Extension<ApiKeyContext>,
    headers: HeaderMap,
    ProblemJson(request): ProblemJson<SendRequest>,
) -> Response {
    let header_key = headers
        .get("idempotency-key")
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    let result = blocking(move || accept(&state, &context, &request, header_key.as_deref())).await;
    match result {
        Ok(accepted) => (StatusCode::ACCEPTED, Json(accepted)).into_response(),
        Err(problem) => problem.into_response(),
    }
}

/// `POST /v1/emails/batch` — up to 100 emails, one result per item.
pub async fn send_batch(
    State(state): State<AppState>,
    Extension(context): Extension<ApiKeyContext>,
    ProblemJson(request): ProblemJson<BatchRequest>,
) -> Response {
    let result = blocking(move || {
        if request.items.is_empty() {
            return Err(validation(vec![FieldError::with_code(
                "items",
                "required",
                "items must hold at least one send request",
            )]));
        }
        if request.items.len() > MAX_BATCH_ITEMS {
            return Err(validation(vec![FieldError::with_code(
                "items",
                "too-many",
                format!(
                    "{} items supplied, above the {MAX_BATCH_ITEMS} limit",
                    request.items.len()
                ),
            )]));
        }
        let mut results = Vec::with_capacity(request.items.len());
        for (index, item) in request.items.iter().enumerate() {
            // Decode each item on its own: a malformed item is that item's
            // problem, never the batch's.
            let outcome = serde_json::from_value::<SendRequest>(item.clone())
                .map_err(|error| crate::handlers::deserialization_problem(&error))
                .and_then(|request| accept(&state, &context, &request, None));
            match outcome {
                Ok(accepted) => results.push(BatchResult {
                    index,
                    id: Some(accepted.id),
                    status: Some(accepted.status),
                    error: None,
                }),
                Err(problem) => results.push(BatchResult {
                    index,
                    id: None,
                    status: None,
                    // The problem is embedded per item, so one rejected email
                    // never hides the ids of the accepted ones.
                    error: serde_json::to_value(&problem).ok(),
                }),
            }
        }
        Ok(BatchResults { results })
    })
    .await;
    match result {
        Ok(results) => (StatusCode::ACCEPTED, Json(results)).into_response(),
        Err(problem) => problem.into_response(),
    }
}

/// `GET /v1/emails` — page of lifecycle views, newest first.
pub async fn list_emails(
    State(state): State<AppState>,
    Extension(context): Extension<ApiKeyContext>,
    Query(params): Query<Params>,
) -> Response {
    let result = blocking(move || {
        let limit = int_param(&params, "limit", 50, 1, 100)?;
        let offset = int_param(&params, "offset", 0, 0, i64::MAX)?;
        let status = enum_param(&params, "status", &STATUSES)?;
        let tag = opt_param(&params, "tag").map(str::to_string);
        if let Some(tag) = &tag {
            if !is_valid_tag(tag) {
                return Err(validation(vec![FieldError::with_code(
                    "tag",
                    "invalid",
                    "tag must match [a-z0-9-]{1,40}",
                )]));
            }
        }
        let (rows, total) = state
            .db
            .email_page(
                context.account_id,
                limit,
                offset,
                status.as_deref(),
                tag.as_deref(),
            )
            .map_err(Problem::from)?;
        let page = PageMeta::new(total, offset, rows.len() as i64);
        Ok(EmailPage {
            items: rows.iter().map(to_view).collect(),
            page,
        })
    })
    .await;
    match result {
        Ok(page) => Json(page).into_response(),
        Err(problem) => problem.into_response(),
    }
}

/// `GET /v1/emails/{id}` — lifecycle view, or the raw MIME for sandbox sends.
pub async fn get_email(
    State(state): State<AppState>,
    Extension(context): Extension<ApiKeyContext>,
    Path(id): Path<String>,
    Query(params): Query<Params>,
) -> Response {
    let result = blocking(move || {
        if !ids::is_well_formed(&id, ids::EML) {
            return Err(not_found(format!("{id:?} is not an eml_ id")));
        }
        let raw = bool_param(&params, "raw", false)?;
        let Some(row) = state
            .db
            .email_by_public_id(context.account_id, &id)
            .map_err(Problem::from)?
        else {
            return Err(not_found(format!("email {id} not found")));
        };
        if !raw {
            return Ok(EmailResponse::View(Box::new(to_view(&row))));
        }
        // Raw MIME exposes the exact bytes that would be delivered, which is a
        // sandbox-only introspection tool; a real message would leak its body
        // past the seal.
        if !row.sandbox {
            return Err(crate::problem::forbidden(
                "raw=true is only available for messages created by a sandbox key",
            ));
        }
        let mime = open_body(&state, context.account_id, &id)?;
        Ok(EmailResponse::Raw(Box::new(
            crate::models::SandboxMessage {
                id: row.public_id,
                mime,
            },
        )))
    })
    .await;
    match result {
        Ok(body) => Json(body).into_response(),
        Err(problem) => problem.into_response(),
    }
}

/// `DELETE /v1/emails/{id}` — cancel while still queued or scheduled.
pub async fn cancel_email(
    State(state): State<AppState>,
    Extension(context): Extension<ApiKeyContext>,
    Path(id): Path<String>,
) -> Response {
    let result = blocking(move || {
        if !ids::is_well_formed(&id, ids::EML) {
            return Err(not_found(format!("{id:?} is not an eml_ id")));
        }
        let Some(row) = state
            .db
            .email_by_public_id(context.account_id, &id)
            .map_err(Problem::from)?
        else {
            return Err(not_found(format!("email {id} not found")));
        };
        let status = EmailStatus::parse(&row.status).unwrap_or_default();
        if !status.is_cancellable() {
            return Err(Problem::new(
                StatusCode::CONFLICT,
                ProblemType::NotCancellable,
                format!(
                    "email {id} is `{}`; only queued or scheduled emails can be cancelled",
                    status.as_str()
                ),
            ));
        }
        state
            .db
            .cancel_email(context.account_id, &id)
            .map_err(Problem::from)?;
        if let Err(error) =
            state
                .store
                .record_event(row.message_id, "cancelled", "cancelled through the API")
        {
            tracing::warn!(%error, message_id = row.message_id, "could not record cancel event");
        }
        if let Err(error) =
            state
                .store
                .audit(&format!("key:{}", context.public_id), "email.cancel", &id)
        {
            tracing::warn!(%error, %id, "could not write audit row");
        }
        Ok(())
    })
    .await;
    match result {
        Ok(()) => StatusCode::ACCEPTED.into_response(),
        Err(problem) => problem.into_response(),
    }
}

/// The tail every suppression refusal shares: the outcome and the way out.
const SUPPRESSION_REFUSAL: &str =
    "the request was refused and nothing was queued. Remove a suppression with \
     DELETE /v1/suppressions/{address} before sending";

/// `422` refusing a send that names suppressed recipients.
///
/// The visible half keeps the shape it always had: one field error per address
/// (`errors[].code == "suppressed"`) plus the addresses in the detail, so a client
/// that only logs the problem still sees which mailbox stopped the request.
///
/// A suppressed **bcc** refuses the request exactly like the others but is never
/// named: `docs/API.md` promises that bcc never appears in *any* response, and this
/// problem body is one — it reaches logs, tickets and error trackers, not only the
/// caller who typed the address. The refusal is still machine-detectable: a single
/// address-free `bcc` field error carries `code: suppressed`, and the detail counts
/// the hidden matches instead of listing them.
fn suppressed_recipient_problem(named: &[String], hidden: usize) -> Problem {
    let mut errors: Vec<FieldError> = named
        .iter()
        .map(|address| {
            FieldError::with_code(
                "recipients",
                "suppressed",
                format!("{address} is on the account's suppression list"),
            )
        })
        .collect();
    if hidden > 0 {
        errors.push(FieldError::with_code(
            "bcc",
            "suppressed",
            format!(
                "{hidden} bcc recipient(s) are on the account's suppression list; the address \
                 is withheld because bcc never appears in a response"
            ),
        ));
    }
    let detail = if named.is_empty() {
        // Only blind copies matched: the refusal still has to say enough for the
        // caller to act on it without the addresses.
        format!(
            "suppressed recipient(s): {hidden} bcc recipient(s), withheld because bcc never \
             appears in a response; {SUPPRESSION_REFUSAL}"
        )
    } else if hidden == 0 {
        format!(
            "suppressed recipient(s): {}; {SUPPRESSION_REFUSAL}",
            named.join(", ")
        )
    } else {
        format!(
            "suppressed recipient(s): {} (plus {hidden} bcc recipient(s), withheld: bcc never \
             appears in a response); {SUPPRESSION_REFUSAL}",
            named.join(", ")
        )
    };
    Problem::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        ProblemType::Validation,
        detail,
    )
    .with_errors(errors)
}

/// Refuse a `from` the caller may not use.
///
/// Allowed:
///
/// * the account's own address;
/// * any sender alias assigned to it (several aliases per account are normal);
/// * **any free local part on a domain whose catch-all the account holds an
///   assignment on** — the admin handed that account every unclaimed address
///   on the domain, so it may also speak with one. "Free" is the hard limit:
///   an address that already belongs to an account, or is claimed as a sender
///   alias (by anyone), is never covered by the grant, so a catch-all holder
///   cannot impersonate a real mailbox or steal a team's shared address.
///   Pausing one's own copy only suspends delivery, not the grant itself.
///
/// Everything else is `403 from-not-allowed` — a distinct type, because "issue
/// another key" (a scope problem) and "ask an admin for that alias" are
/// different fixes.
///
/// Comparison is on the normalized form (`local` folded, domain lowercase) so
/// `Sales@Example.com` cannot dodge the check by case.
pub(crate) fn ensure_from_allowed(
    state: &AppState,
    account_id: i64,
    from: &EmailAddress,
) -> Result<(), Problem> {
    let normalized = from.normalized();
    let (_, own) = state.store.get_account(account_id).map_err(Problem::from)?;
    if own.normalized() == normalized {
        return Ok(());
    }
    let aliases = state
        .store
        .aliases_for_account(account_id)
        .map_err(Problem::from)?;
    if aliases.iter().any(|alias| alias.address == normalized) {
        return Ok(());
    }
    // Catch-all wildcard: only for free addresses on a domain this account
    // holds a catch-all assignment on. A taken address (any account, any
    // alias) is reserved no matter who holds the catch-all.
    if !state.store.is_address_taken(&normalized)?
        && state
            .store
            .catchall_send_domains(account_id)?
            .iter()
            .any(|domain| domain == from.domain())
    {
        return Ok(());
    }
    Err(from_not_allowed(format!(
        "{normalized} is neither {nor_own} nor an alias assigned to this account: ask an \
         administrator to assign it, or send as your own address",
        nor_own = own.normalized()
    )))
}

/// Validate, seal, store and queue one email. Shared by the single send, the
/// batch endpoint and template test-sends.
/// Run the send pipeline for a non-HTTP caller (the MCP server): the same
/// quota, validation, identity, sealing and queueing path the HTTP handler
/// uses, with no idempotency header.
pub fn send_email_pipeline(
    state: &AppState,
    context: &ApiKeyContext,
    request: &SendRequest,
) -> Result<SendAccepted, Problem> {
    accept(state, context, request, None)
}

pub(crate) fn accept(
    state: &AppState,
    context: &ApiKeyContext,
    request: &SendRequest,
    header_key: Option<&str>,
) -> Result<SendAccepted, Problem> {
    let now = time::now_unix();
    let mut request = request.clone();
    if request.idempotency_key.is_none() {
        // `Idempotency-Key` is the header form of the same deduplication key.
        request.idempotency_key = header_key.map(str::to_string);
    }

    check_quota(state, context.account_id)?;

    let template = render_template(state, context.account_id, &request)?;
    let send = request.validate(template.as_ref()).map_err(validation)?;

    // Compliance control: a recipient on the account's suppression list refuses
    // the whole request before anything is reserved, stored or queued. The list
    // is deliberately not a filter — silently stripping the address would tell
    // the caller the mail went out when it never did (`docs/API.md`
    // "Suppressions"). The delivery worker re-checks, so this is the early gate,
    // not the only one.
    let recipients: Vec<EmailAddress> = send
        .to
        .iter()
        .chain(send.cc.iter())
        .chain(send.bcc.iter())
        .cloned()
        .collect();
    let suppressed =
        suppressed_recipients(&state.db, context.account_id, &recipients).map_err(Problem::from)?;
    if !suppressed.is_empty() {
        // A match on a blind copy refuses the request, but its address stays out of
        // the refusal: bcc never appears in a response (`docs/API.md`). The split is
        // on the normalized form the lookup itself matches on.
        let visible: std::collections::BTreeSet<String> = send
            .to
            .iter()
            .chain(send.cc.iter())
            .map(EmailAddress::normalized)
            .collect();
        let (named, hidden): (Vec<String>, Vec<String>) = suppressed
            .into_iter()
            .partition(|address| visible.contains(address));
        return Err(suppressed_recipient_problem(&named, hidden.len()));
    }

    // Identity before work: a caller may only send as its own account or as an
    // alias an administrator assigned to it. The check runs before the id
    // reservation so a refused send burns nothing.
    ensure_from_allowed(state, context.account_id, &send.from.address)?;

    if let Some(key) = send.idempotency_key.as_deref() {
        if let Some(existing) = state
            .db
            .email_id_by_idempotency(context.account_id, key)
            .map_err(Problem::from)?
        {
            return Err(Problem::new(
                StatusCode::CONFLICT,
                ProblemType::IdempotentReplay,
                format!(
                    "idempotency_key {key:?} was already used; the original email is still tracked"
                ),
            )
            .with_id(existing));
        }
    }

    let message_id = state.store.reserve_message_id().map_err(Problem::from)?;
    let public_id = ids::gen(ids::EML);
    let message_aad = aad::message(context.account_id, message_id);
    let content_key = pigeon_crypto::generate_content_key();
    let wrapped_key = state
        .master_key
        .wrap_content_key(&content_key, message_aad.as_bytes())
        .map_err(internal)?;

    // The envelope carries bcc; the MIME never does.
    let mut to_addrs: Vec<EmailAddress> = send.to.clone();
    to_addrs.extend(send.cc.iter().cloned());
    to_addrs.extend(send.bcc.iter().cloned());

    // Layer 3: decide *before* rendering, because the answer decides which bytes
    // are stored. This is also where the sender's key is created if it has none.
    let protection = decide_protection(state, context.account_id, &to_addrs);
    let body = protected_body(
        state,
        context.account_id,
        &send,
        &public_id,
        now,
        &protection,
    );
    let (body, e2e) = body;
    let sealed_body = pigeon_crypto::seal_content(&content_key, &body, message_aad.as_bytes())
        .map_err(internal)?;

    let stored_id = state
        .store
        .insert_message(
            NewMessage {
                account_id: context.account_id,
                direction: Direction::Out,
                from_addr: send.from.address.clone(),
                to_addrs,
                subject: send.subject.clone(),
                sealed_body,
                idempotency_key: send.idempotency_key.clone(),
                // Mail this deployment *sends* is never a delivery for somebody
                // else's address: the marker belongs to inbound copies.
                delivered_for: None,
            },
            message_id,
        )
        .map_err(Problem::from)?;
    if stored_id != message_id {
        // Another request won the idempotency race between the pre-check and
        // this insert: report the same replay a sequential retry would get.
        let existing = state
            .db
            .public_id_for_message(stored_id)
            .map_err(Problem::from)?
            .unwrap_or_else(|| ids::derived(ids::EML, stored_id));
        return Err(Problem::new(
            StatusCode::CONFLICT,
            ProblemType::IdempotentReplay,
            "this idempotency_key was claimed by a concurrent request",
        )
        .with_id(existing));
    }

    let status = send.initial_status(now);
    // Everything below writes rows that belong to **one** accepted send. `store`
    // and `db` are separate connections to the same file, so those writes cannot
    // share a transaction; a failure here is compensated instead, because a
    // lifecycle row without a queue row is a message that stays `queued` forever
    // and whose idempotency key then refuses every retry with `409` (issue #10).
    let written = (|| -> Result<(), Problem> {
        // The authoritative quota decision: count + insert in one `IMMEDIATE`
        // transaction, so a concurrent burst cannot overspend the quota by N−1
        // (issue #18). The pre-check above stays as the early fast-fail.
        let lifecycle = NewEmail {
            account_id: context.account_id,
            message_id,
            public_id: public_id.clone(),
            status: status.as_str().to_string(),
            to_addrs: send.to.iter().map(ToString::to_string).collect(),
            cc_addrs: send.cc.iter().map(ToString::to_string).collect(),
            // Outbound rows already carry the header To/Cc in `to_addrs`/`cc_addrs`.
            header_to_addrs: None,
            header_cc_addrs: None,
            tags: send.tags.clone(),
            sandbox: context.sandbox,
            e2e: e2e.as_str().to_string(),
            wrapped_key,
        };
        match state
            .db
            .insert_email_within_quota(&lifecycle, state.config.daily_send_quota)
            .map_err(Problem::from)?
        {
            SendReservation::Reserved => {}
            SendReservation::QuotaExceeded { used } => {
                return Err(quota_exceeded(state.config.daily_send_quota, used))
            }
        }

        for (ordinal, attachment) in send.attachments.iter().enumerate() {
            let sealed = seal_attachment(
                &content_key,
                context.account_id,
                message_id,
                ordinal,
                attachment,
            )?;
            // The sealed blob holds bytes, not headers, so the part's media type
            // is recorded with the row (Gitea #150 S5). Outbound parts are all
            // rendered as `application/octet-stream` by `mime::attachment_part`,
            // and the row says exactly that instead of leaving a reader to guess.
            state
                .db
                .insert_attachment(
                    message_id,
                    ordinal as i64,
                    &attachment.filename,
                    attachment.bytes.len() as i64,
                    DEFAULT_ATTACHMENT_CONTENT_TYPE,
                    &sealed,
                )
                .map_err(Problem::from)?;
        }

        // Every part this message has is written above, so its attachment scan is
        // complete: record that, or a reader cannot tell "nothing to extract"
        // from "the lazy extraction has not run yet" (Gitea #150).
        state
            .db
            .mark_attachments_extracted(message_id)
            .map_err(Problem::from)?;

        // The sandbox boundary (`docs/API.md` "Sandbox"): a sandbox key accepts,
        // stores and renders, but **never delivers**. The queue row is the only
        // thing that can turn an accepted send into a delivered one, so it is the
        // one write a sandbox send skips — the lifecycle row keeps the `queued`
        // status it was written with, which is the documented sandbox steady state
        // (nothing ever claims it, so it never advances). Skipping it here covers
        // every caller: the single send, the batch, template test-sends, draft
        // sends and the MCP `send_email`/`draft_send` tools all run through this
        // function.
        if !context.sandbox {
            state
                .store
                .queue_enqueue(message_id, send.run_after(now))
                .map_err(Problem::from)?;
        }
        Ok(())
    })();
    if let Err(problem) = written {
        compensate_failed_send(state, context.account_id, message_id, &public_id);
        return Err(problem);
    }

    if let Err(error) = state.store.record_event(
        message_id,
        status.as_str(),
        if status == EmailStatus::Scheduled {
            "scheduled through the API"
        } else {
            "queued through the API"
        },
    ) {
        tracing::warn!(%error, message_id, "could not record queue event");
    }
    if let Err(error) = state.store.audit(
        &format!("key:{}", context.public_id),
        "email.send",
        &public_id,
    ) {
        tracing::warn!(%error, %public_id, "could not write audit row");
    }

    Ok(SendAccepted {
        id: public_id,
        status,
        e2e: e2e.as_str().to_string(),
    })
}

/// How one message will be protected on the wire, decided before it is stored.
enum PayloadProtection {
    /// Seal to every recipient certificate, plus the sender's own.
    Sealed(Vec<sequoia_openpgp::Cert>),
    /// Transport TLS only: no seal.
    TlsOnly,
    /// An operator explicitly exempted a recipient domain (named for the log line
    /// and the audit trail).
    PlaintextOverride,
}

impl PayloadProtection {
    fn e2e(&self) -> E2e {
        match self {
            PayloadProtection::Sealed(_) => E2e::Sealed,
            PayloadProtection::TlsOnly => E2e::TlsOnly,
            PayloadProtection::PlaintextOverride => E2e::PlaintextOverride,
        }
    }
}

/// Decide the payload protection for `recipients`.
///
/// Order matters: the explicit override wins over everything (an operator asked for
/// it, and it is logged), then discovery decides between `sealed` and `tls_only`.
fn decide_protection(
    state: &AppState,
    account_id: i64,
    recipients: &[EmailAddress],
) -> PayloadProtection {
    if let Some(domain) = recipients
        .iter()
        .map(EmailAddress::domain)
        .find(|domain| state.config.is_plaintext_override(domain))
    {
        tracing::warn!(
            account_id,
            domain,
            "recipient domain is exempted from end-to-end sealing: sending plaintext_override"
        );
        return PayloadProtection::PlaintextOverride;
    }

    let discovery = wkd::discover_for(state, recipients);
    for mismatch in &discovery.mismatches {
        // A changed key is never adopted silently; the pin stays and the operator
        // gets a line they can act on.
        tracing::warn!(account_id, %mismatch, "pinned recipient key no longer matches");
    }
    if !discovery.every_recipient_is_sealable() {
        if !discovery.local.is_empty() {
            tracing::debug!(
                account_id,
                local = discovery.local.len(),
                "local recipients: delivery stays inside this instance, so it is tls_only"
            );
        }
        return PayloadProtection::TlsOnly;
    }
    PayloadProtection::Sealed(discovery.certificates())
}

/// Render the message body for `protection`, returning it with the value the API
/// must report.
///
/// A seal that fails — a broken key, an unexpected crypto error — downgrades to
/// `tls_only` instead of failing the send: `docs/e2ee-model.md` makes
/// "encryption never blocks delivery" an invariant, and reporting the downgrade
/// honestly is what keeps the `e2e` field trustworthy.
fn protected_body(
    state: &AppState,
    account_id: i64,
    send: &crate::models::ValidatedSend,
    public_id: &str,
    now: i64,
    protection: &PayloadProtection,
) -> (Vec<u8>, E2e) {
    let PayloadProtection::Sealed(certificates) = protection else {
        return (mime::build(send, public_id, now), protection.e2e());
    };

    let own_key = match state.store.get_account(account_id) {
        Ok((id, address)) => pgp::ensure_account_key(&state.store, &state.master_key, id, &address),
        Err(error) => {
            tracing::warn!(account_id, %error, "cannot load the sending account");
            return (mime::build(send, public_id, now), E2e::TlsOnly);
        }
    };
    let own_key = match own_key {
        Ok(key) => key,
        Err(error) => {
            tracing::warn!(account_id, %error, "cannot load the sender's own key");
            return (mime::build(send, public_id, now), E2e::TlsOnly);
        }
    };
    let own_certificate = match own_key.certificate() {
        Ok(cert) => cert,
        Err(error) => {
            tracing::warn!(account_id, %error, "the sender's stored key is unusable");
            return (mime::build(send, public_id, now), E2e::TlsOnly);
        }
    };

    // RFC 3156: the encrypted entity is the body part, headers included.
    let plaintext = mime::body_part_bytes(send);
    match pgp::seal_to_all(certificates, &own_certificate, &plaintext) {
        Ok(armored) => {
            tracing::info!(
                account_id,
                recipients = certificates.len(),
                "message body sealed end to end"
            );
            (
                mime::build_encrypted(send, public_id, now, &armored),
                E2e::Sealed,
            )
        }
        Err(error) => {
            tracing::warn!(
                account_id,
                %error,
                "sealing failed; delivering tls_only instead of dropping the message"
            );
            (mime::build(send, public_id, now), E2e::TlsOnly)
        }
    }
}

/// Seal one attachment under the message content key.
pub(crate) fn seal_attachment(
    content_key: &[u8; 32],
    account_id: i64,
    message_id: i64,
    ordinal: usize,
    attachment: &AttachmentPart,
) -> Result<Vec<u8>, Problem> {
    let attachment_aad = aad::attachment(account_id, message_id, ordinal, &attachment.filename);
    pigeon_crypto::seal_content(content_key, &attachment.bytes, attachment_aad.as_bytes())
        .map_err(internal)
}

/// Reject a send that would exceed the account's daily quota.
///
/// The fast-fail pre-check: it runs before the id is reserved, so an over-quota
/// account never pays for sealing. It is not the decision —
/// [`crate::db::ApiDb::insert_email_within_quota`] is (issue #18).
fn check_quota(state: &AppState, account_id: i64) -> Result<(), Problem> {
    let used = state
        .db
        .daily_outbound_count(account_id)
        .map_err(Problem::from)?;
    let limit = state.config.daily_send_quota;
    if used >= limit {
        return Err(quota_exceeded(limit, used));
    }
    Ok(())
}

/// The `402` a client gets when the daily quota is spent, from either the
/// pre-check or the atomic reservation, so both paths answer identically.
fn quota_exceeded(limit: i64, used: i64) -> Problem {
    Problem::new(
        StatusCode::PAYMENT_REQUIRED,
        ProblemType::QuotaExceeded,
        format!("daily send quota of {limit} emails reached; it resets at 00:00 UTC"),
    )
    .with_quota(Quota::daily(limit, used))
}

/// Undo the writes of a send that failed after its message row was stored.
///
/// `store` and `db` are two connections to one file, so the three writes of an
/// accepted send (`messages`, `api_messages`, `queue`) cannot share a
/// transaction. Compensation is the alternative (issue #10): remove what this
/// request wrote, so the client's retry with the same idempotency key resolves to
/// nothing and starts clean instead of answering `409` about a message that will
/// never be delivered.
///
/// Best-effort and loud: every step that fails is an `error` line naming what is
/// left behind, and no step replaces the original error the client receives.
fn compensate_failed_send(state: &AppState, account_id: i64, message_id: i64, public_id: &str) {
    match state.db.delete_attachments(message_id) {
        Ok(removed) => {
            tracing::debug!(
                message_id,
                removed,
                "rolled back the attachments of a failed send"
            )
        }
        Err(error) => tracing::error!(
            %error,
            message_id,
            public_id,
            "rollback failed: the attachments of a failed send stay behind"
        ),
    }
    match state.db.delete_api_message(message_id) {
        Ok(removed) => {
            tracing::debug!(
                message_id,
                removed,
                "rolled back the lifecycle row of a failed send"
            )
        }
        Err(error) => tracing::error!(
            %error,
            message_id,
            public_id,
            "rollback failed: the lifecycle row of a failed send stays behind and will \
             answer 409 idempotent-replay for its key"
        ),
    }
    match state.store.delete_message(message_id) {
        Ok(()) => tracing::info!(
            message_id,
            public_id,
            account_id,
            "rolled back a failed send: no lifecycle row, no message, no queue row"
        ),
        // The failure hit before the message row existed: nothing to undo, and
        // nothing to report as a rollback failure.
        Err(store::StoreError::NotFound) => {
            tracing::debug!(message_id, "no message row to roll back")
        }
        Err(error) => tracing::error!(
            %error,
            message_id,
            public_id,
            "rollback failed: the message row of a failed send stays behind"
        ),
    }
}

/// Load and render the template named by `template_id`.
fn render_template(
    state: &AppState,
    account_id: i64,
    request: &SendRequest,
) -> Result<Option<TemplateRender>, Problem> {
    let Some(template_id) = request.template_id.as_deref() else {
        return Ok(None);
    };
    let Some(row) = state
        .db
        .template_by_public_id(account_id, template_id)
        .map_err(Problem::from)?
    else {
        return Err(validation(vec![FieldError::with_code(
            "template_id",
            "not-found",
            format!("unknown template {template_id:?}"),
        )]));
    };
    let variables = &request.variables;
    Ok(Some(TemplateRender {
        subject: templates::render(&row.subject, variables),
        html: (!row.html.is_empty()).then(|| templates::render(&row.html, variables)),
        text: (!row.text.is_empty()).then(|| templates::render(&row.text, variables)),
    }))
}

/// Open the sealed body of one email and return it as text.
fn open_body(state: &AppState, account_id: i64, public_id: &str) -> Result<String, Problem> {
    let Some(stored) = state
        .db
        .message_by_public_id(account_id, public_id)
        .map_err(Problem::from)?
    else {
        return Err(not_found(format!("email {public_id} not found")));
    };
    let Some(wrapped) = stored.wrapped_key else {
        return Err(internal("message has no wrapped content key"));
    };
    let message_aad = aad::message(account_id, stored.message_id);
    let content_key = state
        .master_key
        .unwrap_content_key(&wrapped, message_aad.as_bytes())
        .map_err(internal)?;
    let plaintext =
        pigeon_crypto::open_content(&content_key, &stored.sealed_body, message_aad.as_bytes())
            .map_err(internal)?;
    String::from_utf8(plaintext).map_err(|_| internal("stored body is not UTF-8 MIME text"))
}

/// Project a stored row onto the contract's `EmailView`.
fn to_view(row: &EmailRow) -> EmailView {
    let status = EmailStatus::parse(&row.status).unwrap_or_default();
    EmailView {
        id: row.public_id.clone(),
        status,
        created_at: row.created_at.clone(),
        last_event: row.last_event.clone(),
        from: Some(row.from_addr.clone()),
        to: Some(row.to_addrs.clone()),
        cc: (!row.cc_addrs.is_empty()).then(|| row.cc_addrs.clone()),
        subject: Some(row.subject.clone()),
        tags: (!row.tags.is_empty()).then(|| row.tags.clone()),
        sandbox: Some(row.sandbox),
        e2e: Some(row.e2e.clone()),
        mx: None,
        deferred: (status == EmailStatus::Deferred).then(|| DeferredView {
            next_attempt_at: time::iso_from_unix(row.queue_run_after.unwrap_or_default()),
            attempts: row.queue_attempts,
        }),
        bounced: None,
        failed: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn send_request(json: serde_json::Value) -> SendRequest {
        serde_json::from_value(json).expect("request")
    }

    #[test]
    fn view_omits_empty_optionals_and_maps_status() {
        let row = EmailRow {
            message_id: 1,
            public_id: "eml_0000000000000001".to_string(),
            status: "sent".to_string(),
            from_addr: "dana@pigeonmail.dev".to_string(),
            to_addrs: vec!["carol@example.org".to_string()],
            cc_addrs: Vec::new(),
            subject: "hi".to_string(),
            tags: Vec::new(),
            sandbox: false,
            e2e: "tls_only".to_string(),
            wrapped_key: None,
            created_at: "2026-11-06T00:00:00Z".to_string(),
            queue_status: Some("done".to_string()),
            queue_attempts: 1,
            queue_run_after: Some(1_793_923_200),
            last_event: Some("2026-11-06T00:00:01Z".to_string()),
        };
        let view = to_view(&row);
        assert_eq!(view.status, EmailStatus::Sent);
        assert_eq!(view.id, row.public_id);
        assert!(view.cc.is_none(), "empty cc is omitted, not null");
        assert!(view.tags.is_none());
        assert!(view.deferred.is_none());
        assert_eq!(view.last_event.as_deref(), Some("2026-11-06T00:00:01Z"));
    }

    #[test]
    fn deferred_view_is_only_emitted_for_deferred_emails() {
        let mut row = EmailRow {
            message_id: 1,
            public_id: "eml_0000000000000001".to_string(),
            status: "deferred".to_string(),
            from_addr: "dana@pigeonmail.dev".to_string(),
            to_addrs: Vec::new(),
            cc_addrs: Vec::new(),
            subject: String::new(),
            tags: Vec::new(),
            sandbox: false,
            e2e: "tls_only".to_string(),
            wrapped_key: None,
            created_at: "2026-11-06T00:00:00Z".to_string(),
            queue_status: Some("ready".to_string()),
            queue_attempts: 3,
            queue_run_after: Some(1_793_923_200),
            last_event: None,
        };
        let view = to_view(&row);
        let deferred = view.deferred.expect("deferred details");
        assert_eq!(deferred.attempts, 3);
        assert_eq!(deferred.next_attempt_at, "2026-11-06T00:00:00Z");

        row.status = "sent".to_string();
        assert!(to_view(&row).deferred.is_none());
    }

    #[test]
    fn status_list_covers_every_lifecycle_value() {
        for status in [
            EmailStatus::Queued,
            EmailStatus::Scheduled,
            EmailStatus::Sending,
            EmailStatus::Sent,
            EmailStatus::Deferred,
            EmailStatus::Bounced,
            EmailStatus::Failed,
            EmailStatus::Cancelled,
        ] {
            assert!(STATUSES.contains(&status.as_str()), "{status:?} missing");
        }
    }

    #[test]
    fn validation_errors_are_reported_for_an_empty_request() {
        let request = send_request(serde_json::json!({"from": "", "to": []}));
        let errors = request.validate(None).unwrap_err();
        assert!(errors.iter().any(|error| error.field == "from"));
        assert!(errors.iter().any(|error| error.field == "to"));
    }

    #[test]
    fn batch_limit_matches_the_contract() {
        assert_eq!(MAX_BATCH_ITEMS, 100);
    }
}
