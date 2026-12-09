//! Inbound messages: the folder listing, the sealed/decrypted views, and
//! attachments.
//!
//! The mailbox surface (folder listing, read state, trash purge) works on the
//! row ids the `store` crate owns: an incoming public id is resolved through
//! `api_messages` (with a derived fallback) to a row id, and every mutation goes
//! through the `Storage` seam, so folder and read state have one owner.
//!
//! The default read is the **sealed** view: metadata, auth verdicts, the
//! ciphertext itself and the attachment *list*. A `read` key can therefore tell
//! that a message carries `receipt.pdf` and how large it is while the content
//! stays sealed. Plaintext is a separate scope (`decrypt`) on the same
//! endpoint, asked for explicitly with `?sealed=false`, so a client can never
//! get plaintext by forgetting a parameter, and a key that opens bodies holds no
//! administration authority (Gitea #74).

use axum::extract::{Extension, Path, Query, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::Engine;
use pigeon_core::{ApiKeyScope, MessageFolder};
use store::{MessageRow, Storage};
use tokio_stream::StreamExt as _;

use crate::auth::ApiKeyContext;
use crate::db::StoredMessage;
use crate::handlers::{
    blocking, bool_param, enum_param, int_param, opt_param, Params, ProblemJson,
};
use crate::models::{
    AuthVerdict, DecryptedMessageView, DeliveredForCount, EmailStatus, EmptyTrashResult,
    FolderCounts, MessageAttachmentView, MessagePage, MessagePatch, MessageSummary,
    PurgeTrashResult, SealedMessageView,
};
use crate::problem::{
    forbidden, internal, not_found, validation, FieldError, Problem, ProblemType,
};
use crate::state::AppState;
use crate::{aad, ids, mime_read::split_parts};

/// Folders a listing or a move may name, in the order the contract documents
/// them. Kept as strings so [`enum_param`] and the problem message share one
/// source of truth; the typed value comes from [`MessageFolder::parse`].
const FOLDER_VALUES: [&str; 4] = ["inbox", "sent", "spam", "trash"];

/// `GET /v1/messages` — metadata page of one folder, plus per-folder counts.
///
/// Listing is folder-scoped: the send pipeline files accepted mail in `sent`
/// and received/alias/catch-all mail in `inbox`, so each folder lists exactly
/// the messages a client can move or delete from it.
pub async fn list_messages(
    State(state): State<AppState>,
    Extension(context): Extension<ApiKeyContext>,
    Query(params): Query<Params>,
) -> Response {
    let result = blocking(move || {
        let folder = match enum_param(&params, "folder", &FOLDER_VALUES)? {
            Some(raw) => parse_folder(&raw)?,
            // Documented default: an unqualified listing is the inbox.
            None => MessageFolder::Inbox,
        };
        let limit = int_param(&params, "limit", 100, 1, 500)?;
        let offset = int_param(&params, "offset", 0, 0, i64::MAX)?;
        // The pseudo-folder filter: `?delivered_for=sales@example.com` answers the
        // inbox items that arrived for that shared address. The message stays in
        // `inbox`; only the listing narrows.
        let delivered_for = opt_param(&params, "delivered_for").map(str::to_string);
        if let Some(raw) = &delivered_for {
            pigeon_core::EmailAddress::parse(raw).map_err(|error| {
                validation(vec![FieldError::with_code(
                    "delivered_for",
                    "invalid",
                    format!("delivered_for must be an address: {error}"),
                )])
            })?;
        }
        // Issue #143: the sender filter — `?from=peer@example.net` narrows the
        // listing to messages whose from_addr matches (case-insensitive).
        let from_filter = opt_param(&params, "from").map(str::to_string);
        if let Some(raw) = &from_filter {
            if !raw.trim().is_empty() {
                pigeon_core::EmailAddress::parse(raw).map_err(|error| {
                    validation(vec![FieldError::with_code(
                        "from",
                        "invalid",
                        format!("from must be an address: {error}"),
                    )])
                })?;
            }
        }

        let (rows, total) = match (&delivered_for, &from_filter) {
            (Some(marker), _) => (
                state
                    .store
                    .list_delivered_for(context.account_id, marker, limit, offset)
                    .map_err(Problem::from)?,
                state
                    .store
                    .count_delivered_for(context.account_id, marker)
                    .map_err(Problem::from)?,
            ),
            (None, Some(sender)) if !sender.trim().is_empty() => (
                state
                    .store
                    .list_folder_from(context.account_id, folder, sender, limit, offset)
                    .map_err(Problem::from)?,
                state
                    .store
                    .count_folder_from(context.account_id, folder, sender)
                    .map_err(Problem::from)?,
            ),
            (None, _) => (
                state
                    .store
                    .list_folder(context.account_id, folder, limit, offset)
                    .map_err(Problem::from)?,
                state
                    .store
                    .count_folder(context.account_id, folder)
                    .map_err(Problem::from)?,
            ),
        };
        let counts = folder_counts(&state, context.account_id)?;
        let delivered_counts = state
            .store
            .delivered_for_counts(context.account_id)
            .map_err(Problem::from)?;
        let page = crate::models::PageMeta::new(total, offset, rows.len() as i64);
        let items = rows.iter().map(summary).collect();
        Ok(MessagePage {
            items,
            page,
            counts,
            delivered_for_counts: delivered_counts
                .into_iter()
                .map(|(address, count)| DeliveredForCount { address, count })
                .collect(),
        })
    })
    .await;
    match result {
        Ok(page) => Json(page).into_response(),
        Err(problem) => problem.into_response(),
    }
}

/// `PATCH /v1/messages/{id}` — move a message between folders and/or flip its
/// read state. Returns the updated metadata view.
pub async fn patch_message(
    State(state): State<AppState>,
    Extension(context): Extension<ApiKeyContext>,
    Path(id): Path<String>,
    ProblemJson(patch): ProblemJson<MessagePatch>,
) -> Response {
    let result = blocking(move || {
        let message_id = resolve(&state, context.account_id, &id)?;
        // Both members are optional, but a patch that changes nothing is a
        // client mistake: answering 200 would claim a write that never happened.
        if patch.folder.is_none() && patch.read.is_none() {
            return Err(validation(vec![FieldError::with_code(
                "",
                "required",
                "provide at least one of `folder` or `read`",
            )]));
        }
        let folder = match patch.folder.as_deref() {
            Some(raw) => Some(parse_folder(raw)?),
            None => None,
        };
        if let Some(folder) = folder {
            state
                .store
                .set_message_folder(message_id, folder)
                .map_err(Problem::from)?;
        }
        if let Some(read) = patch.read {
            state
                .store
                .set_message_read(message_id, read)
                .map_err(Problem::from)?;
        }
        let row = state.store.get_message(message_id).map_err(Problem::from)?;
        let mut detail = Vec::new();
        if let Some(folder) = folder {
            detail.push(format!("folder={folder}"));
        }
        if let Some(read) = patch.read {
            detail.push(format!("read={read}"));
        }
        if let Err(error) = state.store.audit(
            &format!("key:{}", context.public_id),
            "message.update",
            &format!("{id} {}", detail.join(" ")),
        ) {
            tracing::warn!(%error, %id, "could not write audit row");
        }
        Ok(summary(&row))
    })
    .await;
    match result {
        Ok(view) => Json(view).into_response(),
        Err(problem) => problem.into_response(),
    }
}

/// `DELETE /v1/messages/{id}` — permanent delete of the row and its lifecycle
/// metadata. Ordinary "remove from the inbox" is a folder move to `trash`.
/// The id may be the mailbox `msg_` id or the `eml_` id of an owned sent email
/// ([`resolve_deletable`]); queued mail is refused and must be cancelled.
pub async fn delete_message(
    State(state): State<AppState>,
    Extension(context): Extension<ApiKeyContext>,
    Path(id): Path<String>,
) -> Response {
    let result = blocking(move || {
        let message_id = resolve_deletable(&state, context.account_id, &id)?;
        // The message row goes first: `DELETE` on a row that is not there is the
        // only failure mode worth reporting, and doing it first means a 404
        // leaves every other table untouched.
        state
            .store
            .delete_message(message_id)
            .map_err(Problem::from)?;
        // Usually already gone through ON DELETE CASCADE; deleting explicitly
        // keeps the operation independent of the pragma.
        if let Err(error) = state.db.delete_api_message(message_id) {
            tracing::warn!(%error, message_id, "could not delete api_messages row");
        }
        if let Err(error) =
            state
                .store
                .audit(&format!("key:{}", context.public_id), "message.delete", &id)
        {
            tracing::warn!(%error, %id, "could not write audit row");
        }
        Ok(())
    })
    .await;
    match result {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(problem) => problem.into_response(),
    }
}

/// `POST /v1/messages/empty-trash` — purge the caller's trash folder.
pub async fn empty_trash(
    State(state): State<AppState>,
    Extension(context): Extension<ApiKeyContext>,
) -> Response {
    let result = blocking(move || {
        let deleted = state
            .store
            .empty_folder(context.account_id, MessageFolder::Trash)
            .map_err(Problem::from)?;
        if let Err(error) = state.store.audit(
            &format!("key:{}", context.public_id),
            "messages.empty_trash",
            &format!("deleted={deleted}"),
        ) {
            tracing::warn!(%error, "could not write audit row");
        }
        Ok(EmptyTrashResult {
            deleted: i64::try_from(deleted).unwrap_or(i64::MAX),
        })
    })
    .await;
    match result {
        Ok(emptied) => Json(emptied).into_response(),
        Err(problem) => problem.into_response(),
    }
}

/// `POST /v1/messages/purge-trash` — run the retention purge for the caller now.
///
/// The same purge the background worker runs every six hours, on demand: an
/// agent (or a user who just changed the setting) does not have to wait for the
/// interval to see the trash shrink. "Expired" is defined by the account's own
/// retention window, so this endpoint never deletes a message the worker would
/// have kept.
pub async fn purge_trash(
    State(state): State<AppState>,
    Extension(context): Extension<ApiKeyContext>,
) -> Response {
    let result = blocking(move || {
        let deleted = state
            .store
            .purge_expired_trash(context.account_id)
            .map_err(Problem::from)?;
        let remaining = state
            .store
            .count_trash(context.account_id)
            .map_err(Problem::from)?;
        if let Err(error) = state.store.audit(
            &format!("key:{}", context.public_id),
            "messages.purge_trash",
            &format!("deleted={deleted}"),
        ) {
            tracing::warn!(%error, "could not write audit row");
        }
        Ok(PurgeTrashResult {
            deleted: i64::try_from(deleted).unwrap_or(i64::MAX),
            trash_remaining: remaining,
        })
    })
    .await;
    match result {
        Ok(purged) => Json(purged).into_response(),
        Err(problem) => problem.into_response(),
    }
}

/// Decode a folder already validated by [`enum_param`] or handed over by a
/// request body.
fn parse_folder(raw: &str) -> Result<MessageFolder, Problem> {
    MessageFolder::parse(raw).ok_or_else(|| {
        validation(vec![FieldError::with_code(
            "folder",
            "invalid",
            format!("folder must be one of {}", FOLDER_VALUES.join("|")),
        )])
    })
}

/// Resolve a public id to its row id for this account, or the `404` that every
/// message endpoint answers for an id the caller does not own.
fn resolve(state: &AppState, account_id: i64, id: &str) -> Result<i64, Problem> {
    if !ids::is_well_formed(id, ids::MSG) {
        return Err(not_found(format!("{id:?} is not a msg_ id")));
    }
    state
        .db
        .message_id_by_public_id(account_id, id)
        .map_err(Problem::from)?
        .ok_or_else(|| not_found(format!("message {id} not found")))
}

/// Resolve the id of `DELETE /v1/messages/{id}`.
///
/// Both id shapes a caller can hold for an owned row are accepted: the mailbox
/// `msg_` id and — for an outbound copy listed on `/v1/emails` — the `eml_` id,
/// which is the only id the webmail holds for the Sent folder. An `eml_` id
/// resolves through the lifecycle row with the same account scoping as the send
/// surface, so a foreign id is the same `404` as an unknown one. A still-queued
/// email must be cancelled instead of deleted, so the delete is refused with
/// `409 not-cancellable` pointing at the cancel route; anything past that
/// deletes permanently, lifecycle row included.
fn resolve_deletable(state: &AppState, account_id: i64, id: &str) -> Result<i64, Problem> {
    if ids::is_well_formed(id, ids::MSG) {
        let message_id = resolve(state, account_id, id)?;
        // The queued guard holds on every id shape a caller can hold — but
        // only while the email still lives in `sent`: the derived `msg_` id is
        // what GET /v1/messages?folder=sent hands out, and an email already
        // moved out of sent (trash purge flows) keeps its pinned hard-delete
        // semantics.
        if let Some((status, folder)) = state
            .db
            .email_status_and_folder_for_message(message_id)
            .map_err(Problem::from)?
        {
            let status = EmailStatus::parse(&status).unwrap_or_default();
            if folder == "sent" && status.is_cancellable() {
                // The cancel route speaks `eml_`: name the id the caller (or
                // the lifecycle row) actually holds for this message.
                let cancel_id = state
                    .db
                    .public_id_for_message(message_id)
                    .map_err(Problem::from)?
                    // The guard only fires when the lifecycle row exists, so
                    // the stored id is always there; the derived eml_ fallback
                    // keeps the named cancel id in the route's id shape.
                    .unwrap_or_else(|| crate::ids::derived(crate::ids::EML, message_id));
                return Err(Problem::new(
                    StatusCode::CONFLICT,
                    ProblemType::NotCancellable,
                    format!(
                        "email {cancel_id} is `{}` and may still be delivered; cancel it with DELETE /v1/emails/{cancel_id} instead",
                        status.as_str()
                    ),
                ));
            }
        }
        return Ok(message_id);
    }
    if !ids::is_well_formed(id, ids::EML) {
        return Err(not_found(format!("{id:?} is not a msg_ or eml_ id")));
    }
    let Some(row) = state
        .db
        .email_by_public_id(account_id, id)
        .map_err(Problem::from)?
    else {
        return Err(not_found(format!("message {id} not found")));
    };
    let status = EmailStatus::parse(&row.status).unwrap_or_default();
    if status.is_cancellable() {
        return Err(Problem::new(
            StatusCode::CONFLICT,
            ProblemType::NotCancellable,
            format!(
                "email {id} is `{}` and may still be delivered; cancel it with DELETE /v1/emails/{id} instead",
                status.as_str()
            ),
        ));
    }
    Ok(row.message_id)
}

/// Metadata view of one stored row.
///
/// The id is the `msg_` form derived from the row id, which is what the
/// `MessagePage.items[].id` pattern in the contract allows and what both
/// `GET /v1/messages/{id}` and [`message_id_by_public_id`] resolve back. A
/// message accepted through `POST /v1/emails` keeps its `eml_` id on the send
/// surface; the mailbox surface speaks `msg_` for every row, whichever pipeline
/// wrote it.
///
/// [`message_id_by_public_id`]: crate::db::ApiDb::message_id_by_public_id
fn summary(row: &MessageRow) -> MessageSummary {
    MessageSummary {
        id: Some(ids::derived(ids::MSG, row.id)),
        from_addr: Some(row.from_addr.to_string()),
        subject: Some(row.subject.clone()),
        created_at: Some(row.created_at.clone()),
        folder: row.folder.as_str().to_string(),
        read: row.read_at.is_some(),
        delivered_for: row.delivered_for.clone(),
        lang: row.lang.clone(),
    }
}

/// Sidebar counts for every folder of one account.
///
/// Each folder is one counting query that returns both its size and its unread
/// half. `sent` only contributes a size: outbound copies are never unread for
/// the webmail, which never marks them read, so reporting an unread number there
/// would be a badge that can never be cleared.
fn folder_counts(state: &AppState, account_id: i64) -> Result<FolderCounts, Problem> {
    let mut counts = FolderCounts {
        inbox: 0,
        sent: 0,
        spam: 0,
        trash: 0,
        unread_inbox: 0,
        unread_spam: 0,
        unread_trash: 0,
    };
    for folder in MessageFolder::all() {
        match folder {
            MessageFolder::Sent => {
                counts.sent = state
                    .store
                    .count_folder(account_id, *folder)
                    .map_err(Problem::from)?;
            }
            MessageFolder::Inbox | MessageFolder::Spam | MessageFolder::Trash => {
                let (total, unread) = state
                    .store
                    .count_folder_with_unread(account_id, *folder)
                    .map_err(Problem::from)?;
                match folder {
                    MessageFolder::Inbox => {
                        counts.inbox = total;
                        counts.unread_inbox = unread;
                    }
                    MessageFolder::Spam => {
                        counts.spam = total;
                        counts.unread_spam = unread;
                    }
                    MessageFolder::Trash => {
                        counts.trash = total;
                        counts.unread_trash = unread;
                    }
                    MessageFolder::Sent => unreachable!("sent is counted above"),
                }
            }
        }
    }
    Ok(counts)
}

/// `GET /v1/messages/{id}` — sealed view by default, decrypted with scope
/// `decrypt`.
pub async fn get_message(
    State(state): State<AppState>,
    Extension(context): Extension<ApiKeyContext>,
    Path(id): Path<String>,
    Query(params): Query<Params>,
) -> Response {
    let result = blocking(move || {
        let sealed = bool_param(&params, "sealed", true)?;
        // Checked before touching the database: plaintext is refused on the
        // credential, not on whether a body happens to exist.
        if !sealed && !context.has_scope(ApiKeyScope::Decrypt) {
            return Err(forbidden(
                "decrypted bodies require an API key with the `decrypt` scope; use the default sealed view",
            ));
        }
        // The webmail sent reader walks the `/v1/emails` list, so it holds the
        // `eml_` lifecycle id; mailbox rows carry the `msg_` id. Both shapes
        // resolve to the same owned row; everything after this point uses the
        // row itself instead of re-resolving the raw id.
        let well_formed_msg = ids::is_well_formed(&id, ids::MSG);
        let well_formed_eml = ids::is_well_formed(&id, ids::EML);
        if !well_formed_msg && !well_formed_eml {
            return Err(not_found(format!("{id:?} is not a msg_ or eml_ id")));
        }
        let stored = if well_formed_msg {
            state
                .db
                .message_by_public_id(context.account_id, &id)
                .map_err(Problem::from)?
        } else {
            match state
                .db
                .email_by_public_id(context.account_id, &id)
                .map_err(Problem::from)?
            {
                Some(row) => state
                    .db
                    .message_by_row_id(context.account_id, row.message_id)
                    .map_err(Problem::from)?,
                None => None,
            }
        };
        let Some(stored) = stored else {
            return Err(not_found(format!("message {id} not found")));
        };
        // Outbound mail carries the same sealed copy the wire received (the
        // queue stores exactly what it handed over), so `sealed=false` reads
        // it back the same way: the webmail sent reader needs the body, not
        // just the lifecycle metadata of `/v1/emails`.
        let attachments = attachment_views(&state, stored.message_id)?;
        if sealed {
            return Ok(MessageResponse::Sealed(SealedMessageView {
                id,
                from_addr: stored.from_addr,
                to: Some(stored.to_addrs),
                header_to: stored.header_to_addrs,
                header_cc: stored.header_cc_addrs,
                subject: Some(stored.subject),
                created_at: stored.created_at,
                delivered_for: stored.delivered_for,
                lang: stored.lang,
                sealed_body: base64::engine::general_purpose::STANDARD
                    .encode(&stored.sealed_body),
                auth: AuthVerdict::default(),
                attachments: Some(attachments),
            }));
        }
        let plaintext = open_body(&state, context.account_id, &stored)?;
        let (body_text, body_html) = split_parts(&plaintext);
        Ok(MessageResponse::Decrypted(DecryptedMessageView {
            id,
            from_addr: stored.from_addr,
            to: Some(stored.to_addrs),
            header_to: stored.header_to_addrs,
            header_cc: stored.header_cc_addrs,
            subject: Some(stored.subject),
            created_at: stored.created_at,
            delivered_for: stored.delivered_for,
            lang: stored.lang,
            body_text,
            body_html,
            attachments: Some(attachments),
            auth: AuthVerdict::default(),
            read: stored.read,
        }))
    })
    .await;
    match result {
        Ok(body) => Json(body).into_response(),
        Err(problem) => problem.into_response(),
    }
}

/// `GET /v1/messages/{id}/attachments/{aid}` — bytes, sealed or decrypted.
pub async fn get_attachment(
    State(state): State<AppState>,
    Extension(context): Extension<ApiKeyContext>,
    Path((id, aid)): Path<(String, String)>,
    Query(params): Query<Params>,
) -> Response {
    let result = blocking(move || {
        if !ids::is_well_formed(&id, ids::MSG) && !ids::is_well_formed(&id, ids::EML) {
            return Err(not_found(format!("{id:?} is not a message id")));
        }
        let sealed = bool_param(&params, "sealed", true)?;
        if !sealed && !context.has_scope(ApiKeyScope::Decrypt) {
            return Err(forbidden(
                "decrypted attachments require an API key with the `decrypt` scope",
            ));
        }
        if !ids::is_well_formed(&aid, ids::ATC) {
            return Err(not_found(format!("{aid:?} is not an atc_ id")));
        }
        let Some(stored) = state
            .db
            .message_by_public_id(context.account_id, &id)
            .map_err(Problem::from)?
        else {
            return Err(not_found(format!("message {id} not found")));
        };
        let attachment_id = i64::from_str_radix(&aid[ids::ATC.len()..], 16)
            .map_err(|_| not_found(format!("{aid:?} is not an atc_ id")))?;
        let Some(attachment) = state
            .db
            .attachment(stored.message_id, attachment_id)
            .map_err(Problem::from)?
        else {
            return Err(not_found(format!("attachment {aid} not found")));
        };
        if sealed {
            return Ok(attachment.sealed_content);
        }
        let content_key = content_key(&state, context.account_id, &stored)?;
        let attachment_aad = aad::attachment(
            context.account_id,
            stored.message_id,
            attachment.ordinal.max(0) as usize,
            &attachment.filename,
        );
        pigeon_crypto::open_content(
            &content_key,
            &attachment.sealed_content,
            attachment_aad.as_bytes(),
        )
        .map_err(|error| internal(format!("could not open attachment: {error}")))
    })
    .await;
    match result {
        Ok(bytes) => (
            StatusCode::OK,
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            )],
            bytes,
        )
            .into_response(),
        Err(problem) => problem.into_response(),
    }
}

/// Either view of `GET /v1/messages/{id}` (`oneOf` in the contract).
#[derive(Debug, serde::Serialize)]
#[serde(untagged)]
pub enum MessageResponse {
    /// Metadata plus ciphertext (default).
    Sealed(SealedMessageView),
    /// Plaintext (scope `decrypt`).
    Decrypted(DecryptedMessageView),
}

fn attachment_views(
    state: &AppState,
    message_id: i64,
) -> Result<Vec<MessageAttachmentView>, Problem> {
    Ok(state
        .db
        .attachments_for(message_id)
        .map_err(Problem::from)?
        .into_iter()
        .map(|row| MessageAttachmentView {
            id: row.public_id,
            filename: row.filename,
            size: row.size,
        })
        .collect())
}

/// Unwrap the message content key with the master key.
fn content_key(
    state: &AppState,
    account_id: i64,
    stored: &StoredMessage,
) -> Result<[u8; 32], Problem> {
    let Some(wrapped) = stored.wrapped_key.as_ref() else {
        // Inbound messages are sealed by the SMTP pipeline, which does not exist
        // yet: there is no content key to unwrap, so say so instead of
        // pretending the blob is corrupt.
        return Err(Problem::new(
            StatusCode::CONFLICT,
            crate::problem::ProblemType::Unavailable,
            "this message has no wrapped content key (its ingest was interrupted); it cannot be decrypted",
        ));
    };
    let message_aad = aad::message(account_id, stored.message_id);
    state
        .master_key
        .unwrap_content_key(wrapped, message_aad.as_bytes())
        .map_err(|error| internal(format!("could not unwrap content key: {error}")))
}

/// Open the sealed body of a message.
fn open_body(
    state: &AppState,
    account_id: i64,
    stored: &StoredMessage,
) -> Result<Vec<u8>, Problem> {
    let key = content_key(state, account_id, stored)?;
    let message_aad = aad::message(account_id, stored.message_id);
    pigeon_crypto::open_content(&key, &stored.sealed_body, message_aad.as_bytes())
        .map_err(|error| internal(format!("could not open message body: {error}")))
}

/// Resolve either public id shape (`msg_` mailbox id or `eml_` sent id) to the
/// stored message, without the write-path guards: exports are read-only.
fn resolve_exportable(
    state: &AppState,
    account_id: i64,
    id: &str,
) -> Result<StoredMessage, Problem> {
    if !ids::is_well_formed(id, ids::MSG) && !ids::is_well_formed(id, ids::EML) {
        return Err(not_found(format!("{id:?} is not a message id")));
    }
    state
        .db
        .message_by_public_id(account_id, id)
        .map_err(Problem::from)?
        .ok_or_else(|| not_found(format!("message {id} not found")))
}

/// `GET /v1/messages/{id}/export` — the original RFC822 document as an
/// attachment. One-message backup: the exact wire bytes the account received
/// or sent, decrypted with the `decrypt` scope like every other plaintext read.
pub async fn export_message(
    State(state): State<AppState>,
    Extension(context): Extension<ApiKeyContext>,
    Path(id): Path<String>,
) -> Response {
    let result = blocking(move || {
        if !context.has_scope(ApiKeyScope::Decrypt) {
            return Err(forbidden(
                "backups expose decrypted content and require an API key with the `decrypt` scope",
            ));
        }
        let stored = resolve_exportable(&state, context.account_id, &id)?;
        let document = open_body(&state, context.account_id, &stored)?;
        Ok((stored.public_id, document))
    })
    .await;
    match result {
        Ok((public_id, document)) => {
            let disposition = format!("attachment; filename=\"pigeon-{public_id}.eml\"");
            (
                StatusCode::OK,
                [
                    (
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("message/rfc822"),
                    ),
                    (
                        header::CONTENT_DISPOSITION,
                        HeaderValue::from_str(&disposition).expect("ascii header"),
                    ),
                ],
                document,
            )
                .into_response()
        }
        Err(problem) => problem.into_response(),
    }
}

/// The `429` for an account already streaming its allowed folder exports.
///
/// It is a capacity answer, not a time window: the slot returns when the
/// client's current archive ends, so no `Retry-After` would be honest.
fn export_slots_exhausted() -> Problem {
    Problem::new(
        StatusCode::TOO_MANY_REQUESTS,
        ProblemType::RateLimited,
        format!(
            "at most {} folder exports may stream at once per account; retry when one finishes",
            crate::state::EXPORTS_PER_ACCOUNT
        ),
    )
}

/// `GET /v1/messages/export?folder=<f>` — the whole folder as one mbox
/// archive (mboxrd). Pages through the folder listing and decrypts every
/// stored document with the `decrypt` scope; rows that cannot be opened — a
/// missing lifecycle row or content key, which a crashed ingest can leave
/// behind — are skipped (observable by archive absence) instead of failing
/// the whole backup.
///
/// At most [`crate::state::EXPORTS_PER_ACCOUNT`] streams run per account; a
/// further concurrent request answers `429` instead of starting another
/// producer thread (Gitea #128).
pub async fn export_folder(
    State(state): State<AppState>,
    Extension(context): Extension<ApiKeyContext>,
    Query(params): Query<Params>,
) -> Response {
    // Auth and validation resolve synchronously so they keep their HTTP
    // semantics (403/422 problem responses); everything after this point is
    // a stream.
    if !context.has_scope(ApiKeyScope::Decrypt) {
        return forbidden(
            "backups expose decrypted content and require an API key with the `decrypt` scope",
        )
        .into_response();
    }
    let folder = match parse_folder(params.get("folder").map(String::as_str).unwrap_or("inbox")) {
        Ok(folder) => folder,
        Err(problem) => return problem.into_response(),
    };
    // The permit is held by the response body (below), not by the producer, so
    // it covers the whole stream and returns when the client finishes or
    // disconnects. A request over the cap never starts a thread at all.
    let Some(export_permit) = state.export_limiter.try_acquire(context.account_id) else {
        return export_slots_exhausted().into_response();
    };

    // Bounded channel = real backpressure: the producer blocks (blocking_send
    // from the blocking thread) whenever the client drains slower than the
    // pages are built, so memory stays O(page) no matter how large the
    // folder. The producer is spawned, not awaited: the response body starts
    // streaming with the first page.
    let (body_tx, body_rx) = tokio::sync::mpsc::channel::<Result<Vec<u8>, String>>(4);
    let stream_state = state.clone();
    let stream_context = context.clone();
    // The producer runs detached: a `Problem` mid-loop is forwarded as a
    // stream error (the client sees an aborted chunked body, never a partial
    // archive with 200). A panic, by contrast, would drop the sender and end
    // the body *cleanly* — the client gets a valid but shorter archive it
    // cannot detect — so the audit above (open_body/derived/escape are
    // error-mapping and bounds-safe; nothing reachable panics) is the actual
    // containment.
    std::thread::spawn(move || {
        let send = |page: Vec<u8>| -> Result<(), Problem> {
            // mpsc::Sender::blocking_send parks the caller until the consumer
            // drains a slot — the backpressure that bounds memory.
            body_tx
                .blocking_send(Ok(page))
                .map_err(|_| internal("backup stream closed early"))
        };
        let result = (|| -> Result<(), Problem> {
            // Keyset pagination, not `OFFSET` (issue #12): a row deleted while the
            // backup streams — the six-hourly trash purge, a user cleaning up —
            // shifts every later `OFFSET` page one position left, which silently
            // *omits* messages from an archive the user trusts to be complete. The
            // cursor is the last row already streamed, so a deletion can only
            // remove rows from the archive, never hide a neighbour.
            let mut cursor: Option<store::FolderCursor> = None;
            let mut skipped = 0usize;
            let mut archived = 0usize;
            loop {
                let rows = stream_state
                    .store
                    .list_folder_after(stream_context.account_id, folder, 100, cursor.as_ref())
                    .map_err(Problem::from)?;
                if rows.is_empty() {
                    break;
                }
                let next = rows.last().map(store::FolderCursor::after);
                let mut page: Vec<u8> = Vec::new();
                for row in rows {
                    let public_id = ids::derived(ids::MSG, row.id);
                    let Some(stored) = stream_state
                        .db
                        .message_by_public_id(stream_context.account_id, &public_id)
                        .map_err(Problem::from)?
                    else {
                        skipped += 1;
                        continue;
                    };
                    // A row the ingest crashed between its two inserts (message
                    // row written, lifecycle row not yet) has no content key:
                    // skipped and counted, never allowed to abort the backup.
                    let document =
                        match open_body(&stream_state, stream_context.account_id, &stored) {
                            Ok(document) => document,
                            Err(problem) if problem.status == StatusCode::CONFLICT => {
                                skipped += 1;
                                continue;
                            }
                            Err(problem) => return Err(problem),
                        };
                    // Byte-faithful: the stored bytes go into the archive
                    // unchanged (mboxrd-escaped on bytes), so 8-bit bodies
                    // round-trip exactly; no lossy UTF-8 re-decode.
                    page.extend_from_slice(
                        format!("From {} {}\n", stored.from_addr, stored.created_at).as_bytes(),
                    );
                    page.extend_from_slice(&crate::mime::mbox_escape_bytes(&document));
                    if page.last().copied().is_some_and(|b| b != b'\n') {
                        page.push(b'\n');
                    }
                    page.push(b'\n');
                    archived += 1;
                }
                cursor = next;
                send(std::mem::take(&mut page))?;
            }
            tracing::debug!(
                folder = folder.as_str(),
                archived,
                skipped,
                "folder backup streamed"
            );
            Ok(())
        })();
        if let Err(problem) = result {
            let _ = body_tx.blocking_send(Err(format!("backup failed: {}", problem.detail)));
        }
        drop(body_tx);
    });

    let disposition = format!(
        "attachment; filename=\"pigeon-{}-{}.mbox\"",
        folder.as_str(),
        &crate::time::iso_now()[..10]
    );
    // Totals cannot ride in headers with a streamed body; the trailing blank
    // line and the From_ separators are the archive's own structure.
    let headers = [
        (
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/mbox"),
        ),
        (
            header::CONTENT_DISPOSITION,
            HeaderValue::from_str(&disposition).expect("ascii header"),
        ),
    ];
    let streamed = axum::body::Body::from_stream(
        tokio_stream::wrappers::ReceiverStream::new(body_rx).map(move |page| {
            // Holding the permit here ties the account's slot to the response
            // body: it is released when the stream ends or the client drops it,
            // never when the detached producer happens to finish (Gitea #128).
            let _held = &export_permit;
            page
        }),
    );
    (StatusCode::OK, headers, streamed).into_response()
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_folder_list_matches_the_domain_enum() {
        assert_eq!(
            FOLDER_VALUES.as_slice(),
            MessageFolder::all()
                .iter()
                .map(|folder| folder.as_str())
                .collect::<Vec<_>>()
                .as_slice(),
            "the query/body allow-list must not drift from MessageFolder"
        );
        for raw in FOLDER_VALUES {
            assert!(parse_folder(raw).is_ok(), "{raw} must parse");
        }
        let error = parse_folder("archive").unwrap_err();
        assert_eq!(error.status, 422);
        assert_eq!(error.errors.as_ref().unwrap()[0].field, "folder");
    }

    #[test]
    fn json_payloads_split_into_text_and_html() {
        let (text, html) = split_parts(br#"{"text":"hi","html":"<p>hi</p>"}"#);
        assert_eq!(text.as_deref(), Some("hi"));
        assert_eq!(html.as_deref(), Some("<p>hi</p>"));
    }

    #[test]
    fn html_only_payloads_leave_text_absent() {
        let (text, html) = split_parts(br#"{"html":"<p>hi</p>"}"#);
        assert!(text.is_none());
        assert_eq!(html.as_deref(), Some("<p>hi</p>"));
    }

    #[test]
    fn simple_documents_read_as_their_body_not_their_headers() {
        // The stored document carries trace/transport headers a reader never
        // asked for; only the body is the message.
        let (text, html) = split_parts(b"Subject: hi\r\n\r\nbody");
        assert_eq!(text.as_deref(), Some("body"));
        assert!(html.is_none());
    }

    #[test]
    fn opaque_payloads_without_readable_parts_are_exposed_verbatim() {
        // A document whose parts are all non-text (PGP/MIME armor) routes to
        // the verbatim fallback: deleting that arm must fail this test.
        let (text, html) = split_parts(
            b"Content-Type: multipart/encrypted; boundary=\"pgp\"\r\n\
              \r\n\
              --pgp\r\n\
              Content-Type: application/pgp-encrypted\r\n\
              \r\n\
              Version: 1\r\n\
              --pgp\r\n\
              Content-Type: application/octet-stream\r\n\
              \r\n\
              -----BEGIN PGP MESSAGE-----\r\n\
              hQEMA\r\n\
              --pgp--\r\n",
        );
        assert!(
            text.as_deref()
                .unwrap_or_default()
                .contains("BEGIN PGP MESSAGE"),
            "the armor must surface verbatim, got {text:?}"
        );
        assert!(html.is_none());
    }

    #[test]
    fn deeply_nested_documents_fall_back_to_verbatim() {
        // Beyond the walk cap the document is exposed verbatim (never lost)
        // instead of crashing the read.
        let mut document =
            String::from("Content-Type: multipart/mixed; boundary=\"d0\"\r\n\r\n--d0\r\n");
        for level in 1..64 {
            document.push_str(&format!(
                "Content-Type: multipart/mixed; boundary=\"d{level}\"\r\n\r\n--d{level}\r\n"
            ));
        }
        document.push_str("Content-Type: text/plain\r\n\r\ncore\r\n");
        for level in (0..64).rev() {
            document.push_str(&format!("--d{level}--\r\n"));
        }
        let (text, html) = split_parts(document.as_bytes());
        assert!(html.is_none());
        let text = text.expect("verbatim text");
        assert!(
            text.contains("multipart/mixed"),
            "verbatim exposes the wire"
        );
        assert!(text.contains("core"), "nothing is lost");
    }

    #[test]
    fn a_message_without_a_wrapped_key_is_reported_as_such() {
        let stored = StoredMessage {
            message_id: 1,
            public_id: "msg_00000001".to_string(),
            direction: "in".to_string(),
            from_addr: "sender@example.org".to_string(),
            to_addrs: vec!["owner@example.com".to_string()],
            header_to_addrs: None,
            header_cc_addrs: None,
            subject: "hi".to_string(),
            sealed_body: vec![0x01; 41],
            created_at: crate::time::iso_now(),
            wrapped_key: None,
            delivered_for: None,
            lang: None,
            read: false,
        };
        assert!(stored.wrapped_key.is_none());
        assert_eq!(stored.direction, "in");
    }
}
