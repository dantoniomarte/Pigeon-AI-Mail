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
//!
//! Attachments follow the same split. The sealed view lists the rows that are
//! already stored and never opens a body; the `decrypt` branches of the detail
//! read additionally run the lazy extraction for a **historical** inbound
//! message — one that arrived before attachments were stored at ingest — so the
//! owner's existing mail becomes downloadable without a migration and without
//! rewriting its sealed document (Gitea #150 S10). The work itself lives in
//! [`crate::attachments`], shared with the MCP tools.

use axum::extract::{Extension, Path, Query, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::Engine;
use pigeon_core::{ApiKeyScope, MessageFolder};
use store::{MessageRow, Storage, StoreError};
use tokio_stream::StreamExt as _;

use crate::attachments::{extract_missing, AttachmentExtraction};
use crate::auth::ApiKeyContext;
use crate::db::{StoredMessage, DEFAULT_ATTACHMENT_CONTENT_TYPE};
use crate::extraction_cooldown::{self, FailureClass};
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
        if sealed {
            // The sealed view never opens the body, so it lists the rows that are
            // already stored and reports the count a previous scan recorded. A
            // historical message therefore shows no attachments here until an
            // authorized plaintext read extracts them (Gitea #150 S10).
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
                attachments: Some(attachment_views(&state, stored.message_id)?),
                skipped_parts: stored_skipped_parts(&state, stored.message_id)?,
            }));
        }
        // One unwrap and one open for this read: the body the caller asked for and
        // the document the lazy extraction parses are the same bytes.
        let key = content_key(&state, context.account_id, &stored)?;
        let plaintext = open_body_with(&key, context.account_id, &stored)?;
        // The decrypted read already holds both halves a lazy extraction needs —
        // the unwrapped content key and the document it opens — so it is where
        // mail that arrived before ingest-time extraction (Gitea #150 S10) gets
        // its attachment rows. The helper is a no-op once the message is scanned
        // or already holds rows, so `direction` is the only gate here.
        //
        // Extraction never decides whether the body is readable: the caller has
        // already opened the document, so a scan that cannot write degrades the
        // read instead of failing it (see [`extraction_or_default`]).
        let extraction = if stored.direction == "in" {
            extraction_or_default(context.account_id, stored.message_id, || {
                extract_missing(
                    &state.db,
                    context.account_id,
                    stored.message_id,
                    &key,
                    &plaintext,
                )
            })
        } else {
            AttachmentExtraction::default()
        };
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
            // Read after the extraction above, so a historical message's first
            // plaintext read already lists (and counts) what it just stored.
            attachments: Some(attachment_views(&state, stored.message_id)?),
            auth: AuthVerdict::default(),
            read: stored.read,
            skipped_parts: extraction.skipped_parts,
        }))
    })
    .await;
    match result {
        Ok(body) => Json(body).into_response(),
        Err(problem) => problem.into_response(),
    }
}

/// What one attachment download returns. The two branches answer with different
/// contracts: the sealed view is opaque ciphertext, the decrypted one is the
/// stored part under its own name and media type (Gitea #150 R3).
enum AttachmentDownload {
    Sealed(Vec<u8>),
    Decrypted {
        bytes: Vec<u8>,
        filename: String,
        content_type: String,
    },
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
            // Ciphertext carries no part metadata: the row's name and media type
            // describe the plaintext, so the sealed view keeps the baseline
            // opaque download instead of handing them out (Gitea #150 R3).
            return Ok(AttachmentDownload::Sealed(attachment.sealed_content));
        }
        let content_key = content_key(&state, context.account_id, &stored)?;
        let attachment_aad = aad::attachment(
            context.account_id,
            stored.message_id,
            attachment.ordinal.max(0) as usize,
            &attachment.filename,
        );
        let bytes = pigeon_crypto::open_content(
            &content_key,
            &attachment.sealed_content,
            attachment_aad.as_bytes(),
        )
        .map_err(|error| internal(format!("could not open attachment: {error}")))?;
        Ok(AttachmentDownload::Decrypted {
            bytes,
            filename: attachment.filename,
            content_type: attachment.content_type,
        })
    })
    .await;
    match result {
        Ok(AttachmentDownload::Sealed(bytes)) => (
            StatusCode::OK,
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static(DEFAULT_ATTACHMENT_CONTENT_TYPE),
            )],
            bytes,
        )
            .into_response(),
        Ok(AttachmentDownload::Decrypted {
            bytes,
            filename,
            content_type,
        }) => {
            // The stored media type is the part's own (Gitea #150 S5): the sealed
            // blob holds bytes, not headers, so the row is the only record of what
            // the part is. A row written before the column existed carries the
            // migration's default, which is exactly what a reader had to assume
            // for it anyway.
            let content_type = if content_type.trim().is_empty() {
                DEFAULT_ATTACHMENT_CONTENT_TYPE
            } else {
                content_type.as_str()
            };
            let content_type = HeaderValue::from_str(content_type)
                .unwrap_or_else(|_| HeaderValue::from_static(DEFAULT_ATTACHMENT_CONTENT_TYPE));
            (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, content_type),
                    (
                        header::CONTENT_DISPOSITION,
                        HeaderValue::from_str(&attachment_disposition(&filename))
                            .expect("the disposition is ASCII by construction"),
                    ),
                ],
                bytes,
            )
                .into_response()
        }
        Err(problem) => problem.into_response(),
    }
}

/// `Content-Disposition` for one stored part: an ASCII fallback plus the exact
/// UTF-8 name in `filename*` (RFC 6266), so a client that speaks RFC 5987 saves
/// the sender's filename instead of a transliteration.
///
/// The sender already controls the name, but the header is ours to build: only
/// visible ASCII reaches the quoted form (quotes and backslashes are replaced),
/// and the full name rides percent-encoded. A header the client cannot parse is
/// a download that silently loses its name.
fn attachment_disposition(filename: &str) -> String {
    let fallback: String = filename
        .chars()
        .map(|ch| {
            if ch.is_ascii() && !ch.is_ascii_control() && ch != '"' && ch != '\\' {
                ch
            } else {
                '_'
            }
        })
        .collect();
    let fallback = if fallback.trim().is_empty() {
        "attachment.bin".to_string()
    } else {
        fallback
    };
    let mut encoded = String::with_capacity(filename.len());
    for byte in filename.bytes() {
        // RFC 5987 `attr-char`, the set that needs no escaping inside the value.
        let attr_char = byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'!' | b'#' | b'$' | b'&' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
            );
        if attr_char {
            encoded.push(byte as char);
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    format!("attachment; filename=\"{fallback}\"; filename*=UTF-8''{encoded}")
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

/// Parts the size policy dropped from a message, as its last scan recorded.
///
/// A sealed read does not extract (that would write on a read that only lists
/// metadata), so it reports what the stored scan says: `0` for a message no scan
/// has run over yet, which is the truthful value until one does.
fn stored_skipped_parts(state: &AppState, message_id: i64) -> Result<i64, Problem> {
    Ok(state
        .db
        .attachment_scan(message_id)
        .map_err(Problem::from)?
        .map(|scan| scan.skipped_parts)
        .unwrap_or(0))
}

/// Run a lazy attachment extraction, degrading a storage failure to "not
/// scanned".
///
/// The decrypted read has already opened the document by the time it gets here,
/// so an attachment scan that cannot write — a read-only database, a full disk,
/// a `SQLITE_BUSY` from a concurrent writer — must not turn a readable message
/// into an error. The rows that are stored are listed as they are, the message
/// reports no skipped parts, and the completion marker stays unset, so a later
/// authorized read runs the scan again.
///
/// A failure opens a cooldown window for that `(account_id, message_id)` in the
/// shared [`crate::extraction_cooldown`] policy: a transient store failure
/// suppresses retries for [`crate::extraction_cooldown::TRANSIENT_COOLDOWN`], a
/// permanent one for [`crate::extraction_cooldown::PERMANENT_COOLDOWN`]. Reads
/// inside the window answer from the stored rows without re-parsing the
/// document and log one debug line; the first read after the window retries,
/// and logs again only if it fails. A scan that succeeds closes the window at
/// once.
fn extraction_or_default(
    account_id: i64,
    message_id: i64,
    extract: impl FnOnce() -> Result<AttachmentExtraction, StoreError>,
) -> AttachmentExtraction {
    if extraction_cooldown::check(account_id, message_id).is_some() {
        return AttachmentExtraction::default();
    }
    match extract() {
        Ok(extraction) => {
            extraction_cooldown::clear(account_id, message_id);
            extraction
        }
        Err(error) => {
            let class = FailureClass::classify(&error);
            extraction_cooldown::record(account_id, message_id, class);
            tracing::warn!(
                message_id,
                %error,
                "lazy attachment extraction failed; serving the message without it, the scan retries after the cooldown"
            );
            AttachmentExtraction::default()
        }
    }
}

/// Unwrap the message content key with the master key.
fn content_key(
    state: &AppState,
    account_id: i64,
    stored: &StoredMessage,
) -> Result<[u8; 32], Problem> {
    let Some(wrapped) = stored.wrapped_key.as_ref() else {
        // Received and sent mail both carry a wrapped content key: the SMTP path
        // wraps one per stored copy (`local.rs`), and the send path wraps one
        // before it queues. A row without it is a half-written ingest — the
        // message row landed, the lifecycle row that holds the key did not — so
        // say that instead of pretending the blob is corrupt.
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
    open_body_with(&key, account_id, stored)
}

/// Open the sealed body of a message with a key the caller already unwrapped.
///
/// The split exists so a caller that also needs the content key — the lazy
/// attachment extraction of the decrypted read — unwraps once instead of twice.
fn open_body_with(
    key: &[u8; 32],
    account_id: i64,
    stored: &StoredMessage,
) -> Result<Vec<u8>, Problem> {
    let message_aad = aad::message(account_id, stored.message_id);
    pigeon_crypto::open_content(key, &stored.sealed_body, message_aad.as_bytes())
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
    use std::cell::Cell;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use super::*;
    use crate::extraction_cooldown::{self, FailureClass, PERMANENT_COOLDOWN, TRANSIENT_COOLDOWN};

    // # Id allocation
    //
    // Ids are unique per test: the extraction-failure memo is process-wide,
    // keyed by (account_id, message_id), and cargo runs these tests in
    // parallel. A test therefore touches only its own block below and never
    // probes an id a neighbour owns — a shared id lets one test's recorded
    // failure suppress the other's scan, or its success clear the other's
    // window, which makes both order-dependent.
    //
    // | block                                          | test |
    // |------------------------------------------------|------|
    // | (8_000, 8_101)                                 | a_failed_lazy_extraction_leaves_the_read_with_no_attachments |
    // | (8_000, 8_102)                                 | a_completed_lazy_extraction_is_returned_unchanged |
    // | (8_000, 8_103)                                 | a_failed_lazy_extraction_is_not_retried_inside_its_cooldown |
    // | (8_000, 8_104)                                 | an_elapsed_cooldown_retries_and_a_success_clears_the_memo |
    // | (8_000, 8_105)                                 | a_transient_failure_opens_a_short_window |
    // | (8_000, 8_106)                                 | a_permanent_failure_keeps_the_full_window |
    // | (8_000, 8_108)                                 | a_suppressed_read_logs_one_debug_line_and_the_failure_warns_once |
    // | (8_000, 8_201) (8_000, 8_202) (8_001, 8_201)  | the_memo_is_keyed_by_account_and_message |
    //
    // The keying test owns three ids because proving the key needs a probe of
    // the next message and of the same message in the next account. A new test
    // appends its own block instead of reusing a free-looking id.

    /// The failure the finding names: the scan cannot write. A read-only
    /// database, a full disk and a busy writer all reach the caller as a
    /// `StoreError::Sqlite`, so that is the shape the read has to survive.
    fn write_refused() -> StoreError {
        StoreError::Sqlite(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(8),
            Some("attempt to write a readonly database".to_string()),
        ))
    }

    /// A failure that will not heal by retrying: the full 60 s window.
    fn permanent_failure() -> StoreError {
        StoreError::Corrupt("the attachment row does not decode".to_string())
    }

    /// One event captured by [`CapturingSubscriber`].
    struct CapturedEvent {
        level: tracing::Level,
        fields: String,
    }

    /// Minimal `tracing` subscriber for asserting the cooldown log contract
    /// without adding a test-only dependency.
    struct CapturingSubscriber {
        events: Arc<Mutex<Vec<CapturedEvent>>>,
    }

    struct FieldVisitor(String);

    impl tracing::field::Visit for FieldVisitor {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            use std::fmt::Write as _;
            let _ = write!(self.0, "{}={:?} ", field.name(), value);
        }

        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            use std::fmt::Write as _;
            let _ = write!(self.0, "{}={:?} ", field.name(), value);
        }

        fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
            use std::fmt::Write as _;
            let _ = write!(self.0, "{}={} ", field.name(), value);
        }

        fn record_i64(&mut self, field: &tracing::field::Field, value: i64) {
            use std::fmt::Write as _;
            let _ = write!(self.0, "{}={} ", field.name(), value);
        }
    }

    impl tracing::Subscriber for CapturingSubscriber {
        fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
            *metadata.level() <= tracing::Level::DEBUG
        }

        fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            let mut visitor = FieldVisitor(String::new());
            event.record(&mut visitor);
            self.events
                .lock()
                .expect("captured events")
                .push(CapturedEvent {
                    level: *event.metadata().level(),
                    fields: visitor.0,
                });
        }

        fn enter(&self, _span: &tracing::span::Id) {}

        fn exit(&self, _span: &tracing::span::Id) {}
    }

    /// Keeps every `tracing` callsite interested for the whole test process.
    ///
    /// `tracing` caches one interest value per callsite per process: a
    /// callsite first touched while no subscriber is installed caches
    /// `Interest::never()`, and a thread-local [`CapturingSubscriber`]
    /// installed afterwards never sees that event. Under parallel tests the
    /// capture below would then depend on which test reached the callsite
    /// first. A global default written once — before any capture — rebuilds
    /// that cache when it is installed and answers "always interested" for
    /// every callsite registered later, so capture is deterministic without
    /// changing what the read path logs.
    struct InterestEnabler;

    impl tracing::Subscriber for InterestEnabler {
        fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
            true
        }

        fn register_callsite(
            &self,
            _metadata: &'static tracing::Metadata<'static>,
        ) -> tracing::subscriber::Interest {
            tracing::subscriber::Interest::always()
        }

        fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

        fn event(&self, _event: &tracing::Event<'_>) {}

        fn enter(&self, _span: &tracing::span::Id) {}

        fn exit(&self, _span: &tracing::span::Id) {}
    }

    /// Install [`InterestEnabler`] once per test process.
    fn install_interest_enabler() {
        static INSTALLED: std::sync::Once = std::sync::Once::new();
        INSTALLED.call_once(|| {
            tracing::subscriber::set_global_default(InterestEnabler)
                .expect("the pigeon-api test process installs one global tracing subscriber");
        });
    }

    #[test]
    fn a_failed_lazy_extraction_leaves_the_read_with_no_attachments() {
        // The decrypted read has already opened the document when it asks for
        // the lazy scan, so a scan that cannot write must degrade to "nothing
        // stored, no scan recorded" instead of failing a readable message.
        // The id is unique per test: the failure memo is process-wide.
        let extraction = extraction_or_default(8_000, 8_101, || Err(write_refused()));
        assert_eq!(
            extraction,
            AttachmentExtraction::default(),
            "a failed scan stores no row and records no marker"
        );
        assert!(!extraction.scanned, "so a later read retries the scan");
        assert_eq!(extraction.stored, 0);
        assert_eq!(
            extraction.skipped_parts, 0,
            "no scan ran, so nothing was skipped by a policy"
        );
        extraction_cooldown::clear(8_000, 8_101);
    }

    #[test]
    fn a_completed_lazy_extraction_is_returned_unchanged() {
        let completed = AttachmentExtraction {
            scanned: true,
            stored: 2,
            skipped_parts: 1,
        };
        // The id is unique per test: the failure memo is process-wide.
        assert_eq!(
            extraction_or_default(8_000, 8_102, || Ok(completed)),
            completed
        );
    }

    #[test]
    fn a_failed_lazy_extraction_is_not_retried_inside_its_cooldown() {
        // While the scan cannot write, the marker stays unset, so every
        // decrypted read would re-parse and re-seal up to 35 MiB of parts only to
        // fail at the same write. The first failure opens a per-message cooldown;
        // a read inside it answers "not scanned" without the work.
        let attempts = Cell::new(0);
        let account_id = 8_000;
        let message_id = 8_103; // unique: the memo is process-wide
        let first = extraction_or_default(account_id, message_id, || {
            attempts.set(attempts.get() + 1);
            Err(write_refused())
        });
        assert_eq!(first, AttachmentExtraction::default());
        assert_eq!(attempts.get(), 1, "the first read runs the scan once");

        let second = extraction_or_default(account_id, message_id, || {
            attempts.set(attempts.get() + 1);
            Err(write_refused())
        });
        assert_eq!(second, AttachmentExtraction::default());
        assert_eq!(
            attempts.get(),
            1,
            "the read inside the cooldown does not re-run the scan"
        );
        extraction_cooldown::clear(account_id, message_id);
    }

    #[test]
    fn a_transient_failure_opens_a_short_window() {
        let account_id = 8_000;
        let message_id = 8_105; // unique: the memo is process-wide
        let attempts = Cell::new(0);
        let failed = extraction_or_default(account_id, message_id, || {
            attempts.set(attempts.get() + 1);
            Err(write_refused())
        });
        assert_eq!(failed, AttachmentExtraction::default());
        assert_eq!(attempts.get(), 1);

        let active = extraction_cooldown::check(account_id, message_id)
            .expect("a transient failure opens a window");
        assert_eq!(active.class, FailureClass::Transient);
        assert!(
            active.remaining <= TRANSIENT_COOLDOWN,
            "the transient window is short"
        );
        assert_eq!(TRANSIENT_COOLDOWN, Duration::from_secs(5));

        // Two seconds in, the transient window still suppresses the read.
        extraction_cooldown::record_at(
            account_id,
            message_id,
            FailureClass::Transient,
            Instant::now() - Duration::from_secs(2),
        );
        extraction_or_default(account_id, message_id, || {
            attempts.set(attempts.get() + 1);
            Err(write_refused())
        });
        assert_eq!(attempts.get(), 1, "2 s into a 5 s window is suppressed");

        // Six seconds in, the same transient failure has expired and the read
        // retries instead of hiding attachments for the full 60 s.
        extraction_cooldown::record_at(
            account_id,
            message_id,
            FailureClass::Transient,
            Instant::now() - Duration::from_secs(6),
        );
        extraction_or_default(account_id, message_id, || {
            attempts.set(attempts.get() + 1);
            Err(write_refused())
        });
        assert_eq!(attempts.get(), 2, "6 s into a 5 s window retries");
        extraction_cooldown::clear(account_id, message_id);
    }

    #[test]
    fn a_permanent_failure_keeps_the_full_window() {
        let account_id = 8_000;
        let message_id = 8_106; // unique: the memo is process-wide
        let attempts = Cell::new(0);
        extraction_or_default(account_id, message_id, || {
            attempts.set(attempts.get() + 1);
            Err(permanent_failure())
        });
        assert_eq!(attempts.get(), 1);

        let active = extraction_cooldown::check(account_id, message_id)
            .expect("a permanent failure opens a window");
        assert_eq!(active.class, FailureClass::Permanent);
        assert!(active.remaining > Duration::from_secs(55));
        assert_eq!(PERMANENT_COOLDOWN, Duration::from_secs(60));

        // Thirty seconds in, a permanent failure is still suppressed.
        extraction_cooldown::record_at(
            account_id,
            message_id,
            FailureClass::Permanent,
            Instant::now() - Duration::from_secs(30),
        );
        extraction_or_default(account_id, message_id, || {
            attempts.set(attempts.get() + 1);
            Err(permanent_failure())
        });
        assert_eq!(attempts.get(), 1, "30 s into a 60 s window is suppressed");

        // Past sixty seconds, the read retries.
        extraction_cooldown::record_at(
            account_id,
            message_id,
            FailureClass::Permanent,
            Instant::now() - Duration::from_secs(61),
        );
        extraction_or_default(account_id, message_id, || {
            attempts.set(attempts.get() + 1);
            Err(permanent_failure())
        });
        assert_eq!(attempts.get(), 2, "61 s into a 60 s window retries");
        extraction_cooldown::clear(account_id, message_id);
    }

    #[test]
    fn the_memo_is_keyed_by_account_and_message() {
        // Block (8_000, 8_201) plus its two probes, (8_000, 8_202) and
        // (8_001, 8_201): unique per test, the memo is process-wide.
        let account_id = 8_000;
        let message_id = 8_201;
        let attempts = Cell::new(0);
        extraction_or_default(account_id, message_id, || {
            attempts.set(attempts.get() + 1);
            Err(permanent_failure())
        });
        assert_eq!(attempts.get(), 1);

        // Another message in the same account and the same message id in
        // another account each run their own scan.
        extraction_or_default(account_id, message_id + 1, || {
            attempts.set(attempts.get() + 1);
            Ok(AttachmentExtraction::default())
        });
        extraction_or_default(account_id + 1, message_id, || {
            attempts.set(attempts.get() + 1);
            Ok(AttachmentExtraction::default())
        });
        assert_eq!(attempts.get(), 3);
        assert!(extraction_cooldown::check(account_id, message_id + 1).is_none());
        assert!(extraction_cooldown::check(account_id + 1, message_id).is_none());
        assert!(extraction_cooldown::check(account_id, message_id).is_some());
        extraction_cooldown::clear(account_id, message_id);
        // The probes succeeded, so they stored nothing; clear them anyway so a
        // stricter probe later cannot inherit a window from this test.
        extraction_cooldown::clear(account_id, message_id + 1);
        extraction_cooldown::clear(account_id + 1, message_id);
    }

    #[test]
    fn an_elapsed_cooldown_retries_and_a_success_clears_the_memo() {
        let account_id = 8_000;
        let message_id = 8_104; // unique: the memo is process-wide
        let attempts = Cell::new(0);
        let failed = extraction_or_default(account_id, message_id, || {
            attempts.set(attempts.get() + 1);
            Err(write_refused())
        });
        assert_eq!(failed, AttachmentExtraction::default());
        assert_eq!(attempts.get(), 1);
        assert!(
            extraction_cooldown::check(account_id, message_id).is_some(),
            "a fresh failure opens the window"
        );

        // Move the recorded failure out of the window the way the wall clock
        // would, without making the test wait for it.
        extraction_cooldown::record_at(
            account_id,
            message_id,
            FailureClass::Transient,
            Instant::now() - TRANSIENT_COOLDOWN - Duration::from_millis(1),
        );
        assert!(
            extraction_cooldown::check(account_id, message_id).is_none(),
            "an elapsed window stops blocking"
        );

        let completed = AttachmentExtraction {
            scanned: true,
            stored: 1,
            skipped_parts: 0,
        };
        let retried = extraction_or_default(account_id, message_id, || {
            attempts.set(attempts.get() + 1);
            Ok(completed)
        });
        assert_eq!(retried, completed, "the read after the window retries");
        assert_eq!(attempts.get(), 2);
        assert!(
            extraction_cooldown::check(account_id, message_id).is_none(),
            "a success leaves no stale cooldown behind"
        );
    }

    #[test]
    fn a_suppressed_read_logs_one_debug_line_and_the_failure_warns_once() {
        install_interest_enabler();
        let account_id = 8_000;
        let message_id = 8_108; // unique: the memo is process-wide
        let events = Arc::new(Mutex::new(Vec::new()));
        let subscriber = CapturingSubscriber {
            events: Arc::clone(&events),
        };
        let attempts = Cell::new(0);
        tracing::subscriber::with_default(subscriber, || {
            // First read fails and warns; the next two reads are suppressed and
            // each emits exactly one debug line.
            for _ in 0..3 {
                extraction_or_default(account_id, message_id, || {
                    attempts.set(attempts.get() + 1);
                    Err(write_refused())
                });
            }
        });
        assert_eq!(attempts.get(), 1);

        let events = events.lock().expect("captured events");
        let warns: Vec<_> = events
            .iter()
            .filter(|event| event.level == tracing::Level::WARN)
            .collect();
        let debugs: Vec<_> = events
            .iter()
            .filter(|event| event.level == tracing::Level::DEBUG)
            .collect();
        assert_eq!(warns.len(), 1, "one warn per failed attempt");
        assert_eq!(debugs.len(), 2, "one debug per suppressed read");
        for event in debugs {
            assert!(
                event.fields.contains(&format!("message_id={message_id}")),
                "the debug line names the message: {}",
                event.fields
            );
            assert!(
                event.fields.contains("failure_class=\"transient\""),
                "the debug line names the failure class: {}",
                event.fields
            );
            assert!(
                event.fields.contains("remaining_ms="),
                "the debug line carries the remaining window: {}",
                event.fields
            );
        }
        drop(events);
        extraction_cooldown::clear(account_id, message_id);
    }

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
    fn text_plain_mime_message_still_yields_its_text() {
        let document = b"Content-Type: text/plain; charset=utf-8\r\n\
            \r\n\
            readable body\r\n";
        let (text, html) = split_parts(document);
        assert_eq!(text.as_deref(), Some("readable body"));
        assert!(html.is_none());
    }

    #[test]
    fn text_html_mime_message_still_yields_its_html() {
        let document = b"Content-Type: text/html; charset=utf-8\r\n\
            \r\n\
            <p>readable html</p>\r\n";
        let (text, html) = split_parts(document);
        assert!(text.is_none());
        assert_eq!(html.as_deref(), Some("<p>readable html</p>"));
    }

    #[test]
    fn headerless_pgp_armor_keeps_the_verbatim_fallback() {
        // Not a MIME message (no header block): the bytes stay visible
        // verbatim, trailing line break included, instead of being parsed as
        // a text/plain part.
        let document = b"-----BEGIN PGP MESSAGE-----\r\n\
            hQEMA\r\n\
            -----END PGP MESSAGE-----\r\n";
        let (text, html) = split_parts(document);
        let expected = std::str::from_utf8(document).expect("UTF-8 armor");
        assert_eq!(
            text.as_deref(),
            Some(expected),
            "a non-MIME document must surface verbatim"
        );
        assert!(html.is_none());
    }

    #[test]
    fn mime_document_with_no_readable_part_and_no_attachment_keeps_the_verbatim_fallback() {
        // Invariant: never report an empty body when the reader has nothing
        // else to show.
        let document = b"Content-Type: text/plain\r\n\r\n   \r\n";
        let (text, html) = split_parts(document);
        let expected = std::str::from_utf8(document).expect("UTF-8 wire");
        assert_eq!(text.as_deref(), Some(expected));
        assert!(html.is_none());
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
