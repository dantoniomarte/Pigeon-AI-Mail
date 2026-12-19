//! Drafts and mailbox read state over MCP.
//!
//! A draft is *editable* state: plaintext recipients and bodies in their own
//! table, written before anything is sealed. `draft_save` upserts one draft, so an
//! agent can keep composing across turns without inventing its own merge rules —
//! a present field replaces, an absent field is kept.
//!
//! Folder moves and read marks act on the `messages` rows the account owns. Both
//! prove ownership first: an id from another mailbox must fail here, because the
//! store's `set_message_folder`/`set_message_read` take a bare row id.

use base64::Engine as _;
use pigeon_api::db::ApiDb;
use pigeon_api::extraction_cooldown::{self, FailureClass};
use pigeon_core::types::MessageFolder;
use store::{DraftRow, MessageRow, NewDraft, Storage, StoreError};

use crate::aux;
use crate::McpState;

/// Largest page `draft_list` returns in one call.
const MAX_DRAFT_PAGE: i64 = 100;

/// Largest archive `export_folder` returns in one MCP tool response. Larger
/// folders belong on the HTTP streaming export, which does not materialise the
/// whole archive in memory.
const MAX_ARCHIVE_BYTES: usize = 512 * 1024 * 1024;

/// The decrypt step `export_folder_with` runs for each stored document: the
/// content key, the sealed body and its AAD in, the opened document out.
type OpenBody<'a> = &'a mut dyn FnMut(&[u8; 32], &[u8], &[u8]) -> Result<Vec<u8>, String>;

/// `draft_save` — create a draft, or update the one named by `draft_id`.
pub fn draft_save(args: &serde_json::Value, state: &McpState) -> Result<String, String> {
    let actor = aux::actor(state)?;
    let mut to = normalize_addresses(args, "to")?;
    let mut cc = normalize_addresses(args, "cc")?;
    let subject = aux::optional_text(args, "subject");
    let html = aux::optional_text(args, "html");
    let text = aux::optional_text(args, "text");

    let draft_id = match aux::optional_str(args, "draft_id") {
        Some(draft_id) => {
            let existing = state
                .store
                .get_draft(draft_id, actor.account_id)
                .map_err(|error| aux::store_error("could not read the draft", error))?
                .ok_or_else(|| format!("draft {draft_id} not found"))?;
            let draft = NewDraft {
                from_addr: existing.from_addr.clone(),
                to_addrs: to.take().unwrap_or(existing.to_addrs),
                cc_addrs: cc.take().unwrap_or(existing.cc_addrs),
                bcc_addrs: existing.bcc_addrs,
                subject: subject.or(existing.subject),
                body_html: html.or(existing.body_html),
                body_text: text.or(existing.body_text),
                attachments: existing.attachments,
                tags: existing.tags,
            };
            let updated = state
                .store
                .update_draft(draft_id, actor.account_id, &draft)
                .map_err(|error| aux::store_error("could not save the draft", error))?;
            if !updated {
                // The row vanished between the read and the write (concurrent
                // delete): the same answer as never having had it.
                return Err(format!("draft {draft_id} not found"));
            }
            draft_id.to_string()
        }
        None => {
            let public_id = pigeon_api::ids::gen(pigeon_api::ids::DRF);
            let draft = NewDraft {
                from_addr: actor.email.to_string(),
                to_addrs: to.take().unwrap_or_default(),
                cc_addrs: cc.take().unwrap_or_default(),
                bcc_addrs: Vec::new(),
                subject,
                body_html: html,
                body_text: text,
                attachments: Vec::new(),
                tags: Vec::new(),
            };
            state
                .store
                .create_draft(actor.account_id, &public_id, &draft)
                .map_err(|error| aux::store_error("could not save the draft", error))?;
            public_id
        }
    };

    let saved = state
        .store
        .get_draft(&draft_id, actor.account_id)
        .map_err(|error| aux::store_error("could not read the saved draft", error))?
        .ok_or_else(|| format!("draft {draft_id} not found after saving it"))?;
    Ok(serde_json::json!({
        "draft_id": draft_id,
        "from": saved.from_addr,
        "to": saved.to_addrs,
        "cc": saved.cc_addrs,
        "subject": saved.subject.unwrap_or_default(),
        "updated_at": saved.updated_at,
    })
    .to_string())
}

/// `draft_list` — one page of drafts, newest save first.
pub fn draft_list(args: &serde_json::Value, state: &McpState) -> Result<String, String> {
    let actor = aux::actor(state)?;
    let limit = aux::optional_i64(args, "limit")?
        .unwrap_or(50)
        .clamp(1, MAX_DRAFT_PAGE);
    let offset = aux::optional_i64(args, "offset")?.unwrap_or(0).max(0);
    let drafts = state
        .store
        .list_drafts(actor.account_id, limit, offset)
        .map_err(|error| aux::store_error("could not list the drafts", error))?;
    let total = state
        .store
        .count_drafts(actor.account_id)
        .map_err(|error| aux::store_error("could not count the drafts", error))?;
    Ok(serde_json::json!({
        "items": drafts.iter().map(draft_json).collect::<Vec<_>>(),
        "count": drafts.len(),
        "total": total,
    })
    .to_string())
}

/// `draft_send` — hand a saved draft to the send pipeline.
///
/// The delivery pipeline is the same `send::accept` path the HTTP API uses;
/// the draft is **kept**: dropping it would destroy mail that was never sent.
pub fn draft_send(args: &serde_json::Value, state: &McpState) -> Result<String, String> {
    let actor = aux::actor(state)?;
    let draft_id = aux::required_str(args, "draft_id")?;
    let draft = state
        .store
        .get_draft(draft_id, actor.account_id)
        .map_err(|error| aux::store_error("could not read the draft", error))?
        .ok_or_else(|| format!("draft {draft_id} not found"))?;
    if draft.to_addrs.is_empty() {
        return Err(format!(
            "draft {draft_id} has no recipients: save it with `to` before sending"
        ));
    }
    // The real pipeline: the draft is handed to the same send path the HTTP
    // API uses (quota, validation, sealing, queueing). The draft is **kept**:
    // dropping it would destroy mail that was never sent.
    let app = aux::app_state(state)?;
    let context = aux::pipeline_context(actor.account_id);
    let request = pigeon_api::models::SendRequest {
        from: actor.email.to_string(),
        to: draft.to_addrs.iter().map(ToString::to_string).collect(),
        cc: draft.cc_addrs.iter().map(ToString::to_string).collect(),
        bcc: Vec::new(),
        reply_to: None,
        subject: draft.subject.clone(),
        html: draft.body_html.clone(),
        text: draft.body_text.clone(),
        headers: Default::default(),
        attachments: Vec::new(),
        tags: Vec::new(),
        template_id: None,
        variables: Default::default(),
        scheduled_at: None,
        idempotency_key: None,
    };
    let accepted = pigeon_api::handlers::send_email_pipeline(&app, &context, &request)
        .map_err(|problem| format!("send refused: {}", problem.detail))?;
    aux::audit(state, "draft.send", &accepted.id);
    Ok(serde_json::json!({
        "draft_id": draft_id,
        "email_id": accepted.id,
        "status": accepted.status.as_str(),
        "e2e": accepted.e2e,
        "to": draft.to_addrs,
        "subject": draft.subject.unwrap_or_default(),
    })
    .to_string())
}

/// `export_message` — back up one message as its original RFC822 document.
///
/// The account's own rows only, either id shape, decrypted with the stored
/// content key — the same bytes `GET /v1/messages/{id}/export` returns.
pub fn export_message(args: &serde_json::Value, state: &McpState) -> Result<String, String> {
    let actor = aux::actor(state)?;
    // The lifecycle id send_email returns is accepted here too, so the
    // send → export flow uses the id the caller already holds (same
    // resolution get_message uses).
    let row_id = resolve_message_row(state, &actor, aux::required_str(args, "id")?)?;
    let opened = decrypt_owned_message(state, &actor, row_id)?;
    let eml = String::from_utf8_lossy(&opened.document).into_owned();
    aux::audit(state, "message.export", &aux::message_public_id(row_id));
    Ok(serde_json::json!({
        "id": aux::message_public_id(opened.message.id),
        "format": "rfc822",
        "bytes": opened.document.len(),
        "eml": eml,
    })
    .to_string())
}

/// The refusal for an archive that outgrows the single-response cap.
fn archive_too_large(folder: MessageFolder, bytes: usize, cap: usize) -> String {
    let cap_text = if cap >= 1024 * 1024 {
        format!("{} MiB", cap / (1024 * 1024))
    } else {
        format!("{cap} bytes")
    };
    format!(
        "folder {} backup is {bytes} bytes, over the {cap_text} single-response cap; use the HTTP streaming export (GET /v1/messages/export?folder={}) instead",
        folder.as_str(),
        folder.as_str()
    )
}

/// `export_folder` — back up a whole folder as one mbox archive.
pub fn export_folder(args: &serde_json::Value, state: &McpState) -> Result<String, String> {
    export_folder_with(args, state, MAX_ARCHIVE_BYTES, &mut |key, sealed, aad| {
        pigeon_crypto::open_content(key, sealed, aad)
            .map_err(|error| format!("could not open a message body: {error}"))
    })
}

/// [`export_folder`] with the response cap and decrypt step injected.
///
/// The integration test drives this loop with a small cap and a counting
/// decrypt closure; production always goes through [`export_folder`] with the
/// 512 MiB cap.
#[doc(hidden)]
pub fn export_folder_with(
    args: &serde_json::Value,
    state: &McpState,
    max_archive_bytes: usize,
    open_body: OpenBody<'_>,
) -> Result<String, String> {
    let actor = aux::actor(state)?;
    let raw_folder = aux::required_str(args, "folder")?;
    let folder = MessageFolder::parse(raw_folder).ok_or_else(|| {
        format!("`folder` must be one of inbox|sent|spam|trash, got {raw_folder:?}")
    })?;
    let mut archive: Vec<u8> = Vec::new();
    let mut count = 0usize;
    let mut skipped = 0usize;
    let mut offset = 0i64;
    loop {
        let rows = state
            .store
            .list_folder(actor.account_id, folder, 100, offset)
            .map_err(|error| aux::store_error("could not read the folder", error))?;
        if rows.is_empty() {
            break;
        }
        for row in rows {
            let public_id = aux::message_public_id(row.id);
            let stored = match aux::api_db(state)?
                .message_by_public_id(actor.account_id, &public_id)
            {
                Ok(Some(stored)) => stored,
                Ok(None) => {
                    skipped += 1;
                    continue;
                }
                Err(error) => return Err(aux::store_error("could not resolve a message", error)),
            };
            let aad = format!("account:{}:message:{}", actor.account_id, row.id);
            let key = match stored.wrapped_key.as_ref() {
                Some(wrapped) => match state.master_key.unwrap_content_key(wrapped, aad.as_bytes())
                {
                    Ok(key) => key,
                    Err(error) => return Err(format!("could not unwrap the content key: {error}")),
                },
                None => {
                    skipped += 1;
                    continue;
                }
            };
            let document = open_body(&key, &stored.sealed_body, aad.as_bytes())?;
            // Byte-faithful: escape at the byte level so 8-bit bodies
            // round-trip; the archive travels base64-encoded.
            archive.extend_from_slice(
                format!("From {} {}\n", row.from_addr, row.created_at).as_bytes(),
            );
            archive.extend_from_slice(&pigeon_api::mime::mbox_escape_bytes(&document));
            if archive.last().copied().is_some_and(|b| b != b'\n') {
                archive.push(b'\n');
            }
            archive.push(b'\n');
            count += 1;
            // Enforce the cap on the running size. The archive is materialised
            // in this process (and then base64-encoded), so waiting until every
            // message was decrypted would already have spent the memory the
            // guard exists to protect (Gitea #95).
            if archive.len() > max_archive_bytes {
                return Err(archive_too_large(folder, archive.len(), max_archive_bytes));
            }
        }
        offset += 100;
    }
    aux::audit(
        state,
        "message.export",
        &format!("folder={folder} count={count} skipped={skipped}"),
    );
    Ok(serde_json::json!({
        "folder": folder.as_str(),
        "format": "mbox",
        "encoding": "base64",
        "count": count,
        "skipped": skipped,
        "bytes": archive.len(),
        "mbox": base64::engine::general_purpose::STANDARD.encode(archive.as_slice()),
    })
    .to_string())
}

/// `move_message` — move one message to another folder.
///
/// Both id shapes are accepted, resolved the same way [`get_message`] and
/// [`export_message`] resolve them: the mailbox `msg_` form and the lifecycle
/// `eml_` id `send_email`/`draft_send` return — the id an agent holds right
/// after sending and wants to file. Ownership is proved before the write either
/// way, so a foreign id never moves.
pub fn move_message(args: &serde_json::Value, state: &McpState) -> Result<String, String> {
    let actor = aux::actor(state)?;
    let row_id = resolve_message_row(state, &actor, aux::required_str(args, "message_id")?)?;
    let raw_folder = aux::required_str(args, "folder")?;
    let folder = MessageFolder::parse(raw_folder).ok_or_else(|| {
        format!("`folder` must be one of inbox|sent|spam|trash, got {raw_folder:?}")
    })?;
    let message = owned_message(state, &actor, row_id)?;
    state
        .store
        .set_message_folder(row_id, folder)
        .map_err(|error| aux::store_error("could not move the message", error))?;
    aux::audit(
        state,
        "message.update",
        &format!(
            "{} folder={}",
            aux::message_public_id(row_id),
            folder.as_str()
        ),
    );
    Ok(serde_json::json!({
        "message_id": aux::message_public_id(row_id),
        "folder": folder.as_str(),
        "read": message.read_at.is_some(),
    })
    .to_string())
}

/// `mark_read` — mark one message read or unread.
///
/// The same two id shapes [`move_message`] accepts, resolved by the one shared
/// helper, so the two folder tools can never disagree about which message an id
/// names.
pub fn mark_read(args: &serde_json::Value, state: &McpState) -> Result<String, String> {
    let actor = aux::actor(state)?;
    let row_id = resolve_message_row(state, &actor, aux::required_str(args, "message_id")?)?;
    let read = aux::required_bool(args, "read")?;
    let message = owned_message(state, &actor, row_id)?;
    state
        .store
        .set_message_read(row_id, read)
        .map_err(|error| aux::store_error("could not mark the message", error))?;
    aux::audit(
        state,
        "message.update",
        &format!("{} read={read}", aux::message_public_id(row_id)),
    );
    Ok(serde_json::json!({
        "message_id": aux::message_public_id(row_id),
        "read": read,
        "folder": message.folder.as_str(),
    })
    .to_string())
}

/// `get_message` — one owned message, decrypted into a readable view.
///
/// The body read is the same sequence [`export_message`] uses (one shared
/// helper, so the two tools can never decrypt differently): resolve the
/// lifecycle row, unwrap the stored content key, open the sealed document, then
/// split it into the `text`/`html` pair with the API's own reader
/// ([`pigeon_api::mime_read::split_parts`]) — the same conversion the HTTP
/// `?sealed=false` view applies. A part the document does not carry is omitted
/// rather than sent as an empty string.
///
/// Attachments follow the HTTP detail read (Gitea #150 S6/S10): the stored rows
/// are listed with the metadata a download needs, `skipped_parts` says whether
/// the size policy dropped any, and a **historical** inbound message — sealed
/// before inbound extraction existed — is scanned right here, on this
/// authorized read, so the owner's existing mail becomes downloadable without a
/// migration.
pub fn get_message(args: &serde_json::Value, state: &McpState) -> Result<String, String> {
    let actor = aux::actor(state)?;
    let raw_id = aux::required_str(args, "id")?;
    let row_id = resolve_message_row(state, &actor, raw_id)?;
    let api_db = aux::api_db(state)?;
    let opened = decrypt_owned_message(state, &actor, row_id)?;
    let (text, html) = pigeon_api::mime_read::split_parts(&opened.document);
    // Before the list is built: a historical message's first read is the one
    // that stores its parts, so the caller sees them in this same response.
    lazy_extract_attachments(&api_db, &actor, &opened);
    let attachments = attachment_metadata(&api_db, opened.message.id)?;
    let skipped_parts = skipped_parts(&api_db, opened.message.id)?;
    let message = opened.message;
    let mut view = serde_json::json!({
        "id": aux::message_public_id(message.id),
        "from": message.from_addr.to_string(),
        "to": message.to_addrs.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "subject": message.subject,
        "direction": if message.direction == pigeon_core::Direction::In { "inbound" } else { "outbound" },
        "folder": message.folder.as_str(),
        "read": message.read_at.is_some(),
        "created_at": message.created_at,
        "attachments": attachments,
        "skipped_parts": skipped_parts,
    });
    if let Some(object) = view.as_object_mut() {
        if let Some(text) = text {
            object.insert("text".to_string(), serde_json::Value::String(text));
        }
        if let Some(html) = html {
            object.insert("html".to_string(), serde_json::Value::String(html));
        }
    }
    Ok(view.to_string())
}

/// `download_attachment` — one stored attachment of an owned message, as base64.
///
/// The message is opened with the same sequence [`get_message`] uses, so the key
/// that reads the body is exactly the key that fetches its parts: ownership is
/// proved first (a foreign id never reaches the master key), then the content
/// key opens both the document and every attachment blob stored under the
/// message's own AAD. A historical inbound message is extracted on this read too
/// — the same switch `get_message` flips — so an agent that already holds an
/// `atc_…` id from an earlier listing can fetch it directly.
///
/// The payload travels base64 inside the JSON result because MCP text content is
/// UTF-8: the bytes are the sender's own, and the metadata (`filename`,
/// `content_type`, `size`) is the row's, so a client can save the file under its
/// real name and type. The sealed envelope is never returned.
pub fn download_attachment(args: &serde_json::Value, state: &McpState) -> Result<String, String> {
    let actor = aux::actor(state)?;
    // `message_id` is the documented name; `id` is accepted because that is the
    // field `get_message` answers with, so a caller can pass its result through.
    let raw_message_id = aux::optional_str(args, "message_id")
        .or_else(|| aux::optional_str(args, "id"))
        .ok_or_else(|| {
            "missing `message_id` (the `id` get_message returned is accepted too)".to_string()
        })?;
    let raw_attachment_id = aux::required_str(args, "attachment_id")?;
    let attachment_id = attachment_row_id(raw_attachment_id)?;
    let row_id = resolve_message_row(state, &actor, raw_message_id)?;
    let api_db = aux::api_db(state)?;
    let opened = decrypt_owned_message(state, &actor, row_id)?;
    lazy_extract_attachments(&api_db, &actor, &opened);
    let Some(attachment) = api_db
        .attachment(opened.message.id, attachment_id)
        .map_err(|error| aux::store_error("could not read the attachment", error))?
    else {
        return Err(format!(
            "attachment {raw_attachment_id} not found on message {}",
            aux::message_public_id(opened.message.id)
        ));
    };
    // The AAD the row was sealed under: account, message, ordinal, filename. The
    // ordinal is the effective one, so a row written before `0023` opens too.
    let attachment_aad = pigeon_api::aad::attachment(
        actor.account_id,
        opened.message.id,
        attachment.ordinal.max(0) as usize,
        &attachment.filename,
    );
    let bytes = pigeon_crypto::open_content(
        &opened.content_key,
        &attachment.sealed_content,
        attachment_aad.as_bytes(),
    )
    .map_err(|error| format!("could not open the attachment: {error}"))?;
    let content_type = attachment_content_type(&attachment.content_type);
    Ok(serde_json::json!({
        "message_id": aux::message_public_id(opened.message.id),
        "attachment_id": attachment.public_id,
        "filename": attachment.filename,
        "content_type": content_type,
        "size": bytes.len(),
        "encoding": "base64",
        "base64": base64::engine::general_purpose::STANDARD.encode(&bytes),
    })
    .to_string())
}

/// Resolve a caller-supplied id to the row it names.
///
/// Both id shapes resolve: the mailbox `msg_` form (a derived row id) and the
/// `eml_` lifecycle id `send_email` itself returns. A lifecycle id is resolved
/// through the lifecycle table **first**, because a generated id is hex too and
/// would otherwise be misread as a row id — the reason a just-sent message was
/// unreadable. The derived `eml_{row:08x}` alias keeps working as the fallback.
fn resolve_message_row(state: &McpState, actor: &aux::Actor, raw_id: &str) -> Result<i64, String> {
    let trimmed = raw_id.trim();
    if trimmed.starts_with(pigeon_api::ids::EML) {
        if let Some(stored) = aux::api_db(state)?
            .email_by_public_id(actor.account_id, trimmed)
            .map_err(|error| aux::store_error("could not resolve the message", error))?
        {
            return Ok(stored.message_id);
        }
        if let Ok(row_id) = aux::message_row_id(trimmed) {
            return Ok(row_id);
        }
        return Err(format!("message {trimmed} not found"));
    }
    aux::message_row_id(raw_id)
}

/// One owned message, opened: the row, its plaintext document and the content
/// key that opens both the body and every attachment blob stored for it.
pub struct OpenedMessage {
    pub message: MessageRow,
    pub document: Vec<u8>,
    /// The unwrapped content key. Kept because the attachment rows are sealed
    /// under it: a second unwrap for the same read would pay the master-key
    /// work twice and could disagree with the key the body was opened with.
    pub content_key: [u8; 32],
}

/// Resolve, prove ownership, and decrypt one stored message.
///
/// The one wiring behind every body-reading tool: the ownership check runs
/// first (a foreign id must never reach the master key), then the lifecycle row
/// supplies the wrapped content key, and the sealed document is opened with the
/// message's own associated data. Returns the row, the plaintext document and
/// the key, so attachment reads reuse the one unwrap this read already paid.
pub fn decrypt_owned_message(
    state: &McpState,
    actor: &aux::Actor,
    row_id: i64,
) -> Result<OpenedMessage, String> {
    let message = owned_message(state, actor, row_id)?;
    let aad = format!("account:{}:message:{}", actor.account_id, message.id);
    let stored = aux::api_db(state)?
        .message_by_public_id(actor.account_id, &aux::message_public_id(row_id))
        .map_err(|error| aux::store_error("could not resolve the message", error))?
        .ok_or_else(|| {
            format!(
                "message {} has no lifecycle row to decrypt with",
                aux::message_public_id(row_id)
            )
        })?;
    let key = state
        .master_key
        .unwrap_content_key(
            stored.wrapped_key.as_ref().ok_or_else(|| {
                format!(
                    "message {} has no wrapped content key",
                    aux::message_public_id(row_id)
                )
            })?,
            aad.as_bytes(),
        )
        .map_err(|error| format!("could not unwrap the content key: {error}"))?;
    let document = pigeon_crypto::open_content(&key, &stored.sealed_body, aad.as_bytes())
        .map_err(|error| format!("could not open the message body: {error}"))?;
    Ok(OpenedMessage {
        message,
        document,
        content_key: key,
    })
}

// ---------------------------------------------------------------- helpers

/// Extract and store the attachments of a **historical** inbound message.
///
/// The MCP mirror of the HTTP detail read's lazy extraction (Gitea #150 S10),
/// through the same shared helper: a message that arrived before inbound
/// extraction existed has its document sealed and no rows, so the first
/// `decrypt`-authorized read runs the scan here. Outbound mail was scanned by the
/// send path that wrote it, and a message whose scan already completed costs one
/// marker query — [`pigeon_api::attachments::extract_missing`] never re-parses
/// it, so repeated reads cannot duplicate a part.
///
/// Failure is not fatal to the read: the attachment list stays as it was and the
/// body is still returned, and the next authorized read retries. Denying an
/// agent its mail because a part could not be stored would be the worse outcome.
///
/// A failure is remembered in the shared [`pigeon_api::extraction_cooldown`]
/// policy instead of being retried on every read — the same windows, for the
/// same reason, as the HTTP detail read (Gitea #190 S5, #192 S3/S5):
/// `get_message`/`download_attachment` are exactly as expensive to fail as the
/// HTTP read, and an agent that retries a broken message in a loop must not pay
/// the parse and the re-seal each time.
fn lazy_extract_attachments(api_db: &ApiDb, actor: &aux::Actor, opened: &OpenedMessage) {
    if opened.message.direction != pigeon_core::Direction::In {
        return;
    }
    lazy_extract_attachments_with(actor.account_id, opened.message.id, || {
        pigeon_api::attachments::extract_missing(
            api_db,
            actor.account_id,
            opened.message.id,
            &opened.content_key,
            &opened.document,
        )
    });
}

/// [`lazy_extract_attachments`] with the scan injected.
///
/// The tests drive this seam with a closure that fails the way a store write
/// fails (a read-only database, a full disk, `SQLITE_BUSY`), because the
/// behaviour worth pinning — one attempt per cooldown window — belongs to this
/// wrapper rather than to the parser. Production always goes through
/// [`lazy_extract_attachments`].
fn lazy_extract_attachments_with(
    account_id: i64,
    message_id: i64,
    extract: impl FnOnce() -> Result<pigeon_api::attachments::AttachmentExtraction, StoreError>,
) {
    if extraction_cooldown::check(account_id, message_id).is_some() {
        // Inside the window: answer from the rows already stored. The shared
        // check already emitted the one debug line for this suppressed read;
        // the attempt that opened the window logged the failure once, so a
        // broken write does not become a warning per tool call.
        return;
    }
    match extract() {
        Ok(outcome) => {
            // The scan wrote, so nothing is owed: the next read runs it again
            // (which for a completed message is one marker query).
            extraction_cooldown::clear(account_id, message_id);
            if outcome.scanned {
                tracing::debug!(
                    message_id = message_id,
                    stored = outcome.stored,
                    skipped_parts = outcome.skipped_parts,
                    "lazily extracted the attachments of a historical inbound message"
                );
            }
        }
        Err(error) => {
            let class = FailureClass::classify(&error);
            extraction_cooldown::record(account_id, message_id, class);
            tracing::warn!(
                %error,
                message_id = message_id,
                "could not lazily extract the attachments; the read continues without them and the scan retries after the cooldown"
            );
        }
    }
}

/// The stored parts of one message, as the metadata a download needs.
///
/// `ordinal` is the effective one (the value the blob's AAD binds), so a client
/// that lists and then downloads refers to the same position the row was sealed
/// under.
fn attachment_metadata(api_db: &ApiDb, message_id: i64) -> Result<Vec<serde_json::Value>, String> {
    let rows = api_db
        .attachments_for(message_id)
        .map_err(|error| aux::store_error("could not list the attachments", error))?;
    Ok(rows
        .into_iter()
        .map(|row| {
            serde_json::json!({
                "id": row.public_id,
                "filename": row.filename,
                "size": row.size,
                "content_type": attachment_content_type(&row.content_type),
                "ordinal": row.ordinal,
            })
        })
        .collect())
}

/// Parts the size policy dropped from one message, as a previous scan recorded
/// them (Gitea #150 R3). An unscanned message has dropped nothing, so `0` is the
/// truthful answer there too.
fn skipped_parts(api_db: &ApiDb, message_id: i64) -> Result<i64, String> {
    Ok(api_db
        .attachment_scan(message_id)
        .map_err(|error| aux::store_error("could not read the attachment scan", error))?
        .map(|scan| scan.skipped_parts)
        .unwrap_or(0))
}

/// The media type to report for a stored part.
///
/// A row written before `attachments.content_type` existed carries the
/// migration's default; a blank value is treated the same way, because the type
/// a reader had to assume for it is the only honest answer.
fn attachment_content_type(stored: &str) -> String {
    if stored.trim().is_empty() {
        pigeon_api::db::DEFAULT_ATTACHMENT_CONTENT_TYPE.to_string()
    } else {
        stored.to_string()
    }
}

/// Resolve an `atc_…` id to the row id the database uses.
fn attachment_row_id(raw: &str) -> Result<i64, String> {
    let trimmed = raw.trim();
    if !pigeon_api::ids::is_well_formed(trimmed, pigeon_api::ids::ATC) {
        return Err(format!(
            "{raw:?} is not an attachment id (expected atc_… as get_message lists it)"
        ));
    }
    i64::from_str_radix(&trimmed[pigeon_api::ids::ATC.len()..], 16)
        .map_err(|_| format!("{raw:?} is not an attachment id"))
}

/// Load a message and prove it belongs to the acting account.
fn owned_message(state: &McpState, actor: &aux::Actor, row_id: i64) -> Result<MessageRow, String> {
    let message = state
        .store
        .get_message(row_id)
        .map_err(|error| match error {
            StoreError::NotFound => format!("message {} not found", aux::message_public_id(row_id)),
            other => aux::store_error("could not read the message", other),
        })?;
    if message.account_id != actor.account_id {
        return Err(format!(
            "message {} belongs to another account",
            aux::message_public_id(row_id)
        ));
    }
    Ok(message)
}

fn draft_json(draft: &DraftRow) -> serde_json::Value {
    serde_json::json!({
        "id": draft.public_id,
        "subject": draft.subject.clone().unwrap_or_default(),
        "to": draft.to_addrs,
        "updated_at": draft.updated_at,
    })
}

/// Parse an optional address list into the canonical form the store writes.
fn normalize_addresses(
    args: &serde_json::Value,
    field: &str,
) -> Result<Option<Vec<String>>, String> {
    let Some(raw) = aux::optional_strings(args, field)? else {
        return Ok(None);
    };
    let addresses = aux::parse_addresses(&raw, field)?;
    Ok(Some(
        addresses
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
    ))
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::time::{Duration, Instant};

    use super::*;
    use pigeon_api::attachments::AttachmentExtraction;
    use pigeon_api::extraction_cooldown::{
        self, FailureClass, PERMANENT_COOLDOWN, TRANSIENT_COOLDOWN,
    };

    /// A permanent failure: the store will not heal on the next read.
    fn store_write_failure() -> StoreError {
        StoreError::Corrupt("the attachment rows could not be written".to_string())
    }

    /// A transient failure: a lock message wrapped in `Corrupt`, the shape this
    /// crate can build without a direct rusqlite dependency.
    fn store_lock_failure() -> StoreError {
        StoreError::Corrupt("database is locked".to_string())
    }

    #[test]
    fn a_failed_extraction_is_not_retried_inside_the_cooldown() {
        let account_id = 90_001;
        let message_id = 9_001;
        let attempts = Cell::new(0usize);
        let failing = || {
            attempts.set(attempts.get() + 1);
            Err::<AttachmentExtraction, StoreError>(store_write_failure())
        };

        lazy_extract_attachments_with(account_id, message_id, failing);
        // The second authorized read lands inside the 60 s window: it answers
        // from the rows already stored instead of decrypting, parsing and
        // re-sealing the same document only to fail at the same write.
        lazy_extract_attachments_with(account_id, message_id, failing);

        assert_eq!(
            attempts.get(),
            1,
            "the cooldown must suppress the second scan"
        );
        extraction_cooldown::clear(account_id, message_id);
    }

    #[test]
    fn a_transient_failure_opens_a_short_window() {
        let account_id = 90_010;
        let message_id = 9_010;
        let attempts = Cell::new(0usize);
        let failing = || {
            attempts.set(attempts.get() + 1);
            Err::<AttachmentExtraction, StoreError>(store_lock_failure())
        };

        lazy_extract_attachments_with(account_id, message_id, failing);
        assert_eq!(attempts.get(), 1);
        let active = extraction_cooldown::check(account_id, message_id)
            .expect("a transient failure opens a window");
        assert_eq!(active.class, FailureClass::Transient);
        assert!(active.remaining <= TRANSIENT_COOLDOWN);
        assert_eq!(TRANSIENT_COOLDOWN, Duration::from_secs(5));

        extraction_cooldown::record_at(
            account_id,
            message_id,
            FailureClass::Transient,
            Instant::now() - Duration::from_secs(2),
        );
        lazy_extract_attachments_with(account_id, message_id, failing);
        assert_eq!(attempts.get(), 1, "2 s into a 5 s window is suppressed");

        extraction_cooldown::record_at(
            account_id,
            message_id,
            FailureClass::Transient,
            Instant::now() - Duration::from_secs(6),
        );
        lazy_extract_attachments_with(account_id, message_id, failing);
        assert_eq!(attempts.get(), 2, "6 s into a 5 s window retries");
        extraction_cooldown::clear(account_id, message_id);
    }

    #[test]
    fn a_permanent_failure_keeps_the_full_window() {
        let account_id = 90_011;
        let message_id = 9_011;
        let attempts = Cell::new(0usize);
        let failing = || {
            attempts.set(attempts.get() + 1);
            Err::<AttachmentExtraction, StoreError>(store_write_failure())
        };

        lazy_extract_attachments_with(account_id, message_id, failing);
        assert_eq!(attempts.get(), 1);
        let active = extraction_cooldown::check(account_id, message_id)
            .expect("a permanent failure opens a window");
        assert_eq!(active.class, FailureClass::Permanent);
        assert!(active.remaining > Duration::from_secs(55));
        assert_eq!(PERMANENT_COOLDOWN, Duration::from_secs(60));

        extraction_cooldown::record_at(
            account_id,
            message_id,
            FailureClass::Permanent,
            Instant::now() - Duration::from_secs(30),
        );
        lazy_extract_attachments_with(account_id, message_id, failing);
        assert_eq!(attempts.get(), 1, "30 s into a 60 s window is suppressed");

        extraction_cooldown::record_at(
            account_id,
            message_id,
            FailureClass::Permanent,
            Instant::now() - Duration::from_secs(61),
        );
        lazy_extract_attachments_with(account_id, message_id, failing);
        assert_eq!(attempts.get(), 2, "61 s into a 60 s window retries");
        extraction_cooldown::clear(account_id, message_id);
    }

    #[test]
    fn a_failure_older_than_the_cooldown_is_retried() {
        let account_id = 90_002;
        let message_id = 9_002;
        // A window that already closed: the memo suppresses repeated work after
        // a failure, never the retry that follows the cooldown.
        extraction_cooldown::record_at(
            account_id,
            message_id,
            FailureClass::Permanent,
            Instant::now() - PERMANENT_COOLDOWN - Duration::from_secs(1),
        );
        assert!(extraction_cooldown::check(account_id, message_id).is_none());

        let attempts = Cell::new(0usize);
        let failing = || {
            attempts.set(attempts.get() + 1);
            Err::<AttachmentExtraction, StoreError>(store_write_failure())
        };
        lazy_extract_attachments_with(account_id, message_id, failing);

        assert_eq!(attempts.get(), 1, "a closed window retries the scan");
        extraction_cooldown::clear(account_id, message_id);
    }

    #[test]
    fn a_successful_extraction_is_not_memoized() {
        let account_id = 90_003;
        let message_id = 9_003;
        let attempts = Cell::new(0usize);
        let succeeding = || {
            attempts.set(attempts.get() + 1);
            Ok::<_, StoreError>(AttachmentExtraction {
                scanned: false,
                stored: 0,
                skipped_parts: 0,
            })
        };

        lazy_extract_attachments_with(account_id, message_id, succeeding);
        lazy_extract_attachments_with(account_id, message_id, succeeding);

        // A read of an already-scanned message costs one marker query: there is
        // nothing to suppress, so nothing is remembered.
        assert_eq!(attempts.get(), 2);
        assert!(extraction_cooldown::check(account_id, message_id).is_none());
    }

    #[test]
    fn a_success_clears_the_memo() {
        let account_id = 90_006;
        let message_id = 9_006;
        let attempts = Cell::new(0usize);
        let failing = || {
            attempts.set(attempts.get() + 1);
            Err::<AttachmentExtraction, StoreError>(store_write_failure())
        };
        lazy_extract_attachments_with(account_id, message_id, failing);
        assert!(extraction_cooldown::check(account_id, message_id).is_some());

        // Backdate past the window so the next read is allowed to retry; its
        // success must clear the memo.
        extraction_cooldown::record_at(
            account_id,
            message_id,
            FailureClass::Permanent,
            Instant::now() - PERMANENT_COOLDOWN - Duration::from_secs(1),
        );
        let succeeding = || {
            attempts.set(attempts.get() + 1);
            Ok::<_, StoreError>(AttachmentExtraction {
                scanned: true,
                stored: 1,
                skipped_parts: 0,
            })
        };
        lazy_extract_attachments_with(account_id, message_id, succeeding);
        assert_eq!(attempts.get(), 2);
        assert!(
            extraction_cooldown::check(account_id, message_id).is_none(),
            "a success leaves no stale cooldown behind"
        );
    }

    #[test]
    fn the_window_is_keyed_by_account_and_message() {
        let account_id = 90_004;
        let message_id = 9_004;
        extraction_cooldown::record(account_id, message_id, FailureClass::Permanent);

        // Neither another message nor the same id in another account inherits
        // the window.
        assert!(extraction_cooldown::check(account_id, message_id + 1).is_none());
        assert!(extraction_cooldown::check(account_id + 1, message_id).is_none());
        assert!(extraction_cooldown::check(account_id, message_id).is_some());

        let attempts = Cell::new(0usize);
        for (account, message) in [(account_id, message_id + 1), (account_id + 1, message_id)] {
            lazy_extract_attachments_with(account, message, || {
                attempts.set(attempts.get() + 1);
                Ok::<_, StoreError>(AttachmentExtraction::default())
            });
        }
        assert_eq!(attempts.get(), 2, "neither other key inherits the window");

        extraction_cooldown::clear(account_id, message_id);
        assert!(extraction_cooldown::check(account_id, message_id).is_none());
    }

    #[test]
    fn the_cooldown_policy_is_the_shared_one() {
        // The production half of this file must not define its own duration
        // literals or memo: the shared module is the one definition (Gitea #192
        // S5).
        let production = include_str!("mail.rs")
            .split("#[cfg(test)]")
            .next()
            .expect("production source");
        for forbidden in [
            "EXTRACTION_FAILURE_COOLDOWN",
            "EXTRACTION_FAILURES",
            "from_secs(60)",
            "from_secs(5)",
            "LazyLock<Mutex<HashMap",
        ] {
            assert!(
                !production.contains(forbidden),
                "pigeon-mcp must not duplicate the cooldown policy: found {forbidden:?}"
            );
        }

        // And the wrapper consults the shared memo: a window opened through the
        // shared API suppresses the MCP path.
        let account_id = 90_005;
        let message_id = 9_005;
        extraction_cooldown::record(account_id, message_id, FailureClass::Permanent);
        let attempts = Cell::new(0usize);
        lazy_extract_attachments_with(account_id, message_id, || {
            attempts.set(attempts.get() + 1);
            Ok::<_, StoreError>(AttachmentExtraction::default())
        });
        assert_eq!(
            attempts.get(),
            0,
            "the MCP path must consult the shared memo"
        );
        extraction_cooldown::clear(account_id, message_id);
    }
}
