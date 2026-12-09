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
    let (message, document) = decrypt_owned_message(state, &actor, row_id)?;
    let eml = String::from_utf8_lossy(&document).into_owned();
    aux::audit(state, "message.export", &aux::message_public_id(row_id));
    Ok(serde_json::json!({
        "id": aux::message_public_id(message.id),
        "format": "rfc822",
        "bytes": document.len(),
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
pub fn get_message(args: &serde_json::Value, state: &McpState) -> Result<String, String> {
    let actor = aux::actor(state)?;
    let raw_id = aux::required_str(args, "id")?;
    let row_id = resolve_message_row(state, &actor, raw_id)?;
    let (message, document) = decrypt_owned_message(state, &actor, row_id)?;
    let (text, html) = pigeon_api::mime_read::split_parts(&document);
    let mut view = serde_json::json!({
        "id": aux::message_public_id(message.id),
        "from": message.from_addr.to_string(),
        "to": message.to_addrs.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "subject": message.subject,
        "direction": if message.direction == pigeon_core::Direction::In { "inbound" } else { "outbound" },
        "folder": message.folder.as_str(),
        "read": message.read_at.is_some(),
        "created_at": message.created_at,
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

/// Resolve, prove ownership, and decrypt one stored message.
///
/// The one wiring behind both body-reading tools: the ownership check runs
/// first (a foreign id must never reach the master key), then the lifecycle row
/// supplies the wrapped content key, and the sealed document is opened with the
/// message's own associated data. Returns the row and the plaintext document.
pub fn decrypt_owned_message(
    state: &McpState,
    actor: &aux::Actor,
    row_id: i64,
) -> Result<(MessageRow, Vec<u8>), String> {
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
    Ok((message, document))
}

// ---------------------------------------------------------------- helpers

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
