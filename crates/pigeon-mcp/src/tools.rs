//! Tool definitions and dispatch for the MCP server.
//!
//! The tool surface mirrors the HTTP API, so an agent can operate a whole
//! deployment — not just send and read. Every tool is a thin wrapper: the same
//! store, the same master key, the same rules, and an audit row on every write.
//!
//! Groups, in the order `tools/list` returns them:
//!
//! 1. **messaging** — send, read, list, attachments, templates, webhooks;
//! 2. **organizations** — create one, list members, invite, create a member;
//! 3. **catch-all** — route or discard mail for unknown local parts, with several
//!    assignees and a per-member pause;
//! 4. **sender aliases** — a secondary address a team shares to send and receive;
//! 5. **drafts** — save, list, send;
//! 6. **folders** — move a message, mark it read;
//! 7. **domains** — add one, get its DNS records;
//! 8. **suppressions** — list, add, remove the addresses never to mail again;
//! 9. **API keys** — create, list (metadata only), revoke;
//! 10. **account settings** — read and set the trash retention window.

use crate::{admin, aliases, aux, domains, mail, org, McpState};
use pigeon_core::types::MessageFolder;
use store::Storage;

/// A tool definition (name, description, JSON Schema for input).
pub struct Tool {
    pub name: &'static str,
    pub description: &'static str,
    pub input_schema: serde_json::Value,
}

/// All tools this MCP server exposes.
pub fn all_tools() -> Vec<serde_json::Value> {
    tools()
        .into_iter()
        .map(|t| {
            serde_json::json!({
                "name": t.name,
                "description": t.description,
                "inputSchema": t.input_schema
            })
        })
        .collect()
}

fn tools() -> Vec<Tool> {
    vec![
        // ------------------------------------------------------ messaging
        Tool {
            name: "send_email",
            description: "Send an email. Returns 202 with the email id and status.",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["to", "subject", "text"],
                "properties": {
                    "from": { "type": "string", "description": "Sender address (optional, defaults to the account address)" },
                    "to": { "type": "array", "items": { "type": "string" }, "description": "Recipient addresses" },
                    "cc": { "type": "array", "items": { "type": "string" } },
                    "subject": { "type": "string" },
                    "text": { "type": "string", "description": "Plain-text body" },
                    "html": { "type": "string", "description": "HTML body (optional)" },
                    "tags": { "type": "array", "items": { "type": "string" }, "description": "Tags for tracking (optional)" }
                }
            }),
        },
        Tool {
            name: "list_messages",
            description: "List inbound messages (inbox). Returns metadata without bodies.",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "folder": { "type": "string", "enum": ["inbox"], "default": "inbox" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 500, "default": 20 },
                    "offset": { "type": "integer", "minimum": 0, "default": 0 }
                }
            }),
        },
        Tool {
            name: "get_message",
            description: "Get one message by id, decrypted. Returns id, from, to, subject, direction, folder, read, created_at, attachments (id, filename, size, content_type and ordinal of every stored part), skipped_parts (parts the size policy dropped), plus the body: text (plain text) and html, each present only when the message carries it. A historical inbound message is scanned for attachments on this read. Accepts the msg_ id from list_messages or the eml_ id send_email returns.",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["id"],
                "properties": {
                    "id": { "type": "string", "description": "Message id (msg_... or the eml_... id returned by send_email)" }
                }
            }),
        },
        Tool {
            name: "download_attachment",
            description: "Download one attachment of a message, returned as base64 inside JSON: message_id, attachment_id, filename, content_type, size, encoding \"base64\" and the base64 payload. Accepts the same message ids as get_message (msg_... or eml_...) plus the atc_... id get_message lists under attachments. It opens the message with the same content key, so the key that reads the message is the key that fetches its parts; a message that arrived before attachments were stored is extracted on this read. The sealed envelope is never returned.",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["message_id", "attachment_id"],
                "properties": {
                    "message_id": { "type": "string", "description": "Message id (msg_... or the eml_... id returned by send_email); the preferred name" },
                    "id": { "type": "string", "description": "Alias for `message_id`: the `id` get_message answers with. `message_id` is the preferred name" },
                    "attachment_id": { "type": "string", "description": "Attachment id (atc_...) from get_message's attachments list" }
                }
            }),
        },
        Tool {
            name: "export_message",
            description: "Back up one message: the original RFC822 document, decrypted, as EML text. Works for inbound and sent mail.",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["id"],
                "properties": {
                    "id": { "type": "string", "description": "Message id (msg_... or eml_...)" }
                }
            }),
        },
        Tool {
            name: "export_folder",
            description: "Back up a whole folder as one mbox archive (mboxrd). Returns { folder, format, encoding: \"base64\", count, skipped, bytes, mbox } — the mbox field is the archive BASE64-ENCODED (byte-faithful for 8-bit mail); decode it before reading. The archive is built whole in memory and returned in one response: for very large folders prefer the HTTP streaming endpoint (GET /v1/messages/export?folder=…).",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["folder"],
                "properties": {
                    "folder": { "type": "string", "enum": ["inbox", "sent", "spam", "trash"], "description": "Folder to archive" }
                }
            }),
        },
        Tool {
            name: "create_template",
            description: "Create an email template with {{variables}} for reuse.",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["name"],
                "properties": {
                    "name": { "type": "string", "description": "Unique template name" },
                    "subject": { "type": "string", "description": "Subject template with {{vars}}" },
                    "html": { "type": "string" },
                    "text": { "type": "string" }
                }
            }),
        },
        Tool {
            name: "manage_webhooks",
            description: "List, create, or delete webhooks for email events (email.sent, email.delivery_delayed, email.bounced, email.failed, email.received). Create returns the signing secret exactly once.",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": { "type": "string", "enum": ["list", "create", "delete"] },
                    "url": { "type": "string", "description": "Webhook URL, https:// (for create)" },
                    "events": { "type": "array", "items": { "type": "string", "enum": ["email.sent", "email.delivery_delayed", "email.bounced", "email.failed", "email.received"] }, "description": "Event types (for create)" },
                    "id": { "type": "string", "description": "Webhook id (for delete)" }
                }
            }),
        },
        // -------------------------------------------------- organizations
        Tool {
            name: "org_create",
            description: "Create a team organization and make the agent's account its owner; one account belongs to one organization.",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["name"],
                "properties": {
                    "name": { "type": "string", "description": "Organization name, at most 100 characters" }
                }
            }),
        },
        Tool {
            name: "org_members",
            description: "List an organization's members with their email, display name and role; omit org_id to use the agent's own organization.",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "org_id": { "type": "integer", "description": "Organization id (defaults to the agent's own)" }
                }
            }),
        },
        Tool {
            name: "org_invite",
            description: "Mint a one-time invitation token for an address so an existing account can join the organization; returns the token once.",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["org_id", "email", "role"],
                "properties": {
                    "org_id": { "type": "integer" },
                    "email": { "type": "string", "description": "Address being invited" },
                    "role": { "type": "string", "enum": ["admin", "member"], "description": "Role the invitation grants (never owner)" }
                }
            }),
        },
        Tool {
            name: "org_create_member",
            description: "Create a member mailbox in the organization and return its one-time bootstrap token for first login.",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["org_id", "email", "display_name", "role"],
                "properties": {
                    "org_id": { "type": "integer" },
                    "email": { "type": "string", "description": "The member's own address; one address is one mailbox" },
                    "display_name": { "type": "string", "description": "Human name shown in the member list" },
                    "role": { "type": "string", "enum": ["admin", "member"] }
                }
            }),
        },
        // ------------------------------------------------------ catch-all
        Tool {
            name: "catchall_set",
            description: "Set the catch-all decision for a domain (route unknown local parts into every assignee, or discard them) and optionally assign a mailbox that receives a copy. Several mailboxes may hold the same catch-all: call it once per mailbox.",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["domain", "action"],
                "properties": {
                    "domain": { "type": "string", "description": "Domain the rule applies to, e.g. example.com" },
                    "action": { "type": "string", "enum": ["route", "discard"] },
                    "target_email": { "type": "string", "description": "Optional mailbox of that domain to assign a copy to; forbidden for discard. Omitting it keeps the existing assignees" }
                }
            }),
        },
        Tool {
            name: "catchall_list",
            description: "List every catch-all rule with its action and its assignees (each with its own paused flag).",
            input_schema: serde_json::json!({ "type": "object", "properties": {} }),
        },
        Tool {
            name: "catchall_pause",
            description: "Pause the agent's own copy of a catch-all: the domain keeps routing to everybody else. Omit domain when the account holds exactly one.",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "domain": { "type": "string", "description": "Which catch-all to pause (required when the account holds more than one)" }
                }
            }),
        },
        Tool {
            name: "catchall_resume",
            description: "Resume the agent's own copy of a catch-all it paused.",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "domain": { "type": "string", "description": "Which catch-all to resume (required when the account holds more than one)" }
                }
            }),
        },
        // ------------------------------------------------- sender aliases
        Tool {
            name: "alias_list",
            description: "List the sender aliases of the deployment with the accounts that hold each one.",
            input_schema: serde_json::json!({ "type": "object", "properties": {} }),
        },
        Tool {
            name: "alias_create",
            description: "Claim a free address on a served domain as a sender alias. It must not belong to an account nor to another alias.",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["address"],
                "properties": {
                    "address": { "type": "string", "description": "Alias address, e.g. sales@example.com" }
                }
            }),
        },
        Tool {
            name: "alias_assign",
            description: "Let one account send as an alias and receive a copy of its mail; the alias may have several holders.",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["address", "account_email"],
                "properties": {
                    "address": { "type": "string", "description": "Alias address (sales@example.com)" },
                    "account_email": { "type": "string", "description": "Mailbox that receives the copy and may send as the alias" }
                }
            }),
        },
        Tool {
            name: "alias_delete",
            description: "Delete a sender alias and every assignment to it; mail already delivered stays in its mailbox.",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["address"],
                "properties": {
                    "address": { "type": "string", "description": "Alias address to delete" }
                }
            }),
        },
        Tool {
            name: "catchall_delete",
            description: "Delete a domain's catch-all rule, so unknown local parts are refused again.",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["domain"],
                "properties": {
                    "domain": { "type": "string" }
                }
            }),
        },
        // --------------------------------------------------------- drafts
        Tool {
            name: "draft_save",
            description: "Save or update a draft and return its draft_id; pass draft_id to update in place, omit it to create a new one.",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "draft_id": { "type": "string", "description": "Existing draft to update (drf_...); omit to create" },
                    "to": { "type": "array", "items": { "type": "string" }, "description": "Recipient addresses" },
                    "cc": { "type": "array", "items": { "type": "string" } },
                    "subject": { "type": "string" },
                    "text": { "type": "string", "description": "Plain-text body" },
                    "html": { "type": "string", "description": "HTML body" }
                }
            }),
        },
        Tool {
            name: "draft_list",
            description: "List saved drafts with id, subject, recipients and last save time.",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "limit": { "type": "integer", "minimum": 1, "maximum": 100, "default": 50 },
                    "offset": { "type": "integer", "minimum": 0, "default": 0 }
                }
            }),
        },
        Tool {
            name: "draft_send",
            description: "Send a saved draft and return the email id and status.",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["draft_id"],
                "properties": {
                    "draft_id": { "type": "string", "description": "Draft to send (drf_...)" }
                }
            }),
        },
        // -------------------------------------------------------- folders
        Tool {
            name: "move_message",
            description: "Move one message to another folder (inbox, sent, spam, trash).",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["message_id", "folder"],
                "properties": {
                    "message_id": { "type": "string", "description": "Message id (msg_... from list_messages, or the eml_... id returned by send_email/draft_send)" },
                    "folder": { "type": "string", "enum": ["inbox", "sent", "spam", "trash"] }
                }
            }),
        },
        Tool {
            name: "mark_read",
            description: "Mark one message read or unread.",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["message_id", "read"],
                "properties": {
                    "message_id": { "type": "string", "description": "Message id (msg_... from list_messages, or the eml_... id returned by send_email/draft_send)" },
                    "read": { "type": "boolean", "description": "true marks read, false marks unread" }
                }
            }),
        },
        // -------------------------------------------------------- domains
        Tool {
            name: "domain_add",
            description: "Manage a sending domain and return the A/MX/SPF/DKIM/DMARC records to publish in DNS.",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["name"],
                "properties": {
                    "name": { "type": "string", "description": "Fully qualified domain, e.g. example.com" }
                }
            }),
        },
        Tool {
            name: "domain_dns",
            description: "Return the DNS records to publish for a domain that is already managed.",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["domain"],
                "properties": {
                    "domain": { "type": "string", "description": "Domain previously added with domain_add" }
                }
            }),
        },
        // ---------------------------------------------------- suppressions
        Tool {
            name: "suppression_list",
            description: "List the addresses this account never mails again, with the reason each was suppressed.",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "limit": { "type": "integer", "minimum": 1, "maximum": 500, "default": 100 },
                    "offset": { "type": "integer", "minimum": 0, "default": 0 }
                }
            }),
        },
        Tool {
            name: "suppression_add",
            description: "Suppress up to 100 addresses so they are never mailed again; duplicates are ignored.",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["addresses"],
                "properties": {
                    "addresses": { "type": "array", "items": { "type": "string" }, "description": "Addresses to suppress" },
                    "reason": { "type": "string", "enum": ["manual", "bounce", "complaint"], "default": "manual" }
                }
            }),
        },
        Tool {
            name: "suppression_remove",
            description: "Remove one address from the suppression list so it can be mailed again.",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["address"],
                "properties": {
                    "address": { "type": "string" }
                }
            }),
        },
        // ------------------------------------------------------- API keys
        Tool {
            name: "api_key_create",
            description: "Create an API key and return the pk_ value once; only its hash is stored, so it cannot be recovered.",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["name", "scopes"],
                "properties": {
                    "name": { "type": "string", "description": "Label for the key, e.g. `agent-ci`" },
                    "scopes": { "type": "array", "items": { "type": "string", "enum": ["send", "read", "decrypt", "full"] }, "description": "What the key may do; with `read`, `decrypt` (issue #74) lets a key fetch plaintext bodies without the admin surface" },
                    "sandbox": { "type": "boolean", "default": false, "description": "Accept sends that are never delivered" }
                }
            }),
        },
        Tool {
            name: "api_key_list",
            description: "List this account's API keys with metadata only (never key material).",
            input_schema: serde_json::json!({ "type": "object", "properties": {} }),
        },
        Tool {
            name: "api_key_revoke",
            description: "Revoke an API key by its key_ id; the next request using it is refused.",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["key_id"],
                "properties": {
                    "key_id": { "type": "string", "description": "Key id (key_...) from api_key_list or api_key_create" }
                }
            }),
        },
        // ----------------------------------------------- account settings
        Tool {
            name: "account_settings",
            description: "Read the account's mailbox policy: the trash retention in days (0 means trashed mail is kept forever).",
            input_schema: serde_json::json!({ "type": "object", "properties": {} }),
        },
        Tool {
            name: "set_trash_retention",
            description: "Set how many days a message stays in the trash before it is deleted automatically: 0 keeps trashed mail forever, the default is 30, the range is 0-365.",
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["days"],
                "properties": {
                    "days": { "type": "integer", "minimum": 0, "maximum": 365, "description": "Retention window in days (0 = never auto-delete)" }
                }
            }),
        },
    ]
}

/// Dispatch a tools/call request.
pub async fn dispatch(
    name: &str,
    args: &serde_json::Value,
    state: &McpState,
) -> Result<String, String> {
    match name {
        // messaging
        "send_email" => send_email(args, state).await,
        "list_messages" => list_messages(args, state).await,
        "get_message" => mail::get_message(args, state),
        "download_attachment" => mail::download_attachment(args, state),
        "export_message" => mail::export_message(args, state),
        "export_folder" => mail::export_folder(args, state),
        "create_template" => create_template(args, state).await,
        "manage_webhooks" => manage_webhooks(args, state).await,
        // organizations
        "org_create" => org::org_create(args, state),
        "org_members" => org::org_members(args, state),
        "org_invite" => org::org_invite(args, state),
        "org_create_member" => org::org_create_member(args, state),
        // catch-all
        "catchall_set" => org::catchall_set(args, state),
        "catchall_list" => org::catchall_list(args, state),
        "catchall_delete" => org::catchall_delete(args, state),
        "catchall_pause" => org::catchall_pause(args, state),
        "catchall_resume" => org::catchall_resume(args, state),
        // sender aliases
        "alias_list" => aliases::alias_list(args, state),
        "alias_create" => aliases::alias_create(args, state),
        "alias_assign" => aliases::alias_assign(args, state),
        "alias_delete" => aliases::alias_delete(args, state),
        // drafts
        "draft_save" => mail::draft_save(args, state),
        "draft_list" => mail::draft_list(args, state),
        "draft_send" => mail::draft_send(args, state),
        // folders
        "move_message" => mail::move_message(args, state),
        "mark_read" => mail::mark_read(args, state),
        // domains
        "domain_add" => domains::domain_add(args, state),
        "domain_dns" => domains::domain_dns(args, state),
        // suppressions
        "suppression_list" => admin::suppression_list(args, state),
        "suppression_add" => admin::suppression_add(args, state),
        "suppression_remove" => admin::suppression_remove(args, state),
        // API keys
        "api_key_create" => admin::api_key_create(args, state),
        "api_key_list" => admin::api_key_list(args, state),
        "api_key_revoke" => admin::api_key_revoke(args, state),
        // account settings
        "account_settings" => admin::account_settings(args, state),
        "set_trash_retention" => admin::set_trash_retention(args, state),
        _ => Err(format!("unknown tool: {name}")),
    }
}

async fn send_email(args: &serde_json::Value, state: &McpState) -> Result<String, String> {
    // Identity first: the agent may send as its own account or as an alias an
    // administrator assigned to it, and nothing else.
    let actor = aux::actor(state)?;
    let from = match aux::optional_str(args, "from") {
        Some(raw) => aux::parse_email(raw, "from")?,
        None => actor.email.clone(),
    };
    aux::ensure_from_allowed(state, &actor, &from)?;
    let to: Vec<String> = args
        .get("to")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|s| s.as_str().map(String::from))
                .collect()
        })
        .ok_or("missing 'to' array")?;
    let subject = args
        .get("subject")
        .and_then(|s| s.as_str())
        .ok_or("missing 'subject'")?;
    let text = args
        .get("text")
        .and_then(|s| s.as_str())
        .ok_or("missing 'text'")?;
    let html = args.get("html").and_then(|s| s.as_str()).map(String::from);
    let tags: Vec<String> = args
        .get("tags")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|s| s.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let cc: Vec<String> = args
        .get("cc")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|s| s.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();

    // The real pipeline: same quota, validation, sealing, queueing as
    // POST /v1/emails. The MCP actor is the deployment's bootstrap account,
    // so the synthesized context carries the `full` scope.
    let app = aux::app_state(state)?;
    let context = aux::pipeline_context(actor.account_id);
    let request = pigeon_api::models::SendRequest {
        from: from.to_string(),
        to,
        cc,
        bcc: Vec::new(),
        reply_to: None,
        subject: Some(subject.to_string()),
        html,
        text: Some(text.to_string()),
        headers: Default::default(),
        attachments: Vec::new(),
        tags,
        template_id: None,
        variables: Default::default(),
        scheduled_at: None,
        idempotency_key: None,
    };
    let accepted = pigeon_api::handlers::send_email_pipeline(&app, &context, &request)
        .map_err(|problem| format!("send refused: {}", problem.detail))?;
    aux::audit(
        state,
        "email.send",
        &format!("{} to={:?}", accepted.id, request.to),
    );
    Ok(serde_json::json!({
        "id": accepted.id,
        "status": accepted.status.as_str(),
        "e2e": accepted.e2e,
        "to": request.to,
        "subject": subject,
    })
    .to_string())
}

async fn list_messages(args: &serde_json::Value, state: &McpState) -> Result<String, String> {
    // The listing belongs to the acting account, never to a hardcoded row id
    // (Gitea #45): the row id `1` only *happens* to be the bootstrap account
    // today, and a listing that ignored the actor would quietly follow the wrong
    // mailbox the day the actor is no longer account 1.
    let actor = aux::actor(state)?;
    // The schema's `folder` enum says `inbox` and the description says inbox, so
    // the one supported value is honoured and any other value is refused by name
    // instead of being silently ignored (Gitea #45). A blank value counts as
    // absent, the shared rule for optional string arguments.
    let folder = match aux::optional_str(args, "folder") {
        None => MessageFolder::Inbox,
        Some(raw) => match MessageFolder::parse(raw) {
            Some(MessageFolder::Inbox) => MessageFolder::Inbox,
            _ => {
                return Err(format!(
                    "`folder` must be inbox (the only folder this tool lists), got {raw:?}"
                ))
            }
        },
    };
    let limit = args
        .get("limit")
        .and_then(|l| l.as_u64())
        .unwrap_or(20)
        .min(500) as i64;
    let offset = args.get("offset").and_then(|o| o.as_u64()).unwrap_or(0) as i64;

    // One folder of the actor's mailbox: `store.list_messages` spans every
    // folder (sent, spam, trash included), so an "inbox" listing cannot use it.
    let messages = state
        .store
        .list_folder(actor.account_id, folder, limit, offset)
        .map_err(|error| aux::store_error("could not list the inbox", error))?;

    let items: Vec<serde_json::Value> = messages
        .iter()
        .map(|m| {
            serde_json::json!({
                "id": aux::message_public_id(m.id),
                "from_addr": m.from_addr.to_string(),
                "subject": m.subject,
                "created_at": m.created_at,
            })
        })
        .collect();

    Ok(serde_json::json!({ "items": items, "count": items.len() }).to_string())
}

async fn create_template(args: &serde_json::Value, state: &McpState) -> Result<String, String> {
    // The template belongs to the acting account, never to the row id `1` that
    // only *happens* to be the bootstrap account today (Gitea #54: the same
    // defect the #45 fix removed from `list_messages`). Resolving the actor also
    // means a database without it is refused by name instead of gaining a
    // template row for an account it does not have.
    let actor = aux::actor(state)?;
    let name = args
        .get("name")
        .and_then(|s| s.as_str())
        .ok_or("missing 'name'")?;
    let subject = args.get("subject").and_then(|s| s.as_str()).unwrap_or("");
    let html = args.get("html").and_then(|s| s.as_str()).unwrap_or("");
    let text = args.get("text").and_then(|s| s.as_str()).unwrap_or("");

    state
        .store
        .put_template(actor.account_id, name, subject, html, text)
        .map_err(|e| format!("store error: {e}"))?;

    Ok(serde_json::json!({ "created": name }).to_string())
}

async fn manage_webhooks(args: &serde_json::Value, state: &McpState) -> Result<String, String> {
    let actor = aux::actor(state)?;
    let action = args
        .get("action")
        .and_then(|a| a.as_str())
        .ok_or("missing 'action'")?;
    let db = aux::api_db(state)?;
    match action {
        "list" => {
            let hooks = db
                .list_webhooks(actor.account_id)
                .map_err(|error| aux::store_error("could not read webhooks", error))?;
            let items: Vec<serde_json::Value> = hooks
                .iter()
                .map(|hook| {
                    serde_json::json!({
                        "id": hook.public_id,
                        "url": hook.url,
                        "events": hook.events,
                        "created_at": hook.created_at,
                    })
                })
                .collect();
            Ok(serde_json::json!({ "webhooks": items }).to_string())
        }
        "create" => {
            // Same three rules as `POST /v1/webhooks` (Gitea #28): the shared
            // validators, the contract secret generator, and the secret in the
            // response — exactly once. An agent-created webhook is otherwise
            // unverifiable forever, because nobody ever sees its secret.
            let requested: Vec<String> = args
                .get("events")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|s| s.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            let url = pigeon_api::webhooks::validate_url(
                aux::required_str(args, "url")?,
                aux::webhook_allow_private_targets(),
            )
            .map_err(aux::validation_error)?;
            // The events list shares the HTTP handler's contract check (Gitea
            // #8): a subscription to a non-contract event would be silently
            // dead forever, so it is refused at creation.
            let events =
                pigeon_api::webhooks::validate_events(&requested).map_err(aux::validation_error)?;
            let secret = pigeon_api::webhooks::generate_secret();
            let hook = db
                .create_webhook(&state.master_key, actor.account_id, &url, &events, &secret)
                .map_err(|error| aux::store_error("could not create the webhook", error))?;
            aux::audit(state, "webhook.create", &hook.public_id);
            Ok(serde_json::json!({
                "status": "created",
                "id": hook.public_id,
                "url": hook.url,
                "events": hook.events,
                "created_at": hook.created_at,
                // Shown once, like the HTTP response: the row stores it sealed.
                "secret": secret,
            })
            .to_string())
        }
        "delete" => {
            let id = aux::required_str(args, "id")?;
            let removed = db
                .delete_webhook(actor.account_id, id)
                .map_err(|error| aux::store_error("could not delete the webhook", error))?;
            if !removed {
                return Err(format!("webhook {id} not found"));
            }
            aux::audit(state, "webhook.delete", id);
            Ok(serde_json::json!({ "status": "deleted", "id": id }).to_string())
        }
        _ => Err(format!("unknown action: {action}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    /// A fresh database with the bootstrap account (`DEFAULT_ACCOUNT_ID`).
    fn state() -> (tempfile::TempDir, McpState) {
        let (dir, state) = empty_state();
        let account = pigeon_core::EmailAddress::parse("admin@pigeon.local").expect("address");
        state
            .store
            .create_account(&account)
            .expect("bootstrap account");
        (dir, state)
    }

    /// The same database with no accounts at all: the state a deployment is in
    /// before `pigeon keygen` created the bootstrap account.
    fn empty_state() -> (tempfile::TempDir, McpState) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("pigeon.db");
        let store = store::SqliteStorage::open(&path).expect("store");
        let api_db = pigeon_api::db::ApiDb::open(&path).expect("api db");
        let state = McpState {
            store: Arc::new(store),
            master_key: Arc::new(pigeon_crypto::MasterKey::parse(&[0x5a; 32]).expect("master key")),
            api_db: Arc::new(api_db),
            db_path: path,
        };
        (dir, state)
    }

    /// Store one sealed message for `account_id`. The folder follows the
    /// direction: `insert_message` files `In` in the inbox and `Out` in `sent`,
    /// which is exactly the pair a listing has to tell apart.
    fn insert_message(
        state: &McpState,
        account_id: i64,
        direction: pigeon_core::Direction,
        subject: &str,
    ) -> i64 {
        let reserved = state.store.reserve_message_id().expect("reserve id");
        let aad = format!("account:{account_id}:message:{reserved}");
        let content_key = pigeon_crypto::generate_content_key();
        let document = format!("Subject: {subject}\r\n\r\nbody {subject}\r\n");
        let sealed = pigeon_crypto::seal_content(&content_key, document.as_bytes(), aad.as_bytes())
            .expect("seal body");
        state
            .store
            .insert_message(
                store::NewMessage {
                    account_id,
                    direction,
                    from_addr: pigeon_core::EmailAddress::parse("sender@example.net")
                        .expect("sender"),
                    to_addrs: vec![
                        pigeon_core::EmailAddress::parse("admin@pigeon.local").expect("recipient")
                    ],
                    subject: subject.to_string(),
                    sealed_body: sealed,
                    idempotency_key: None,
                    delivered_for: None,
                },
                reserved,
            )
            .expect("insert message");
        reserved
    }

    /// The public ids `list_messages` answered with, in the order it answered.
    fn listed_ids(listed: &str) -> Vec<String> {
        let listed: serde_json::Value = serde_json::from_str(listed).expect("json");
        listed["items"]
            .as_array()
            .expect("items array")
            .iter()
            .map(|item| item["id"].as_str().expect("id").to_string())
            .collect()
    }

    /// Gitea #45: `list_messages` is the inbox listing its schema and
    /// description advertise. Before this it paged `store.list_messages`, which
    /// spans **every** folder, so an agent asking for the inbox also got its own
    /// sent mail (and spam, and the trash).
    #[tokio::test]
    async fn list_messages_honors_the_inbox_folder() {
        let (_dir, state) = state();
        let actor = aux::actor(&state).expect("bootstrap actor");
        let inbound = insert_message(
            &state,
            actor.account_id,
            pigeon_core::Direction::In,
            "inbound",
        );
        let outbound = insert_message(
            &state,
            actor.account_id,
            pigeon_core::Direction::Out,
            "outbound",
        );

        // No `folder` argument: the documented default is the inbox.
        let listed = dispatch("list_messages", &serde_json::json!({}), &state)
            .await
            .expect("list");
        let ids = listed_ids(&listed);
        assert_eq!(
            ids,
            vec![aux::message_public_id(inbound)],
            "the listing must be the inbox alone: {listed}"
        );
        assert!(
            !ids.contains(&aux::message_public_id(outbound)),
            "a sent row must not appear in an inbox listing: {listed}"
        );

        // The same answer when the caller names the folder explicitly.
        let explicit = dispatch(
            "list_messages",
            &serde_json::json!({ "folder": "inbox" }),
            &state,
        )
        .await
        .expect("list inbox");
        assert_eq!(listed_ids(&explicit), ids, "{explicit}");
    }

    /// Gitea #45: `folder` was declared by the schema and then ignored. It is
    /// honoured as a validated parameter now: the one folder this tool lists is
    /// accepted, anything else is refused by name instead of silently returning
    /// the inbox.
    #[tokio::test]
    async fn list_messages_rejects_a_non_inbox_folder() {
        let (_dir, state) = state();
        let actor = aux::actor(&state).expect("bootstrap actor");
        insert_message(
            &state,
            actor.account_id,
            pigeon_core::Direction::In,
            "inbound",
        );

        for folder in ["sent", "spam", "trash", "archive"] {
            let error = dispatch(
                "list_messages",
                &serde_json::json!({ "folder": folder }),
                &state,
            )
            .await
            .expect_err("only the inbox is listable, so this must be refused");
            assert!(error.contains("folder"), "{folder}: {error}");
            assert!(
                error.contains("inbox"),
                "the refusal must name the one supported value: {folder}: {error}"
            );
        }

        // A blank value counts as absent (the shared argument rule), and the
        // supported value still lists.
        let blank = dispatch(
            "list_messages",
            &serde_json::json!({ "folder": "  " }),
            &state,
        )
        .await
        .expect("a blank folder is the documented default");
        assert_eq!(listed_ids(&blank).len(), 1, "{blank}");
    }

    /// Gitea #45: the listing belongs to the acting account, never to the row id
    /// `1` that happened to be the bootstrap account. Another account's inbox is
    /// invisible here.
    ///
    /// Honest limit: `aux::actor` loads [`aux::DEFAULT_ACCOUNT_ID`], so the actor
    /// *is* account 1 in every deployment today and this assertion holds for the
    /// hardcoded call too. It is the regression guard for the day the actor
    /// becomes configurable; `list_messages_resolves_the_acting_account` is the
    /// runtime pin that the resolution actually happens.
    #[tokio::test]
    async fn list_messages_scopes_to_the_actor() {
        let (_dir, state) = state();
        let actor = aux::actor(&state).expect("bootstrap actor");
        let mine = insert_message(&state, actor.account_id, pigeon_core::Direction::In, "mine");
        let other = pigeon_core::EmailAddress::parse("member@example.org").expect("address");
        let other_id = state.store.create_account(&other).expect("second account");
        assert_ne!(
            other_id, actor.account_id,
            "the second account is not the actor"
        );
        let theirs = insert_message(&state, other_id, pigeon_core::Direction::In, "theirs");

        let listed = dispatch("list_messages", &serde_json::json!({}), &state)
            .await
            .expect("list");
        let ids = listed_ids(&listed);
        assert_eq!(
            ids,
            vec![aux::message_public_id(mine)],
            "the actor's inbox, and nothing else: {listed}"
        );
        assert!(
            !ids.contains(&aux::message_public_id(theirs)),
            "another account's inbox must never be listed: {listed}"
        );
    }

    /// Gitea #45: the account the tools act as is resolved, not assumed. With no
    /// bootstrap account there is no actor, and the tool says so — the hardcoded
    /// `list_messages(1, …)` answered an empty page instead, which reads as "your
    /// inbox is empty" for a database that has no such account at all.
    #[tokio::test]
    async fn list_messages_resolves_the_acting_account() {
        let (_dir, state) = empty_state();
        let error = dispatch("list_messages", &serde_json::json!({}), &state)
            .await
            .expect_err("without the bootstrap account there is no inbox to list");
        assert!(
            error.contains("bootstrap account"),
            "the refusal must explain which account is missing: {error}"
        );
    }

    /// Issue #79 (review advisory R3-001): the schema IS the change — pin the
    /// serialized `tools()` output: `api_key_create`'s scope enum must offer
    /// `decrypt`. Unlike the dispatch pin above, reverting the enum makes this
    /// fail.
    #[test]
    fn api_key_create_schema_offers_the_decrypt_scope() {
        let tool = tools()
            .into_iter()
            .find(|tool| tool.name == "api_key_create")
            .expect("api_key_create tool");
        let schema = serde_json::to_string(&tool.input_schema).expect("serialize");
        assert!(
            schema.contains("\"decrypt\""),
            "the scope enum offers decrypt: {schema}"
        );
    }

    /// Issue #79: the `api_key_create` input schema offers `decrypt` (issue
    /// #74's scope), so an agent can mint a least-privilege body-reading key
    /// through MCP. Honest limit: the enum guides MCP clients; the handler
    /// itself always accepted `decrypt` through `parse_scopes`, so this pin
    /// cannot go RED by reverting the schema — it documents the contract.
    #[tokio::test]
    async fn api_key_create_offers_the_decrypt_scope() {
        let (_dir, state) = state();
        let result = dispatch(
            "api_key_create",
            &serde_json::json!({
                "name": "probe-decrypt",
                "scopes": ["read", "decrypt"]
            }),
            &state,
        )
        .await
        .expect("api_key_create must accept the decrypt scope");
        assert!(
            result.contains("\"scopes\":[\"read\",\"decrypt\"]"),
            "the minted key carries read+decrypt: {result}"
        );
    }

    /// Gitea #54 (R1): `create_template` writes under the acting account, not
    /// under the row id `1` it was hardcoded to — the same defect the #45 fix
    /// removed from `list_messages`.
    ///
    /// Honest limit: `aux::actor` loads [`aux::DEFAULT_ACCOUNT_ID`], so the actor
    /// *is* account 1 in every deployment today and this assertion holds for the
    /// hardcoded call too. It is the regression guard for the day the actor
    /// becomes configurable; `create_template_resolves_the_acting_account` is the
    /// runtime pin that the resolution actually happens.
    #[tokio::test]
    async fn create_template_writes_under_the_acting_account() {
        let (_dir, state) = state();
        let actor = aux::actor(&state).expect("bootstrap actor");
        dispatch(
            "create_template",
            &serde_json::json!({
                "name": "welcome",
                "subject": "Hi {{name}}",
                "text": "Hello {{name}}"
            }),
            &state,
        )
        .await
        .expect("create template");

        let stored = state
            .store
            .get_template(actor.account_id, "welcome")
            .expect("read the template")
            .expect("the template must be filed under the actor");
        assert_eq!(stored.account_id, actor.account_id);
        assert_eq!(stored.subject_tpl, "Hi {{name}}");
        assert_eq!(stored.text_tpl, "Hello {{name}}");

        // Another account's namespace stays empty: the row is the actor's alone.
        let other = pigeon_core::EmailAddress::parse("member@example.org").expect("address");
        let other_id = state.store.create_account(&other).expect("second account");
        assert!(
            state
                .store
                .get_template(other_id, "welcome")
                .expect("read")
                .is_none(),
            "a template must not appear in another account's namespace"
        );
    }

    /// Gitea #54 (R1): the owning account is resolved, not assumed. With no
    /// bootstrap account the tool refuses and says which account is missing —
    /// the hardcoded `put_template(1, …)` wrote the row for an account the
    /// database does not have.
    #[tokio::test]
    async fn create_template_resolves_the_acting_account() {
        let (_dir, state) = empty_state();
        let error = dispatch(
            "create_template",
            &serde_json::json!({ "name": "welcome" }),
            &state,
        )
        .await
        .expect_err("without the bootstrap account there is no owner for the template");
        assert!(
            error.contains("bootstrap account"),
            "the refusal must explain which account is missing: {error}"
        );
    }

    /// Gitea #28: an agent-created webhook gets the contract secret, and sees it
    /// exactly once. Before this, the row carried 32 hex characters and the
    /// caller got nothing back, so no receiver could ever verify a delivery.
    #[tokio::test]
    async fn manage_webhooks_create_returns_a_contract_secret_exactly_once() {
        let (_dir, state) = state();
        let created = dispatch(
            "manage_webhooks",
            &serde_json::json!({
                "action": "create",
                "url": "https://hooks.example.org/agent",
                "events": ["email.sent"]
            }),
            &state,
        )
        .await
        .expect("create");
        let created: serde_json::Value = serde_json::from_str(&created).expect("json");
        assert_eq!(created["status"], "created", "{created}");
        let secret = created["secret"]
            .as_str()
            .expect("the create response must carry the secret");
        assert!(secret.starts_with("whsec_"), "{secret}");
        assert_eq!(secret.len(), 6 + 43, "the documented format: {secret}");
        assert!(
            pigeon_api::webhooks::validate_secret(secret).is_ok(),
            "the generated secret must satisfy the shared rule"
        );
        let id = created["id"].as_str().expect("webhook id").to_string();

        // The row stores it sealed under `aad::webhook(id)`: opening it with the
        // master key gives the same value, which is what the delivery engine does.
        assert_eq!(
            state
                .api_db
                .webhook_secret(&state.master_key, 1, &id)
                .expect("open the sealed secret")
                .as_deref(),
            Some(secret)
        );

        // And it is never shown again.
        let listed = dispatch(
            "manage_webhooks",
            &serde_json::json!({ "action": "list" }),
            &state,
        )
        .await
        .expect("list");
        assert!(
            !listed.contains("whsec_"),
            "list must not leak it: {listed}"
        );
        assert!(listed.contains(&id), "{listed}");
    }

    /// Gitea #44: `get_message` must read the body, not just the metadata.
    ///
    /// A real send stores the sealed document and its wrapped content key in
    /// the lifecycle row; reading it back is lookup → unwrap → open. Before the
    /// fix the handler fed the *sealed body* into the master-key unwrap, so
    /// every call answered `unwrap key: decryption failed`.
    #[tokio::test]
    async fn get_message_returns_the_decrypted_body() {
        let (_dir, state) = state();
        let probe = "probe-issue-44-decrypted-body";
        let sent = dispatch(
            "send_email",
            &serde_json::json!({
                "to": ["admin@pigeon.local"],
                "subject": "issue 44 probe",
                "text": format!("hello {probe}"),
            }),
            &state,
        )
        .await
        .expect("send");
        let sent: serde_json::Value = serde_json::from_str(&sent).expect("json");
        let email_id = sent["id"].as_str().expect("email id").to_string();
        // The send surface answers with the `eml_` lifecycle id; the mailbox
        // reader takes the `msg_` id of the same row, so resolve it the way a
        // caller holding the lifecycle id does.
        let row_id = state
            .api_db
            .email_by_public_id(aux::DEFAULT_ACCOUNT_ID, &email_id)
            .expect("lifecycle lookup")
            .expect("the send must leave a lifecycle row")
            .message_id;
        let id = aux::message_public_id(row_id);

        let read = dispatch("get_message", &serde_json::json!({ "id": id }), &state)
            .await
            .expect("get_message must decrypt the stored body");
        let read: serde_json::Value = serde_json::from_str(&read).expect("json");
        let body = read["text"]
            .as_str()
            .or_else(|| read["html"].as_str())
            .unwrap_or_default();
        assert!(
            body.contains(probe),
            "the readable body must carry the probe {probe:?}: {read}"
        );
    }

    /// The lifecycle id `send_email` returns must be readable directly: an
    /// agent that just sent mail holds `eml_...`, not the derived `msg_` id.
    /// A generated lifecycle id is hex too, so resolving it as a row id first
    /// answered `not found` for mail the agent itself had just written.
    #[tokio::test]
    async fn get_message_accepts_the_lifecycle_id_send_email_returns() {
        let (_dir, state) = state();
        let probe = "probe-issue-44-lifecycle-id";
        let sent = dispatch(
            "send_email",
            &serde_json::json!({
                "to": ["admin@pigeon.local"],
                "subject": "lifecycle id probe",
                "text": format!("body {probe}"),
            }),
            &state,
        )
        .await
        .expect("send");
        let sent: serde_json::Value = serde_json::from_str(&sent).expect("json");
        let email_id = sent["id"].as_str().expect("email id").to_string();
        assert!(email_id.starts_with("eml_"), "{sent}");

        let read = dispatch(
            "get_message",
            &serde_json::json!({ "id": email_id }),
            &state,
        )
        .await
        .expect("the lifecycle id send_email returned must be readable");
        let read: serde_json::Value = serde_json::from_str(&read).expect("json");
        let body = read["text"]
            .as_str()
            .or_else(|| read["html"].as_str())
            .unwrap_or_default();
        assert!(body.contains(probe), "{read}");
    }

    /// Reading a message another account owns stays refused, and the refusal is
    /// ownership, not a decryption accident: the foreign row carries a valid
    /// wrapped key, so only the account check can stop the read.
    #[tokio::test]
    async fn get_message_scopes_to_the_actor() {
        let (_dir, state) = state();
        let other = pigeon_core::EmailAddress::parse("member@example.org").expect("address");
        let other_id = state.store.create_account(&other).expect("second account");
        assert_ne!(other_id, aux::DEFAULT_ACCOUNT_ID);

        let reserved = state.store.reserve_message_id().expect("reserve id");
        let aad = format!("account:{other_id}:message:{reserved}");
        let content_key = pigeon_crypto::generate_content_key();
        let sealed = pigeon_crypto::seal_content(
            &content_key,
            b"Subject: theirs\r\n\r\nnot yours\r\n",
            aad.as_bytes(),
        )
        .expect("seal body");
        let wrapped = state
            .master_key
            .wrap_content_key(&content_key, aad.as_bytes())
            .expect("wrap key");
        state
            .store
            .insert_message(
                store::NewMessage {
                    account_id: other_id,
                    direction: pigeon_core::Direction::In,
                    from_addr: pigeon_core::EmailAddress::parse("stranger@example.org")
                        .expect("sender"),
                    to_addrs: vec![other.clone()],
                    subject: "theirs".to_string(),
                    sealed_body: sealed,
                    idempotency_key: None,
                    delivered_for: None,
                },
                reserved,
            )
            .expect("insert foreign message");
        state
            .api_db
            .insert_email(&pigeon_api::db::NewEmail {
                account_id: other_id,
                message_id: reserved,
                public_id: aux::message_public_id(reserved),
                status: "received".to_string(),
                to_addrs: vec![other.to_string()],
                cc_addrs: Vec::new(),
                header_to_addrs: None,
                header_cc_addrs: None,
                tags: Vec::new(),
                sandbox: false,
                e2e: "tls_only".to_string(),
                wrapped_key: wrapped,
            })
            .expect("foreign lifecycle row");

        let error = dispatch(
            "get_message",
            &serde_json::json!({ "id": aux::message_public_id(reserved) }),
            &state,
        )
        .await
        .expect_err("a foreign message must never be readable");
        assert!(error.contains("belongs to another account"), "{error}");
        assert!(!error.contains("unwrap"), "{error}");
    }

    /// The shared-helper refactor must leave `export_message` byte-identical:
    /// same decrypted document, same response shape.
    #[tokio::test]
    async fn export_message_still_works_after_the_refactor() {
        let (_dir, state) = state();
        let sent = dispatch(
            "send_email",
            &serde_json::json!({
                "to": ["admin@pigeon.local"],
                "subject": "export pin",
                "text": "export-probe-body",
            }),
            &state,
        )
        .await
        .expect("send");
        let sent: serde_json::Value = serde_json::from_str(&sent).expect("json");
        let row_id = state
            .api_db
            .email_by_public_id(
                aux::DEFAULT_ACCOUNT_ID,
                sent["id"].as_str().expect("email id"),
            )
            .expect("lifecycle lookup")
            .expect("lifecycle row")
            .message_id;

        let exported = dispatch(
            "export_message",
            &serde_json::json!({ "id": aux::message_public_id(row_id) }),
            &state,
        )
        .await
        .expect("export");
        let exported: serde_json::Value = serde_json::from_str(&exported).expect("json");
        assert_eq!(exported["format"], "rfc822", "{exported}");
        let eml = exported["eml"].as_str().expect("eml");
        assert!(eml.contains("Subject: export pin"), "{eml}");
        // The lifecycle id send_email returned is accepted directly: the
        // send → export flow uses the id the caller already holds.
        let exported_by_lifecycle = dispatch(
            "export_message",
            &serde_json::json!({ "id": sent["id"].as_str().expect("email id") }),
            &state,
        )
        .await
        .expect("export by lifecycle id");
        let by_lifecycle: serde_json::Value =
            serde_json::from_str(&exported_by_lifecycle).expect("json");
        assert_eq!(by_lifecycle["eml"], exported["eml"], "{by_lifecycle}");
        // The wire form encodes the body part; the pin is that the exported
        // bytes still read as the sent message (same reader as the HTTP view).
        let (text, _) = pigeon_api::mime_read::split_parts(eml.as_bytes());
        assert!(
            text.as_deref()
                .unwrap_or_default()
                .contains("export-probe-body"),
            "the exported document must still read as the message: {eml}"
        );
        assert_eq!(
            exported["bytes"].as_u64().expect("byte size") as usize,
            eml.len(),
            "the reported size is the document's own: {exported}"
        );
    }

    /// The create path applies the same URL rule as `POST /v1/webhooks`.
    #[tokio::test]
    async fn manage_webhooks_create_refuses_a_non_https_url() {
        let (_dir, state) = state();
        let refused = dispatch(
            "manage_webhooks",
            &serde_json::json!({
                "action": "create",
                "url": "http://receiver.internal/hook",
                "events": ["email.sent"]
            }),
            &state,
        )
        .await;
        let error = refused.expect_err("http:// must be refused with the flag off");
        assert!(error.contains("https://"), "{error}");
    }
}
