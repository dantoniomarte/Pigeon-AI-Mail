//! Webhooks: creation (secret shown once), listing and deletion.
//!
//! The signing secret follows the same rule as API keys: it is returned exactly
//! once, at creation, and never again — not on list, not on get. A caller either
//! stores it or asks for a new webhook. When the caller supplies its own secret
//! the format is enforced (`≥32` characters of `[A-Za-z0-9_-]`) so a trivially
//! guessable value cannot be configured.
//!
//! The registration rules themselves live in [`crate::webhooks`], because the MCP
//! `manage_webhooks` tool creates the same resource and the two paths must not
//! drift (Gitea #28). Delivery — signing, retries, the SSRF guard — is that
//! module too; this file is the CRUD surface only.

use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use store::Storage;

use crate::auth::ApiKeyContext;
use crate::db::WebhookRow;
use crate::handlers::{blocking, ProblemJson};
use crate::ids;
use crate::models::{WebhookCreate, WebhookCreated, WebhookView};
use crate::problem::{not_found, Problem};
use crate::state::AppState;
use crate::webhooks::{validate_events, validate_secret, validate_url};

/// `POST /v1/webhooks` — create, returning the secret once.
pub async fn create_webhook(
    State(state): State<AppState>,
    Extension(context): Extension<ApiKeyContext>,
    ProblemJson(request): ProblemJson<WebhookCreate>,
) -> Response {
    let result = blocking(move || {
        // The `http://` allowance is the operator's flag, not a per-request
        // choice: with it off a receiver in the clear is a 422.
        let url = validate_url(&request.url, state.config.webhook_allow_private_targets)?;
        let events = validate_events(&request.events)?;
        let secret = match request.secret.as_deref() {
            Some(secret) => validate_secret(secret)?,
            None => crate::webhooks::generate_secret(),
        };
        let row = state
            .db
            .create_webhook(
                &state.master_key,
                context.account_id,
                &url,
                &events,
                &secret,
            )
            .map_err(Problem::from)?;
        if let Err(error) = state.store.audit(
            &format!("key:{}", context.public_id),
            "webhook.create",
            &row.public_id,
        ) {
            tracing::warn!(%error, "could not write audit row");
        }
        Ok(WebhookCreated {
            id: row.public_id,
            url: row.url,
            events: row.events,
            created_at: row.created_at,
            // The local, not the row: the row's copy is the plaintext this call
            // is allowed to show, and reading it back from `row.secret` would
            // make the once-only rule depend on a `Some` the read paths never set.
            secret,
        })
    })
    .await;
    match result {
        Ok(created) => (StatusCode::CREATED, Json(created)).into_response(),
        Err(problem) => problem.into_response(),
    }
}

/// `GET /v1/webhooks` — never includes secrets.
pub async fn list_webhooks(
    State(state): State<AppState>,
    Extension(context): Extension<ApiKeyContext>,
) -> Response {
    let result = blocking(move || {
        let rows = state
            .db
            .list_webhooks(context.account_id)
            .map_err(Problem::from)?;
        Ok(rows.iter().map(to_view).collect::<Vec<_>>())
    })
    .await;
    match result {
        Ok(views) => Json(views).into_response(),
        Err(problem) => problem.into_response(),
    }
}

/// `GET /v1/webhooks/{id}` — never includes the secret.
pub async fn get_webhook(
    State(state): State<AppState>,
    Extension(context): Extension<ApiKeyContext>,
    Path(id): Path<String>,
) -> Response {
    let result = blocking(move || {
        if !ids::is_well_formed(&id, ids::WHK) {
            return Err(not_found(format!("{id:?} is not a whk_ id")));
        }
        let row = state
            .db
            .webhook_by_public_id(context.account_id, &id)
            .map_err(Problem::from)?
            .ok_or_else(|| not_found(format!("webhook {id} not found")))?;
        Ok(to_view(&row))
    })
    .await;
    match result {
        Ok(view) => Json(view).into_response(),
        Err(problem) => problem.into_response(),
    }
}

/// `DELETE /v1/webhooks/{id}`.
pub async fn delete_webhook(
    State(state): State<AppState>,
    Extension(context): Extension<ApiKeyContext>,
    Path(id): Path<String>,
) -> Response {
    let result = blocking(move || {
        if !ids::is_well_formed(&id, ids::WHK) {
            return Err(not_found(format!("{id:?} is not a whk_ id")));
        }
        if !state
            .db
            .delete_webhook(context.account_id, &id)
            .map_err(Problem::from)?
        {
            return Err(not_found(format!("webhook {id} not found")));
        }
        if let Err(error) =
            state
                .store
                .audit(&format!("key:{}", context.public_id), "webhook.delete", &id)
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

fn to_view(row: &WebhookRow) -> WebhookView {
    WebhookView {
        id: row.public_id.clone(),
        url: row.url.clone(),
        events: row.events.clone(),
        created_at: row.created_at.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn views_never_carry_the_secret() {
        let row = WebhookRow {
            public_id: "whk_0000000000000001".to_string(),
            url: "https://example.com/hook".to_string(),
            events: vec!["email.sent".to_string()],
            secret: Some("whsec_supersecret".to_string()),
            created_at: "2026-11-06T00:00:00Z".to_string(),
        };
        let json = serde_json::to_string(&to_view(&row)).expect("serialize");
        assert!(!json.contains("whsec_"), "{json}");
        assert!(json.contains("email.sent"));
    }

    /// The read paths hand back a row whose secret is `None` by construction; the
    /// view builder is the only place a row becomes JSON, so this pins that the
    /// once-only rule does not depend on remembering to skip a field.
    #[test]
    fn a_listed_row_never_has_a_secret_to_leak() {
        let row = WebhookRow {
            public_id: "whk_0000000000000001".to_string(),
            url: "https://example.com/hook".to_string(),
            events: vec!["email.bounced".to_string()],
            secret: None,
            created_at: "2026-11-06T00:00:00Z".to_string(),
        };
        let view = to_view(&row);
        assert_eq!(view.id, row.public_id);
        assert_eq!(view.events, row.events);
    }
}
