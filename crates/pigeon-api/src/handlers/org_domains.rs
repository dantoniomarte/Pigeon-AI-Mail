//! The domains an organization claims.
//!
//! # What a claim is
//!
//! Tenancy in Pigeon is **domain ownership**, not a per-hostname login gate (the
//! webmail hostname stays branding-only — see `docs/ARCHITECTURE.md`). An
//! organization therefore claims the domains it owns: an owner/admin adds the
//! name, publishes one TXT record, and the claim becomes `verified` only when that
//! record is actually found in DNS. Nothing is granted by a claim that was never
//! verified — it is a pending intent, visible as `verified: false`.
//!
//! # Who may administer
//!
//! Every route here is `/v1/orgs/{id}/…`, so it first proves the caller is a
//! member of **that** organization with role `owner` or `admin` — the same check
//! `handlers::org` uses, and it runs before the organization is loaded so a
//! non-member cannot probe which ids exist.
//!
//! # Verification
//!
//! The record is `_pigeon-org.<domain>` TXT `pigeon-org-verification=<token>`. The
//! token is generated once, when the claim is created, and stored: the value an
//! admin copies into their zone must not change under them. The lookup goes
//! through [`crate::dns::TxtResolver`], so a test proves the flow without DNS and
//! a resolver outage is a `503`, never a verification.

use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use store::{OrgDomainRow, Storage, StoreError};

use crate::auth::ApiKeyContext;
use crate::handlers::domains::validate_hostname;
use crate::handlers::org::{audit, path_id, require_org_admin};
use crate::handlers::{blocking, ProblemJson};
use crate::models::{DnsRecord, OrgDomainCreate, OrgDomainCreated, OrgDomainView};
use crate::problem::{not_found, validation, FieldError, Problem, ProblemType};
use crate::state::AppState;

/// Label the verification TXT record lives under: `_pigeon-org.<domain>`.
///
/// A dedicated name, not the apex: the apex already carries SPF and possibly the
/// domain's own ownership proofs, and one more TXT there would be ambiguous to
/// read and easy to delete by accident.
pub const ORG_VERIFICATION_LABEL: &str = "_pigeon-org";

/// Prefix of the verification value, so a zone with several TXT records is
/// unambiguous.
pub const ORG_VERIFICATION_PREFIX: &str = "pigeon-org-verification=";

/// Application-level bound on one verification lookup: a stale resolver
/// configuration answers `503` in seconds instead of staying open for the
/// resolver's full retry ladder (review advisory R4-003).
const DNS_LOOKUP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// `POST /v1/orgs/{id}/domains` — claim a domain (admin+).
pub async fn create_org_domain(
    State(state): State<AppState>,
    Extension(context): Extension<ApiKeyContext>,
    Path(id): Path<String>,
    ProblemJson(request): ProblemJson<OrgDomainCreate>,
) -> Response {
    let result = blocking(move || {
        let org_id = path_id(&id)?;
        require_org_admin(&state, context.account_id, org_id)?;
        let name = validate_hostname(&request.name)?;
        let row = state
            .store
            .create_org_domain(org_id, &name)
            .map_err(|error| match error {
                StoreError::Conflict => Problem::new(
                    StatusCode::CONFLICT,
                    ProblemType::Conflict,
                    format!(
                        "{name} is already claimed by an organization: a domain belongs to one \
                         tenant, and a claim can only be released by the organization that holds it"
                    ),
                ),
                other => Problem::from(other),
            })?;
        audit(
            &state,
            &context,
            "org.domain.create",
            &format!("org={org_id} domain={name}"),
        );
        Ok(OrgDomainCreated {
            verification: txt_record(&row),
            domain: to_view(&row),
        })
    })
    .await;
    match result {
        Ok(created) => (StatusCode::CREATED, Json(created)).into_response(),
        Err(problem) => problem.into_response(),
    }
}

/// `GET /v1/orgs/{id}/domains` — the organization's claims (admin+).
pub async fn list_org_domains(
    State(state): State<AppState>,
    Extension(context): Extension<ApiKeyContext>,
    Path(id): Path<String>,
) -> Response {
    let result = blocking(move || {
        let org_id = path_id(&id)?;
        require_org_admin(&state, context.account_id, org_id)?;
        let rows = state
            .store
            .list_org_domains(org_id)
            .map_err(Problem::from)?;
        Ok(rows.iter().map(to_view).collect::<Vec<_>>())
    })
    .await;
    match result {
        Ok(views) => Json(views).into_response(),
        Err(problem) => problem.into_response(),
    }
}

/// `POST /v1/orgs/{id}/domains/{domain}/verify` — check the TXT record (admin+).
///
/// Three phases on purpose: the authorization and the claim lookup are blocking
/// storage work, the DNS lookup is awaited on the async runtime (it is the only
/// network call), and the write that records the verdict is blocking again. A
/// verified claim short-circuits, so a repeat check is idempotent and costs no
/// lookup.
pub async fn verify_org_domain(
    State(state): State<AppState>,
    Extension(context): Extension<ApiKeyContext>,
    Path((id, domain)): Path<(String, String)>,
) -> Response {
    let prepared = {
        let state = state.clone();
        blocking(move || {
            let org_id = path_id(&id)?;
            require_org_admin(&state, context.account_id, org_id)?;
            let name = validate_hostname(&domain)?;
            let row = state
                .store
                .get_org_domain(&name)
                .map_err(Problem::from)?
                // A claim held by another organization answers exactly like one
                // that does not exist: this endpoint is not a claim oracle.
                .filter(|row| row.org_id == org_id)
                .ok_or_else(|| {
                    not_found(format!(
                        "organization {org_id} holds no claim on {name}: add it with POST \
                         /v1/orgs/{org_id}/domains first"
                    ))
                })?;
            Ok(row)
        })
        .await
    };
    let row = match prepared {
        Ok(row) => row,
        Err(problem) => return problem.into_response(),
    };
    if row.verified {
        return Json(to_view(&row)).into_response();
    }

    let expected = format!("{ORG_VERIFICATION_PREFIX}{}", row.verification_token);
    let host = txt_host(&row.name);
    let lookup = state.txt_resolver.txt(&host);
    let records = match tokio::time::timeout(DNS_LOOKUP_TIMEOUT, lookup).await {
        Ok(Ok(records)) => records,
        Ok(Err(error)) => {
            // "Could not check" is never "checked and fine".
            tracing::warn!(%error, host, "organization domain verification lookup failed");
            return Problem::new(
                StatusCode::SERVICE_UNAVAILABLE,
                ProblemType::Unavailable,
                format!(
                    "the TXT record of {host} could not be looked up right now: {error}. The claim \
                     is unchanged; retry once DNS answers"
                ),
            )
            .into_response();
        }
        Err(_) => {
            tracing::warn!(host, "organization domain verification lookup timed out");
            return Problem::new(
                StatusCode::SERVICE_UNAVAILABLE,
                ProblemType::Unavailable,
                format!(
                    "the TXT record of {host} could not be looked up in time. The claim is \
                     unchanged; retry once DNS answers"
                ),
            )
            .into_response();
        }
    };
    if !records.iter().any(|record| record.trim() == expected) {
        return validation(vec![FieldError::with_code(
            "name",
            "unverified",
            format!(
                "no TXT record on {host} carries the verification value of this organization. \
                 Publish the value returned when the domain was claimed and retry"
            ),
        )])
        .into_response();
    }

    let org_id = row.org_id;
    let name = row.name.clone();
    let token = row.verification_token.clone();
    let written = {
        let state = state.clone();
        let name = name.clone();
        blocking(move || {
            // Compare-and-swap on the token the lookup read: a claim deleted and
            // re-created while DNS was being checked carries a different,
            // never-published token, and that race must not mark it verified
            // (review advisories R3-001 / R4-002).
            if !state
                .store
                .mark_org_domain_verified(org_id, &name, &token)
                .map_err(Problem::from)?
            {
                return match state.store.get_org_domain(&name).map_err(Problem::from)? {
                    // Gone: answer like a claim that never existed.
                    None => Err(not_found(format!(
                        "organization {org_id} holds no claim on {name}"
                    ))),
                    // Re-created with a fresh token: the proof just found in DNS
                    // belongs to the previous claim, and nothing was written.
                    Some(_) => Err(Problem::new(
                        StatusCode::CONFLICT,
                        ProblemType::Conflict,
                        format!(
                            "the claim on {name} changed while its TXT record was being checked: \
                             the verdict was not recorded; check the current verification record \
                             and retry"
                        ),
                    )),
                };
            }
            state
                .store
                .get_org_domain(&name)
                .map_err(Problem::from)?
                .ok_or_else(|| not_found("the claim that was just verified is gone"))
        })
        .await
    };
    let written = match written {
        Ok(row) => row,
        Err(problem) => return problem.into_response(),
    };
    audit(
        &state,
        &context,
        "org.domain.verify",
        &format!("org={org_id} domain={name}"),
    );
    Json(to_view(&written)).into_response()
}

/// `DELETE /v1/orgs/{id}/domains/{domain}` — release a claim (admin+).
pub async fn delete_org_domain(
    State(state): State<AppState>,
    Extension(context): Extension<ApiKeyContext>,
    Path((id, domain)): Path<(String, String)>,
) -> Response {
    let result = blocking(move || {
        let org_id = path_id(&id)?;
        require_org_admin(&state, context.account_id, org_id)?;
        let name = validate_hostname(&domain)?;
        let removed = state
            .store
            .delete_org_domain(org_id, &name)
            .map_err(Problem::from)?;
        if !removed {
            return Err(not_found(format!(
                "organization {org_id} holds no claim on {name}"
            )));
        }
        audit(
            &state,
            &context,
            "org.domain.delete",
            &format!("org={org_id} domain={name}"),
        );
        Ok(())
    })
    .await;
    match result {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(problem) => problem.into_response(),
    }
}

/// The TXT record an admin publishes to prove the claim.
fn txt_record(row: &OrgDomainRow) -> DnsRecord {
    DnsRecord {
        record_type: "TXT".to_string(),
        host: txt_host(&row.name),
        value: format!("{ORG_VERIFICATION_PREFIX}{}", row.verification_token),
        // TXT records have no priority; the field stays absent rather than `0`.
        priority: None,
    }
}

/// Host of the verification record: `_pigeon-org.<domain>`.
fn txt_host(name: &str) -> String {
    format!("{ORG_VERIFICATION_LABEL}.{name}")
}

fn to_view(row: &OrgDomainRow) -> OrgDomainView {
    OrgDomainView {
        id: row.id,
        org_id: row.org_id,
        name: row.name.clone(),
        verified: row.verified,
        // openapi declares `format: date-time`; the row stores SQLite's
        // `YYYY-MM-DD HH:MM:SS` (review advisory R2-001).
        created_at: crate::time::iso_from_sqlite(&row.created_at),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row() -> OrgDomainRow {
        OrgDomainRow {
            id: 3,
            org_id: 7,
            name: "acme.com".to_string(),
            verified: false,
            verification_token: "token".to_string(),
            created_at: "2026-01-01 00:00:00".to_string(),
        }
    }

    #[test]
    fn the_verification_record_names_a_dedicated_host_and_the_documented_value() {
        let record = txt_record(&row());
        assert_eq!(record.record_type, "TXT");
        assert_eq!(record.host, "_pigeon-org.acme.com");
        assert_eq!(record.value, "pigeon-org-verification=token");
        assert!(record.priority.is_none(), "TXT has no priority");
    }

    #[test]
    fn the_view_never_carries_the_verification_token() {
        let view = to_view(&row());
        let json = serde_json::to_string(&view).expect("serialize");
        assert!(!json.contains("token"), "{json}");
        assert_eq!(view.name, "acme.com");
        assert!(!view.verified);
    }

    #[test]
    fn the_view_carries_created_at_as_iso_8601() {
        let view = to_view(&row());
        assert_eq!(
            view.created_at, "2026-01-01T00:00:00Z",
            "openapi declares date-time; the raw SQLite form leaked: {}",
            view.created_at
        );
    }
}
