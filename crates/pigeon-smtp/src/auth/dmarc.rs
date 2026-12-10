//! DMARC policy evaluation (RFC 7489).
//!
//! DMARC builds on SPF and DKIM: it checks whether either authenticated
//! domain **aligns** with the From: header domain, and applies the published
//! policy (`none`, `quarantine`, `reject`). With enforcement off (the
//! default) the policy is recorded and surfaced; with
//! `PIGEON_SMTP_AUTH_ENFORCE=true` the server applies it (issue #114).
//!
//! Hardening (#116): DNS failures during the DMARC record lookup produce
//! `TempError` verdicts (not `none`) — a transient outage must not be
//! misread as "no policy published".
//!
//! Record parsing (issue #114, RFC 7489 §6.3): tag names are matched
//! case-insensitively (`P=REJECT` is a valid record), the policy value is
//! normalized to lowercase and validated against {none, quarantine, reject},
//! and `sp=` governs subdomains of the domain the record was published on.
//! An invalid policy tag makes the record unusable (`PermError`, policy
//! `none`) — the raw tag value is never surfaced as the policy.
//!
//! Author domain (issue #113, RFC 7489 §6.6.1): DMARC is defined for a
//! message whose `From:` field carries exactly one address. A message with
//! several has no author domain to align against, so it is `PermError`
//! ([`author_domain_ambiguous`]) — never `pass`.

use super::dns::AuthDnsSource;
use super::spf::{SpfResult, SpfVerdict};
use super::DkimSummary;

/// DMARC evaluation result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DmarcResult {
    pub verdict: DmarcVerdict,
    /// The From: header domain the policy was evaluated against.
    pub from_domain: String,
    /// The policy that was published (`none`, `quarantine`, `reject`).
    pub policy: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmarcVerdict {
    Pass,
    Fail,
    None,
    TempError,
    PermError,
}

impl DmarcVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            DmarcVerdict::Pass => "pass",
            DmarcVerdict::Fail => "fail",
            DmarcVerdict::None => "none",
            DmarcVerdict::TempError => "temperror",
            DmarcVerdict::PermError => "permerror",
        }
    }
}

impl DmarcResult {
    pub fn as_str(&self) -> &'static str {
        self.verdict.as_str()
    }
}

/// Evaluate DMARC for the From: domain given the SPF and DKIM results.
pub async fn evaluate_async(
    dns: &dyn AuthDnsSource,
    spf: &SpfResult,
    dkim: &DkimSummary,
    from_domain: &str,
) -> DmarcResult {
    if from_domain.is_empty() {
        return DmarcResult {
            verdict: DmarcVerdict::None,
            from_domain: from_domain.to_string(),
            policy: "none".to_string(),
        };
    }

    // RFC 7489 §6.6.3: look up _dmarc.<from-domain> first; if not found,
    // fall back to the organizational domain (the last two labels).
    let found = match dmarc_record(dns, from_domain).await {
        Ok(found) => found,
        // DNS failure: temperror, not none (issue #116 F1).
        Err(_) => {
            return DmarcResult {
                verdict: DmarcVerdict::TempError,
                from_domain: from_domain.to_string(),
                policy: "none".to_string(),
            }
        }
    };
    let Some((record, record_domain)) = found else {
        return DmarcResult {
            verdict: DmarcVerdict::None,
            from_domain: from_domain.to_string(),
            policy: "none".to_string(),
        };
    };

    if !is_dmarc_record(&record) {
        return DmarcResult {
            verdict: DmarcVerdict::PermError,
            from_domain: from_domain.to_string(),
            policy: "none".to_string(),
        };
    }

    let Some(policy_tags) = parse_policy_tags(&record) else {
        // RFC 7489 §6.3: a record whose policy tag is missing or outside
        // {none, quarantine, reject} is invalid, so no policy applies. The
        // raw value must never be stored as the policy: it reaches the event
        // detail and the enforcement comparison (issue #114).
        return DmarcResult {
            verdict: DmarcVerdict::PermError,
            from_domain: from_domain.to_string(),
            policy: "none".to_string(),
        };
    };

    // RFC 7489 §6.3: `p` governs the domain the record was published on and
    // `sp` its subdomains. A record found through the organizational-domain
    // fallback therefore applies `sp` to the From: domain; a record published
    // on the From: domain itself applies `p`.
    let policy = if record_domain.eq_ignore_ascii_case(from_domain) {
        policy_tags.p
    } else {
        policy_tags.sp.unwrap_or(policy_tags.p)
    };

    // Alignment check (RFC 7489 §3.1): relaxed mode by default.
    let spf_aligned = spf.verdict == SpfVerdict::Pass && domains_align(&spf.domain, from_domain);
    let dkim_aligned = matches!(dkim, DkimSummary::Pass(domains) if domains.iter().any(|d| domains_align(d, from_domain)));

    let verdict = if spf_aligned || dkim_aligned {
        DmarcVerdict::Pass
    } else {
        DmarcVerdict::Fail
    };

    DmarcResult {
        verdict,
        from_domain: from_domain.to_string(),
        policy,
    }
}

/// Synchronous wrapper for callers outside the async runtime.
pub fn evaluate(
    dns: &dyn AuthDnsSource,
    spf: &SpfResult,
    dkim: &DkimSummary,
    from_domain: &str,
) -> DmarcResult {
    super::runtime::block_on_any(evaluate_async(dns, spf, dkim, from_domain))
}

/// Fetch the DMARC record with the organizational-domain fallback.
/// `Err` on DNS failure; `Ok(None)` when no record is published. The second
/// element is the domain the record was **published on**, which decides
/// whether `p` or `sp` applies (RFC 7489 §6.3).
async fn dmarc_record(
    dns: &dyn AuthDnsSource,
    from_domain: &str,
) -> crate::error::Result<Option<(String, String)>> {
    let records = dns.txt(&format!("_dmarc.{from_domain}.")).await??;
    if let Some(record) = records.into_iter().find(|r| is_dmarc_record(r)) {
        return Ok(Some((record, from_domain.to_string())));
    }
    let org_domain = organizational_domain(from_domain);
    if org_domain != from_domain {
        let records = dns.txt(&format!("_dmarc.{org_domain}.")).await??;
        if let Some(record) = records.into_iter().find(|r| is_dmarc_record(r)) {
            return Ok(Some((record, org_domain)));
        }
    }
    Ok(None)
}

/// True when the TXT value is a DMARC record: the first tag must be `v=DMARC1`
/// (RFC 7489 §6.3/§6.4). Tag names are case-insensitive, so `V=DMARC1` counts.
fn is_dmarc_record(record: &str) -> bool {
    let Some((name, value)) = record.split(';').next().and_then(|tag| tag.split_once('=')) else {
        return false;
    };
    name.trim().eq_ignore_ascii_case("v") && value.trim().eq_ignore_ascii_case("DMARC1")
}

/// The validated policy tags of one DMARC record (RFC 7489 §6.3).
struct PolicyTags {
    /// `p`: the policy for the domain the record was published on.
    p: String,
    /// `sp`: the optional policy for its subdomains.
    sp: Option<String>,
}

/// Parse and validate the `p=`/`sp=` tags of a DMARC record.
///
/// Returns `None` when the record publishes no usable policy: a missing `p`,
/// a value outside {none, quarantine, reject}, or a duplicated tag (issue
/// #114). Values are normalized to lowercase because the stored policy is
/// compared literally against `reject`/`quarantine` by enforcement.
fn parse_policy_tags(record: &str) -> Option<PolicyTags> {
    let mut p: Option<String> = None;
    let mut sp: Option<String> = None;
    for tag in record.split(';') {
        let Some((name, value)) = tag.split_once('=') else {
            continue;
        };
        let name = name.trim();
        // RFC 7489 §6.3: tag names are case-insensitive.
        if name.eq_ignore_ascii_case("p") {
            if p.is_some() {
                return None;
            }
            p = Some(value.trim().to_ascii_lowercase());
        } else if name.eq_ignore_ascii_case("sp") {
            if sp.is_some() {
                return None;
            }
            sp = Some(value.trim().to_ascii_lowercase());
        }
    }

    let p = p?;
    if !is_valid_policy_name(&p) {
        return None;
    }
    if sp.as_deref().is_some_and(|sp| !is_valid_policy_name(sp)) {
        return None;
    }
    Some(PolicyTags { p, sp })
}

/// RFC 7489 §6.3/§6.4: the only three policy values.
fn is_valid_policy_name(value: &str) -> bool {
    matches!(value, "none" | "quarantine" | "reject")
}

/// The verdict for a message that does not carry exactly one author domain.
///
/// RFC 7489 §6.6.1 defines DMARC through the domain of the `From:` field, and
/// a message with more than one `From:` address has no single author domain,
/// so it is not subject to DMARC processing. It is reported as `permerror`
/// with no policy: never `pass` (the old first-address evaluation recorded
/// `dmarc=pass` for a message whose second `From:` was the spoofed one,
/// issue #113) and never `fail` with a policy, so enforcement cannot refuse a
/// message merely for carrying several addresses.
pub fn author_domain_ambiguous() -> DmarcResult {
    DmarcResult {
        verdict: DmarcVerdict::PermError,
        from_domain: String::new(),
        policy: "none".to_string(),
    }
}

/// RFC 7489 relaxed alignment: `auth_domain` equals `from_domain` or is a
/// parent of it (or `from_domain` is a subdomain of `auth_domain`).
fn domains_align(auth_domain: &str, from_domain: &str) -> bool {
    if auth_domain.eq_ignore_ascii_case(from_domain) {
        return true;
    }
    from_domain
        .to_ascii_lowercase()
        .ends_with(&format!(".{}", auth_domain.to_ascii_lowercase()))
}

/// The organizational domain (RFC 7489 §3.2): the last two labels of a
/// domain, used as the DMARC fallback when the exact domain has no record.
fn organizational_domain(domain: &str) -> String {
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() <= 2 {
        domain.to_string()
    } else {
        labels[labels.len() - 2..].join(".")
    }
}
