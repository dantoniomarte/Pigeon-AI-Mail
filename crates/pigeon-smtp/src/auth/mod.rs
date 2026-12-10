//! Inbound authentication: SPF (RFC 7208), DKIM verification (via
//! `pigeon-dkim`), and DMARC policy evaluation (RFC 7489).
//!
//! The evaluation runs after recipient resolution and before storage: the
//! verdicts decorate the stored copy. Enforcement (refusing mail on DMARC
//! `p=reject`) is a config flag that ships off — v0.1 records and surfaces,
//! it does not reject.

#[cfg(test)]
#[path = "tests.rs"]
mod auth_tests;
pub mod dmarc;
pub mod dns;
pub mod runtime;
pub mod spf;

use crate::error::Result;

/// The three authentication verdicts for one inbound message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthVerdicts {
    pub spf: spf::SpfResult,
    pub dkim: DkimSummary,
    pub dmarc: dmarc::DmarcResult,
}

/// DKIM verification outcome: which signatures passed, which failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DkimSummary {
    /// No `DKIM-Signature` header present, or no signature could be checked.
    None,
    /// At least one signature verified.
    Pass(Vec<String>),
    /// Signatures present but none verified (reasons attached).
    Fail(Vec<String>),
    /// DNS or structural error prevented evaluation.
    TempError(String),
}

impl DkimSummary {
    pub fn as_str(&self) -> &'static str {
        match self {
            DkimSummary::None => "none",
            DkimSummary::Pass(_) => "pass",
            DkimSummary::Fail(_) => "fail",
            DkimSummary::TempError(_) => "temperror",
        }
    }
}

impl Default for AuthVerdicts {
    fn default() -> Self {
        Self {
            spf: spf::SpfResult {
                verdict: spf::SpfVerdict::None,
                domain: String::new(),
            },
            dkim: DkimSummary::None,
            dmarc: dmarc::DmarcResult {
                verdict: dmarc::DmarcVerdict::None,
                from_domain: String::new(),
                policy: "none".to_string(),
            },
        }
    }
}

impl AuthVerdicts {
    /// The `Authentication-Results` header value (RFC 8601, simplified).
    pub fn authentication_results(&self, hostname: &str) -> String {
        // RFC 8601 §2.7.2: the null reverse-path is rendered as `<>`, never as
        // an empty (and therefore malformed) property value.
        let mailfrom = if self.spf.domain.is_empty() {
            "<>"
        } else {
            self.spf.domain.as_str()
        };
        let spf_part = format!("spf={} smtp.mailfrom={mailfrom}", self.spf.as_str());
        let dkim_part = match &self.dkim {
            DkimSummary::None => "dkim=none".to_string(),
            // RFC 8601 §2.7.2: each signature's domain is its own method
            // instance; `header.d=a b` would leave `b` as a stray token.
            DkimSummary::Pass(domains) => domains
                .iter()
                .map(|domain| format!("dkim=pass header.d={domain}"))
                .collect::<Vec<_>>()
                .join("; "),
            DkimSummary::Fail(_) => "dkim=fail".to_string(),
            DkimSummary::TempError(_) => "dkim=temperror".to_string(),
        };
        let dmarc_part = format!(
            "dmarc={} header.from={}",
            self.dmarc.as_str(),
            self.dmarc.from_domain
        );
        format!("{hostname}; {spf_part}; {dkim_part}; {dmarc_part}")
    }

    /// The compact event detail: `auth=spf:pass,dkim:pass,dmarc:pass`.
    pub fn event_detail(&self) -> String {
        format!(
            "auth=spf:{},dkim:{},dmarc:{}",
            self.spf.as_str(),
            self.dkim.as_str(),
            self.dmarc.as_str()
        )
    }
}

/// Evaluate all three checks for one inbound message.
///
/// `dns` is the authentication DNS source (TXT for SPF/DMARC/DKIM keys, A and
/// AAAA for the SPF `a`/`mx` mechanisms). `peer_ip` is the connecting IP from
/// `envelope.peer`. `mail_from_domain` is the envelope sender's domain.
/// `parsed` is the parsed message (headers for DKIM, body for hashing).
pub fn evaluate(
    dns: &dyn dns::AuthDnsSource,
    peer_ip: std::net::IpAddr,
    mail_from_domain: &str,
    parsed: &crate::server::ParsedMessage,
) -> Result<AuthVerdicts> {
    // SPF: check the envelope sender's domain against the connecting IP.
    // RFC 7208 §2.1: a null reverse-path has no domain to authorize, so the
    // result is `none` — the empty name is never looked up.
    let spf_result = if mail_from_domain.is_empty() {
        spf::SpfResult {
            verdict: spf::SpfVerdict::None,
            domain: String::new(),
        }
    } else {
        spf::check(dns, peer_ip, mail_from_domain)
    };

    // DKIM: verify every DKIM-Signature header against the message.
    let dkim_result = verify_dkim(dns, parsed);

    // DMARC: evaluate alignment and policy for the author domain.
    //
    // RFC 7489 §6.6.1 defines DMARC through the single domain of the `From:`
    // field. The old code took `addresses("From").first()`, so a message with
    // `From: attacker` (passing its own SPF policy) plus a second
    // `From: victim` was judged against the attacker and recorded
    // `dmarc=pass` — a spoofing bypass (issue #113). More than one address is
    // therefore not evaluated at all: `permerror`, never `pass`.
    let from_addresses = parsed.addresses("From");
    let dmarc_result = if from_addresses.len() > 1 {
        dmarc::author_domain_ambiguous()
    } else {
        let from_domain = from_addresses
            .first()
            .map(|addr| addr.domain().to_string())
            .unwrap_or_default();
        dmarc::evaluate(dns, &spf_result, &dkim_result, &from_domain)
    };

    Ok(AuthVerdicts {
        spf: spf_result,
        dkim: dkim_result,
        dmarc: dmarc_result,
    })
}

/// Verify all DKIM-Signature headers on the message.
pub(crate) fn verify_dkim(
    dns: &dyn dns::AuthDnsSource,
    parsed: &crate::server::ParsedMessage,
) -> DkimSummary {
    let signatures: Vec<&(String, String)> = parsed
        .headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("DKIM-Signature"))
        .collect();
    if signatures.is_empty() {
        return DkimSummary::None;
    }

    // DKIM body hashing is byte-exact (RFC 6376 §3.7): the canonicalization
    // in pigeon-dkim operates on UTF-8 text, so a body with invalid UTF-8
    // sequences cannot be verified without corrupting it via lossy
    // conversion (issue #111 F3). Skip those signatures rather than report
    // a false fail — the body hash would never match the corrupted bytes.
    let Ok(body) = std::str::from_utf8(&parsed.body) else {
        return DkimSummary::TempError(
            "body is not valid UTF-8; DKIM verification requires byte-exact \
             canonicalization and is not attempted"
                .to_string(),
        );
    };

    let mut passed_domains = Vec::new();
    let mut failures = Vec::new();

    for (_, value) in &signatures {
        // Parse the tag pairs first (issue #116 F5): the old substring
        // splits (`value.split("s=")`) matched the first occurrence anywhere,
        // so the common `t=s` canonicalization tag broke the selector parse
        // and base64 padding could misdirect the lookup. Tag-pair parsing
        // splits on `;` and matches the tag name exactly.
        let tags = parse_dkim_tags(value);
        let selector = tags.get("s").cloned().unwrap_or_default();
        let domain_tag = tags.get("d").cloned().unwrap_or_default();

        // Resolve the DKIM key through the auth DNS source.
        let key = if selector.is_empty() || domain_tag.is_empty() {
            None
        } else {
            let name = format!("{selector}._domainkey.{domain_tag}.");
            self::runtime::block_on_any(async { dns.txt(&name).await.ok() })
                .and_then(|result| result.ok())
                .and_then(|records| records.into_iter().next())
        };

        let Some(key_record) = key else {
            // No key published: the signature cannot be checked — skip it
            // rather than report a false fail (issue #109 R3 fix, kept).
            continue;
        };

        match pigeon_dkim::verify::verify_message(value, &parsed.headers, body, |_| {
            Some(key_record.clone())
        }) {
            Ok(result) => {
                if result.passed {
                    passed_domains.push(result.domain.clone());
                } else {
                    failures.push(
                        result
                            .reason
                            .clone()
                            .unwrap_or_else(|| "verification failed".to_string()),
                    );
                }
            }
            Err(error) => {
                // Structural errors in the signature header itself —
                // forward the detail (issue #121 F8: the old catch-all
                // replaced every error with a generic message).
                failures.push(error.to_string());
            }
        }
    }

    if !passed_domains.is_empty() {
        DkimSummary::Pass(passed_domains)
    } else if failures.is_empty() {
        // All signatures were skipped (no key published for any): report
        // "none" rather than "fail" — we could not check, we did not fail.
        DkimSummary::None
    } else {
        DkimSummary::Fail(failures)
    }
}

/// Parse a `DKIM-Signature` value into `tag → value` pairs (issue #116 F5).
///
/// RFC 6376 §3.2: the value is `tag=value` pairs separated by `;`, with
/// optional whitespace around each. Splitting on `;` and then on the first
/// `=` gives the exact tag names — no substring matching that `t=s` can
/// confuse with `s=`.
fn parse_dkim_tags(value: &str) -> std::collections::BTreeMap<String, String> {
    let mut tags = std::collections::BTreeMap::new();
    for pair in value.split(';') {
        let pair = pair.trim();
        if let Some((name, tag_value)) = pair.split_once('=') {
            tags.insert(name.trim().to_string(), tag_value.trim().to_string());
        }
    }
    tags
}

#[cfg(test)]
mod fmt_tests {
    use super::*;

    #[test]
    fn authentication_results_keeps_each_dkim_domain_a_separate_method() {
        let verdicts = AuthVerdicts {
            dkim: DkimSummary::Pass(vec!["a.example".to_string(), "b.example".to_string()]),
            ..AuthVerdicts::default()
        };
        assert_eq!(
            verdicts.authentication_results("mail.example.org"),
            "mail.example.org; spf=none smtp.mailfrom=<>; \
             dkim=pass header.d=a.example; dkim=pass header.d=b.example; \
             dmarc=none header.from="
        );
    }
}
