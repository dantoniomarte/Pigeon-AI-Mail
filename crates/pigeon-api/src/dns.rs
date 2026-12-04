//! The DNS seam for domain verification.
//!
//! One lookup is all the API needs: the TXT record an organization publishes to
//! prove it controls a domain. [`TxtResolver`] is that lookup, so the endpoint is
//! testable without a DNS server — the same shape `pigeon-smtp` uses for MX and
//! for inbound SPF/DKIM/DMARC (`dns::MxSource`, `auth::AuthDnsSource`), and the
//! same shape [`crate::wkd::KeyFetcher`] uses for key discovery.
//!
//! # Why the seam lives here
//!
//! `pigeon-smtp` owns the only production DNS client in the workspace, but it
//! depends on this crate, so reusing its resolver would be a dependency cycle.
//! `hickory-resolver` is already a workspace dependency (pinned by the SMTP
//! crate); [`HickoryTxtResolver`] is the thin API-side adapter over it.
//!
//! # Failure semantics
//!
//! "No record published" and "NXDOMAIN" are `Ok(vec![])`, not errors: an admin
//! who has not created the record yet is in a normal state, and the endpoint
//! answers `422` naming the record to publish. A resolver failure is
//! [`DnsError`], which the handler maps to `503 unavailable` — never to a
//! verification, because "could not check" must not read as "checked and fine".

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::OnceLock;

pub use hickory_resolver::TokioResolver;

/// Boxed future returned by [`TxtResolver`] (no `async-trait` dependency for one
/// method).
pub type TxtFuture<'a> = Pin<Box<dyn Future<Output = Result<Vec<String>, DnsError>> + Send + 'a>>;

/// A DNS lookup that could not be answered.
///
/// Distinct from "no records": the caller must be able to tell "the record is not
/// published" (the admin has work to do) from "the resolver is unreachable" (retry
/// later, and never treat the claim as proven).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsError {
    /// Operator-facing explanation.
    pub detail: String,
}

impl DnsError {
    /// Build an error from any message.
    pub fn new(detail: impl Into<String>) -> Self {
        Self {
            detail: detail.into(),
        }
    }
}

impl fmt::Display for DnsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.detail)
    }
}

impl std::error::Error for DnsError {}

/// The DNS lookup behind domain verification.
///
/// Implementations return every TXT record of `name`, one string per record (a
/// record's character-strings joined, distinct records kept distinct) and an empty
/// vector when the name publishes none.
pub trait TxtResolver: Send + Sync {
    /// TXT records published at `name` (fully qualified, trailing dot optional).
    fn txt<'a>(&'a self, name: &'a str) -> TxtFuture<'a>;
}

/// Production [`TxtResolver`]: `hickory-resolver` over the system configuration.
///
/// The resolver is built on first use, inside the async context that performs the
/// lookup, and then reused: building reads `/etc/resolv.conf`, which is not
/// something a request should repeat per call. A failed build is not cached, so a
/// transient failure during container startup retries on the next request instead
/// of leaving the process without DNS for its lifetime.
#[derive(Debug, Default)]
pub struct HickoryTxtResolver {
    resolver: OnceLock<TokioResolver>,
}

impl HickoryTxtResolver {
    /// A resolver that builds its client lazily.
    pub fn new() -> Self {
        Self::default()
    }

    /// The shared client, built on first use.
    fn client(&self) -> Result<&TokioResolver, DnsError> {
        if let Some(resolver) = self.resolver.get() {
            return Ok(resolver);
        }
        let built = TokioResolver::builder_tokio()
            .map_err(|error| {
                DnsError::new(format!(
                    "cannot read the system resolver configuration: {error}"
                ))
            })?
            .with_options({
                // A claim that was just published must verify on the immediate
                // retry: hickory's negative cache would otherwise serve the
                // earlier "no records" answer until the SOA-controlled negative
                // TTL expires, and the admin would keep seeing 422 for a record
                // that is already live (review advisory R4-001). The claim state
                // was never at risk — this is about the documented retry being
                // effective now rather than minutes later.
                let mut options = hickory_resolver::config::ResolverOpts::default();
                options.negative_min_ttl = Some(std::time::Duration::ZERO);
                options.negative_max_ttl = Some(std::time::Duration::ZERO);
                options
            })
            .build();
        // Another request may have won the race; either value is a working client.
        let _ = self.resolver.set(built);
        self.resolver.get().ok_or_else(|| {
            DnsError::new("the DNS client could not be initialized for this process")
        })
    }
}

impl TxtResolver for HickoryTxtResolver {
    fn txt<'a>(&'a self, name: &'a str) -> TxtFuture<'a> {
        Box::pin(async move {
            let resolver = self.client()?;
            match resolver.txt_lookup(name).await {
                Ok(lookup) => Ok(lookup
                    .iter()
                    // One TXT record is one entry: its character-strings join
                    // without separators, while distinct records stay distinct.
                    .map(|record| {
                        record
                            .txt_data()
                            .iter()
                            .map(|part| String::from_utf8_lossy(part).to_string())
                            .collect::<String>()
                    })
                    .collect()),
                // "Not published" and NXDOMAIN are answers, not failures.
                Err(error) if !is_dns_outage(&error) => Ok(Vec::new()),
                Err(error) => Err(DnsError::new(format!(
                    "TXT lookup of {name} failed: {error}"
                ))),
            }
        })
    }
}

/// `true` when the lookup failure means "the resolver could not answer" — an
/// outage that the verify handler turns into a `503`. "The name exists but has
/// no TXT records" and NXDOMAIN are answers (the claim is simply unverified)
/// and map to an empty record list instead.
fn is_dns_outage(error: &hickory_resolver::ResolveError) -> bool {
    !(error.is_no_records_found() || error.is_nx_domain())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_resolver_that_cannot_answer_is_an_outage() {
        // The outage direction of the classification: anything that is not an
        // "answer" maps to DnsError and the verify handler answers 503. The
        // answer direction (no-records / NXDOMAIN) is pinned end-to-end by the
        // integration tests and the published-record flow.
        let error = hickory_resolver::ResolveError::from(
            hickory_resolver::ResolveErrorKind::Message("simulated: nameservers unreachable"),
        );
        assert!(is_dns_outage(&error));
    }
}
