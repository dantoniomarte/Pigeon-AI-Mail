//! Outbound ESMTP delivery.
//!
//! The dialogue is the one every MTA speaks:
//!
//! ```text
//! connect -> 220 banner
//! EHLO pigeon-mail -> 250 (capabilities)
//!   STARTTLS offered?  -> STARTTLS -> 220 -> TLS handshake -> EHLO again
//! MAIL FROM:<sender> -> 250
//! RCPT TO:<rcpt>     -> 250            (one per recipient)
//! DATA               -> 354 -> message + "." -> 250
//! QUIT               -> 221
//! ```
//!
//! The reply **class** after `DATA` is the transaction's verdict:
//!
//! * `250` → [`DeliveryStatus::Sent`],
//! * `4xx` → [`DeliveryStatus::Deferred`] (retry, the queue backs off),
//! * `5xx` → the message itself was refused, with no recipient to blame.
//!
//! # Which refusal blames whom
//!
//! A refusal *before* `DATA` is not a verdict on the message, so it is not one on
//! every recipient of the transaction either. Each phase means something different:
//!
//! * `RCPT TO` `5xx` → **that address** bounced. Its siblings are still offered,
//!   `DATA` is sent whenever at least one of them was accepted, and only the
//!   addresses that received a `RCPT TO` `5xx` are ever suppressed — never the
//!   whole recipient list (Gitea #105). [`RecipientVerdict`] records the
//!   per-address answers every suppression is derived from.
//! * `RCPT TO` `4xx` → **that address** defers. `DATA` is not sent: the queue is
//!   per message, so the retry re-offers the whole domain, and delivering the
//!   accepted siblings now would put a second copy in their mailbox on that retry.
//! * `MAIL FROM` `4xx`/`5xx` → the **sender** was refused (a receiver blocklist, an
//!   SPF failure at the receiver). The transaction defers with **no recipient
//!   attached**, so a transient sender-side block cannot suppress anybody
//!   (Gitea #107).
//! * `530`/`535` at any phase → the peer demands `AUTH`, which this dialogue does
//!   not speak (see [`SMTP_OUT_ADDR_ENV`]): an operator/configuration error, so the
//!   job defers and nothing is suppressed (Gitea #106).
//!
//! # TLS posture
//!
//! `STARTTLS` is used whenever the peer advertises it, and the default verifier
//! checks the peer's certificate chain against the Mozilla roots compiled into
//! the binary (`webpki-roots`) and the hostname of the exchanger that was
//! dialled. A peer that advertises `STARTTLS` and then refuses the upgrade is a
//! transient failure — never a plaintext downgrade (RFC 3207 §4 / RFC 7435):
//! `required` reports the delivery as failed and `opportunistic` defers it so
//! the queue retries or the next MX is tried. `PIGEON_SMTP_OUT_TLS=insecure`
//! swaps in the accept-any verifier (one warning at startup) for a peer whose
//! certificate cannot validate. [`pigeon_core::StartTlsMode`] still decides what
//! happens when the peer does *not* offer TLS: `required` fails the delivery,
//! `opportunistic` sends in clear text.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use pigeon_core::config::OutboundTlsVerification;
use pigeon_core::{EmailAddress, StartTlsMode};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::dns::{MxRecord, MxResolver};
use crate::error::{Result, SmtpError};
use crate::server::Reply;

/// Environment variable naming a smarthost every outbound message is relayed
/// through (`host:port`), instead of resolving the recipient's MX.
///
/// This is the "outbound address" of the deployment: a fresh install can point
/// it at a provider's submission host while direct-to-MX delivery is what the
/// default (unset) does.
pub const SMTP_OUT_ADDR_ENV: &str = "PIGEON_SMTP_OUT_ADDR";

/// The operator's FQDN, announced by the inbound banner, the `Received:` header
/// and the outbound `EHLO` greeting (issue #84).
pub const SMTP_HOSTNAME_ENV: &str = "PIGEON_SMTP_HOSTNAME";

/// Outbound peer-certificate policy: `verify` (default) or `insecure`.
///
/// [`DeliveryConfig::from_env`] parses it and logs one warning when `insecure`
/// is active. `verify` is the only mode that authenticates the MX.
pub const SMTP_OUT_TLS_ENV: &str = "PIGEON_SMTP_OUT_TLS";

/// How long a single command may take before the attempt is abandoned.
pub const DEFAULT_COMMAND_TIMEOUT: Duration = Duration::from_secs(120);

/// Wall-clock budget for one whole delivery attempt (every domain, every
/// exchanger, every MX lookup, every command).
///
/// A per-command timeout does not bound an attempt: one attempt speaks many
/// commands (banner, `EHLO`, `STARTTLS`, handshake, `MAIL`, one `RCPT` per
/// recipient, `DATA`, the message, `QUIT`) and a multi-domain message runs one
/// transaction per domain. A peer that answers just fast enough never trips a
/// per-command timeout while the attempt as a whole drifts past the queue's claim
/// lease ([`crate::worker::DEFAULT_LEASE_SECS`]) — and a worker past its lease has
/// its job reclaimed and dead-lettered while it is still mid-transaction (Gitea
/// #33). This budget closes that: the attempt ends at the budget with a
/// **retryable deferral**, and the lease is asserted larger than it by a test in
/// [`crate::worker`], so the invariant is checked, not assumed.
///
/// The budget covers **every** operation of the attempt that can block, MX
/// resolution included: a lookup that stalls is bounded by what is left of the
/// budget exactly like a command, so a resolver cannot push the attempt past the
/// budget before the first byte of SMTP is spoken. How a resolver bounds its own
/// queries stays its own implementation detail — the outer bound here is what
/// makes the invariant true.
///
/// The attempt is therefore bounded, not the lease. A stalled peer (or resolver)
/// that used to hold one command for up to [`DEFAULT_COMMAND_TIMEOUT`] — and the
/// whole attempt for far longer — now costs at most this budget per attempt, which
/// is the deliberate behavior change.
pub const DELIVERY_ATTEMPT_BUDGET_SECS: u64 = 240;

/// The name announced in `EHLO` (never used for authentication).
pub const DEFAULT_EHLO_NAME: &str = "pigeon-mail";

/// Verdict for one delivery attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryStatus {
    /// The peer accepted the message (`250` after `DATA`).
    Sent,
    /// Temporary failure (`4xx`, timeout, connection refused): retry.
    Deferred,
    /// Permanent failure (`5xx`): do not retry. Only a `RCPT TO` `5xx` is a
    /// per-recipient bounce and may suppress the address it was received for.
    Bounced,
    /// Local refusal (for example `STARTTLS` required but not offered).
    Failed,
}

impl DeliveryStatus {
    /// Lowercase wire/storage spelling.
    pub const fn as_str(self) -> &'static str {
        match self {
            DeliveryStatus::Sent => "sent",
            DeliveryStatus::Deferred => "deferred",
            DeliveryStatus::Bounced => "bounced",
            DeliveryStatus::Failed => "failed",
        }
    }

    /// Map an SMTP reply code to a verdict.
    ///
    /// Codes outside `2xx`/`4xx`/`5xx` are protocol errors at the call site;
    /// here they are treated as deferred so a broken peer cannot cause a bounce
    /// (and, with it, a suppression) for the recipient.
    pub const fn from_code(code: u16) -> Self {
        match code / 100 {
            2 => DeliveryStatus::Sent,
            5 => DeliveryStatus::Bounced,
            _ => DeliveryStatus::Deferred,
        }
    }
}

/// One delivery attempt's outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryResult {
    /// Verdict for the whole message: the aggregate over [`Self::groups`].
    pub status: DeliveryStatus,
    /// Mail exchanger that was tried (or the relay host). With several recipient
    /// domains this is the distinct host list, comma-separated.
    pub mx_host: String,
    /// SMTP reply code; `421` when no peer answered at all.
    pub code: u16,
    /// Reply text or transport error, for the event log.
    pub message: String,
    /// Per recipient domain detail, in the order the domains were tried.
    ///
    /// MX routing is per **recipient** domain, so one message can end with
    /// several verdicts (`example.org` accepted, `example.net` deferred). The
    /// queue, however, holds one row per message: [`Self::status`] is the
    /// aggregate, and this list is what lets the worker attribute a bounce to the
    /// recipients that actually bounced.
    pub groups: Vec<DeliveryGroup>,
    /// Per recipient detail of **this** transaction, in `RCPT TO` order.
    ///
    /// A domain group carries the verdicts of its own transaction; the aggregate
    /// over several groups leaves this empty and exposes the groups' verdicts
    /// through [`Self::recipients_with`]. Only these verdicts can suppress an
    /// address, which is what keeps a `MAIL FROM`, authentication or `DATA`-phase
    /// refusal from blaming a mailbox it knows nothing about (Gitea #105–#107).
    pub verdicts: Vec<RecipientVerdict>,
}

/// What the peer answered about **one** recipient, at `RCPT TO` time.
///
/// A transaction carries the recipients of one domain, but their fates are
/// independent: an MX can accept one mailbox and refuse its sibling. The answer is
/// therefore recorded per address, which is what lets a `5xx` suppress only the
/// addresses it was actually received for (Gitea #105).
///
/// A `530`/`535` is never a recipient verdict: the transaction defers instead (see
/// [`is_auth_required`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecipientVerdict {
    /// The address the peer answered about.
    pub recipient: EmailAddress,
    /// The address's own verdict: [`DeliveryStatus::Sent`] for a `2xx`, `Bounced`
    /// for a `5xx`, `Deferred` for a `4xx`.
    ///
    /// After `DATA` this is the transaction's answer for that address: a
    /// whole-message `5xx` marks the accepted addresses [`DeliveryStatus::Failed`],
    /// never `Bounced`, because the message was refused rather than the mailbox.
    pub status: DeliveryStatus,
    /// The reply code this verdict came from (the `RCPT TO` code, or the `DATA`
    /// code when the whole message was refused).
    pub code: u16,
    /// The reply text, for the event log and the suppression reason.
    pub message: String,
}

impl DeliveryResult {
    fn new(
        status: DeliveryStatus,
        mx_host: impl Into<String>,
        code: u16,
        message: impl Into<String>,
    ) -> Self {
        Self {
            status,
            mx_host: mx_host.into(),
            code,
            message: message.into(),
            groups: Vec::new(),
            verdicts: Vec::new(),
        }
    }

    /// Attach the transaction's per-recipient verdicts.
    fn with_verdicts(mut self, verdicts: Vec<RecipientVerdict>) -> Self {
        self.verdicts = verdicts;
        self
    }

    /// The recipients whose **own** reply was `status`.
    ///
    /// Used to suppress exactly the addresses a `RCPT TO` `5xx` was received for,
    /// instead of every recipient of the transaction or of a multi-domain message.
    /// A refusal that blames nobody — `MAIL FROM` (`5xx`/`4xx`), an authentication
    /// demand, a `DATA`-phase rejection, a transport failure — has no verdict to
    /// match, so it returns an empty list and can never suppress an address
    /// (Gitea #105, #106, #107).
    pub fn recipients_with(&self, status: DeliveryStatus) -> Vec<EmailAddress> {
        if self.groups.is_empty() {
            return matching_recipients(&self.verdicts, status);
        }
        self.groups
            .iter()
            .flat_map(|group| matching_recipients(&group.result.verdicts, status))
            .collect()
    }
}

/// The addresses whose verdict is `status`, in the order the peer answered them.
fn matching_recipients(verdicts: &[RecipientVerdict], status: DeliveryStatus) -> Vec<EmailAddress> {
    verdicts
        .iter()
        .filter(|verdict| verdict.status == status)
        .map(|verdict| verdict.recipient.clone())
        .collect()
}

/// One SMTP transaction: the recipients that share a domain, and its verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryGroup {
    /// Recipient domain this transaction was addressed to. Empty when the whole
    /// message went through a relay, which is not domain-scoped.
    pub domain: String,
    /// Verdict for this domain's recipients.
    pub result: DeliveryResult,
    /// The recipients carried by this transaction.
    pub recipients: Vec<EmailAddress>,
}

/// Outbound delivery tuning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryConfig {
    /// What to do when the peer does not offer `STARTTLS`.
    pub starttls: StartTlsMode,
    /// How the peer's certificate is authenticated (`PIGEON_SMTP_OUT_TLS`).
    pub tls_verification: OutboundTlsVerification,
    /// `EHLO` argument.
    pub ehlo_name: String,
    /// Per-command budget.
    pub timeout: Duration,
    /// Smarthost `(host, port)`; when set, MX resolution is skipped.
    pub relay: Option<(String, u16)>,
}

impl Default for DeliveryConfig {
    fn default() -> Self {
        Self {
            starttls: StartTlsMode::Required,
            tls_verification: OutboundTlsVerification::Verify,
            ehlo_name: DEFAULT_EHLO_NAME.to_string(),
            timeout: DEFAULT_COMMAND_TIMEOUT,
            relay: None,
        }
    }
}

impl DeliveryConfig {
    /// Build from the process environment: `PIGEON_SMTP_OUT_ADDR` selects a
    /// smarthost, `PIGEON_SMTP_OUT_TLS` selects the certificate policy, and
    /// `PIGEON_SMTP_HOSTNAME` — the same FQDN the inbound banner already uses —
    /// becomes the outbound `EHLO` argument. An unusable value is a startup
    /// error, not a silent default.
    pub fn from_env(starttls: StartTlsMode) -> Result<Self> {
        let mut config = Self {
            starttls,
            ..Self::default()
        };
        let hostname = std::env::var(SMTP_HOSTNAME_ENV);
        config.ehlo_name = Self::ehlo_name_from(match &hostname {
            Ok(value) => Some(value.as_str()),
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(SmtpError::Config(format!(
                    "{SMTP_HOSTNAME_ENV} is not valid Unicode"
                )))
            }
            Err(_) => None,
        })?;
        match std::env::var(SMTP_OUT_ADDR_ENV) {
            Ok(raw) if raw.trim().is_empty() => {}
            Ok(raw) => config.relay = Some(parse_host_port(raw.trim())?),
            Err(std::env::VarError::NotPresent) => {}
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(SmtpError::Config(format!(
                    "{SMTP_OUT_ADDR_ENV} is not valid Unicode"
                )))
            }
        }
        match std::env::var(SMTP_OUT_TLS_ENV) {
            // An exported-but-empty variable is unset, matching the core config.
            Ok(raw) if raw.trim().is_empty() => {}
            Ok(raw) => config.tls_verification = OutboundTlsVerification::parse(&raw)?,
            Err(std::env::VarError::NotPresent) => {}
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(SmtpError::Config(format!(
                    "{SMTP_OUT_TLS_ENV} is not valid Unicode"
                )))
            }
        }
        if config.tls_verification == OutboundTlsVerification::Insecure {
            tracing::warn!(
                "{SMTP_OUT_TLS_ENV}=insecure: outbound SMTP accepts any server certificate; an on-path attacker can read and rewrite every message"
            );
        }
        Ok(config)
    }

    /// Resolve the `EHLO` name from the raw value: blank or unset keeps the literal with a startup warn (R2); real values pass the inbound sanitizer (R3).
    fn ehlo_name_from(hostname: Option<&str>) -> Result<String> {
        match hostname.map(str::trim) {
            Some("") | None => {
                tracing::warn!("{SMTP_HOSTNAME_ENV} is not set or empty: outbound sessions announce \"{DEFAULT_EHLO_NAME}\", which receivers enforcing RFC 2821 §4.1.1.1 reject before RCPT");
                Ok(DEFAULT_EHLO_NAME.to_string())
            }
            Some(name) => Ok(crate::server::sanitize_helo(name)),
        }
    }

    /// Relay every message through `host:port`.
    pub fn with_relay(mut self, host: impl Into<String>, port: u16) -> Self {
        self.relay = Some((host.into(), port));
        self
    }
}

/// Parse `host:port`, rejecting a missing port: guessing 25 for a smarthost
/// would silently deliver somewhere the operator did not ask for.
pub fn parse_host_port(raw: &str) -> Result<(String, u16)> {
    let (host, port) = raw.rsplit_once(':').ok_or_else(|| {
        SmtpError::Config(format!(
            "{SMTP_OUT_ADDR_ENV} must be host:port, got {raw:?}"
        ))
    })?;
    let host = host.trim().trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() {
        return Err(SmtpError::Config(format!(
            "{SMTP_OUT_ADDR_ENV} has an empty host in {raw:?}"
        )));
    }
    let port = port.trim().parse::<u16>().map_err(|error| {
        SmtpError::Config(format!("{SMTP_OUT_ADDR_ENV} port is not a number: {error}"))
    })?;
    Ok((host.to_string(), port))
}

/// Client for outbound delivery.
pub struct OutboundSmtpClient {
    resolver: MxResolver,
    config: DeliveryConfig,
}

impl OutboundSmtpClient {
    /// Build a client over an [`MxResolver`].
    pub fn new(resolver: MxResolver, config: DeliveryConfig) -> Self {
        Self { resolver, config }
    }

    /// Delivery configuration, for tests and logging.
    pub fn config(&self) -> &DeliveryConfig {
        &self.config
    }

    /// The deadline for an attempt starting **now**:
    /// [`DELIVERY_ATTEMPT_BUDGET_SECS`] from the current instant.
    ///
    /// The worker passes this to [`Self::deliver`]. A test injects a smaller
    /// deadline instead of waiting four minutes for the real budget.
    pub fn attempt_deadline(&self) -> Instant {
        Instant::now() + Duration::from_secs(DELIVERY_ATTEMPT_BUDGET_SECS)
    }

    /// Deliver `mime` (the exact bytes stored for the message) to every
    /// recipient, **one SMTP transaction per recipient domain**.
    ///
    /// `mime` is signed by the caller (see [`crate::worker`]) because signature
    /// generation belongs with the queue, not the socket.
    ///
    /// # Why per recipient domain
    ///
    /// MX records describe where a **recipient's** domain accepts mail. Routing a
    /// message to the sender's own MX is issue #70: every external send looked up
    /// `from.domain()`, connected to this server's own exchanger and deferred
    /// forever. Recipients are therefore grouped by their own domain, each domain
    /// is resolved separately (with the per-candidate fallback of RFC 5321 §5.1),
    /// and each transaction carries only that domain's recipients. `MAIL FROM`
    /// stays the sender on every transaction, exactly like an MTA relaying one
    /// multi-domain message.
    ///
    /// A domain that cannot be resolved defers **only its own** recipients: the
    /// remaining domains are still attempted, and the aggregate verdict keeps the
    /// message in the queue for a retry.
    ///
    /// With a smarthost ([`DeliveryConfig::relay`]) MX records do not apply at
    /// all: the relay receives the whole recipient set in one transaction, as
    /// before.
    ///
    /// `deadline` is the overall wall-clock budget of this attempt
    /// ([`Self::attempt_deadline`] in production): every operation that can block —
    /// each MX lookup, the connect, the TLS handshake, and every command — is capped
    /// by what is left of it, and once it is spent the attempt ends with the
    /// transient timeout verdict a stalled peer produces — a deferral the queue
    /// retries, never a hang and never a bounce.
    pub async fn deliver(
        &self,
        from: &EmailAddress,
        recipients: &[EmailAddress],
        mime: &[u8],
        deadline: Instant,
    ) -> Result<DeliveryResult> {
        if let Some((host, port)) = &self.config.relay {
            // A relay is a single destination: one transaction, every recipient,
            // and the provider routes by domain.
            let candidates = vec![MxRecord {
                preference: 0,
                exchange: host.clone(),
            }];
            let result = self
                .deliver_candidates(host, *port, from, recipients, mime, &candidates, deadline)
                .await;
            return Ok(DeliveryResult {
                groups: vec![DeliveryGroup {
                    domain: String::new(),
                    result: result.clone(),
                    recipients: recipients.to_vec(),
                }],
                ..result
            });
        }

        let mut groups: Vec<DeliveryGroup> = Vec::new();
        for (domain, group) in group_by_domain(recipients) {
            let result = self
                .deliver_to_domain(&domain, from, &group, mime, deadline)
                .await;
            groups.push(DeliveryGroup {
                domain,
                result,
                recipients: group,
            });
        }
        Ok(aggregate(groups))
    }

    /// One recipient domain: resolve it, then try its exchangers in order.
    async fn deliver_to_domain(
        &self,
        domain: &str,
        from: &EmailAddress,
        recipients: &[EmailAddress],
        mime: &[u8],
        deadline: Instant,
    ) -> DeliveryResult {
        // MX resolution belongs to the attempt, not to a prelude before it: a
        // resolver that stalls would otherwise let a live attempt outlive the budget
        // — and with it the claim lease — before the first byte of SMTP is spoken.
        // The lookup is therefore bounded by what is left of the budget exactly like
        // a command; how the resolver bounds its own queries is its own business.
        let resolve_budget =
            match self.remaining_budget(deadline, &format!("resolving MX for {domain}")) {
                Ok(left) => left,
                Err(error) => {
                    return DeliveryResult::new(
                        DeliveryStatus::Deferred,
                        domain,
                        421,
                        error.to_string(),
                    )
                }
            };
        let candidates =
            match tokio::time::timeout(resolve_budget, self.resolver.resolve(domain)).await {
                Ok(Ok(candidates)) => candidates,
                // A failed lookup is this domain's problem only, and it is
                // retryable: report it as deferred instead of dropping the other
                // domains' deliveries.
                Ok(Err(error)) => {
                    return DeliveryResult::new(
                        DeliveryStatus::Deferred,
                        domain,
                        421,
                        format!("MX lookup failed: {error}"),
                    )
                }
                // The budget, not the resolver, ended the lookup: the same transient
                // shape an exhausted command produces, so this domain defers.
                Err(_elapsed) => {
                    return DeliveryResult::new(
                        DeliveryStatus::Deferred,
                        domain,
                        421,
                        budget_exhausted(&format!("resolving MX for {domain}")).to_string(),
                    )
                }
            };
        let port = self.resolver.port_for(domain);
        self.deliver_candidates(domain, port, from, recipients, mime, &candidates, deadline)
            .await
    }

    /// Try every candidate exchanger until one answers; defer when none does.
    ///
    /// `target` only names what is being delivered to — a recipient domain, or the
    /// relay host — for the log line and for the "nothing answered" verdict.
    ///
    /// The argument list is the attempt's envelope (sender, recipients, bytes) plus
    /// its routing and its deadline; bundling the envelope into a struct would only
    /// move the plumbing without making any call site clearer.
    #[allow(clippy::too_many_arguments)]
    async fn deliver_candidates(
        &self,
        target: &str,
        port: u16,
        from: &EmailAddress,
        recipients: &[EmailAddress],
        mime: &[u8],
        candidates: &[MxRecord],
        deadline: Instant,
    ) -> DeliveryResult {
        let mut last_error: Option<(String, String)> = None;
        // The budget's own text when the budget is what ended the last attempt, so
        // the verdict can lead with it instead of with a refusal the peer never gave.
        let mut budget_ended: Option<String> = None;
        for candidate in candidates {
            match self
                .deliver_to(&candidate.exchange, port, from, recipients, mime, deadline)
                .await
            {
                Ok(result) => return result,
                Err(error) => {
                    // Transport failure: try the next exchanger, remembering why
                    // this one did not work.
                    tracing::warn!(
                        target,
                        mx = %candidate.exchange,
                        %error,
                        "delivery attempt failed, trying the next mail exchanger"
                    );
                    // Only the last failure describes the verdict, so this is
                    // assigned rather than accumulated.
                    budget_ended = budget_exhaustion_text(&error).map(str::to_string);
                    last_error = Some((candidate.exchange.clone(), error.to_string()));
                }
            }
        }

        let (host, failure) = last_error.unwrap_or_else(|| {
            (
                target.to_string(),
                "no mail exchanger available".to_string(),
            )
        });
        // Nothing answered anywhere: defer so the queue retries with backoff.
        //
        // When the attempt budget is what ended the attempt, the verdict leads with
        // that instead of "no mail exchanger accepted the connection": the peer was
        // never given a verdict, the attempt ran out of time, and an operator reading
        // the deferral must see the difference (Gitea #33).
        let message = match budget_ended {
            Some(budget) => format!("{budget} (last exchanger tried: {host})"),
            None => format!("no mail exchanger accepted the connection: {failure}"),
        };
        DeliveryResult::new(DeliveryStatus::Deferred, host, 421, message)
    }

    /// One complete attempt against one host. `Err` means "transport failure,
    /// another exchanger may work"; every SMTP-level verdict is `Ok`.
    async fn deliver_to(
        &self,
        host: &str,
        port: u16,
        from: &EmailAddress,
        recipients: &[EmailAddress],
        mime: &[u8],
        deadline: Instant,
    ) -> Result<DeliveryResult> {
        let connect_budget = self.command_budget(deadline, host)?;
        let stream = tokio::time::timeout(connect_budget, TcpStream::connect((host, port)))
            .await
            .map_err(|_| SmtpError::Timeout(format!("connecting to {host}:{port}")))??;
        let _ = stream.set_nodelay(true);

        let mut wire = Wire::new(Stream::Plain(stream), self.config.timeout, deadline);
        let banner = wire.read_reply().await?;
        if banner.code != 220 {
            return Err(SmtpError::Protocol(format!(
                "{host} greeted with {} instead of 220: {}",
                banner.code,
                reply_text(&banner)
            )));
        }

        let ehlo = wire
            .command(&format!("EHLO {}", self.config.ehlo_name))
            .await?;
        if ehlo.code != 250 {
            return Err(SmtpError::Protocol(format!(
                "{host} refused EHLO with {}: {}",
                ehlo.code,
                reply_text(&ehlo)
            )));
        }

        let mut wire = if ehlo.has_capability("STARTTLS") {
            let starttls = wire.command("STARTTLS").await?;
            // 220 means "go ahead". A peer that advertised STARTTLS and then
            // refused it is a downgrade attempt (RFC 3207 §4 / RFC 7435): the
            // message must never continue in plaintext. `required` fails the
            // delivery; `opportunistic` defers it so the queue retries or the
            // next exchanger is tried.
            if starttls.code != 220 {
                return Ok(if self.config.starttls == StartTlsMode::Required {
                    self.starttls_missing(host, starttls.code, &reply_text(&starttls))
                } else {
                    self.starttls_refused(host, starttls.code, &reply_text(&starttls))
                });
            }
            let stream = wire.into_stream();
            // The handshake had no timeout of its own; the attempt budget is what
            // keeps a peer that opens a socket and then goes quiet from holding the
            // claim forever.
            let handshake_left = self.remaining_budget(
                deadline,
                &format!("waiting for the TLS handshake with {host}"),
            )?;
            // Naming the budget when it is the smaller of the two bounds keeps the
            // deferral readable: an exhausted attempt is not a slow handshake.
            let budget_capped = handshake_left < self.config.timeout;
            let tls = tokio::time::timeout(
                handshake_left.min(self.config.timeout),
                upgrade(stream, host, self.config.tls_verification),
            )
            .await
            .map_err(|_| {
                if budget_capped {
                    budget_exhausted(&format!("waiting for the TLS handshake with {host}"))
                } else {
                    SmtpError::Timeout(format!("the TLS handshake with {host} took too long"))
                }
            })??;
            let mut secure = Wire::new(Stream::Tls(Box::new(tls)), self.config.timeout, deadline);
            let again = secure
                .command(&format!("EHLO {}", self.config.ehlo_name))
                .await?;
            if again.code != 250 {
                return Err(SmtpError::Protocol(format!(
                    "{host} refused EHLO after STARTTLS with {}",
                    again.code
                )));
            }
            tracing::debug!(mx = %host, "delivery connection upgraded to TLS");
            secure
        } else {
            if self.config.starttls == StartTlsMode::Required {
                return Ok(self.starttls_missing(host, 250, "STARTTLS not advertised"));
            }
            tracing::debug!(mx = %host, "peer does not offer STARTTLS, sending in clear text");
            wire
        };

        let mail = wire.command(&format!("MAIL FROM:<{from}>")).await?;
        if mail.code / 100 != 2 {
            let _ = wire.command("QUIT").await;
            // The **sender** was refused, not a mailbox: a receiver blocklist or an
            // SPF failure (`550 5.7.1 sender rejected`) says nothing about any
            // recipient, and an authentication demand (`530`/`535`) says nothing
            // about the message either — it says the relay wants `AUTH`, which is
            // operator configuration (Gitea #106, #107). Both defer with **no
            // recipient attached**, so this transaction cannot suppress anybody;
            // only a `RCPT TO` `5xx` ever can.
            let message = if is_auth_required(mail.code) {
                format!(
                    "{host} requires authentication before it will take a sender ({} {}): configure {SMTP_OUT_ADDR_ENV} with a relay that accepts unauthenticated submission, or terminate the authentication upstream; deferred as an operator error, no suppression",
                    mail.code,
                    reply_text(&mail)
                )
            } else {
                format!(
                    "the sender was rejected at MAIL FROM ({} {}): a sender-side refusal blames no recipient, so the job defers instead of suppressing them",
                    mail.code,
                    reply_text(&mail)
                )
            };
            return Ok(DeliveryResult::new(
                DeliveryStatus::Deferred,
                host,
                mail.code,
                message,
            ));
        }

        // One verdict **per recipient** (Gitea #105): a refusal for one address must
        // never speak for its siblings, so the loop records what the peer said about
        // each of them and keeps going. These verdicts are the only thing that can
        // ever suppress an address.
        let mut verdicts: Vec<RecipientVerdict> = Vec::with_capacity(recipients.len());
        for recipient in recipients {
            let reply = wire.command(&format!("RCPT TO:<{recipient}>")).await?;
            if is_auth_required(reply.code) {
                // The session needs authentication, so every later command would
                // fail the same way: defer the whole transaction and blame nobody
                // (Gitea #106).
                let _ = wire.command("QUIT").await;
                return Ok(DeliveryResult::new(
                    DeliveryStatus::Deferred,
                    host,
                    reply.code,
                    format!(
                        "{host} requires authentication before it will take recipients ({recipient}: {} {}): operator/configuration error, not a recipient fault — deferred, no suppression",
                        reply.code,
                        reply_text(&reply)
                    ),
                ));
            }
            verdicts.push(RecipientVerdict {
                recipient: recipient.clone(),
                status: DeliveryStatus::from_code(reply.code),
                code: reply.code,
                message: reply_text(&reply),
            });
        }

        // `DATA` only when it can carry something: at least one recipient was
        // accepted, and no recipient asked for a retry. A retryable address keeps
        // its whole domain outstanding (the queue is per message), so delivering the
        // accepted siblings now would put a second copy in their mailbox on that
        // retry.
        let accepted = verdicts
            .iter()
            .filter(|verdict| verdict.status == DeliveryStatus::Sent)
            .count();
        let retryable = verdicts
            .iter()
            .any(|verdict| verdict.status == DeliveryStatus::Deferred);
        if accepted == 0 || retryable {
            let _ = wire.command("QUIT").await;
            let note = if retryable && accepted > 0 {
                // A `250` at `RCPT` promises nothing without `DATA`, so the accepted
                // addresses are still outstanding and are reported as deferred.
                for verdict in &mut verdicts {
                    if verdict.status == DeliveryStatus::Sent {
                        verdict.status = DeliveryStatus::Deferred;
                        verdict.message = format!(
                            "{} (no DATA was sent: a sibling recipient asked for a retry)",
                            verdict.message
                        );
                    }
                }
                "no DATA was sent: a retryable sibling keeps the whole domain outstanding"
            } else {
                ""
            };
            return Ok(transaction_result(host, verdicts, note));
        }

        let data = wire.command("DATA").await?;
        if data.code != 354 {
            let _ = wire.command("QUIT").await;
            // The peer refused the message before it took any bytes: no address was
            // blamed for that.
            return Ok(message_refusal(
                host,
                verdicts,
                data.code,
                &reply_text(&data),
                "DATA",
            ));
        }

        wire.write_block(&dot_stuff(mime)).await?;
        let answer = wire.read_reply().await?;
        let _ = wire.command("QUIT").await;
        if answer.code / 100 != 2 {
            // A non-`2xx` after `DATA` refuses the **message**, not a mailbox.
            return Ok(message_refusal(
                host,
                verdicts,
                answer.code,
                &reply_text(&answer),
                "the message after DATA",
            ));
        }

        // The transaction is complete: every address the peer accepted at `RCPT`
        // time received the message, and the addresses it refused are the ones that
        // bounced. Only the latter may be suppressed.
        let bounced = verdicts
            .iter()
            .filter(|verdict| verdict.status == DeliveryStatus::Bounced)
            .count();
        if bounced == 0 {
            return Ok(DeliveryResult::new(
                DeliveryStatus::Sent,
                host,
                answer.code,
                reply_text(&answer),
            )
            .with_verdicts(verdicts));
        }
        let delivered = verdicts.len() - bounced;
        Ok(DeliveryResult {
            status: DeliveryStatus::Bounced,
            mx_host: host.to_string(),
            code: verdicts
                .iter()
                .find(|verdict| verdict.status == DeliveryStatus::Bounced)
                .map_or(answer.code, |verdict| verdict.code),
            message: format!(
                "{delivered} of {} recipients accepted; bounced: {}",
                verdicts.len(),
                describe_verdicts(
                    verdicts
                        .iter()
                        .filter(|verdict| verdict.status == DeliveryStatus::Bounced)
                )
            ),
            groups: Vec::new(),
            verdicts,
        })
    }

    /// What is left of the attempt budget, or the **transient** timeout that says it
    /// is spent. `what` names the operation the budget ran out on, so an operator
    /// reading the deferral knows which step consumed it.
    ///
    /// `Err` is the shape a per-command timeout already produces, so an exhausted
    /// attempt defers (and the queue retries) exactly like a slow peer — it is never
    /// mistaken for a bounce and never hangs.
    fn remaining_budget(&self, deadline: Instant, what: &str) -> Result<Duration> {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(budget_exhausted(what));
        }
        Ok(left)
    }

    /// The budget for one operation against `host`: the per-command timeout capped
    /// by what is left of the attempt.
    fn command_budget(&self, deadline: Instant, host: &str) -> Result<Duration> {
        Ok(self
            .remaining_budget(deadline, &format!("talking to {host}"))?
            .min(self.config.timeout))
    }

    /// The transient verdict for a peer that advertised `STARTTLS` and then
    /// refused it. `opportunistic` mode retries instead of downgrading.
    fn starttls_refused(&self, host: &str, code: u16, text: &str) -> DeliveryResult {
        DeliveryResult::new(
            DeliveryStatus::Deferred,
            host,
            code,
            format!(
                "STARTTLS was advertised but refused: {text} (opportunistic mode does not fall back to plaintext)"
            ),
        )
    }

    fn starttls_missing(&self, host: &str, code: u16, text: &str) -> DeliveryResult {
        DeliveryResult::new(
            DeliveryStatus::Failed,
            host,
            code,
            format!(
                "STARTTLS is required but unavailable: {text} (PIGEON_SMTP_OUT_STARTTLS=required)"
            ),
        )
    }
}

/// `530`/`535`: the peer demands authentication before it will accept mail.
///
/// Relay submission hosts answer this when the deployment cannot authenticate, and
/// `PIGEON_SMTP_OUT_ADDR` documents the relay as the outbound address, not as a
/// submission login: this dialogue never sends `AUTH`. The reply is therefore an
/// **operator/configuration** error, never a fault of a recipient or of the
/// message, so it defers the job and must never suppress an address (Gitea #106).
fn is_auth_required(code: u16) -> bool {
    matches!(code, 530 | 535)
}

/// `address: code text` for each verdict, joined for the event log.
fn describe_verdicts<'a>(verdicts: impl Iterator<Item = &'a RecipientVerdict>) -> String {
    verdicts
        .map(|verdict| {
            format!(
                "{}: {} {}",
                verdict.recipient, verdict.code, verdict.message
            )
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// The verdict for a transaction whose **message** was refused, not an address.
///
/// A `5xx` here is a refusal of the bytes (too large, virus, content policy), not
/// of a mailbox, so the recipients the peer had accepted become
/// [`DeliveryStatus::Failed`] — never `Bounced`, because only a `RCPT TO` `5xx` may
/// suppress an address (Gitea #105–#107). A `4xx` defers them, and a `RCPT TO` `5xx`
/// a sibling already collected keeps its own bounce.
fn message_refusal(
    host: &str,
    mut verdicts: Vec<RecipientVerdict>,
    code: u16,
    text: &str,
    when: &str,
) -> DeliveryResult {
    let refused = if code / 100 == 5 {
        DeliveryStatus::Failed
    } else {
        DeliveryStatus::Deferred
    };
    for verdict in &mut verdicts {
        if verdict.status == DeliveryStatus::Sent {
            verdict.status = refused;
            verdict.code = code;
            verdict.message = text.to_string();
        }
    }
    let retryable = verdicts
        .iter()
        .any(|verdict| verdict.status == DeliveryStatus::Deferred);
    DeliveryResult {
        status: if retryable {
            DeliveryStatus::Deferred
        } else {
            DeliveryStatus::Bounced
        },
        mx_host: host.to_string(),
        code,
        message: format!(
            "the peer refused {when} ({code} {text}): no recipient is blamed, so nothing is suppressed"
        ),
        groups: Vec::new(),
        verdicts,
    }
}

/// The transaction verdict folded from its final per-recipient verdicts.
///
/// Precedence mirrors [`aggregate`]: a retryable address keeps the group
/// outstanding, a per-recipient bounce is permanent (and the only shape that may
/// suppress an address), and a whole-message refusal is permanent without blaming
/// anybody.
fn transaction_result(host: &str, verdicts: Vec<RecipientVerdict>, note: &str) -> DeliveryResult {
    let status = if verdicts
        .iter()
        .any(|verdict| verdict.status == DeliveryStatus::Deferred)
    {
        DeliveryStatus::Deferred
    } else if verdicts
        .iter()
        .any(|verdict| verdict.status == DeliveryStatus::Bounced)
    {
        DeliveryStatus::Bounced
    } else if verdicts
        .iter()
        .any(|verdict| verdict.status == DeliveryStatus::Failed)
    {
        DeliveryStatus::Failed
    } else {
        DeliveryStatus::Sent
    };
    let code = verdicts
        .iter()
        .find(|verdict| verdict.status == status)
        .map_or(0, |verdict| verdict.code);
    let message = if note.is_empty() {
        describe_verdicts(verdicts.iter())
    } else {
        format!("{} — {note}", describe_verdicts(verdicts.iter()))
    };
    DeliveryResult {
        status,
        mx_host: host.to_string(),
        code,
        message,
        groups: Vec::new(),
        verdicts,
    }
}

/// The transient timeout for an attempt that spent its whole budget on `what`.
///
/// One constructor keeps every "the budget ended this" error spelled the same way,
/// which is what lets [`budget_exhaustion_text`] recognize it.
fn budget_exhausted(what: &str) -> SmtpError {
    SmtpError::Timeout(format!(
        "delivery attempt budget of {DELIVERY_ATTEMPT_BUDGET_SECS}s exhausted while {what}"
    ))
}

/// The text of the transient timeout the **attempt budget** produced, as opposed to
/// a per-command timeout, a DNS failure or a refused connection.
///
/// The verdict headline depends on it: an attempt the budget ended never heard a
/// refusal from the peer, so it must not be reported as one.
fn budget_exhaustion_text(error: &SmtpError) -> Option<&str> {
    match error {
        SmtpError::Timeout(message) if message.contains("delivery attempt budget") => Some(message),
        _ => None,
    }
}

/// Group recipients by their own domain, keeping first-appearance order so two
/// runs of the same message produce the same transaction sequence.
fn group_by_domain(recipients: &[EmailAddress]) -> Vec<(String, Vec<EmailAddress>)> {
    let mut groups: Vec<(String, Vec<EmailAddress>)> = Vec::new();
    for recipient in recipients {
        let domain = recipient.domain().to_string();
        match groups.iter_mut().find(|(known, _)| *known == domain) {
            Some((_, group)) => group.push(recipient.clone()),
            None => groups.push((domain, vec![recipient.clone()])),
        }
    }
    groups
}

/// Fold the per-domain verdicts into the one verdict the queue understands.
///
/// Precedence is `Deferred` first on purpose: the queue is per **message**, so a
/// retryable domain has to keep the job alive — reporting a bounce instead would
/// drop that recipient's mail. Among the permanent verdicts a remote `5xx`
/// (`Bounced`) outranks a local refusal (`Failed`) because it is a definitive
/// answer about the recipient.
fn aggregate(groups: Vec<DeliveryGroup>) -> DeliveryResult {
    if groups.is_empty() {
        // Unreachable from the send pipeline (validation requires one recipient),
        // but `deliver` is public: fail locally rather than invent a verdict.
        return DeliveryResult::new(
            DeliveryStatus::Failed,
            String::new(),
            0,
            "no recipients to deliver to",
        );
    };

    if groups.len() == 1 {
        // One domain: the single-domain verdict *is* the answer, unchanged.
        let single = groups[0].result.clone();
        return DeliveryResult { groups, ..single };
    }
    let first = &groups[0];
    let status = if groups
        .iter()
        .any(|group| group.result.status == DeliveryStatus::Deferred)
    {
        DeliveryStatus::Deferred
    } else if groups
        .iter()
        .any(|group| group.result.status == DeliveryStatus::Bounced)
    {
        DeliveryStatus::Bounced
    } else if groups
        .iter()
        .any(|group| group.result.status == DeliveryStatus::Failed)
    {
        DeliveryStatus::Failed
    } else {
        DeliveryStatus::Sent
    };
    let representative = groups
        .iter()
        .find(|group| group.result.status == status)
        .unwrap_or(first);

    // Distinct hosts in the order they were tried, so the event log keeps stating
    // where the message actually went.
    let mut hosts: Vec<&str> = Vec::new();
    for group in &groups {
        if !hosts.contains(&group.result.mx_host.as_str()) {
            hosts.push(&group.result.mx_host);
        }
    }

    let message = groups
        .iter()
        .map(|group| {
            format!(
                "{} via {}: code={} {}",
                group.domain, group.result.mx_host, group.result.code, group.result.message
            )
        })
        .collect::<Vec<_>>()
        .join("; ");

    DeliveryResult {
        status,
        mx_host: hosts.join(","),
        code: representative.result.code,
        message,
        groups,
        verdicts: Vec::new(),
    }
}

impl std::fmt::Debug for OutboundSmtpClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutboundSmtpClient")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

/// One ESMTP transaction's socket, upgraded in place by STARTTLS.
enum Stream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

// Both variants are `Unpin`, so delegating the poll methods needs no projection
// and no `unsafe`.
impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match self.get_mut() {
            Stream::Plain(stream) => Pin::new(stream).poll_read(cx, buf),
            Stream::Tls(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        match self.get_mut() {
            Stream::Plain(stream) => Pin::new(stream).poll_write(cx, buf),
            Stream::Tls(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match self.get_mut() {
            Stream::Plain(stream) => Pin::new(stream).poll_flush(cx),
            Stream::Tls(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match self.get_mut() {
            Stream::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
            Stream::Tls(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

/// Line-oriented SMTP transport with per-operation timeouts **and** the attempt
/// budget of the delivery it belongs to.
struct Wire {
    stream: Stream,
    buffer: Vec<u8>,
    /// Per-command timeout (`DeliveryConfig::timeout`).
    timeout: Duration,
    /// Deadline of the whole attempt; every operation is capped by what is left.
    deadline: Instant,
}

/// How long one reply line may grow while waiting for its newline.
const MAX_REPLY_LINE_BYTES: usize = 16 * 1024;

/// Total size of one reply, CRLF included, across every line (Gitea #109).
///
/// The per-line cap bounds a **line**, not a reply: a peer streaming `250-`
/// continuation lines without a terminator grows the line vector until the
/// attempt budget expires. This is the reply-wide bound that ends it.
const MAX_REPLY_BYTES: usize = 64 * 1024;

/// Maximum number of lines in one reply (Gitea #109).
const MAX_REPLY_LINES: usize = 1_000;

/// Reply text is remote-controlled and reaches the event log and webhook
/// payloads, so at most this many bytes of it are kept, after sanitizing
/// (Gitea #110).
const MAX_REPLY_TEXT_BYTES: usize = 512;

impl Wire {
    fn new(stream: Stream, timeout: Duration, deadline: Instant) -> Self {
        Self {
            stream,
            buffer: Vec::with_capacity(256),
            timeout,
            deadline,
        }
    }

    /// Budget for one operation: the per-command timeout capped by what is left of
    /// the attempt budget.
    ///
    /// An exhausted attempt is the same transient timeout a slow command produces,
    /// so the verdict is a deferral (retry), never a bounce and never a hang. The
    /// check happens **before** every command, write and read, which is what makes
    /// a drip-feeding peer (each read succeeding quickly) unable to outlive the
    /// budget.
    fn budget(&self) -> Result<Duration> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(SmtpError::Timeout(
                "delivery attempt budget exhausted".to_string(),
            ));
        }
        Ok(left.min(self.timeout))
    }

    /// The transient timeout error for an operation that ran out of time: named as
    /// the **attempt budget** when the budget is what ended it, and as the
    /// per-command timeout otherwise. The distinction matters to an operator
    /// reading a deferral: one is a slow peer, the other is an attempt that spent
    /// its whole allowance.
    fn timeout_error(&self, what: &str) -> SmtpError {
        if Instant::now() >= self.deadline {
            budget_exhausted(what)
        } else {
            SmtpError::Timeout(what.to_string())
        }
    }

    fn into_stream(self) -> Stream {
        self.stream
    }

    async fn command(&mut self, line: &str) -> Result<Reply> {
        let mut payload = Vec::with_capacity(line.len() + 2);
        payload.extend_from_slice(line.as_bytes());
        payload.extend_from_slice(b"\r\n");
        self.write_block(&payload).await?;
        self.read_reply().await
    }

    async fn write_block(&mut self, bytes: &[u8]) -> Result<()> {
        let budget = self.budget()?;
        tokio::time::timeout(budget, async {
            self.stream.write_all(bytes).await?;
            self.stream.flush().await
        })
        .await
        .map_err(|_| self.timeout_error("writing to the peer"))??;
        Ok(())
    }

    /// Read one reply, consuming exactly one CRLF-terminated line at a time.
    ///
    /// A reply is bounded twice, because the per-line limit in [`Self::read_line`]
    /// only bounds a **line**: [`MAX_REPLY_LINES`] and [`MAX_REPLY_BYTES`] bound
    /// the whole reply, so a peer streaming `250-` continuation lines without ever
    /// terminating is a protocol error instead of a buffer that grows until the
    /// attempt budget expires (Gitea #109). Either violation is a `Protocol`
    /// error, which the queue retries and never turns into a bounce.
    ///
    /// Reply **text** is a different matter: it is remote-controlled and reaches
    /// the event log, so every consumer goes through [`reply_text`], which
    /// sanitizes and truncates it (Gitea #110).
    async fn read_reply(&mut self) -> Result<Reply> {
        let mut lines: Vec<String> = Vec::new();
        let mut total_bytes = 0usize;
        loop {
            let line = self.read_line().await?;
            let Some(line) = line else {
                return Err(SmtpError::Protocol(
                    "peer closed the connection in the middle of a reply".to_string(),
                ));
            };
            if line.len() < 3 {
                return Err(SmtpError::Protocol(format!(
                    "malformed reply line {line:?}"
                )));
            }
            if lines.len() >= MAX_REPLY_LINES {
                return Err(SmtpError::Protocol(format!(
                    "peer sent more than {MAX_REPLY_LINES} reply lines"
                )));
            }
            total_bytes = total_bytes.saturating_add(line.len() + 2);
            if total_bytes > MAX_REPLY_BYTES {
                return Err(SmtpError::Protocol(format!(
                    "peer sent a reply above the total size limit of {MAX_REPLY_BYTES} bytes"
                )));
            }
            let terminator = line.as_bytes().get(3) == Some(&b' ') || line.len() == 3;
            lines.push(line);
            if terminator {
                return assemble_reply(&lines);
            }
        }
    }

    async fn read_line(&mut self) -> Result<Option<String>> {
        loop {
            if let Some(position) = self.buffer.iter().position(|byte| *byte == b'\n') {
                let line = String::from_utf8_lossy(&self.buffer[..position]).into_owned();
                self.buffer.drain(..=position);
                return Ok(Some(line.trim_end_matches('\r').to_string()));
            }
            if self.buffer.len() > MAX_REPLY_LINE_BYTES {
                return Err(SmtpError::Protocol(
                    "peer sent a reply line above the size limit".to_string(),
                ));
            }
            let mut chunk = [0u8; 1024];
            let budget = self.budget()?;
            let read = tokio::time::timeout(budget, self.stream.read(&mut chunk))
                .await
                .map_err(|_| self.timeout_error("waiting for a reply"))??;
            if read == 0 {
                return Ok(None);
            }
            self.buffer.extend_from_slice(&chunk[..read]);
        }
    }
}

/// Strip control characters and cap `text` at [`MAX_REPLY_TEXT_BYTES`] bytes.
///
/// Remote reply text is written to the `events` table and into webhook payloads,
/// where an ANSI escape sequence (ESC is a control character) would reach a
/// terminal or a logging pipeline. The inbound side sanitizes `HELO` the same
/// way (`server::sanitize_helo`); this is the outbound equivalent (Gitea #110).
/// The truncation happens on a character boundary, so the result stays valid
/// UTF-8.
fn sanitize_reply_text(text: &str) -> String {
    let mut sanitized = String::with_capacity(text.len().min(MAX_REPLY_TEXT_BYTES));
    for character in text.chars() {
        if character.is_control() {
            continue;
        }
        if sanitized.len() + character.len_utf8() > MAX_REPLY_TEXT_BYTES {
            break;
        }
        sanitized.push(character);
    }
    sanitized
}

/// The text of `reply`, sanitized and capped for a delivery message.
///
/// [`Reply::text`] joins every line, so the cap has to apply to the **joined**
/// result: per-line sanitizing alone would still let a multi-line reply put up to
/// [`MAX_REPLY_BYTES`] of remote text into the event log (Gitea #110).
fn reply_text(reply: &Reply) -> String {
    sanitize_reply_text(&reply.text())
}

/// Validate a complete multi-line reply.
///
/// Every line must carry the same code, and only the last one may use a space
/// separator (RFC 5321 §4.2.1). A peer that interleaves codes is broken enough
/// that guessing which code won would hide a real failure.
pub(crate) fn assemble_reply(lines: &[String]) -> Result<Reply> {
    let mut code: Option<u16> = None;
    let mut texts = Vec::with_capacity(lines.len());
    for (index, line) in lines.iter().enumerate() {
        let parsed = line
            .get(..3)
            .and_then(|prefix| prefix.parse::<u16>().ok())
            .ok_or_else(|| SmtpError::Protocol(format!("reply line without a code: {line:?}")))?;
        match code {
            Some(expected) if expected != parsed => {
                return Err(SmtpError::Protocol(format!(
                    "reply code changed mid-reply: {expected} then {parsed}"
                )))
            }
            Some(_) => {}
            None => code = Some(parsed),
        }
        texts.push(line.get(4..).unwrap_or_default().to_string());
        let last = index + 1 == lines.len();
        let separator = line.as_bytes().get(3).copied();
        if last && separator != Some(b' ') && line.len() != 3 {
            return Err(SmtpError::Protocol(format!(
                "reply did not end with a space separator: {line:?}"
            )));
        }
    }
    let code = code.ok_or_else(|| SmtpError::Protocol("empty reply".to_string()))?;
    Ok(Reply::multiline(code, texts))
}

/// Quoted-printable-proof, dot-stuffed, CRLF-normalized form of `mime`, ending
/// with the `.` terminator line.
pub(crate) fn dot_stuff(mime: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(mime.len() + mime.len() / 40 + 4);
    let mut rest = mime;
    while !rest.is_empty() {
        let (line, next) = match rest.iter().position(|byte| *byte == b'\n') {
            Some(position) => (&rest[..position], &rest[position + 1..]),
            None => (rest, &rest[rest.len()..]),
        };
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.first() == Some(&b'.') {
            out.push(b'.');
        }
        out.extend_from_slice(line);
        out.extend_from_slice(b"\r\n");
        rest = next;
    }
    out.extend_from_slice(b".\r\n");
    out
}

/// Upgrade `stream` to TLS for `host`, verifying the peer according to
/// `verification` (`verify` by default; `insecure` only when explicitly set).
async fn upgrade(
    stream: Stream,
    host: &str,
    verification: OutboundTlsVerification,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let Stream::Plain(tcp) = stream else {
        return Err(SmtpError::Tls(
            "connection is already encrypted".to_string(),
        ));
    };
    let server_name = ServerName::try_from(host.to_string()).map_err(|error| {
        SmtpError::Tls(format!("{host:?} is not a valid TLS server name: {error}"))
    })?;
    TlsConnector::from(tls_config(verification)?)
        .connect(server_name, tcp)
        .await
        .map_err(|error| SmtpError::Tls(format!("handshake with {host} failed: {error}")))
}

/// Shared client configuration, one per verification policy: a fresh one per
/// connection would rebuild the crypto provider on every delivery.
fn tls_config(verification: OutboundTlsVerification) -> Result<Arc<ClientConfig>> {
    static VERIFY: std::sync::OnceLock<Arc<ClientConfig>> = std::sync::OnceLock::new();
    static INSECURE: std::sync::OnceLock<Arc<ClientConfig>> = std::sync::OnceLock::new();
    let cached = match verification {
        OutboundTlsVerification::Verify => &VERIFY,
        OutboundTlsVerification::Insecure => &INSECURE,
    };
    if let Some(config) = cached.get() {
        return Ok(Arc::clone(config));
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|error| SmtpError::Tls(format!("cannot build the TLS client config: {error}")))?;
    let config = match verification {
        // The Mozilla roots compiled into the binary (the image ships no CA
        // bundle). The default verifier checks the chain *and* the `ServerName`
        // the MX was dialled as.
        OutboundTlsVerification::Verify => {
            let mut roots = rustls::RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            builder.with_root_certificates(roots).with_no_client_auth()
        }
        // The explicit, logged escape hatch: accept any certificate.
        OutboundTlsVerification::Insecure => builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCert(provider)))
            .with_no_client_auth(),
    };
    let config = Arc::new(config);
    // Losing the race just means another thread stored an equivalent config.
    let _ = cached.set(Arc::clone(&config));
    Ok(config)
}

/// The explicit `PIGEON_SMTP_OUT_TLS=insecure` policy: accept the handshake,
/// verify no identity.
///
/// Only reachable when the operator asked for it, and the client logs a warning
/// at startup when they did. It exists for a peer whose certificate cannot
/// validate (an isolated test MX), never as a default: an on-path attacker can
/// read and rewrite every message delivered over it.
#[derive(Debug)]
struct AcceptAnyServerCert(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for AcceptAnyServerCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statuses_map_from_reply_classes() {
        assert_eq!(DeliveryStatus::from_code(250), DeliveryStatus::Sent);
        assert_eq!(DeliveryStatus::from_code(251), DeliveryStatus::Sent);
        assert_eq!(DeliveryStatus::from_code(421), DeliveryStatus::Deferred);
        assert_eq!(DeliveryStatus::from_code(450), DeliveryStatus::Deferred);
        assert_eq!(DeliveryStatus::from_code(550), DeliveryStatus::Bounced);
        assert_eq!(DeliveryStatus::from_code(554), DeliveryStatus::Bounced);
        // A 3xx/1xx after DATA means the peer is confused; retrying is safe and
        // never suppresses a recipient.
        assert_eq!(DeliveryStatus::from_code(354), DeliveryStatus::Deferred);
    }

    #[test]
    fn every_status_has_a_storage_spelling() {
        for status in [
            DeliveryStatus::Sent,
            DeliveryStatus::Deferred,
            DeliveryStatus::Bounced,
            DeliveryStatus::Failed,
        ] {
            assert!(!status.as_str().is_empty());
        }
    }

    #[test]
    fn dot_stuffing_prefixes_leading_dots_and_appends_the_terminator() {
        let stuffed = dot_stuff(b"Subject: hi\r\n\r\n.line one\r\n..line two\r\n");
        assert_eq!(
            String::from_utf8(stuffed).expect("utf8"),
            "Subject: hi\r\n\r\n..line one\r\n...line two\r\n.\r\n"
        );
    }

    #[test]
    fn dot_stuffing_normalizes_bare_lf_and_missing_final_newline() {
        let stuffed = dot_stuff(b"a\nb\nc");
        assert_eq!(
            String::from_utf8(stuffed).expect("utf8"),
            "a\r\nb\r\nc\r\n.\r\n"
        );
    }

    #[test]
    fn dot_stuffing_of_an_empty_body_is_just_the_terminator() {
        assert_eq!(dot_stuff(b""), b".\r\n".to_vec());
    }

    #[test]
    fn multi_line_replies_keep_every_text_line() {
        let reply = assemble_reply(&[
            "250-mail.example greets you".to_string(),
            "250-SIZE 1024".to_string(),
            "250 STARTTLS".to_string(),
        ])
        .expect("valid reply");
        assert_eq!(reply.code, 250);
        assert_eq!(reply.lines.len(), 3);
        assert!(reply.has_capability("starttls"));
        assert!(reply.has_capability("SIZE 1024"));
        assert!(!reply.has_capability("DSN"));
    }

    #[test]
    fn replies_with_inconsistent_codes_are_protocol_errors() {
        let error = assemble_reply(&[
            "250-first".to_string(),
            "550 then something else".to_string(),
        ])
        .expect_err("codes differ");
        assert!(matches!(error, SmtpError::Protocol(_)));
    }

    #[test]
    fn a_reply_without_a_numeric_code_is_a_protocol_error() {
        assert!(assemble_reply(&["hello there".to_string()]).is_err());
    }

    #[test]
    fn reply_text_sanitizer_strips_control_characters() {
        assert_eq!(
            sanitize_reply_text("\x1b[31mrejected\x07 by policy\x00"),
            "[31mrejected by policy"
        );
    }

    #[test]
    fn reply_text_sanitizer_keeps_short_text_verbatim() {
        let text = "2.0.0 Ok: queued as fake";
        assert_eq!(sanitize_reply_text(text), text);
    }

    #[test]
    fn reply_text_sanitizer_truncates_on_a_character_boundary() {
        let two_byte = sanitize_reply_text(&"é".repeat(MAX_REPLY_TEXT_BYTES));
        assert_eq!(two_byte.len(), MAX_REPLY_TEXT_BYTES);
        assert_eq!(two_byte.chars().count(), MAX_REPLY_TEXT_BYTES / 2);

        // A multi-byte character that would straddle the cap is dropped whole.
        let boundary = format!("{}{}", "a".repeat(MAX_REPLY_TEXT_BYTES - 1), "é");
        assert_eq!(
            sanitize_reply_text(&boundary).len(),
            MAX_REPLY_TEXT_BYTES - 1
        );
    }

    #[test]
    fn reply_text_is_bounded_across_every_line() {
        // `Reply::text` joins the lines, so the cap has to cover the joined
        // text: two lines of 512 bytes must still yield one 512-byte message.
        let reply = Reply::multiline(
            550,
            vec![
                "a".repeat(MAX_REPLY_TEXT_BYTES),
                "b".repeat(MAX_REPLY_TEXT_BYTES),
            ],
        );
        let text = reply_text(&reply);
        assert_eq!(text.len(), MAX_REPLY_TEXT_BYTES);
        assert!(
            !text.contains('b'),
            "the cap covers the whole joined reply text: {text:?}"
        );
    }

    #[test]
    fn relay_addresses_must_carry_a_port() {
        assert_eq!(
            parse_host_port("smtp.example.com:587").expect("valid"),
            ("smtp.example.com".to_string(), 587)
        );
        assert_eq!(
            parse_host_port("[::1]:2525").expect("valid"),
            ("::1".to_string(), 2525)
        );
        assert!(parse_host_port("smtp.example.com").is_err());
        assert!(parse_host_port(":25").is_err());
        assert!(parse_host_port("host:notaport").is_err());
    }

    #[test]
    fn default_config_requires_starttls() {
        let config = DeliveryConfig::default();
        assert_eq!(config.starttls, StartTlsMode::Required);
        assert_eq!(
            config.tls_verification,
            OutboundTlsVerification::Verify,
            "verification is the default; insecure has to be asked for"
        );
        assert_eq!(config.ehlo_name, DEFAULT_EHLO_NAME);
        assert!(config.relay.is_none());
    }

    /// Issue #84: drives the pure `EHLO`-name seam; no test mutates the process-
    /// global environment, so the suite stays deterministic (review R3 finding).
    /// The boundary cases below pin the review advisories: interior control
    /// characters (R1-002), a post-sanitize empty result being impossible
    /// (R1-001/R4-002), and the punctuation-only class announced verbatim
    /// (R3-sanitized-empty-coverage).
    #[test]
    fn hostname_env_drives_the_outbound_ehlo_name() {
        let cases = [
            (Some("mail.example.com"), "mail.example.com"),
            (Some("  mail.example.com\r\n"), "mail.example.com"),
            (Some(""), DEFAULT_EHLO_NAME),
            (None, DEFAULT_EHLO_NAME),
        ];
        for (value, expected) in cases {
            assert_eq!(
                DeliveryConfig::ehlo_name_from(value).expect("config"),
                expected
            );
        }

        // An interior CRLF would carry an SMTP command boundary onto the wire.
        let sanitized = DeliveryConfig::ehlo_name_from(Some("mail.example.com\r\nX-Injected: 1"))
            .expect("config");
        assert!(
            !sanitized.chars().any(char::is_control),
            "the EHLO argument must be free of control characters"
        );

        // The sanitizer cannot reduce a value to an empty greeting: a control-
        // character-only input (non-whitespace, so trim keeps it) reaches the
        // sanitizer, which maps the emptied result to the "unknown" fallback —
        // never an empty EHLO argument.
        assert_eq!(
            DeliveryConfig::ehlo_name_from(Some("\x07")).expect("config"),
            "unknown"
        );

        // Punctuation-only values are announced verbatim — the sanitizer filters
        // control bytes only; pinning it keeps that a deliberate choice.
        assert_eq!(
            DeliveryConfig::ehlo_name_from(Some("!!!")).expect("config"),
            "!!!"
        );
    }
}
