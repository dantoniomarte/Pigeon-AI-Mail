//! Inbound ESMTP server.
//!
//! One `tokio` task per connection, one [`Session`] state machine per task. The
//! state machine is deliberately free of I/O: [`Session::handle_line`] takes a
//! command line and returns an [`Action`], so every reply code and every
//! sequencing rule is unit-testable without a socket. The connection loop in
//! [`InboundSmtpServer::handle_connection`] is the only part that touches the
//! network or the database.
//!
//! # Session shape
//!
//! ```text
//! CONNECT  -> 220 banner
//! EHLO/HELO -> 250 (capabilities)          MAIL -> 250
//! RCPT -> resolve locality -> 250 | 550    (xN, before any message data)
//! DATA -> 354 -> raw lines -> "." -> 250   QUIT -> 221
//! ```
//!
//! # Limits (all enforced, all `pub` so the tests and the docs agree)
//!
//! | limit | value | reply when exceeded |
//! |---|---|---|
//! | message size | [`MAX_MESSAGE_SIZE`] (35 MiB) | `552` |
//! | accepted recipients/transaction | [`MAX_RECIPIENTS`] (50) | `452` |
//! | refused recipients/connection | [`MAX_REFUSED_RECIPIENTS`] (50) | `421` + close |
//! | line length | [`MAX_LINE_LEN`] (1000 bytes) | `500` |
//! | commands/connection | [`MAX_COMMANDS`] (1000) | `421` + close |
//! | idle/command timeout | [`CONNECTION_TIMEOUT`] (5 min) | `421` + close |
//!
//! # Storage
//!
//! A complete message is sealed per owning account before it reaches
//! `store` (ADR 0003). A recipient is resolved in four steps, at `RCPT TO`
//! time as well as at ingest (issue #112):
//!
//! 1. **Exact match** — `ApiDb::account_id_by_email`, the ordinary mailbox.
//! 2. **Sender alias** — an address in `store`'s `sender_aliases` that owns no
//!    mailbox: a copy goes to **every** account assigned to it, each sealed with
//!    **that account's** AAD and marked with `delivered_for = <alias>` so the
//!    webmail can group it.
//! 3. **Catch-all** — when no account and no alias holds the address, the
//!    recipient's *domain* is looked up in [`CatchallSource`] (`store`'s
//!    `catchall_rules`). A `route` rule copies the message to every **non-paused**
//!    assignee of that domain ([`store::CatchallAssignmentRow`]); a `discard` rule
//!    accepts the message and drops it, which is the anti-enumeration answer: the
//!    sender learns nothing about which addresses exist.
//! 4. **Nothing matches** — the answer stays `550`: a server that silently
//!    accepted every unknown address would be an open relay for spam and a bounce
//!    amplifier.
//!
//! A `route` rule whose assignees have all paused their copy accepts the message
//! and stores nothing, exactly like `discard`: the rule says "this domain takes
//! catch-all mail", so bouncing it because everybody is on holiday would turn a
//! configuration choice into a delivery failure.
//!
//! # When a recipient is refused (issue #112)
//!
//! [`Session::handle_line`] cannot reach the store, so `RCPT TO` returns
//! [`Action::ResolveRcpt`]: the connection loop resolves the recipient with the
//! same [`crate::local::resolve_all_local`] the ingest step uses and answers
//! before a single body byte is read.
//!
//! * resolved locally (mailbox, alias, catch-all `route`) → `250`, recipient
//!   recorded for `DATA`;
//! * catch-all `discard`, or a `route` with every assignee paused → `250` and
//!   nothing stored, because the sender must not learn which addresses exist;
//! * [`crate::local::LocalResolution::NotLocal`] → `550 5.1.1`, so a mixed
//!   transaction refuses exactly the remote recipients and the sending MTA can
//!   bounce them instead of believing they were delivered;
//! * a store/DB failure → `451 4.3.0`, so an outage is never remembered as a
//!   permanent "no such mailbox".
//!
//! Refusals are bounded per connection (issue #139): every 5xx at `RCPT` counts
//! toward [`MAX_REFUSED_RECIPIENTS`], and once that budget is spent the next
//! `RCPT` is answered with `421 4.7.0 too many refused recipients` and the
//! connection closes — **before** another recipient is resolved, so an
//! unauthenticated client cannot buy [`MAX_COMMANDS`] blocking-pool resolutions
//! on one connection. The counter belongs to the connection, not the
//! transaction: `RSET` and `EHLO` do not reset it.
//!
//! Because a refused recipient is never recorded, `DATA` after a transaction
//! whose every recipient was refused is a plain `503`: the 35 MiB body is never
//! uploaded for a message that cannot be stored.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use pigeon_api::db::ApiDb;
use pigeon_api::time::{now_unix, rfc5322_date};
use pigeon_api::webhooks::{NoWebhooks, WebhookEmitter};
use pigeon_core::EmailAddress;
use pigeon_core::MessageFolder;
use pigeon_crypto::MasterKey;
use rustls_pemfile;
use store::{CatchallAssignmentRow, CatchallRuleRow, SqliteStorage, Storage};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

/// The transport of one SMTP connection: plaintext TCP or the TLS stream
/// after a STARTTLS handshake (issue #118). Both halves of the loop share
/// this type through `tokio::io::split`.
pub(crate) trait Conn: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T> Conn for T where T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}

use crate::error::{Result, SmtpError};

/// Largest message body the inbound server accepts, in bytes (35 MiB).
pub const MAX_MESSAGE_SIZE: usize = 35 * 1024 * 1024;
/// Largest number of `RCPT TO` commands per transaction.
pub const MAX_RECIPIENTS: usize = 50;
/// Largest number of `RCPT TO` commands one connection may have refused with a
/// 5xx before it is closed with `421` (issue #139).
///
/// Held at [`MAX_RECIPIENTS`] so one connection can always carry a full
/// transaction: 49 refused recipients followed by a valid one still works (S2).
pub const MAX_REFUSED_RECIPIENTS: usize = 50;
/// Longest accepted command or data line, in bytes, CRLF included.
pub const MAX_LINE_LEN: usize = 1000;
/// Largest number of commands accepted on one connection.
pub const MAX_COMMANDS: usize = 1000;
/// How long the server waits for the client before closing the session.
pub const CONNECTION_TIMEOUT: Duration = Duration::from_secs(300);

/// Tunables of the inbound server.
#[derive(Clone)]
pub struct ServerConfig {
    /// Name announced in the banner and used in the `Received:` header.
    pub hostname: String,
    /// TLS acceptor for inbound STARTTLS (issue #118): built from
    /// `PIGEON_SMTP_TLS_CERT` + `PIGEON_SMTP_TLS_KEY` at startup. `None`
    /// keeps port 25 plaintext and the capability unadvertised (the #99
    /// honesty rule).
    pub tls_acceptor: Option<tokio_rustls::TlsAcceptor>,
    /// Apply the published DMARC policy on inbound mail
    /// (`PIGEON_DMARC_ENFORCE`, default `false`): `p=reject` refuses
    /// the message with 550 5.7.1, `p=quarantine` delivers to the spam
    /// folder. Record mode (the default) evaluates and labels without
    /// acting (issue #114).
    pub auth_enforce: bool,
    /// See [`MAX_MESSAGE_SIZE`].
    pub max_message_size: usize,
    /// See [`MAX_RECIPIENTS`].
    pub max_recipients: usize,
    /// See [`MAX_LINE_LEN`].
    pub max_line_len: usize,
    /// See [`MAX_COMMANDS`].
    pub max_commands: usize,
    /// See [`CONNECTION_TIMEOUT`].
    pub command_timeout: Duration,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            // `.local` never resolves publicly, so a default banner cannot be
            // mistaken for a real host identity.
            hostname: "pigeon.local".to_string(),
            tls_acceptor: None,
            auth_enforce: false,
            max_message_size: MAX_MESSAGE_SIZE,
            max_recipients: MAX_RECIPIENTS,
            max_line_len: MAX_LINE_LEN,
            max_commands: MAX_COMMANDS,
            command_timeout: CONNECTION_TIMEOUT,
        }
    }
}

impl ServerConfig {
    /// Apply the published DMARC policy on inbound mail (issue #114).
    pub fn with_auth_enforce(mut self, enforce: bool) -> Self {
        self.auth_enforce = enforce;
        self
    }

    /// Build a TLS acceptor from PEM files for inbound STARTTLS (issue #118).
    /// Both the certificate chain and the private key must be present; a
    /// missing or unreadable pair is a startup error (the operator asked
    /// for TLS and must learn it is broken, not silently run plaintext).
    pub fn with_tls_from_files(
        mut self,
        cert_path: &std::path::Path,
        key_path: &std::path::Path,
    ) -> Result<Self> {
        let certs: Vec<_> = rustls_pemfile::certs(&mut std::io::BufReader::new(
            std::fs::File::open(cert_path).map_err(|error| {
                SmtpError::Config(format!("cannot open TLS cert {cert_path:?}: {error}"))
            })?,
        ))
        .collect::<std::result::Result<_, _>>()
        .map_err(|error| {
            SmtpError::Config(format!("cannot parse TLS cert {cert_path:?}: {error}"))
        })?;
        let key = rustls_pemfile::private_key(&mut std::io::BufReader::new(
            std::fs::File::open(key_path).map_err(|error| {
                SmtpError::Config(format!("cannot open TLS key {key_path:?}: {error}"))
            })?,
        ))
        .map_err(|error| SmtpError::Config(format!("cannot parse TLS key {key_path:?}: {error}")))?
        .ok_or_else(|| SmtpError::Config(format!("no private key found in {key_path:?}")))?;
        let config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|error| SmtpError::Config(format!("invalid TLS cert/key pair: {error}")))?;
        self.tls_acceptor = Some(tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config)));
        Ok(self)
    }

    /// Read `PIGEON_SMTP_HOSTNAME` when it is set, deriving it from the listen
    /// address otherwise.
    ///
    /// The listen address is only a fallback: `:25` has no host name in it, and
    /// a banner of `0.0.0.0` would be worse than a made-up one, so an
    /// unspecified bind falls back to the default hostname.
    pub fn with_hostname_from_env(mut self) -> Result<Self> {
        match std::env::var("PIGEON_SMTP_HOSTNAME") {
            Ok(value) if !value.trim().is_empty() => {
                self.hostname = sanitize_helo(value.trim());
                Ok(self)
            }
            Ok(_) => Ok(self),
            Err(std::env::VarError::NotPresent) => Ok(self),
            Err(std::env::VarError::NotUnicode(_)) => Err(SmtpError::Config(
                "PIGEON_SMTP_HOSTNAME is not valid Unicode".to_string(),
            )),
        }
    }
}

/// One SMTP reply: a status code plus one or more text lines.
///
/// Multi-line replies encode as `250-first\r\n250 last\r\n`; the last line
/// carries the code followed by a space, every earlier line a hyphen
/// (RFC 5321 §4.2.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub code: u16,
    pub lines: Vec<String>,
}

impl Reply {
    /// A single-line reply.
    pub fn new(code: u16, text: impl Into<String>) -> Self {
        Self {
            code,
            lines: vec![text.into()],
        }
    }

    /// A multi-line reply; an empty iterator is not representable.
    pub fn multiline(code: u16, lines: Vec<String>) -> Self {
        debug_assert!(!lines.is_empty(), "an SMTP reply needs at least one line");
        Self { code, lines }
    }

    /// Every text line joined by a single space, for logs and events.
    pub fn text(&self) -> String {
        self.lines.join(" ")
    }

    /// True when any line starts with `keyword` (ASCII-case-insensitive).
    ///
    /// This is how `EHLO` capabilities are read: `250-STARTTLS` is advertised by
    /// looking for the `STARTTLS` token, not by parsing the greeting line.
    pub fn has_capability(&self, keyword: &str) -> bool {
        self.lines.iter().any(|line| {
            line.get(..keyword.len())
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(keyword))
        })
    }

    /// Wire form, CRLF after every line.
    pub fn encode(&self) -> String {
        let last = self.lines.len().saturating_sub(1);
        let mut out = String::with_capacity(self.lines.iter().map(String::len).sum::<usize>() + 8);
        for (index, line) in self.lines.iter().enumerate() {
            out.push_str(&self.code.to_string());
            out.push(if index == last { ' ' } else { '-' });
            out.push_str(line);
            out.push_str("\r\n");
        }
        out
    }
}

/// What the connection loop must do after a command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Action {
    /// Send the reply and read the next command.
    Reply(Reply),
    /// Send `354`, then read the message data.
    StartData,
    /// Send `220 Ready to start TLS`, perform the TLS handshake, replace
    /// the stream, and reset the session state (RFC 3207 §4). Only returned
    /// when a TLS acceptor is configured (issue #118).
    StartTls,
    /// `RCPT TO` parsed and sequence-checked: resolve locality against the
    /// store, then answer. The session cannot do it itself — it is deliberately
    /// free of I/O — so the connection loop resolves the recipient and calls
    /// [`Session::accept_recipient`] when it is accepted (issue #112).
    ResolveRcpt(EmailAddress),
    /// Send the reply and close the connection.
    Close(Reply),
}

/// Per-connection protocol state.
pub(crate) struct Session {
    config: Arc<ServerConfig>,
    peer: SocketAddr,
    helo: Option<String>,
    /// True after `EHLO` (capabilities advertised), false after `HELO`.
    esmtp: bool,
    /// `None` until `MAIL FROM:`; `Some(ReversePath::Null)` is the accepted
    /// empty path `<>` (a bounce, RFC 5321 §4.5.5), so `DATA` stays legal.
    mail_from: Option<ReversePath>,
    recipients: Vec<EmailAddress>,
    /// `RCPT TO` commands this connection has answered with a 5xx. Not part of
    /// the envelope: `RSET`/`EHLO` reset the transaction, not this counter
    /// (issue #139).
    refused_recipients: u32,
    commands: u32,
    /// True after a successful STARTTLS handshake: a second STARTTLS is
    /// rejected (RFC 3207 §4) and EHLO stops advertising the capability.
    tls_active: bool,
}

impl Session {
    fn new(config: Arc<ServerConfig>, peer: SocketAddr) -> Self {
        Self {
            config,
            peer,
            helo: None,
            esmtp: false,
            mail_from: None,
            recipients: Vec::new(),
            refused_recipients: 0,
            commands: 0,
            tls_active: false,
        }
    }

    /// The `220` greeting.
    fn banner(&self) -> Reply {
        Reply::new(220, format!("{} ESMTP Pigeon Mail", self.config.hostname))
    }

    fn reset_envelope(&mut self) {
        self.mail_from = None;
        self.recipients.clear();
    }

    /// Handle one command line (CR/LF already stripped).
    fn handle_line(&mut self, line: &str) -> Action {
        self.commands += 1;
        if self.commands as usize > self.config.max_commands {
            return Action::Close(Reply::new(
                421,
                "4.7.0 too many commands on this connection",
            ));
        }

        let (verb, argument) = match line.split_once(char::is_whitespace) {
            Some((verb, argument)) => (verb, argument.trim()),
            None => (line, ""),
        };

        match verb.to_ascii_uppercase().as_str() {
            "EHLO" => self.greet(argument, true),
            "HELO" => self.greet(argument, false),
            "MAIL" => self.mail(argument),
            "RCPT" => self.rcpt(argument),
            "DATA" => self.data(),
            "RSET" => {
                self.reset_envelope();
                Action::Reply(Reply::new(250, "2.0.0 Ok"))
            }
            "NOOP" => Action::Reply(Reply::new(250, "2.0.0 Ok")),
            "QUIT" => Action::Close(Reply::new(221, "2.0.0 Bye")),
            // STARTTLS (RFC 3207, issue #118): offered only when a TLS
            // acceptor is configured; a second attempt after a successful
            // handshake is rejected (RFC 3207 §4). Without a certificate the
            // honest 454 stays (the #99 rule: never advertise what you
            // cannot present — and a blind attempt still gets 4xx so
            // opportunistic senders may continue in clear text).
            "STARTTLS" => {
                if !argument.is_empty() {
                    Action::Reply(Reply::new(501, "5.5.4 STARTTLS takes no arguments"))
                } else if self.tls_active {
                    Action::Reply(Reply::new(502, "5.5.1 TLS already active (RFC 3207 §4)"))
                } else if self.config.tls_acceptor.is_some() {
                    Action::StartTls
                } else {
                    Action::Reply(Reply::new(454, "4.7.0 TLS not available"))
                }
            }
            "VRFY" | "EXPN" | "HELP" | "TURN" | "AUTH" => {
                Action::Reply(Reply::new(502, "5.5.1 command not implemented"))
            }
            _ => Action::Reply(Reply::new(500, "5.5.2 command unrecognized")),
        }
    }

    fn greet(&mut self, argument: &str, esmtp: bool) -> Action {
        if argument.is_empty() {
            return Action::Reply(Reply::new(501, "5.5.4 HELO/EHLO requires a domain"));
        }
        // The reply echoes the *sanitized* argument, never the raw one
        // (issue #111): bytes the parser cannot strip (0x01, 0x7F, any other
        // non-whitespace control character) must not reach the socket, or a
        // strict client or a log parser can be desynchronized.
        let helo = sanitize_helo(argument);
        self.helo = Some(helo.clone());
        self.esmtp = esmtp;
        // A repeated EHLO starts a new session (RFC 5321 §4.1.4).
        self.reset_envelope();

        if !esmtp {
            return Action::Reply(Reply::new(
                250,
                format!("{} Hello {}", self.config.hostname, helo),
            ));
        }

        let hostname = &self.config.hostname;
        let mut capabilities = vec![
            format!("{hostname} Hello {helo}"),
            format!("SIZE {}", self.config.max_message_size),
            "8BITMIME".to_string(),
        ];
        // STARTTLS is advertised only when a TLS acceptor is configured and
        // the session is not already upgraded (RFC 3207 §4, issues #99/#118).
        if self.config.tls_acceptor.is_some() && !self.tls_active {
            capabilities.push("STARTTLS".to_string());
        }
        capabilities.push("ENHANCEDSTATUSCODES".to_string());
        Action::Reply(Reply::multiline(250, capabilities))
    }

    fn mail(&mut self, argument: &str) -> Action {
        if self.helo.is_none() {
            return Action::Reply(Reply::new(503, "5.5.1 send HELO/EHLO first"));
        }
        if self.mail_from.is_some() {
            return Action::Reply(Reply::new(503, "5.5.1 nested MAIL command"));
        }
        let parsed = match parse_mail_from(argument) {
            Ok(parsed) => parsed,
            Err(text) => return Action::Reply(Reply::new(501, text)),
        };
        if let Some(size) = parsed.size {
            if size > self.config.max_message_size as u64 {
                return Action::Reply(Reply::new(
                    552,
                    format!(
                        "5.3.4 message size {size} exceeds the {}-byte limit",
                        self.config.max_message_size
                    ),
                ));
            }
        }
        self.mail_from = Some(match parsed.sender {
            Some(sender) => ReversePath::Mailbox(sender),
            None => ReversePath::Null,
        });
        Action::Reply(Reply::new(250, "2.1.0 Ok"))
    }

    fn rcpt(&mut self, argument: &str) -> Action {
        // Issue #139: every 5xx at `RCPT` is a refusal the connection budget
        // counts. Checked before parsing or resolving, so a spent budget closes
        // the connection without another blocking-pool store lookup.
        if self.refused_recipients as usize >= MAX_REFUSED_RECIPIENTS {
            return Action::Close(Reply::new(421, "4.7.0 too many refused recipients"));
        }
        if self.mail_from.is_none() {
            return Action::Reply(self.refuse_rcpt(Reply::new(503, "5.5.1 need MAIL before RCPT")));
        }
        let recipient = match parse_rcpt_to(argument) {
            Ok(recipient) => recipient,
            Err(text) => return Action::Reply(self.refuse_rcpt(Reply::new(501, text))),
        };
        if self.recipients.len() >= self.config.max_recipients {
            return Action::Reply(Reply::new(
                452,
                format!(
                    "4.5.3 too many recipients (limit {})",
                    self.config.max_recipients
                ),
            ));
        }
        // Locality is decided before the reply, not after `DATA` (issue #112):
        // the loop resolves the recipient and only records the ones that will
        // actually receive a copy.
        Action::ResolveRcpt(recipient)
    }

    /// Record a recipient the connection loop resolved as hosted here (or as a
    /// configured catch-all accept) and answer `250` (issue #112).
    ///
    /// Only recorded recipients reach [`Session::data`] and the envelope, so a
    /// transaction whose every recipient was refused never opens the data
    /// phase.
    fn accept_recipient(&mut self, recipient: EmailAddress) -> Reply {
        self.recipients.push(recipient);
        Reply::new(250, "2.1.5 Ok")
    }

    /// Count one refused `RCPT TO` and answer it (issue #139).
    ///
    /// Every 5xx the `RCPT` phase produces passes through here — the sequence
    /// (`503`), parse (`501`) and local-resolution (`550`) refusals — and the
    /// connection closes on the next `RCPT` once
    /// [`MAX_REFUSED_RECIPIENTS`] are counted. Building the refusal and its
    /// accounting in one place is what keeps them from drifting apart.
    fn refuse_rcpt(&mut self, reply: Reply) -> Reply {
        self.refused_recipients += 1;
        reply
    }

    fn data(&mut self) -> Action {
        match (&self.mail_from, self.recipients.is_empty()) {
            (None, _) => Action::Reply(Reply::new(503, "5.5.1 need MAIL before DATA")),
            (Some(_), true) => Action::Reply(Reply::new(503, "5.5.1 need RCPT before DATA")),
            (Some(_), false) => Action::StartData,
        }
    }

    /// Envelope snapshot for the ingestion step.
    fn envelope(&self) -> Option<Envelope> {
        Some(Envelope {
            peer: self.peer,
            helo: self.helo.clone().unwrap_or_else(|| "unknown".to_string()),
            mail_from: self.mail_from.clone()?,
            recipients: self.recipients.clone(),
        })
    }
}

/// The accepted envelope of a transaction.
#[derive(Debug, Clone)]
struct Envelope {
    peer: SocketAddr,
    helo: String,
    mail_from: ReversePath,
    recipients: Vec<EmailAddress>,
}

/// The reverse-path of an SMTP transaction (RFC 5321 §4.1.2).
///
/// `Null` is the empty path `<>` a bounce/DSN uses (RFC 5321 §4.5.5). It is
/// deliberately distinct from `None` on [`Session::mail_from`], which means
/// "MAIL was not issued yet": `DATA` is only legal after a MAIL, null or not.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ReversePath {
    /// `MAIL FROM:<>`: no sender domain to authorize, SPF is `none`.
    Null,
    Mailbox(EmailAddress),
}

impl ReversePath {
    /// The envelope sender domain; empty for the null path, which RFC 7208
    /// §2.1 says must never be looked up (SPF is `none`).
    fn domain(&self) -> &str {
        match self {
            ReversePath::Null => "",
            ReversePath::Mailbox(address) => address.domain(),
        }
    }

    fn mailbox(&self) -> Option<&EmailAddress> {
        match self {
            ReversePath::Null => None,
            ReversePath::Mailbox(address) => Some(address),
        }
    }
}

/// Arguments of a `MAIL FROM:` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MailFromArgs {
    /// `None` for the null reverse-path `<>` (a bounce, RFC 5321 §4.5.5).
    pub sender: Option<EmailAddress>,
    /// `SIZE=` parameter, when the client declared one.
    pub size: Option<u64>,
}

/// Strip `keyword` (ASCII-case-insensitively) and the colon that follows it.
fn strip_keyword<'a>(argument: &'a str, keyword: &str) -> Option<&'a str> {
    let trimmed = argument.trim();
    let (head, tail) = trimmed.split_at(trimmed.len().min(keyword.len()));
    if !head.eq_ignore_ascii_case(keyword) {
        return None;
    }
    tail.strip_prefix(':')
}

/// Extract the `<addr>` of a path argument, plus whatever follows the `>`.
fn split_path(rest: &str) -> std::result::Result<(&str, &str), String> {
    let rest = rest.trim_start();
    if !rest.starts_with('<') {
        return Err("5.5.4 expected <address>".to_string());
    }
    let close = rest
        .find('>')
        .ok_or_else(|| "5.5.4 unterminated <address>".to_string())?;
    Ok((&rest[1..close], rest[close + 1..].trim()))
}

/// Parse the argument of `MAIL FROM:` (`FROM:<addr> [SIZE=n] [BODY=...]`).
pub(crate) fn parse_mail_from(argument: &str) -> std::result::Result<MailFromArgs, String> {
    let rest = strip_keyword(argument, "FROM").ok_or_else(|| "5.5.4 expected FROM:".to_string())?;
    let (address, parameters) = split_path(rest)?;
    // RFC 5321 §4.5.5: bounces and DSNs MUST use the null reverse-path, so
    // `<>` is a valid sender — represented as no mailbox, not a rejection.
    let sender = if address.is_empty() {
        None
    } else {
        Some(
            EmailAddress::parse(address)
                .map_err(|error| format!("5.1.7 invalid sender address: {error}"))?,
        )
    };

    let mut size = None;
    for parameter in parameters.split_whitespace() {
        if let Some(value) = parameter
            .strip_prefix("SIZE=")
            .or_else(|| parameter.strip_prefix("size="))
        {
            size = Some(
                value
                    .parse::<u64>()
                    .map_err(|_| format!("5.5.4 SIZE is not a number: {value:?}"))?,
            );
        }
    }
    Ok(MailFromArgs { sender, size })
}

/// Parse the argument of `RCPT TO:` (`TO:<addr>`), ignoring `NOTIFY`/`ORCPT`.
pub(crate) fn parse_rcpt_to(argument: &str) -> std::result::Result<EmailAddress, String> {
    let rest = strip_keyword(argument, "TO").ok_or_else(|| "5.5.4 expected TO:".to_string())?;
    let (address, _parameters) = split_path(rest)?;
    if address.is_empty() {
        return Err("5.1.3 empty recipient address".to_string());
    }
    EmailAddress::parse(address)
        .map_err(|error| format!("5.1.3 invalid recipient address: {error}"))
}

/// Where the inbound server learns what to do with a recipient it cannot resolve.
///
/// The seam exists for the same reason [`crate::worker::DkimKeySource`] does: the
/// protocol/storage code never reaches into a table itself, and a test can serve
/// rules from anywhere. The production implementation is [`StoreCatchall`].
pub trait CatchallSource: Send + Sync + std::fmt::Debug {
    /// The rule for `domain`, or `None` when the domain has none — which keeps the
    /// ordinary `550`.
    fn rule_for(&self, domain: &str) -> Result<Option<CatchallRuleRow>>;

    /// Every account holding the catch-all of `domain`, paused or not.
    ///
    /// Paused rows are returned instead of filtered out so the caller can log
    /// *why* nobody received a routed copy; [`ingest_message`] is the one place
    /// that decides what a paused row means.
    fn assignees_for(&self, domain: &str) -> Result<Vec<CatchallAssignmentRow>>;
}

/// The production [`CatchallSource`]: `store`'s `catchall_rules` row for the
/// recipient's domain.
pub struct StoreCatchall {
    store: Arc<SqliteStorage>,
}

impl StoreCatchall {
    /// Build a source over the shared store.
    pub fn new(store: Arc<SqliteStorage>) -> Self {
        Self { store }
    }
}

impl CatchallSource for StoreCatchall {
    fn rule_for(&self, domain: &str) -> Result<Option<CatchallRuleRow>> {
        // `store` lowercases the domain before matching, so a mixed-case `RCPT TO`
        // still finds the rule.
        self.store.get_catchall(domain).map_err(SmtpError::from)
    }

    fn assignees_for(&self, domain: &str) -> Result<Vec<CatchallAssignmentRow>> {
        self.store
            .catchall_assignees(domain)
            .map_err(SmtpError::from)
    }
}

impl std::fmt::Debug for StoreCatchall {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The store handle is not interesting and must not print its contents.
        f.debug_struct("StoreCatchall").finish_non_exhaustive()
    }
}

/// Inbound server: owns the listener and the storage handles.
pub struct InboundSmtpServer {
    store: Arc<SqliteStorage>,
    db: Arc<ApiDb>,
    master_key: Arc<MasterKey>,
    config: Arc<ServerConfig>,
    catchall: Arc<dyn CatchallSource>,
    /// Where `email.received` events go (webhooks). [`NoWebhooks`] until a caller
    /// opts in, so the default constructor stays unchanged for every test.
    webhooks: Arc<dyn WebhookEmitter>,
}

impl InboundSmtpServer {
    /// Build a server from already-open storage handles.
    ///
    /// Catch-all routing reads `store`'s `catchall_rules` (see [`StoreCatchall`]),
    /// so a deployment gets the configured behaviour with no extra wiring;
    /// [`InboundSmtpServer::with_catchall`] replaces the source in tests.
    pub fn new(
        store: Arc<SqliteStorage>,
        db: Arc<ApiDb>,
        master_key: Arc<MasterKey>,
        config: ServerConfig,
    ) -> Self {
        let catchall: Arc<dyn CatchallSource> = Arc::new(StoreCatchall::new(Arc::clone(&store)));
        Self {
            store,
            db,
            master_key,
            config: Arc::new(config),
            catchall,
            webhooks: Arc::new(NoWebhooks),
        }
    }

    /// Send this server's `email.received` events to `webhooks`.
    ///
    /// Opt-in, like [`QueueWorker::with_webhooks`](crate::worker::QueueWorker):
    /// the default is [`NoWebhooks`], so no existing caller changes and an
    /// embedded server pays nothing for a feature it did not ask for.
    pub fn with_webhooks(mut self, webhooks: Arc<dyn WebhookEmitter>) -> Self {
        self.webhooks = webhooks;
        self
    }

    /// Replace the catch-all source (tests, or a deployment with another store).
    pub fn with_catchall(mut self, catchall: Arc<dyn CatchallSource>) -> Self {
        self.catchall = catchall;
        self
    }

    /// Effective configuration.
    pub fn config(&self) -> &ServerConfig {
        &self.config
    }

    /// Bind the listener and return it with the address actually bound (which is
    /// how a test learns the ephemeral port).
    pub async fn bind(&self, address: &str) -> Result<(TcpListener, SocketAddr)> {
        let address = parse_listen_addr(address)?;
        let listener = TcpListener::bind(address).await?;
        let local = listener.local_addr()?;
        Ok((listener, local))
    }

    /// Accept connections until `shutdown` resolves.
    pub async fn serve_with_shutdown<F>(self: Arc<Self>, listener: TcpListener, shutdown: F)
    where
        F: std::future::Future<Output = ()> + Send,
    {
        tokio::pin!(shutdown);
        loop {
            let accepted = tokio::select! {
                () = &mut shutdown => {
                    tracing::info!("inbound smtp listener shutting down");
                    return;
                }
                accepted = listener.accept() => accepted,
            };
            match accepted {
                Ok((stream, peer)) => {
                    let server = Arc::clone(&self);
                    tokio::spawn(async move {
                        server.handle_connection(stream, peer).await;
                    });
                }
                Err(error) => {
                    // Accept errors are per-connection (EMFILE, ECONNABORTED);
                    // the listener itself is still usable, so keep serving.
                    tracing::warn!(%error, "inbound smtp accept failed");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    }

    /// Run the protocol for one connection.
    async fn handle_connection(self: Arc<Self>, stream: TcpStream, peer: SocketAddr) {
        let timeout = self.config.command_timeout;
        // The stream is boxed so the plaintext and TLS transports share one
        // loop: `tokio::io::split` gives reuniteable halves, which the
        // STARTTLS handshake needs (RFC 3207, issue #118).
        let stream: Box<dyn Conn> = Box::new(stream);
        let (read_half, write_half) = tokio::io::split(stream);
        let mut reader = BufReader::new(read_half);
        let mut write_half = write_half;
        let mut session = Session::new(Arc::clone(&self.config), peer);

        if !write(&mut write_half, &session.banner()).await {
            return;
        }
        tracing::debug!(%peer, "inbound smtp session opened");

        loop {
            let line = match read_limited_line(&mut reader, self.config.max_line_len, timeout).await
            {
                Ok(LineEvent::Line(line)) => line,
                Ok(LineEvent::TooLong) => {
                    let reply = Reply::new(500, "5.5.2 line too long");
                    write(&mut write_half, &reply).await;
                    continue;
                }
                Ok(LineEvent::Eof) => break,
                Err(SmtpError::Timeout(_)) => {
                    // Announce why before hanging up: a silent close looks like a
                    // network fault to the sending MTA.
                    write(
                        &mut write_half,
                        &Reply::new(421, "4.4.2 timeout, closing connection"),
                    )
                    .await;
                    break;
                }
                Err(error) => {
                    tracing::debug!(%peer, %error, "inbound smtp read ended");
                    break;
                }
            };

            match session.handle_line(&line) {
                Action::Reply(reply) => {
                    if !write(&mut write_half, &reply).await {
                        break;
                    }
                }
                Action::Close(reply) => {
                    write(&mut write_half, &reply).await;
                    break;
                }
                Action::StartTls => {
                    // RFC 3207: announce readiness, then upgrade the stream.
                    if !write(
                        &mut write_half,
                        &Reply::new(220, "2.0.0 Ready to start TLS"),
                    )
                    .await
                    {
                        break;
                    }
                    let Some(acceptor) = self.config.tls_acceptor.clone() else {
                        // Unreachable: StartTls is only returned when the
                        // acceptor exists.
                        break;
                    };
                    // Reunite the halves for the handshake. The BufReader
                    // must be empty here: the STARTTLS command line was fully
                    // consumed, and RFC 3207 §4.1 forbids pipelining into the
                    // handshake.
                    let stream = reader.into_inner().unsplit(write_half);
                    match acceptor.accept(stream).await {
                        Ok(tls_stream) => {
                            let tls_stream: Box<dyn Conn> = Box::new(tls_stream);
                            let (tls_read, tls_write) = tokio::io::split(tls_stream);
                            reader = BufReader::new(tls_read);
                            write_half = tls_write;
                            // RFC 3207 §4: the session resets — the client
                            // must re-issue EHLO before any MAIL command.
                            session = Session::new(Arc::clone(&self.config), peer);
                            session.tls_active = true;
                            tracing::debug!(%peer, "inbound smtp STARTTLS handshake completed");
                        }
                        Err(error) => {
                            // A failed handshake (client sent garbage, or the
                            // TLS negotiation broke) closes the connection:
                            // the plaintext session state is no longer
                            // trustworthy (RFC 3207 §4).
                            tracing::debug!(%peer, %error, "inbound smtp STARTTLS handshake failed");
                            break;
                        }
                    }
                }
                Action::ResolveRcpt(recipient) => {
                    let reply = self.resolve_recipient(recipient, &mut session).await;
                    if !write(&mut write_half, &reply).await {
                        break;
                    }
                }
                Action::StartData => {
                    if !write(
                        &mut write_half,
                        &Reply::new(354, "Start mail input; end with <CRLF>.<CRLF>"),
                    )
                    .await
                    {
                        break;
                    }
                    let Some(envelope) = session.envelope() else {
                        // Unreachable: DATA is only reachable with an envelope.
                        break;
                    };
                    match read_data(&mut reader, &self.config, timeout).await {
                        Ok(DataEvent::Complete(data)) => {
                            let reply = if data.line_too_long {
                                Reply::new(500, "5.5.2 line too long")
                            } else if data.oversized {
                                Reply::new(
                                    552,
                                    format!(
                                        "5.3.4 message exceeds the {}-byte limit",
                                        self.config.max_message_size
                                    ),
                                )
                            } else {
                                let raw = data.bytes;
                                self.ingest(envelope, raw).await
                            };
                            session.reset_envelope();
                            if !write(&mut write_half, &reply).await {
                                break;
                            }
                        }
                        Ok(DataEvent::Closed) | Err(_) => break,
                    }
                }
            }
        }

        tracing::debug!(%peer, commands = session.commands, "inbound smtp session closed");
    }

    /// Answer one `RCPT TO` by resolving the recipient now (issue #112).
    ///
    /// Runs the same resolver ingest uses (`resolve_all_local`: mailbox, sender
    /// alias, catch-all rule) on the blocking pool, because every step is
    /// `rusqlite`. The three answers are the protocol-level ones:
    ///
    /// * accepted (including the catch-all accept-and-drop cases) → `250`;
    /// * not hosted here → `550 5.1.1`, before a single body byte is read;
    /// * a store/DB failure → `451 4.3.0`: a transient outage must never be
    ///   remembered by the sender as a permanent "no such mailbox".
    async fn resolve_recipient(&self, recipient: EmailAddress, session: &mut Session) -> Reply {
        let store = Arc::clone(&self.store);
        let db = Arc::clone(&self.db);
        let catchall = Arc::clone(&self.catchall);
        let probe = recipient.clone();
        let outcome = tokio::task::spawn_blocking(move || {
            crate::local::resolve_all_local(
                &store,
                &db,
                catchall.as_ref(),
                std::slice::from_ref(&probe),
            )
        })
        .await;

        let resolution = match outcome {
            Ok(Ok(mut resolutions)) => match resolutions.pop() {
                Some((_, resolution)) => resolution,
                // Unreachable: one recipient in, one resolution out.
                None => crate::local::LocalResolution::NotLocal,
            },
            Ok(Err(error)) => {
                tracing::warn!(
                    recipient = %recipient,
                    %error,
                    "inbound recipient could not be resolved; deferring"
                );
                return Reply::new(451, "4.3.0 temporary failure, try again later");
            }
            Err(error) => {
                tracing::error!(
                    recipient = %recipient,
                    %error,
                    "inbound recipient resolution task failed"
                );
                return Reply::new(451, "4.3.0 temporary failure, try again later");
            }
        };

        if crate::local::accepts_recipient(&resolution) {
            session.accept_recipient(recipient)
        } else {
            tracing::info!(
                recipient = %recipient,
                "inbound recipient has no local account; refused at RCPT"
            );
            session.refuse_rcpt(Reply::new(550, "5.1.1 no such mailbox here"))
        }
    }

    /// Seal and store one received message for every local recipient account.
    async fn ingest(&self, envelope: Envelope, raw: Vec<u8>) -> Reply {
        let store = Arc::clone(&self.store);
        let db = Arc::clone(&self.db);
        let master_key = Arc::clone(&self.master_key);
        let hostname = self.config.hostname.clone();
        let auth_enforce = self.config.auth_enforce;
        let catchall = Arc::clone(&self.catchall);
        let webhooks = Arc::clone(&self.webhooks);

        let outcome = tokio::task::spawn_blocking(move || {
            let context = IngestContext {
                hostname,
                auth_enforce,
                catchall: catchall.as_ref(),
                webhooks: webhooks.as_ref(),
            };
            ingest_message(&store, &db, &master_key, &context, &envelope, raw)
        })
        .await;

        match outcome {
            Ok(Ok(reply)) => reply,
            Ok(Err(error)) => {
                tracing::error!(%error, "inbound message could not be stored");
                // 452 is a transient failure: the sending MTA retries, which is
                // exactly right for a full/busy database.
                Reply::new(452, "4.3.1 insufficient system storage, try again later")
            }
            Err(error) => {
                tracing::error!(%error, "inbound storage task failed");
                Reply::new(452, "4.3.1 insufficient system storage, try again later")
            }
        }
    }
}

/// Store one message. Runs on the blocking pool: every call is `rusqlite`.
/// Everything `ingest_message` needs beyond the handles: the banner host,
/// the enforcement flag (issue #114) and the catch-all source.
struct IngestContext<'a> {
    hostname: String,
    auth_enforce: bool,
    catchall: &'a dyn CatchallSource,
    /// Where the stored copies announce themselves (webhooks).
    webhooks: &'a dyn WebhookEmitter,
}

fn ingest_message(
    store: &SqliteStorage,
    db: &ApiDb,
    master_key: &MasterKey,
    context: &IngestContext<'_>,
    envelope: &Envelope,
    raw: Vec<u8>,
) -> Result<Reply> {
    let parsed = parse_message(&raw);

    // Recipient → (account, delivery marker), resolved in the documented order
    // (exact mailbox, then sender alias, then the domain's catch-all rule) by
    // the resolver this server shares with the delivery worker (issue #100).
    // `RCPT TO` already refused every non-local recipient (issue #112), so the
    // envelope holds only recipients that resolve — plus a race window, where a
    // mailbox disappears between RCPT and DATA. A recipient that resolves
    // nowhere is still logged and dropped rather than bounced (v0.1 has no
    // outbound bounce generator); if nobody was stored and nobody was
    // deliberately discarded, the whole message is refused with 550.
    let mut copies: Vec<crate::local::LocalCopy> = Vec::new();
    let mut discarded = 0usize;
    let resolutions =
        crate::local::resolve_all_local(store, db, context.catchall, &envelope.recipients)?;
    for (recipient, resolution) in resolutions {
        match resolution {
            crate::local::LocalResolution::Direct(account_id) => {
                copies.push(crate::local::LocalCopy {
                    account_id,
                    delivered_for: None,
                    via: "",
                    recipient: recipient.clone(),
                });
            }
            crate::local::LocalResolution::Alias(holders) => {
                // An alias is a shared address: every holder gets its own sealed
                // copy, marked with the address it arrived for.
                for account_id in holders {
                    copies.push(crate::local::LocalCopy {
                        account_id,
                        delivered_for: Some(recipient.normalized()),
                        via: " via=alias",
                        recipient: recipient.clone(),
                    });
                }
            }
            crate::local::LocalResolution::Catchall(assignees) => {
                for account_id in assignees {
                    copies.push(crate::local::LocalCopy {
                        account_id,
                        delivered_for: Some(recipient.normalized()),
                        via: " via=catchall",
                        recipient: recipient.clone(),
                    });
                }
            }
            crate::local::LocalResolution::DiscardRule => {
                discarded += 1;
                tracing::info!(
                    recipient = %recipient,
                    domain = %recipient.domain(),
                    "catch-all rule discards inbound mail for an unknown local part"
                );
            }
            crate::local::LocalResolution::DiscardRouteAllPaused => {
                discarded += 1;
                tracing::info!(
                    recipient = %recipient,
                    domain = %recipient.domain(),
                    "catch-all route has no unpaused assignee; accepting and dropping"
                );
            }
            crate::local::LocalResolution::NotLocal => tracing::info!(
                recipient = %recipient,
                "inbound recipient has no local account; dropping it"
            ),
        }
    }
    if copies.is_empty() && discarded == 0 {
        return Ok(Reply::new(550, "5.1.1 no such mailbox here"));
    }

    let from = parsed
        .addresses("From")
        .into_iter()
        .next()
        .or_else(|| envelope.mail_from.mailbox().cloned())
        .unwrap_or_else(|| {
            // A null reverse-path with no From: header leaves the document
            // byte-for-byte as received — no From is synthesized. The row still
            // needs a sender, so it is attributed to the local mailer-daemon of
            // the recipient's domain.
            let domain = envelope
                .recipients
                .first()
                .expect("ingest is only reached with an accepted recipient")
                .domain();
            EmailAddress::parse(&format!("MAILER-DAEMON@{domain}"))
                .expect("a valid recipient domain yields a valid address")
        });

    let subject_for_event = decode_rfc2047(parsed.header("Subject").unwrap_or_default());

    // Inbound authentication (issue #109): evaluate SPF, DKIM and DMARC
    // against the connecting peer, the envelope sender and the From: header.
    // The DNS seam is the same TXT resolver the outbound path uses for MX;
    // v0.1 records and surfaces the verdicts, it does not enforce them.
    let auth_verdicts = {
        let mail_from_domain = envelope.mail_from.domain().to_string();
        let peer_ip = envelope.peer.ip();
        // Real DNS resolution (issue #111 F1): the auth DNS source resolves
        // TXT (SPF/DMARC/DKIM keys) and A/AAAA (SPF a/mx mechanisms) through
        // hickory over the system configuration. A resolver failure degrades
        // to "no record" (none verdicts) — delivery is never blocked by DNS.
        match crate::auth::dns::HickoryAuthDnsSource::shared() {
            Ok(dns_source) => {
                crate::auth::evaluate(dns_source, peer_ip, &mail_from_domain, &parsed)
                    .unwrap_or_default()
            }
            Err(_) => crate::auth::AuthVerdicts::default(),
        }
    };

    let origin = format!(
        "helo={} peer={} {}",
        envelope.helo,
        envelope.peer,
        auth_verdicts.event_detail()
    );

    // The stored document is the received bytes with our trace headers on top,
    // so the copy a user reads shows how it arrived and how it authenticated.
    // `Authentication-Results` (RFC 8601, issue #116) records the same
    // SPF/DKIM/DMARC verdicts the event detail carries. Storage itself
    // (grouping, sealing, inserting) is the shared local-delivery path
    // (issue #100).
    let received = received_header(&context.hostname, envelope);
    let authentication_results = format!(
        "Authentication-Results: {}\r\n",
        auth_verdicts.authentication_results(&context.hostname)
    );
    let mut document =
        Vec::with_capacity(received.len() + authentication_results.len() + raw.len());
    document.extend_from_slice(received.as_bytes());
    document.extend_from_slice(authentication_results.as_bytes());
    document.extend_from_slice(&raw);

    // Enforcement (issue #114): apply the published DMARC policy instead of
    // only recording it. `p=reject` refuses the message before anything is
    // stored; `p=quarantine` stores normally and then moves the copies to the
    // spam folder. `p=none`, missing records and DNS failures never block
    // delivery — the domain asked for monitoring, or we could not check.
    let dmarc_failed = auth_verdicts.dmarc.verdict == crate::auth::dmarc::DmarcVerdict::Fail;
    let reject = context.auth_enforce && dmarc_failed && auth_verdicts.dmarc.policy == "reject";
    let quarantine =
        context.auth_enforce && dmarc_failed && auth_verdicts.dmarc.policy == "quarantine";
    if reject {
        tracing::warn!(
            from = %from,
            subject = %subject_for_event,
            policy = "reject",
            "inbound message refused: DMARC policy enforcement (PIGEON_DMARC_ENFORCE)"
        );
        return Ok(Reply::new(
            550,
            "5.7.1 message rejected by DMARC policy of the From domain",
        ));
    }

    let stored_ids = crate::local::store_local_copies(
        store,
        db,
        master_key,
        context.webhooks,
        crate::local::LocalDocument {
            from: &from,
            origin: &origin,
            bytes: &document,
        },
        &copies,
        // Inbound has no queue row and no retry: each accepted delivery is its own
        // message, exactly as before (issue #9 is about the outbound worker's
        // retry of a queued job).
        None,
    )?;
    let stored = stored_ids.len();

    // Quarantine (issue #114): the copies were stored normally; move them to
    // the spam folder so the user can review and rescue. A move failure is
    // logged, not fatal — the message is already stored, and a quarantine
    // that turns into an inbox delivery beats a quarantine that loses mail.
    if quarantine {
        for id in &stored_ids {
            if let Err(error) = store.set_message_folder(*id, MessageFolder::Spam) {
                tracing::warn!(
                    message_id = id,
                    error = %error,
                    "DMARC quarantine move to spam failed; the copy stays in the inbox"
                );
            }
        }
        tracing::info!(
            accounts = stored,
            "inbound message quarantined: DMARC policy enforcement"
        );
    }

    // The verdicts are now real (issue #109): an operator reading logs can
    // tell "checked and passed" from "checked and failed".
    tracing::info!(
        from = %from,
        subject = %subject_for_event,
        recipients = envelope.recipients.len(),
        accounts = stored,
        discarded,
        spf = auth_verdicts.spf.as_str(),
        dkim = auth_verdicts.dkim.as_str(),
        dmarc = auth_verdicts.dmarc.as_str(),
        "inbound message accepted (authentication evaluated)"
    );

    let reply = if stored_ids.is_empty() {
        // Only catch-all `discard` recipients: the message is accepted so the
        // sender cannot probe which addresses exist, and nothing is stored.
        Reply::new(250, "2.0.0 Ok: accepted")
    } else {
        Reply::new(
            250,
            format!(
                "2.0.0 Ok: queued as {}",
                stored_ids
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            ),
        )
    };
    Ok(reply)
}

/// `Received:` trace header for one delivery.
fn received_header(hostname: &str, envelope: &Envelope) -> String {
    let id = hex::encode(&pigeon_crypto::generate_content_key()[..8]);
    format!(
        "Received: from {helo} ([{ip}]) by {hostname} with ESMTP id {id} for <{rcpt}>; {date}\r\n",
        helo = sanitize_helo(&envelope.helo),
        ip = envelope.peer.ip(),
        rcpt = envelope
            .recipients
            .first()
            .map(ToString::to_string)
            .unwrap_or_default(),
        date = rfc5322_date(now_unix()),
    )
}

/// A parsed inbound message: unfolded headers plus the raw body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMessage {
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl ParsedMessage {
    /// First value of `name` (ASCII-case-insensitive), flattened to one line.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(field, _)| field.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    /// Addresses found in every occurrence of `name`, in header order.
    pub fn addresses(&self, name: &str) -> Vec<EmailAddress> {
        self.headers
            .iter()
            .filter(|(field, _)| field.eq_ignore_ascii_case(name))
            .flat_map(|(_, value)| addresses_in(value))
            .collect()
    }
}

/// Decode RFC 2047 encoded-words in an unstructured header value such as
/// `Subject`: `=?charset?B|Q?payload?=`. Only UTF-8, ISO-8859-1 and US-ASCII
/// payloads are decoded; anything else (unknown charset, malformed marker)
/// passes through verbatim rather than being fabricated. Whitespace between
/// adjacent encoded-words is ignored per RFC 2047 §6.2.
pub(crate) fn decode_rfc2047(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    let mut pending_encoded = false;
    while let Some(start) = rest.find("=?") {
        let (prose, tail) = rest.split_at(start);
        if !prose.is_empty() && !(pending_encoded && prose.chars().all(char::is_whitespace)) {
            out.push_str(prose);
        }
        pending_encoded = false;
        let Some((token, after)) = decode_one_word(tail) else {
            out.push_str("=?");
            rest = &tail[2..];
            continue;
        };
        if let Some(decoded) = token {
            out.push_str(&decoded);
            pending_encoded = true;
        } else {
            out.push_str(&tail[..after]);
        }
        rest = &tail[after..];
    }
    out.push_str(rest);
    out
}

/// Decode one `=?charset?B|Q?payload?=` word starting at `text` (which begins
/// with `=?`). Returns `Some((Some(decoded), consumed))` on success,
/// `Some((None, consumed))` for a well-formed word that cannot be decoded,
/// and `None` when `text` is not an encoded-word at all.
fn decode_one_word(text: &str) -> Option<(Option<String>, usize)> {
    let rest = text.strip_prefix("=?")?;
    let charset_end = rest.find('?')?;
    let charset = &rest[..charset_end];
    if charset.is_empty() || charset.len() > 50 || charset.contains(' ') {
        return None;
    }
    let after_charset = &rest[charset_end + 1..];
    let encoding = after_charset.chars().next()?;
    if !matches!(encoding.to_ascii_lowercase(), 'b' | 'q') {
        return None;
    }
    let after_encoding = &after_charset[1..];
    if !after_encoding.starts_with('?') {
        return None;
    }
    let payload_end = after_encoding[1..].find("?=")?;
    let payload = &after_encoding[1..1 + payload_end];
    let consumed = text.len() - rest.len() + charset_end + 1 + 1 + 1 + payload_end + 2;

    let bytes = match encoding.to_ascii_lowercase() {
        'b' => base64::engine::general_purpose::STANDARD
            .decode(payload)
            .ok()?,
        'q' => decode_q_payload(payload).ok()?,
        _ => unreachable!(),
    };

    let decoded = match charset.to_ascii_lowercase().as_str() {
        "utf-8" | "utf8" | "us-ascii" | "ascii" => String::from_utf8(bytes).ok()?,
        "iso-8859-1" | "latin1" | "windows-1252" => {
            bytes.iter().map(|byte| *byte as char).collect()
        }
        _ => return Some((None, consumed)),
    };
    Some((Some(decoded), consumed))
}

/// Q-encoding: `=XX` hex escapes, `_` means space, everything else literal.
fn decode_q_payload(payload: &str) -> std::result::Result<Vec<u8>, ()> {
    let bytes = payload.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'_' => {
                out.push(b' ');
                index += 1;
            }
            b'=' => {
                if index + 3 > bytes.len() {
                    return Err(());
                }
                let hex = &payload[index + 1..index + 3];
                if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(());
                }
                let value = u8::from_str_radix(hex, 16).map_err(|_| ())?;
                out.push(value);
                index += 3;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    Ok(out)
}

/// Split a raw message into unfolded headers and body.
///
/// Minimal on purpose (no `mail-parser`): the body is kept as opaque bytes
/// because it is sealed and forwarded untouched, and only the header block is
/// interpreted.
pub(crate) fn parse_message(raw: &[u8]) -> ParsedMessage {
    let (header_bytes, body) = match find_header_end(raw) {
        Some((end, body_start)) => (&raw[..end], raw[body_start..].to_vec()),
        None => (raw, Vec::new()),
    };

    let mut headers: Vec<(String, String)> = Vec::new();
    for line in header_bytes.split(|byte| *byte == b'\n') {
        let line = String::from_utf8_lossy(line);
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            // Folded continuation: RFC 5322 replaces the fold with one space.
            if let Some((_, value)) = headers.last_mut() {
                value.push(' ');
                value.push_str(line.trim());
            }
            continue;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_string(), value.trim().to_string()));
        }
    }

    ParsedMessage { headers, body }
}

/// Locate the blank line that ends the header block.
fn find_header_end(raw: &[u8]) -> Option<(usize, usize)> {
    if let Some(position) = raw.windows(4).position(|window| window == b"\r\n\r\n") {
        return Some((position, position + 4));
    }
    raw.windows(2)
        .position(|window| window == b"\n\n")
        .map(|position| (position, position + 2))
}

/// Extract every parseable address from a header value such as
/// `"Dana" <dana@example.com>, carol@example.org`.
pub(crate) fn addresses_in(value: &str) -> Vec<EmailAddress> {
    let mut out = Vec::new();
    for part in split_address_list(value) {
        let candidate = match (part.find('<'), part.rfind('>')) {
            (Some(open), Some(close)) if close > open => part[open + 1..close].trim(),
            _ => part.trim(),
        };
        let candidate = candidate.trim_matches('"');
        if candidate.is_empty() {
            continue;
        }
        if let Ok(address) = EmailAddress::parse(candidate) {
            out.push(address);
        }
    }
    out
}

/// Split on commas that are neither inside quotes nor inside `<...>`.
fn split_address_list(value: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut in_quotes = false;
    let mut in_angle = false;
    for (index, character) in value.char_indices() {
        match character {
            '"' => in_quotes = !in_quotes,
            '<' if !in_quotes => in_angle = true,
            '>' if !in_quotes => in_angle = false,
            ',' if !in_quotes && !in_angle => {
                parts.push(&value[start..index]);
                start = index + 1;
            }
            _ => {}
        }
    }
    parts.push(&value[start..]);
    parts
        .into_iter()
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .collect()
}

/// Collapse a client-supplied greeting to something safe for a reply line and a
/// header value: no control bytes, no folding, bounded length.
pub(crate) fn sanitize_helo(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|character| !character.is_control())
        .take(255)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "unknown".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Outcome of one [`read_limited_line`] call.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum LineEvent {
    Line(String),
    /// The line exceeded the limit; the remainder was drained.
    TooLong,
    Eof,
}

/// Read one CRLF-terminated line, bounded by `max_len` bytes.
///
/// The buffer never grows past the limit: an oversized line is discarded chunk
/// by chunk, so a client cannot force unbounded allocation by sending one huge
/// line.
pub(crate) async fn read_limited_line(
    reader: &mut BufReader<tokio::io::ReadHalf<Box<dyn Conn>>>,
    max_len: usize,
    timeout: Duration,
) -> Result<LineEvent> {
    tokio::time::timeout(timeout, async {
        let mut line = Vec::with_capacity(64);
        let mut too_long = false;
        loop {
            let available = reader.fill_buf().await?;
            if available.is_empty() {
                return Ok(if line.is_empty() && !too_long {
                    LineEvent::Eof
                } else if too_long {
                    LineEvent::TooLong
                } else {
                    // Last line without a terminator: still a line.
                    LineEvent::Line(String::from_utf8_lossy(&line).into_owned())
                });
            }
            match available.iter().position(|byte| *byte == b'\n') {
                Some(position) => {
                    if line.len() + position + 1 > max_len {
                        too_long = true;
                    } else {
                        line.extend_from_slice(&available[..=position]);
                    }
                    reader.consume(position + 1);
                    if too_long {
                        return Ok(LineEvent::TooLong);
                    }
                    let text = String::from_utf8_lossy(&line);
                    return Ok(LineEvent::Line(
                        text.trim_end_matches(['\r', '\n']).to_string(),
                    ));
                }
                None => {
                    if line.len() + available.len() > max_len {
                        too_long = true;
                    } else {
                        line.extend_from_slice(available);
                    }
                    let consumed = available.len();
                    reader.consume(consumed);
                }
            }
        }
    })
    .await
    .map_err(|_| SmtpError::Timeout("no command within the timeout".to_string()))?
}

/// Accumulated `DATA` payload.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct DataPayload {
    pub bytes: Vec<u8>,
    pub oversized: bool,
    pub line_too_long: bool,
}

/// Outcome of [`read_data`].
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DataEvent {
    /// The terminating `.` line arrived.
    Complete(DataPayload),
    /// The connection ended (EOF or timeout) before the terminator.
    Closed,
}

/// Read message data until `<CRLF>.<CRLF>`, dot-unstuffing as it goes.
///
/// Over-limit data is not a reason to hang up: the whole payload is drained so
/// the next command is read from the right place, and the caller then replies
/// `552`/`500` per the flag that was set.
pub(crate) async fn read_data(
    reader: &mut BufReader<tokio::io::ReadHalf<Box<dyn Conn>>>,
    config: &ServerConfig,
    timeout: Duration,
) -> Result<DataEvent> {
    let mut payload = DataPayload::default();
    loop {
        let event = match read_limited_line(reader, config.max_line_len, timeout).await {
            Ok(event) => event,
            // A timeout mid-DATA ends the session: there is no state to resume.
            Err(_) => return Ok(DataEvent::Closed),
        };
        match event {
            LineEvent::Eof => return Ok(DataEvent::Closed),
            LineEvent::TooLong => {
                payload.line_too_long = true;
                // Discarded, but the message continues: the terminator decides
                // when the data phase ends.
                continue;
            }
            LineEvent::Line(line) => {
                if line == "." {
                    return Ok(DataEvent::Complete(payload));
                }
                accumulate(&mut payload, &line, config.max_message_size);
            }
        }
    }
}

/// Append one data line to `payload`, dot-unstuffing and enforcing the size cap.
///
/// Split out from [`read_data`] so the two rules that are easy to get wrong —
/// remove exactly one leading dot, stop growing past the limit — are testable
/// without a socket.
pub(crate) fn accumulate(payload: &mut DataPayload, line: &str, max_message_size: usize) {
    // Dot-stuffing: a line starting with `.` had one added by the client, so
    // remove exactly one. Two dots in the payload stay two dots.
    let content = line.strip_prefix('.').unwrap_or(line);
    if payload.oversized {
        return;
    }
    if payload.bytes.len() + content.len() + 2 > max_message_size {
        payload.oversized = true;
        // Drop what was buffered: an over-limit message is never stored, so
        // keeping megabytes around until the terminator only wastes memory.
        payload.bytes.clear();
        return;
    }
    payload.bytes.extend_from_slice(content.as_bytes());
    payload.bytes.extend_from_slice(b"\r\n");
}

/// Write one encoded reply; `false` means the peer is gone.
async fn write(stream: &mut tokio::io::WriteHalf<Box<dyn Conn>>, reply: &Reply) -> bool {
    match stream.write_all(reply.encode().as_bytes()).await {
        Ok(()) => stream.flush().await.is_ok(),
        Err(error) => {
            tracing::debug!(%error, "inbound smtp write failed");
            false
        }
    }
}

/// Parse `PIGEON_SMTP_IN_ADDR`, accepting the documented `:2525` shorthand.
pub fn parse_listen_addr(raw: &str) -> Result<SocketAddr> {
    let candidate = raw.trim();
    if candidate.is_empty() {
        return Err(SmtpError::Config(
            "PIGEON_SMTP_IN_ADDR is empty".to_string(),
        ));
    }
    let candidate = if candidate.starts_with(':') {
        format!("0.0.0.0{candidate}")
    } else {
        candidate.to_string()
    };
    candidate.parse::<SocketAddr>().map_err(|error| {
        SmtpError::Config(format!(
            "PIGEON_SMTP_IN_ADDR {raw:?} is not a socket address: {error}"
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session() -> Session {
        let mut session = Session::new(
            Arc::new(ServerConfig::default()),
            "127.0.0.1:1234".parse().expect("peer"),
        );
        session.handle_line("EHLO client.example");
        session
    }

    fn reply_text(action: &Action) -> String {
        match action {
            Action::Reply(reply) | Action::Close(reply) => reply.encode(),
            Action::StartData => "354 start".to_string(),
            Action::StartTls => "220 starttls".to_string(),
            Action::ResolveRcpt(recipient) => {
                panic!("RCPT {recipient} is answered by the connection loop, not the session")
            }
        }
    }

    fn code(action: &Action) -> u16 {
        match action {
            Action::Reply(reply) | Action::Close(reply) => reply.code,
            Action::StartData => 354,
            Action::StartTls => 220,
            Action::ResolveRcpt(recipient) => {
                panic!("RCPT {recipient} is answered by the connection loop, not the session")
            }
        }
    }

    /// The recipient a `ResolveRcpt` action asks the loop to resolve.
    fn pending_recipient(action: Action) -> EmailAddress {
        match action {
            Action::ResolveRcpt(recipient) => recipient,
            other => panic!("expected ResolveRcpt, got {other:?}"),
        }
    }

    #[test]
    fn banner_is_220_with_the_hostname() {
        let session = Session::new(
            Arc::new(ServerConfig::default()),
            "127.0.0.1:1".parse().expect("peer"),
        );
        assert_eq!(session.banner().code, 220);
        assert!(session.banner().encode().starts_with("220 "));
        assert!(session.banner().encode().contains("ESMTP"));
    }

    #[test]
    fn ehlo_does_not_advertise_starttls() {
        let mut session = Session::new(
            Arc::new(ServerConfig::default()),
            "127.0.0.1:1".parse().expect("peer"),
        );
        let action = session.handle_line("EHLO client.example");
        let text = reply_text(&action);
        assert_eq!(code(&action), 250);
        assert!(text.starts_with("250-pigeon.local Hello client.example\r\n"));
        assert!(text.contains("250-SIZE 36700160\r\n"), "{text}");
        assert!(text.contains("250-8BITMIME\r\n"));
        // v0.1 has no TLS termination for SMTP; advertising a capability the
        // server cannot present makes every `required`-mode peer (including
        // this binary's own outbound worker, whose default is `required`)
        // attempt STARTTLS and fail. The capability stays unadvertised until
        // v0.2 ships a certificate lifecycle (issue #99).
        assert!(!text.contains("STARTTLS"), "{text}");
        assert!(text.contains("250 ENHANCEDSTATUSCODES\r\n"), "{text}");
    }

    #[test]
    fn helo_is_answered_by_a_single_line() {
        let mut session = Session::new(
            Arc::new(ServerConfig::default()),
            "127.0.0.1:1".parse().expect("peer"),
        );
        let action = session.handle_line("HELO client.example");
        let text = reply_text(&action);
        assert_eq!(code(&action), 250);
        assert_eq!(text.matches("\r\n").count(), 1, "{text}");
    }

    #[test]
    fn starttls_is_not_advertised_but_still_answers_454() {
        // A client that tries STARTTLS anyway (some senders attempt the command
        // blindly) still gets the honest temporary failure; the capability is
        // merely absent from the EHLO list.
        let mut session = session();
        let action = session.handle_line("STARTTLS");
        assert_eq!(code(&action), 454);
        assert!(reply_text(&action).contains("4.7.0 TLS not available"));
    }

    #[test]
    fn full_transaction_reaches_data_and_quit() {
        let mut session = session();
        assert_eq!(
            code(&session.handle_line("MAIL FROM:<dana@example.org>")),
            250
        );
        // `RCPT` is parsed and sequence-checked here, but the reply is decided
        // by the loop, which owns the store (issue #112).
        let recipient = pending_recipient(session.handle_line("RCPT TO:<carol@example.com>"));
        assert_eq!(recipient.to_string(), "carol@example.com");
        assert_eq!(session.accept_recipient(recipient).code, 250);
        assert_eq!(
            session.handle_line("DATA"),
            Action::StartData,
            "DATA starts the data phase"
        );
        let action = session.handle_line("QUIT");
        assert_eq!(code(&action), 221);
        assert!(matches!(action, Action::Close(_)));
    }

    #[test]
    fn commands_before_a_greeting_are_refused_with_503() {
        let mut session = Session::new(
            Arc::new(ServerConfig::default()),
            "127.0.0.1:1".parse().expect("peer"),
        );
        assert_eq!(code(&session.handle_line("MAIL FROM:<a@example.org>")), 503);
        assert_eq!(code(&session.handle_line("RCPT TO:<b@example.com>")), 503);
        assert_eq!(code(&session.handle_line("DATA")), 503);
    }

    #[test]
    fn rcpt_without_mail_and_data_without_rcpt_are_sequence_errors() {
        let mut session = session();
        assert_eq!(
            code(&session.handle_line("RCPT TO:<carol@example.com>")),
            503
        );
        assert_eq!(
            code(&session.handle_line("MAIL FROM:<dana@example.org>")),
            250
        );
        assert_eq!(code(&session.handle_line("DATA")), 503);
    }

    #[test]
    fn nested_mail_is_a_sequence_error() {
        let mut session = session();
        assert_eq!(code(&session.handle_line("MAIL FROM:<a@example.org>")), 250);
        assert_eq!(code(&session.handle_line("MAIL FROM:<b@example.org>")), 503);
    }

    #[test]
    fn recipient_limit_is_enforced_with_452() {
        let mut session = session();
        session.config = Arc::new(ServerConfig {
            max_recipients: 2,
            ..ServerConfig::default()
        });
        assert_eq!(
            code(&session.handle_line("MAIL FROM:<dana@example.org>")),
            250
        );
        for local in ["a", "b"] {
            let recipient =
                pending_recipient(session.handle_line(&format!("RCPT TO:<{local}@example.com>")));
            assert_eq!(session.accept_recipient(recipient).code, 250);
        }
        let action = session.handle_line("RCPT TO:<c@example.com>");
        assert_eq!(code(&action), 452);
        assert!(reply_text(&action).contains("too many recipients"));
    }

    #[test]
    fn declared_oversize_message_is_refused_with_552() {
        let mut session = session();
        let action = session.handle_line("MAIL FROM:<dana@example.org> SIZE=999999999");
        assert_eq!(code(&action), 552);
        assert!(session.mail_from.is_none(), "the envelope must not open");
    }

    #[test]
    fn unknown_command_is_500_and_unimplemented_is_502() {
        let mut session = session();
        assert_eq!(code(&session.handle_line("FROBNICATE")), 500);
        assert_eq!(code(&session.handle_line("VRFY carol")), 502);
        assert_eq!(code(&session.handle_line("AUTH PLAIN x")), 502);
    }

    #[test]
    fn command_budget_closes_the_session_with_421() {
        let mut session = Session::new(
            Arc::new(ServerConfig {
                max_commands: 2,
                ..ServerConfig::default()
            }),
            "127.0.0.1:1".parse().expect("peer"),
        );
        assert_eq!(code(&session.handle_line("NOOP")), 250);
        assert_eq!(code(&session.handle_line("NOOP")), 250);
        let action = session.handle_line("NOOP");
        assert_eq!(code(&action), 421);
        assert!(matches!(action, Action::Close(_)));
    }

    /// Issue #139: the budget counts every 5xx the `RCPT` phase produces, not
    /// only the store's `550` — a client cannot dodge it by sending sequence
    /// (`503`) or parse (`501`) errors instead of unknown addresses.
    #[test]
    fn every_5xx_at_rcpt_counts_toward_the_refused_budget() {
        let mut session = session();
        // Half the budget as sequence errors (no MAIL yet)...
        for index in 0..MAX_REFUSED_RECIPIENTS / 2 {
            let action = session.handle_line("RCPT TO:<carol@example.com>");
            assert_eq!(code(&action), 503, "sequence refusal {index}");
        }
        assert_eq!(
            code(&session.handle_line("MAIL FROM:<dana@example.org>")),
            250
        );
        // ...and half as parse errors (no angle brackets), none of them reaching
        // the store.
        for index in 0..MAX_REFUSED_RECIPIENTS / 2 {
            let action = session.handle_line("RCPT TO:carol@example.com");
            assert_eq!(code(&action), 501, "parse refusal {index}");
        }
        // The budget is spent: the next RCPT closes the session before parsing,
        // resolving or even re-checking the sequence.
        let action = session.handle_line("RCPT TO:<carol@example.com>");
        assert_eq!(code(&action), 421);
        assert!(matches!(action, Action::Close(_)));
        assert!(
            reply_text(&action).contains("too many refused recipients"),
            "{}",
            reply_text(&action)
        );
    }

    /// Issue #139 (S1): accepted recipients are counted toward
    /// [`MAX_RECIPIENTS`], never toward the refused budget, so a mixed
    /// transaction never spends its refusal budget on its good recipients.
    #[test]
    fn accepted_recipients_do_not_spend_the_refused_budget() {
        let mut session = session();
        session.config = Arc::new(ServerConfig {
            max_recipients: 2,
            ..ServerConfig::default()
        });
        assert_eq!(
            code(&session.handle_line("MAIL FROM:<dana@example.org>")),
            250
        );
        for local in ["a", "b"] {
            let recipient =
                pending_recipient(session.handle_line(&format!("RCPT TO:<{local}@example.com>")));
            assert_eq!(session.accept_recipient(recipient).code, 250);
        }
        // The per-message limit is a 4xx, so it spends neither budget.
        assert_eq!(code(&session.handle_line("RCPT TO:<c@example.com>")), 452);
        assert_eq!(session.refused_recipients, 0);
        assert_eq!(session.recipients.len(), 2);
        // RSET clears the envelope; the connection budget is untouched.
        assert_eq!(code(&session.handle_line("RSET")), 250);
        assert_eq!(session.refused_recipients, 0);
    }

    #[test]
    fn rset_and_ehlo_clear_the_envelope() {
        let mut session = session();
        session.handle_line("MAIL FROM:<dana@example.org>");
        let recipient = pending_recipient(session.handle_line("RCPT TO:<carol@example.com>"));
        session.accept_recipient(recipient);
        assert_eq!(session.recipients.len(), 1, "the recipient was recorded");
        assert_eq!(code(&session.handle_line("RSET")), 250);
        assert!(session.mail_from.is_none());
        assert!(session.recipients.is_empty());
        assert_eq!(code(&session.handle_line("DATA")), 503);
    }

    #[test]
    fn mail_from_parses_size_and_allows_spaces_around_the_path() {
        let parsed =
            parse_mail_from("FROM: <Dana@Example.org> SIZE=1024 BODY=8BITMIME").expect("parses");
        assert_eq!(
            parsed.sender.expect("a sender").to_string(),
            "Dana@example.org"
        );
        assert_eq!(parsed.size, Some(1024));

        let plain = parse_mail_from("from:<a@b.co>").expect("case-insensitive keyword");
        assert_eq!(plain.sender.expect("a sender").to_string(), "a@b.co");
        assert_eq!(plain.size, None);
    }

    #[test]
    fn mail_from_rejects_the_shapes_a_client_must_not_send() {
        for argument in [
            "TO:<a@b.co>",
            "FROM:a@b.co",
            "FROM:<a@b.co",
            "FROM:<not-an-address>",
            "FROM:<a@b.co> SIZE=lots",
        ] {
            let error = parse_mail_from(argument).expect_err(argument);
            assert!(error.starts_with('5'), "{argument} -> {error}");
        }
    }

    #[test]
    fn mail_from_accepts_the_null_reverse_path() {
        // RFC 5321 §4.5.5: a bounce/DSN is sent with `MAIL FROM:<>`, so the
        // empty reverse-path is accepted (issue #115), not malformed.
        let null = parse_mail_from("FROM:<>").expect("null reverse-path is accepted");
        assert_eq!(null.sender, None);
        assert_eq!(null.size, None);

        let sized = parse_mail_from("FROM:<> SIZE=1024").expect("null path with SIZE");
        assert_eq!(sized.sender, None);
        assert_eq!(sized.size, Some(1024));
    }

    #[test]
    fn rcpt_to_parses_the_path_and_ignores_notify_parameters() {
        let parsed = parse_rcpt_to("TO:<Carol@Example.com> NOTIFY=SUCCESS").expect("parses");
        assert_eq!(parsed.to_string(), "Carol@example.com");
        assert!(parse_rcpt_to("TO:<>").is_err());
        assert!(parse_rcpt_to("TO:<nonsense>").is_err());
    }

    #[test]
    fn multi_line_replies_use_hyphens_until_the_last_line() {
        let reply = Reply::multiline(250, vec!["one".to_string(), "two".to_string()]);
        assert_eq!(reply.encode(), "250-one\r\n250 two\r\n");
    }

    #[test]
    fn parse_message_splits_headers_and_keeps_the_body_verbatim() {
        let raw = b"From: Dana <dana@example.org>\r\nTo: carol@example.com\r\nSubject: hi\r\n\tfolded\r\n\r\nbody line\r\n";
        let parsed = parse_message(raw);
        assert_eq!(parsed.header("subject"), Some("hi folded"));
        assert_eq!(parsed.body, b"body line\r\n");
        assert_eq!(
            parsed.addresses("from"),
            vec![EmailAddress::parse("dana@example.org").expect("address")]
        );
    }

    #[test]
    fn parse_message_tolerates_missing_headers_and_bare_lf() {
        // No blank line at all: RFC 5322 says the header block runs to the end,
        // so there is no body to interpret (and the raw bytes are still stored).
        let parsed = parse_message(b"just a body\nwith lines\n");
        assert!(
            parsed.headers.is_empty(),
            "a line without ':' is not a header"
        );
        assert!(parsed.body.is_empty());

        // Bare-LF separators are accepted: some relays rewrite CRLF.
        let lf_only = parse_message(b"Subject: bare\n\nbody");
        assert_eq!(lf_only.header("Subject"), Some("bare"));
        assert_eq!(lf_only.body, b"body");
    }

    #[test]
    fn addresses_in_handles_display_names_lists_and_quoted_commas() {
        let addresses = addresses_in("\"Doe, Dana\" <dana@example.org>, carol@example.com");
        assert_eq!(addresses.len(), 2);
        assert_eq!(addresses[0].to_string(), "dana@example.org");
        assert_eq!(addresses[1].to_string(), "carol@example.com");

        assert!(addresses_in("not an address").is_empty());
        assert_eq!(addresses_in("").len(), 0);
    }

    #[test]
    fn helo_sanitizer_strips_control_bytes_and_bounds_length() {
        assert_eq!(sanitize_helo("host\r\nDATA"), "hostDATA");
        assert_eq!(sanitize_helo("   "), "unknown");
        assert_eq!(sanitize_helo(&"a".repeat(400)).len(), 255);
    }

    #[test]
    fn listen_addr_accepts_the_documented_shorthand() {
        assert_eq!(
            parse_listen_addr(":2525").expect("shorthand").to_string(),
            "0.0.0.0:2525"
        );
        assert_eq!(
            parse_listen_addr("127.0.0.1:2525")
                .expect("explicit")
                .to_string(),
            "127.0.0.1:2525"
        );
        assert!(parse_listen_addr("").is_err());
        assert!(parse_listen_addr("nonsense").is_err());
    }

    #[test]
    fn data_lines_are_dot_unstuffed_and_crlf_terminated() {
        let mut payload = DataPayload::default();
        accumulate(&mut payload, "..leading dot", usize::MAX);
        accumulate(&mut payload, "plain line", usize::MAX);
        accumulate(&mut payload, "..two dots survive as one", usize::MAX);
        assert_eq!(
            String::from_utf8(payload.bytes).expect("utf8"),
            ".leading dot\r\nplain line\r\n.two dots survive as one\r\n",
            "exactly one dot is removed from a stuffed line"
        );
        assert!(!payload.oversized);
    }

    #[test]
    fn data_accumulation_stops_at_the_size_limit() {
        let mut payload = DataPayload::default();
        accumulate(&mut payload, &"x".repeat(100), 50);
        assert!(payload.oversized);
        assert!(payload.bytes.is_empty(), "buffered bytes are dropped");
        // Further lines are ignored instead of growing the buffer.
        accumulate(&mut payload, &"y".repeat(100), 50);
        assert!(payload.bytes.is_empty());
    }

    #[test]
    fn received_header_names_the_peer_and_hostname() {
        let envelope = Envelope {
            peer: "203.0.113.7:4444".parse().expect("peer"),
            helo: "sender.example".to_string(),
            mail_from: ReversePath::Mailbox(
                EmailAddress::parse("dana@example.org").expect("address"),
            ),
            recipients: vec![EmailAddress::parse("carol@example.com").expect("address")],
        };
        let header = received_header("pigeon.local", &envelope);
        assert!(
            header.starts_with(
                "Received: from sender.example ([203.0.113.7]) by pigeon.local with ESMTP id "
            ),
            "{header}"
        );
        assert!(header.contains("for <carol@example.com>;"), "{header}");
        assert!(header.ends_with("\r\n"));
    }

    #[test]
    fn decode_rfc2047_decodes_b_and_q_words() {
        assert_eq!(
            decode_rfc2047("=?UTF-8?B?UHJvZHVjdCBwdWxzZSDigJQgRmVicnVhcnk=?="),
            "Product pulse \u{2014} February"
        );
        assert_eq!(
            decode_rfc2047("=?utf-8?Q?Caf=C3=A9_con_leche?="),
            "Caf\u{e9} con leche"
        );
        assert_eq!(decode_rfc2047("=?utf-8?Q?Hola_mundo?="), "Hola mundo");
        assert_eq!(decode_rfc2047("=?ISO-8859-1?B?Q2Fm6Q==?="), "Caf\u{e9}");
    }

    #[test]
    fn decode_rfc2047_joins_adjacent_words_and_keeps_prose() {
        assert_eq!(
            decode_rfc2047("=?utf-8?Q?Bienvenido?= =?utf-8?Q?de_nuevo?="),
            "Bienvenidode nuevo"
        );
        assert_eq!(
            decode_rfc2047("Re: =?utf-8?Q?prueba?= del sistema"),
            "Re: prueba del sistema"
        );
        assert_eq!(
            decode_rfc2047("Asunto sin codificar"),
            "Asunto sin codificar"
        );
        assert_eq!(decode_rfc2047(""), "");
    }

    #[test]
    fn decode_rfc2047_passes_through_unknown_and_malformed() {
        assert_eq!(
            decode_rfc2047("=?koi8-r?B?/v7w8Q==?="),
            "=?koi8-r?B?/v7w8Q==?="
        );
        assert_eq!(decode_rfc2047("=?utf-8?"), "=?utf-8?");
        assert_eq!(decode_rfc2047("=?=?"), "=?=?");
    }

    #[test]
    fn ingest_uses_the_decoded_subject() {
        let raw = b"From: Dana <dana@example.org>\r\nTo: inbox@pigeon.test\r\nSubject: =?utf-8?B?UHJvZHVjdCBwdWxzZSDigJQgRmVicnVhcnk=?=\r\n\r\nbody line\r\n";
        let parsed = parse_message(raw);
        assert_eq!(
            decode_rfc2047(parsed.header("Subject").unwrap_or_default()),
            "Product pulse \u{2014} February"
        );
    }
}
