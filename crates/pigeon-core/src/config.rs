//! 12-factor configuration read from `PIGEON_*` environment variables.
//!
//! Every value has a production-sane default so `pigeon-api` boots with an
//! empty environment; the installer writes an env file when it needs to change
//! something (ADR 0001/0002 posture: one binary, no config file format).
//!
//! The variable names and defaults here are the ones documented in
//! `docs/ARCHITECTURE.md`; that table is the contract.

use std::fmt;
use std::path::PathBuf;

use crate::error::{CoreError, Result};
use crate::net::IpCidr;

/// Environment variable prefix owned by Pigeon.
///
/// Unknown `PIGEON_*` variables are **ignored on purpose**: configuration is
/// forward compatible. A newer release may document a new variable while an
/// older binary still runs against the same env file, and unrelated tooling can
/// export names we do not own. The trade-off is that a typo falls back to the
/// default instead of failing the boot, which is the cheaper failure for a
/// self-hosted server.
pub const ENV_PREFIX: &str = "PIGEON_";

/// Variable suffixes this crate understands, without [`ENV_PREFIX`]. Used by
/// tests (and by future tooling) to prove the documented names and the parsed
/// names stay in sync.
pub const KNOWN_ENV_SUFFIXES: &[&str] = &[
    "HTTP_ADDR",
    "SMTP_IN_ADDR",
    "DB_PATH",
    "MASTER_KEY_FILE",
    "SMTP_OUT_STARTTLS",
    "SMTP_OUT_TLS",
    "WEBMAIL",
    "SESSION_COOKIE_SECURE",
    "E2E_PLAINTEXT_DOMAINS",
    "TRUSTED_PROXIES",
    "WEBHOOK_ALLOW_PRIVATE_TARGETS",
    "LOG",
    // Deprecated alias for LOG, accepted for one release.
    "LOG_FILTER",
];

/// How outbound SMTP negotiates TLS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartTlsMode {
    /// Refuse to send unless STARTTLS succeeds (default).
    Required,
    /// Use STARTTLS when advertised, send in clear otherwise.
    Opportunistic,
}

impl StartTlsMode {
    /// Canonical lowercase representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            StartTlsMode::Required => "required",
            StartTlsMode::Opportunistic => "opportunistic",
        }
    }

    /// Parse `required` | `pinned` | `opportunistic` (trimmed,
    /// ASCII-case-insensitive). The error echoes the raw input.
    ///
    /// `pinned` is rejected until pin configuration lands: accepting it today
    /// would promise an enforcement the server cannot deliver.
    pub fn parse(input: &str) -> Result<Self> {
        match input.trim().to_ascii_lowercase().as_str() {
            "required" => Ok(StartTlsMode::Required),
            "opportunistic" => Ok(StartTlsMode::Opportunistic),
            "pinned" => Err(CoreError::Config(format!(
                "unsupported mode {input:?}: use \"required\" or \"opportunistic\" (pinned lands later)"
            ))),
            _ => Err(CoreError::Config(format!(
                "{ENV_PREFIX}SMTP_OUT_STARTTLS must be one of required|opportunistic, got {input:?}"
            ))),
        }
    }
}

impl fmt::Display for StartTlsMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How the outbound SMTP client authenticates the peer behind `STARTTLS`.
///
/// `verify` (the default) checks the certificate chain against the Mozilla roots
/// compiled into the binary and the hostname of the MX that was dialled.
/// `insecure` keeps the historical accept-any behaviour behind an explicit,
/// logged switch — it exists for a peer whose certificate cannot validate (an
/// isolated test MX), never as a way to make production delivery "work": an
/// on-path attacker can then read and rewrite every message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboundTlsVerification {
    /// Verify the peer chain and hostname (default).
    Verify,
    /// Accept any certificate.
    Insecure,
}

impl OutboundTlsVerification {
    /// Canonical lowercase representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            OutboundTlsVerification::Verify => "verify",
            OutboundTlsVerification::Insecure => "insecure",
        }
    }

    /// Parse `verify` | `insecure` (trimmed, ASCII-case-insensitive).
    ///
    /// Anything else is an error: a typo must never silently pick the weaker
    /// mode, and choosing `insecure` has to be spelled out.
    pub fn parse(input: &str) -> Result<Self> {
        match input.trim().to_ascii_lowercase().as_str() {
            "verify" => Ok(OutboundTlsVerification::Verify),
            "insecure" => Ok(OutboundTlsVerification::Insecure),
            _ => Err(CoreError::Config(format!(
                "{ENV_PREFIX}SMTP_OUT_TLS must be one of verify|insecure, got {input:?}"
            ))),
        }
    }
}

impl fmt::Display for OutboundTlsVerification {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Effective server configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// HTTP API listen address (`PIGEON_HTTP_ADDR`).
    pub http_addr: String,
    /// Inbound SMTP listen address (`PIGEON_SMTP_IN_ADDR`).
    pub smtp_in_addr: String,
    /// SQLite database file (`PIGEON_DB_PATH`).
    pub db_path: PathBuf,
    /// Master key file, root-owned (`PIGEON_MASTER_KEY_FILE`).
    pub master_key_file: PathBuf,
    /// Outbound TLS policy (`PIGEON_SMTP_OUT_STARTTLS`).
    pub smtp_out_starttls: StartTlsMode,
    /// Outbound peer-certificate policy (`PIGEON_SMTP_OUT_TLS`, default
    /// `verify`): the client checks the MX certificate chain and hostname.
    /// `insecure` restores the accept-any behaviour and logs a startup warning.
    pub smtp_out_tls: OutboundTlsVerification,
    /// Apply the published DMARC policy on inbound mail
    /// (`PIGEON_DMARC_ENFORCE`, default `false`; the deprecated
    /// `PIGEON_SMTP_AUTH_ENFORCE` still works): `p=reject` refuses
    /// the message, `p=quarantine` delivers to the spam folder. Record
    /// mode (the default) evaluates and labels without acting.
    pub smtp_auth_enforce: bool,
    /// TLS certificate for inbound STARTTLS (`PIGEON_SMTP_TLS_CERT`, a PEM
    /// file). When set together with `smtp_tls_key`, the inbound server
    /// advertises STARTTLS (RFC 3207) and upgrades the session; without it,
    /// port 25 stays plaintext and the capability is not advertised (the
    /// #99 honesty rule).
    pub smtp_tls_cert: Option<std::path::PathBuf>,
    /// TLS private key for inbound STARTTLS (`PIGEON_SMTP_TLS_KEY`, PEM).
    pub smtp_tls_key: Option<std::path::PathBuf>,
    /// Serve the webmail UI (`PIGEON_WEBMAIL`).
    pub webmail: bool,
    /// Append `Secure` to the session cookie (`PIGEON_SESSION_COOKIE_SECURE`).
    ///
    /// On by default unless [`Config::http_addr`] binds loopback only
    /// (`127.0.0.0/8`, `::1`, `localhost`): a self-hosted smoke test over plain
    /// HTTP keeps working, while any off-box bind sends the cookie only over
    /// TLS. An explicit `PIGEON_SESSION_COOKIE_SECURE` — either value — always
    /// wins (Gitea #25, #100, #125).
    pub session_cookie_secure: bool,
    /// True when `PIGEON_SESSION_COOKIE_SECURE` was set to a value, whatever it
    /// says; false when the flag above is the value derived from the bind.
    ///
    /// Startup uses it to warn once about the derived default (Gitea #147):
    /// an operator who already chose — either value — is not told about a
    /// decision they made. An empty value counts as unset, like every other
    /// `PIGEON_*` variable.
    pub session_cookie_secure_explicit: bool,
    /// Recipient domains exempted from end-to-end sealing
    /// (`PIGEON_E2E_PLAINTEXT_DOMAINS`, comma-separated).
    ///
    /// Empty by default: sealing is automatic and on. A domain listed here gets
    /// `plaintext_override` reported for messages addressed to it, and every such
    /// send is logged — an operator has to ask for it.
    pub e2e_plaintext_domains: Vec<String>,
    /// Reverse proxies whose `X-Forwarded-For` header is believed
    /// (`PIGEON_TRUSTED_PROXIES`, comma-separated CIDRs).
    ///
    /// Empty by default, and that is the safe default: with no trusted proxy the
    /// client address is always the TCP peer and a forwarded header is ignored,
    /// because an untrusted header is a spoofing vector. List only proxies this
    /// deployment controls (see `docs/DEPLOY.md`).
    pub trusted_proxies: Vec<IpCidr>,
    /// Permit webhook deliveries to private/loopback targets and `http://`
    /// URLs (`PIGEON_WEBHOOK_ALLOW_PRIVATE_TARGETS`, default `false`).
    ///
    /// The operator's "trust my network" switch: the SSRF guard rejects
    /// private addresses at dispatch unless this is on. Off by default —
    /// a public deployment's webhook targets must be reachable but not
    /// internal (see docs/DEPLOY.md, webhooks section).
    pub webhook_allow_private_targets: bool,
    /// `tracing` filter string (`PIGEON_LOG`).
    pub log_filter: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            http_addr: ":8000".to_string(),
            smtp_in_addr: ":25".to_string(),
            db_path: PathBuf::from("/var/lib/pigeon/pigeon.db"),
            master_key_file: PathBuf::from("/etc/pigeon/master.key"),
            smtp_out_starttls: StartTlsMode::Required,
            smtp_out_tls: OutboundTlsVerification::Verify,
            smtp_auth_enforce: false,
            smtp_tls_cert: None,
            smtp_tls_key: None,
            webmail: false,
            // The default bind is `:8000` (all interfaces), so the cookie
            // defaults to Secure; `from_lookup` re-derives this after parsing
            // PIGEON_HTTP_ADDR.
            session_cookie_secure: true,
            session_cookie_secure_explicit: false,
            e2e_plaintext_domains: Vec::new(),
            trusted_proxies: Vec::new(),
            webhook_allow_private_targets: false,
            log_filter: "info".to_string(),
        }
    }
}

impl Config {
    /// True when `PIGEON_HTTP_ADDR` can only be reached from this host.
    ///
    /// `:8000`, `0.0.0.0:8000` and `[::]:8000` bind every interface and are
    /// **not** loopback; `127.0.0.0/8`, `::1` and the `localhost` spelling are.
    /// Used to derive the session-cookie `Secure` default and the startup
    /// warning about an unconfigured reverse proxy (Gitea #100/#122/#125).
    pub fn http_bind_is_loopback(&self) -> bool {
        host_is_loopback(&self.http_addr)
    }

    /// The startup warning for the derived `Secure` session-cookie default
    /// (Gitea #147), or `None` when there is nothing to say.
    ///
    /// Pigeon serves plain HTTP and expects a TLS terminator in front; with no
    /// explicit `PIGEON_SESSION_COOKIE_SECURE` and a non-loopback bind, the
    /// default turns `Secure` on. A plain-HTTP trial then never gets the
    /// session cookie back and the login looks like it did nothing, so startup
    /// names the opt-out. Silent on loopback (the default is already off) and
    /// after an explicit choice in either direction.
    pub fn session_cookie_secure_warning(&self) -> Option<&'static str> {
        let derived_default_is_on = !self.session_cookie_secure_explicit
            && self.session_cookie_secure
            && !self.http_bind_is_loopback();
        derived_default_is_on.then_some(
            "the session cookie is marked Secure because PIGEON_HTTP_ADDR is not loopback, so a \
             plain-HTTP trial never gets the cookie back and the login looks broken; set \
             PIGEON_SESSION_COOKIE_SECURE=false for that trial, or terminate TLS in front of the API",
        )
    }

    /// Read the process environment.
    ///
    /// A variable that exists but is not valid Unicode is a hard error: falling
    /// back to the default would silently bind the wrong address or use the
    /// wrong database path.
    pub fn from_env() -> Result<Self> {
        Self::from_lookup(|key| match std::env::var(key) {
            Ok(value) => Ok(Some(value)),
            Err(std::env::VarError::NotPresent) => Ok(None),
            Err(std::env::VarError::NotUnicode(_)) => {
                Err(CoreError::Config(format!("{key} is not valid Unicode")))
            }
        })
    }

    /// Build a config from an arbitrary key lookup (`PIGEON_HTTP_ADDR` ->
    /// `Some(":9000")`). Tests use this instead of mutating the process
    /// environment, which is global state and races between test threads.
    pub fn from_lookup<F>(lookup: F) -> Result<Self>
    where
        F: Fn(&str) -> Result<Option<String>>,
    {
        // Empty values are treated as unset: an exported-but-empty variable
        // ("PIGEON_HTTP_ADDR=") must not produce an unusable listener.
        let get = |suffix: &str| -> Result<Option<String>> {
            let raw = lookup(&format!("{ENV_PREFIX}{suffix}"))?;
            Ok(raw.map(|v| v.trim().to_string()).filter(|v| !v.is_empty()))
        };

        let mut cfg = Self::default();
        if let Some(v) = get("HTTP_ADDR")? {
            cfg.http_addr = v;
        }
        if let Some(v) = get("SMTP_IN_ADDR")? {
            cfg.smtp_in_addr = v;
        }
        if let Some(v) = get("DB_PATH")? {
            cfg.db_path = PathBuf::from(v);
        }
        if let Some(v) = get("MASTER_KEY_FILE")? {
            cfg.master_key_file = PathBuf::from(v);
        }
        if let Some(v) = get("SMTP_OUT_STARTTLS")? {
            cfg.smtp_out_starttls = StartTlsMode::parse(&v)?;
        }
        if let Some(v) = get("SMTP_OUT_TLS")? {
            cfg.smtp_out_tls = OutboundTlsVerification::parse(&v)?;
        }
        // PIGEON_DMARC_ENFORCE is the documented name; PIGEON_SMTP_AUTH_ENFORCE
        // is the deprecated alias kept for one release. Apply the alias first
        // and the documented name second, so the documented one wins when both
        // are set — the same precedence rule as PIGEON_LOG/PIGEON_LOG_FILTER
        // (Gitea #96).
        if let Some(v) = get("SMTP_AUTH_ENFORCE")? {
            cfg.smtp_auth_enforce = parse_bool("SMTP_AUTH_ENFORCE", &v)?;
        }
        if let Some(v) = get("DMARC_ENFORCE")? {
            cfg.smtp_auth_enforce = parse_bool("DMARC_ENFORCE", &v)?;
        }
        if let Some(v) = get("SMTP_TLS_CERT")? {
            cfg.smtp_tls_cert = Some(std::path::PathBuf::from(v));
        }
        if let Some(v) = get("SMTP_TLS_KEY")? {
            cfg.smtp_tls_key = Some(std::path::PathBuf::from(v));
        }
        if let Some(v) = get("WEBMAIL")? {
            cfg.webmail = parse_bool("WEBMAIL", &v)?;
        }
        // Secure by default unless the bind is loopback-only; an explicit
        // value (true or false) always overrides the derived default
        // (Gitea #100/#125).
        cfg.session_cookie_secure = match get("SESSION_COOKIE_SECURE")? {
            Some(v) => {
                cfg.session_cookie_secure_explicit = true;
                parse_bool("SESSION_COOKIE_SECURE", &v)?
            }
            None => !cfg.http_bind_is_loopback(),
        };
        if let Some(v) = get("WEBHOOK_ALLOW_PRIVATE_TARGETS")? {
            cfg.webhook_allow_private_targets = parse_bool("WEBHOOK_ALLOW_PRIVATE_TARGETS", &v)?;
        }
        if let Some(v) = get("E2E_PLAINTEXT_DOMAINS")? {
            cfg.e2e_plaintext_domains = parse_domains("E2E_PLAINTEXT_DOMAINS", &v)?;
        }
        if let Some(v) = get("TRUSTED_PROXIES")? {
            cfg.trusted_proxies = parse_networks("TRUSTED_PROXIES", &v)?;
        }
        // PIGEON_LOG is the documented name. PIGEON_LOG_FILTER is the
        // pre-0.1 name kept as a deprecated alias for one release; if both are
        // set the documented one wins.
        let log = match get("LOG")? {
            Some(v) => Some(v),
            None => get("LOG_FILTER")?,
        };
        if let Some(v) = log {
            cfg.log_filter = v;
        }
        Ok(cfg)
    }
}

/// Parse a comma-separated domain list, lowercasing and rejecting nonsense.
///
/// An empty value is "no exemptions" (the default). Anything that is not a bare
/// domain is an error rather than a silently ignored entry: a typo in an exemption
/// list would otherwise leave mail sealed that the operator believes is plain.
fn parse_domains(suffix: &str, value: &str) -> Result<Vec<String>> {
    let mut domains = Vec::new();
    for entry in value.split(',') {
        let domain = entry.trim().to_ascii_lowercase();
        if domain.is_empty() {
            continue;
        }
        if domain.len() > 253
            || domain.starts_with('.')
            || domain.ends_with('.')
            || !domain
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
            || !domain.contains('.')
            // No empty label: `a..test` or `a.test.` are typos, not domains.
            || domain.split('.').any(str::is_empty)
        {
            return Err(CoreError::Config(format!(
                "{ENV_PREFIX}{suffix} entry {entry:?} is not a domain name"
            )));
        }
        if !domains.contains(&domain) {
            domains.push(domain);
        }
    }
    Ok(domains)
}

/// Parse a comma-separated CIDR list (`PIGEON_TRUSTED_PROXIES`).
///
/// An empty value is "trust no proxy" (the default, and the only safe default:
/// a forwarded header from an untrusted peer is a spoofing vector). Anything
/// that is not an IPv4/IPv6 prefix is an error naming the entry, because a typo
/// here silently changes which addresses the brute-force budgets are keyed on.
fn parse_networks(suffix: &str, value: &str) -> Result<Vec<IpCidr>> {
    let mut networks = Vec::new();
    for entry in value.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let network = IpCidr::parse(entry).map_err(|error| {
            CoreError::Config(format!(
                "{ENV_PREFIX}{suffix} entry {entry:?} is not an IPv4/IPv6 CIDR: {error}"
            ))
        })?;
        if !networks.contains(&network) {
            networks.push(network);
        }
    }
    Ok(networks)
}

/// True when a configured bind address is loopback-only.
///
/// Socket addresses are parsed (so `[::1]:8000` works); a hostname may carry an
/// optional `:port`, and only the `localhost` spelling counts. Anything else is
/// treated as exposed, which is the safe answer for a cookie flag and for the
/// reverse-proxy warning.
fn host_is_loopback(raw: &str) -> bool {
    let raw = raw.trim();
    if let Ok(addr) = raw.parse::<std::net::SocketAddr>() {
        return addr.ip().is_loopback();
    }
    if let Ok(ip) = raw.parse::<std::net::IpAddr>() {
        return ip.is_loopback();
    }
    let host = raw.rsplit_once(':').map_or(raw, |(host, _port)| host);
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return ip.is_loopback();
    }
    host.eq_ignore_ascii_case("localhost")
}

fn parse_bool(suffix: &str, value: &str) -> Result<bool> {
    match value.to_ascii_lowercase().as_str() {
        "1" | "true" | "on" => Ok(true),
        "0" | "false" | "off" => Ok(false),
        _ => Err(CoreError::Config(format!(
            "{ENV_PREFIX}{suffix} must be one of 1|true|on|0|false|off, got {value:?}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::ApiKeyScope;
    use std::collections::HashMap;

    fn from_pairs(pairs: &[(&str, &str)]) -> Result<Config> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        Config::from_lookup(|key| Ok(map.get(key).cloned()))
    }

    #[test]
    fn defaults_match_the_documented_production_values() {
        let cfg = Config::from_lookup(|_| Ok(None)).unwrap();
        assert_eq!(cfg.http_addr, ":8000");
        assert_eq!(cfg.smtp_in_addr, ":25");
        assert_eq!(cfg.db_path, PathBuf::from("/var/lib/pigeon/pigeon.db"));
        assert_eq!(cfg.master_key_file, PathBuf::from("/etc/pigeon/master.key"));
        assert_eq!(cfg.smtp_out_starttls, StartTlsMode::Required);
        assert_eq!(cfg.smtp_out_tls, OutboundTlsVerification::Verify);
        assert!(!cfg.webmail);
        assert!(
            cfg.session_cookie_secure,
            "the default bind (:8000, all interfaces) is not loopback, so Secure is on"
        );
        assert_eq!(cfg.log_filter, "info");
        assert!(
            cfg.e2e_plaintext_domains.is_empty(),
            "end-to-end sealing is on by default: nothing is exempted"
        );
    }

    #[test]
    fn explicit_values_override_defaults() {
        let cfg = from_pairs(&[
            ("PIGEON_HTTP_ADDR", "127.0.0.1:9000"),
            ("PIGEON_SMTP_IN_ADDR", "127.0.0.1:2525"),
            ("PIGEON_DB_PATH", "/tmp/pigeon.db"),
            ("PIGEON_MASTER_KEY_FILE", "/tmp/master.key"),
            ("PIGEON_SMTP_OUT_STARTTLS", "opportunistic"),
            ("PIGEON_SMTP_OUT_TLS", "insecure"),
            ("PIGEON_WEBMAIL", "on"),
            ("PIGEON_LOG", "debug"),
        ])
        .unwrap();
        assert_eq!(cfg.http_addr, "127.0.0.1:9000");
        assert_eq!(cfg.smtp_in_addr, "127.0.0.1:2525");
        assert_eq!(cfg.db_path, PathBuf::from("/tmp/pigeon.db"));
        assert_eq!(cfg.master_key_file, PathBuf::from("/tmp/master.key"));
        assert_eq!(cfg.smtp_out_starttls, StartTlsMode::Opportunistic);
        assert_eq!(cfg.smtp_out_tls, OutboundTlsVerification::Insecure);
        assert!(cfg.webmail);
        assert_eq!(cfg.log_filter, "debug");
    }

    #[test]
    fn every_documented_env_name_and_scope_name_parses() {
        // docs/ARCHITECTURE.md "Configuration (principal env vars)".
        let documented: &[(&str, &str)] = &[
            ("PIGEON_MASTER_KEY_FILE", "/tmp/master.key"),
            ("PIGEON_DB_PATH", "/tmp/pigeon.db"),
            ("PIGEON_HTTP_ADDR", ":8123"),
            ("PIGEON_SMTP_IN_ADDR", ":2525"),
            ("PIGEON_SMTP_OUT_STARTTLS", "required"),
            ("PIGEON_SMTP_OUT_TLS", "verify"),
            ("PIGEON_WEBMAIL", "on"),
            ("PIGEON_E2E_PLAINTEXT_DOMAINS", "legacy.example"),
            ("PIGEON_LOG", "info"),
        ];
        for (name, _) in documented {
            let suffix = name
                .strip_prefix(ENV_PREFIX)
                .unwrap_or_else(|| panic!("{name} must use the {ENV_PREFIX} prefix"));
            assert!(
                KNOWN_ENV_SUFFIXES.contains(&suffix),
                "{name} is documented but not parsed"
            );
        }
        let cfg = from_pairs(documented).expect("all documented names are accepted");
        assert_eq!(cfg.http_addr, ":8123");
        assert_eq!(cfg.log_filter, "info");

        // The core scope enum is what docs/ARCHITECTURE.md and docs/API.md
        // document: every scope the API accepts, in documented order.
        let documented_scopes = ["send", "read", "decrypt", "full"];
        assert_eq!(
            ApiKeyScope::all()
                .iter()
                .map(|scope| scope.as_str())
                .collect::<Vec<_>>(),
            documented_scopes
        );
        for scope in documented_scopes {
            assert!(ApiKeyScope::parse(scope).is_ok(), "{scope} must parse");
        }
    }

    #[test]
    fn dmarc_enforce_documented_name_wins_over_the_deprecated_alias() {
        // Gitea #96: `PIGEON_DMARC_ENFORCE` is the documented name;
        // `PIGEON_SMTP_AUTH_ENFORCE` is the deprecated alias. When both are
        // set the documented one wins, mirroring PIGEON_LOG/PIGEON_LOG_FILTER.
        let documented_wins = from_pairs(&[
            ("PIGEON_DMARC_ENFORCE", "false"),
            ("PIGEON_SMTP_AUTH_ENFORCE", "true"),
        ])
        .unwrap();
        assert!(
            !documented_wins.smtp_auth_enforce,
            "PIGEON_DMARC_ENFORCE=false must beat the deprecated alias"
        );

        let still_wins = from_pairs(&[
            ("PIGEON_DMARC_ENFORCE", "true"),
            ("PIGEON_SMTP_AUTH_ENFORCE", "false"),
        ])
        .unwrap();
        assert!(
            still_wins.smtp_auth_enforce,
            "PIGEON_DMARC_ENFORCE=true must beat the deprecated alias"
        );

        // Each name still works on its own.
        assert!(
            from_pairs(&[("PIGEON_DMARC_ENFORCE", "true")])
                .unwrap()
                .smtp_auth_enforce
        );
        assert!(
            from_pairs(&[("PIGEON_SMTP_AUTH_ENFORCE", "true")])
                .unwrap()
                .smtp_auth_enforce
        );
    }

    #[test]
    fn log_uses_the_documented_name_and_the_deprecated_alias() {
        let alias = from_pairs(&[("PIGEON_LOG_FILTER", "trace")]).unwrap();
        assert_eq!(alias.log_filter, "trace");

        let primary =
            from_pairs(&[("PIGEON_LOG", "debug"), ("PIGEON_LOG_FILTER", "trace")]).unwrap();
        assert_eq!(primary.log_filter, "debug", "PIGEON_LOG wins");
    }

    #[test]
    fn unknown_pigeon_variables_are_ignored_for_forward_compatibility() {
        let cfg = from_pairs(&[
            ("PIGEON_FROM_A_FUTURE_RELEASE", "whatever"),
            ("PIGEON_", ""),
            ("NOT_PREFIXED", "x"),
        ])
        .unwrap();
        assert_eq!(cfg, Config::default());
    }

    #[test]
    fn empty_values_fall_back_to_defaults() {
        let cfg = from_pairs(&[("PIGEON_HTTP_ADDR", "")]).unwrap();
        assert_eq!(cfg.http_addr, ":8000");
    }

    #[test]
    fn lookup_errors_are_propagated_not_swallowed() {
        let err = Config::from_lookup(|key| {
            Err(CoreError::Config(format!("{key} is not valid Unicode")))
        })
        .unwrap_err();
        assert!(matches!(err, CoreError::Config(message) if message.contains("PIGEON_HTTP_ADDR")));
    }

    #[test]
    fn starttls_parse_accepts_enforceable_modes() {
        assert_eq!(
            StartTlsMode::parse("required").unwrap(),
            StartTlsMode::Required
        );
        assert_eq!(
            StartTlsMode::parse("opportunistic").unwrap(),
            StartTlsMode::Opportunistic
        );
        assert_eq!(
            StartTlsMode::parse("  REQUIRED ").unwrap(),
            StartTlsMode::Required
        );
        for mode in [StartTlsMode::Required, StartTlsMode::Opportunistic] {
            assert_eq!(StartTlsMode::parse(mode.as_str()).unwrap(), mode);
        }
    }

    #[test]
    fn starttls_parse_rejects_pinned_until_pins_exist() {
        let err = StartTlsMode::parse("pinned").unwrap_err();
        assert!(
            matches!(&err, CoreError::Config(message) if message.contains("pinned") && message.contains("later")),
            "got {err}"
        );
        let err = from_pairs(&[("PIGEON_SMTP_OUT_STARTTLS", "pinned")]).unwrap_err();
        assert!(matches!(err, CoreError::Config(_)));
    }

    #[test]
    fn starttls_parse_rejects_unknown_modes_echoing_the_raw_input() {
        for input in ["", "never", "tls1.3", " Required!"] {
            let err = StartTlsMode::parse(input).unwrap_err();
            assert!(matches!(err, CoreError::Config(_)), "{input:?} -> {err}");
            assert!(
                err.to_string().contains(&format!("{input:?}")),
                "error must echo the raw input {input:?}: {err}"
            );
        }
        let err = from_pairs(&[("PIGEON_SMTP_OUT_STARTTLS", "sometimes")]).unwrap_err();
        assert!(matches!(err, CoreError::Config(_)));
    }

    #[test]
    fn outbound_tls_parse_accepts_only_verify_and_insecure() {
        assert_eq!(
            OutboundTlsVerification::parse("verify").unwrap(),
            OutboundTlsVerification::Verify
        );
        assert_eq!(
            OutboundTlsVerification::parse("insecure").unwrap(),
            OutboundTlsVerification::Insecure
        );
        assert_eq!(
            OutboundTlsVerification::parse("  INSECURE ").unwrap(),
            OutboundTlsVerification::Insecure
        );
        for mode in [
            OutboundTlsVerification::Verify,
            OutboundTlsVerification::Insecure,
        ] {
            assert_eq!(OutboundTlsVerification::parse(mode.as_str()).unwrap(), mode);
        }

        // Fail closed: a typo must never select the weaker verifier.
        for input in ["", "off", "none", "insecure!", "verified"] {
            let err = OutboundTlsVerification::parse(input).unwrap_err();
            assert!(matches!(err, CoreError::Config(_)), "{input:?} -> {err}");
            assert!(
                err.to_string().contains(&format!("{input:?}")),
                "error must echo the raw input {input:?}: {err}"
            );
        }
        let err = from_pairs(&[("PIGEON_SMTP_OUT_TLS", "insecurely")]).unwrap_err();
        assert!(matches!(err, CoreError::Config(_)));
    }

    #[test]
    fn plaintext_domains_parse_from_a_comma_separated_list() {
        let cfg = from_pairs(&[("PIGEON_E2E_PLAINTEXT_DOMAINS", " Legacy.Example , b.test ")])
            .expect("parses");
        assert_eq!(
            cfg.e2e_plaintext_domains,
            vec!["legacy.example".to_string(), "b.test".to_string()],
            "entries are trimmed and lowercased"
        );
        // Duplicates collapse: the list is a set of domains, not of spellings.
        let cfg = from_pairs(&[("PIGEON_E2E_PLAINTEXT_DOMAINS", "a.test,a.test")]).expect("parses");
        assert_eq!(cfg.e2e_plaintext_domains, vec!["a.test".to_string()]);

        // An empty value is the documented default, not an error.
        let cfg = from_pairs(&[("PIGEON_E2E_PLAINTEXT_DOMAINS", "")]).expect("parses");
        assert!(cfg.e2e_plaintext_domains.is_empty());
    }

    #[test]
    fn a_typo_in_the_plaintext_list_is_an_error_not_a_silent_default() {
        for bad in [
            "legacy",
            "a..test",
            ".a.test",
            "a.test.",
            "a b.test",
            "a@test.example",
        ] {
            let err = from_pairs(&[("PIGEON_E2E_PLAINTEXT_DOMAINS", bad)]).unwrap_err();
            assert!(matches!(err, CoreError::Config(_)), "{bad:?} -> {err}");
        }
    }

    #[test]
    fn session_cookie_secure_defaults_on_except_for_loopback_binds() {
        // Gitea #100/#125: `Secure` is on unless the HTTP bind can only be
        // reached from this box, so the documented localhost trial still works.
        for addr in [
            "127.0.0.1:8000",
            "127.0.0.2:8000",
            "[::1]:8000",
            "localhost:8000",
        ] {
            let cfg = from_pairs(&[("PIGEON_HTTP_ADDR", addr)]).unwrap();
            assert!(
                !cfg.session_cookie_secure,
                "{addr} is loopback: plain HTTP must keep working"
            );
        }
        for addr in [":8000", "0.0.0.0:8000", "[::]:8000", "192.168.1.10:8000"] {
            let cfg = from_pairs(&[("PIGEON_HTTP_ADDR", addr)]).unwrap();
            assert!(
                cfg.session_cookie_secure,
                "{addr} is reachable off-box: the cookie must be Secure"
            );
        }

        // An explicit operator choice wins in both directions.
        let disabled = from_pairs(&[
            ("PIGEON_HTTP_ADDR", "0.0.0.0:8000"),
            ("PIGEON_SESSION_COOKIE_SECURE", "false"),
        ])
        .unwrap();
        assert!(!disabled.session_cookie_secure);
        let enabled = from_pairs(&[
            ("PIGEON_HTTP_ADDR", "127.0.0.1:8000"),
            ("PIGEON_SESSION_COOKIE_SECURE", "true"),
        ])
        .unwrap();
        assert!(enabled.session_cookie_secure);
    }

    /// Gitea #147: the derived `Secure` default is invisible in the env file —
    /// the operator never set the variable — yet over plain HTTP the browser
    /// drops the cookie and login looks broken. The startup warning names the
    /// opt-out, and stays silent once the value is the operator's own choice or
    /// the bind is loopback.
    #[test]
    fn the_secure_default_warning_names_the_opt_out_for_the_derived_default_only() {
        let exposed = from_pairs(&[("PIGEON_HTTP_ADDR", "0.0.0.0:8000")]).unwrap();
        assert!(!exposed.session_cookie_secure_explicit);
        let message = exposed
            .session_cookie_secure_warning()
            .expect("a derived Secure default on an exposed bind warns");
        assert!(
            message.contains("PIGEON_SESSION_COOKIE_SECURE=false"),
            "the warning names the opt-out: {message}"
        );
        assert!(
            message.contains("plain-HTTP") && message.contains("Secure"),
            "the warning explains the consequence: {message}"
        );

        // The default Config (empty environment) derives Secure from the
        // default `:8000` bind, so it warns as well.
        assert!(Config::default().session_cookie_secure_warning().is_some());

        // Loopback derives Secure *off*: there is nothing to opt out of.
        for addr in ["127.0.0.1:8000", "[::1]:8000", "localhost:8000"] {
            let loopback = from_pairs(&[("PIGEON_HTTP_ADDR", addr)]).unwrap();
            assert!(
                loopback.session_cookie_secure_warning().is_none(),
                "{addr} is loopback: no warning"
            );
        }

        // An explicit value — either direction — is the operator's choice.
        for value in ["true", "false"] {
            let explicit = from_pairs(&[
                ("PIGEON_HTTP_ADDR", "0.0.0.0:8000"),
                ("PIGEON_SESSION_COOKIE_SECURE", value),
            ])
            .unwrap();
            assert!(
                explicit.session_cookie_secure_explicit,
                "{value} is explicit"
            );
            assert!(
                explicit.session_cookie_secure_warning().is_none(),
                "an explicit {value} needs no warning"
            );
        }

        // An empty value is unset (the crate-wide rule), so it derives and warns.
        let empty = from_pairs(&[
            ("PIGEON_HTTP_ADDR", "0.0.0.0:8000"),
            ("PIGEON_SESSION_COOKIE_SECURE", ""),
        ])
        .unwrap();
        assert!(!empty.session_cookie_secure_explicit);
        assert!(empty.session_cookie_secure_warning().is_some());
    }

    #[test]
    fn session_cookie_secure_parses_truthy_and_falsy_values() {
        // Gitea #25: the flag is documented in docs/DEPLOY.md and parsed here.
        assert!(KNOWN_ENV_SUFFIXES.contains(&"SESSION_COOKIE_SECURE"));
        for truthy in ["1", "true", "on", "TRUE", "On"] {
            let cfg = from_pairs(&[("PIGEON_SESSION_COOKIE_SECURE", truthy)]).unwrap();
            assert!(cfg.session_cookie_secure, "{truthy} should set Secure");
        }
        for falsy in ["0", "false", "off", "FALSE"] {
            let cfg = from_pairs(&[("PIGEON_SESSION_COOKIE_SECURE", falsy)]).unwrap();
            assert!(!cfg.session_cookie_secure, "{falsy} should not set Secure");
        }
        // Unset derives from the bind: the default (:8000) is not loopback, so
        // Secure is on; a loopback bind keeps the plain-HTTP localhost path.
        assert!(
            Config::from_lookup(|_| Ok(None))
                .unwrap()
                .session_cookie_secure
        );
        assert!(
            !from_pairs(&[("PIGEON_HTTP_ADDR", "127.0.0.1:8000")])
                .unwrap()
                .session_cookie_secure
        );
        // An empty value is unset, not a parse error: it derives like an unset.
        let empty = from_pairs(&[("PIGEON_SESSION_COOKIE_SECURE", "")]).unwrap();
        assert!(empty.session_cookie_secure);
        let err = from_pairs(&[("PIGEON_SESSION_COOKIE_SECURE", "yes please")]).unwrap_err();
        assert!(matches!(err, CoreError::Config(_)), "{err}");
    }

    #[test]
    fn webhook_allow_private_targets_parses_truthy_and_falsy_values() {
        // Gitea #8 (D7): the SSRF bypass flag is 12-factor like the others.
        assert!(KNOWN_ENV_SUFFIXES.contains(&"WEBHOOK_ALLOW_PRIVATE_TARGETS"));
        for truthy in ["1", "true", "on", "TRUE", "On"] {
            let cfg = from_pairs(&[("PIGEON_WEBHOOK_ALLOW_PRIVATE_TARGETS", truthy)]).unwrap();
            assert!(cfg.webhook_allow_private_targets, "{truthy} should allow");
        }
        for falsy in ["0", "false", "off", "FALSE", ""] {
            let cfg = from_pairs(&[("PIGEON_WEBHOOK_ALLOW_PRIVATE_TARGETS", falsy)]).unwrap();
            assert!(
                !cfg.webhook_allow_private_targets,
                "{falsy:?} should not allow"
            );
        }
        // Unset is the safe default: the SSRF guard stays on.
        assert!(
            !Config::from_lookup(|_| Ok(None))
                .unwrap()
                .webhook_allow_private_targets
        );
        let err = from_pairs(&[("PIGEON_WEBHOOK_ALLOW_PRIVATE_TARGETS", "maybe")]).unwrap_err();
        assert!(matches!(err, CoreError::Config(_)), "{err}");
    }

    #[test]
    fn webmail_parses_truthy_and_falsy_values() {
        for truthy in ["1", "true", "on", "TRUE", "On"] {
            let cfg = from_pairs(&[("PIGEON_WEBMAIL", truthy)]).unwrap();
            assert!(cfg.webmail, "{truthy} should enable webmail");
        }
        for falsy in ["0", "false", "off", "FALSE"] {
            let cfg = from_pairs(&[("PIGEON_WEBMAIL", falsy)]).unwrap();
            assert!(!cfg.webmail, "{falsy} should disable webmail");
        }
        let err = from_pairs(&[("PIGEON_WEBMAIL", "yes please")]).unwrap_err();
        assert!(matches!(err, CoreError::Config(_)));
    }

    #[test]
    fn trusted_proxies_parse_from_a_comma_separated_cidr_list() {
        // Gitea #6: the flag that makes the per-IP budgets per-client behind the
        // documented TLS terminator.
        assert!(KNOWN_ENV_SUFFIXES.contains(&"TRUSTED_PROXIES"));
        let cfg = from_pairs(&[("PIGEON_TRUSTED_PROXIES", " 127.0.0.1 , 10.0.0.0/8 ,::1")])
            .expect("parses");
        assert_eq!(cfg.trusted_proxies.len(), 3);
        assert_eq!(cfg.trusted_proxies[0].to_string(), "127.0.0.1/32");
        assert_eq!(cfg.trusted_proxies[1].to_string(), "10.0.0.0/8");
        assert_eq!(cfg.trusted_proxies[2].to_string(), "::1/128");

        // Duplicates collapse: the list is a set of networks, not of spellings.
        let cfg =
            from_pairs(&[("PIGEON_TRUSTED_PROXIES", "10.0.0.0/8,10.1.2.3/8")]).expect("parses");
        assert_eq!(cfg.trusted_proxies.len(), 1, "one network, one entry");

        // The documented default and an empty value both trust nobody.
        assert!(
            Config::from_lookup(|_| Ok(None))
                .unwrap()
                .trusted_proxies
                .is_empty(),
            "no proxy is trusted unless an operator lists one"
        );
        let empty = from_pairs(&[("PIGEON_TRUSTED_PROXIES", "")]).unwrap();
        assert!(empty.trusted_proxies.is_empty());
    }

    #[test]
    fn an_invalid_trusted_proxy_entry_is_an_error_naming_it() {
        for bad in ["not-an-address", "10.0.0.0/33", "10.0.0.0/abc", "::1/129"] {
            let err = from_pairs(&[("PIGEON_TRUSTED_PROXIES", bad)]).unwrap_err();
            let message = err.to_string();
            assert!(matches!(err, CoreError::Config(_)), "{bad:?} -> {message}");
            assert!(
                message.contains("PIGEON_TRUSTED_PROXIES") && message.contains(bad),
                "the error must name the variable and the entry: {message}"
            );
        }
    }
}
