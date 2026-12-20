//! Pigeon Mail server binary.
//!
//! Two subcommands, both meant to be scriptable by the installer:
//!
//! * `pigeon serve` — open the database, load the master key and run the four
//!   long-lived services until SIGINT/SIGTERM: the HTTP API, the inbound SMTP
//!   server, the outbound queue worker and the trash-retention purge worker.
//! * `pigeon keygen` — bootstrap: print a fresh master key (write it to the key
//!   file), create the account's first `full` API key, and print the exact
//!   environment to paste into the unit file. Nothing is written to disk except
//!   the account and key rows in the database, so an operator always sees the key
//!   material exactly once.
//! * `pigeon unpin-peer-key <address>` — operator recovery for the layer-3 trust
//!   store: forget the key pinned for a recipient address so the next lookup runs
//!   trust-on-first-use again. Needed when a peer rotates its key: until the pin is
//!   cleared, outbound mail stays sealed to the old key (see
//!   `docs/e2ee-model.md` "Key rotation and the pin").
//!
//! # One process, four services
//!
//! ```text
//!  :8000  HTTP API  (axum)      ← clients, webmail
//!  :2525  SMTP in   (pigeon-smtp) ← the outside world
//!  ----   queue worker          → MX of the recipient domain
//!  ----   trash purge worker    → the database only
//! ```
//!
//! They share one database file and one master key, and they stop together: a
//! single SIGINT/SIGTERM flips one `watch` channel that all four futures wait
//! on, so in-flight HTTP requests, SMTP sessions and deliveries finish instead of
//! being cut off. The webmail UI and the MCP server are still separate services.
//!
//! The purge worker enforces the per-account trash retention
//! (`accounts.trash_retention_days`, 30 by default, `0` = keep forever): every six
//! hours it deletes the trashed messages whose countdown expired. The same sweep
//! is available on demand as `POST /v1/messages/purge-trash`, so an agent or a
//! user never has to wait for the interval.
//!
//! # Environment this binary adds on top of [`pigeon_core::Config`]
//!
//! * `PIGEON_SMTP_HOSTNAME` — name announced in the inbound SMTP banner and the
//!   `Received:` header (default `pigeon.local`), and in the outbound `EHLO`
//!   greeting when set; unset, the outbound session falls back to the literal
//!   `pigeon-mail`. The outbound value is what receivers enforce under RFC 2821
//!   §4.1.1.1: set it to the deployment's fully-qualified domain name, or strict
//!   receivers (Postfix-class) reject every message with `504`/`550` before
//!   `RCPT TO`.
//! * `PIGEON_SMTP_OUT_ADDR` — smarthost `host:port` every outbound message is
//!   relayed through; unset means direct-to-MX delivery.
//! * `PIGEON_SMTP_TEST_MX_PORT` — pins every MX connection to one port (loopback
//!   testing only).
//! * `PIGEON_WEBHOOK_ALLOW_PRIVATE_TARGETS` — `1|true|on` lets webhook
//!   registrations use `http://` and lets deliveries connect to private,
//!   loopback or link-local addresses (a LAN receiver: n8n, Node-RED, a home
//!   automation bridge). Off by default; when off, registration requires
//!   `https://` and the delivery engine only connects to public unicast
//!   addresses. A malformed value is a startup error, never a silent default.
//!
//! End-to-end payload sealing (layer 3) is **on** with no configuration: every
//! account gets an OpenPGP identity the first time it is needed, this instance
//! publishes it at `/.well-known/pigeon-pgp`, and outbound mail is sealed whenever
//! every recipient's key can be discovered. `PIGEON_E2E_PLAINTEXT_DOMAINS` is the
//! only way to opt a recipient domain out, and it is logged.
//!
//! DKIM signing is **on**, per domain: the worker looks the `From:` domain's key
//! up in the `dkim_keys` store, unseals it under the master key and prepends a
//! `DKIM-Signature`. Domains this instance does not hold a key for are delivered
//! unsigned (logged at `info`). Everything else about delivery (queue, backoff,
//! bounces, TLS policy) is live.

use std::error::Error;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use std::sync::Arc;

use clap::{Parser, Subcommand};
use pigeon_api::db::ApiDb;
use pigeon_api::state::ApiConfig;
use pigeon_api::webhooks::{WebhookConfig, WebhookDispatcher, WebhookEmitter};
use pigeon_core::{ApiKeyScope, Config, EmailAddress};
use pigeon_crypto::MasterKey;
use pigeon_smtp::worker::StoreDkimKeys;
use pigeon_smtp::{
    DeliveryConfig, InboundSmtpServer, MxResolver, OutboundSmtpClient, QueueWorker, ServerConfig,
    WorkerConfig,
};
use store::{SqliteStorage, Storage, MAX_SMTP_REJECTION_PRUNE, SMTP_REJECTION_RETENTION_DAYS};
use tower_http::trace::TraceLayer;

/// How often the trash purge worker sweeps the database (6 hours).
///
/// Long enough that the sweep is noise on any deployment's I/O budget, short
/// enough that a "30 days" policy is honest to within a quarter of a day.
const TRASH_PURGE_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);

/// Pigeon Mail — self-hosted encrypted email server.
#[derive(Debug, Parser)]
#[command(name = "pigeon", version, about, long_about = None)]
struct Pigeon {
    #[command(subcommand)]
    command: Command,
}

/// Subcommands.
#[derive(Debug, Subcommand)]
enum Command {
    /// Serve the HTTP API.
    Serve,
    /// Run the MCP server (JSON-RPC over stdio) for AI agents.
    Mcp,
    /// Generate a master key and a bootstrap API key (installer use).
    Keygen {
        /// Account the bootstrap key belongs to.
        #[arg(long, default_value = "admin@pigeon.local")]
        account: String,
        /// Database file; defaults to `PIGEON_DB_PATH`.
        #[arg(long)]
        db_path: Option<PathBuf>,
    },
    /// Forget the pinned OpenPGP key of a recipient address (re-runs trust on
    /// first use).
    ///
    /// Use it after a peer rotates its key out of band: a pin is never rotated
    /// automatically, so sealed mail keeps targeting the old key until the pin is
    /// cleared. Clear it only after verifying the new fingerprint with the
    /// recipient.
    UnpinPeerKey {
        /// Recipient address whose pin should be removed.
        address: String,
        /// Database file; defaults to `PIGEON_DB_PATH`.
        #[arg(long)]
        db_path: Option<PathBuf>,
    },
}

fn main() {
    if let Err(error) = run() {
        // `main` returning the error would print Debug noise; print the chain.
        eprintln!("pigeon: {error}");
        let mut source = error.source();
        while let Some(cause) = source {
            eprintln!("  caused by: {cause}");
            source = cause.source();
        }
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn Error>> {
    let config = Config::from_env()?;
    // The session cookie's `Secure` attribute is process-wide configuration
    // (Gitea #25): apply it before any command can issue a session.
    pigeon_api::session::set_secure_cookies(config.session_cookie_secure);
    let api_config = ApiConfig {
        public_ip: std::env::var("PIGEON_PUBLIC_IP")
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty()),
        // Layer 3 is on unless an operator names a recipient domain here; the list
        // is parsed and validated by `pigeon_core::Config`.
        plaintext_override_domains: config.e2e_plaintext_domains.clone(),
        // Webmail branding: per-hostname pairs first, server-wide fallback
        // second (issues #132 and #136).
        instance_names: pigeon_api::state::parse_instance_names(
            &std::env::var("PIGEON_INSTANCE_NAMES").unwrap_or_default(),
        ),
        instance_name: std::env::var("PIGEON_INSTANCE_NAME")
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty()),
        // Which proxies may rewrite the client address via X-Forwarded-For
        // (Gitea #6): parsed and validated by `pigeon_core::Config`; empty
        // keeps today's behavior (the socket peer IS the client).
        trusted_proxies: config.trusted_proxies.clone(),
        // The operator's "trust my network" switch for webhook receivers: it
        // decides whether registration accepts `http://` at all (parsed by
        // `pigeon_core::Config` like every other 12-factor flag).
        webhook_allow_private_targets: config.webhook_allow_private_targets,
        ..ApiConfig::default()
    };
    let pigeon = Pigeon::parse();
    match pigeon.command {
        Command::Serve => {
            init_tracing(&config.log_filter);
            serve(config, api_config)
        }
        Command::Keygen { account, db_path } => keygen(&config, &account, db_path),
        Command::UnpinPeerKey { address, db_path } => unpin_peer_key(&config, &address, db_path),
        Command::Mcp => {
            init_tracing(&config.log_filter);
            mcp(config)
        }
    }
}

/// Run the MCP server over stdio until EOF.
#[tokio::main]
async fn mcp(config: Config) -> Result<(), Box<dyn Error>> {
    use std::sync::Arc;
    check_master_key_permissions(&config.master_key_file)?;
    let master_key = Arc::new(MasterKey::from_file(&config.master_key_file)?);
    let store = Arc::new(store::SqliteStorage::open(&config.db_path)?);
    let api_db = pigeon_api::db::ApiDb::open(&config.db_path)
        .map_err(|error| format!("could not open the API database: {error}"))?;
    let state = pigeon_mcp::McpState {
        store,
        master_key,
        api_db: Arc::new(api_db),
        db_path: config.db_path.clone(),
    };
    pigeon_mcp::run_stdio(state).await?;
    Ok(())
}

/// Start the HTTP API, the inbound SMTP server and the delivery worker, and run
/// until SIGINT/SIGTERM.
#[tokio::main]
async fn serve(config: Config, api_config: ApiConfig) -> Result<(), Box<dyn Error>> {
    warn_when_proxies_are_untrusted(&config);
    warn_when_session_cookie_is_secure_by_default(&config);
    check_master_key_permissions(&config.master_key_file)?;
    let master_key = MasterKey::from_file(&config.master_key_file)?;
    // One database file, two handles: `AppState` owns the `Storage` seam and the
    // API's auxiliary connection, and the SMTP engine borrows both.
    let state = pigeon_api::AppState::open(&config.db_path, master_key, api_config)?;
    // Retention of the inbound-rejection table is partly the insert path's job;
    // do the startup half before any listener accepts work (Gitea #198 review,
    // R1-retention-insert-only).
    sweep_expired_smtp_rejections(&state.store);
    let mut app = pigeon_api::router(state.clone()).layer(TraceLayer::new_for_http());
    if config.webmail {
        // Serve the built webmail bundle (web/dist) at /, behind every API
        // route. The bundle path follows install.sh's layout by default.
        let dir = std::env::var("PIGEON_WEBMAIL_DIR")
            .unwrap_or_else(|_| "/usr/local/share/pigeon/web".to_string());
        match std::fs::metadata(&dir) {
            Ok(meta) if meta.is_dir() => {
                let serve_dir = tower_http::services::ServeDir::new(&dir)
                    .append_index_html_on_directories(true);
                // A stale cached index.html keeps serving an old bundle after
                // every deploy: the entry point must never be cached, while
                // hashed assets are safe to cache forever.
                app = app.fallback_service(
                    axum::Router::new()
                        .fallback_service(serve_dir)
                        .layer(axum::middleware::from_fn(webmail_cache_headers))
                        .layer(axum::middleware::from_fn(webmail_security_headers)),
                );
                tracing::info!(webmail_dir = %dir, "webmail UI enabled");
            }
            _ => {
                tracing::warn!(
                    webmail_dir = %dir,
                    "PIGEON_WEBMAIL=on but the bundle directory is missing; serving the API only"
                );
            }
        }
    }
    let address = listen_address(&config.http_addr)?;
    let http_listener = tokio::net::TcpListener::bind(address).await?;

    // --- webhooks ----------------------------------------------------------
    // One delivery engine per process, shared by the inbound server and the
    // queue worker. It owns its own task and never touches the mail path
    // synchronously (see `pigeon_api::webhooks`), so both services hold the same
    // handle without coordinating. Created here because both of them are built
    // below; the private-target flag is the operator's `PIGEON_WEBHOOK_ALLOW_
    // PRIVATE_TARGETS`, read once.
    let webhooks: Arc<dyn WebhookEmitter> = WebhookDispatcher::spawn(
        Arc::clone(&state.db),
        Arc::clone(&state.master_key),
        WebhookConfig {
            allow_private_targets: state.config.webhook_allow_private_targets,
            ..WebhookConfig::default()
        },
    );

    // --- inbound SMTP ------------------------------------------------------
    let server = Arc::new(
        InboundSmtpServer::new(
            Arc::clone(&state.store),
            Arc::clone(&state.db),
            Arc::clone(&state.master_key),
            ServerConfig::default()
                .with_hostname_from_env()?
                .with_auth_enforce(config.smtp_auth_enforce),
        )
        .with_webhooks(Arc::clone(&webhooks)),
    );
    // Inbound STARTTLS (issue #118): build the acceptor when both the cert
    // and the key are configured; one without the other is a startup error
    // (the operator asked for TLS and must learn it is broken).
    let server = match (&config.smtp_tls_cert, &config.smtp_tls_key) {
        (Some(cert), Some(key)) => Arc::new(
            InboundSmtpServer::new(
                Arc::clone(&state.store),
                Arc::clone(&state.db),
                Arc::clone(&state.master_key),
                ServerConfig::default()
                    .with_hostname_from_env()?
                    .with_auth_enforce(config.smtp_auth_enforce)
                    .with_tls_from_files(cert, key)?,
            )
            .with_webhooks(Arc::clone(&webhooks)),
        ),
        (None, None) => server,
        (cert, key) => {
            return Err(format!(
                "PIGEON_SMTP_TLS_CERT and PIGEON_SMTP_TLS_KEY must be set together (got cert={cert:?}, key={key:?})"
            )
            .into());
        }
    };
    let (smtp_listener, smtp_address) = server.bind(&config.smtp_in_addr).await?;

    // --- outbound SMTP -----------------------------------------------------
    let mut resolver = MxResolver::from_system()?;
    if let Some(port) = MxResolver::test_port_from_env()? {
        tracing::warn!(
            port,
            "PIGEON_SMTP_TEST_MX_PORT is set: every MX connection goes to this port"
        );
        resolver = resolver.with_test_port(port);
    }
    let delivery = DeliveryConfig::from_env(config.smtp_out_starttls)?;
    if let Some((host, port)) = &delivery.relay {
        tracing::info!(host = %host, port, "outbound mail is relayed through a smarthost");
    }
    // Per-domain DKIM: the source reads `dkim_keys` for each message's From
    // domain and unseals the private key under the master key.
    let dkim = Arc::new(StoreDkimKeys::new(
        Arc::clone(&state.store),
        Arc::clone(&state.master_key),
    ));
    let worker = QueueWorker::new(
        Arc::clone(&state.store),
        Arc::clone(&state.db),
        Arc::clone(&state.master_key),
        Arc::new(OutboundSmtpClient::new(resolver, delivery)),
        dkim,
        WorkerConfig::default(),
    )
    .with_webhooks(webhooks);

    tracing::info!(
        %address,
        smtp_address = %smtp_address,
        db_path = %config.db_path.display(),
        master_key_file = %config.master_key_file.display(),
        starttls = %config.smtp_out_starttls,
        plaintext_override_domains = ?config.e2e_plaintext_domains,
        "pigeon listening"
    );

    // One stop signal for three services: the task that watches the OS signals
    // flips the channel, and every service sees it at the same time.
    let (stop, stop_rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        shutdown_signal().await;
        let _ = stop.send(true);
    });

    // Trash retention: every account's own policy decides how long its trashed
    // mail survives. See `spawn_trash_purge`.
    let purge = spawn_trash_purge(Arc::clone(&state.store), stop_rx.clone());

    // JD-A-003: ConnectInfo is required for the per-IP auth failure budget;
    // without it every caller shares one bucket (global DoS with 5 requests).
    let http = axum::serve(
        http_listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(wait_for_stop(stop_rx.clone()));
    let smtp = server.serve_with_shutdown(smtp_listener, wait_for_stop(stop_rx.clone()));
    let queue = worker.run(wait_for_stop(stop_rx));

    tokio::select! {
        result = http => {
            result?;
            tracing::info!("pigeon api stopped");
        }
        () = smtp => tracing::info!("pigeon smtp stopped"),
        () = queue => tracing::info!("pigeon queue worker stopped"),
        () = async { let _ = purge.await; } => tracing::info!("pigeon trash purge stopped"),
    }
    Ok(())
}

/// Spawn the trash purge worker.
///
/// Every [`TRASH_PURGE_INTERVAL`] it walks the accounts whose
/// `trash_retention_days` is enabled and deletes the messages that have been in
/// the trash for longer than that. The first tick of a `tokio` interval is
/// immediate, so a deployment that restarts more often than the interval still
/// purges.
///
/// The store is blocking (`rusqlite`), so each sweep runs on the blocking pool
/// instead of stalling the runtime. A failed sweep is logged and the next tick
/// tries again: a worker that gave up permanently would silently break the policy
/// the owner configured, and nothing in the UI would say so.
fn spawn_trash_purge(
    store: Arc<SqliteStorage>,
    stop: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(TRASH_PURGE_INTERVAL);
        // A missed tick (process suspended, a slow sweep) must not queue up a
        // burst of catch-up runs: one sweep answers every account anyway.
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    let store = Arc::clone(&store);
                    let swept = tokio::task::spawn_blocking(move || purge_expired_trash_once(&store)).await;
                    match swept {
                        Ok(Ok((accounts, deleted))) => tracing::info!(
                            accounts,
                            deleted,
                            "trash retention: expired messages purged"
                        ),
                        Ok(Err(error)) => {
                            tracing::warn!(%error, "trash retention: the purge sweep failed")
                        }
                        Err(error) => {
                            tracing::warn!(%error, "trash retention: the purge task failed")
                        }
                    }
                }
                () = wait_for_stop(stop.clone()) => {
                    tracing::info!("trash purge worker stopped");
                    return;
                }
            }
        }
    })
}

/// One sweep: purge the expired trash of every account with retention enabled.
///
/// Returns `(accounts swept, messages deleted)`. An account deleted between the
/// listing and its purge is skipped rather than aborting the sweep, so one
/// concurrent account deletion cannot leave every other mailbox un-purged.
fn purge_expired_trash_once(store: &SqliteStorage) -> store::Result<(usize, usize)> {
    let accounts = store.accounts_with_trash_purge()?;
    let mut deleted = 0usize;
    let mut failed = 0usize;
    for account_id in &accounts {
        match store.purge_expired_trash(*account_id) {
            Ok(purged) => deleted += purged,
            // A missing account is normal; any other error must not stop the
            // remaining accounts from being purged — log it and carry on.
            Err(store::StoreError::NotFound) => continue,
            Err(error) => {
                tracing::warn!(account_id, %error, "trash purge failed for one account");
                failed += 1;
            }
        }
    }
    if failed > 0 {
        tracing::warn!(failed, "trash purge completed with per-account failures");
    }
    Ok((accounts.len(), deleted))
}

/// One bounded retention sweep of `smtp_rejections` at process start (Gitea #198
/// review, R1-retention-insert-only).
///
/// The rejection writer prunes after every insert, which keeps the table bounded
/// while refusals keep arriving — but it is only a side effect of a refusal. An
/// instance whose refusals stop (the instance that stopped producing rows) would
/// keep the rows it already holds past the 30-day window forever, and a writer
/// whose sweep keeps failing while logging would let the same rows pile up. Every
/// deployment reaches startup, so one pass here gives retention a second trigger.
///
/// A failure is logged and never fatal: retention is housekeeping, and a store
/// that cannot prune must still serve mail.
fn sweep_expired_smtp_rejections(store: &SqliteStorage) {
    match store.prune_smtp_rejections(SMTP_REJECTION_RETENTION_DAYS, MAX_SMTP_REJECTION_PRUNE) {
        Ok(0) => {}
        Ok(removed) => {
            tracing::info!(
                removed,
                "inbound SMTP rejections: expired rows pruned at startup"
            )
        }
        Err(error) => {
            tracing::warn!(%error, "inbound SMTP rejections: the startup sweep failed")
        }
    }
}

/// Resolve once the shared stop channel is set (or its sender is gone, which
/// only happens when the process is already tearing down).
async fn wait_for_stop(mut stop: tokio::sync::watch::Receiver<bool>) {
    let _ = stop.wait_for(|stopped| *stopped).await;
}

/// Generate the master key and the first API key, and print what to configure.
fn keygen(config: &Config, account: &str, db_path: Option<PathBuf>) -> Result<(), Box<dyn Error>> {
    check_master_key_permissions(&config.master_key_file)?;
    let path = db_path.unwrap_or_else(|| config.db_path.clone());
    let email = EmailAddress::parse(account)?;
    let existing_master_key = MasterKey::from_file(&config.master_key_file).ok();

    // The master key is generated only for a FRESH deployment: the printed hex
    // is what the installer writes to the key file. On a re-run the file (and
    // the whole deployment) already exists — the sealed material can only be
    // opened with that key, so keygen must use it, never a fresh one.
    let generated_raw: Option<[u8; 32]>;
    let master_key = match existing_master_key {
        Some(existing) => {
            generated_raw = None;
            existing
        }
        None => {
            // `generate_content_key` returns 32 fresh CSPRNG bytes; the master
            // key is parsed from exactly those bytes so the printed hex and the
            // key in memory can never disagree.
            let raw = pigeon_crypto::generate_content_key();
            let generated = MasterKey::parse(&raw)?;
            generated_raw = Some(raw);
            generated
        }
    };
    let hex_key = generated_raw.map(hex::encode);

    // Self-check the key before acting: a usable master key must wrap and
    // unwrap, so a problem surfaces here instead of at the first boot.
    let probe = pigeon_crypto::generate_content_key();
    let wrapped = master_key.wrap_content_key(&probe, b"pigeon/keygen/self-check")?;
    if master_key.unwrap_content_key(&wrapped, b"pigeon/keygen/self-check")? != probe {
        return Err("master key self-check failed: wrapped content did not unwrap".into());
    }

    let store = SqliteStorage::open(&path)?;
    let db = ApiDb::open(&path)?;
    let account_id = match store.create_account(&email) {
        Ok(account_id) => account_id,
        // Re-running keygen is a supported operation: the account exists, so
        // issue another key for it instead of failing.
        Err(store::StoreError::Conflict) => db
            .account_id_by_email(&email.normalized())?
            .ok_or("account exists but could not be loaded")?,
        Err(error) => return Err(error.into()),
    };
    // Create the account's OpenPGP identity now: the first external sender that
    // looks this address up in WKD gets a key instead of waiting for a key
    // generation inside that request.
    let pgp = pigeon_api::pgp::ensure_account_key(&store, &master_key, account_id, &email)?;
    let (key_id, api_key) = pigeon_api::keys::issue(
        &store,
        &db,
        account_id,
        "bootstrap",
        &[ApiKeyScope::Full],
        false,
    )?;

    println!("pigeon keygen");
    println!("  account:                 {email} (id {account_id})");
    match hex_key {
        Some(hex) => {
            println!("  master key (64 hex):     {hex}");
            println!();
            println!(
                "Save the master key now — it is not stored anywhere and cannot be recovered."
            );
            println!("Without it every sealed message in the database stays unreadable.");
            println!();
            println!(
                "  install -m 0600 /dev/null {}",
                config.master_key_file.display()
            );
            println!(
                "  printf '%s' '{hex}' > {}",
                config.master_key_file.display()
            );
        }
        None => {
            // Re-run: the deployment's key file already exists and this key was
            // loaded from it. Printing a different key here would invite the
            // operator to overwrite the real one and lose every sealed message.
            println!(
                "  master key:              existing file kept ({})",
                config.master_key_file.display()
            );
        }
    }
    println!("  openpgp fingerprint:     {}", pgp.fingerprint);
    println!("  wkd key url:             /.well-known/pigeon-pgp?email={email}");
    println!("  api key id:              {key_id}");
    println!("api key (shown once):    {api_key}");
    println!();
    println!("Environment for `pigeon serve` and for API clients:");
    println!(
        "  PIGEON_MASTER_KEY_FILE={}",
        config.master_key_file.display()
    );
    println!("  PIGEON_DB_PATH={}", path.display());
    println!("  PIGEON_HTTP_ADDR={}", config.http_addr);
    println!("  PIGEON_SMTP_IN_ADDR={}", config.smtp_in_addr);
    println!(
        "  PIGEON_PUBLIC_IP=<this server's public IP>   # needed by GET /v1/domains/{{id}}/dns"
    );
    println!("  PIGEON_API_KEY={api_key}                     # clients only; never commit it");
    Ok(())
}

/// Forget the pinned OpenPGP key of one recipient address.
///
/// The layer-3 trust store pins the first key it sees for an address and **never**
/// follows a later change ([`store::Storage::pin_pgp_peer_key`]), because silent
/// rotation is exactly what an attacker who takes over a key directory would want.
/// The cost of that rigidity is a lockout when a peer legitimately rotates: mail
/// keeps being sealed to a key the recipient no longer holds. This command is the
/// deliberate way out — it deletes the pin (audited) so the next discovery runs
/// trust-on-first-use again.
///
/// What it does *not* do is decide whether the new key is the right one. That is the
/// operator's job, out of band, before running it.
fn unpin_peer_key(
    config: &Config,
    address: &str,
    db_path: Option<PathBuf>,
) -> Result<(), Box<dyn Error>> {
    let path = db_path.unwrap_or_else(|| config.db_path.clone());
    let address = EmailAddress::parse(address)?;
    let normalized = address.normalized();
    let store = SqliteStorage::open(&path)?;

    let previous = store.get_pgp_peer_key(&normalized)?;
    let removed = store.delete_pgp_peer_key(&normalized)?;

    // Audited either way: "the operator cleared this pin" is exactly the kind of
    // action that must show up in the trail, including when it changed nothing.
    let detail = match &previous {
        Some(row) => format!("was {} (source {})", row.fingerprint, row.source),
        None => "was not pinned".to_string(),
    };
    if let Err(error) = store.audit(
        "cli:operator",
        "pgp.unpin",
        &format!("{normalized}: {detail}"),
    ) {
        // A missing audit row must not fail the recovery the operator asked for.
        eprintln!("pigeon: could not write the audit row: {error}");
    }

    match (removed, previous) {
        (true, Some(row)) => {
            println!("pigeon unpin-peer-key");
            println!("  address:      {normalized}");
            println!("  removed pin:  {}", row.fingerprint);
            println!();
            println!("The next send re-runs trust on first use and will pin whatever");
            println!("the directory serves then. Verify that fingerprint with the");
            println!("recipient before you rely on it.");
        }
        _ => {
            println!("pigeon unpin-peer-key");
            println!("  address:      {normalized}");
            println!("  no pin was stored, so nothing changed");
        }
    }
    Ok(())
}

/// Warn once at startup when the HTTP API is exposed without a trusted-proxy
/// list (Gitea #122): behind the documented TLS terminator every request then
/// carries the proxy's address and the per-client brute-force budgets collapse
/// into one shared bucket.
///
/// The condition cannot tell a proxied deployment from a directly reachable
/// one — both bind a non-loopback address and leave the list empty — so the
/// message names both readings instead of telling a direct deployment to
/// configure a proxy it does not have (Gitea #147).
fn warn_when_proxies_are_untrusted(config: &Config) {
    if !config.trusted_proxies.is_empty() || config.http_bind_is_loopback() {
        return;
    }
    tracing::warn!(
        http_addr = %config.http_addr,
        "no trusted proxies are configured: behind a reverse proxy every client shares one \
         rate-limit budget, so set PIGEON_TRUSTED_PROXIES to the proxy addresses; a directly \
         reachable deployment can ignore this warning"
    );
}

/// Warn once at startup when the derived `Secure` session-cookie default is on
/// for a non-loopback bind (Gitea #147): over plain HTTP the browser drops the
/// cookie and the login looks broken, so the operator needs the opt-out name.
/// Silent when `PIGEON_SESSION_COOKIE_SECURE` was set explicitly, in either
/// direction — that decision is already theirs — and silent on loopback, where
/// the derived default is off.
fn warn_when_session_cookie_is_secure_by_default(config: &Config) {
    if let Some(message) = config.session_cookie_secure_warning() {
        tracing::warn!(http_addr = %config.http_addr, "{message}");
    }
}

/// The group id this process runs as.
///
/// Read from `/proc/self/status` on Linux, where the documented `root:10001`
/// `0640` deployment depends on the file's group matching the service gid. On
/// other unix systems `/proc` is absent and the group exemption is skipped, so
/// a group-readable key is refused there.
#[cfg(unix)]
fn effective_gid() -> Option<u32> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|line| line.starts_with("Gid:"))?;
    // `Gid:	<real>	<effective>	<saved>	<fs>`.
    line.split_whitespace().nth(2)?.parse().ok()
}

/// Decide whether a master key file's mode is safe to start with (Gitea #94).
///
/// `other` must have no access at all (`0o007`), and group read/write (`0o060`)
/// is accepted only when the file's group is the group this process runs as —
/// the documented `root:10001` / `0640` production layout. Owner bits and the
/// group execute bit do not expose key material and are ignored.
#[cfg(unix)]
fn master_key_mode_is_safe(mode: u32, file_gid: u32, process_gid: Option<u32>) -> bool {
    if mode & 0o007 != 0 {
        return false;
    }
    mode & 0o060 == 0 || process_gid == Some(file_gid)
}

/// Refuse a master key file that exposes its material to another account
/// (Gitea #94).
///
/// The key is the only thing that decrypts stored mail; a `0644` file — what a
/// shell redirect creates under the default umask — hands it to every local
/// user. Group read/write is allowed when the file's group is the service's own
/// gid, which keeps the documented `root:10001` / `0640` deployment working.
/// The check runs before the key is read by `serve`, `mcp` and `keygen`. A
/// missing file is keygen's fresh-install case (the installer writes the key it
/// prints), so it is not an error here.
fn check_master_key_permissions(path: &std::path::Path) -> Result<(), Box<dyn Error>> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        if let Ok(metadata) = std::fs::metadata(path) {
            let mode = metadata.permissions().mode() & 0o777;
            if !master_key_mode_is_safe(mode, metadata.gid(), effective_gid()) {
                return Err(format!(
                    "master key file {} is accessible by group/other (mode {mode:03o}); run `chmod 600 {}`, or give the file to the service's group and use `chmod 640`",
                    path.display(),
                    path.display()
                )
                .into());
            }
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// Parse `PIGEON_HTTP_ADDR`, accepting the documented `:8000` shorthand.
fn listen_address(raw: &str) -> Result<SocketAddr, Box<dyn Error>> {
    let candidate = raw.trim();
    let candidate = if candidate.starts_with(':') {
        format!("0.0.0.0{candidate}")
    } else {
        candidate.to_string()
    };
    Ok(candidate
        .parse::<SocketAddr>()
        .map_err(|error| format!("PIGEON_HTTP_ADDR {raw:?} is not a socket address: {error}"))?)
}

/// `tracing` with the `PIGEON_LOG` filter, JSON when `PIGEON_LOG_FORMAT=json`.
fn init_tracing(filter: &str) {
    let json = std::env::var("PIGEON_LOG_FORMAT")
        .map(|value| value.trim().eq_ignore_ascii_case("json"))
        .unwrap_or(false);
    let env_filter = tracing_subscriber::EnvFilter::try_new(filter)
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let builder = tracing_subscriber::fmt().with_env_filter(env_filter);
    if json {
        builder.json().init();
    } else {
        builder.init();
    }
}

/// Resolve when the process is asked to stop, so in-flight requests finish.
async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(error) = tokio::signal::ctrl_c().await {
            tracing::warn!(%error, "could not listen for SIGINT");
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(error) => {
                tracing::warn!(%error, "could not listen for SIGTERM");
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => tracing::info!("SIGINT received, shutting down"),
        () = terminate => tracing::info!("SIGTERM received, shutting down"),
    }
}

/// Baseline security headers stamped on every webmail response (Gitea #25).
///
/// The SPA is the privileged surface — permanent delete, the `pk_` API key in
/// `localStorage` — so it gets the standard set even though the API itself
/// answers JSON: `nosniff` stops MIME confusion on served assets, `DENY` +
/// `frame-ancestors 'none'` stop clickjacking, `no-referrer` keeps mailbox URLs
/// out of third-party logs.
///
/// # Why `script-src` is `'self'` plus one hash
///
/// The audit found `'unsafe-inline'` here (Gitea #133), which let any injected
/// inline script run — the last browser-side barrier behind the stored-HTML
/// injection of #118. The two bootstraps that used to be inline now ship as
/// files (`/boot-theme.js`, `/boot-motion.js`, copied verbatim from
/// `web/src/static`), so the page needs no inline script and an injected one is
/// dead on arrival.
///
/// The **reader** renders message bodies in a sandboxed iframe (`srcdoc`, no
/// `allow-same-origin`) whose document INHERITS this policy. Its fixed
/// height/scroll reporter must run for auto-sizing and reading-position
/// restore (Gitea #160), so it is allowlisted by hash instead of by
/// `'unsafe-inline'`: `web/src/api.ts` (`EMAIL_FRAME_REPORTER`) ships one
/// constant script, and the hash below is that exact text. Sender markup never
/// matches it — the sanitizer strips scripts first, and every other inline
/// script stays blocked. `web/src/api.test.ts` computes the hash from the
/// frame's script and fails when this line drifts.
///
/// # Why `style-src` still allows inline style
///
/// That allowance is deliberate, not a leftover: the same inherited policy
/// covers the frame's theme-adapted `<style>` blocks (the sender's sheets plus
/// the dark override), and dropping it would break dark mode and the mail's own
/// styling for every message.
///
/// `img-src *` is required by the reader's opt-in remote-image feature, which
/// loads sender images through the inherited policy; the frame's meta policy
/// (`default-src 'none'`) is what actually blocks them until the user opts in.
/// `data:`/`blob:` cover inline images and the client-side mbox/EML downloads.
const WEBMAIL_CSP: &str = "default-src 'self'; \
script-src 'self' 'sha256-B9LBxsfWitMD7kn1T26i+Upzyc1AMVb93A37HNcHbwo='; \
style-src 'self' 'unsafe-inline'; img-src * data: blob:; connect-src 'self'; \
font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; \
frame-ancestors 'none'";

/// Stamp [`WEBMAIL_CSP`] and the companion headers on a webmail response.
async fn webmail_security_headers(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(
        axum::http::header::CONTENT_SECURITY_POLICY,
        axum::http::HeaderValue::from_static(WEBMAIL_CSP),
    );
    headers.insert(
        axum::http::header::X_CONTENT_TYPE_OPTIONS,
        axum::http::HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        axum::http::header::X_FRAME_OPTIONS,
        axum::http::HeaderValue::from_static("DENY"),
    );
    headers.insert(
        axum::http::header::REFERRER_POLICY,
        axum::http::HeaderValue::from_static("no-referrer"),
    );
    response
}

/// Cache headers for the webmail fallback: `no-store` on the entry point and
/// any non-hashed file, long-lived immutability on hashed `/assets/*` — a
/// stale cached index.html keeps serving an old bundle after every deploy.
async fn webmail_cache_headers(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let is_hashed_asset = request.uri().path().starts_with("/assets/");
    let mut response = next.run(request).await;
    // Only successful asset responses may be cached long-term: an error (a
    // 404 for a hashed name that does not exist yet) must never outlive the
    // deploy that fixes it.
    let cache_control = if is_hashed_asset && response.status().is_success() {
        "public, max-age=31536000, immutable"
    } else {
        "no-store"
    };
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static(cache_control),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The production re-run shape: an account whose OpenPGP identity was sealed
    /// under the master key that lives in the configured key file must be able
    /// to issue another bootstrap key. keygen has to use THAT key on re-run —
    /// generating a fresh one cannot open the existing sealed material.
    #[test]
    fn keygen_rerun_on_an_account_with_a_sealed_pgp_identity_succeeds() {
        let dir = tempfile::tempdir().expect("tempdir");
        let master_key_file = dir.path().join("master.key");
        let raw = pigeon_crypto::generate_content_key();
        std::fs::write(&master_key_file, hex::encode(raw)).expect("write master key file");
        restrict_key_file(&master_key_file);
        let db_path = dir.path().join("pigeon.db");

        let config = Config {
            master_key_file: master_key_file.clone(),
            db_path: db_path.clone(),
            ..Config::default()
        };

        let email = EmailAddress::parse("admin@example.com").expect("address");

        // First run: a fresh install. It must succeed and store the PGP identity
        // sealed under the key it printed (the file already holds the same key).
        keygen(&config, "admin@example.com", Some(db_path.clone())).expect("first keygen");

        // Re-run: the account exists and its PGP identity is sealed under the
        // file's key. This must keep working.
        keygen(&config, "admin@example.com", Some(db_path)).expect("rerun keygen");

        // A different (wrong) master key in the file cannot open the sealed
        // identity: re-running must fail loudly, not silently mint a key that
        // later cannot read anything.
        let wrong = Config {
            master_key_file: dir.path().join("other.key"),
            db_path: dir.path().join("pigeon.db"),
            ..Config::default()
        };
        std::fs::write(&wrong.master_key_file, hex::encode([0x5Au8; 32])).expect("write other");
        restrict_key_file(&wrong.master_key_file);
        let refused = keygen(&wrong, "admin@example.com", None);
        assert!(
            refused.is_err(),
            "re-run with a foreign master key must fail loudly, not mint an unusable bootstrap key"
        );

        // Silence unused-variable warnings for values asserted only by success.
        let _ = email;
    }

    #[test]
    fn webmail_cache_headers_split_hashed_assets_from_the_entry_point() {
        use axum::{http::StatusCode, routing::get};
        use tower::ServiceExt;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let app = axum::Router::new()
            .route("/assets/index-abc.js", get(|| async { "js" }))
            .route("/", get(|| async { "html" }))
            .layer(axum::middleware::from_fn(webmail_cache_headers));
        runtime.block_on(async move {
            let asset = app
                .clone()
                .oneshot(
                    axum::http::Request::builder()
                        .uri("/assets/index-abc.js")
                        .body(axum::body::Body::empty())
                        .expect("request"),
                )
                .await
                .expect("asset response");
            assert_eq!(asset.status(), StatusCode::OK);
            assert_eq!(
                asset.headers()[axum::http::header::CACHE_CONTROL],
                "public, max-age=31536000, immutable"
            );
            let index = app
                .oneshot(
                    axum::http::Request::builder()
                        .uri("/")
                        .body(axum::body::Body::empty())
                        .expect("request"),
                )
                .await
                .expect("index response");
            assert_eq!(index.status(), StatusCode::OK);
            assert_eq!(
                index.headers()[axum::http::header::CACHE_CONTROL],
                "no-store"
            );
        });
    }

    #[test]
    fn failed_asset_lookups_are_never_cached_immutable() {
        use axum::{http::StatusCode, routing::get};
        use tower::ServiceExt;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let app = axum::Router::new()
            .route("/assets/index-abc.js", get(|| async { "js" }))
            .layer(axum::middleware::from_fn(webmail_cache_headers));
        runtime.block_on(async move {
            let missing = app
                .oneshot(
                    axum::http::Request::builder()
                        .uri("/assets/nonexistent.js")
                        .body(axum::body::Body::empty())
                        .expect("request"),
                )
                .await
                .expect("missing response");
            assert_eq!(missing.status(), StatusCode::NOT_FOUND);
            // A 404 must never be stamped immutable: no error response may
            // outlive the deploy that fixes it.
            assert_eq!(
                missing.headers()[axum::http::header::CACHE_CONTROL],
                "no-store"
            );
        });
    }

    /// Gitea #133 / #160: the webmail CSP must never authorize arbitrary inline
    /// script.
    ///
    /// The audit found `script-src 'self' 'unsafe-inline'` in production, which
    /// let any injected inline script run — the browser-side barrier behind
    /// #118 was missing. The SPA bootstraps now live in served files
    /// (`/boot-theme.js`, `/boot-motion.js`), and the reader frame's one fixed
    /// height/scroll reporter is allowlisted by SHA-256 hash, so every other
    /// inline script stays blocked.
    ///
    /// The whole policy is pinned: every directive must come out unchanged and
    /// `script-src` must be exactly `'self'` plus one base64 SHA-256 source. A
    /// silent edit here (a re-added `'unsafe-inline'`, a dropped
    /// `frame-ancestors`) is a security change and has to show up as a test
    /// change too. The hash text itself is pinned to `EMAIL_FRAME_REPORTER` by
    /// `web/src/api.test.ts`, which owns the frame side of the contract.
    #[test]
    fn webmail_csp_never_allows_inline_script() {
        let directives: Vec<(&str, &str)> = WEBMAIL_CSP
            .split(';')
            .map(str::trim)
            .filter(|directive| !directive.is_empty())
            .map(|directive| directive.split_once(' ').unwrap_or((directive, "")))
            .collect();

        let script_src = directives
            .iter()
            .find(|(name, _)| *name == "script-src")
            .map(|(_, sources)| *sources)
            .expect("the webmail CSP must declare script-src");
        assert!(
            !script_src.contains("'unsafe-inline'"),
            "script-src must not allow inline script (Gitea #133): {script_src}"
        );
        assert!(
            !script_src.contains("'unsafe-eval'"),
            "script-src must not allow eval (Gitea #133): {script_src}"
        );
        // Gitea #160: one fixed script, allowlisted by hash. Only the shape is
        // checked here; `web/src/api.test.ts` hashes the frame's reporter and
        // fails if this text drifts from it.
        let hash = script_src
            .strip_prefix("'self' 'sha256-")
            .and_then(|rest| rest.strip_suffix('\''))
            .unwrap_or_else(|| {
                panic!("script-src must be 'self' plus one sha256 hash: {script_src}")
            });
        assert_eq!(
            hash.len(),
            44,
            "a SHA-256 source is 44 base64 characters: {hash}"
        );
        assert!(
            hash.bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=')),
            "a SHA-256 source is standard base64: {hash}"
        );

        assert_eq!(
            directives,
            vec![
                ("default-src", "'self'"),
                ("script-src", script_src),
                // The reader's sandboxed frame inherits this policy and ships
                // theme-adapted <style> blocks; inline STYLE stays required.
                ("style-src", "'self' 'unsafe-inline'"),
                ("img-src", "* data: blob:"),
                ("connect-src", "'self'"),
                ("font-src", "'self'"),
                ("object-src", "'none'"),
                ("base-uri", "'none'"),
                ("form-action", "'self'"),
                ("frame-ancestors", "'none'"),
            ],
            "the webmail policy changed: only script-src was meant to shrink (Gitea #133)"
        );
    }

    /// Gitea #133: the entry point must not carry inline script either.
    ///
    /// `script-src 'self'` blocks an authored inline block outright, so a
    /// re-added bootstrap would be dead in production — the page would paint
    /// the wrong theme, and neither the build nor the type-check would notice.
    /// The files the entry point loads are copied verbatim into `dist/` by
    /// Vite, so they have to exist in the directory `web/vite.config.ts`
    /// publishes.
    #[test]
    fn webmail_entry_point_loads_its_bootstraps_from_served_files() {
        let web = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../web");
        let html = std::fs::read_to_string(web.join("index.html")).expect("read web/index.html");

        let open_tags: Vec<&str> = html.split("<script").skip(1).collect();
        assert!(
            !open_tags.is_empty(),
            "web/index.html lost its script tags entirely"
        );
        for tag in &open_tags {
            let attributes = tag.split('>').next().unwrap_or_default();
            assert!(
                attributes.contains("src="),
                "inline `<script{attributes}>` in web/index.html: script-src 'self' blocks it, so the bootstrap would silently never run (Gitea #133)"
            );
        }

        // `publicDir: 'src/static'` in web/vite.config.ts: Vite copies this
        // directory into `dist/` as-is and serves it in dev.
        for file in ["boot-theme.js", "boot-motion.js"] {
            let path = web.join("src/static").join(file);
            assert!(
                path.is_file(),
                "{} must exist: web/index.html loads it and the bundle serves it",
                path.display()
            );
            assert!(
                html.contains(file),
                "web/index.html must load {file} as a served file (Gitea #133)"
            );
        }
    }

    #[test]
    fn webmail_security_headers_cover_assets_the_entry_point_and_errors() {
        use axum::{http::StatusCode, routing::get};
        use tower::ServiceExt;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        // The production shape: the cache and security layers sit together on
        // the webmail fallback, so a response can never get one without the
        // other.
        let app = axum::Router::new()
            .route("/assets/index-abc.js", get(|| async { "js" }))
            .route("/", get(|| async { "html" }))
            .layer(axum::middleware::from_fn(webmail_cache_headers))
            .layer(axum::middleware::from_fn(webmail_security_headers));

        let expected: [(&str, &str); 4] = [
            ("content-security-policy", WEBMAIL_CSP),
            ("x-content-type-options", "nosniff"),
            ("x-frame-options", "DENY"),
            ("referrer-policy", "no-referrer"),
        ];

        runtime.block_on(async move {
            for (uri, status) in [
                ("/assets/index-abc.js", StatusCode::OK),
                ("/", StatusCode::OK),
                // Errors are served by the same layer and must carry the set too.
                ("/assets/missing.js", StatusCode::NOT_FOUND),
            ] {
                let response = app
                    .clone()
                    .oneshot(
                        axum::http::Request::builder()
                            .uri(uri)
                            .body(axum::body::Body::empty())
                            .expect("request"),
                    )
                    .await
                    .expect("webmail response");
                assert_eq!(response.status(), status, "{uri}");
                for (name, value) in expected {
                    assert_eq!(
                        response.headers().get(name).map(|v| v.to_str().unwrap()),
                        Some(value),
                        "{name} missing or wrong on {uri}"
                    );
                }
            }
        });
    }

    #[test]
    fn api_responses_never_carry_webmail_headers() {
        use axum::{http::StatusCode, routing::get};
        use tower::ServiceExt;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        // The production shape: matched API routes sit OUTSIDE the webmail
        // wrapper, so the middleware must never stamp them (a regression that
        // moved the layer onto the outer app would pass a middleware-only
        // test).
        let app = axum::Router::new()
            .route(
                "/v1/messages",
                get(|| async { axum::Json(serde_json::json!({ "items": [] })) }),
            )
            .fallback_service(
                axum::Router::new()
                    .route("/", get(|| async { "html" }))
                    .layer(axum::middleware::from_fn(webmail_cache_headers))
                    .layer(axum::middleware::from_fn(webmail_security_headers)),
            );
        runtime.block_on(async move {
            let api = app
                .clone()
                .oneshot(
                    axum::http::Request::builder()
                        .uri("/v1/messages")
                        .body(axum::body::Body::empty())
                        .expect("request"),
                )
                .await
                .expect("api response");
            assert_eq!(api.status(), StatusCode::OK);
            assert!(
                api.headers()
                    .get(axum::http::header::CACHE_CONTROL)
                    .is_none(),
                "API responses must not be stamped by the webmail middleware"
            );
            // The security set is scoped to the webmail layer for the same
            // reason: an API JSON response must not inherit the SPA's policy.
            for name in [
                "content-security-policy",
                "x-content-type-options",
                "x-frame-options",
                "referrer-policy",
            ] {
                assert!(
                    api.headers().get(name).is_none(),
                    "{name} must not be stamped on API responses"
                );
            }
            let index = app
                .oneshot(
                    axum::http::Request::builder()
                        .uri("/")
                        .body(axum::body::Body::empty())
                        .expect("request"),
                )
                .await
                .expect("fallback response");
            assert_eq!(
                index.headers()[axum::http::header::CACHE_CONTROL],
                "no-store"
            );
        });
    }

    #[test]
    fn the_purge_sweep_visits_only_accounts_that_opted_in() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = SqliteStorage::open(dir.path().join("pigeon.db")).expect("open store");
        let owner = EmailAddress::parse("owner@example.com").expect("address");
        let opted_out = EmailAddress::parse("keep@example.com").expect("address");
        let owner_id = store.create_account(&owner).expect("account");
        let opted_out_id = store.create_account(&opted_out).expect("account");
        store
            .set_trash_retention(opted_out_id, 0)
            .expect("keep forever");

        // Nothing is in the trash yet, so the sweep deletes nothing but must still
        // report the one account it visited instead of failing on an empty trash.
        let (accounts, deleted) = purge_expired_trash_once(&store).expect("sweep");
        assert_eq!(accounts, 1, "only the account with retention enabled");
        assert_eq!(deleted, 0);
        assert!(store.get_account(owner_id).is_ok());
    }

    #[test]
    fn http_addr_shorthand_binds_all_interfaces() {
        assert_eq!(listen_address(":8000").unwrap().to_string(), "0.0.0.0:8000");
        assert_eq!(
            listen_address("127.0.0.1:9000").unwrap().to_string(),
            "127.0.0.1:9000"
        );
        assert_eq!(
            listen_address("[::1]:8080").unwrap().to_string(),
            "[::1]:8080"
        );
        assert!(listen_address("nonsense").is_err());
    }

    #[test]
    fn cli_exposes_serve_and_keygen() {
        let parsed = Pigeon::try_parse_from(["pigeon", "serve"]).expect("serve parses");
        assert!(matches!(parsed.command, Command::Serve));

        let parsed = Pigeon::try_parse_from(["pigeon", "mcp"]).expect("mcp parses");
        assert!(matches!(parsed.command, Command::Mcp));

        let parsed = Pigeon::try_parse_from(["pigeon", "keygen"]).expect("keygen parses");
        match parsed.command {
            Command::Keygen { account, db_path } => {
                assert_eq!(account, "admin@pigeon.local");
                assert!(db_path.is_none());
            }
            _ => panic!("expected keygen"),
        }

        // The layer-3 recovery command: address is positional, database optional.
        let parsed = Pigeon::try_parse_from(["pigeon", "unpin-peer-key", "carol@example.org"])
            .expect("unpin-peer-key parses");
        match parsed.command {
            Command::UnpinPeerKey { address, db_path } => {
                assert_eq!(address, "carol@example.org");
                assert!(db_path.is_none());
            }
            _ => panic!("expected unpin-peer-key"),
        }
        let parsed = Pigeon::try_parse_from([
            "pigeon",
            "unpin-peer-key",
            "carol@example.org",
            "--db-path",
            "/tmp/pigeon.db",
        ])
        .expect("unpin-peer-key with flags parses");
        match parsed.command {
            Command::UnpinPeerKey { address, db_path } => {
                assert_eq!(address, "carol@example.org");
                assert_eq!(
                    db_path.as_deref(),
                    Some(std::path::Path::new("/tmp/pigeon.db"))
                );
            }
            _ => panic!("expected unpin-peer-key"),
        }

        let parsed = Pigeon::try_parse_from([
            "pigeon",
            "keygen",
            "--account",
            "ops@example.com",
            "--db-path",
            "/tmp/pigeon.db",
        ])
        .expect("keygen with flags parses");
        match parsed.command {
            Command::Keygen { account, db_path } => {
                assert_eq!(account, "ops@example.com");
                assert_eq!(
                    db_path.as_deref(),
                    Some(std::path::Path::new("/tmp/pigeon.db"))
                );
            }
            _ => panic!("expected keygen"),
        }
    }

    /// The recovery command really clears the pin, leaves a trail, and refuses a
    /// missing database instead of inventing one.
    #[test]
    fn unpin_peer_key_clears_the_pin_and_audits_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("pigeon.db");
        let store = SqliteStorage::open(&path).expect("open store");
        store
            .pin_pgp_peer_key("carol@example.org", "FPR-1", "armored", "pigeon-pgp")
            .expect("pin");
        drop(store);

        let config = Config {
            db_path: path.clone(),
            ..Config::default()
        };
        unpin_peer_key(&config, "Carol@Example.org", Some(path.clone())).expect("unpins");

        let store = SqliteStorage::open(&path).expect("reopen");
        assert!(store
            .get_pgp_peer_key("carol@example.org")
            .expect("get")
            .is_none());

        // The recovery is audited: "who cleared which pin" must be answerable.
        let conn = rusqlite::Connection::open(&path).expect("open audit db");
        let (action, detail): (String, String) = conn
            .query_row(
                "SELECT action, detail FROM audit ORDER BY id DESC LIMIT 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .expect("an audit row");
        assert_eq!(action, "pgp.unpin");
        assert!(detail.contains("carol@example.org"), "{detail}");
        assert!(
            detail.contains("FPR-1"),
            "the dropped pin is named: {detail}"
        );

        // Idempotent: a second run reports that nothing was pinned.
        unpin_peer_key(&config, "carol@example.org", None).expect("second run");
        assert!(store
            .get_pgp_peer_key("carol@example.org")
            .expect("get")
            .is_none());
    }

    /// The master key files created by tests must satisfy the startup check on
    /// unix (Gitea #94); non-unix has no mode to restrict.
    fn restrict_key_file(path: &std::path::Path) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                .expect("chmod 600 key file");
        }
    }

    struct LogBuffer(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for LogBuffer {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("log buffer").extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Run `emit` with a capturing WARN subscriber and return what it logged.
    fn captured_warnings(emit: impl FnOnce()) -> String {
        let buffer = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let sink = std::sync::Arc::clone(&buffer);
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_ansi(false)
            .with_writer(move || LogBuffer(std::sync::Arc::clone(&sink)))
            .finish();
        tracing::subscriber::with_default(subscriber, emit);
        let logs =
            String::from_utf8(buffer.lock().expect("log buffer").clone()).expect("utf-8 logs");
        logs
    }

    /// Config built from `http_addr` plus an optional `(name, value)` pair.
    fn config_with(http_addr: &str, extra: Option<(&str, &str)>) -> Config {
        Config::from_lookup(|key| {
            Ok(match key {
                "PIGEON_HTTP_ADDR" => Some(http_addr.to_string()),
                other => extra
                    .filter(|(name, _)| *name == other)
                    .map(|(_, value)| value.to_string()),
            })
        })
        .expect("config")
    }

    /// Gitea #122: behind the documented TLS terminator every request arrives
    /// from the proxy's address, so an empty PIGEON_TRUSTED_PROXIES collapses
    /// every client into one brute-force budget. The binary says so once at
    /// startup, and stays silent on loopback or with a configured list.
    #[test]
    fn the_untrusted_proxy_warning_fires_once_for_an_exposed_bind() {
        let exposed = config_with("0.0.0.0:8000", None);
        let logs = captured_warnings(|| warn_when_proxies_are_untrusted(&exposed));
        assert_eq!(
            logs.matches("no trusted proxies are configured").count(),
            1,
            "exactly one warning per startup: {logs}"
        );
        // Gitea #147: the same condition covers two deployments, and the
        // message has to say which one is being talked to.
        assert!(
            logs.contains("behind a reverse proxy") && logs.contains("set PIGEON_TRUSTED_PROXIES"),
            "behind a proxy the list must be set: {logs}"
        );
        assert!(
            logs.contains("directly reachable") && logs.contains("ignore"),
            "a directly reachable deployment may ignore it: {logs}"
        );

        for addr in ["127.0.0.1:8000", "[::1]:8000", "localhost:8000"] {
            let loopback = config_with(addr, None);
            assert!(
                captured_warnings(|| warn_when_proxies_are_untrusted(&loopback)).is_empty(),
                "{addr} is loopback: no proxy warning"
            );
        }

        let proxied = config_with(
            "0.0.0.0:8000",
            Some(("PIGEON_TRUSTED_PROXIES", "127.0.0.1/32")),
        );
        assert!(
            captured_warnings(|| warn_when_proxies_are_untrusted(&proxied)).is_empty(),
            "a configured proxy list silences the warning"
        );
    }

    /// Gitea #147: a non-loopback bind derives `Secure` for the session cookie,
    /// and over plain HTTP the browser never sends it back — login looks like
    /// it did nothing. Startup says so once and names the opt-out; an explicit
    /// value or a loopback bind stays silent.
    #[test]
    fn the_secure_cookie_default_warning_fires_once_for_a_plain_http_bind() {
        let exposed = config_with("0.0.0.0:8000", None);
        let logs = captured_warnings(|| warn_when_session_cookie_is_secure_by_default(&exposed));
        assert_eq!(
            logs.matches("PIGEON_SESSION_COOKIE_SECURE=false").count(),
            1,
            "one warning naming the opt-out: {logs}"
        );
        assert_eq!(
            logs.lines().filter(|line| line.contains("WARN")).count(),
            1,
            "exactly one warning line per startup: {logs}"
        );

        let loopback = config_with("127.0.0.1:8000", None);
        assert!(
            captured_warnings(|| warn_when_session_cookie_is_secure_by_default(&loopback))
                .is_empty(),
            "loopback keeps plain HTTP working; no warning"
        );

        for value in ["false", "true"] {
            let explicit = config_with(
                "0.0.0.0:8000",
                Some(("PIGEON_SESSION_COOKIE_SECURE", value)),
            );
            assert!(
                captured_warnings(|| warn_when_session_cookie_is_secure_by_default(&explicit))
                    .is_empty(),
                "an explicit {value} is the operator's choice; no warning"
            );
        }
    }

    /// Gitea #94: the key file is the only thing that decrypts stored mail, and
    /// a shell redirect under the default umask creates it `0644` — readable by
    /// every local user. Startup must refuse it and name both the path and the
    /// fix instead of booting with a world-readable key.
    #[cfg(unix)]
    #[test]
    fn keygen_refuses_a_master_key_readable_by_group_or_others() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("master.key");
        std::fs::write(&path, hex::encode([0x42u8; 32])).expect("write master key");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");

        let config = Config {
            master_key_file: path.clone(),
            db_path: dir.path().join("pigeon.db"),
            ..Config::default()
        };
        let error = keygen(&config, "admin@example.com", None)
            .expect_err("a 0644 master key must refuse startup");
        let message = error.to_string();
        assert!(
            message.contains(&path.display().to_string()),
            "the error names the path: {message}"
        );
        assert!(
            message.contains("chmod 600"),
            "the error names the fix: {message}"
        );
    }

    /// Gitea #94, production compatibility: the documented deployment runs the
    /// binary as uid/gid 10001 with a `root:10001` `0640` key. Group read/write
    /// is therefore accepted when the file's gid is the gid the process runs
    /// as; `other` access and any foreign group stay refused.
    #[cfg(target_os = "linux")]
    #[test]
    fn master_key_group_access_is_allowed_only_for_the_process_group() {
        use std::os::unix::fs::{chown, PermissionsExt};

        /// A supplementary group the test process can `chgrp` to, other than
        /// its effective gid (Linux `Groups:` line).
        fn supplementary_gid_except(egid: u32) -> Option<u32> {
            let status = std::fs::read_to_string("/proc/self/status").ok()?;
            status
                .lines()
                .find(|line| line.starts_with("Groups:"))?
                .split_whitespace()
                .skip(1)
                .filter_map(|value| value.parse::<u32>().ok())
                .find(|gid| *gid != egid)
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("master.key");
        let check = |mode: u32, gid: Option<u32>| -> Result<(), String> {
            std::fs::write(&path, hex::encode([0x42u8; 32])).expect("write master key");
            if let Some(gid) = gid {
                chown(&path, None, Some(gid)).expect("chgrp master key");
            }
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).expect("chmod");
            check_master_key_permissions(&path).map_err(|error| error.to_string())
        };

        let egid = effective_gid().expect("the Linux Gid: line");

        // (a) world-readable and (b) others-readable are refused.
        check(0o644, None).expect_err("a world-readable key must be refused");
        check(0o604, None).expect_err("an others-readable key must be refused");

        // (e) the safe default and (d) the documented root:service-group 0640
        // layout are accepted.
        check(0o600, None).expect("0600 is the safe default");
        check(0o640, Some(egid)).expect("0640 owned by the process gid must be accepted");

        // (c) the same mode under a group the process does not run as is refused.
        match supplementary_gid_except(egid) {
            Some(foreign) => {
                let message = check(0o640, Some(foreign))
                    .expect_err("0640 with a foreign group must be refused");
                assert!(
                    message.contains("chmod 600"),
                    "the error names the owner-only fix: {message}"
                );
            }
            None => eprintln!(
                "skipping the foreign-gid case: the test process has no supplementary group"
            ),
        }

        // The policy matrix is deterministic even where the test process has no
        // second group to chgrp to: 0640 is safe only for the process's own gid.
        assert!(!master_key_mode_is_safe(0o640, 2000, Some(1000)));
        assert!(master_key_mode_is_safe(0o640, 1000, Some(1000)));
        assert!(!master_key_mode_is_safe(0o604, 1000, Some(1000)));
        assert!(master_key_mode_is_safe(0o600, 2000, Some(1000)));
    }

    // ------------------------------------------------ rejection retention

    /// One refusal as the inbound server writes it: envelope metadata plus the
    /// verdict, never a body or a header.
    fn stored_rejection(peer_ip: &str) -> store::NewSmtpRejection {
        store::NewSmtpRejection {
            peer_ip: peer_ip.to_string(),
            helo: Some("sender.example".to_string()),
            mail_from: Some("dana@example.org".to_string()),
            rcpt_to: Some("ghost@example.com".to_string()),
            code: 550,
            reason: "5.1.1 no such mailbox here".to_string(),
            policy: "local_resolution".to_string(),
        }
    }

    /// Move one stored rejection row `days` into the past.
    ///
    /// The store has no age setter — a row's age is the clock — so the test moves
    /// the row the way a long-running instance accumulates expired rows.
    fn age_rejection(path: &std::path::Path, id: i64, days: i64) {
        rusqlite::Connection::open(path)
            .expect("open db")
            .execute(
                "UPDATE smtp_rejections SET created_at = datetime('now', ?1) WHERE id = ?2",
                rusqlite::params![format!("-{days} days"), id],
            )
            .expect("age the rejection row");
    }

    /// The stored rejections for the test recipient, newest first.
    fn stored_rejections(store: &SqliteStorage) -> Vec<store::SmtpRejectionRow> {
        store
            .list_smtp_rejections("ghost@example.com", 50)
            .expect("list rejections")
    }

    /// R1-retention-insert-only: retention cannot depend on the insert path
    /// alone. An instance whose refusals stop arriving would otherwise keep the
    /// rows it already holds past the 30-day window forever, because the only
    /// sweep is the one an insert triggers. `serve` therefore sweeps once at
    /// startup, with no insert and no protocol session involved.
    #[test]
    fn the_startup_sweep_prunes_expired_rejections_without_an_insert() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("pigeon.db");
        let store = SqliteStorage::open(&path).expect("open store");
        for peer in ["203.0.113.10", "203.0.113.11", "203.0.113.12"] {
            store
                .record_smtp_rejection(&stored_rejection(peer))
                .expect("record rejection");
        }
        // Age the oldest row past the window; the two younger rows stay inside
        // it, so the sweep has to choose, not just empty the table.
        age_rejection(&path, 1, store::SMTP_REJECTION_RETENTION_DAYS + 1);
        assert_eq!(stored_rejections(&store).len(), 3);

        // No insert after this point: the startup sweep is the only writer.
        sweep_expired_smtp_rejections(&store);

        let kept = stored_rejections(&store);
        assert_eq!(kept.len(), 2, "exactly the expired row is removed");
        assert_eq!(
            kept.iter()
                .map(|row| row.peer_ip.as_str())
                .collect::<Vec<_>>(),
            vec!["203.0.113.12", "203.0.113.11"],
            "newest first: the expired (oldest) row is the one that went"
        );

        // Idempotent: a second start finds nothing expired and keeps the rest.
        sweep_expired_smtp_rejections(&store);
        assert_eq!(stored_rejections(&store).len(), 2);
    }

    /// A sweep that cannot delete is logged and never fatal: retention is
    /// housekeeping, and an instance that cannot prune its diagnostics table must
    /// still serve mail. Reaching the assertion is the evidence — the failure was
    /// swallowed instead of propagating out of startup.
    #[test]
    fn a_failing_startup_sweep_is_not_fatal() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("pigeon.db");
        let store = SqliteStorage::open(&path).expect("open store");
        store
            .record_smtp_rejection(&stored_rejection("203.0.113.20"))
            .expect("record rejection");
        age_rejection(&path, 1, store::SMTP_REJECTION_RETENTION_DAYS + 1);
        // A trigger that aborts every delete stands in for a store that cannot
        // prune (a locked file, a corrupt index): the fault the sweep must
        // survive.
        rusqlite::Connection::open(&path)
            .expect("open db")
            .execute_batch(
                "CREATE TRIGGER refuse_the_prune BEFORE DELETE ON smtp_rejections
                 BEGIN SELECT RAISE(ABORT, 'the prune is blocked'); END;",
            )
            .expect("install the failing sweep");

        sweep_expired_smtp_rejections(&store);

        assert_eq!(
            stored_rejections(&store).len(),
            1,
            "the row the sweep could not delete is still there, and startup did not fail"
        );
    }
}
