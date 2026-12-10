# Architecture

Pigeon Mail is a single static Rust binary that runs an encrypted email
server: an HTTP API, an ESMTP server, a queue-driven outbound delivery
worker and an MCP agent server, sharing one SQLite database. A React
webmail is compiled into the same binary and served when enabled.

## Crate map

```
                     ┌──────────────────────────────────────────────┐
  HTTP :8000 ───────▶│ pigeon-api (axum)                            │
  MCP stdio ────────▶│ pigeon-mcp (JSON-RPC)                        │
                     │        │  │                                  │
  Inbound :25 ──────▶│ pigeon-smtp ───▶ queue ──▶ outbound worker ──▶ MX
                     │        │         │                           │
                     │ store (SQLite WAL, Storage trait seam)         │
                     │        │                                       │
                     │ pigeon-crypto (XChaCha20 at-rest seal, TOTP,   │
                     │            Argon2id API keys)                  │
                     │ pigeon-dkim (DKIM rsa-sha256 signing)          │
                     │ pigeon-core (strict types, 12-factor config)   │
                     └──────────────────────────────────────────────┘
                              pigeon (binary: serve / keygen / mcp /
                                      unpin-peer-key; webmail bundle)
```

| Crate | Responsibility |
|---|---|
| `pigeon-core` | Strict, injection-proof types (addresses, folders, scopes) and 12-factor configuration |
| `pigeon-crypto` | XChaCha20-Poly1305 content sealing with domain-separated AAD, TOTP (RFC 6238), Argon2id API-key hashing, master-key wrapping of per-message content keys |
| `pigeon-dkim` | DKIM signing, `rsa-sha256` with RSA-2048 keys today (Ed25519/RFC 8463 planned); per-domain keys live sealed in the `dkim_keys` table and are unsealed per delivery |
| `store` | SQLite storage with WAL and an atomic id reservation; owns the `messages` schema and the `Storage` trait seam every other crate programs against |
| `pigeon-api` | The HTTP API surface (axum): sends, mailbox reads, exports, keys, aliases, catch-all rules, organizations, sessions/2FA, WKD, and the webhook delivery engine (`webhooks.rs`: signing, retries, SSRF guard); opens its own `api_*` schema in the same database file |
| `pigeon-smtp` | ESMTP server (inbound), opportunistic-STARTTLS outbound client, and the queue worker that claims jobs with a lease, retries with backoff and dead-letters |
| `pigeon-mcp` | The agent server: JSON-RPC over stdio exposing the 35-tool catalog; send/backup tools delegate to the same pipeline the HTTP API uses |
| `pigeon` | The binary: `serve` (API + SMTP + worker + webmail bundle), `keygen`, `mcp`, `unpin-peer-key` |

Two schemas live in one database file: the `messages` schema (every stored
mail, both directions, with sealed bodies) belongs to `store`, and the
`api_*` schema (lifecycle rows with wrapped content keys, drafts, sender
aliases, catch-all rules, webhooks, organizations, sessions, templates) is
managed by `pigeon-api`'s auxiliary connection. Rows are linked by
`message_id`; a crash between the two inserts leaves a row without a
lifecycle record, which readers skip and backups count.

## Request flows

**Send (HTTP or MCP)**: quota check → validation → identity (own address or
an assigned sender alias) → idempotency → render MIME (`pigeon-api/src/mime`)
→ decide payload protection → seal (layer 1 at-rest always; layer 3 OpenPGP
E2E when recipients publish keys) → insert message + lifecycle row → enqueue.

**Deliver**: the worker claims a job (lease, backoff, dead-letter), splits
recipients into **local** (hosted by this deployment — resolved by the shared
`resolve_all_local`: mailbox, then sender alias, then the domain's catch-all
rule) and **remote**. Local recipients are stored directly through the same
sealed-copy path the inbound server uses (`store_local_copies`: one sealed body
per `(account, delivered_for)` group, with an `email.received` event); their
domains are marked terminal on the queue row and a job whose every recipient is
local settles `sent` without opening a connection. Remote recipients are grouped
by MX, connected over opportunistic STARTTLS, the MIME handed over, and
per-domain verdicts recorded so a retry only targets outstanding domains.
Every reply is bounded in line count and total size before it is buffered, and
its text is stripped of control characters and truncated before it becomes the
recorded delivery message (`events`, webhook payloads), so a hostile MX can
neither grow client memory past the attempt budget nor forge terminal output.
Within a domain the verdict is per **recipient**: an address whose `RCPT TO` was
accepted is still delivered when a sibling was refused, and only the addresses
that received a `5xx` at `RCPT TO` are ever suppressed. A `MAIL FROM` rejection
(a receiver blocklist or SPF failure) and a relay's `530`/`535` authentication
demand are deferred with no recipient blamed, so neither can suppress an
address.

**Receive**: a remote MX connects to `:25` → ESMTP dialog (size and rate
limits, no open relay) → every `RCPT TO` is resolved through the shared
`resolve_all_local` (mailbox, sender alias, catch-all rule) **before** `DATA`:
a recipient this deployment does not host is refused with `550 5.1.1` (a store
failure answers `451` so the sender retries, and a catch-all `discard` rule or
an all-paused `route` still answers `250` so the sender cannot enumerate
mailboxes) → `DATA` → parse MIME → evaluate SPF/DKIM/DMARC → seal the body at
rest → store through `store_local_copies` → `email.received` event, which the
same funnel hands to the webhook dispatcher (see below). `MAIL FROM:<>` — the
null reverse-path a bounce/DSN uses (RFC 5321 §4.5.5) — is accepted and
delivered to the hosted `To:` owner like any other message; its SPF result is
`none` (RFC 7208 §2.1) and no `From:` header is synthesized for it. The
SPF/DKIM/DMARC verdicts are also written as an `Authentication-Results:` header
(RFC 8601) on top of the sealed document, next to `Received:`. The HELO/EHLO
reply and the `Received:` trace header echo the **sanitized** argument only, so
a client cannot put control bytes on the wire or into a stored header.

Inbound authentication runs on every message before it is stored. DMARC is
evaluated only when the `From:` field carries exactly one address: a message
with several (a second `From:` header or a comma list) is `dmarc=permerror` and
is never reported as a pass (RFC 7489 §6.6.1). The DMARC record parser matches
tag names case-insensitively, validates `p`/`sp` against
`none`/`quarantine`/`reject`, applies `sp` to subdomains of the domain the
record was published on, and treats an invalid policy as `permerror` with no
policy — so enforcement never acts on a record it could not parse. SPF covers
`ip4`, `ip6`, `a`, `mx`, `include`, `exists` (an A query only, per RFC 7208
§5.7) and `ptr` (domain-checked first, then forward-confirmed, bounded to ten
reverse names); modifiers other than `redirect` are ignored,
and macro expansion is not implemented. DKIM verification rejects a signature
that carries `l=` instead of verifying it over a body prefix.

**Notify (webhooks)**: both funnels — the delivery worker's `record_event` and
`store_local_copies`'s `email.received` — call `WebhookEmitter::emit`, which is
a bounded `try_send` on a 1024-slot channel and nothing else. The dispatcher
task owns everything that can be slow: it maps the store's event kind onto the
documented name (`email.deferred` → `email.delivery_delayed`; `email.delivered`
is reserved and never produced), loads the account's subscriptions and the
message facts in one query, builds the `Event` payload, resolves the URL once,
drops every non-public address (SSRF guard), signs the body with the webhook's
sealed secret and `POST`s it, retrying `408`/`429`/`5xx` and transport failures
on an exponential 1 min → 6 h ladder (ten retries) and dropping any other
`4xx`. Nothing on the mail path reads a delivery outcome, so a broken receiver
cannot delay or fail a message; pending retries live in memory and are lost on
restart (`docs/API.md`).

## Tenancy

Tenancy is **domain ownership**, not a per-hostname login gate. An organization
claims the domains it owns (`org_domains`, one row per domain, unique across
organizations) and proves the claim by publishing one TXT record
(`_pigeon-org.<domain>` → `pigeon-org-verification=<token>`, resolved through
`pigeon-api/src/dns.rs`). The login answer carries the account's organization
(`org_name`) and `GET /v1/account/org` rehydrates it for a restored session, so
the webmail brands itself with the tenant's name. The hostname a browser used
stays **branding-only**: serving several webmail hostnames from one instance does
not change who may log in — that is decided by the mailbox's own credentials and
its organization's claims.

## Security layers

Pigeon applies three independent layers, documented in
[docs/e2ee-model.md](e2ee-model.md):

1. **At-rest sealing** (always): every stored body is XChaCha20-Poly1305
   sealed with a per-message content key wrapped by the master key,
   domain-separated by account and message.
2. **Transport**: inbound SMTP upgrades to TLS via STARTTLS (RFC 3207)
   when `PIGEON_SMTP_TLS_CERT` and `PIGEON_SMTP_TLS_KEY` are configured —
   the capability is advertised in EHLO and the session upgrades on the
   command (issue #118). Without a certificate the server stays plaintext
   and does **not** advertise STARTTLS (the #99 honesty rule: never
   advertise what you cannot present). Outbound, the client upgrades with
   STARTTLS whenever the peer advertises it and verifies the MX certificate
   chain against the Mozilla roots compiled into the binary, plus the
   hostname it dialled. A peer that advertises STARTTLS and then refuses it
   defers the delivery instead of falling back to plaintext;
   `PIGEON_SMTP_OUT_TLS=insecure` is the explicit, warned escape hatch.
3. **End-to-end OpenPGP** (layer 3): when every recipient publishes a key
   (WKD), the body part is sealed so only the keys can open it.

## The webmail

A React SPA under `web/`, built by the `pigeon-webmail` Docker target and
served by the binary. It speaks the same HTTP API, uses session cookies by
default (API keys work as a fallback), and ships 5 locales.
