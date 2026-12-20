/**
 * Thin, typed client for the Pigeon Mail HTTP API.
 *
 * The webmail is served by the Pigeon API itself, so every request is
 * same-origin and authenticated with `Authorization: Bearer pk_…`.
 * The key lives in localStorage and never leaves the device otherwise.
 */

import type { WorkBook } from 'xlsx';

export const API_KEY_STORAGE = 'pigeon_api_key';
export const FROM_STORAGE = 'pigeon_from';

/** Instance branding from `GET /v1/instance` (issue #132). */
export interface InstanceInfo {
  display_name: string | null;
}

/** Fetch the public instance branding (no auth needed). */
export async function fetchInstance(): Promise<InstanceInfo> {
  const response = await fetch('/v1/instance');
  if (!response.ok) return { display_name: null };
  return (await response.json()) as InstanceInfo;
}

/** The organization the account belongs to (`GET /v1/account/org`). */
export interface AccountOrg {
  /** Organization id, or `null` for a personal workspace. */
  org_id: number | null;
  /** Organization name, or `null` for a personal workspace. */
  org_name: string | null;
}

/**
 * The organization of the authenticated account.
 *
 * Used for branding after a reload: the login answer carries `org_name` once, and
 * this is the same pair for a session restored from the cookie. A personal
 * workspace answers nulls, which is an answer — not an error.
 */
export async function fetchAccountOrg(key: string | null): Promise<AccountOrg> {
  return request<AccountOrg>(key, '/v1/account/org');
}

export type Theme = 'light' | 'dark';

export type Scope = 'send' | 'read' | 'decrypt' | 'full';

export type WebhookEvent =
  | 'email.sent'
  | 'email.delivered'
  | 'email.delivery_delayed'
  | 'email.bounced'
  | 'email.failed'
  | 'email.received';

export const WEBHOOK_EVENTS: readonly WebhookEvent[] = [
  'email.sent',
  'email.delivered',
  'email.delivery_delayed',
  'email.bounced',
  'email.failed',
  'email.received',
];

export interface AuthVerdict {
  spf: string;
  dkim: string;
  dmarc: string;
  tls?: string;
}

export interface AttachmentMeta {
  id: string;
  filename: string;
  size: number;
}

export interface InboxMessage {
  id: string;
  from_addr: string;
  subject?: string;
  created_at?: string;
  /** Set when this copy arrived for a shared address (alias or catch-all), not the account itself. */
  delivered_for?: string;
  /**
   * RFC 3282 `Content-Language` of the message, normalized by the server to a
   * BCP-47-ish tag. Absent when the sender declared none; the reader must not
   * invent a language for it.
   */
  lang?: string | null;
  /**
   * Server-authoritative read state (`read_at` is set on the row). The webmail
   * derives its unread display from this field, not from per-browser
   * localStorage, so read state syncs across devices like IMAP `\Seen`.
   */
  read: boolean;
}

/**
 * Whether a message should display as unread. The server's `read` field is
 * authoritative; `readOverrides` carries optimistic in-memory mutations that
 * have not yet reconciled with a fresh server listing (the user opened or
 * toggled a row and the PATCH is in flight). An override that matches the
 * server is harmless and cleared on the next refresh.
 */
export function isMessageUnread(
  message: Pick<InboxMessage, 'id' | 'read'>,
  readOverrides: Map<string, boolean>,
): boolean {
  const override = readOverrides.get(message.id);
  if (override !== undefined) {
    return !override;
  }
  return !message.read;
}

/**
 * Per-id reconciliation of the optimistic override overlay against a fresh
 * server listing (native review R3/R4: the previous wholesale clear on any
 * listing change lost in-flight overrides on unrelated refreshes — folder
 * switches, badge refreshes — and the row flickered back to the stale server
 * value).
 *
 * An override is dropped only when the listing *confirms* its value (the
 * PATCH's own refresh landed). A listing that still contradicts the override
 * means the PATCH is in flight: the override stays. A listing that does not
 * mention the id at all (narrower filter, different folder) says nothing
 * about it: the override stays too. Returns the same reference when nothing
 * changes so React can bail out of the state update.
 */
export function reconcileReadOverrides(
  overrides: Map<string, boolean>,
  page: ReadonlyArray<Pick<InboxMessage, 'id' | 'read'>>,
): Map<string, boolean> {
  if (overrides.size === 0) {
    return overrides;
  }
  // Runtime defense in depth (review R3-null-page-guard): the signature
  // declares a non-nullable page, but a transient missing page must confirm
  // nothing rather than throw.
  const serverRead = new Map((page ?? []).map((message) => [message.id, message.read]));
  let changed = false;
  const next = new Map(overrides);
  for (const [id, value] of overrides) {
    if (serverRead.get(id) === value) {
      next.delete(id);
      changed = true;
    }
  }
  return changed ? next : overrides;
}

export interface MessageDetail {
  id: string;
  from_addr: string;
  read?: boolean;
  to?: string[];
  subject?: string;
  created_at?: string;
  /**
   * RFC 3282 `Content-Language` of the message, normalized by the server to a
   * BCP-47-ish tag. Absent when the sender declared none; the reader must not
   * invent a language for it.
   */
  lang?: string | null;
  body_text?: string;
  body_html?: string;
  attachments?: AttachmentMeta[];
  /**
   * Parts the inbound size policy dropped from this message (20 parts, 25 MiB
   * per part, 35 MiB decoded in total). The message is always stored — a part
   * over a cap is skipped, not a reason to lose the mail — so this is how the
   * reader learns it arrived incomplete instead of wondering about an
   * attachment that is silently absent. `0` also covers a message whose scan has
   * not run yet: the count describes a scan, it does not predict one.
   */
  skipped_parts?: number;
  auth?: AuthVerdict;
  sealed_body?: string;
  /** RFC 5322 `To:` header recipients captured at ingest (see openapi.yaml). */
  header_to?: string[];
  /** RFC 5322 `Cc:` header recipients captured at ingest (see openapi.yaml). */
  header_cc?: string[];
}

export type SentStatus =
  | 'queued'
  | 'scheduled'
  | 'sending'
  | 'sent'
  | 'deferred'
  | 'bounced'
  | 'failed'
  | 'cancelled';

export interface SentMessage {
  id: string;
  status: SentStatus;
  created_at: string;
  from?: string;
  to?: string[];
  subject?: string;
}

export interface ApiKeyView {
  id: string;
  name: string;
  scopes: Scope[];
  sandbox?: boolean;
  revoked?: boolean;
  last_used_at?: string | null;
  created_at?: string;
}

export interface ApiKeyCreated {
  id: string;
  key: string;
}

export interface WebhookView {
  id: string;
  url: string;
  events: string[];
  created_at?: string;
}

export interface WebhookCreated extends WebhookView {
  secret: string;
}

export interface Template {
  id: string;
  name: string;
  /** Short human description, absent when the template has none. */
  description?: string;
  subject?: string;
  html?: string;
  text?: string;
  updated_at?: string;
}

export interface DnsRecord {
  type: 'A' | 'MX' | 'TXT';
  host: string;
  value: string;
  priority?: number;
}

export interface DomainView {
  id: string;
  name: string;
  verified: boolean;
  checked_at?: string;
}

export interface SuppressionEntry {
  address: string;
  reason: 'manual' | 'bounce' | 'complaint';
  created_at?: string;
}

/** One outbound attachment: base64 `content` (no dataURL prefix), as the API expects. */
export interface SendAttachment {
  filename: string;
  content: string;
}

export interface SendPayload {
  from: string;
  to: string[];
  cc?: string[];
  subject: string;
  text: string;
  html?: string;
  /** ≤ 10 per message, ≤ 25 MB decoded total (docs/API.md). */
  attachments?: SendAttachment[];
  /** ≤ 10, each `[a-z0-9-]{1,40}`. */
  tags?: string[];
  /** Future ISO-8601 instant; the message stays `scheduled` until then. */
  scheduled_at?: string;
}

export interface SendAccepted {
  id: string;
  status: 'queued' | 'scheduled';
  e2e?: string;
}

/** A saved, unsent email. Bodies come back verbatim — drafts are editable state. */
export interface DraftView {
  id: string;
  from: string;
  to: string[];
  cc: string[];
  bcc: string[];
  subject?: string;
  html?: string;
  text?: string;
  attachments: SendAttachment[];
  tags: string[];
  updated_at: string;
}

/** Body of `POST /v1/drafts` and `PATCH /v1/drafts/{id}`: every member optional. */
export interface DraftPayload {
  from?: string;
  to?: string[];
  cc?: string[];
  bcc?: string[];
  subject?: string;
  html?: string;
  text?: string;
  attachments?: SendAttachment[];
  tags?: string[];
}

interface DraftPage {
  items: DraftView[];
  page: PageMeta;
}

/**
 * Paging metadata of a list endpoint (the `page` member of the response).
 *
 * `total` is the server's true row count for the listing, so the sidebar badge
 * and the list can never tell two different stories: the list shows what it
 * loaded and offers the rest through `next_offset`.
 */
export interface PageMeta {
  total: number;
  has_more: boolean;
  next_offset: number | null;
}

/** A demo (offline) read result: the UI labels it so nobody mistakes it for real mail. */
export interface ReadResult<T> {
  data: T;
  demo: boolean;
  /** Per-folder counts, present on folder listings (PR #20). */
  counts?: FolderCounts;
  /** Inbox counts per shared address, present on folder listings. */
  deliveredForCounts?: DeliveredForCount[];
  /** Server paging for the listing; absent on the offline demo listing. */
  page?: PageMeta;
}

/**
 * One `delivered_for` marker with its inbox count: the webmail's pseudo-folder.
 *
 * The message stays in `inbox`; this is what a "Delivered to" filter selects.
 */
export interface DeliveredForCount {
  address: string;
  count: number;
}

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  /** Seconds the server asked us to wait (429/503), in milliseconds. */
  readonly retryAfterMs: number | null;

  constructor(message: string, status: number, code: string, retryAfterMs: number | null = null) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.retryAfterMs = retryAfterMs;
  }

  get isNetwork(): boolean {
    return this.status === 0;
  }

  get isUnauthorized(): boolean {
    return this.status === 401;
  }

  get isForbidden(): boolean {
    return this.status === 403;
  }

  /** The per-account rate-limit bucket said no; the request is safe to retry. */
  get isRateLimited(): boolean {
    return this.status === 429 || this.status === 503;
  }
}

/** `Retry-After` is either delta-seconds or an HTTP date; both become milliseconds. */
export function parseRetryAfter(value: string | null): number | null {
  if (value === null) {
    return null;
  }
  const trimmed = value.trim();
  if (trimmed.length === 0) {
    return null;
  }
  const seconds = Number(trimmed);
  if (Number.isFinite(seconds)) {
    return Math.max(0, Math.round(seconds * 1000));
  }
  const date = Date.parse(trimmed);
  if (Number.isNaN(date)) {
    return null;
  }
  return Math.max(0, date - Date.now());
}

interface ProblemBody {
  title?: string;
  detail?: string;
  type?: string;
}

export type MailFolder = 'inbox' | 'sent' | 'spam' | 'trash';

export interface FolderCounts {
  inbox: number;
  sent: number;
  spam: number;
  trash: number;
  /**
   * Unread messages per folder, straight from the server.
   *
   * The sidebar badge is the account's unread mail, never the size of whichever
   * folder the list is showing: sent mail is never marked read, so a badge
   * derived from the active listing claimed the sent page's size was unread
   * inbox mail. `sent` has no unread member at all — an outbound copy is never
   * unread.
   */
  unread_inbox: number;
  unread_spam: number;
  unread_trash: number;
}

interface MessagePage {
  items: InboxMessage[];
  page: PageMeta;
  counts?: FolderCounts;
  delivered_for_counts?: DeliveredForCount[];
}

interface EmailPage {
  items: SentMessage[];
  page: PageMeta;
}

export function getStoredKey(): string | null {
  try {
    const value = localStorage.getItem(API_KEY_STORAGE);
    return value !== null && value.trim().length > 0 ? value.trim() : null;
  } catch {
    return null;
  }
}

export function storeKey(key: string | null): void {
  try {
    if (key === null) {
      localStorage.removeItem(API_KEY_STORAGE);
    } else {
      localStorage.setItem(API_KEY_STORAGE, key);
    }
  } catch {
    // Ignore storage failures (private mode); the in-memory state still works.
  }
}

const ACCOUNT_EMAIL_STORAGE = 'pigeon_account_email';

/** The account email typed at login — the default From for new compose sessions. */
export function getStoredAccountEmail(): string {
  try {
    return localStorage.getItem(ACCOUNT_EMAIL_STORAGE) ?? '';
  } catch {
    return '';
  }
}

export function storeAccountEmail(address: string): void {
  try {
    localStorage.setItem(ACCOUNT_EMAIL_STORAGE, address);
  } catch {
    // Ignore storage failures (private mode).
  }
}

export function clearStoredAccountEmail(): void {
  try {
    localStorage.removeItem(ACCOUNT_EMAIL_STORAGE);
  } catch {
    // Ignore storage failures.
  }
}

export function getStoredFrom(): string {
  try {
    return localStorage.getItem(FROM_STORAGE) ?? '';
  } catch {
    return '';
  }
}

export function storeFrom(address: string): void {
  try {
    localStorage.setItem(FROM_STORAGE, address);
  } catch {
    // Ignore storage failures.
  }
}

export function maskKey(key: string): string {
  if (key.length <= 12) {
    return key;
  }
  return `${key.slice(0, 8)}…${key.slice(-4)}`;
}

async function request<T>(key: string | null, path: string, init?: RequestInit): Promise<T> {
  const headers: Record<string, string> = {
    Accept: 'application/json',
  };
  if (key !== null && key.length > 0) {
    headers.Authorization = `Bearer ${key}`;
  }
  if (init?.body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }

  let response: Response;
  try {
    response = await fetch(path, { ...init, headers });
  } catch {
    throw new ApiError('network', 0, 'network');
  }

  if (!response.ok) {
    let detail = `${response.status} ${response.statusText}`.trim();
    let code = 'http-error';
    try {
      const problem = (await response.json()) as ProblemBody;
      if (typeof problem.detail === 'string') {
        detail = problem.detail;
      } else if (typeof problem.title === 'string') {
        detail = problem.title;
      }
      if (typeof problem.type === 'string') {
        code = problem.type;
      }
    } catch {
      // Non-JSON error body: keep the status line.
    }
    throw new ApiError(detail, response.status, code, parseRetryAfter(response.headers.get('Retry-After')));
  }

  if (response.status === 204) {
    return undefined as T;
  }
  return (await response.json()) as T;
}

function offline<T>(demo: T): ReadResult<T> {
  return { data: demo, demo: true };
}

function isNetworkError(error: unknown): boolean {
  return error instanceof ApiError && error.isNetwork;
}

/* ------------------------------------------------------------------ */
/* Demo data — only used when the API cannot be reached (clearly        */
/* labelled "Demo preview" in the UI). It never replaces real mail.     */
/* ------------------------------------------------------------------ */

const now = Date.now();
const minutesAgo = (minutes: number): string => new Date(now - minutes * 60_000).toISOString();

interface DemoMessage extends MessageDetail {
  preview: string;
  unread: boolean;
  encrypted: boolean;
}

const DEMO_MESSAGES: DemoMessage[] = [
  {
    id: 'msg_demo7f3a9c21',
    from_addr: 'Mara Vélez <mara@estudio-norte.example>',
    to: ['you@pigeon.local'],
    subject: 'Final cover — tell me what you feel',
    created_at: minutesAgo(24),
    unread: true,
    encrypted: true,
    preview: 'I pushed the type a little warmer and left the pigeon alone on the right. Third option is my favourite…',
    auth: { spf: 'pass', dkim: 'pass', dmarc: 'pass', tls: 'TLS 1.3' },
    body_text:
      'Hey,\n\nThe final cover is attached. I pushed the type a little warmer and left the pigeon alone on the right — it finally breathes.\n\nThird option is my favourite: the terracotta reads like sunrise instead of a warning sign. If you approve today, the printer can start Thursday.\n\nOne small thing: can we keep the paper stock uncoated? It makes the whole thing feel like a book instead of a brochure.\n\n— Mara\nEstudio Norte',
    attachments: [{ id: 'atc_demo1', filename: 'pigeon-cover-final.pdf', size: 2_481_203 }],
  },
  {
    id: 'msg_demo2b8e4d10',
    from_addr: 'Pigeon Server <postmaster@pigeon.local>',
    to: ['you@pigeon.local'],
    subject: 'Weekly deliverability report',
    created_at: minutesAgo(96),
    unread: true,
    encrypted: true,
    preview: '4,182 messages delivered · 3 deferred · 1 bounced. DMARC alignment held at 99.8%.',
    auth: { spf: 'pass', dkim: 'pass', dmarc: 'pass', tls: 'TLS 1.3' },
    body_text:
      'Deliverability, last 7 days\n\n  Delivered   4,182\n  Deferred        3  (all recovered)\n  Bounced         1  (hard, unknown mailbox)\n\nDMARC alignment held at 99.8%. SPF and DKIM passed for every outbound domain. The single bounce came from a misspelled recipient at a domain we have not seen before.\n\nNo action needed.',
  },
  {
    id: 'msg_demo9a1c7e42',
    from_addr: 'Ines Duarte <ines@duarte.example>',
    to: ['you@pigeon.local'],
    subject: 'Re: the encryption model doc',
    created_at: minutesAgo(60 * 5),
    unread: false,
    encrypted: true,
    preview: 'Sealed at rest, decrypted only for the reader. That is the sentence I would put on the landing page.',
    auth: { spf: 'pass', dkim: 'pass', dmarc: 'pass', tls: 'TLS 1.3' },
    body_text:
      '“Sealed at rest, decrypted only for the reader.”\n\nThat is the sentence I would put on the landing page. It says what the thing does without turning into a lecture on cryptography.\n\nThe rest of the doc reads well. I only tripped on the key-rotation section — it assumes the reader knows what an envelope key is. One paragraph of setup would fix it.\n\n— Ines',
  },
  {
    id: 'msg_demo4c5b8f91',
    from_addr: 'No-reply <receipts@trailhead-outfitters.example>',
    to: ['you@pigeon.local'],
    subject: 'Your order shipped (order #A-2291)',
    created_at: minutesAgo(60 * 26),
    unread: false,
    encrypted: true,
    preview: 'Your parcel left the warehouse this morning and should arrive between Thursday and Saturday…',
    auth: { spf: 'pass', dkim: 'fail', dmarc: 'fail', tls: 'TLS 1.2' },
    body_text:
      'Hi,\n\nYour parcel left the warehouse this morning and should arrive between Thursday and Saturday. Tracking number 1Z-8841-2210.\n\nYou can change the delivery address from your account for the next 12 hours.\n\nThanks for choosing Trailhead Outfitters.',
  },
  {
    id: 'msg_demo6d2a3b77',
    from_addr: 'Tomas Lindqvist <tomas@northlight.example>',
    to: ['you@pigeon.local'],
    subject: 'Invitation: design systems dinner, Nov 14',
    created_at: minutesAgo(60 * 49),
    unread: false,
    encrypted: true,
    preview: 'We are gathering twelve people who care about type, spacing and quiet interfaces. No slides, no pitches.',
    auth: { spf: 'pass', dkim: 'pass', dmarc: 'pass', tls: 'TLS 1.3' },
    body_text:
      'We are gathering twelve people who care about type, spacing and quiet interfaces. No slides, no pitches — just dinner and a long table.\n\nThursday November 14, 19:30, at the old printing house on Södermalm.\n\nBring one thing you made that you are proud of. Nothing else.\n\n— Tomas',
  },
  {
    id: 'msg_demo1e9f5c03',
    from_addr: 'Security <alerts@pigeon.local>',
    to: ['you@pigeon.local'],
    subject: 'New API key created',
    created_at: minutesAgo(60 * 73),
    unread: false,
    encrypted: true,
    preview: 'A new key named “laptop” with the send and read scopes was created from 203.0.113.42.',
    auth: { spf: 'pass', dkim: 'pass', dmarc: 'pass', tls: 'TLS 1.3' },
    body_text:
      'A new API key named “laptop” with the send and read scopes was created from 203.0.113.42.\n\nIf this was you, nothing to do. If it was not, revoke the key in Account → API keys and rotate your credentials.',
  },
];

const DEMO_BY_ID = new Map<string, DemoMessage>(DEMO_MESSAGES.map((message) => [message.id, message]));

const DEMO_SENT: SentMessage[] = [
  {
    id: 'eml_demo3f7c1a20',
    status: 'sent',
    created_at: minutesAgo(42),
    from: 'you@pigeon.local',
    to: ['mara@estudio-norte.example'],
    subject: 'Re: Final cover — tell me what you feel',
  },
  {
    id: 'eml_demo8b2d4e11',
    status: 'sent',
    created_at: minutesAgo(60 * 4),
    from: 'you@pigeon.local',
    to: ['ines@duarte.example'],
    subject: 'Re: the encryption model doc',
  },
  {
    id: 'eml_demo5a9e6c34',
    status: 'deferred',
    created_at: minutesAgo(60 * 22),
    from: 'you@pigeon.local',
    to: ['hello@northlight.example'],
    subject: 'Dinner on the 14th',
  },
  {
    id: 'eml_demo2c1f8b55',
    status: 'sent',
    created_at: minutesAgo(60 * 70),
    from: 'you@pigeon.local',
    to: ['team@pigeon.local'],
    subject: 'Notes from the design review',
  },
];

/* ------------------------------------------------------------------ */
/* Reads                                                               */
/* ------------------------------------------------------------------ */

/**
 * Folder counts for the demo mailbox, derived from the sample mail itself.
 *
 * Demo mode has no server to count for it, and a hand-written constant would
 * drift from the rows on screen the moment a sample is added. Deriving both
 * halves keeps an offline badge telling the same story as the list under it.
 */
function demoCounts(): FolderCounts {
  return {
    inbox: DEMO_MESSAGES.length,
    sent: DEMO_SENT.length,
    spam: 0,
    trash: 0,
    unread_inbox: DEMO_MESSAGES.filter((message) => message.unread).length,
    unread_spam: 0,
    unread_trash: 0,
  };
}

export async function fetchFolder(
  key: string | null,
  folder: MailFolder,
  deliveredFor?: string | null,
  offset = 0,
): Promise<ReadResult<InboxMessage[]>> {
  // `delivered_for` narrows the inbox to the copies that arrived for one shared
  // address (an alias or a catch-all local part); the message never leaves `inbox`.
  const marker =
    deliveredFor !== undefined && deliveredFor !== null && deliveredFor.length > 0
      ? `&delivered_for=${encodeURIComponent(deliveredFor)}`
      : '';
  // The list loads one page at a time on purpose: a large folder must not turn
  // folder selection into a burst of requests (Gitea #7).
  const paging = offset > 0 ? `&offset=${offset}` : '';
  try {
    const listing = await request<MessagePage>(
      key,
      `/v1/messages?folder=${folder}&limit=100${marker}${paging}`,
    );
    return {
      data: listing.items,
      demo: false,
      counts: listing.counts,
      deliveredForCounts: listing.delivered_for_counts,
      page: listing.page,
    };
  } catch (error) {
    if (isNetworkError(error) && folder === 'inbox') {
      return {
        ...offline(
          DEMO_MESSAGES.map((message) => ({
            id: message.id,
            from_addr: message.from_addr,
            subject: message.subject,
            created_at: message.created_at,
            read: !message.unread,
          })),
        ),
        counts: demoCounts(),
      };
    }
    throw error;
  }
}

export async function fetchSent(key: string | null, offset = 0): Promise<ReadResult<SentMessage[]>> {
  const paging = offset > 0 ? `&offset=${offset}` : '';
  try {
    const listing = await request<EmailPage>(key, `/v1/emails?limit=100${paging}`);
    return { data: listing.items, demo: false, page: listing.page };
  } catch (error) {
    if (isNetworkError(error)) {
      return { ...offline(DEMO_SENT), counts: demoCounts() };
    }
    throw error;
  }
}

export async function fetchMessage(key: string | null, id: string): Promise<ReadResult<MessageDetail>> {
  try {
    const message = await request<MessageDetail>(key, `/v1/messages/${encodeURIComponent(id)}?sealed=false`);
    return { data: message, demo: false };
  } catch (error) {
    // Only the bundled sample mail may stand in for a failed read. A real id that
    // the network could not reach must stay an error: substituting demo content
    // would present fabricated mail as if it were the user's own.
    const demo = isNetworkError(error) ? DEMO_BY_ID.get(id) : undefined;
    if (demo !== undefined) {
      return offline(demo);
    }
    throw error;
  }
}

export interface DemoEnrichment {
  preview: string;
  unread: boolean;
}

/**
 * A demo sent row's id shape. Deleting demo mail is a local state change; a
 * real sent message must always go through the API even while demo data is
 * showing (mixed state: offline inbox + reachable send surface).
 */
export function isDemoSentId(id: string): boolean {
  return id.startsWith('eml_demo');
}

/** Demo-only metadata for list rows (real metadata comes from the API). */
export function demoEnrichment(id: string): DemoEnrichment | null {
  const message = DEMO_BY_ID.get(id);
  if (message === undefined) {
    return null;
  }
  return { preview: message.preview, unread: message.unread };
}

/* ------------------------------------------------------------------ */
/* Writes                                                              */
/* ------------------------------------------------------------------ */

export async function sendEmail(key: string | null, payload: SendPayload): Promise<SendAccepted> {
  return request<SendAccepted>(key, '/v1/emails', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export async function fetchApiKeys(key: string | null): Promise<ApiKeyView[]> {
  return request<ApiKeyView[]>(key, '/v1/account/keys');
}

export async function createApiKey(
  key: string | null,
  name: string,
  scopes: Scope[],
  sandbox: boolean,
): Promise<ApiKeyCreated> {
  return request<ApiKeyCreated>(key, '/v1/account/keys', {
    method: 'POST',
    body: JSON.stringify({ name, scopes, sandbox }),
  });
}

export async function revokeApiKey(key: string | null, id: string): Promise<ApiKeyView> {
  return request<ApiKeyView>(key, `/v1/account/keys/${encodeURIComponent(id)}`, {
    method: 'PATCH',
    body: JSON.stringify({ revoked: true }),
  });
}

/** Hard-delete an already-revoked key row (the audit trail goes with it). */
export async function deleteApiKey(key: string | null, id: string): Promise<void> {
  await request<void>(key, `/v1/account/keys/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

export async function fetchWebhooks(key: string | null): Promise<WebhookView[]> {
  return request<WebhookView[]>(key, '/v1/webhooks');
}

export async function createWebhook(
  key: string | null,
  url: string,
  events: WebhookEvent[],
): Promise<WebhookCreated> {
  return request<WebhookCreated>(key, '/v1/webhooks', {
    method: 'POST',
    body: JSON.stringify({ url, events }),
  });
}

export async function deleteWebhook(key: string | null, id: string): Promise<void> {
  await request<void>(key, `/v1/webhooks/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

/**
 * Plain text as editor HTML: escaped and newline-preserving. Used to seed the
 * rich-text compose box from a stored draft or template that has no HTML part.
 */
export function textToHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/\n/g, '<br>');
}

/** Extract readable text from an HTML part without injecting it into the DOM. */
/** One piece of a plain-text paragraph: literal text or a detected URL. */
export type TextToken =
  | { kind: 'text'; value: string }
  | { kind: 'link'; value: string; href: string };

const URL_PATTERN = /https?:\/\/[^\s<>"')\]]+|www\.[^\s<>"')\]]+/gi;

  // Sender inline styles are the one cascade source that beats the override
  // layer (`style="color:#fff!important"` survives while its background pair
  // is neutralized, leaving white-on-dark text; JD-B-002). In dark mode the
  // paint declarations are stripped from every inline style before the
  // document is rendered, so the lifted palette applies uniformly. Legibility
  // wins over per-element fidelity (mark/CTA backgrounds flatten, text stays
  // readable).
  // Quote-aware split: a `;` inside '…' or "…" is a separator, not a
  // declaration boundary (JD-A-N2).
  const splitDeclarations = (style: string): string[] => {
    const declarations: string[] = [];
    let current = '';
    let quote: string | null = null;
    for (const character of style) {
      if (quote !== null) {
        current += character;
        if (character === quote) quote = null;
      } else if (character === "'" || character === '"') {
        quote = character;
        current += character;
      } else if (character === ';') {
        declarations.push(current);
        current = '';
      } else {
        current += character;
      }
    }
    declarations.push(current);
    return declarations;
  };

  const PAINT_DECLARATIONS =
    /^(color|-webkit-text-fill-color|background|background-color|background-image|filter)$/i;

  const NAMED_COLORS: Record<string, string> = {
    white: '#ffffff', black: '#000000', silver: '#c0c0c0', gray: '#808080',
    grey: '#808080', red: '#ff0000', green: '#008000', blue: '#0000ff',
    navy: '#000080', teal: '#008080', aqua: '#00ffff', cyan: '#00ffff',
    maroon: '#800000', purple: '#800080', fuchsia: '#ff00ff', magenta: '#ff00ff',
    orange: '#ffa500', yellow: '#ffff00', lime: '#00ff00', gold: '#ffd700',
    ivory: '#fffff0', beige: '#f5f5dc', whitesmoke: '#f5f5f5',
    ghostwhite: '#f8f8ff', aliceblue: '#f0f8ff', snow: '#fffafa',
    lightgray: '#d3d3d3', lightgrey: '#d3d3d3', lightblue: '#add8e6',
    darkgray: '#a9a9a9', darkgrey: '#a9a9a9', darkblue: '#00008b',
    lightyellow: '#ffffe0', floralwhite: '#fffaf0', oldlace: '#fdf5e6',
    linen: '#faf0e6', honeydew: '#f0fff0', mintcream: '#f5fffa',
  };

  interface ParsedFill { r: number; g: number; b: number; a: number }

  const hexToRgb = (hex: string): { r: number; g: number; b: number } | null => {
    const match = /^#([0-9a-f]{6}|[0-9a-f]{3})$/i.exec(hex);
    if (match === null) return null;
    const digits = match[1].length === 3 ? match[1].split('').map((c) => c + c).join('') : match[1];
    return {
      r: Number.parseInt(digits.slice(0, 2), 16),
      g: Number.parseInt(digits.slice(2, 4), 16),
      b: Number.parseInt(digits.slice(4, 6), 16),
    };
  };

  const hslToRgb = (h: number, s: number, l: number): { r: number; g: number; b: number } => {
    const c = (1 - Math.abs(2 * l - 1)) * s;
    const hp = h / 60;
    const x = c * (1 - Math.abs((hp % 2) - 1));
    let r = 0;
    let g = 0;
    let b = 0;
    if (hp < 1) { r = c; g = x; }
    else if (hp < 2) { r = x; g = c; }
    else if (hp < 3) { g = c; b = x; }
    else if (hp < 4) { g = x; b = c; }
    else if (hp < 5) { r = x; b = c; }
    else { r = c; b = x; }
    const m = l - c / 2;
    return {
      r: Math.round((r + m) * 255),
      g: Math.round((g + m) * 255),
      b: Math.round((b + m) * 255),
    };
  };

  /// Parse a fill into safe numeric components, or null when it is not a
  /// recognizable, storable color (the raw string is NEVER interpolated into
  /// the frame stylesheet — judge JD-B-001).
  const parseFill = (value: string): ParsedFill | null => {
    const v = value.trim().toLowerCase();
    if (v.length === 0 || v.length > 40 || /[<>{}/]/.test(v)) return null;
    if (/^(transparent|none|inherit|currentcolor)$/.test(v)) return null;
    const named = NAMED_COLORS[v];
    if (named !== undefined) {
      const rgb = hexToRgb(named);
      return rgb !== null ? { ...rgb, a: 1 } : null;
    }
    if (v.startsWith('#')) {
      const rgb = hexToRgb(v);
      if (rgb === null) return null;
      if (v.length === 9) {
        return { ...rgb, a: Number.parseInt(v.slice(7, 9), 16) / 255 };
      }
      return { ...rgb, a: 1 };
    }
    const rgb = /^rgba?\(\s*(\d{1,3})\s*,\s*(\d{1,3})\s*,\s*(\d{1,3})\s*(?:,\s*(0?\.?\d+)\s*)?\)$/.exec(v);
    if (rgb !== null) {
      const r = Number(rgb[1]);
      const g = Number(rgb[2]);
      const b = Number(rgb[3]);
      if (r > 255 || g > 255 || b > 255) return null;
      return { r, g, b, a: rgb[4] === undefined ? 1 : Math.min(1, Number(rgb[4])) };
    }
    const hsl = /^hsla?\(\s*(\d{1,3})\s*,\s*(\d{1,3})%\s*,\s*(\d{1,3})%\s*(?:,\s*(0?\.?\d+)\s*)?\)$/.exec(v);
    if (hsl !== null) {
      const rgb = hslToRgb(Number(hsl[1]), Number(hsl[2]) / 100, Number(hsl[3]) / 100);
      return { ...rgb, a: hsl[4] === undefined ? 1 : Math.min(1, Number(hsl[4])) };
    }
    return null;
  };

  const luminance = (c: { r: number; g: number; b: number }): number =>
    0.2126 * (c.r / 255) ** 2.2 + 0.7152 * (c.g / 255) ** 2.2 + 0.0722 * (c.b / 255) ** 2.2;

  const contrastRatio = (
    fg: { r: number; g: number; b: number },
    bg: { r: number; g: number; b: number },
  ): number => {
    const l1 = luminance(fg);
    const l2 = luminance(bg);
    const [hi, lo] = l1 > l2 ? [l1, l2] : [l2, l1];
    return (hi + 0.05) / (lo + 0.05);
  };

  /// The composited fill over the app dark surface (fills may be
  /// translucent, JD-B-003).
  const compositedFill = (fill: ParsedFill): { r: number; g: number; b: number } => ({
    r: Math.round(fill.r * fill.a + 23 * (1 - fill.a)),
    g: Math.round(fill.g * fill.a + 26 * (1 - fill.a)),
    b: Math.round(fill.b * fill.a + 35 * (1 - fill.a)),
  });

  const normalize = (c: { r: number; g: number; b: number }): string =>
    `rgb(${c.r}, ${c.g}, ${c.b})`;

  /// Text color for a preserved surface: the sender's declared color when it
  /// still clears 4.5:1 against the composited fill (the sender's palette is
  /// the intent, but legibility wins), else black/white by luminance.
  const MIN_TEXT_CONTRAST = 4.5;

  const textForFill = (fill: ParsedFill, declared: string | null): string => {
    const bg = compositedFill(fill);
    if (declared !== null) {
      const fg = parseFill(declared);
      if (
        fg !== null &&
        fg.a >= 0.5 &&
        contrastRatio({ r: fg.r, g: fg.g, b: fg.b }, bg) >= MIN_TEXT_CONTRAST
      ) {
        return normalize({ r: fg.r, g: fg.g, b: fg.b });
      }
    }
    const white = contrastRatio({ r: 255, g: 255, b: 255 }, bg);
    const black = contrastRatio({ r: 17, g: 20, b: 24 }, bg);
    return white >= black ? '#ffffff' : '#111418';
  };

  /// Sender-declared text color for the surface itself or, on cells, its
  /// button anchor (read BEFORE the paint strip removes it).
  const declaredText = (element: Element): string | null => {
    const sources = [element, element.querySelector('a[href]')].filter(
      (candidate): candidate is Element => candidate !== null,
    );
    for (const source of sources) {
      const match = (source.getAttribute('style') ?? '').match(
        /(?:^|;)\s*color\s*:\s*([^;!]+)/i,
      );
      if (match !== null && parseFill(match[1].trim()) !== null) {
        return match[1].trim();
      }
    }
    return null;
  };

  const declaredFill = (element: Element): string | null => {
    const bgcolor = element.getAttribute('bgcolor');
    if (bgcolor !== null && bgcolor.trim().length > 0) return bgcolor.trim();
    const match = (element.getAttribute('style') ?? '').match(
      /background(?:-color)?\s*:\s*([^;!]+)/i,
    );
    return match !== null ? match[1].trim() : null;
  };

  /// Preserve surfaces that read as intentional painted controls: a declared
  /// fill with real opacity and SHORT button/chip-like text (JD-B-005 — long
  /// neutral containers stay neutralized, no dark glare). Saturated fills are
  /// handled separately below regardless of text length.
  const SURFACE_MAX_TEXT = 40;

  /// Chroma (max-min channel) above which a declared fill is treated as a
  /// coloured surface rather than a near-white/grey neutral. HSL saturation
  /// overstates near-white tints (e.g. #f0f2f5 reads S=0.2 with only 5/255
  /// chroma), so the absolute channel spread is used. 12 catches the real
  /// tinted rows (#e8f0fe=22, #f0f4ff=15) and warning box (#fffbf0=15) while
  /// leaving near-white greys (<=7) neutral.
  const SURFACE_CHROMA_THRESHOLD = 12;

  const fillChroma = (fill: ParsedFill): number =>
    Math.max(fill.r, fill.g, fill.b) - Math.min(fill.r, fill.g, fill.b);

  const isSaturatedFill = (fill: ParsedFill): boolean =>
    fillChroma(fill) >= SURFACE_CHROMA_THRESHOLD;

  const rgbToHsl = (c: { r: number; g: number; b: number }): { h: number; s: number; l: number } => {
    const r = c.r / 255;
    const g = c.g / 255;
    const b = c.b / 255;
    const max = Math.max(r, g, b);
    const min = Math.min(r, g, b);
    const l = (max + min) / 2;
    const d = max - min;
    if (d === 0) return { h: 0, s: 0, l };
    const s = l > 0.5 ? d / (2 - max - min) : d / (max + min);
    let h: number;
    if (max === r) h = ((g - b) / d + (g < b ? 6 : 0)) * 60;
    else if (max === g) h = ((b - r) / d + 2) * 60;
    else h = ((r - g) / d + 4) * 60;
    return { h, s, l };
  };

  /// Dark-mode equivalent of a saturated fill: same hue, lightness clamped
  /// into the dark surface range so the band reads as an intentional dark
  /// surface instead of a bright patch. The fill's absolute chroma is
  /// preserved instead of its HSL saturation: HSL saturation overstates
  /// near-white tints (e.g. #f0f4ff has S=1 with only 15/255 chroma), which
  /// would turn a subtle tint into a fully saturated vivid fill. Keeping the
  /// channel spread constant means setting
  /// `s_new = (chroma / 255) / (1 - |2 * L_new - 1|)`, clamped to [0, 1].
  const DARK_SURFACE_MAX_LIGHTNESS = 0.22;

  const darkVariant = (fill: ParsedFill): { r: number; g: number; b: number } => {
    const hsl = rgbToHsl(fill);
    const lightness = Math.min(hsl.l, DARK_SURFACE_MAX_LIGHTNESS);
    const chroma = fillChroma(fill) / 255;
    const denominator = 1 - Math.abs(2 * lightness - 1);
    const saturation =
      denominator === 0 ? 0 : Math.min(1, Math.max(0, chroma / denominator));
    return hslToRgb(hsl.h, saturation, lightness);
  };

  // Dark mode is not "strip all paint": intentional painted surfaces — CTA
  // buttons whose fill lives on the enclosing cell (bgcolor/inline, the
  // "Visit group"/"View profile" pattern), OTP code chips, header bands with
  // short titles — are PRESERVED with luminance-picked contrasting text.
  // Saturated fills (header bands, tinted rows, warning boxes) become dark
  // variants of the same hue regardless of text length; neutral long-text
  // containers stay neutralized by the override layer.
  const darkAdaptSurfaces = (document: Document): { html: string; keepCss: string } => {
    const rules: string[] = [];
    let kept = 0;
    for (const element of Array.from(document.body.querySelectorAll('*'))) {
      if (element.tagName === 'BODY') continue;
      const fillValue = declaredFill(element);
      const fill = fillValue !== null ? parseFill(fillValue) : null;
      const text = (element.textContent ?? '').trim();
      // A declared fill is visible at alpha >= 0.5; the emitted rule forces full opacity.
      const visibleFill = fill !== null && fill.a >= 0.5;
      const saturated = visibleFill && fill !== null && isSaturatedFill(fill);
      const shortNeutral =
        visibleFill &&
        fill !== null &&
        !saturated &&
        text.length > 0 &&
        text.length <= SURFACE_MAX_TEXT;
      const isSurface = saturated || shortNeutral;
      if (isSurface && fill !== null) {
        kept += 1;
        const surfaceFill = saturated ? darkVariant(fill) : { r: fill.r, g: fill.g, b: fill.b };
        const textColor = textForFill({ ...surfaceFill, a: 1 }, declaredText(element));
        // Normalized numeric emission only — never the sender's raw string.
        const fillCss = normalize(surfaceFill);
        element.setAttribute('data-pk', String(kept));
        rules.push(
          `[data-pk="${kept}"]{background-color:${fillCss}!important;color:${textColor}!important;-webkit-text-fill-color:${textColor}!important}` +
            `[data-pk="${kept}"] a{background-color:${fillCss}!important;color:${textColor}!important;-webkit-text-fill-color:${textColor}!important}` +
            `[data-pk="${kept}"] *{color:${textColor}!important;-webkit-text-fill-color:${textColor}!important}` +
            `[data-pk="${kept}"] a[style*="padding"],[data-pk="${kept}"] a[style*="inline-block"]{background-color:${fillCss}!important;color:${textColor}!important;-webkit-text-fill-color:${textColor}!important}`,
        );
      }
      const style = element.getAttribute('style') ?? '';
      const keptDeclarations = splitDeclarations(style)
        .filter((declaration) => {
          const name = declaration.split(':')[0]?.trim() ?? '';
          return (
            name.length > 0 &&
            !PAINT_DECLARATIONS.test(name) &&
            !/[<>{}]/.test(declaration)
          );
        })
        .join(';');
      if (keptDeclarations.length > 0) {
        element.setAttribute('style', keptDeclarations);
      } else {
        element.removeAttribute('style');
      }
      if (element.hasAttribute('bgcolor')) {
        element.removeAttribute('bgcolor');
      }
    }
    return { html: document.body.innerHTML, keepCss: rules.join('') };
  };

/** Detect http(s) and www. URLs in plain text, so long links stay clickable
 *  and visibly separate instead of blurring into the sentence around them. */
export function linkifyText(text: string): TextToken[] {
  const tokens: TextToken[] = [];
  let cursor = 0;
  for (const match of text.matchAll(URL_PATTERN)) {
    const start = match.index ?? 0;
    // Sentence punctuation right after a URL belongs to the sentence, not to
    // the address.
    let url = match[0];
    while (/[.,;:!?…']$/.test(url)) {
      url = url.slice(0, -1);
    }
    if (url.length === 0) {
      continue;
    }
    if (start > cursor) {
      tokens.push({ kind: 'text', value: text.slice(cursor, start) });
    }
    tokens.push({
      kind: 'link',
      value: url,
      href: url.toLowerCase().startsWith('www.') ? `https://${url}` : url,
    });
    cursor = start + url.length;
  }
  if (cursor < text.length) {
    tokens.push({ kind: 'text', value: text.slice(cursor) });
  }
  return tokens;
}

const CSP_BASE = "default-src 'none'; style-src data: 'unsafe-inline'; script-src 'unsafe-inline';";
/** Remote content stays opt-in: the frame starts with images/fonts/media
 *  locked to inline data, and the reader can lift that per message. */
const CSP_BLOCK_REMOTE = `${CSP_BASE} img-src data: blob:; font-src data:; media-src data: blob:`;
const CSP_ALLOW_REMOTE = `${CSP_BASE} img-src https: http: data: blob:; font-src https: http: data:; media-src https: http: data: blob:`;

/**
 * The one script a reader frame ships (Gitea #160): it reports the rendered
 * height and reading fraction to the parent and replays the parent's restore
 * message after a theme flip.
 *
 * It is a fixed constant with no per-message data, because the webmail CSP
 * allowlists exactly this text by SHA-256 hash. A `srcdoc` document inherits
 * the page policy (`script-src 'self' 'sha256-…'` in `WEBMAIL_CSP`,
 * `crates/pigeon/src/main.rs`), so the reporter runs without
 * `'unsafe-inline'` while any sender-injected inline script stays blocked.
 * Editing this text without updating that hash kills auto-height and scroll
 * restore in production; `api.test.ts` fails on the drift.
 */
export const EMAIL_FRAME_REPORTER =
  '(function(){' +
  'var send=function(){parent.postMessage({type:"pigeon-frame-height",value:Math.max(document.body.getBoundingClientRect().bottom,document.documentElement.clientHeight?0:0)+12},"*")};' +
  'var sendScroll=function(){var d=document.documentElement;var max=d.scrollHeight-d.clientHeight;if(max>0){parent.postMessage({type:"pigeon-frame-scroll",value:d.scrollTop/max},"*")}};' +
  'window.addEventListener("load",function(){send();requestAnimationFrame(send);setTimeout(send,400)});' +
  'if(document.fonts&&document.fonts.ready)document.fonts.ready.then(send);' +
  'var images=document.querySelectorAll("img");for(var i=0;i<images.length;i++){images[i].addEventListener("load",send)};' +
  'var t=null;window.addEventListener("scroll",function(){sendScroll();if(t===null){t=window.setTimeout(function(){t=null},250)}},{passive:true});' +
  'window.addEventListener("message",function(e){var d=e.data||{};if(d.type==="pigeon-frame-restore"&&typeof d.value==="number"&&d.value>0&&d.value<=1){var dd=document.documentElement;var max=dd.scrollHeight-dd.clientHeight;if(max>0){window.scrollTo(0,max*d.value)}}},{passive:true});' +
  '})()';

/**
 * Document rendered inside the reader's sandboxed `<iframe>` for an HTML
 * email. The mail's markup is untrusted input, so the document gets:
 *
 * - a sanitization pass (`sanitizeEmailHtml`) removing `<script>`, the
 *   embedding/plugin elements and every inline `on*` handler;
 * - a strict CSP (`default-src 'none'`, inline styles only) plus the webmail
 *   policy's hash-only `script-src`, so sender scripts and plugins are dead
 *   and remote requests stay opt-in;
 * - `<base target="_blank">` so links open new tabs without navigation
 *   scripts inside the frame;
 * - `dir="auto"` plus a `lang` on the document element, because a message is
 *   written by a stranger in an unknown language: the browser resolves the
 *   direction from the message's own first strong character (senders that
 *   mark `dir` on their blocks keep winning), and hyphenation, font fallback
 *   and assistive tech get a real language instead of a guess;
 * - a small base stylesheet the email's own styles can override.
 *
 * The iframe carries `sandbox` with `allow-scripts` — the hash-allowlisted
 * reporter needs it — but no `allow-same-origin`, so even a sanitizer escape
 * gets an opaque origin with no access to the app.
 */
export function buildEmailFrame(
  bodyHtml: string,
  allowRemoteImages: boolean,
  scheme: 'light' | 'dark' = 'light',
  lang = 'en',
): string {
  const csp = allowRemoteImages ? CSP_ALLOW_REMOTE : CSP_BLOCK_REMOTE;
  // The document language is a BCP-47 tag from the message, not markup from
  // the sender: keep only tag characters so a crafted value can never escape
  // the attribute, and fall back to the frame default when nothing is left.
  const documentLang = lang.replace(/[^A-Za-z0-9-]/g, '').slice(0, 35) || 'en';
  // Keep the email's own <style> blocks (head or body): many providers style
  // tables, code and callouts there. They are re-injected after our base
  // stylesheet, so they override the base exactly as the sender intended, and
  // the dark override (a cascade layer with !important) still wins over them
  // when the app is dark.
  const emailDocument = new DOMParser().parseFromString(bodyHtml, 'text/html');
  const emailCss = Array.from(emailDocument.querySelectorAll('style'))
    .map((node) => node.textContent ?? '')
    .join('\n');
  emailDocument.querySelectorAll('style').forEach((node) => node.remove());
  // Dark mode: the canvas scheme is the reader's choice, not the sender's.
  // A re-injected `:root{color-scheme:light only}` (real newsletter: the
  // open-design newsletter corpus fixture) beats our dark base on selector order, the
  // UA repaints the transparent canvas white, and the override's forced light
  // text becomes unreadable — so the declarations come out of the sender's
  // sheets here. The boundary group keeps lookalikes intact — a declaration
  // preceded by '-' (prefers-color-scheme media queries, --color-scheme
  // custom properties) or by a quote (attribute selectors) is not ours to
  // strip. Light mode keeps them: they are a no-op there.
  const canvasCss =
    scheme === 'dark'
      ? emailCss.replace(
          /(^|[;{}\s"'])(supported-color-schemes|color-scheme)\s*:[^;{}]*/gi,
          '$1',
        )
      : emailCss;
  let keepCss = '';
  let cleanedBody: string;
  if (scheme === 'dark') {
    const adapted = darkAdaptSurfaces(emailDocument);
    cleanedBody = sanitizeEmailHtml(adapted.html);
    keepCss = adapted.keepCss;
  } else {
    cleanedBody = sanitizeEmailHtml(emailDocument.body.innerHTML);
  }
  // Emails usually assume a light canvas; their own styles override this.
  // `overflow-wrap: anywhere` keeps unbreakable email URLs inside the frame,
  // and the table/img rules scale fixed-width newsletter layouts down to
  // the frame the way mainstream mail readers do.
  // Body defaults are the reading scale the app's `.reader__body` uses
  // (15px/1.65), so the mail and the chrome around it share one reading size.
  // They are inherited defaults — never element rules and never `!important` —
  // so a sender's stylesheet, block or inline style always wins.
  const lightBase =
    'html{background:#fff;overflow-x:auto;max-width:100%}body{margin:0;padding:12px 14px;color:#24292f;font-family:system-ui,sans-serif;font-size:15px;line-height:1.65;overflow-wrap:break-word;max-width:100%}a{color:#0b57d0}table{max-width:100%}td,th{overflow-wrap:anywhere}pre{white-space:pre-wrap;overflow-wrap:anywhere;max-width:100%}img{max-width:100%;height:auto}';
  // Dark scheme: the frame background is transparent so the app's dark
  // surface shows through, and a layered override neutralizes light-styled
  // mail — backgrounds/images reset, text lifted to the dark palette,
  // borders dimmed — while every email's own stylesheet still wins for
  // anything it declares without a background/border (links, spacing).
  // Images, inline SVG fills, video and canvas are left untouched.
  const darkBase =
    'html{background:transparent;color-scheme:dark;overflow-x:auto;max-width:100%}body{margin:0;padding:12px 14px;color:#e6edf3;font-family:system-ui,sans-serif;font-size:15px;line-height:1.65;overflow-wrap:break-word;max-width:100%}a{color:#58a6ff}table{max-width:100%}td,th{overflow-wrap:anywhere}pre{white-space:pre-wrap;overflow-wrap:anywhere;max-width:100%}img{max-width:100%;height:auto}';
  // Legibility rules for the override, learned from real newsletters:
  // - never `color: inherit` in the universal rule: a nested element that the
  //   email painted dark over its own light background inherits a dark parent
  //   color instead of the lifted one; force the light color directly.
  // - keep white/very-light backgrounds as the sender set them ONLY when the
  //   text over them is already light; simpler and safer: keep backgrounds
  //   transparent but make EVERY text light, so dark-on-dark cannot happen.
  // - preserve underline decorations and drop only heavy shadows.
  const darkOverride =
    '@layer pigeon-dark-email{html{color-scheme:dark!important}body{color:#e6edf3!important}*,:before,:after{color:#e6edf3!important;-webkit-text-fill-color:currentColor!important;filter:none!important;opacity:1!important;background-color:transparent!important;background-image:none!important;border-color:rgba(255,255,255,.18)!important;box-shadow:none!important}a{color:#6cb2ff!important}a *{color:#6cb2ff!important}:where(a[style*="padding"],a[style*="inline-block"]){background-color:rgba(108,178,255,.12)!important;border:1px solid rgba(108,178,255,.5)!important;border-radius:4px!important}input,textarea,select{background:rgba(255,255,255,.08)!important;color:#e6edf3!important}img,svg,video,canvas{background-color:transparent!important}td,th{border-color:rgba(255,255,255,.18)!important}blockquote{border-left:3px solid rgba(255,255,255,.3)!important;color:#c9d1d9!important}hr{border-color:rgba(255,255,255,.18)!important}}';

  const styles = scheme === 'dark' ? darkBase + darkOverride : lightBase;
  // The sandbox keeps the frame origin opaque, so the parent cannot measure
  // the document; this bootstrap is the only script the frame ships (the
  // sanitizer strips sender scripts and handlers) and reports the rendered
  // height and reading fraction. It is the fixed constant the webmail policy
  // allowlists by hash; see `EMAIL_FRAME_REPORTER`.
  const heightScript = `<script>${EMAIL_FRAME_REPORTER}</script>`;
  return [
    '<!doctype html>',
    `<html dir="auto" lang="${documentLang}"><head>`,
    '<meta charset="utf-8">',
    `<meta http-equiv="Content-Security-Policy" content="${csp}">`,
    '<base target="_blank">',
    `<style>${styles}</style>`,
    emailCss.length > 0 ? `<style>${canvasCss}</style>` : '',
    keepCss.length > 0 ? `<style>@layer pigeon-dark-email{${keepCss}}</style>` : '',
    heightScript,
    '</head><body>',
    cleanedBody,
    '</body></html>',
  ].join('');
}

/** `Name <address>` → readable name, falling back to the address. */
export function displayName(from: string): string {
  const match = /^\s*"?([^"<]*)"?\s*<([^>]+)>\s*$/.exec(from);
  if (match !== null) {
    const name = (match[1] ?? '').trim();
    return name.length > 0 ? name : (match[2] ?? from);
  }
  return from;
}

/**
 * Elements removed outright before any attribute is inspected.
 *
 * `svg`, `math` and `template` are namespace-confusion vehicles for mutation
 * XSS (Gitea #26): their content is parsed by different rules than the HTML
 * body, so a fragment that looked inert through one parse can re-parse into an
 * active handler. Nothing in plain HTML email editing needs them — the reader
 * already renders message bodies in a sandboxed frame, and the compose editor
 * edits HTML.
 *
 * `meta`, `link`, `base` and `form` are navigation and form machinery, not
 * mail content (Gitea #119): a `<meta http-equiv="refresh">` after body
 * content stays in `<body>` and IS honoured by browsers, so a single mail
 * navigated the sandboxed reader to the sender's URL before the "Load images"
 * gate could run (read receipt without consent, then a phishing page inside
 * the reader chrome). `link` fetches a remote stylesheet, `base` rewrites
 * every relative link, and `form` collects credentials.
 */
const DROPPED_ELEMENTS =
  'script, iframe, object, embed, svg, math, template, noscript, noembed, xmp, plaintext, meta, link, base, form';

/**
 * How many parse → walk → serialize rounds a fragment may take before the
 * sanitizer gives up. Convergence is normally reached in two; the cap only
 * bounds a pathological input so the function always terminates.
 */
const SANITIZE_ROUNDS = 3;

/** One parse → walk → serialize pass. */
function sanitizeOnce(html: string): string {
  const parsed = new DOMParser().parseFromString(html, 'text/html');
  parsed.querySelectorAll(DROPPED_ELEMENTS).forEach((node) => {
    node.remove();
  });
  parsed.querySelectorAll('*').forEach((node) => {
    for (const attribute of Array.from(node.attributes)) {
      const name = attribute.name.toLowerCase();
      if (name.startsWith('on')) {
        node.removeAttribute(attribute.name);
        continue;
      }
      // URL-bearing attributes: a `javascript:`/`data:` URI would run in the
      // frame if it survived — the sandbox, the frame CSP and the webmail
      // policy are layers behind this sanitizer, never a substitute for it —
      // so the frame must never carry them. Schemes are matched AFTER stripping
      // control characters and whitespace (browsers ignore them inside the
      // scheme: java\tscript: runs like javascript:).
      if (
        (name === 'href' || name === 'src' || name === 'xlink:href' || name === 'action' || name === 'formaction') &&
        /^(javascript|vbscript|data):(?!image\/(png|jpe?g|gif|webp|bmp);base64,)/i.test(
          attribute.value.replace(/[\u0000-\u0020]+/g, ''),
        )
      ) {
        node.removeAttribute(attribute.name);
      }
    }
  });
  return parsed.body.innerHTML;
}

/**
 * Strip everything from an HTML fragment that must never reach a
 * `contentEditable` sink: `<script>`, the embedding/plugin elements, the
 * namespace-confusion elements and every inline `on*` handler.
 *
 * Why: an account is shared by several actors (a human and one or more agents),
 * so template and draft HTML returned by the API is other people's input. A
 * stored `<img onerror=…>` must not run in whichever browser opens that draft
 * next, so the HTML is cleaned where it is injected, not where it is stored.
 *
 * The returned string is re-parsed by the browser at the sink, so a single
 * pass is not enough: sanitizing, serializing and re-parsing can resurrect a
 * construct the first walk removed (mutation XSS, Gitea #26). The output is
 * therefore re-sanitized until it stops changing, with [`SANITIZE_ROUNDS`] as
 * the termination bound — a fragment that never stabilizes still returns the
 * most recently walked serialization instead of looping forever.
 */
export function sanitizeEmailHtml(html: string): string {
  let current = html;
  for (let round = 0; round < SANITIZE_ROUNDS; round += 1) {
    const next = sanitizeOnce(current);
    if (next === current) {
      // A fixed point: re-parsing this string cannot change it again.
      return next;
    }
    current = next;
  }
  return current;
}

/** Whether the (sanitized) html references remote content: drives the
 *  load-images banner, which should not promise an action for mail that
 *  ships no remote references at all. */
export function hasRemoteContent(html: string): boolean {
  return /(?:\bsrc|\bbackground|\bsrcset)\s*=\s*["']?\s*(?:https?:)?\/\//i.test(html);
}

/** Best-effort RFC 2047 encoded-word decoder for display. Mail stored
 *  before the server-side decoder exists (and any provider quirk it may
 *  not cover) still shows readable subjects instead of `=?UTF-8?B?...?=`.
 *  Mirrors the ingest-side decoder: B/Q payloads in UTF-8/ASCII/ISO-8859-1,
 *  adjacent-word whitespace collapsed, unknown words verbatim. */
export function decodeMimeWords(value: string): string {
  let out = '';
  let rest = value;
  let pendingEncoded = false;
  while (rest.includes('=?')) {
    const start = rest.indexOf('=?');
    const prose = rest.slice(0, start);
    if (prose.length > 0 && !(pendingEncoded && /^\s+$/.test(prose))) {
      out += prose;
    }
    pendingEncoded = false;
    const word = decodeOneWord(rest.slice(start));
    if (word === null) {
      out += '=?';
      rest = rest.slice(start + 2);
      continue;
    }
    const [decoded, consumed] = word;
    if (decoded !== null) {
      out += decoded;
      pendingEncoded = true;
    } else {
      out += rest.slice(start, start + consumed);
    }
    rest = rest.slice(start + consumed);
    // A doubly-terminated word (`...?=?=`) leaves a stray terminator; after a
    // decoded word it can only be that artifact, never real prose.
    if (decoded !== null && rest.startsWith('?=')) {
      rest = rest.slice(2);
    }
  }
  return out + rest;
}

function decodeOneWord(text: string): [string | null, number] | null {
  if (!text.startsWith('=?')) {
    return null;
  }
  const rest = text.slice(2);
  const charsetEnd = rest.indexOf('?');
  if (charsetEnd <= 0) {
    return null;
  }
  const charset = rest.slice(0, charsetEnd);
  if (charset.length > 50 || charset.includes(' ')) {
    return null;
  }
  const encoding = rest[charsetEnd + 1]?.toLowerCase();
  if (encoding !== 'b' && encoding !== 'q') {
    return null;
  }
  if (rest[charsetEnd + 2] !== '?') {
    return null;
  }
  const payloadStart = charsetEnd + 3;
  const payloadEnd = rest.indexOf('?=', payloadStart);
  if (payloadEnd < 0) {
    return null;
  }
  const payload = rest.slice(payloadStart, payloadEnd);
  // Consumed counts the full `=?charset?enc?payload?=` span, measured from
  // `text` (which starts with `=?`), so the caller can slice `text` by it.
  const consumed = 2 + charsetEnd + 1 + 1 + 1 + (payloadEnd - payloadStart) + 2;

  let bytes: Uint8Array;
  if (encoding === 'b') {
    try {
      bytes = Uint8Array.from(atob(payload), (character) => character.charCodeAt(0));
    } catch {
      return [null, consumed];
    }
  } else {
    try {
      bytes = decodeQPayload(payload);
    } catch {
      return [null, consumed];
    }
  }

  const name = charset.toLowerCase();
  if (name === 'utf-8' || name === 'utf8' || name === 'us-ascii' || name === 'ascii') {
    try {
      return [new TextDecoder('utf-8').decode(bytes), consumed];
    } catch {
      return [null, consumed];
    }
  }
  if (name === 'iso-8859-1' || name === 'latin1' || name === 'windows-1252') {
    return [
      Array.from(bytes, (byte) => String.fromCharCode(byte)).join(''),
      consumed,
    ];
  }
  return [null, consumed];
}

function decodeQPayload(payload: string): Uint8Array {
  const out = new Array<number>(payload.length);
  let write = 0;
  for (let read = 0; read < payload.length; ) {
    const character = payload[read];
    if (character === '_') {
      out[write] = 32;
      read += 1;
    } else if (character === '=') {
      const hex = payload.slice(read + 1, read + 3);
      if (hex.length !== 2 || /[^0-9a-fA-F]/.test(hex)) {
        throw new Error('bad q escape');
      }
      out[write] = Number.parseInt(hex, 16);
      read += 3;
    } else {
      out[write] = payload.charCodeAt(read);
      read += 1;
    }
    write += 1;
  }
  return Uint8Array.from(out.slice(0, write));
}

/**
 * Human-readable byte size, the single formatter behind every size in the UI:
 * `512 B`, `12.4 kB`, `2.4 MB`.
 */
export function formatSize(bytes: number, lang?: string): string {
  const format = (value: number, digits: number): string =>
    new Intl.NumberFormat(lang, { maximumFractionDigits: digits }).format(value);
  if (bytes < 1024) {
    return `${format(bytes, 0)} B`;
  }
  if (bytes < 1024 * 1024) {
    return `${format(bytes / 1024, 1)} kB`;
  }
  return `${format(bytes / (1024 * 1024), 1)} MB`;
}

/** `Name <address>` → `address`. */
export function emailAddress(from: string): string {
  const match = /<([^>]+)>/.exec(from);
  return (match?.[1] ?? from).trim();
}

export function initials(name: string): string {
  const source = displayName(name);
  const parts = source
    .split(/[\s._@-]+/)
    .filter((part) => part.length > 0)
    .slice(0, 2);
  if (parts.length === 0) {
    return '?';
  }
  return parts.map((part) => part.charAt(0).toUpperCase()).join('');
}

/** Stable hue for the avatar tint, so a sender keeps the same colour. */
export function avatarHue(seed: string): number {
  let hash = 0;
  for (let index = 0; index < seed.length; index += 1) {
    hash = (hash * 31 + seed.charCodeAt(index)) % 360;
  }
  return hash;
}

// ------------------------------------------------------------- Templates

export async function fetchTemplates(key: string | null): Promise<Template[]> {
  return request<Template[]>(key, '/v1/templates');
}

export async function createTemplate(
  key: string | null,
  tpl: { name: string; description?: string; subject?: string; html?: string; text?: string },
): Promise<Template> {
  return request<Template>(key, '/v1/templates', {
    method: 'POST',
    body: JSON.stringify(tpl),
  });
}

export async function deleteTemplate(key: string | null, id: string): Promise<void> {
  await request<void>(key, `/v1/templates/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

export async function testSendTemplate(
  key: string | null,
  id: string,
  to: string[],
  variables: Record<string, string>,
): Promise<SendAccepted> {
  return request<SendAccepted>(key, `/v1/templates/${encodeURIComponent(id)}/test-send`, {
    method: 'POST',
    body: JSON.stringify({ to, variables }),
  });
}

// ------------------------------------------------------------- Drafts

/** Drafts of the account, newest save first, one page at a time. */
export async function fetchDrafts(
  key: string | null,
  limit = 100,
  offset = 0,
): Promise<DraftPage> {
  const paging = offset > 0 ? `&offset=${offset}` : '';
  return request<DraftPage>(key, `/v1/drafts?limit=${limit}${paging}`);
}

export async function createDraft(key: string | null, draft: DraftPayload): Promise<DraftView> {
  return request<DraftView>(key, '/v1/drafts', {
    method: 'POST',
    body: JSON.stringify(draft),
  });
}

export async function updateDraft(
  key: string | null,
  id: string,
  draft: DraftPayload,
): Promise<DraftView> {
  return request<DraftView>(key, `/v1/drafts/${encodeURIComponent(id)}`, {
    method: 'PATCH',
    body: JSON.stringify(draft),
  });
}

export async function deleteDraft(key: string | null, id: string): Promise<void> {
  await request<void>(key, `/v1/drafts/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

/** Send a draft through the real send path; the draft is deleted server-side. */
export async function sendDraft(key: string | null, id: string): Promise<SendAccepted> {
  return request<SendAccepted>(key, `/v1/drafts/${encodeURIComponent(id)}/send`, {
    method: 'POST',
    body: JSON.stringify({}),
  });
}

// ------------------------------------------------------------- Domains

export async function fetchDomains(key: string | null): Promise<DomainView[]> {
  return request<DomainView[]>(key, '/v1/domains');
}

export async function fetchDomainDns(key: string | null, id: string): Promise<DnsRecord[]> {
  return request<DnsRecord[]>(key, `/v1/domains/${encodeURIComponent(id)}/dns`);
}

// ------------------------------------------------------------- Suppressions

export async function fetchSuppressions(key: string | null, limit = 100): Promise<SuppressionEntry[]> {
  const page = await request<{ items: SuppressionEntry[] }>(
    key,
    `/v1/suppressions?limit=${limit}`,
  );
  return page.items;
}

export async function addSuppressions(
  key: string | null,
  addresses: string[],
  reason: 'manual' | 'bounce' | 'complaint',
): Promise<void> {
  await request<void>(key, '/v1/suppressions', {
    method: 'POST',
    body: JSON.stringify({ addresses, reason }),
  });
}

export async function removeSuppression(key: string | null, address: string): Promise<void> {
  await request<void>(
    key,
    `/v1/suppressions/${encodeURIComponent(address)}`,
    { method: 'DELETE' },
  );
}

// ------------------------------------------------------------- Organizations (multi-tenant)

/** Role inside an organization. `owner` is transferred by patching a member, never invited. */
export type OrgRole = 'owner' | 'admin' | 'member';

/** An organization the account belongs to (`GET /v1/orgs`). */
export interface OrgView {
  id: number;
  name: string;
  created_at: string;
  /** The caller's own role. Only the "my organizations" listing sends it. */
  role?: OrgRole;
}

/** One account of an organization. One account is one mailbox, never merged. */
export interface OrgMemberView {
  account_id: number;
  email: string;
  /** Human name; empty when nobody has set one. */
  display_name: string;
  role: OrgRole;
  created_at?: string;
  /** Not emitted by the v0.1 API — kept optional so a status cell appears if it ever is. */
  status?: string;
}

/** A freshly created member plus the one-time bootstrap token they log in with. */
export interface OrgMemberCreated {
  member: OrgMemberView;
  bootstrap_token: string;
}

/** An invitation to join an organization. The plaintext token is never listed. */
export interface InvitationView {
  id: number;
  email: string;
  role: OrgRole;
  invited_by: number;
  created_at: string;
  expires_at: string;
  accepted_at?: string;
}

/** An invitation plus its one-time token: this is the only response that carries it. */
export interface InvitationCreated {
  invitation: InvitationView;
  token: string;
}

/** What happens to unknown local parts of a managed domain. */
export type CatchallAction = 'route' | 'discard';

/** One account holding a catch-all, with its own pause switch. */
export interface CatchallAssignment {
  account_id: number;
  email?: string;
  /** True suspends only this member's copy. */
  paused: boolean;
  created_at?: string;
}

/**
 * The domain-level catch-all decision plus who receives a routed copy.
 *
 * The rule is the decision; the recipients are assignments, several per domain.
 */
export interface CatchallRuleView {
  domain: string;
  action: CatchallAction;
  assignments?: CatchallAssignment[];
  created_at: string;
}

/** One account that may send as an alias and receives a copy of its mail. */
export interface AliasAssignment {
  account_id: number;
  email?: string;
  created_at?: string;
}

/**
 * A sender alias: a secondary address on a served domain that owns no mailbox.
 *
 * Mail to it is copied into every assignee's inbox, and every assignee may send
 * as it.
 */
export interface AliasView {
  id: number;
  address: string;
  domain: string;
  assignments: AliasAssignment[];
  created_at: string;
}

export async function createOrg(key: string | null, name: string): Promise<OrgView> {
  return request<OrgView>(key, '/v1/orgs', {
    method: 'POST',
    body: JSON.stringify({ name }),
  });
}

export async function fetchMyOrgs(key: string | null): Promise<OrgView[]> {
  return request<OrgView[]>(key, '/v1/orgs');
}

export async function fetchOrgMembers(key: string | null, orgId: number): Promise<OrgMemberView[]> {
  return request<OrgMemberView[]>(key, `/v1/orgs/${orgId}/members`);
}

/**
 * Create an account inside the organization.
 *
 * The API answers with a bootstrap token: the member logs in with their address
 * and that token as the code. It is shown once and only its hash is stored.
 */
export async function createMember(
  key: string | null,
  orgId: number,
  email: string,
  displayName: string,
  role: Exclude<OrgRole, 'owner'>,
): Promise<OrgMemberCreated> {
  const name = displayName.trim();
  return request<OrgMemberCreated>(key, `/v1/orgs/${orgId}/members`, {
    method: 'POST',
    body: JSON.stringify({ email, role, ...(name.length > 0 ? { display_name: name } : {}) }),
  });
}

/** Change a role and/or a display name. At least one field must be present. */
export async function patchMember(
  key: string | null,
  orgId: number,
  accountId: number,
  patch: { role?: OrgRole; display_name?: string },
): Promise<OrgMemberView> {
  return request<OrgMemberView>(key, `/v1/orgs/${orgId}/members/${accountId}`, {
    method: 'PATCH',
    body: JSON.stringify(patch),
  });
}

/** Mint a one-time invitation token. Nothing is emailed: the admin delivers it. */
export async function createInvitation(
  key: string | null,
  orgId: number,
  email: string,
  role: Exclude<OrgRole, 'owner'>,
): Promise<InvitationCreated> {
  return request<InvitationCreated>(key, `/v1/orgs/${orgId}/invitations`, {
    method: 'POST',
    body: JSON.stringify({ email, role }),
  });
}

export async function fetchInvitations(
  key: string | null,
  orgId: number,
): Promise<InvitationView[]> {
  return request<InvitationView[]>(key, `/v1/orgs/${orgId}/invitations`);
}

/** Revoke an invitation: the token stops working. */
export async function deleteInvitation(
  key: string | null,
  orgId: number,
  invitationId: number,
): Promise<void> {
  await request<void>(key, `/v1/orgs/${orgId}/invitations/${invitationId}`, {
    method: 'DELETE',
  });
}

/** Redeem an invitation token against the authenticated account (burns it). */
export async function acceptInvitation(key: string | null, token: string): Promise<OrgView> {
  return request<OrgView>(key, '/v1/invitations/accept', {
    method: 'POST',
    body: JSON.stringify({ token }),
  });
}

/**
 * Set what happens to unknown local parts of `domain`.
 *
 * Only the domain-level decision travels here: the recipients are assignments
 * (`assignCatchall`), so flipping the action never forgets who was receiving.
 */
export async function setCatchall(
  key: string | null,
  domain: string,
  action: CatchallAction,
): Promise<CatchallRuleView> {
  return request<CatchallRuleView>(key, `/v1/catchall/${encodeURIComponent(domain)}`, {
    method: 'PUT',
    body: JSON.stringify({ action }),
  });
}

/** `mine` narrows the listing to the catch-alls the caller holds. */
export async function fetchCatchalls(
  key: string | null,
  mine = false,
): Promise<CatchallRuleView[]> {
  return request<CatchallRuleView[]>(key, mine ? '/v1/catchall?mine=1' : '/v1/catchall');
}

/** Remove a rule and its assignees, restoring the `550` for unknown local parts. */
export async function deleteCatchall(key: string | null, domain: string): Promise<void> {
  await request<void>(key, `/v1/catchall/${encodeURIComponent(domain)}`, { method: 'DELETE' });
}

/** Give one mailbox a copy of the domain's catch-all mail (owner/admin). */
export async function assignCatchall(
  key: string | null,
  domain: string,
  accountId: number,
): Promise<CatchallRuleView> {
  return request<CatchallRuleView>(key, `/v1/catchall/${encodeURIComponent(domain)}/assign`, {
    method: 'POST',
    body: JSON.stringify({ account_id: accountId }),
  });
}

/** Stop one mailbox receiving that copy (owner/admin). */
export async function unassignCatchall(
  key: string | null,
  domain: string,
  accountId: number,
): Promise<void> {
  await request<void>(
    key,
    `/v1/catchall/${encodeURIComponent(domain)}/assign/${accountId}`,
    { method: 'DELETE' },
  );
}

/** The admin force: pause or resume somebody else's copy (owner/admin). */
export async function patchCatchallAssignment(
  key: string | null,
  domain: string,
  accountId: number,
  paused: boolean,
): Promise<CatchallAssignment> {
  return request<CatchallAssignment>(
    key,
    `/v1/catchall/${encodeURIComponent(domain)}/assignments/${accountId}`,
    { method: 'PATCH', body: JSON.stringify({ paused }) },
  );
}

/** Pause the caller's own copy. `domain` is required when they hold several. */
export async function pauseMyCatchall(
  key: string | null,
  domain?: string,
): Promise<CatchallAssignment> {
  return request<CatchallAssignment>(key, '/v1/catchall/me/pause', {
    method: 'POST',
    body: JSON.stringify(domain !== undefined ? { domain } : {}),
  });
}

/** Resume the caller's own copy. */
export async function resumeMyCatchall(
  key: string | null,
  domain?: string,
): Promise<CatchallAssignment> {
  return request<CatchallAssignment>(key, '/v1/catchall/me/resume', {
    method: 'POST',
    body: JSON.stringify(domain !== undefined ? { domain } : {}),
  });
}

// ------------------------------------------------------------- Sender aliases

/**
 * The aliases the caller may send as.
 *
 * `mine` asks for the caller's own list only, which is what the compose From menu
 * offers; without it an owner/admin receives every alias of the deployment.
 */
export async function fetchAliases(key: string | null, mine = false): Promise<AliasView[]> {
  return request<AliasView[]>(key, mine ? '/v1/aliases?mine=1' : '/v1/aliases');
}

/** Claim a free address on a served domain (owner/admin). */
export async function createAlias(key: string | null, address: string): Promise<AliasView> {
  return request<AliasView>(key, '/v1/aliases', {
    method: 'POST',
    body: JSON.stringify({ address }),
  });
}

/** Delete an alias and every assignment to it (owner/admin). */
export async function deleteAlias(key: string | null, id: number): Promise<void> {
  await request<void>(key, `/v1/aliases/${id}`, { method: 'DELETE' });
}

/** Share the alias with one account (owner/admin). */
export async function assignAlias(
  key: string | null,
  id: number,
  accountId: number,
): Promise<AliasView> {
  return request<AliasView>(key, `/v1/aliases/${id}/assign`, {
    method: 'POST',
    body: JSON.stringify({ account_id: accountId }),
  });
}

/** Stop one account sending as the alias and receiving its mail (owner/admin). */
export async function unassignAlias(
  key: string | null,
  id: number,
  accountId: number,
): Promise<AliasView> {
  return request<AliasView>(key, `/v1/aliases/${id}/unassign`, {
    method: 'POST',
    body: JSON.stringify({ account_id: accountId }),
  });
}

// ------------------------------------------------------------- Sessions & 2FA (PR #21)

/** Login: email (+ TOTP/recovery code when 2FA is active). Session cookie is set by the server. */
export interface LoginResult {
  session_id: string;
  expires_at: string;
}

export async function login(email: string, code?: string): Promise<LoginResult> {
  const response = await fetch('/v1/auth/login', {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, ...(code ? { code } : {}) }),
  });
  if (response.status === 403) {
    const problem = await response.json().catch(() => null);
    throw new TwoFaRequiredError(problem?.title ?? '2FA required');
  }
  if (!response.ok) {
    throw new Error(`login failed: ${response.status}`);
  }
  return response.json() as Promise<LoginResult>;
}

export class TwoFaRequiredError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'TwoFaRequiredError';
  }
}

export async function logout(): Promise<void> {
  await fetch('/v1/auth/logout', { method: 'POST', credentials: 'same-origin' });
}

export interface TotpEnrollment {
  secret_base32: string;
  otpauth_uri: string;
}

export async function enroll2fa(): Promise<TotpEnrollment> {
  const response = await fetch('/v1/account/2fa/enroll', {
    method: 'POST',
    credentials: 'same-origin',
  });
  if (!response.ok) throw new Error(`enroll failed: ${response.status}`);
  return response.json() as Promise<TotpEnrollment>;
}

export async function activate2fa(code: string): Promise<string[]> {
  const response = await fetch('/v1/account/2fa/activate', {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ code }),
  });
  if (!response.ok) throw new Error(`activate failed: ${response.status}`);
  const data = (await response.json()) as { recovery_codes: string[] };
  return data.recovery_codes;
}

export async function verify2fa(code: string): Promise<void> {
  const response = await fetch('/v1/account/2fa/verify', {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ code }),
  });
  if (!response.ok) throw new Error(`verify failed: ${response.status}`);
}

export async function disable2fa(code: string): Promise<void> {
  const response = await fetch('/v1/account/2fa/disable', {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ code }),
  });
  if (!response.ok) throw new Error(`disable failed: ${response.status}`);
}

/**
 * Ask the server whether the HttpOnly session cookie is valid.
 *
 * `document.cookie` never exposes HttpOnly cookies, so the old localStorage
 * check was always false after a reload (jd-judge JD-A-003). This returns the
 * server's verdict instead.
 */
export async function hasSession(): Promise<boolean> {
  try {
    const response = await fetch('/v1/auth/check', { credentials: 'same-origin' });
    return response.status === 204;
  } catch {
    return false;
  }
}


// ------------------------------------------------------------- Folders / read state (PR #20)

export async function patchMessage(
  key: string | null,
  id: string,
  patch: { folder?: MailFolder; read?: boolean },
): Promise<void> {
  await request<void>(key, `/v1/messages/${encodeURIComponent(id)}`, {
    method: 'PATCH',
    body: JSON.stringify(patch),
  });
}

export async function deleteMessage(key: string | null, id: string): Promise<void> {
  await request<void>(key, `/v1/messages/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

export async function emptyTrash(key: string | null): Promise<number> {
  const result = await request<{ deleted: number }>(key, '/v1/messages/empty-trash', {
    method: 'POST',
  });
  return result.deleted;
}

/**
 * Fetch one attachment's bytes from the authenticated message route.
 *
 * The route is session- or key-authenticated like every other read, and the
 * caller hands the blob to `downloadBlob` with the filename the server stored.
 *
 * `?sealed=false` is what makes the download usable: the route defaults to the
 * sealed envelope — scope `read`, metadata plus ciphertext — so without the flag
 * the browser saves the ciphertext. It is the same flag the message reader uses
 * for bodies, and it needs scope `decrypt`, which is a tier of its own and not
 * another meaning of `full`: a `read`-only key gets `403` on it, while a session
 * satisfies every scope, which is what the webmail carries.
 *
 * The response is read as a stream (Gitea #30): the old single `blob()` await
 * left a large attachment behind an inert row with no progress and no way out.
 * `onProgress` ticks per chunk, `signal` cancels the transfer, and an abort
 * rejects with the runtime's `AbortError` unchanged so the caller can tell a
 * cancel from a failure.
 */
export interface AttachmentFetchOptions {
  /** Called per chunk with the bytes so far; `totalBytes` is null without a Content-Length. */
  onProgress?: (bytesReceived: number, totalBytes: number | null) => void;
  /** Cancels the transfer; the rejection keeps the `AbortError` name. */
  signal?: AbortSignal;
}

export async function fetchAttachment(
  key: string | null,
  messageId: string,
  attachmentId: string,
  options: AttachmentFetchOptions = {},
): Promise<Blob> {
  const response = await fetch(
    `/v1/messages/${encodeURIComponent(messageId)}/attachments/${encodeURIComponent(attachmentId)}?sealed=false`,
    {
      headers: key !== null && key.length > 0 ? { Authorization: `Bearer ${key}` } : {},
      signal: options.signal,
    },
  );
  if (!response.ok) {
    throw new ApiError(
      'attachment failed',
      response.status,
      'http-error',
      parseRetryAfter(response.headers.get('Retry-After')),
    );
  }
  const declared = response.headers.get('Content-Length');
  const parsed = declared === null ? Number.NaN : Number.parseInt(declared, 10);
  const totalBytes = Number.isFinite(parsed) ? parsed : null;
  const stream = response.body;
  if (stream === null || stream === undefined) {
    // A response without a stream (a test double, an older runtime): the blob is
    // the only way in and progress degrades to a single final tick.
    const blob = await response.blob();
    options.onProgress?.(blob.size, totalBytes ?? blob.size);
    return blob;
  }
  const reader = stream.getReader();
  const chunks: BlobPart[] = [];
  let received = 0;
  for (;;) {
    // An abort makes this read reject with `AbortError`; it is deliberately not
    // caught — the caller decides that a cancelled download is not a failure.
    const { done, value } = await reader.read();
    if (done) {
      break;
    }
    if (value === undefined) {
      continue;
    }
    chunks.push(value);
    received += value.byteLength;
    options.onProgress?.(received, totalBytes);
  }
  return new Blob(chunks, { type: response.headers.get('Content-Type') ?? '' });
}

/* Backups ---------------------------------------------------------- */

/**
 * Fetch one message's original RFC822 document (the export endpoint).
 * Selection backups concatenate these client-side into one mbox archive.
 */
export async function fetchMessageEml(key: string | null, id: string): Promise<Uint8Array<ArrayBuffer>> {
  const response = await fetch(`/v1/messages/${encodeURIComponent(id)}/export`, {
    headers: key !== null && key.length > 0 ? { Authorization: `Bearer ${key}` } : {},
  });
  if (!response.ok) {
    // `Retry-After` rides along: the selection runner waits out a rate-limit
    // window instead of walking straight back into it.
    throw new ApiError(
      'export failed',
      response.status,
      'http-error',
      parseRetryAfter(response.headers.get('Retry-After')),
    );
  }
  return new Uint8Array(await response.arrayBuffer()) as Uint8Array<ArrayBuffer>;
}

/**
 * Selection backup throttle: three requests in flight, matched to the
 * documented 10 req/s limiter (a burst of 100 is mostly 429s).
 */
export const EXPORT_CONCURRENCY = 3;

/** One retry for a rate-limited export, after the limiter's window refills. */
export const EXPORT_RETRY_DELAY_MS = 1200;

/**
 * How many archive bytes a selection backup keeps in memory (Gitea #29).
 *
 * The documents are escaped into their mbox parts as they arrive and the raw
 * response bytes are dropped, so this cap bounds the RETAINED archive bytes —
 * one copy of the archive. It is not the whole footprint of the run: the escape
 * transposes the input document through one right-sized output buffer (≈2× the
 * document transiently — the count pass allocates nothing), and `new Blob(parts)`
 * copies the retained bytes once more when the file is assembled. Both are
 * per-document and bounded by the largest selected message, not by this cap.
 * Above it the export stops fetching and hands back the partial archive instead
 * of growing until the tab dies.
 */
export const EXPORT_MAX_RETAINED_BYTES = 512 * 1024 * 1024;

export interface SelectionExportOptions {
  concurrency?: number;
  retryDelayMs?: number;
  /** Bytes the archive may retain; tests pass a tiny cap to exercise it. */
  maxRetainedBytes?: number;
}

export interface SelectionExportResult {
  /** Documents that made it into the archive. */
  exported: number;
  /** Ids the server never handed over, in selection order. */
  failed: string[];
  /** True when the cap stopped the run before every selected id was fetched. */
  capped: boolean;
  /** Bytes the archive holds — the only document bytes retained at the end. */
  bytesRetained: number;
}

/** Hand bytes to the browser as a file download. */
export function downloadBlob(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  anchor.click();
  // The anchor click keeps a reference in most browsers even after revoke;
  // deferring it avoids the race where the download aborts mid-start.
  window.setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

/* Attachment previews (Gitea #188) ---------------------------------- */

/**
 * Largest attachment the reader renders inline.
 *
 * A preview is a convenience, and every supported format needs its bytes in
 * memory (pdfjs parses the document, mammoth unzips it, markdown-it walks the
 * text) before anything is painted. Above this the row stays download-only: a
 * 25 MB preview would block the reader for seconds to show something the user
 * can open in the app that owns the format.
 */
export const PREVIEW_MAX_BYTES = 20 * 1024 * 1024;

/** Longest text a preview renders (JSON/CSV/log dumps are machine output). */
export const PREVIEW_TEXT_MAX_CHARS = 512 * 1024;

/** PDF pages a preview renders; the rest stay unrendered behind a note. */
export const PREVIEW_PAGE_CAP = 20;

/**
 * Rows and columns a tabular preview paints, CSV and spreadsheet alike.
 *
 * Enough to recognise the sheet, not enough to build an unbounded table from a
 * hostile export: 500 x 40 cells is already more than anyone reads in a reader.
 */
export const PREVIEW_TABLE_MAX_ROWS = 500;
export const PREVIEW_TABLE_MAX_COLUMNS = 40;

/**
 * What a preview can render, derived from the stored filename.
 *
 * `null` (nothing here matches) is the download-only answer.
 */
export type PreviewKind = 'pdf' | 'docx' | 'markdown' | 'text' | 'csv' | 'sheet' | 'image';

/**
 * Extension → kind, and nothing else.
 *
 * The message payload carries no MIME type for attachments (`AttachmentMeta`
 * is id/filename/size), so dispatch is by extension. That is a choice about
 * RENDERING, never about trust: every renderer below treats the bytes as
 * hostile input, so a `.pdf` that is really HTML fails to parse instead of
 * executing. `xlsx`/`xls` are read by the vendored SheetJS (a CDN tarball
 * pinned by version and integrity, never the npm package, which is frozen at
 * vulnerable 0.18.5). `ppt`/`pptx` are deliberately absent: no vetted renderer
 * means download only (see the note in `AttachmentPreview.tsx`).
 */
const PREVIEW_EXTENSIONS: Record<PreviewKind, readonly string[]> = {
  pdf: ['pdf'],
  docx: ['docx'],
  markdown: ['md', 'markdown'],
  text: ['txt', 'log', 'json'],
  csv: ['csv', 'tsv'],
  sheet: ['xlsx', 'xls'],
  image: ['png', 'jpg', 'jpeg', 'gif', 'webp', 'bmp', 'svg'],
};

/** Lowercase extension of a stored filename, without the dot ('' for none). */
export function attachmentExtension(filename: string): string {
  const dot = filename.lastIndexOf('.');
  return dot < 0 || dot === filename.length - 1 ? '' : filename.slice(dot + 1).toLowerCase();
}

/** Which renderer (if any) the reader may use for this filename. */
export function previewKindFor(filename: string): PreviewKind | null {
  const extension = attachmentExtension(filename);
  if (extension.length === 0) {
    return null;
  }
  for (const kind of Object.keys(PREVIEW_EXTENSIONS) as PreviewKind[]) {
    if (PREVIEW_EXTENSIONS[kind].includes(extension)) {
      return kind;
    }
  }
  return null;
}

/** Whether the reader offers a "View" toggle for this attachment at all. */
export function canPreviewAttachment(attachment: { filename: string; size: number }): boolean {
  return previewKindFor(attachment.filename) !== null && attachment.size <= PREVIEW_MAX_BYTES;
}

/**
 * Content-Security-Policy of a rendered preview document.
 *
 * `default-src 'none'` is the whole point: a preview renders local bytes and
 * may reference nothing — no remote image, no font, no stylesheet, no frame.
 * `style-src 'unsafe-inline'` covers the base sheet `buildPreviewFrame` embeds
 * (the webmail policy already allows it); everything the attachment itself
 * contributes is sanitized before it gets here.
 */
export const PREVIEW_FRAME_CSP =
  "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'";

/**
 * Build the sandboxed document a library-rendered preview (docx, markdown)
 * displays.
 *
 * The `bodyHtml` argument must already be sanitized (DOMPurify with the strict
 * allowlist lives in `AttachmentPreview.tsx`): this function only wraps it in
 * the policy and the base sheet. The document carries no script of its own, so
 * the frame is inert even before the sandbox attribute applies.
 */
export function buildPreviewFrame(bodyHtml: string, scheme: 'light' | 'dark' = 'light'): string {
  const ink = scheme === 'dark' ? 'color:#e8eaf1' : 'color:#24292f';
  const canvas = scheme === 'dark' ? 'background:#171a23' : 'background:#ffffff';
  const rule = scheme === 'dark' ? '#646e8c' : '#e5e7eb';
  const link = scheme === 'dark' ? '#ff9575' : '#cf4f2c';
  const base = [
    `html{${canvas};${ink}}`,
    'body{margin:0;padding:14px 16px;font-family:system-ui,sans-serif;font-size:13.5px;line-height:1.6;overflow-wrap:anywhere}',
    `a{color:${link}}`,
    'img{max-width:100%;height:auto}',
    'pre{white-space:pre-wrap;overflow-wrap:anywhere;background:transparent}',
    'code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12.5px}',
    `table{border-collapse:collapse;max-width:100%}td,th{border:1px solid ${rule};padding:4px 8px;text-align:left}`,
    'blockquote{margin:0 0 0 2px;padding-left:12px;border-left:2px solid ' + rule + '}',
    'h1,h2,h3,h4,h5,h6{line-height:1.25;margin:16px 0 8px}',
    'p,ul,ol,dl{margin:0 0 10px}',
  ].join('');
  return [
    '<!doctype html>',
    '<html dir="auto">',
    '<head>',
    '<meta charset="utf-8">',
    `<meta http-equiv="Content-Security-Policy" content="${PREVIEW_FRAME_CSP}">`,
    `<style>${base}</style>`,
    '</head>',
    '<body>',
    bodyHtml,
    '</body>',
    '</html>',
  ].join('');
}

/**
 * Split delimited text into rows of cells (RFC 4180 quoting).
 *
 * CSV is machine output: quoted cells may hold the delimiter, doubled quotes
 * (`""`) and embedded newlines, so splitting on the delimiter per line breaks
 * on the first real spreadsheet export. The parser is a single state machine
 * over the characters, bounded by `maxRows` so a pathological file cannot build
 * an unbounded table in memory. The delimiter is detected from the header line
 * (`,`, `;` or tab) because exports from locales with a decimal comma use `;`.
 */
export function parseDelimitedRows(
  text: string,
  options: { delimiter?: string; maxRows?: number } = {},
): string[][] {
  const maxRows = options.maxRows ?? 500;
  const delimiter = options.delimiter ?? detectDelimiter(text);
  const rows: string[][] = [];
  let row: string[] = [];
  let cell = '';
  let quoted = false;
  // A UTF-8 BOM is an encoding artefact, not part of the first header name.
  let index = text.charCodeAt(0) === 0xfeff ? 1 : 0;
  for (; index < text.length && rows.length < maxRows; index += 1) {
    const character = text[index];
    if (quoted) {
      if (character === '"') {
        if (text[index + 1] === '"') {
          cell += '"';
          index += 1;
        } else {
          quoted = false;
        }
      } else {
        cell += character;
      }
      continue;
    }
    if (character === '"' && cell.length === 0) {
      quoted = true;
      continue;
    }
    if (character === delimiter) {
      row.push(cell);
      cell = '';
      continue;
    }
    if (character === '\r') {
      continue;
    }
    if (character === '\n') {
      row.push(cell);
      cell = '';
      rows.push(row);
      row = [];
      continue;
    }
    cell += character;
  }
  if ((cell.length > 0 || row.length > 0) && rows.length < maxRows) {
    row.push(cell);
    rows.push(row);
  }
  return rows;
}

/** The delimiter the header line uses most (`,`, `;`, tab), `,` when tied. */
function detectDelimiter(text: string): string {
  const header = text.slice(0, text.indexOf('\n') < 0 ? text.length : text.indexOf('\n'));
  const counts: Array<[string, number]> = [
    [',', header.split(',').length - 1],
    [';', header.split(';').length - 1],
    ['\t', header.split('\t').length - 1],
  ];
  let best: [string, number] = [',', 0];
  for (const entry of counts) {
    if (entry[1] > best[1]) {
      best = entry;
    }
  }
  return best[0];
}

/** A cell's address, zero-based (what `sheetPreviewRows` walks). */
interface CellAddress {
  row: number;
  column: number;
}

/** `A1`, `$B$7` or `C3:E9`: the reference form an `!ref` carries. */
const CELL_ADDRESS = /^\$?([A-Za-z]+)\$?(\d+)$/;

/** Decode one cell reference, `null` when it is not one. */
function decodeCellAddress(reference: string): CellAddress | null {
  const match = CELL_ADDRESS.exec(reference.trim());
  if (match === null) {
    return null;
  }
  const [, letters, digits] = match;
  let column = 0;
  for (const character of letters.toUpperCase()) {
    column = column * 26 + (character.charCodeAt(0) - 64);
  }
  return { row: Number.parseInt(digits, 10) - 1, column: column - 1 };
}

/** Decode the `!ref` of a sheet into its top-left and bottom-right corners. */
function decodeCellRange(
  reference: string,
): { start: CellAddress; end: CellAddress } | null {
  const [first, second] = reference.split(':');
  const start = decodeCellAddress(first ?? '');
  if (start === null) {
    return null;
  }
  const end = second === undefined ? start : decodeCellAddress(second);
  if (end === null) {
    return null;
  }
  return {
    start: {
      row: Math.min(start.row, end.row),
      column: Math.min(start.column, end.column),
    },
    end: {
      row: Math.max(start.row, end.row),
      column: Math.max(start.column, end.column),
    },
  };
}

/** `0` → `A`, `26` → `AA`: the column letters of a cell address. */
function columnName(index: number): string {
  let name = '';
  let rest = index + 1;
  while (rest > 0) {
    const digit = (rest - 1) % 26;
    name = String.fromCharCode(65 + digit) + name;
    rest = Math.floor((rest - digit) / 26);
  }
  return name;
}

/** The one cell shape this reader touches (a structural subset of SheetJS's). */
interface SheetCell {
  t?: string;
  v?: unknown;
  w?: string;
}

/** Largest possible zip trailer: the 22-byte end record plus a 64 KiB comment. */
const ZIP_TRAILER_WINDOW = 22 + 0xffff;

/**
 * Whether `bytes` carry a zip end-of-central-directory record (`PK\x05\x06`).
 *
 * A `.xlsx` is a zip archive, and its end record is the structural proof the
 * archive is complete. The check exists because SheetJS 0.20.3 does not fail
 * fast on a truncated one: a 12-byte `PK\x03\x04` local header makes its zip
 * reader spin without ever returning (a download cut short, or a crafted file,
 * would stall the worker until its timeout instead of failing fast). The
 * record lives at most 22 bytes from the end plus a comment of up to 64 KiB,
 * so the scan is bounded by the trailer window rather than by the file size.
 */
export function hasZipEndRecord(bytes: Uint8Array): boolean {
  const start = Math.max(0, bytes.length - ZIP_TRAILER_WINDOW);
  for (let index = start; index + 4 <= bytes.length; index += 1) {
    if (
      bytes[index] === 0x50 &&
      bytes[index + 1] === 0x4b &&
      bytes[index + 2] === 0x05 &&
      bytes[index + 3] === 0x06
    ) {
      return true;
    }
  }
  return false;
}

/** What one sheet of a workbook renders as. */
export interface SheetPreview {
  rows: string[][];
  /** True when a cap (rows, columns or rendered characters) left data out. */
  truncated: boolean;
}

/**
 * Reduce one sheet of a workbook to the rows a table can paint.
 *
 * Bounded on four axes, all of them chosen before a single cell is read: the
 * sheet's `!ref` gives the used range, of which only
 * [`PREVIEW_TABLE_MAX_ROWS`] x [`PREVIEW_TABLE_MAX_COLUMNS`] cells are ever
 * addressed (a workbook declaring a million rows costs nothing here), and the
 * cell text a sheet contributes is capped at [`PREVIEW_TEXT_MAX_CHARS`] — the
 * same budget the CSV preview paints — so a workbook of enormous strings cannot
 * materialise megabytes of DOM. Any of the four leaving data out raises
 * `truncated`, which is what the truncation notice reports.
 *
 * Cells are read as **text**, never as markup: `w` is the formatted value the
 * parser already produced (dates, percentages, currency as Excel shows them).
 * SheetJS CE never evaluates a formula, and the component renders the strings
 * through React, so a cell spelling `<script>` stays characters.
 */
export function sheetPreviewRows(
  workbook: WorkBook,
  sheetName?: string,
  sheetIndex?: number,
): SheetPreview {
  // A duplicate sheet name collapses `workbook.Sheets` to one entry (SheetJS
  // keys it by name), so a crafted workbook with two identically named sheets
  // is only reachable by index: the caller reads one sheet at a time with
  // `opts.sheets = index` and names it by position. The name stays the
  // fallback for callers that only know the label.
  const index =
    sheetIndex !== undefined
      ? sheetIndex
      : sheetName !== undefined
        ? workbook.SheetNames.indexOf(sheetName)
        : 0;
  const name = workbook.SheetNames[index];
  // A name that is not in the workbook paints nothing instead of falling back
  // to the first sheet.
  const sheet =
    name === undefined || (sheetName !== undefined && sheetName !== name)
      ? undefined
      : workbook.Sheets[name];
  const reference = sheet?.['!ref'];
  const range = typeof reference === 'string' ? decodeCellRange(reference) : null;
  if (sheet === undefined || range === null) {
    // An empty sheet (and a sheet whose `!ref` is missing or unparsable):
    // nothing to paint, nothing hidden.
    return { rows: [], truncated: false };
  }
  const lastRow = Math.min(range.end.row, range.start.row + PREVIEW_TABLE_MAX_ROWS - 1);
  const lastColumn = Math.min(
    range.end.column,
    range.start.column + PREVIEW_TABLE_MAX_COLUMNS - 1,
  );
  let truncated = range.end.row > lastRow || range.end.column > lastColumn;
  const rows: string[][] = [];
  let rendered = 0;
  for (let row = range.start.row; row <= lastRow; row += 1) {
    const cells: string[] = [];
    let rowChars = 0;
    for (let column = range.start.column; column <= lastColumn; column += 1) {
      const cell = sheet[`${columnName(column)}${row + 1}`] as SheetCell | undefined;
      const raw = sheetCellText(cell);
      const text = raw.slice(0, PREVIEW_TEXT_MAX_CHARS);
      if (text.length < raw.length) {
        truncated = true;
      }
      cells.push(text);
      rowChars += text.length;
    }
    // The character budget applies to every row, the first one included: a
    // header row made of enormous cells is as much a reason to stop as any
    // other, and skipping it would let a sheet paint 512 KiB of cells the
    // budget says it cannot afford. Truncation is reported either way, so the
    // reader is never shown a shorter table that claims to be complete.
    if (rendered + rowChars > PREVIEW_TEXT_MAX_CHARS) {
      truncated = true;
      break;
    }
    rendered += rowChars;
    rows.push(cells);
  }
  return { rows, truncated };
}

/** The text of one cell: the formatted value when present, the raw one otherwise. */
function sheetCellText(cell: SheetCell | undefined): string {
  if (cell === undefined || cell === null) {
    return '';
  }
  if (typeof cell.w === 'string') {
    return cell.w;
  }
  const value = cell.v;
  if (typeof value === 'string') {
    return value;
  }
  if (typeof value === 'number' || typeof value === 'boolean') {
    return String(value);
  }
  if (value instanceof Date) {
    return value.toISOString();
  }
  return '';
}

/**
 * Download one message as an `.eml` backup (the original RFC822 document).
 * The export route always answers plaintext, so it requires scope `decrypt`
 * (on top of the route's `read`) exactly like the `?sealed=false` body view —
 * `full` is not the gate. The bytes then go to the browser as a file.
 */
export async function exportMessageEml(key: string | null, id: string): Promise<void> {
  const bytes = await fetchMessageEml(key, id);
  downloadBlob(new Blob([bytes], { type: 'message/rfc822' }), `pigeon-${id}.eml`);
}

/**
 * Download a whole folder as an `.mbox` backup (mboxrd archive from the
 * export endpoint).
 */
export async function exportFolderMbox(
  key: string | null,
  folder: MailFolder,
): Promise<void> {
  const response = await fetch(`/v1/messages/export?folder=${folder}`, {
    headers: key !== null && key.length > 0 ? { Authorization: `Bearer ${key}` } : {},
  });
  if (!response.ok) {
    throw new ApiError('export failed', response.status, 'http-error');
  }
  const blob = await response.blob();
  downloadBlob(blob, `pigeon-${folder}.mbox`);
}

/**
 * Build one mbox archive client-side from the selected messages: their
 * documents are fetched through the export endpoint and concatenated with
 * `From ` separators — one file, like a folder backup, but exactly the
 * selection.
 *
 * The fetches are throttled (Gitea #20): the server's per-account limiter is
 * 10 req/s with a burst of 50, so a select-all page fired at once was mostly
 * 429s, and the failures were only counted, never named.
 */
export async function exportSelectionMbox(
  key: string | null,
  ids: string[],
  options: SelectionExportOptions = {},
): Promise<SelectionExportResult> {
  const { parts, exported, failed, capped, bytesRetained } = await collectSelectionDocuments(key, ids, options);
  if (parts.length === 0) {
    throw new ApiError('all exports failed', 500, 'http-error');
  }
  // The parts are already escaped mbox messages in selection order. Assembling
  // the Blob copies the retained bytes once more (the browser owns that copy);
  // no other document bytes are kept alive past this point.
  const blob = new Blob(parts, { type: 'application/mbox' });
  const stamp = new Date().toISOString().slice(0, 10);
  downloadBlob(blob, `pigeon-selection-${stamp}.mbox`);
  return { exported, failed, capped, bytesRetained };
}

/**
 * One document's mbox part: its `From ` separator, the mboxrd-escaped bytes and
 * the single blank separator line before the next message. Byte-level all the
 * way, so 8-bit mail round-trips identically (no lossy text decode).
 */
function mboxPart(document: Uint8Array): Uint8Array<ArrayBuffer>[] {
  const encoder = new TextEncoder();
  const fromLine = encoder.encode(`From backup@pigeon.local ${new Date().toUTCString()}\n`);
  const escaped = mboxEscapeBytes(document);
  const parts: Uint8Array<ArrayBuffer>[] = [fromLine, escaped];
  // Exactly one blank separator line: a document that already ends in LF gets
  // only the separator, anything else gets its terminator first.
  if (escaped.length === 0 || escaped[escaped.length - 1] !== 0x0a) {
    parts.push(encoder.encode('\n'));
  }
  parts.push(encoder.encode('\n'));
  return parts;
}

/** What one selection pass retained: the archive parts, nothing else. */
export interface SelectionCollectResult {
  /** mbox parts in selection order (From_ line, escaped bytes, blank line). */
  parts: Uint8Array<ArrayBuffer>[];
  /** Documents that made it into the archive. */
  exported: number;
  /** Ids the server never handed over, in selection order. */
  failed: string[];
  /** True when some selected id was never fetched because the cap was reached. */
  capped: boolean;
  /** Sum of the retained part lengths. */
  bytesRetained: number;
}

/**
 * Fetch the selected messages' documents with bounded concurrency and turn each
 * one into its mbox part immediately (Gitea #29).
 *
 * Three requests in flight keeps a selection well inside the documented limiter;
 * a rate-limited (429/503) or network-failed id is retried once. A 429/503 that
 * carries `Retry-After` is retried no sooner than the server asked.
 *
 * The raw document is escaped into its part and dropped as soon as it arrives:
 * the parts array is the only copy of the archive retained between documents
 * (the escape transposes the input document through one right-sized output
 * buffer, ≈2× the document — the count pass allocates nothing — Gitea #47).
 * One slot per
 * selected message keeps selection order whatever order the workers finish in.
 * A cumulative byte cap bounds that array; once it is reached no further fetch
 * starts and the caller gets the partial archive plus `capped: true`. Nothing
 * already fetched is discarded.
 */
export async function collectSelectionDocuments(
  key: string | null,
  ids: string[],
  options: SelectionExportOptions = {},
): Promise<SelectionCollectResult> {
  const concurrency = Math.max(1, options.concurrency ?? EXPORT_CONCURRENCY);
  const retryDelayMs = options.retryDelayMs ?? EXPORT_RETRY_DELAY_MS;
  const maxRetainedBytes = options.maxRetainedBytes ?? EXPORT_MAX_RETAINED_BYTES;
  const slots: (Uint8Array<ArrayBuffer>[] | null)[] = ids.map(() => null);
  const attempted: boolean[] = ids.map(() => false);
  let bytesRetained = 0;
  let capped = false;
  let next = 0;

  const retain = (index: number, document: Uint8Array<ArrayBuffer>): void => {
    const parts = mboxPart(document);
    slots[index] = parts;
    for (const part of parts) {
      bytesRetained += part.byteLength;
    }
    // Checked after retaining: the document that crossed the cap stays in the
    // archive (its bytes are already here), but the next one never starts.
    if (bytesRetained >= maxRetainedBytes) {
      capped = true;
    }
  };

  const fetchOne = async (index: number, id: string): Promise<void> => {
    attempted[index] = true;
    let waitMs = retryDelayMs;
    try {
      retain(index, await fetchMessageEml(key, id));
      return;
    } catch (error) {
      // A rate-limit refusal or a dropped connection is worth a second attempt;
      // a real failure (403/404/500) would just repeat. `fetch` rejects with a
      // TypeError when the request never reached the server.
      const retryable =
        error instanceof ApiError ? error.isRateLimited || error.isNetwork : error instanceof TypeError;
      if (!retryable) {
        return;
      }
      // The limiter already said how long to wait: walking back in before its
      // window refills just earns another 429.
      if (error instanceof ApiError && error.retryAfterMs !== null) {
        waitMs = Math.max(error.retryAfterMs, retryDelayMs);
      }
    }
    await new Promise<void>((resolve) => {
      setTimeout(resolve, waitMs);
    });
    try {
      retain(index, await fetchMessageEml(key, id));
    } catch {
      // Reported through `failed` below.
    }
  };

  const worker = async (): Promise<void> => {
    for (;;) {
      // No new request once the cap is reached: the remaining ids stay
      // unrequested rather than being fetched and thrown away.
      if (capped) {
        return;
      }
      const index = next;
      next += 1;
      const id = ids[index];
      if (id === undefined) {
        return;
      }
      await fetchOne(index, id);
    }
  };

  await Promise.all(Array.from({ length: Math.min(concurrency, ids.length) }, () => worker()));

  const parts: Uint8Array<ArrayBuffer>[] = [];
  const failed: string[] = [];
  let exported = 0;
  ids.forEach((id, index) => {
    const slot = slots[index];
    if (slot !== null) {
      parts.push(...slot);
      exported += 1;
    } else if (attempted[index] === true) {
      // Only an attempted id can have failed: an id the cap kept out was never
      // refused by the server, and `capped` is what reports it.
      failed.push(id);
    }
  });
  // `capped` means "some selected id was never fetched", not "the byte total
  // reached the cap": a cap crossed by the very last document retained
  // everything the user selected, and reporting that as capped would hide a
  // complete backup behind an "export the rest separately" notice. `attempted`
  // is the honest source — an id is archived, refused, or never requested.
  return { parts, exported, failed, capped: capped && attempted.includes(false), bytesRetained };
}

/**
 * True when the line at `[start, end)` starts with `From ` once its leading
 * `>` quoting is skipped — the mboxrd rule the server implements.
 */
function lineStartsFrom(document: Uint8Array, start: number, end: number): boolean {
  let index = start;
  while (index < end && document[index] === 0x3e) {
    index += 1;
  }
  if (end - index < 5) {
    return false;
  }
  return (
    document[index] === 0x46 && // F
    document[index + 1] === 0x72 && // r
    document[index + 2] === 0x6f && // o
    document[index + 3] === 0x6d && // m
    document[index + 4] === 0x20 // space
  );
}

/**
 * Length of `mboxEscapeBytes(document)` without building it (Gitea #47): the
 * counting pass that lets the escape allocate one right-sized output buffer.
 *
 * Exported for the empty-document pin: `mboxEscapeBytes` guards the empty input
 * itself, so the counter is only reachable from a test.
 */
export function mboxEscapedLength(document: Uint8Array): number {
  let length = 0;
  let lineStart = 0;
  for (let index = 0; index <= document.length; index += 1) {
    if (index < document.length && document[index] !== 0x0a) {
      continue;
    }
    if (lineStartsFrom(document, lineStart, index)) {
      length += 1; // the `>` that quotes the From_ line
    }
    length += index - lineStart;
    if (index < document.length) {
      length += 1; // the LF that ends this line
      lineStart = index + 1;
    }
  }
  // A document whose last line is unterminated gains one LF, like the server.
  if (document[document.length - 1] !== 0x0a) {
    length += 1;
  }
  return length;
}

/**
 * mboxrd escape on bytes (client twin of the server's mbox_escape_bytes).
 *
 * Two passes and one right-sized `Uint8Array` (Gitea #47): the first counts the
 * escaped length, the second writes into the buffer of exactly that size. The
 * earlier version accumulated a `number[]` and copied it into a Uint8Array
 * afterwards, which cost roughly 8 bytes per output byte plus growth slack — a
 * 25 MB document transiently needed 200-350 MB per worker, and three workers
 * escape at once. The transient now stays at about the output size (plus the
 * document being read), and the output bytes are unchanged.
 */
export function mboxEscapeBytes(
  document: Uint8Array,
): Uint8Array<ArrayBuffer> {
  // Empty input adds nothing, matching the server's guard (mime.rs).
  if (document.length === 0) {
    return new Uint8Array(0) as Uint8Array<ArrayBuffer>;
  }
  const out = new Uint8Array(mboxEscapedLength(document)) as Uint8Array<ArrayBuffer>;
  let write = 0;
  let lineStart = 0;
  for (let index = 0; index <= document.length; index += 1) {
    if (index < document.length && document[index] !== 0x0a) {
      continue;
    }
    if (lineStartsFrom(document, lineStart, index)) {
      out[write] = 0x3e;
      write += 1;
    }
    // A view, not a copy: `set` writes the line straight into the output.
    out.set(document.subarray(lineStart, index), write);
    write += index - lineStart;
    if (index < document.length) {
      out[write] = 0x0a;
      write += 1;
      lineStart = index + 1;
    }
  }
  if (document[document.length - 1] !== 0x0a) {
    out[write] = 0x0a;
  }
  return out;
}

/* ------------------------------------------------------------------ */
/* Account settings (server-side policy)                               */
/* ------------------------------------------------------------------ */

/**
 * The account's mailbox policy. Unlike the preferences stored in this browser
 * (language, theme, motion), these live on the server: the webmail, an agent over
 * MCP and the purge worker all read the same row.
 */
export interface AccountSettings {
  /** Days a message stays in the trash before it is deleted (`0` = keep forever). */
  trash_retention_days: number;
}

export async function fetchAccountSettings(key: string | null): Promise<AccountSettings> {
  return request<AccountSettings>(key, '/v1/account/settings');
}

/**
 * Save the trash retention. `0` is a real value ("keep forever"), which is why it
 * is sent as-is rather than turned into "no preference".
 */
export async function saveTrashRetention(
  key: string | null,
  days: number,
): Promise<AccountSettings> {
  return request<AccountSettings>(key, '/v1/account/settings', {
    method: 'PATCH',
    body: JSON.stringify({ trash_retention_days: days }),
  });
}

/** Clear the stored last-used From (sign-out / identity switch). */
export function clearStoredFrom(): void {
  try {
    localStorage.removeItem(FROM_STORAGE);
  } catch {
    // Ignore storage failures.
  }
}
