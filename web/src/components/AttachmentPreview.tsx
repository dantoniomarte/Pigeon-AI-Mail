/// <reference types="vite/client" />
import { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { useTranslation } from 'react-i18next';
import { Download, ExternalLink, X } from 'lucide-react';

import type { PDFDocumentProxy } from 'pdfjs-dist';

import {
  type AttachmentMeta,
  type PreviewKind,
  PREVIEW_PAGE_CAP,
  PREVIEW_TABLE_MAX_COLUMNS,
  PREVIEW_TABLE_MAX_ROWS,
  PREVIEW_TEXT_MAX_CHARS,
  attachmentExtension,
  buildPreviewFrame,
  canPreviewAttachment,
  downloadBlob,
  fetchAttachment,
  hasZipEndRecord,
  parseDelimitedRows,
  previewKindFor,
} from '../api';
import {
  claimsZipArchive,
  parseSheetOnMainThread,
  type SheetWorkerRequest,
  type SheetWorkerResponse,
} from './sheet-worker';

/**
 * Sandbox of a preview document (Gitea #188): every token withheld.
 *
 * An empty sandbox is the strictest value the attribute takes — a unique opaque
 * origin, no scripts, no forms, no popups, no top navigation. `allow-scripts`
 * is never added (a preview is not a program), and `allow-same-origin` must
 * never be added either: together they let the frame drop its own sandbox,
 * which is the CVE-2024-4367 class this design is built against.
 */
export const PREVIEW_FRAME_SANDBOX = '';

/**
 * Absolute same-origin URL of a pdfjs helper table (trailing slash required).
 *
 * pdfjs fetches `cmaps` and `standard_fonts` from inside its worker, so a
 * page-relative URL would resolve against the worker chunk instead of the
 * document. `vite.config.ts` copies both directories under `dist/pdfjs/` and
 * serves them in dev; resolving against `document.baseURI` keeps a sub-path
 * deployment working without pointing at any external host.
 */
export function pdfAssetUrl(directory: 'standard_fonts' | 'cmaps'): string {
  return new URL(`pdfjs/${directory}/`, document.baseURI).href;
}

/**
 * The `getDocument` options every PDF preview uses.
 *
 * `isEvalSupported: false` is the CVE-2024-4367 mitigation: the interpreter
 * never compiles a font program, so a malicious embedded font cannot run. The
 * CMap and standard-font tables are fetched from this origin only (the build
 * copies them); no URL here points at a CDN or any other host.
 */
export function pdfDocumentOptions(data: Uint8Array): {
  data: Uint8Array;
  isEvalSupported: false;
  useSystemFonts: true;
  standardFontDataUrl: string;
  cMapUrl: string;
  cMapPacked: true;
} {
  return {
    data,
    isEvalSupported: false,
    useSystemFonts: true,
    standardFontDataUrl: pdfAssetUrl('standard_fonts'),
    cMapUrl: pdfAssetUrl('cmaps'),
    cMapPacked: true,
  };
}

/** How long a workbook parse may run before the worker is terminated. */
export const SHEET_WORKER_TIMEOUT_MS = 10_000;

/** Options for the main-thread worker wrapper. */
export interface ParseSheetOptions {
  timeoutMs?: number;
  signal?: AbortSignal;
}

/** A worker-side failure envelope: the typed reason the worker reported. */
function isSheetWorkerFailure(value: unknown): value is { error: string } {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  return typeof (value as Record<string, unknown>).error === 'string';
}

/**
 * The worker could not be constructed or its module script failed to load.
 *
 * Distinct from a parse failure: only this error selects the bounded
 * main-thread fallback (Gitea #192 R4-worker-no-fallback).
 */
class SheetWorkerUnavailableError extends Error {
  constructor() {
    super('sheet preview worker unavailable');
    this.name = 'SheetWorkerUnavailableError';
  }
}

/**
 * Whether a worker `error` event is a module-script load failure.
 *
 * A browser reports a failed script fetch with a load/script message (or an
 * empty message) and no source location; a runtime error inside the loaded
 * worker carries its own message. Only the load failure takes the main-thread
 * fallback — a parse/runtime failure keeps surfacing the alert.
 */
function isWorkerLoadFailure(event: ErrorEvent): boolean {
  const message = typeof event.message === 'string' ? event.message : '';
  if (message === '') {
    return true;
  }
  return /failed to load|load(?:ing)? (?:module )?script|script error/i.test(message);
}

/**
 * Whether a worker response is the bounded, plain-string shape the preview
 * accepts. Anything else (a cell object, an oversized matrix) is rejected
 * instead of painted, so the boundary carries strings and nothing else.
 */
function isSheetWorkerResponse(value: unknown): value is SheetWorkerResponse {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const record = value as Record<string, unknown>;
  if (!Array.isArray(record.sheets)) {
    return false;
  }
  if (!record.sheets.every((name) => typeof name === 'string')) {
    return false;
  }
  if (!Array.isArray(record.rows) || record.rows.length > PREVIEW_TABLE_MAX_ROWS) {
    return false;
  }
  let characters = 0;
  for (const row of record.rows) {
    if (!Array.isArray(row) || row.length > PREVIEW_TABLE_MAX_COLUMNS) {
      return false;
    }
    for (const cell of row) {
      if (typeof cell !== 'string') {
        return false;
      }
      characters += cell.length;
    }
  }
  return characters <= PREVIEW_TEXT_MAX_CHARS && typeof record.truncated === 'boolean';
}

/**
 * Run one workbook parse in a self-hosted module worker, bounded by a timeout.
 *
 * The worker is created from a Vite-bundled same-origin URL (never a `blob:`
 * URL), so the webmail's `script-src 'self'` policy covers it without a new
 * permission. On success, error, abort or timeout the worker is terminated and
 * the promise settles exactly once; a response that is not plain bounded
 * string rows is rejected instead of painted.
 */
export function parseSheetInWorker(
  bytes: ArrayBuffer,
  sheetName?: string,
  options: ParseSheetOptions = {},
  sheetIndex?: number,
): Promise<SheetWorkerResponse> {
  const timeoutMs = options.timeoutMs ?? SHEET_WORKER_TIMEOUT_MS;
  return new Promise<SheetWorkerResponse>((resolve, reject) => {
    if (options.signal?.aborted) {
      reject(new Error('sheet preview aborted'));
      return;
    }
    let worker: Worker;
    try {
      worker = new Worker(new URL('./sheet-worker.ts', import.meta.url), { type: 'module' });
    } catch {
      reject(new SheetWorkerUnavailableError());
      return;
    }
    let settled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const onAbort = (): void => {
      settle(() => reject(new Error('sheet preview aborted')));
    };
    const cleanup = (): void => {
      if (timer !== undefined) {
        clearTimeout(timer);
      }
      options.signal?.removeEventListener('abort', onAbort);
      worker.onmessage = null;
      worker.onerror = null;
      worker.onmessageerror = null;
      worker.terminate();
    };
    const settle = (action: () => void): void => {
      if (settled) {
        return;
      }
      settled = true;
      cleanup();
      action();
    };
    timer = setTimeout(() => {
      settle(() => reject(new Error('sheet preview timed out')));
    }, timeoutMs);
    options.signal?.addEventListener('abort', onAbort, { once: true });
    worker.onmessage = (event: MessageEvent<unknown>) => {
      const data = event.data;
      if (isSheetWorkerResponse(data)) {
        settle(() => resolve(data));
      } else if (isSheetWorkerFailure(data)) {
        // Preserve the worker's typed failure reason instead of collapsing it
        // into a generic error (Gitea #192 R4-failure-envelope-dropped).
        settle(() => reject(new Error(data.error)));
      } else {
        settle(() => reject(new Error('sheet preview failed')));
      }
    };
    worker.onerror = (event) => {
      if (isWorkerLoadFailure(event)) {
        settle(() => reject(new SheetWorkerUnavailableError()));
      } else {
        settle(() => reject(new Error('sheet preview failed')));
      }
    };
    worker.onmessageerror = () => {
      settle(() => reject(new Error('sheet preview failed')));
    };
    try {
      // A copy is transferred so the caller's bytes stay usable for another
      // sheet selection.
      const copy = bytes.slice(0);
      worker.postMessage(
        { bytes: copy, sheetName, sheetIndex } satisfies SheetWorkerRequest,
        [copy],
      );
    } catch {
      settle(() => reject(new Error('sheet preview failed')));
    }
  });
}

/**
 * Parse a workbook in the worker, falling back to a bounded main-thread parse
 * when the worker cannot be constructed or its module script fails to load.
 *
 * A parse error, timeout or abort still rejects: only the unavailability of
 * the worker itself selects the fallback (Gitea #192 R4-worker-no-fallback).
 */
async function parseSheetWithFallback(
  bytes: ArrayBuffer,
  sheetName: string | undefined,
  sheetIndex: number | undefined,
  signal?: AbortSignal,
): Promise<SheetWorkerResponse> {
  try {
    return await parseSheetInWorker(bytes, sheetName, { signal }, sheetIndex);
  } catch (error) {
    if (!(error instanceof SheetWorkerUnavailableError)) {
      throw error;
    }
    if (signal?.aborted) {
      throw new Error('sheet preview aborted');
    }
    return parseSheetOnMainThread(bytes, sheetName, sheetIndex);
  }
}

/**
 * Strict allowlist for library-rendered preview HTML (docx, markdown).
 *
 * Everything is opt-in: no `img` (mammoth inlines DOCX pictures as `data:`
 * URLs, which is attachment content pretending to be a resource), no
 * `iframe`/`object`/`svg`/`math`, no `style` attribute or block, and links only
 * over `http(s)`/`mailto`. `<script>` never appears because it is not listed.
 * This is the second layer — the sandboxed frame and its `default-src 'none'`
 * policy are the first.
 */
const PREVIEW_ALLOWED_TAGS = [
  'a',
  'b',
  'blockquote',
  'br',
  'caption',
  'code',
  'dd',
  'div',
  'dl',
  'dt',
  'em',
  'figcaption',
  'figure',
  'h1',
  'h2',
  'h3',
  'h4',
  'h5',
  'h6',
  'hr',
  'i',
  'li',
  'ol',
  'p',
  'pre',
  's',
  'span',
  'strong',
  'sub',
  'sup',
  'table',
  'tbody',
  'td',
  'tfoot',
  'th',
  'thead',
  'tr',
  'u',
  'ul',
];

const PREVIEW_ALLOWED_ATTR = ['href', 'title', 'colspan', 'rowspan', 'start', 'dir', 'lang'];

/** Only absolute http(s)/mailto links survive; no `javascript:`, no `data:`. */
const PREVIEW_ALLOWED_URI = /^(?:https?:\/\/|mailto:)/i;

/**
 * What the modal's focus trap cycles through (Gitea #190 S3).
 *
 * The trap is a real one: Tab on the last control wraps to the first and
 * Shift+Tab on the first wraps to the last, so the focus can never leave the
 * dialog for the reader behind it.
 */
const DIALOG_FOCUSABLE = [
  'a[href]',
  'button:not([disabled])',
  'input:not([disabled])',
  'select:not([disabled])',
  'textarea:not([disabled])',
  '[tabindex]:not([tabindex="-1"])',
].join(',');

/**
 * How long an "Open in new tab" blob URL outlives the dialog (Gitea #190 R4-002).
 *
 * A minute is far longer than a tab needs to read its bytes and far shorter than
 * a session, so the URL is comfortably revoked without waiting on the tab — the
 * webmail never learns whether the browser kept it.
 */
const OPENED_TAB_URL_REVOKE_DELAY_MS = 60_000;

/** What a preview holds once its bytes have been turned into something. */
type PreviewPayload =
  | { kind: 'image'; url: string; revoke: boolean }
  | { kind: 'text'; text: string; truncated: boolean }
  | { kind: 'table'; rows: string[][]; truncated: boolean }
  | {
      kind: 'sheet';
      sheets: string[];
      rows: string[][];
      truncated: boolean;
      bytes: ArrayBuffer;
    }
  | { kind: 'frame'; html: string }
  | { kind: 'pdf'; document: PDFDocumentProxy; pages: number; capped: boolean };

type PreviewStatus =
  | { state: 'loading' }
  | { state: 'error'; reason: string }
  | { state: 'ready'; payload: PreviewPayload };

export interface AttachmentPreviewProps {
  /** Credential for the attachment fetch: the API key, or null for session mode. */
  apiKey: string | null;
  /** Message the attachment belongs to (the authenticated route is nested under it). */
  messageId: string;
  attachment: AttachmentMeta;
  /** App theme: the rendered document follows it instead of guessing. */
  scheme?: 'light' | 'dark';
}

/**
 * Read a blob's text, with a `FileReader` fallback.
 *
 * Every browser Pigeon supports has `Blob.text()`/`Blob.arrayBuffer()`, but the
 * jsdom the webmail's own tests run in does not — and a preview that can only
 * be exercised in a real browser would leave the render dispatch untested. The
 * fallback is the same read through an older API, not a different behaviour.
 */
async function readBlobText(blob: Blob): Promise<string> {
  if (typeof blob.text === 'function') {
    return blob.text();
  }
  return new Promise<string>((resolve, reject) => {
    const reader = new FileReader();
    reader.onerror = () => reject(reader.error ?? new Error('attachment read failed'));
    reader.onload = () => resolve(typeof reader.result === 'string' ? reader.result : '');
    reader.readAsText(blob);
  });
}

/** Read a blob's bytes, with the same `FileReader` fallback as `readBlobText`. */
async function readBlobBytes(blob: Blob): Promise<ArrayBuffer> {
  if (typeof blob.arrayBuffer === 'function') {
    return blob.arrayBuffer();
  }
  return new Promise<ArrayBuffer>((resolve, reject) => {
    const reader = new FileReader();
    reader.onerror = () => reject(reader.error ?? new Error('attachment read failed'));
    reader.onload = () =>
      resolve(reader.result instanceof ArrayBuffer ? reader.result : new ArrayBuffer(0));
    reader.readAsArrayBuffer(blob);
  });
}

/** Base64 of raw bytes (chunked: `String.fromCharCode(...)` has an argument cap). */
function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  const chunk = 0x8000;
  for (let index = 0; index < bytes.length; index += chunk) {
    binary += String.fromCharCode(...bytes.subarray(index, index + chunk));
  }
  return btoa(binary);
}

/** Prettify JSON when the bytes parse; otherwise the text is shown verbatim. */
function prettyJson(text: string): string {
  try {
    return JSON.stringify(JSON.parse(text), null, 2);
  } catch {
    return text;
  }
}

/** Turn bytes into a payload, per kind. Dynamic imports keep the reader lean. */
async function buildPayload(
  kind: PreviewKind,
  blob: Blob,
  extension: string,
  scheme: 'light' | 'dark',
  signal?: AbortSignal,
): Promise<PreviewPayload> {
  if (kind === 'image') {
    if (extension === 'svg') {
      // An SVG preview must NOT use a same-origin blob: URL: that URL can be
      // opened as a top-level document. A data: URL is an opaque-origin
      // document that cannot run script when navigated, and <img> never
      // executes it either. SVG is only ever an image here, never inline
      // markup.
      const svg = `data:image/svg+xml;base64,${bytesToBase64(new Uint8Array(await readBlobBytes(blob)))}`;
      return { kind: 'image', url: svg, revoke: false };
    }
    // Every other image: a revocable blob URL, released on close/unmount.
    return { kind: 'image', url: URL.createObjectURL(blob), revoke: true };
  }
  if (kind === 'text') {
    const raw = await readBlobText(blob);
    const text = extension === 'json' ? prettyJson(raw) : raw;
    return {
      kind: 'text',
      text: text.slice(0, PREVIEW_TEXT_MAX_CHARS),
      truncated: text.length > PREVIEW_TEXT_MAX_CHARS,
    };
  }
  if (kind === 'csv') {
    const raw = await readBlobText(blob);
    const capped = raw.slice(0, PREVIEW_TEXT_MAX_CHARS);
    // Read one row past the cap: a sheet that ends exactly at the cap is not
    // truncated, while one that continues past it is.
    const parsed = parseDelimitedRows(capped, { maxRows: PREVIEW_TABLE_MAX_ROWS + 1 });
    const rows = parsed.slice(0, PREVIEW_TABLE_MAX_ROWS);
    return {
      kind: 'table',
      rows,
      // All three limits feed the one notice: byte cap, row cap and column cap.
      truncated:
        raw.length > capped.length ||
        parsed.length > PREVIEW_TABLE_MAX_ROWS ||
        rows.some((row) => row.length > PREVIEW_TABLE_MAX_COLUMNS),
    };
  }
  if (kind === 'sheet') {
    const buffer = await readBlobBytes(blob);
    const bytes = new Uint8Array(buffer);
    // A truncated workbook archive (a download cut short, a crafted 12-byte
    // "zip") sends SheetJS's zip reader into a loop instead of an error, which
    // would freeze the reader. The guard stays on the main thread, keyed on the
    // preview kind, never on the `.xlsx` extension, because the parser
    // dispatches on the content: the same truncated zip renamed `.xls` would
    // reach the same reader. Bytes that claim to be a zip must therefore carry
    // the end-of-central-directory record that proves the archive is complete;
    // a BIFF `.xls` is an OLE2 container, not a zip, and goes to the parser
    // untouched.
    if (claimsZipArchive(bytes) && !hasZipEndRecord(bytes)) {
      throw new Error('incomplete sheet archive');
    }
    // SheetJS runs inside the self-hosted module worker, bounded by its own
    // timeout: only the capped row matrix crosses back to the main thread, so
    // a hostile workbook can never freeze the reader or flood the DOM. If the
    // worker cannot start, the same guarded, capped parse runs on the main
    // thread instead (Gitea #192 R4-worker-no-fallback).
    const result = await parseSheetWithFallback(buffer, undefined, undefined, signal);
    return {
      kind: 'sheet',
      sheets: result.sheets,
      rows: result.rows,
      truncated: result.truncated,
      bytes: buffer,
    };
  }
  if (kind === 'docx') {
    // DOCX goes through mammoth only: the markdown renderer is never loaded
    // for a Word document (Gitea #192 S9). mammoth never emits script, but it
    // never guarantees anything either, so its output is treated exactly like
    // markdown's and sanitized below.
    const [{ default: DOMPurify }, mammoth] = await Promise.all([
      import('dompurify'),
      import('mammoth'),
    ]);
    const { value } = await mammoth.convertToHtml({ arrayBuffer: await readBlobBytes(blob) });
    const clean = DOMPurify.sanitize(value, {
      ALLOWED_TAGS: PREVIEW_ALLOWED_TAGS,
      ALLOWED_ATTR: PREVIEW_ALLOWED_ATTR,
      ALLOWED_URI_REGEXP: PREVIEW_ALLOWED_URI,
      ALLOW_DATA_ATTR: false,
      FORBID_TAGS: ['style'],
      FORBID_ATTR: ['style'],
    });
    return { kind: 'frame', html: buildPreviewFrame(clean, scheme) };
  }
  if (kind === 'markdown') {
    // markdown-it is loaded only for markdown: a docx preview must not pull
    // the markdown renderer in (Gitea #192 S9).
    const [{ default: DOMPurify }, { default: MarkdownIt }] = await Promise.all([
      import('dompurify'),
      import('markdown-it'),
    ]);
    const markdown = new MarkdownIt({ html: false, linkify: false, breaks: true });
    const dirty = markdown.render(await readBlobText(blob));
    const clean = DOMPurify.sanitize(dirty, {
      ALLOWED_TAGS: PREVIEW_ALLOWED_TAGS,
      ALLOWED_ATTR: PREVIEW_ALLOWED_ATTR,
      ALLOWED_URI_REGEXP: PREVIEW_ALLOWED_URI,
      ALLOW_DATA_ATTR: false,
      FORBID_TAGS: ['style'],
      FORBID_ATTR: ['style'],
    });
    return { kind: 'frame', html: buildPreviewFrame(clean, scheme) };
  }
  // pdf: the worker is a self-hosted Vite asset (never a blob: or CDN URL), so
  // the webmail policy keeps `script-src 'self'` with no new permission. The
  // CMap/standard-font tables are copied by the build and served from this
  // origin too; the options (eval off, no external URL) live in one exported
  // builder so they are pinned by a direct test.
  const pdfjs = await import('pdfjs-dist');
  const worker = await import('pdfjs-dist/build/pdf.worker.min.mjs?url');
  pdfjs.GlobalWorkerOptions.workerSrc = worker.default;
  const document = await pdfjs.getDocument(
    pdfDocumentOptions(new Uint8Array(await readBlobBytes(blob))),
  ).promise;
  return {
    kind: 'pdf',
    document,
    pages: Math.min(document.numPages, PREVIEW_PAGE_CAP),
    capped: document.numPages > PREVIEW_PAGE_CAP,
  };
}

/** One PDF page: rendered only when it comes near the viewport (lazy). */
function PdfPage({
  document,
  pageNumber,
  label,
}: {
  document: PDFDocumentProxy;
  pageNumber: number;
  label: string;
}): JSX.Element {
  const { t } = useTranslation();
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [visible, setVisible] = useState(false);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    const node = canvasRef.current;
    if (node === null) {
      return;
    }
    if (typeof IntersectionObserver === 'undefined') {
      // No observer (an old runtime): rendering eagerly beats never painting.
      setVisible(true);
      return;
    }
    const observer = new IntersectionObserver(
      (entries) => {
        if (entries.some((entry) => entry.isIntersecting)) {
          setVisible(true);
          observer.disconnect();
        }
      },
      { rootMargin: '400px 0px' },
    );
    observer.observe(node);
    return () => observer.disconnect();
  }, []);

  useEffect(() => {
    if (!visible) {
      return;
    }
    let cancelled = false;
    let renderTask: { promise: Promise<void>; cancel: () => void } | null = null;
    void (async () => {
      try {
        const canvas = canvasRef.current;
        if (canvas === null) {
          return;
        }
        const page = await document.getPage(pageNumber);
        if (cancelled) {
          return;
        }
        const unscaled = page.getViewport({ scale: 1 });
        // Fit the viewer width (a measured canvas is still unset on the first
        // paint, so the fallback keeps the aspect ratio sane), capped at 2x for
        // crisp text without an absurd backing store.
        const available = canvas.parentElement?.clientWidth ?? 0;
        const width = available > 0 ? available : 640;
        const scale = Math.min(2, Math.max(0.6, width / unscaled.width));
        const viewport = page.getViewport({ scale });
        canvas.width = Math.floor(viewport.width);
        canvas.height = Math.floor(viewport.height);
        const context = canvas.getContext('2d');
        if (context === null) {
          return;
        }
        renderTask = page.render({ canvasContext: context, viewport });
        await renderTask.promise;
      } catch {
        // A page that cannot render (the document was destroyed on close, the
        // page is malformed) must not leave a silent blank canvas forever.
        if (!cancelled) {
          setFailed(true);
        }
      }
    })();
    return () => {
      cancelled = true;
      // Cancelling a settled task is a no-op; cancelling a live one keeps the
      // worker from painting into a canvas that is leaving the document.
      renderTask?.cancel();
    };
  }, [document, pageNumber, visible]);

  if (failed) {
    return (
      <p className="attachment-preview__note" role="alert">
        {t('mail.attachmentPreviewPageError')}
      </p>
    );
  }

  return (
    <canvas
      ref={canvasRef}
      className="attachment-preview__page"
      role="img"
      aria-label={label}
    />
  );
}

/**
 * `ppt`/`pptx` never reach this component: presentation files are download-only,
 * on purpose (Gitea #190 S6 / T5).
 *
 * None of the client-side OOXML presentation renderers meets the bar pdfjs,
 * mammoth and SheetJS cleared (pure JS/WASM, no `eval`, maintained, no known
 * CVE against the version we would pin). Evaluated in December 2026:
 * `@aiden0z/pptx-renderer` (154 stars, one maintainer, first release
 * 2026-02-28) and `pptx-glimpse` (14 stars, one maintainer, 54 releases in seven
 * months) build live HTML/SVG DOM out of slide XML — a larger surface than DOCX,
 * which only survives a hand-written DOMPurify allowlist — with no audit, no
 * security policy and no CVE history to consult; `pptx-wasm` isolates better
 * (Rust/WASM) but is a 0-star project with four npm releases in three weeks;
 * `pptx-preview` ships `eval` in its bundle and has no repository. None of them
 * reads legacy binary `.ppt`, so half the dispatch would stay unimplemented even
 * if one were trusted. A half-audited parser fed by a sender is a worse trade
 * than a download the user opens in the application that owns the format; a
 * follow-up issue covers re-evaluation. The same decision is recorded in
 * `docs/API.md` (attachment previews).
 *
 * What the component does hold: one attachment's secure preview inside a
 * WAI-ARIA modal dialog.
 */
export default function AttachmentPreview({
  apiKey,
  messageId,
  attachment,
  scheme = 'light',
}: AttachmentPreviewProps): JSX.Element | null {
  const { t } = useTranslation();
  const dialogId = useId();
  const titleId = useId();
  const kind = previewKindFor(attachment.filename);
  const extension = attachmentExtension(attachment.filename);
  // Previews never auto-open: a link in a message must not be enough to make
  // the client parse hostile bytes.
  const [open, setOpen] = useState(false);
  const [status, setStatus] = useState<PreviewStatus>({ state: 'loading' });
  // A sheet switch that fails keeps the last good table and shows this inline.
  const [sheetError, setSheetError] = useState<string | null>(null);
  // The bytes behind the viewer, as soon as they arrived: the header's
  // Download/Open-in-new-tab actions reuse them instead of fetching again, and
  // they stay usable even when the renderer (not the transfer) failed.
  const [sourceBlob, setSourceBlob] = useState<Blob | null>(null);
  // Every object URL this preview created, revoked on close and on unmount.
  const objectUrls = useRef<string[]>([]);
  // Blob URLs handed to the browser's own viewer in another tab (Gitea #190
  // R4-002). They are released too, but on a delay — see `openInNewTab`.
  const openedTabUrls = useRef<string[]>([]);
  const pdfDocument = useRef<PDFDocumentProxy | null>(null);
  // Invalidates an in-flight sheet-switch parse when the dialog closes or the
  // attachment changes, so a late result can never paint into another preview.
  const sheetRequest = useRef(0);
  // Focus choreography: the trigger opens, the dialog takes over and hands the
  // focus back to the trigger when it closes.
  const triggerRef = useRef<HTMLButtonElement | null>(null);
  const dialogRef = useRef<HTMLDivElement | null>(null);

  const releaseResources = useCallback(() => {
    for (const url of objectUrls.current) {
      URL.revokeObjectURL(url);
    }
    objectUrls.current = [];
    // A tab opened from this dialog may still be reading its bytes: revoking
    // here would leave the user with an empty tab. The revoke is deferred, not
    // skipped — every URL is still released, so no blob outlives the session.
    for (const url of openedTabUrls.current) {
      window.setTimeout(() => URL.revokeObjectURL(url), OPENED_TAB_URL_REVOKE_DELAY_MS);
    }
    openedTabUrls.current = [];
    setSourceBlob(null);
    const document = pdfDocument.current;
    pdfDocument.current = null;
    if (document !== null) {
      void document.destroy();
    }
  }, []);

  // Another message (or another attachment in the same row) starts closed, and
  // whatever this one was holding is released with it: a preview belongs to the
  // message it was opened from.
  useEffect(() => {
    setOpen(false);
    setStatus({ state: 'loading' });
    setSheetError(null);
    releaseResources();
  }, [messageId, attachment.id, releaseResources]);

  useEffect(() => {
    if (!open || kind === null) {
      return;
    }
    let cancelled = false;
    const controller = new AbortController();
    setStatus({ state: 'loading' });
    setSheetError(null);
    void (async () => {
      try {
        const blob = await fetchAttachment(apiKey, messageId, attachment.id, {
          signal: controller.signal,
        });
        if (cancelled) {
          return;
        }
        setSourceBlob(blob);
        const payload = await buildPayload(kind, blob, extension, scheme, controller.signal);
        if (cancelled) {
          // The dialog was closed while the bytes were parsing.
          if (payload.kind === 'image' && payload.revoke) {
            URL.revokeObjectURL(payload.url);
          }
          if (payload.kind === 'pdf') {
            void payload.document.destroy();
          }
          return;
        }
        if (payload.kind === 'image' && payload.revoke) {
          objectUrls.current.push(payload.url);
        }
        if (payload.kind === 'pdf') {
          // A rebuild (theme flip, message switch) replaces the document: the
          // previous one is destroyed, not just dropped, so pdfjs releases its
          // worker and buffers instead of keeping the old document referenced.
          const previous = pdfDocument.current;
          pdfDocument.current = payload.document;
          if (previous !== null && previous !== payload.document) {
            void previous.destroy();
          }
        }
        setStatus({ state: 'ready', payload });
      } catch (error) {
        if (!cancelled && !controller.signal.aborted) {
          setStatus({
            state: 'error',
            reason: error instanceof Error ? error.message : 'sheet preview failed',
          });
        }
      }
    })();
    return () => {
      cancelled = true;
      controller.abort();
      sheetRequest.current += 1;
      // The effect is rebuilding its payload (theme flip, message switch) or
      // the dialog is closing: release what the previous payload held so no
      // blob URL leaks and the old pdf document is not left referenced.
      releaseResources();
    };
  }, [open, apiKey, messageId, attachment.id, kind, extension, scheme, releaseResources]);

  /** Re-parse the same workbook bytes for another sheet, off the main thread. */
  const selectSheet = useCallback((bytes: ArrayBuffer, sheetName: string, sheetIndex: number) => {
    const requestId = ++sheetRequest.current;
    setSheetError(null);
    void (async () => {
      try {
        // The index is what distinguishes two identically named sheets: the
        // worker reads that sheet alone instead of resolving the name.
        const result = await parseSheetWithFallback(bytes, sheetName, sheetIndex);
        if (sheetRequest.current !== requestId) {
          return;
        }
        setSheetError(null);
        setStatus({
          state: 'ready',
          payload: {
            kind: 'sheet',
            sheets: result.sheets,
            rows: result.rows,
            truncated: result.truncated,
            bytes,
          },
        });
      } catch (error) {
        if (sheetRequest.current === requestId) {
          // Keep the last good rows and selector; surface the switch failure
          // locally instead of replacing the working table (R4-sheet-switch-error-wipe).
          setSheetError(error instanceof Error ? error.message : 'sheet preview failed');
        }
      }
    })();
  }, []);

  const close = useCallback(() => {
    setOpen(false);
    releaseResources();
    setStatus({ state: 'loading' });
    setSheetError(null);
    // The trigger outlives the dialog, so it can take the focus back right
    // away: closing a modal must never drop the focus on the document body.
    triggerRef.current?.focus();
  }, [releaseResources]);

  // Closing the reader (or the whole message) releases the bytes with it.
  useEffect(() => releaseResources, [releaseResources]);

  const openDialog = useCallback(() => {
    setOpen(true);
  }, []);

  /* Modal behaviour (Gitea #190 S3): while the dialog is up the page behind it
     does not scroll, the focus starts inside it, Escape closes it, Tab cycles
     inside it, and the press on the backdrop (never a press inside) closes it
     too. */
  useEffect(() => {
    if (!open) {
      return;
    }
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    dialogRef.current?.focus();
    return () => {
      document.body.style.overflow = previousOverflow;
    };
  }, [open]);

  useEffect(() => {
    if (!open) {
      return;
    }
    const onKeyDown = (event: KeyboardEvent): void => {
      if (event.key === 'Escape') {
        event.preventDefault();
        close();
        return;
      }
      if (event.key !== 'Tab') {
        return;
      }
      const dialog = dialogRef.current;
      if (dialog === null) {
        return;
      }
      const focusable = [...dialog.querySelectorAll<HTMLElement>(DIALOG_FOCUSABLE)];
      if (focusable.length === 0) {
        event.preventDefault();
        dialog.focus();
        return;
      }
      const first = focusable[0] as HTMLElement;
      const last = focusable[focusable.length - 1] as HTMLElement;
      const active = document.activeElement;
      if (event.shiftKey) {
        if (active === first || !dialog.contains(active)) {
          event.preventDefault();
          last.focus();
        }
        return;
      }
      if (active === last || !dialog.contains(active)) {
        event.preventDefault();
        first.focus();
      }
    };
    document.addEventListener('keydown', onKeyDown);
    return () => document.removeEventListener('keydown', onKeyDown);
  }, [open, close]);

  /** Save the bytes already in hand (the viewer fetched them to render them). */
  const downloadSource = useCallback(() => {
    if (sourceBlob === null) {
      return;
    }
    downloadBlob(sourceBlob, attachment.filename);
  }, [attachment.filename, sourceBlob]);

  /**
   * Hand a PDF to the browser's own viewer in a new tab.
   *
   * The URL is a `blob:` of this document only — no CDN, no server route. A PDF
   * opened from it is decoded by the browser's PDF viewer, which cannot script
   * this page's origin, and its document policy is inherited from the creator
   * (this page's CSP).
   *
   * Its revoke is deferred to [`OPENED_TAB_URL_REVOKE_DELAY_MS`] (Gitea #190
   * R4-002): the tab that was just opened reads the bytes asynchronously, so a
   * dialog closed right after the click would revoke the URL before the PDF
   * loaded and leave an empty tab. The delay is bounded — the URL is still
   * revoked, it just outlives the dialog by a minute.
   */
  const openInNewTab = useCallback(() => {
    if (sourceBlob === null) {
      return;
    }
    const url = URL.createObjectURL(new Blob([sourceBlob], { type: 'application/pdf' }));
    openedTabUrls.current.push(url);
    window.open(url, '_blank', 'noopener,noreferrer');
  }, [sourceBlob]);

  const label = useMemo(
    () => t('mail.attachmentPreviewTitle', { filename: attachment.filename }),
    [attachment.filename, t],
  );

  if (kind === null || !canPreviewAttachment(attachment)) {
    return null;
  }

  return (
    <>
      <span className="attachment-preview__actions">
        <button
          type="button"
          ref={triggerRef}
          className="attachment__action"
          onClick={openDialog}
          aria-haspopup="dialog"
          aria-expanded={open}
          aria-controls={dialogId}
          aria-label={t('mail.attachmentPreviewOpenLabel', { filename: attachment.filename })}
        >
          {t('mail.attachmentPreviewOpen')}
        </button>
      </span>
      {open
        ? createPortal(
            <div
              className="attachment-modal"
              onMouseDown={(event) => {
                // A press on the scrim must not move the focus before the
                // close handler hands it back to the trigger.
                if (event.target === event.currentTarget) {
                  event.preventDefault();
                }
              }}
              onClick={(event) => {
                // A click on the scrim dismisses; a click inside the dialog (a
                // text selection, a scroll drag) never does.
                if (event.target === event.currentTarget) {
                  close();
                }
              }}
            >
              <div
                ref={dialogRef}
                className="attachment-modal__dialog"
                id={dialogId}
                role="dialog"
                aria-modal="true"
                aria-labelledby={titleId}
                tabIndex={-1}
              >
                <header className="attachment-modal__head">
                  <h2 className="attachment-modal__title" id={titleId} title={attachment.filename}>
                    {attachment.filename}
                  </h2>
                  <div className="attachment-modal__actions">
                    {kind === 'pdf' ? (
                      <button
                        type="button"
                        className="btn btn--ghost btn--small"
                        onClick={openInNewTab}
                        disabled={sourceBlob === null}
                      >
                        <ExternalLink size={14} aria-hidden="true" />
                        {t('mail.attachmentPreviewOpenTab')}
                      </button>
                    ) : null}
                    <button
                      type="button"
                      className="btn btn--ghost btn--small"
                      onClick={downloadSource}
                      disabled={sourceBlob === null}
                    >
                      <Download size={14} aria-hidden="true" />
                      {t('mail.attachmentPreviewDownload')}
                    </button>
                    <button
                      type="button"
                      className="icon-btn attachment-modal__close"
                      onClick={close}
                      aria-label={t('mail.attachmentPreviewCloseLabel', { filename: attachment.filename })}
                      title={t('mail.attachmentPreviewClose')}
                    >
                      <X size={16} aria-hidden="true" />
                    </button>
                  </div>
                </header>
                <div className={`attachment-modal__body attachment-preview--${kind}`}>
                  {status.state === 'loading' ? (
                    <p className="attachment-preview__note" role="status">
                      {t('mail.attachmentPreviewLoading')}
                    </p>
                  ) : status.state === 'error' ? (
                    <p
                      className="attachment-preview__note"
                      role="alert"
                      data-reason={status.reason}
                    >
                      {t('mail.attachmentPreviewError')}
                    </p>
                  ) : (
                    <PreviewBody
                      payload={status.payload}
                      label={label}
                      attachment={attachment}
                      onSelectSheet={selectSheet}
                      sheetError={sheetError}
                    />
                  )}
                </div>
              </div>
            </div>,
            document.body,
          )
        : null}
    </>
  );
}

/** The rendered payload: each kind paints in the place that can hold it. */
function PreviewBody({
  payload,
  label,
  attachment,
  onSelectSheet,
  sheetError,
}: {
  payload: PreviewPayload;
  label: string;
  attachment: AttachmentMeta;
  onSelectSheet: (bytes: ArrayBuffer, sheetName: string, sheetIndex: number) => void;
  sheetError: string | null;
}): JSX.Element {
  const { t } = useTranslation();
  if (payload.kind === 'image') {
    return <img className="attachment-preview__image" src={payload.url} alt={attachment.filename} />;
  }
  if (payload.kind === 'text') {
    return (
      <>
        <pre className="attachment-preview__text">{payload.text}</pre>
        {payload.truncated ? (
          <p className="attachment-preview__note">{t('mail.attachmentPreviewTruncated')}</p>
        ) : null}
      </>
    );
  }
  if (payload.kind === 'table') {
    return <PreviewTable rows={payload.rows} truncated={payload.truncated} />;
  }
  if (payload.kind === 'sheet') {
    return (
      <SheetBody
        sheets={payload.sheets}
        rows={payload.rows}
        truncated={payload.truncated}
        sheetError={sheetError}
        onSelect={(sheetName, sheetIndex) => onSelectSheet(payload.bytes, sheetName, sheetIndex)}
      />
    );
  }
  if (payload.kind === 'frame') {
    // Library-rendered HTML (docx, markdown): sanitized by DOMPurify, then
    // isolated in a frame that grants nothing and can load nothing.
    return (
      <iframe
        className="attachment-preview__frame"
        title={label}
        sandbox={PREVIEW_FRAME_SANDBOX}
        srcDoc={payload.html}
        referrerPolicy="no-referrer"
      />
    );
  }
  return (
    <div className="attachment-preview__pdf">
      {Array.from({ length: payload.pages }, (_, index) => (
        <PdfPage
          key={index}
          document={payload.document}
          pageNumber={index + 1}
          label={t('mail.attachmentPreviewPage', { page: index + 1 })}
        />
      ))}
      {payload.capped ? (
        <p className="attachment-preview__note">
          {t('mail.attachmentPreviewPageCap', { count: payload.pages })}
        </p>
      ) : null}
    </div>
  );
}

/**
 * One tabular payload (a CSV sheet or a worksheet) painted as a table.
 *
 * Every cell is a string rendered by React, so the table can never carry
 * markup: the bytes are data, and data is escaped. Both paths share this
 * component so the two caps (`PREVIEW_TABLE_MAX_ROWS`/`_COLUMNS`) and the one
 * truncation notice can never drift apart.
 */
function PreviewTable({
  rows,
  truncated,
}: {
  rows: string[][];
  truncated: boolean;
}): JSX.Element {
  const { t } = useTranslation();
  const [header, ...body] = rows;
  return (
    <div className="attachment-preview__table-wrap">
      <table className="attachment-preview__table">
        {header !== undefined ? (
          <thead>
            <tr>
              {header.slice(0, PREVIEW_TABLE_MAX_COLUMNS).map((cell, index) => (
                <th scope="col" key={index}>
                  {cell}
                </th>
              ))}
            </tr>
          </thead>
        ) : null}
        <tbody>
          {body.map((row, rowIndex) => (
            <tr key={rowIndex}>
              {row.slice(0, PREVIEW_TABLE_MAX_COLUMNS).map((cell, cellIndex) => (
                <td key={cellIndex}>{cell}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
      {truncated ? (
        <p className="attachment-preview__note">{t('mail.attachmentPreviewTruncated')}</p>
      ) : null}
    </div>
  );
}

/**
 * Display labels for the sheet selector.
 *
 * A repeated name gets an ordinal suffix ("Same (2)") so two crafted
 * identical names stay distinguishable without a new translation key
 * (Gitea #192 R3-002).
 */
function sheetLabels(sheets: string[]): string[] {
  const totals = new Map<string, number>();
  for (const name of sheets) {
    totals.set(name, (totals.get(name) ?? 0) + 1);
  }
  const seen = new Map<string, number>();
  return sheets.map((name) => {
    if ((totals.get(name) ?? 0) <= 1) {
      return name;
    }
    const occurrence = (seen.get(name) ?? 0) + 1;
    seen.set(name, occurrence);
    return occurrence === 1 ? name : `${name} (${occurrence})`;
  });
}

/**
 * A parsed workbook: its first sheet, plus a selector when it carries more.
 *
 * Only the bounded rows for the selected sheet ever cross the worker boundary;
 * picking another sheet dispatches the worker again instead of keeping an
 * unbounded workbook on the main thread.
 */
function SheetBody({
  sheets,
  rows,
  truncated,
  sheetError,
  onSelect,
}: {
  sheets: string[];
  rows: string[][];
  truncated: boolean;
  sheetError: string | null;
  onSelect: (sheetName: string, sheetIndex: number) => void;
}): JSX.Element {
  const { t } = useTranslation();
  const [selected, setSelected] = useState(0);
  const selectedIndex = selected < sheets.length ? selected : 0;
  const labels = sheetLabels(sheets);
  return (
    <>
      {sheets.length > 1 ? (
        <label className="attachment-preview__sheet">
          <span className="attachment-preview__sheet-label">
            {t('mail.attachmentPreviewSheet')}
          </span>
          <select
            className="attachment-preview__sheet-select"
            value={selectedIndex}
            onChange={(event) => {
              const index = Number(event.target.value);
              setSelected(index);
              const sheetName = sheets[index];
              if (sheetName !== undefined) {
                onSelect(sheetName, index);
              }
            }}
          >
            {sheets.map((sheet, index) => (
              // Keyed and valued by INDEX, never by name: a crafted workbook
              // can carry two identically named sheets, and a name key would
              // collide and make the second entry unreachable (Gitea #192 S6).
              <option key={index} value={index}>
                {labels[index] ?? sheet}
              </option>
            ))}
          </select>
        </label>
      ) : null}
      {sheetError !== null ? (
        <p className="attachment-preview__note" role="alert" data-reason={sheetError}>
          {t('mail.attachmentPreviewError')}
        </p>
      ) : null}
      <PreviewTable rows={rows} truncated={truncated} />
    </>
  );
}
