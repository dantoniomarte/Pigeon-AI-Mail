/// <reference types="vite/client" />
import { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';

import type { PDFDocumentProxy } from 'pdfjs-dist';

import {
  type AttachmentMeta,
  type PreviewKind,
  PREVIEW_PAGE_CAP,
  PREVIEW_TEXT_MAX_CHARS,
  attachmentExtension,
  buildPreviewFrame,
  canPreviewAttachment,
  fetchAttachment,
  parseDelimitedRows,
  previewKindFor,
} from '../api';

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

/** Rows and columns a CSV preview paints: enough to recognise the sheet, not
 *  enough to build an unbounded table from a hostile export. */
const PREVIEW_CSV_MAX_ROWS = 500;
const PREVIEW_CSV_MAX_COLUMNS = 40;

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

/** What a preview holds once its bytes have been turned into something. */
type PreviewPayload =
  | { kind: 'image'; url: string; revoke: boolean }
  | { kind: 'text'; text: string; truncated: boolean }
  | { kind: 'table'; rows: string[][]; truncated: boolean }
  | { kind: 'frame'; html: string }
  | { kind: 'pdf'; document: PDFDocumentProxy; pages: number; capped: boolean };

type PreviewStatus =
  | { state: 'loading' }
  | { state: 'error' }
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
    const parsed = parseDelimitedRows(capped, { maxRows: PREVIEW_CSV_MAX_ROWS + 1 });
    const rows = parsed.slice(0, PREVIEW_CSV_MAX_ROWS);
    return {
      kind: 'table',
      rows,
      // All three limits feed the one notice: byte cap, row cap and column cap.
      truncated:
        raw.length > capped.length ||
        parsed.length > PREVIEW_CSV_MAX_ROWS ||
        rows.some((row) => row.length > PREVIEW_CSV_MAX_COLUMNS),
    };
  }
  if (kind === 'markdown' || kind === 'docx') {
    const [{ default: DOMPurify }, { default: MarkdownIt }, mammoth] = await Promise.all([
      import('dompurify'),
      import('markdown-it'),
      kind === 'docx' ? import('mammoth') : Promise.resolve(null),
    ]);
    let dirty: string;
    if (kind === 'docx' && mammoth !== null) {
      // mammoth never emits script; it also never guarantees anything, so the
      // output is treated exactly like markdown's.
      const { value } = await mammoth.convertToHtml({ arrayBuffer: await readBlobBytes(blob) });
      dirty = value;
    } else {
      const markdown = new MarkdownIt({ html: false, linkify: false, breaks: true });
      dirty = markdown.render(await readBlobText(blob));
    }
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
        // Fit the panel width (a measured canvas is still unset on the first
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

/** One attachment's inline preview: a "View"/"Close preview" toggle + panel. */
export default function AttachmentPreview({
  apiKey,
  messageId,
  attachment,
  scheme = 'light',
}: AttachmentPreviewProps): JSX.Element | null {
  const { t } = useTranslation();
  const panelId = useId();
  const kind = previewKindFor(attachment.filename);
  const extension = attachmentExtension(attachment.filename);
  // Previews never auto-open: a link in a message must not be enough to make
  // the client parse hostile bytes.
  const [open, setOpen] = useState(false);
  const [status, setStatus] = useState<PreviewStatus>({ state: 'loading' });
  // Every object URL this preview created, revoked on close and on unmount.
  const objectUrls = useRef<string[]>([]);
  const pdfDocument = useRef<PDFDocumentProxy | null>(null);

  const releaseResources = useCallback(() => {
    for (const url of objectUrls.current) {
      URL.revokeObjectURL(url);
    }
    objectUrls.current = [];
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
    releaseResources();
  }, [messageId, attachment.id, releaseResources]);

  useEffect(() => {
    if (!open || kind === null) {
      return;
    }
    let cancelled = false;
    const controller = new AbortController();
    setStatus({ state: 'loading' });
    void (async () => {
      try {
        const blob = await fetchAttachment(apiKey, messageId, attachment.id, {
          signal: controller.signal,
        });
        if (cancelled) {
          return;
        }
        const payload = await buildPayload(kind, blob, extension, scheme);
        if (cancelled) {
          // The panel was closed while the bytes were parsing.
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
          pdfDocument.current = payload.document;
        }
        setStatus({ state: 'ready', payload });
      } catch {
        if (!cancelled && !controller.signal.aborted) {
          setStatus({ state: 'error' });
        }
      }
    })();
    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [open, apiKey, messageId, attachment.id, kind, extension, scheme]);

  const close = useCallback(() => {
    setOpen(false);
    releaseResources();
    setStatus({ state: 'loading' });
  }, [releaseResources]);

  // Closing the reader (or the whole message) releases the bytes with it.
  useEffect(() => releaseResources, [releaseResources]);

  const toggle = useCallback(() => {
    if (open) {
      close();
      return;
    }
    setOpen(true);
  }, [close, open]);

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
          className="attachment__action"
          onClick={toggle}
          aria-expanded={open}
          aria-controls={panelId}
          aria-label={
            open
              ? t('mail.attachmentPreviewCloseLabel', { filename: attachment.filename })
              : t('mail.attachmentPreviewOpenLabel', { filename: attachment.filename })
          }
        >
          {open ? t('mail.attachmentPreviewClose') : t('mail.attachmentPreviewOpen')}
        </button>
      </span>
      {open ? (
        <div
          className={`attachment-preview attachment-preview--${kind}`}
          id={panelId}
          role="region"
          aria-label={label}
        >
          {status.state === 'loading' ? (
            <p className="attachment-preview__note" role="status">
              {t('mail.attachmentPreviewLoading')}
            </p>
          ) : status.state === 'error' ? (
            <p className="attachment-preview__note" role="alert">
              {t('mail.attachmentPreviewError')}
            </p>
          ) : (
            <PreviewBody payload={status.payload} label={label} attachment={attachment} />
          )}
        </div>
      ) : null}
    </>
  );
}

/** The rendered payload: each kind paints in the place that can hold it. */
function PreviewBody({
  payload,
  label,
  attachment,
}: {
  payload: PreviewPayload;
  label: string;
  attachment: AttachmentMeta;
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
    const [header, ...rows] = payload.rows;
    return (
      <div className="attachment-preview__table-wrap">
        <table className="attachment-preview__table">
          {header !== undefined ? (
            <thead>
              <tr>
                {header.slice(0, PREVIEW_CSV_MAX_COLUMNS).map((cell, index) => (
                  <th scope="col" key={index}>
                    {cell}
                  </th>
                ))}
              </tr>
            </thead>
          ) : null}
          <tbody>
            {rows.map((row, rowIndex) => (
              <tr key={rowIndex}>
                {row.slice(0, PREVIEW_CSV_MAX_COLUMNS).map((cell, cellIndex) => (
                  <td key={cellIndex}>{cell}</td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
        {payload.truncated ? (
          <p className="attachment-preview__note">{t('mail.attachmentPreviewTruncated')}</p>
        ) : null}
      </div>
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
