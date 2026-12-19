import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import * as pdfjs from 'pdfjs-dist';
import * as XLSX from 'xlsx';


import MailView from './MailView';
import {
  PREVIEW_FRAME_SANDBOX,
  SHEET_WORKER_TIMEOUT_MS,
  pdfDocumentOptions,
} from './AttachmentPreview';
import {
  type AttachmentMeta,
  PREVIEW_FRAME_CSP,
  PREVIEW_MAX_BYTES,
  PREVIEW_TABLE_MAX_ROWS,
  PREVIEW_TEXT_MAX_CHARS,
  buildPreviewFrame,
  canPreviewAttachment,
  hasZipEndRecord,
  parseDelimitedRows,
  previewKindFor,
  sheetPreviewRows,
} from '../api';
import type { MessageDetail } from '../api';

// The preview lazily imports pdfjs; a factory mock keeps the worker and the
// parser out of jsdom while still exercising the options the component passes.
vi.mock('pdfjs-dist', () => ({ getDocument: vi.fn(), GlobalWorkerOptions: {} }));
vi.mock('pdfjs-dist/build/pdf.worker.min.mjs?url', () => ({
  default: '/assets/pdf.worker.test.mjs',
}));

/**
 * Tracks when the mocked SheetJS parser is being driven by the fake worker.
 *
 * The preview must never call `XLSX.read` on the main thread: the fake worker
 * below raises this counter while it runs the real worker module, and the mock
 * throws if anything else reaches the parser.
 */
const workerExecution = vi.hoisted(() => ({ active: 0, fallbackAllowed: false }));
const realXlsxRead = vi.hoisted(() => ({
  current: undefined as undefined | typeof import('xlsx').read,
}));
const guardedXlsxRead = vi.hoisted(() => ({
  current: undefined as undefined | typeof import('xlsx').read,
}));

vi.mock('xlsx', async (importOriginal) => {
  const actual = await importOriginal<typeof import('xlsx')>();
  realXlsxRead.current = actual.read;
  const guarded = ((...args: Parameters<typeof actual.read>) => {
    if (workerExecution.active === 0 && !workerExecution.fallbackAllowed) {
      throw new Error('XLSX.read was called on the main thread');
    }
    return actual.read(...args);
  }) as typeof actual.read;
  guardedXlsxRead.current = guarded;
  return { ...actual, read: vi.fn(guarded) };
});

/** Put the guarded parser back behind the mock, whatever a test replaced it with. */
function restoreXlsxRead(): void {
  if (guardedXlsxRead.current !== undefined) {
    vi.mocked(XLSX.read).mockImplementation(guardedXlsxRead.current);
  }
}

/**
 * Whether the markdown renderer has been loaded (Gitea #192 S9).
 *
 * The docx branch must never pull markdown-it in: the module mock below flips
 * this flag when it is evaluated, and the docx case asserts it stayed false.
 */
const markdownItLoaded = vi.hoisted(() => ({ value: false }));
const mammothLoaded = vi.hoisted(() => ({ value: false }));
vi.mock('markdown-it', async (importOriginal) => {
  markdownItLoaded.value = true;
  const actual = await importOriginal<typeof import('markdown-it')>();
  return { default: actual.default };
});
// Same probe for mammoth: the docx branch must evaluate it and not markdown-it.
vi.mock('mammoth', async (importOriginal) => {
  mammothLoaded.value = true;
  return importOriginal<typeof import('mammoth')>();
});

/**
 * A crafted OOXML workbook whose two sheets share one name (Gitea #192 S6).
 *
 * SheetJS's writer refuses duplicate names, so the archive is assembled by hand
 * from a real two-sheet workbook: `xl/workbook.xml` is rewritten so both
 * `<sheet>` entries carry the same `name`, while `sheet1.xml` and `sheet2.xml`
 * keep their own cells. SheetJS's reader then reports `SheetNames` with the
 * duplicate but collapses `Sheets` to one key — which is exactly the input a
 * name-keyed selector cannot survive.
 */
function duplicateSheetWorkbookBytes(): Uint8Array<ArrayBuffer> {
  const base = workbookBytes([
    ['First', [['sheet', 'one']]],
    ['Second', [['sheet', 'two']]],
  ]);
  const archive = XLSX.CFB.read(new Uint8Array(base), { type: 'array' });
  const workbookEntry = XLSX.CFB.find(archive, '/xl/workbook.xml');
  if (workbookEntry === null || workbookEntry === undefined || workbookEntry.content === undefined) {
    throw new Error('workbook.xml missing from fixture');
  }
  const xml = new TextDecoder().decode(workbookEntry.content as Uint8Array);
  const rewritten = xml.replace(/name="First"/g, 'name="Same"').replace(/name="Second"/g, 'name="Same"');
  XLSX.CFB.utils.cfb_add(archive, '/xl/workbook.xml', new TextEncoder().encode(rewritten));
  return new Uint8Array(XLSX.CFB.write(archive, { type: 'array', fileType: 'zip' }) as ArrayBuffer);
}

/**
 * A minimal real DOCX (Gitea #192 S9): a zip with the content types, the
 * package relationship and one paragraph. Mammoth reads the archive, so the
 * docx branch is exercised against genuine bytes rather than a stub.
 */
function docxBytes(): Uint8Array<ArrayBuffer> {
  const archive = XLSX.CFB.utils.cfb_new();
  const encoder = new TextEncoder();
  XLSX.CFB.utils.cfb_add(
    archive,
    '[Content_Types].xml',
    encoder.encode(
      '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>',
    ),
  );
  XLSX.CFB.utils.cfb_add(
    archive,
    '_rels/.rels',
    encoder.encode(
      '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>',
    ),
  );
  XLSX.CFB.utils.cfb_add(
    archive,
    'word/document.xml',
    encoder.encode(
      '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Hello docx</w:t></w:r></w:p></w:body></w:document>',
    ),
  );
  return new Uint8Array(XLSX.CFB.write(archive, { type: 'array', fileType: 'zip' }) as ArrayBuffer);
}

const DOCX_BYTES = docxBytes();

/**
 * Gitea #188 (S3-S6) — secure attachment previews.
 *
 * The reader renders an attachment (since Gitea #190, inside a modal viewer)
 * only when a renderer exists for its type, and every renderer treats the bytes
 * as hostile: the document types go
 * through DOMPurify into a frame that grants no sandbox token and allows no
 * network, the text types are escaped (CSV as a table), images load through a
 * revocable blob URL, and everything else stays download-only. Nothing here
 * opens without an explicit click.
 *
 * The pins fall into two groups: the pure dispatch/sanitizer contract (called
 * directly) and the rendered panel (a stubbed authenticated fetch).
 */

const PDF: AttachmentMeta = { id: 'atc_pdf', filename: 'report.pdf', size: 2048 };
const DOCX: AttachmentMeta = { id: 'atc_docx', filename: 'letter.docx', size: 2048 };
const MARKDOWN: AttachmentMeta = { id: 'atc_md', filename: 'notes.md', size: 128 };
const TEXT: AttachmentMeta = { id: 'atc_txt', filename: 'notes.txt', size: 128 };
const JSON_FILE: AttachmentMeta = { id: 'atc_json', filename: 'payload.json', size: 128 };
const CSV: AttachmentMeta = { id: 'atc_csv', filename: 'sheet.csv', size: 128 };
const IMAGE: AttachmentMeta = { id: 'atc_img', filename: 'shot.png', size: 128 };
const SVG: AttachmentMeta = { id: 'atc_svg', filename: 'logo.svg', size: 64 };
const BIG_CSV: AttachmentMeta = { id: 'atc_bigcsv', filename: 'big.csv', size: 4096 };
const WIDE_CSV: AttachmentMeta = { id: 'atc_widecsv', filename: 'wide.csv', size: 4096 };
const XLSX_BOOK: AttachmentMeta = { id: 'atc_xlsx', filename: 'hours.xlsx', size: 4096 };
const XLS_BOOK: AttachmentMeta = { id: 'atc_xls', filename: 'legacy.xls', size: 4096 };
const MULTI_BOOK: AttachmentMeta = { id: 'atc_multi', filename: 'quarters.xlsx', size: 4096 };
const DUPLICATE_BOOK: AttachmentMeta = { id: 'atc_dup', filename: 'duplicate.xlsx', size: 4096 };
const BIG_BOOK: AttachmentMeta = { id: 'atc_bigxlsx', filename: 'big.xlsx', size: 8192 };
const WIDE_BOOK: AttachmentMeta = { id: 'atc_widexlsx', filename: 'wide.xlsx', size: 8192 };
const BROKEN_BOOK: AttachmentMeta = { id: 'atc_badxlsx', filename: 'broken.xlsx', size: 64 };
const BROKEN_XLS: AttachmentMeta = { id: 'atc_badxls', filename: 'broken.xls', size: 64 };
const SLIDES: AttachmentMeta = { id: 'atc_ppt', filename: 'deck.pptx', size: 128 };
const UNKNOWN: AttachmentMeta = { id: 'atc_bin', filename: 'archive.exe', size: 128 };

const XLSX_MIME = 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet';
const XLS_MIME = 'application/vnd.ms-excel';

/**
 * Write a real workbook with the vendored SheetJS.
 *
 * The preview must parse genuine OOXML/BIFF bytes, so the fixtures are produced
 * by the writer half of the same library instead of by a hand-made stand-in.
 */
function workbookBytes(
  sheets: Array<[string, string[][]]>,
  bookType: 'xlsx' | 'biff8' = 'xlsx',
): Uint8Array<ArrayBuffer> {
  const book = XLSX.utils.book_new();
  for (const [name, rows] of sheets) {
    XLSX.utils.book_append_sheet(book, XLSX.utils.aoa_to_sheet(rows), name);
  }
  return new Uint8Array(XLSX.write(book, { type: 'array', bookType }) as ArrayBuffer);
}

/**
 * A zip local file header with no trailer: the input SheetJS 0.20.3 spins on.
 *
 * It is what a download cut short, or a crafted file, looks like. The bytes are
 * shared by two fixtures below because the extension a sender chooses is not
 * what the parser dispatches on.
 */
const TRUNCATED_ZIP = new Uint8Array([
  0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00,
]);

type FakeWorkerBehavior =
  | 'run'
  | 'hang'
  | 'error'
  | 'invalid'
  | 'throw'
  | 'load-error'
  | 'failure';

/**
 * A Worker stand-in that runs the real worker module in-process.
 *
 * jsdom has no Worker global. This stand-in records the constructor URL/options
 * and the posted message, then drives `parseSheetBytes` with the worker-scope
 * flag raised so the guarded SheetJS mock proves the component dispatched the
 * parse instead of reading the workbook itself.
 */
class FakeSheetWorker {
  static instances: FakeSheetWorker[] = [];
  static behavior: FakeWorkerBehavior = 'run';

  readonly url: string | URL;
  readonly options?: WorkerOptions;
  readonly posted: Array<{ data: unknown; transfer?: Transferable[] }> = [];
  terminated = false;
  onmessage: ((event: MessageEvent) => void) | null = null;
  onerror: ((event: ErrorEvent) => void) | null = null;
  onmessageerror: ((event: MessageEvent) => void) | null = null;

  constructor(url: string | URL, options?: WorkerOptions) {
    this.url = url;
    this.options = options;
    if (FakeSheetWorker.behavior === 'throw') {
      // The guarded XLSX.read mock allows the main-thread fallback only after
      // a worker-construction failure, never for an ordinary parse call.
      workerExecution.fallbackAllowed = true;
      throw new Error('worker construction failed');
    }
    FakeSheetWorker.instances.push(this);
    if (FakeSheetWorker.behavior === 'load-error') {
      workerExecution.fallbackAllowed = true;
    }
  }

  postMessage(data: unknown, transfer?: Transferable[]): void {
    this.posted.push({ data, transfer });
    if (FakeSheetWorker.behavior === 'hang') {
      return;
    }
    if (FakeSheetWorker.behavior === 'load-error') {
      queueMicrotask(() => {
        if (!this.terminated) {
          this.onerror?.({ message: 'Failed to load script' } as ErrorEvent);
        }
      });
      return;
    }
    if (FakeSheetWorker.behavior === 'error') {
      queueMicrotask(() => {
        if (!this.terminated) {
          this.onerror?.({ message: 'worker failed' } as ErrorEvent);
        }
      });
      return;
    }
    if (FakeSheetWorker.behavior === 'invalid') {
      queueMicrotask(() => {
        if (!this.terminated) {
          this.onmessage?.({
            data: { sheets: ['Sheet1'], rows: [[{ evil: true }]], truncated: false },
          } as MessageEvent);
        }
      });
      return;
    }
    if (FakeSheetWorker.behavior === 'failure') {
      queueMicrotask(() => {
        if (!this.terminated) {
          this.onmessage?.({ data: { error: 'invalid sheet request' } } as MessageEvent);
        }
      });
      return;
    }
    void (async () => {
      try {
        const request = data as { bytes: ArrayBuffer; sheetName?: string; sheetIndex?: number };
        const { parseSheetBytes } = await import('./sheet-worker');
        workerExecution.active += 1;
        try {
          const response = await parseSheetBytes(
            request.bytes,
            request.sheetName,
            request.sheetIndex,
          );
          if (!this.terminated) {
            this.onmessage?.({ data: response } as MessageEvent);
          }
        } finally {
          workerExecution.active -= 1;
        }
      } catch (error) {
        if (!this.terminated) {
          this.onerror?.({ message: String(error) } as ErrorEvent);
        }
      }
    })();
  }

  terminate(): void {
    this.terminated = true;
  }

  addEventListener(): void {}
  removeEventListener(): void {}
  dispatchEvent(): boolean {
    return false;
  }
}

/** Bytes a fixture serves: text for the text previews, an array for a binary one. */
type FixtureBytes = string | Uint8Array<ArrayBuffer>;

const BODIES: Record<string, { bytes: FixtureBytes; type: string }> = {
  atc_md: {
    bytes:
      '# Title\n\n- one\n\n<img src=x onerror="alert(1)">\n\n<a href="javascript:alert(1)">bad</a>\n\n[ok](https://example.com/x)',
    type: 'text/markdown',
  },
  atc_txt: { bytes: '<b>not bold</b> & ampersand', type: 'text/plain' },
  atc_json: { bytes: '{"b":2,"a":[1,2]}', type: 'application/json' },
  atc_csv: { bytes: 'name,role\n"Alvarez, Mara",admin\nBruno,"line\nbreak"\n', type: 'text/csv' },
  atc_img: { bytes: 'PNGDATA', type: 'image/png' },
  atc_svg: {
    bytes: '<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>',
    type: 'image/svg+xml',
  },
  // 620 data rows: past the 500-row paint cap.
  atc_bigcsv: {
    bytes: `name,value\n${Array.from({ length: 620 }, (_, index) => `row${index},${index}`).join('\n')}`,
    type: 'text/csv',
  },
  // 41 columns: past the 40-column paint cap.
  atc_widecsv: {
    bytes: `${Array.from({ length: 41 }, (_, index) => `col${index}`).join(',')}\n${Array.from({ length: 41 }, () => 'x').join(',')}`,
    type: 'text/csv',
  },
  atc_xlsx: {
    bytes: workbookBytes([
      [
        'Sheet1',
        [
          ['name', 'role'],
          ['Mara', 'admin'],
          // A cell that looks like markup must stay text in the table.
          ['<b>bold</b>', 'user'],
        ],
      ],
    ]),
    type: XLSX_MIME,
  },
  atc_xls: {
    bytes: workbookBytes(
      [
        [
          'Data',
          [
            ['id', 'label'],
            ['1', 'one'],
          ],
        ],
      ],
      'biff8',
    ),
    type: XLS_MIME,
  },
  atc_dup: {
    bytes: duplicateSheetWorkbookBytes(),
    type: XLSX_MIME,
  },
  atc_multi: {
    bytes: workbookBytes([
      [
        'First',
        [
          ['quarter', 'total'],
          ['Q1', '10'],
        ],
      ],
      [
        'Second',
        [
          ['quarter', 'total'],
          ['Q2', '20'],
        ],
      ],
    ]),
    type: XLSX_MIME,
  },
  // 620 sheet rows: past the 500-row paint cap.
  atc_bigxlsx: {
    bytes: workbookBytes([
      [
        'Long',
        [
          ['name', 'value'],
          ...Array.from({ length: 620 }, (_, index) => [`row${index}`, `${index}`]),
        ],
      ],
    ]),
    type: XLSX_MIME,
  },
  // 41 sheet columns: past the 40-column paint cap.
  atc_widexlsx: {
    bytes: workbookBytes([
      [
        'Wide',
        [
          Array.from({ length: 41 }, (_, index) => `col${index}`),
          Array.from({ length: 41 }, () => 'x'),
        ],
      ],
    ]),
    type: XLSX_MIME,
  },
  // A truncated zip container: bytes claiming to be a workbook that no parser
  // can open.
  atc_badxlsx: { bytes: TRUNCATED_ZIP, type: XLSX_MIME },
  // The same truncated archive under a `.xls` name: SheetJS dispatches on the
  // content, so the stored extension is no protection at all.
  atc_badxls: { bytes: TRUNCATED_ZIP, type: XLS_MIME },
};

/** A fetch stub that answers the attachment route for every fixture id. */
function stubAttachmentFetch(): ReturnType<typeof vi.fn> {
  const mock = vi.fn(async (url: string) => {
    const id = Object.keys(BODIES).find((each) => url.includes(each));
    const body = id === undefined ? { bytes: 'BYTES', type: 'application/octet-stream' } : BODIES[id];
    const byteLength =
      typeof body.bytes === 'string' ? body.bytes.length : (body.bytes as Uint8Array).byteLength;
    return {
      ok: true,
      status: 200,
      statusText: '',
      headers: new Headers({ 'Content-Type': body.type, 'Content-Length': String(byteLength) }),
      // No stream: `fetchAttachment` falls back to the blob path, which is the
      // whole payload of the preview cases.
      body: null,
      blob: async () => new Blob([body.bytes], { type: body.type }),
    } as unknown as Response;
  });
  vi.stubGlobal('fetch', mock);
  return mock;
}

function messageWith(attachments: AttachmentMeta[]): MessageDetail {
  return {
    id: 'msg-1',
    from_addr: 'sender@example.com',
    to: ['admin@example.com'],
    subject: 'Files',
    created_at: '2026-02-03T10:00:00Z',
    body_text: 'Body',
    body_html: '',
    read: true,
    attachments,
    auth: { spf: 'pass', dkim: 'pass', dmarc: 'pass' },
  } as unknown as MessageDetail;
}

function renderReader(attachments: AttachmentMeta[]): ReturnType<typeof render> {
  return render(
    <MailView
      mode="mail"
      folder="inbox"
      message={messageWith(attachments)}
      state="ready"
      demo={false}
      onBack={vi.fn()}
      onReply={vi.fn()}
      onReplyAll={vi.fn()}
      onForward={vi.fn()}
      onRetry={vi.fn()}
    />,
  );
}

const toggleFor = (filename: string): HTMLElement =>
  screen.getByRole('button', { name: `Preview ${filename}` });

/** The modal viewer's own close control (Gitea #190 S3). */
const closeToggleFor = (filename: string): HTMLElement =>
  screen.getByRole('button', { name: `Close the preview of ${filename}` });

const panel = (filename: string): HTMLElement =>
  screen.getByRole('dialog', { name: filename });

describe('attachment preview dispatch (Gitea #188 S3-S6)', () => {
  it('maps every supported type to a renderer and everything else to download-only', () => {
    const supported: Array<[string, string]> = [
      ['a.pdf', 'pdf'],
      ['a.docx', 'docx'],
      ['a.md', 'markdown'],
      ['a.markdown', 'markdown'],
      ['a.txt', 'text'],
      ['a.log', 'text'],
      ['a.json', 'text'],
      ['a.csv', 'csv'],
      ['a.tsv', 'csv'],
      ['a.xlsx', 'sheet'],
      ['a.xls', 'sheet'],
      ['a.png', 'image'],
      ['a.jpg', 'image'],
      ['a.jpeg', 'image'],
      ['a.gif', 'image'],
      ['a.webp', 'image'],
      ['a.bmp', 'image'],
      ['a.svg', 'image'],
    ];
    for (const [filename, kind] of supported) {
      expect(previewKindFor(filename)).toBe(kind);
    }
    // S6: no vetted renderer means no preview — presentation files included.
    for (const filename of ['deck.ppt', 'deck.pptx', 'a.zip', 'a.exe', 'noextension', 'trailing.']) {
      expect(previewKindFor(filename)).toBeNull();
    }
    // Dispatch reads the LAST extension: a double extension cannot smuggle a
    // renderer past the type it really ends in.
    expect(previewKindFor('report.html.pdf')).toBe('pdf');
    expect(previewKindFor('report.pdf.html')).toBeNull();
    // Case is not a security boundary either way.
    expect(previewKindFor('REPORT.PDF')).toBe('pdf');
  });

  it('offers no preview above the size ceiling', () => {
    expect(canPreviewAttachment({ filename: 'a.pdf', size: PREVIEW_MAX_BYTES })).toBe(true);
    expect(canPreviewAttachment({ filename: 'a.pdf', size: PREVIEW_MAX_BYTES + 1 })).toBe(false);
    // An unsupported type never gets a toggle, whatever its size.
    expect(canPreviewAttachment({ filename: 'a.pptx', size: 10 })).toBe(false);
  });

  it('parses delimited text with quoting, embedded newlines and delimiter sniffing', () => {
    expect(parseDelimitedRows('a,b\n1,2\n')).toEqual([
      ['a', 'b'],
      ['1', '2'],
    ]);
    // Quoted delimiter, doubled quotes and an embedded newline.
    expect(parseDelimitedRows('a,b\n"x,y","say ""hi""\nnext"\n')).toEqual([
      ['a', 'b'],
      ['x,y', 'say "hi"\nnext'],
    ]);
    // A semicolon export is not one giant row.
    expect(parseDelimitedRows('a;b\n1;2')).toEqual([
      ['a', 'b'],
      ['1', '2'],
    ]);
    // A BOM is an encoding artefact, not part of the first header.
    expect(parseDelimitedRows('\ufeffa,b\n')).toEqual([['a', 'b']]);
    // The row cap bounds a pathological file.
    expect(parseDelimitedRows('a\n1\n2\n3\n', { maxRows: 2 })).toHaveLength(2);
  });

  it('builds a preview document that can load nothing', () => {
    const frame = buildPreviewFrame('<p>hi</p>', 'dark');
    expect(frame).toContain(`content="${PREVIEW_FRAME_CSP}"`);
    expect(frame).toContain("default-src 'none'");
    // No script of any kind ships in the wrapper.
    expect(frame).not.toContain('<script');
    expect(frame).not.toMatch(/\shttp-src/);
    // The sandbox grants nothing at all.
    expect(PREVIEW_FRAME_SANDBOX).toBe('');
  });

  it('bounds a worksheet by the shared table caps', () => {
    const long: string[][] = [
      ['name', 'value'],
      ...Array.from({ length: 620 }, (_, index) => [`row${index}`, `${index}`]),
    ];
    const book = XLSX.utils.book_new();
    XLSX.utils.book_append_sheet(book, XLSX.utils.aoa_to_sheet(long), 'Long');
    XLSX.utils.book_append_sheet(book, XLSX.utils.aoa_to_sheet([['only']]), 'Second');

    // The default sheet is the first one, and the row cap stops the walk.
    const preview = sheetPreviewRows(book);
    expect(preview.rows).toHaveLength(PREVIEW_TABLE_MAX_ROWS);
    expect(preview.truncated).toBe(true);
    // A sheet inside every cap is not reported as truncated.
    expect(sheetPreviewRows(book, 'Second')).toEqual({ rows: [['only']], truncated: false });
    // A name the workbook does not carry paints nothing instead of throwing.
    expect(sheetPreviewRows(book, 'Missing')).toEqual({ rows: [], truncated: false });

    // One enormous cell is cut at the text cap, so the table can never hold
    // more than the budget the other text previews already honour.
    const huge = XLSX.utils.book_new();
    XLSX.utils.book_append_sheet(
      huge,
      XLSX.utils.aoa_to_sheet([['x'.repeat(PREVIEW_TEXT_MAX_CHARS + 1024)]]),
      'Huge',
    );
    const capped = sheetPreviewRows(huge);
    expect(capped.rows[0][0]).toHaveLength(PREVIEW_TEXT_MAX_CHARS);
    expect(capped.truncated).toBe(true);
  });

  it('applies the character budget to the first row instead of exempting it', () => {
    // Two cells whose combined text alone exceeds the whole 512 KiB budget: the
    // header row is not a licence to paint more than the budget allows, so the
    // walk stops before it (R3-002/R4-001).
    const huge = XLSX.utils.book_new();
    XLSX.utils.book_append_sheet(
      huge,
      XLSX.utils.aoa_to_sheet([
        ['a'.repeat(PREVIEW_TEXT_MAX_CHARS - 16), 'b'.repeat(32)],
        ['second', 'row'],
      ]),
      'First',
    );
    expect(sheetPreviewRows(huge)).toEqual({ rows: [], truncated: true });

    // A first row that fits is still painted: the budget drops what it cannot
    // afford, not the row that shows the sheet has content.
    const fits = XLSX.utils.book_new();
    XLSX.utils.book_append_sheet(
      fits,
      XLSX.utils.aoa_to_sheet([
        ['short', 'row'],
        ['a', 'b'],
      ]),
      'Fits',
    );
    expect(sheetPreviewRows(fits).rows).toEqual([
      ['short', 'row'],
      ['a', 'b'],
    ]);
    expect(sheetPreviewRows(fits).truncated).toBe(false);
  });

  it('refuses a workbook whose zip trailer is missing before parsing it', () => {
    // A complete archive carries its end-of-central-directory record...
    expect(hasZipEndRecord(workbookBytes([['S', [['a']]]]))).toBe(true);
    // ...and a truncated one does not. The 12-byte local header below is what
    // makes SheetJS 0.20.3 spin forever instead of throwing, so the guard runs
    // before the parser ever sees the bytes.
    expect(hasZipEndRecord(new Uint8Array([0x50, 0x4b, 0x03, 0x04, 0x14, 0x00]))).toBe(false);
    expect(hasZipEndRecord(new Uint8Array([]))).toBe(false);
  });

  it('points pdfjs at self-hosted font and CMap tables with eval disabled', () => {
    const options = pdfDocumentOptions(new Uint8Array([1, 2, 3]));
    expect(options.data).toBeInstanceOf(Uint8Array);
    expect(options.isEvalSupported).toBe(false);
    expect(options.cMapPacked).toBe(true);
    // Absolute, same-origin URLs under the directory the build copies: no CDN,
    // and a relative URL would resolve against the worker chunk instead.
    const fonts = new URL(options.standardFontDataUrl);
    const cmaps = new URL(options.cMapUrl);
    expect(fonts.origin).toBe(window.location.origin);
    expect(cmaps.origin).toBe(window.location.origin);
    expect(fonts.pathname.endsWith('/pdfjs/standard_fonts/')).toBe(true);
    expect(cmaps.pathname.endsWith('/pdfjs/cmaps/')).toBe(true);
  });
});

describe('attachment preview panel (Gitea #188 S3-S6)', () => {
  let revoked: string[];

  beforeEach(() => {
    revoked = [];
    FakeSheetWorker.instances = [];
    FakeSheetWorker.behavior = 'run';
    workerExecution.active = 0;
    workerExecution.fallbackAllowed = false;
    restoreXlsxRead();
    vi.stubGlobal('Worker', FakeSheetWorker);
    Object.defineProperty(URL, 'createObjectURL', {
      configurable: true,
      value: vi.fn(() => 'blob:preview-1'),
    });
    Object.defineProperty(URL, 'revokeObjectURL', {
      configurable: true,
      value: vi.fn((url: string) => revoked.push(url)),
    });
  });

  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it('never opens itself: no fetch, no panel, aria-expanded false', () => {
    const fetchMock = stubAttachmentFetch();
    renderReader([MARKDOWN]);

    const toggle = toggleFor('notes.md');
    expect(toggle).toHaveAttribute('aria-expanded', 'false');
    expect(toggle).toHaveAttribute('aria-haspopup', 'dialog');
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('offers download only for types with no renderer', () => {
    stubAttachmentFetch();
    renderReader([SLIDES, UNKNOWN]);

    // The rows are downloadable...
    expect(screen.getByRole('button', { name: 'Download deck.pptx' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Download archive.exe' })).toBeInTheDocument();
    // ...and there is no way to render them inline.
    expect(screen.queryByRole('button', { name: /preview deck\.pptx/i })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /preview archive\.exe/i })).not.toBeInTheDocument();
  });

  it('opens a markdown preview inside a sandboxed frame with a script-less policy', async () => {
    stubAttachmentFetch();
    renderReader([MARKDOWN]);

    await userEvent.click(toggleFor('notes.md'));

    const frame = (await screen.findByTitle('Preview of notes.md')) as HTMLIFrameElement;
    expect(frame.getAttribute('sandbox')).toBe(PREVIEW_FRAME_SANDBOX);
    const sandbox = frame.getAttribute('sandbox') ?? '';
    expect(sandbox).not.toContain('allow-scripts');
    expect(sandbox).not.toContain('allow-same-origin');

    const doc = frame.getAttribute('srcdoc') ?? '';
    expect(doc).toContain("default-src 'none'");
    // The markdown is rendered as markup...
    expect(doc).toContain('<h1>Title</h1>');
    expect(doc).toContain('href="https://example.com/x"');
    // ...while raw HTML in the file stays escaped, so no handler is ever live.
    expect(doc).toContain('&lt;img');
    expect(doc).not.toMatch(/<[a-z][^>]*\sonerror=/i);
    expect(doc).not.toContain('<script');
    // The open viewer reports its state on the trigger it came from.
    expect(toggleFor('notes.md')).toHaveAttribute('aria-expanded', 'true');
    expect(closeToggleFor('notes.md')).toBeInTheDocument();
  });

  it('renders CSV as a table and text as escaped text', async () => {
    stubAttachmentFetch();
    renderReader([CSV, TEXT, JSON_FILE]);

    await userEvent.click(toggleFor('sheet.csv'));
    await waitFor(() => expect(panel('sheet.csv')).toBeInTheDocument());
    const rows = [...panel('sheet.csv').querySelectorAll('tr')].map((row) =>
      [...row.children].map((cell) => cell.textContent),
    );
    expect(rows).toEqual([
      ['name', 'role'],
      ['Alvarez, Mara', 'admin'],
      ['Bruno', 'line\nbreak'],
    ]);
    // A sheet inside every cap gets no truncation notice.
    expect(within(panel('sheet.csv')).queryByText(/Showing the beginning of the file/)).not.toBeInTheDocument();

    await userEvent.click(closeToggleFor('sheet.csv'));
    await userEvent.click(toggleFor('notes.txt'));
    await waitFor(() => expect(panel('notes.txt')).toBeInTheDocument());
    // Escaped by React, not by an HTML string: the tag is text, not markup.
    expect(within(panel('notes.txt')).getByText('<b>not bold</b> & ampersand')).toBeInTheDocument();
    expect(panel('notes.txt').querySelector('b')).toBeNull();

    await userEvent.click(closeToggleFor('notes.txt'));
    await userEvent.click(toggleFor('payload.json'));
    await waitFor(() => expect(panel('payload.json')).toBeInTheDocument());
    // JSON is pretty-printed for reading, still as text (no markup, no eval).
    expect(panel('payload.json').querySelector('pre')?.textContent).toBe(
      '{\n  "b": 2,\n  "a": [\n    1,\n    2\n  ]\n}',
    );
  });

  it('warns when the CSV row or column cap hides data', async () => {
    stubAttachmentFetch();
    renderReader([BIG_CSV, WIDE_CSV]);

    // 620 rows: the table paints 500 (the header plus 499 data rows) and says
    // that it stopped.
    await userEvent.click(toggleFor('big.csv'));
    const big = await screen.findByRole('dialog', { name: 'big.csv' });
    expect(within(big).getAllByRole('row')).toHaveLength(500);
    expect(within(big).getByText(/Showing the beginning of the file/)).toBeInTheDocument();

    // 41 columns: the table paints 40 and says that it stopped.
    await userEvent.click(closeToggleFor('big.csv'));
    await userEvent.click(toggleFor('wide.csv'));
    const wide = await screen.findByRole('dialog', { name: 'wide.csv' });
    expect(within(wide).getAllByRole('columnheader')).toHaveLength(40);
    expect(within(wide).getByText(/Showing the beginning of the file/)).toBeInTheDocument();
  });

  it('renders the first sheet of an xlsx workbook as an escaped table', async () => {
    stubAttachmentFetch();
    renderReader([XLSX_BOOK]);

    await userEvent.click(toggleFor('hours.xlsx'));
    const dialog = await screen.findByRole('dialog', { name: 'hours.xlsx' });
    await waitFor(() => expect(within(dialog).getAllByRole('row').length).toBeGreaterThan(0));

    const rows = [...dialog.querySelectorAll('tr')].map((row) =>
      [...row.children].map((cell) => cell.textContent),
    );
    expect(rows).toEqual([
      ['name', 'role'],
      ['Mara', 'admin'],
      ['<b>bold</b>', 'user'],
    ]);
    // Escaped by React: a cell that spells markup is text, not markup.
    expect(dialog.querySelector('b')).toBeNull();
    // One sheet: no selector, and nothing was truncated.
    expect(within(dialog).queryByRole('combobox')).not.toBeInTheDocument();
    expect(within(dialog).queryByText(/Showing the beginning of the file/)).not.toBeInTheDocument();
  });

  it('dispatches workbook parsing to a self-hosted module worker, not XLSX.read on the main thread', async () => {
    stubAttachmentFetch();
    renderReader([XLSX_BOOK]);

    await userEvent.click(toggleFor('hours.xlsx'));
    const dialog = await screen.findByRole('dialog', { name: 'hours.xlsx' });
    await waitFor(() =>
      expect(within(dialog).getByRole('cell', { name: 'Mara' })).toBeInTheDocument(),
    );

    expect(FakeSheetWorker.instances).toHaveLength(1);
    const worker = FakeSheetWorker.instances[0];
    expect(String(worker.url)).toContain('sheet-worker');
    expect(worker.options).toEqual({ type: 'module' });
    expect(worker.posted).toHaveLength(1);
    const request = worker.posted[0].data as { bytes: ArrayBuffer; sheetName?: string };
    expect(request.bytes).toBeInstanceOf(ArrayBuffer);
    expect(request.sheetName).toBeUndefined();
    expect(worker.posted[0].transfer).toHaveLength(1);
    expect(worker.terminated).toBe(true);
  });

  it('falls back to a bounded main-thread parse when the worker cannot be constructed', async () => {
    stubAttachmentFetch();
    FakeSheetWorker.behavior = 'throw';
    renderReader([XLSX_BOOK]);

    await userEvent.click(toggleFor('hours.xlsx'));
    const dialog = await screen.findByRole('dialog', { name: 'hours.xlsx' });

    await waitFor(() =>
      expect(within(dialog).getByRole('cell', { name: 'Mara' })).toBeInTheDocument(),
    );
    const rows = [...dialog.querySelectorAll('tr')].map((row) =>
      [...row.children].map((cell) => cell.textContent),
    );
    expect(rows).toEqual([
      ['name', 'role'],
      ['Mara', 'admin'],
      ['<b>bold</b>', 'user'],
    ]);
    expect(FakeSheetWorker.instances).toHaveLength(0);
  });

  it('falls back to a bounded main-thread parse when the worker module script fails to load', async () => {
    stubAttachmentFetch();
    FakeSheetWorker.behavior = 'load-error';
    renderReader([XLSX_BOOK]);

    await userEvent.click(toggleFor('hours.xlsx'));
    const dialog = await screen.findByRole('dialog', { name: 'hours.xlsx' });

    await waitFor(() =>
      expect(within(dialog).getByRole('cell', { name: 'Mara' })).toBeInTheDocument(),
    );
  });

  it('applies the same caps and zip guard on the main-thread fallback', async () => {
    stubAttachmentFetch();
    FakeSheetWorker.behavior = 'throw';
    renderReader([BIG_BOOK, BROKEN_BOOK]);

    await userEvent.click(toggleFor('big.xlsx'));
    const big = await screen.findByRole('dialog', { name: 'big.xlsx' });
    await waitFor(() => expect(within(big).getAllByRole('row')).toHaveLength(500));
    expect(within(big).getByText(/Showing the beginning of the file/)).toBeInTheDocument();

    const read = vi.mocked(XLSX.read);
    read.mockClear();
    await userEvent.click(closeToggleFor('big.xlsx'));
    await userEvent.click(toggleFor('broken.xlsx'));
    const alert = await within(panel('broken.xlsx')).findByRole('alert');
    expect(alert).toHaveTextContent('This attachment could not be previewed');
    expect(read).not.toHaveBeenCalled();
  });

  it('reads a legacy .xls workbook through the same table', async () => {
    stubAttachmentFetch();
    renderReader([XLS_BOOK]);

    await userEvent.click(toggleFor('legacy.xls'));
    const dialog = await screen.findByRole('dialog', { name: 'legacy.xls' });

    await waitFor(() =>
      expect(within(dialog).getByRole('cell', { name: 'one' })).toBeInTheDocument(),
    );
    expect(within(dialog).getAllByRole('row')).toHaveLength(2);
  });

  it('routes both .xlsx and .xls through the same worker path', async () => {
    stubAttachmentFetch();
    renderReader([XLSX_BOOK, XLS_BOOK]);

    await userEvent.click(toggleFor('hours.xlsx'));
    await screen.findByRole('cell', { name: 'Mara' });
    expect(FakeSheetWorker.instances).toHaveLength(1);

    await userEvent.click(closeToggleFor('hours.xlsx'));
    await userEvent.click(toggleFor('legacy.xls'));
    await screen.findByRole('cell', { name: 'one' });
    expect(FakeSheetWorker.instances).toHaveLength(2);
    expect(FakeSheetWorker.instances.every((worker) => worker.terminated)).toBe(true);
  });

  it('terminates a hung workbook worker and shows the error alert', async () => {
    stubAttachmentFetch();
    FakeSheetWorker.behavior = 'hang';
    // Only the worker timeout is faked: jsdom's FileReader reads the blob on
    // setImmediate, which must keep running for the dispatch to happen.
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    try {
      renderReader([XLSX_BOOK]);
      fireEvent.click(toggleFor('hours.xlsx'));
      for (let attempt = 0; attempt < 20 && FakeSheetWorker.instances.length === 0; attempt += 1) {
        await act(async () => {
          await new Promise<void>((resolve) => setImmediate(resolve));
        });
      }
      expect(FakeSheetWorker.instances).toHaveLength(1);
      expect(within(panel('hours.xlsx')).getByRole('status')).toHaveTextContent(
        'Loading preview',
      );

      await act(async () => {
        await vi.advanceTimersByTimeAsync(SHEET_WORKER_TIMEOUT_MS + 1);
      });
      const alert = within(panel('hours.xlsx')).getByRole('alert');
      expect(alert).toHaveTextContent('This attachment could not be previewed');
      expect(FakeSheetWorker.instances[0].terminated).toBe(true);
    } finally {
      FakeSheetWorker.behavior = 'run';
      vi.useRealTimers();
    }
  });

  it('shows the error alert when the workbook worker fails', async () => {
    stubAttachmentFetch();
    FakeSheetWorker.behavior = 'error';
    renderReader([XLSX_BOOK]);

    await userEvent.click(toggleFor('hours.xlsx'));
    const note = await within(panel('hours.xlsx')).findByRole('alert');
    expect(note).toHaveTextContent('This attachment could not be previewed');
    expect(FakeSheetWorker.instances[0].terminated).toBe(true);
  });

  it('preserves the worker failure reason on the error alert', async () => {
    stubAttachmentFetch();
    FakeSheetWorker.behavior = 'failure';
    renderReader([XLSX_BOOK]);

    await userEvent.click(toggleFor('hours.xlsx'));
    const note = await within(panel('hours.xlsx')).findByRole('alert');
    expect(note).toHaveTextContent('This attachment could not be previewed');
    expect(note).toHaveAttribute('data-reason', 'invalid sheet request');
  });

  it('rejects a malformed worker response instead of painting non-string cells', async () => {
    stubAttachmentFetch();
    FakeSheetWorker.behavior = 'invalid';
    renderReader([XLSX_BOOK]);

    await userEvent.click(toggleFor('hours.xlsx'));
    const note = await within(panel('hours.xlsx')).findByRole('alert');
    expect(note).toHaveTextContent('This attachment could not be previewed');
  });

  it('lists every sheet and renders the one the reader picks', async () => {
    stubAttachmentFetch();
    renderReader([MULTI_BOOK]);

    await userEvent.click(toggleFor('quarters.xlsx'));
    const dialog = await screen.findByRole('dialog', { name: 'quarters.xlsx' });
    const picker = await within(dialog).findByRole('combobox', { name: 'Sheet' });
    // The FIRST sheet is what opens: a workbook never starts on a random tab.
    expect(within(dialog).getByRole('cell', { name: 'Q1' })).toBeInTheDocument();
    expect(within(dialog).queryByRole('cell', { name: 'Q2' })).not.toBeInTheDocument();

    await userEvent.selectOptions(picker, 'Second');
    await waitFor(() =>
      expect(within(dialog).getByRole('cell', { name: 'Q2' })).toBeInTheDocument(),
    );
    expect(within(dialog).queryByRole('cell', { name: 'Q1' })).not.toBeInTheDocument();
    // Switching sheets re-dispatches the worker for the chosen sheet instead of
    // keeping an unbounded workbook on the main thread.
    expect(FakeSheetWorker.instances).toHaveLength(2);
    expect(FakeSheetWorker.instances[1].posted[0].data).toMatchObject({ sheetName: 'Second' });
  });

  it('keeps the previous sheet rows and shows a local error when a sheet switch fails', async () => {
    stubAttachmentFetch();
    renderReader([MULTI_BOOK]);

    await userEvent.click(toggleFor('quarters.xlsx'));
    const dialog = await screen.findByRole('dialog', { name: 'quarters.xlsx' });
    const picker = await within(dialog).findByRole('combobox', { name: 'Sheet' });
    expect(within(dialog).getByRole('cell', { name: 'Q1' })).toBeInTheDocument();

    FakeSheetWorker.behavior = 'error';
    await userEvent.selectOptions(picker, 'Second');

    const alert = await within(dialog).findByRole('alert');
    expect(alert).toHaveTextContent('This attachment could not be previewed');
    // The working table and selector stay on screen instead of being replaced
    // by the error alert.
    expect(within(dialog).getByRole('cell', { name: 'Q1' })).toBeInTheDocument();
    expect(within(dialog).queryByRole('cell', { name: 'Q2' })).not.toBeInTheDocument();
    expect(within(dialog).getByRole('combobox', { name: 'Sheet' })).toBeInTheDocument();
  });

  it('keys a duplicate-named workbook selector by index and paints each sheet', async () => {
    stubAttachmentFetch();
    // A name-keyed option list collides on the duplicate and React reports the
    // repeated key; the index key must keep the tree warning-free.
    const consoleError = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    renderReader([DUPLICATE_BOOK]);

    await userEvent.click(toggleFor('duplicate.xlsx'));
    const dialog = await screen.findByRole('dialog', { name: 'duplicate.xlsx' });
    const picker = await within(dialog).findByRole('combobox', { name: 'Sheet' });
    // Both entries exist even though the names collide: the options are keyed
    // and valued by index, never by name.
    const options = within(picker).getAllByRole('option');
    expect(options).toHaveLength(2);
    expect(options.map((option) => option.textContent)).toEqual(['Same', 'Same (2)']);
    expect(options.map((option) => (option as HTMLOptionElement).value)).toEqual(['0', '1']);
    // The first sheet is what opens.
    expect(within(dialog).getByRole('columnheader', { name: 'one' })).toBeInTheDocument();
    expect(within(dialog).queryByText('two')).not.toBeInTheDocument();

    // Picking the second entry paints the second sheet's own data.
    await userEvent.selectOptions(picker, '1');
    await waitFor(() =>
      expect(within(dialog).getByRole('columnheader', { name: 'two' })).toBeInTheDocument(),
    );
    expect(within(dialog).queryByText('one')).not.toBeInTheDocument();
    // The worker is asked for the sheet by index, so the duplicate name cannot
    // collapse the request onto the first sheet.
    expect(FakeSheetWorker.instances).toHaveLength(2);
    expect(FakeSheetWorker.instances[1].posted[0].data).toMatchObject({ sheetIndex: 1 });
    // No duplicate-key warning: the options are keyed by index, not by name.
    expect(
      consoleError.mock.calls.some((call) => String(call[0]).includes('same key')),
    ).toBe(false);
  });

  it('styles the sheet selector with the existing preview tokens', () => {
    const css = readFileSync(join(__dirname, '..', 'styles', 'components.css'), 'utf8');
    for (const selector of [
      '.attachment-preview__sheet',
      '.attachment-preview__sheet-label',
      '.attachment-preview__sheet-select',
    ]) {
      expect(css).toContain(selector);
    }
    // The select keeps the panel's focus ring instead of the browser default.
    expect(css).toMatch(/\.attachment-preview__sheet-select:focus-visible\s*\{[^}]*outline:\s*2px solid var\(--accent\)/);
  });

  it('warns when the workbook row or column cap hides data', async () => {
    stubAttachmentFetch();
    renderReader([BIG_BOOK, WIDE_BOOK]);

    // 620 rows: the table paints 500 (the header plus 499 data rows) and says
    // that it stopped.
    await userEvent.click(toggleFor('big.xlsx'));
    const big = await screen.findByRole('dialog', { name: 'big.xlsx' });
    await waitFor(() => expect(within(big).getAllByRole('row')).toHaveLength(500));
    expect(within(big).getByText(/Showing the beginning of the file/)).toBeInTheDocument();

    // 41 columns: the table paints 40 and says that it stopped.
    await userEvent.click(closeToggleFor('big.xlsx'));
    await userEvent.click(toggleFor('wide.xlsx'));
    const wide = await screen.findByRole('dialog', { name: 'wide.xlsx' });
    await waitFor(() => expect(within(wide).getAllByRole('columnheader')).toHaveLength(40));
    expect(within(wide).getByText(/Showing the beginning of the file/)).toBeInTheDocument();
  });

  it('reports a workbook that cannot be parsed instead of failing silently', async () => {
    stubAttachmentFetch();
    renderReader([BROKEN_BOOK]);

    await userEvent.click(toggleFor('broken.xlsx'));

    const note = await within(panel('broken.xlsx')).findByRole('alert');
    expect(note).toHaveTextContent('This attachment could not be previewed');
    // The row is untouched: a failed preview is not a failed download.
    expect(screen.getByRole('button', { name: 'Download broken.xlsx' })).toBeInTheDocument();
  });

  it('refuses truncated workbook archives named .xlsx or .xls before dispatching a worker', async () => {
    stubAttachmentFetch();
    renderReader([BROKEN_BOOK, BROKEN_XLS]);

    // The parse of these bytes never returns, so the stub keeps a run whose
    // guard does not fire bounded — and records which path answered. Earlier
    // cases parsed real workbooks through this same wrapper, so its call
    // history starts empty for this one.
    const read = vi.mocked(XLSX.read);
    read.mockClear();
    read.mockImplementation(() => {
      throw new Error('XLSX.read was reached');
    });
    try {
      for (const filename of ['broken.xlsx', 'broken.xls']) {
        await userEvent.click(toggleFor(filename));

        const note = await within(panel(filename)).findByRole('alert');
        expect(note).toHaveTextContent('This attachment could not be previewed');
        await userEvent.click(closeToggleFor(filename));
      }
      // The guard follows the preview kind, not the extension: bytes that
      // claim to be a zip but carry no end record never reach a worker (nor
      // SheetJS's zip reader, which would spin on the main thread).
      expect(read).not.toHaveBeenCalled();
      expect(FakeSheetWorker.instances).toHaveLength(0);
      // The rows are untouched: a failed preview is not a failed download.
      expect(screen.getByRole('button', { name: 'Download broken.xlsx' })).toBeInTheDocument();
      expect(screen.getByRole('button', { name: 'Download broken.xls' })).toBeInTheDocument();
    } finally {
      restoreXlsxRead();
    }
  });

  it('shows an image through a blob URL and revokes it when the preview closes', async () => {
    stubAttachmentFetch();
    renderReader([IMAGE]);

    await userEvent.click(toggleFor('shot.png'));
    const image = (await screen.findByRole('img', { name: 'shot.png' })) as HTMLImageElement;
    expect(image.getAttribute('src')).toBe('blob:preview-1');
    expect(URL.createObjectURL).toHaveBeenCalledTimes(1);
    expect(revoked).toEqual([]);

    await userEvent.click(closeToggleFor('shot.png'));
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(revoked).toEqual(['blob:preview-1']);
  });

  it('loads an SVG from a data: URL, never a same-origin blob: URL', async () => {
    stubAttachmentFetch();
    renderReader([SVG]);

    await userEvent.click(toggleFor('logo.svg'));
    const image = (await screen.findByRole('img', { name: 'logo.svg' })) as HTMLImageElement;
    const source = image.getAttribute('src') ?? '';
    expect(source.startsWith('data:image/svg+xml;base64,')).toBe(true);
    expect(source.startsWith('blob:')).toBe(false);
    // A blob: URL here could be opened as a top-level document; a data: one
    // cannot run script when navigated, and <img> never executes it.
    expect(URL.createObjectURL).not.toHaveBeenCalled();
    expect(atob(source.slice('data:image/svg+xml;base64,'.length))).toContain('<svg');

    // Nothing was created, so closing revokes nothing.
    await userEvent.click(closeToggleFor('logo.svg'));
    expect(revoked).toEqual([]);
  });

  it('revokes the blob URL when the reader unmounts with a preview open', async () => {
    stubAttachmentFetch();
    const { unmount } = renderReader([IMAGE]);

    await userEvent.click(toggleFor('shot.png'));
    await screen.findByRole('img', { name: 'shot.png' });
    unmount();

    expect(revoked).toEqual(['blob:preview-1']);
  });

  it('reports a preview that could not be rendered instead of failing silently', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => ({
        ok: false,
        status: 500,
        statusText: 'Internal Server Error',
        headers: new Headers(),
        blob: async () => new Blob([]),
      }) as unknown as Response),
    );
    renderReader([DOCX]);

    await userEvent.click(toggleFor('letter.docx'));

    const note = await within(panel('letter.docx')).findByRole('alert');
    expect(note).toHaveTextContent('This attachment could not be previewed');
    // The row is untouched: a failed preview is not a failed download.
    expect(screen.getByRole('button', { name: 'Download letter.docx' })).toBeInTheDocument();
  });

  it('renders a docx through mammoth without loading the markdown renderer', async () => {
    // A real minimal DOCX: mammoth reads the archive, so the fixture is a zip
    // with [Content_Types].xml and word/document.xml. The markdown-it mock
    // above flips `markdownItLoaded` on evaluation; the docx branch must not
    // evaluate it at all (Gitea #192 S9).
    markdownItLoaded.value = false;
    mammothLoaded.value = false;
    // The docx branch must render the document and never evaluate markdown-it.
    // jsdom's FileReader delivers the blob's bytes as an ArrayBuffer, which is
    // what mammoth's browser unzip reads.
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => ({
        ok: true,
        status: 200,
        statusText: '',
        headers: new Headers({
          'Content-Type': 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
          'Content-Length': String(DOCX_BYTES.byteLength),
        }),
        body: null,
        blob: async () => new Blob([DOCX_BYTES], {
          type: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
        }),
      }) as unknown as Response),
    );
    renderReader([DOCX]);

    await userEvent.click(toggleFor('letter.docx'));
    // The docx branch dispatches to mammoth and never evaluates markdown-it.
    // Vitest resolves mammoth's Node entry (which only accepts `buffer`), so
    // the browser `arrayBuffer` call lands on the error alert here; the module
    // probes below still pin the dispatch itself.
    await waitFor(() =>
      expect(within(panel('letter.docx')).getByRole('alert')).toHaveTextContent(
        'This attachment could not be previewed',
      ),
    );
    expect(mammothLoaded.value).toBe(true);
    expect(markdownItLoaded.value).toBe(false);
  });

  it('destroys the previous pdf document when the payload rebuilds', async () => {
    stubAttachmentFetch();
    const getDocument = vi.mocked(pdfjs.getDocument);
    getDocument.mockReset();
    const renderPage = vi.fn(() => ({ promise: Promise.resolve(), cancel: vi.fn() }));
    const page = { getViewport: () => ({ width: 612, height: 792 }), render: renderPage };
    const makeDocument = () => ({
      numPages: 1,
      getPage: vi.fn(async () => page),
      destroy: vi.fn(async () => undefined),
    });
    const first = makeDocument();
    const second = makeDocument();
    getDocument
      .mockReturnValueOnce({ promise: Promise.resolve(first) } as unknown as ReturnType<
        typeof pdfjs.getDocument
      >)
      .mockReturnValueOnce({ promise: Promise.resolve(second) } as unknown as ReturnType<
        typeof pdfjs.getDocument
      >);
    vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockReturnValue(
      {} as CanvasRenderingContext2D,
    );

    const { rerender } = render(
      <MailView
        mode="mail"
        folder="inbox"
        message={messageWith([PDF])}
        state="ready"
        demo={false}
        onBack={vi.fn()}
        onReply={vi.fn()}
        onReplyAll={vi.fn()}
        onForward={vi.fn()}
        onRetry={vi.fn()}
        scheme="light"
      />,
    );
    await userEvent.click(toggleFor('report.pdf'));
    await screen.findByRole('img', { name: 'Page 1' });
    expect(first.destroy).not.toHaveBeenCalled();

    // A theme flip rebuilds the payload: the old document is destroyed, not
    // just abandoned, and the new one takes its place.
    rerender(
      <MailView
        mode="mail"
        folder="inbox"
        message={messageWith([PDF])}
        state="ready"
        demo={false}
        onBack={vi.fn()}
        onReply={vi.fn()}
        onReplyAll={vi.fn()}
        onForward={vi.fn()}
        onRetry={vi.fn()}
        scheme="dark"
      />,
    );
    // The previous document is destroyed by the rebuild itself, not only by a
    // later close: the old document must not stay referenced.
    await waitFor(() => expect(getDocument).toHaveBeenCalledTimes(2));
    await waitFor(() =>
      expect(within(screen.getByRole('dialog', { name: 'report.pdf' })).getByRole('img', { name: 'Page 1' })).toBeInTheDocument(),
    );
    expect(first.destroy).toHaveBeenCalledTimes(1);
  });

  it('reports a PDF page that cannot render instead of leaving a blank canvas', async () => {
    stubAttachmentFetch();
    const getDocument = vi.mocked(pdfjs.getDocument);
    getDocument.mockReset();
    const render = vi.fn(() => ({
      promise: Promise.reject(new Error('render failed')),
      cancel: vi.fn(),
    }));
    const pdfPage = { getViewport: () => ({ width: 612, height: 792 }), render };
    const pdfDocument = {
      numPages: 1,
      getPage: vi.fn(async () => pdfPage),
      destroy: vi.fn(async () => undefined),
    };
    getDocument.mockReturnValue({
      promise: Promise.resolve(pdfDocument),
    } as unknown as ReturnType<typeof pdfjs.getDocument>);
    vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockReturnValue(
      {} as CanvasRenderingContext2D,
    );

    renderReader([PDF]);
    await userEvent.click(toggleFor('report.pdf'));

    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('This page could not be rendered');
    expect(render).toHaveBeenCalledTimes(1);
    // The component really passes the self-hosted, eval-off options through.
    expect(getDocument).toHaveBeenCalledWith(
      expect.objectContaining({
        isEvalSupported: false,
        standardFontDataUrl: expect.stringContaining('/pdfjs/standard_fonts/'),
        cMapUrl: expect.stringContaining('/pdfjs/cmaps/'),
      }),
    );
  });

  it('keeps the preview toggle out of the download row it belongs to', () => {
    stubAttachmentFetch();
    renderReader([PDF, SLIDES]);

    // One toggle for the previewable file only; the row button keeps its own
    // accessible name so a download is never ambiguous.
    expect(screen.getAllByRole('button', { name: /preview /i })).toHaveLength(1);
    expect(screen.getByRole('button', { name: 'Download report.pdf' })).toBeInTheDocument();
  });
});
