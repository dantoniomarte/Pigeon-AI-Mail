import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import * as XLSX from 'xlsx';

const readCalls = vi.hoisted(() => [] as Array<Record<string, unknown>>);

vi.mock('xlsx', async (importOriginal) => {
  const actual = await importOriginal<typeof import('xlsx')>();
  return {
    ...actual,
    read: vi.fn((...args: Parameters<typeof actual.read>) => {
      const options = args[1];
      readCalls.push(
        options !== undefined && typeof options === 'object'
          ? { ...(options as Record<string, unknown>) }
          : {},
      );
      return actual.read(...args);
    }),
  };
});

import {
  PREVIEW_TABLE_MAX_COLUMNS,
  PREVIEW_TABLE_MAX_ROWS,
  PREVIEW_TEXT_MAX_CHARS,
} from '../api';
import {
  SHEET_WORKER_TIMEOUT_MS,
  parseSheetInWorker,
} from './AttachmentPreview';
import {
  SHEET_READ_OPTIONS,
  boundSheetPreview,
  handleSheetWorkerRequest,
  parseSheetBytes,
} from './sheet-worker';

/**
 * A stand-in for the browser Worker global.
 *
 * The wrapper is what enforces the hard timeout and the boundary validation,
 * so these cases drive it directly: no real worker thread is needed to prove
 * the main thread terminates a hung parse or rejects a malformed response.
 */
class FakeWorker {
  static instances: FakeWorker[] = [];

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
    FakeWorker.instances.push(this);
  }

  postMessage(data: unknown, transfer?: Transferable[]): void {
    this.posted.push({ data, transfer });
  }

  terminate(): void {
    this.terminated = true;
  }

  respond(data: unknown): void {
    this.onmessage?.({ data } as MessageEvent);
  }

  fail(): void {
    this.onerror?.({ message: 'worker failed' } as ErrorEvent);
  }

  addEventListener(): void {}
  removeEventListener(): void {}
  dispatchEvent(): boolean {
    return false;
  }
}

function workbookBytes(
  sheets: Array<[string, string[][]]>,
  bookType: 'xlsx' | 'biff8' = 'xlsx',
): ArrayBuffer {
  const book = XLSX.utils.book_new();
  for (const [name, rows] of sheets) {
    XLSX.utils.book_append_sheet(book, XLSX.utils.aoa_to_sheet(rows), name);
  }
  return XLSX.write(book, { type: 'array', bookType }) as ArrayBuffer;
}

describe('sheet worker module (Gitea #192 S2)', () => {
  beforeEach(() => {
    FakeWorker.instances = [];
    vi.stubGlobal('Worker', FakeWorker);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.useRealTimers();
  });

  it('bounds rows, columns and cell text inside the worker module', () => {
    const longRows: string[][] = [
      ['name', 'value'],
      ...Array.from({ length: 620 }, (_, index) => [`row${index}`, `${index}`]),
    ];
    const book = XLSX.utils.book_new();
    XLSX.utils.book_append_sheet(book, XLSX.utils.aoa_to_sheet(longRows), 'Long');
    XLSX.utils.book_append_sheet(
      book,
      XLSX.utils.aoa_to_sheet([Array.from({ length: 41 }, (_, index) => `col${index}`)]),
      'Wide',
    );

    const long = boundSheetPreview(book, 'Long');
    expect(long.sheets).toEqual(['Long', 'Wide']);
    expect(long.rows).toHaveLength(PREVIEW_TABLE_MAX_ROWS);
    expect(long.truncated).toBe(true);

    const wide = boundSheetPreview(book, 'Wide');
    expect(wide.rows[0]).toHaveLength(PREVIEW_TABLE_MAX_COLUMNS);
    expect(wide.truncated).toBe(true);

    // One enormous cell is cut at the shared 512 KiB text budget.
    const huge = XLSX.utils.book_new();
    XLSX.utils.book_append_sheet(
      huge,
      XLSX.utils.aoa_to_sheet([['x'.repeat(PREVIEW_TEXT_MAX_CHARS + 1024)]]),
      'Huge',
    );
    const capped = boundSheetPreview(huge, 'Huge');
    expect(capped.rows[0][0]).toHaveLength(PREVIEW_TEXT_MAX_CHARS);
    expect(capped.truncated).toBe(true);

    // The character budget applies to the first row too: a header that alone
    // exceeds the budget leaves no matrix to cross the boundary.
    const budget = XLSX.utils.book_new();
    XLSX.utils.book_append_sheet(
      budget,
      XLSX.utils.aoa_to_sheet([
        ['a'.repeat(PREVIEW_TEXT_MAX_CHARS - 16), 'b'.repeat(32)],
        ['second', 'row'],
      ]),
      'First',
    );
    expect(boundSheetPreview(budget, 'First')).toEqual({
      sheets: ['First'],
      rows: [],
      truncated: true,
    });
  });

  it('parses xlsx and xls bytes into bounded plain string rows', async () => {
    const xlsx = workbookBytes([
      [
        'Sheet1',
        [
          ['name', 'role'],
          ['Mara', 'admin'],
          ['<b>bold</b>', 'user'],
        ],
      ],
    ]);
    const parsed = await parseSheetBytes(xlsx);
    expect(parsed.sheets).toEqual(['Sheet1']);
    expect(parsed.rows).toEqual([
      ['name', 'role'],
      ['Mara', 'admin'],
      ['<b>bold</b>', 'user'],
    ]);
    expect(parsed.truncated).toBe(false);
    // Only plain arrays and strings cross the boundary: no workbook object and
    // no cell object a prototype-pollution payload could ride in on.
    expect(Object.getPrototypeOf(parsed)).toBe(Object.prototype);
    expect(Array.isArray(parsed.sheets)).toBe(true);
    expect(Array.isArray(parsed.rows)).toBe(true);
    for (const row of parsed.rows) {
      expect(Array.isArray(row)).toBe(true);
      for (const cell of row) {
        expect(typeof cell).toBe('string');
      }
    }

    const legacy = await parseSheetBytes(
      workbookBytes(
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
    );
    expect(legacy.sheets).toEqual(['Data']);
    expect(legacy.rows).toEqual([
      ['id', 'label'],
      ['1', 'one'],
    ]);
  });

  it('reads sheet metadata once and parses the selected sheet once for an indexed request', async () => {
    const bytes = workbookBytes([
      ['First', [['a']]],
      ['Second', [['b']]],
    ]);
    readCalls.length = 0;
    const parsed = await parseSheetBytes(bytes, undefined, 1);
    expect(parsed.sheets).toEqual(['First', 'Second']);
    expect(parsed.rows).toEqual([['b']]);
    expect(readCalls).toHaveLength(2);
    expect(readCalls[0]).toMatchObject({ bookSheets: true });
    expect(readCalls[1]).toMatchObject({ sheets: 1 });
    // No full workbook read (sheets: 0) for the sheet list.
    expect(readCalls.some((options) => options.sheets === 0)).toBe(false);
  });

  it('selects the requested sheet and rejects a malformed request', async () => {
    const bytes = workbookBytes([
      ['First', [['a']]],
      ['Second', [['b']]],
    ]);
    const second = await handleSheetWorkerRequest({ bytes, sheetName: 'Second' });
    expect(second.rows).toEqual([['b']]);

    await expect(
      handleSheetWorkerRequest({ bytes: 'nope' as unknown as ArrayBuffer }),
    ).rejects.toThrow();
  });

  it('disables formula, HTML, style and VBA evaluation in the worker parse', () => {
    expect(SHEET_READ_OPTIONS).toEqual({
      type: 'array',
      cellFormula: false,
      cellHTML: false,
      cellStyles: false,
      bookVBA: false,
    });
  });

  it('creates a self-hosted module worker, transfers a copy and terminates on response', async () => {
    const bytes = new ArrayBuffer(4);
    const promise = parseSheetInWorker(bytes, 'Second');

    expect(FakeWorker.instances).toHaveLength(1);
    const worker = FakeWorker.instances[0];
    expect(String(worker.url)).toContain('sheet-worker');
    expect(worker.options).toEqual({ type: 'module' });
    expect(worker.posted).toHaveLength(1);
    const request = worker.posted[0].data as { bytes: ArrayBuffer; sheetName?: string };
    expect(request.sheetName).toBe('Second');
    expect(request.bytes).toBeInstanceOf(ArrayBuffer);
    // A copy is transferred, so the caller's bytes stay usable for another sheet.
    expect(request.bytes).not.toBe(bytes);
    expect(worker.posted[0].transfer).toHaveLength(1);

    worker.respond({ sheets: ['Second'], rows: [['Q2']], truncated: false });
    await expect(promise).resolves.toEqual({
      sheets: ['Second'],
      rows: [['Q2']],
      truncated: false,
    });
    expect(worker.terminated).toBe(true);
  });

  it('terminates a hung worker and rejects when the parse times out', async () => {
    // The hard timeout sits in the 8-10 s window the issue asks for.
    expect(SHEET_WORKER_TIMEOUT_MS).toBeGreaterThanOrEqual(8_000);
    expect(SHEET_WORKER_TIMEOUT_MS).toBeLessThanOrEqual(10_000);

    vi.useFakeTimers();
    const promise = parseSheetInWorker(new ArrayBuffer(4), undefined, { timeoutMs: 50 });
    const worker = FakeWorker.instances[0];
    const rejection = expect(promise).rejects.toThrow(/timed out/);
    await vi.advanceTimersByTimeAsync(51);
    await rejection;
    expect(worker.terminated).toBe(true);
  });

  it('terminates the worker when the caller aborts', async () => {
    const controller = new AbortController();
    const promise = parseSheetInWorker(new ArrayBuffer(4), undefined, {
      signal: controller.signal,
    });
    const worker = FakeWorker.instances[0];
    controller.abort();
    await expect(promise).rejects.toThrow(/aborted/);
    expect(worker.terminated).toBe(true);
  });

  it('rejects and terminates when the worker errors', async () => {
    const promise = parseSheetInWorker(new ArrayBuffer(4));
    const worker = FakeWorker.instances[0];
    worker.fail();
    await expect(promise).rejects.toThrow(/failed/);
    expect(worker.terminated).toBe(true);
  });

  it('preserves the worker failure envelope reason in the rejection', async () => {
    const promise = parseSheetInWorker(new ArrayBuffer(4));
    FakeWorker.instances[0].respond({ error: 'invalid sheet request' });
    await expect(promise).rejects.toThrow(/invalid sheet request/);
    expect(FakeWorker.instances[0].terminated).toBe(true);
  });

  it('rejects a response that is not plain bounded string rows', async () => {
    const nonString = parseSheetInWorker(new ArrayBuffer(4));
    FakeWorker.instances[0].respond({
      sheets: ['S'],
      rows: [[{ toString: () => 'x' }]],
      truncated: false,
    });
    await expect(nonString).rejects.toThrow(/failed/);
    expect(FakeWorker.instances[0].terminated).toBe(true);

    const oversized = parseSheetInWorker(new ArrayBuffer(4));
    FakeWorker.instances[1].respond({
      sheets: ['S'],
      rows: Array.from({ length: PREVIEW_TABLE_MAX_ROWS + 1 }, () => ['x']),
      truncated: true,
    });
    await expect(oversized).rejects.toThrow(/failed/);
    expect(FakeWorker.instances[1].terminated).toBe(true);
  });
});
