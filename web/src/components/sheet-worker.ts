import type { WorkBook } from 'xlsx';

import { hasZipEndRecord, sheetPreviewRows } from '../api';

/**
 * SheetJS workbook parsing in a Web Worker (Gitea #192 S2).
 *
 * An untrusted workbook is the one preview input whose parser can spend an
 * unbounded amount of time in a zip reader or a cell walk. Parsing it on the
 * main thread freezes the reader; this module moves the parse behind a
 * self-hosted module worker with a hard timeout and only lets the bounded row
 * matrix cross the boundary.
 */

/** The request the main thread posts to the worker. */
export interface SheetWorkerRequest {
  bytes: ArrayBuffer;
  sheetName?: string;
  /**
   * Position of the sheet in the workbook's sheet list (Gitea #192 S6).
   *
   * A crafted workbook may carry two identically named sheets; SheetJS keys
   * `workbook.Sheets` by name, so only the index distinguishes them. When set,
   * the worker reads that sheet alone (`opts.sheets = sheetIndex`), which is
   * the only way the second duplicate is reachable.
   */
  sheetIndex?: number;
}

/** The bounded result the worker posts back: plain arrays of strings only. */
export interface SheetWorkerResponse {
  sheets: string[];
  rows: string[][];
  truncated: boolean;
}

/** A worker-side failure envelope; the main thread rejects on it. */
interface SheetWorkerFailure {
  error: string;
}

/**
 * The SheetJS read options, pinned off for every boundary the library offers.
 *
 * `cellFormula: false` matches SheetJS CE (which never evaluates formulas),
 * `cellHTML: false` keeps it from building HTML strings this reader refuses to
 * use, `cellStyles: false` drops style objects, and `bookVBA: false` keeps VBA
 * projects out of the parsed workbook.
 */
export const SHEET_READ_OPTIONS = {
  type: 'array' as const,
  cellFormula: false,
  cellHTML: false,
  cellStyles: false,
  bookVBA: false,
};

/**
 * The read options for one sheet, without mutating the shared object.
 *
 * SheetJS mutates the options object it is handed (it fills in defaults such
 * as `xlmeta`), so the shared `SHEET_READ_OPTIONS` must never be passed to
 * `XLSX.read` directly: a copy keeps the exported constant exactly as pinned.
 */
function sheetReadOptions(sheets?: number): typeof SHEET_READ_OPTIONS & { sheets?: number } {
  return sheets === undefined
    ? { ...SHEET_READ_OPTIONS }
    : { ...SHEET_READ_OPTIONS, sheets };
}

/**
 * Reduce a parsed workbook to the bounded result that crosses the boundary.
 *
 * The row, column and 512 KiB cell-text caps live in [`sheetPreviewRows`]; this
 * wrapper also strips every cell down to a plain string and copies the sheet
 * names into a fresh array, so no workbook object (or cell object) can ride
 * across the worker boundary.
 */
export function boundSheetPreview(
  workbook: WorkBook,
  sheetName?: string,
  sheetIndex?: number,
): SheetWorkerResponse {
  const sheets = workbook.SheetNames.map((name) => (typeof name === 'string' ? name : ''));
  const preview = sheetPreviewRows(workbook, sheetName, sheetIndex);
  const rows = preview.rows.map((row) =>
    row.map((cell) => (typeof cell === 'string' ? cell : '')),
  );
  return { sheets, rows, truncated: preview.truncated };
}

/**
 * Whether `bytes` open with the zip signature (`PK`), i.e. claim to be an archive.
 *
 * Shared by the main-thread guard and the bounded fallback so both take the
 * same path for a truncated archive (Gitea #192 R4-worker-no-fallback).
 */
export function claimsZipArchive(bytes: Uint8Array): boolean {
  return bytes.length >= 2 && bytes[0] === 0x50 && bytes[1] === 0x4b;
}

/** Parse workbook bytes inside the worker and return only the bounded matrix. */
export async function parseSheetBytes(
  bytes: ArrayBuffer,
  sheetName?: string,
  sheetIndex?: number,
): Promise<SheetWorkerResponse> {
  const XLSX = await import('xlsx');
  // With an index, read that sheet alone: SheetJS keys `Sheets` by name, so a
  // duplicate-named workbook would otherwise collapse both onto the last one.
  // The sheet list comes from a metadata-only read (`bookSheets: true`), which
  // parses the workbook directory without walking any sheet, so the selected
  // sheet is the only full parse (Gitea #192 R4-worker-double-parse).
  const targetIndex =
    sheetIndex !== undefined ? sheetIndex : sheetName !== undefined ? undefined : 0;
  if (targetIndex !== undefined) {
    const metadata = XLSX.read(new Uint8Array(bytes), {
      ...SHEET_READ_OPTIONS,
      bookSheets: true,
    });
    const sheets = metadata.SheetNames.map((name) => (typeof name === 'string' ? name : ''));
    const single = boundSheetPreview(
      XLSX.read(new Uint8Array(bytes), sheetReadOptions(targetIndex)),
      undefined,
      targetIndex,
    );
    return { sheets, rows: single.rows, truncated: single.truncated };
  }
  const workbook = XLSX.read(new Uint8Array(bytes), sheetReadOptions());
  return boundSheetPreview(workbook, sheetName);
}

/**
 * Parse workbook bytes on the main thread with the same zip guard and caps.
 *
 * Only used when the worker cannot be constructed or its module script fails
 * to load (Gitea #192 R4-worker-no-fallback): the worker stays the primary
 * path, but a runtime that cannot start it still renders a bounded preview.
 * The EOCD guard runs here too, so a truncated archive never reaches SheetJS's
 * zip reader on the main thread either.
 */
export async function parseSheetOnMainThread(
  bytes: ArrayBuffer,
  sheetName?: string,
  sheetIndex?: number,
): Promise<SheetWorkerResponse> {
  const view = new Uint8Array(bytes);
  if (claimsZipArchive(view) && !hasZipEndRecord(view)) {
    throw new Error('incomplete sheet archive');
  }
  return parseSheetBytes(bytes, sheetName, sheetIndex);
}

/** Validate and handle one worker request (exported so tests can drive it). */
export async function handleSheetWorkerRequest(
  request: SheetWorkerRequest,
): Promise<SheetWorkerResponse> {
  if (!(request.bytes instanceof ArrayBuffer)) {
    throw new Error('invalid sheet request');
  }
  if (request.sheetName !== undefined && typeof request.sheetName !== 'string') {
    throw new Error('invalid sheet request');
  }
  if (
    request.sheetIndex !== undefined &&
    (typeof request.sheetIndex !== 'number' ||
      !Number.isInteger(request.sheetIndex) ||
      request.sheetIndex < 0)
  ) {
    throw new Error('invalid sheet request');
  }
  return parseSheetBytes(request.bytes, request.sheetName, request.sheetIndex);
}

function isSheetWorkerRequest(value: unknown): value is SheetWorkerRequest {
  if (typeof value !== 'object' || value === null) {
    return false;
  }
  const record = value as Record<string, unknown>;
  return (
    record.bytes instanceof ArrayBuffer &&
    (record.sheetName === undefined || typeof record.sheetName === 'string') &&
    (record.sheetIndex === undefined ||
      (typeof record.sheetIndex === 'number' &&
        Number.isInteger(record.sheetIndex) &&
        record.sheetIndex >= 0))
  );
}

/** The subset of the worker global scope this module uses (no WebWorker lib). */
interface SheetWorkerScope {
  onmessage: ((event: MessageEvent<unknown>) => void) | null;
  postMessage(message: unknown): void;
}

/**
 * Worker entry point.
 *
 * Guarded on the worker global: importing this module from the main thread (or
 * from the wrapper's own tests) must not install a message handler on `window`.
 */
if (
  typeof window === 'undefined' &&
  typeof self !== 'undefined' &&
  typeof (self as unknown as { postMessage?: unknown }).postMessage === 'function'
) {
  const scope = self as unknown as SheetWorkerScope;
  scope.onmessage = (event: MessageEvent<unknown>) => {
    const data = event.data;
    if (!isSheetWorkerRequest(data)) {
      const failure: SheetWorkerFailure = { error: 'invalid sheet request' };
      scope.postMessage(failure);
      return;
    }
    void handleSheetWorkerRequest(data).then(
      (response) => scope.postMessage(response),
      () => {
        const failure: SheetWorkerFailure = { error: 'sheet parse failed' };
        scope.postMessage(failure);
      },
    );
  };
}
