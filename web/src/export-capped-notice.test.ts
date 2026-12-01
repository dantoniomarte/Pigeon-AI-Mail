import i18n from 'i18next';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { selectionBackupNotices } from './App';
import { exportSelectionMbox } from './api';
import type { TFunction } from 'i18next';

/**
 * Gitea #29: a capped selection backup is a *partial* archive. Reporting it as
 * "Backup downloaded" would tell the user they saved everything they selected,
 * so the cap gets its own notice — and the existing partial-failure notice for
 * the ids the server refused stays exactly as it was.
 *
 * The capped notice carries what the user actually got: how much of the
 * selection made it into the archive and how much it weighs.
 */

const t = i18n.t.bind(i18n) as unknown as TFunction;

describe('selection backup notices (Gitea #29)', () => {
  it('reports the cap instead of claiming a complete backup', () => {
    expect(
      selectionBackupNotices(t, { exported: 3, failed: [], capped: true, bytesRetained: 1024 }, 6),
    ).toEqual([
      { kind: 'info', message: 'Exported 3 of 6 — archive holds 1 kB: export the rest separately' },
    ]);
  });

  it('quotes the bytes actually retained, not the configured bound', () => {
    // The cap can be overshot by up to one document per in-flight worker, so a
    // hard "capped at 512 MB" would be wrong: the notice states what the
    // archive really holds.
    expect(
      selectionBackupNotices(
        t,
        { exported: 5, failed: [], capped: true, bytesRetained: 600 * 1024 * 1024 },
        9,
      ),
    ).toEqual([
      { kind: 'info', message: 'Exported 5 of 9 — archive holds 600 MB: export the rest separately' },
    ]);
  });

  it('keeps the uncapped success and partial-failure notices unchanged', () => {
    expect(
      selectionBackupNotices(t, { exported: 6, failed: [], capped: false, bytesRetained: 10 }, 6),
    ).toEqual([{ kind: 'success', message: 'Backup downloaded' }]);

    expect(
      selectionBackupNotices(t, { exported: 5, failed: ['msg_x'], capped: false, bytesRetained: 10 }, 6),
    ).toEqual([{ kind: 'info', message: 'Exported 5 of 6 — 1 failed' }]);
  });

  it('reports both the cap and the failures when a capped run also lost messages', () => {
    expect(
      selectionBackupNotices(t, { exported: 2, failed: ['msg_y'], capped: true, bytesRetained: 10 }, 6),
    ).toEqual([
      { kind: 'info', message: 'Exported 2 of 6 — archive holds 10 B: export the rest separately' },
      { kind: 'info', message: 'Exported 2 of 6 — 1 failed' },
    ]);
  });
});

describe('selection backup notices follow the real export result (Gitea #29)', () => {
  const DOCUMENT = new TextEncoder().encode('From: sender@example.com\r\nSubject: hi\r\n\r\nbody\r\n');

  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it('announces a complete backup when the cap was crossed by the last document', async () => {
    // Three ids with three workers in flight: the cap is crossed by the last
    // document, so every selected message was archived. A capped notice here
    // would hide a complete backup behind "export the rest separately".
    vi.stubGlobal(
      'fetch',
      vi.fn(
        async () =>
          ({
            ok: true,
            status: 200,
            statusText: '',
            headers: new Headers(),
            arrayBuffer: async () => DOCUMENT.buffer.slice(0) as ArrayBuffer,
          }) as unknown as Response,
      ),
    );
    Object.defineProperty(URL, 'createObjectURL', { configurable: true, value: vi.fn(() => 'blob:x') });
    Object.defineProperty(URL, 'revokeObjectURL', { configurable: true, value: vi.fn() });
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});

    const result = await exportSelectionMbox('pk_test_key', ['msg_a', 'msg_b', 'msg_c'], {
      maxRetainedBytes: 1,
    });

    expect(result.capped).toBe(false);
    expect(result.exported).toBe(3);
    expect(selectionBackupNotices(t, result, 3)).toEqual([
      { kind: 'success', message: 'Backup downloaded' },
    ]);
  });
});
