import { afterEach, beforeEach, describe, expect, it, vi, type Mock } from 'vitest';

import { ApiError, EXPORT_RETRY_DELAY_MS, exportSelectionMbox } from './api';

/**
 * Gitea #20: the selection backup used to fire one `export` request per selected
 * message at once (`Promise.allSettled(ids.map(...))`). Against the documented
 * 10 req/s + burst 50 limiter most of a 100-row selection came back 429, and the
 * caller only learned a count of failures — never which messages were missing.
 *
 * The runner must stay bounded, retry a rate-limited message once, and report
 * the ids it could not export.
 */

const MESSAGE_BODY = new TextEncoder().encode('From: sender@example.com\r\nSubject: hi\r\n\r\nbody\r\n');

function response(init: {
  status?: number;
  bytes?: Uint8Array;
  retryAfter?: string;
}): Response {
  const status = init.status ?? 200;
  return {
    ok: status >= 200 && status < 300,
    status,
    statusText: '',
    headers: new Headers(init.retryAfter === undefined ? {} : { 'Retry-After': init.retryAfter }),
    arrayBuffer: async () => {
      const bytes = init.bytes ?? new Uint8Array(0);
      return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
    },
    json: async () => ({}),
  } as unknown as Response;
}

describe('selection backup runner (Gitea #20)', () => {
  let createObjectURL: Mock<(blob: Blob) => string>;
  let anchorClick: Mock<() => void>;

  beforeEach(() => {
    createObjectURL = vi.fn<(blob: Blob) => string>(() => 'blob:selection');
    Object.defineProperty(URL, 'createObjectURL', { configurable: true, value: createObjectURL });
    Object.defineProperty(URL, 'revokeObjectURL', { configurable: true, value: vi.fn() });
    // jsdom cannot navigate to a blob: URL; the click is what starts a download.
    anchorClick = vi.fn<() => void>();
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(anchorClick);
  });

  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it('bounds concurrency, retries one 429, and names the ids that failed', async () => {
    const ids = ['msg_a', 'msg_b', 'msg_c', 'msg_d', 'msg_e', 'msg_flaky', 'msg_broken'];
    const attempts = new Map<string, number>();
    let inFlight = 0;
    let peak = 0;

    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        const id = /\/v1\/messages\/([^/]+)\/export/.exec(url)?.[1] ?? '';
        attempts.set(id, (attempts.get(id) ?? 0) + 1);
        inFlight += 1;
        peak = Math.max(peak, inFlight);
        // Yield so an unbounded fan-out would actually overlap.
        await new Promise((resolve) => setTimeout(resolve, 5));
        inFlight -= 1;

        if (id === 'msg_flaky' && (attempts.get(id) ?? 0) === 1) {
          // A zero-second Retry-After keeps this case about the retry itself;
          // the delay it honors is pinned separately below.
          return response({ status: 429, retryAfter: '0' });
        }
        if (id === 'msg_broken') {
          return response({ status: 500 });
        }
        return response({ bytes: MESSAGE_BODY });
      }),
    );

    const result = await exportSelectionMbox('pk_test_key', ids, { retryDelayMs: 0 });

    // Bounded fan-out: never more than a handful of requests in flight.
    expect(peak).toBeLessThanOrEqual(3);
    // The rate-limited message was retried exactly once and landed.
    expect(attempts.get('msg_flaky')).toBe(2);
    // The hard failure is reported by id, and only that one.
    expect(result.failed).toEqual(['msg_broken']);
    expect(result.exported).toBe(ids.length - 1);
    // The archive is still produced from what did arrive.
    expect(createObjectURL).toHaveBeenCalledTimes(1);
    expect(anchorClick).toHaveBeenCalledTimes(1);
  });

  it('keeps the documented retry delay small but real', async () => {
    const { EXPORT_RETRY_DELAY_MS } = await import('./api');
    expect(EXPORT_RETRY_DELAY_MS).toBeGreaterThanOrEqual(1000);
    expect(EXPORT_RETRY_DELAY_MS).toBeLessThanOrEqual(2000);
  });

  it('waits out the server Retry-After instead of the fixed retry delay', async () => {
    // A fixed 1200 ms retry walked straight back into a limiter window the
    // server had already described: the retry has to wait at least as long as
    // it was told to.
    vi.useFakeTimers();
    try {
      let attempts = 0;
      vi.stubGlobal(
        'fetch',
        vi.fn(async () => {
          attempts += 1;
          return attempts === 1
            ? response({ status: 429, retryAfter: '2' })
            : response({ bytes: MESSAGE_BODY });
        }),
      );

      const pending = exportSelectionMbox('pk_test_key', ['msg_slow']);
      await vi.advanceTimersByTimeAsync(0);
      expect(attempts).toBe(1);

      // The fixed delay is long gone; the server asked for two seconds.
      await vi.advanceTimersByTimeAsync(EXPORT_RETRY_DELAY_MS + 100);
      expect(attempts).toBe(1);

      await vi.advanceTimersByTimeAsync(2000 - (EXPORT_RETRY_DELAY_MS + 100));
      expect(attempts).toBe(2);

      const result = await pending;
      expect(result.failed).toEqual([]);
      expect(result.exported).toBe(1);
    } finally {
      vi.useRealTimers();
    }
  });

  it('retries a network failure once instead of dropping the message', async () => {
    // A dropped connection is not the server's verdict: one retry, same policy
    // as a rate-limit refusal. A hard failure (500) stays permanent.
    const attempts = new Map<string, number>();
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const id = /\/v1\/messages\/([^/]+)\/export/.exec(String(input))?.[1] ?? '';
        const attempt = (attempts.get(id) ?? 0) + 1;
        attempts.set(id, attempt);
        if (attempt === 1) {
          // `fetch` rejects with a TypeError when the request never reached the
          // server; `ApiError` with status 0 is the wrapped form of the same thing.
          if (id === 'msg_offline') {
            throw new TypeError('Failed to fetch');
          }
          if (id === 'msg_status0') {
            throw new ApiError('network', 0, 'network');
          }
          if (id === 'msg_broken') {
            return response({ status: 500 });
          }
        }
        return response({ bytes: MESSAGE_BODY });
      }),
    );

    const result = await exportSelectionMbox(
      'pk_test_key',
      ['msg_offline', 'msg_status0', 'msg_broken', 'msg_ok'],
      { retryDelayMs: 0 },
    );

    expect(attempts.get('msg_offline')).toBe(2);
    expect(attempts.get('msg_status0')).toBe(2);
    // Permanent failures are not retried.
    expect(attempts.get('msg_broken')).toBe(1);
    expect(attempts.get('msg_ok')).toBe(1);
    expect(result.failed).toEqual(['msg_broken']);
    expect(result.exported).toBe(3);
  });

  it('separates the archived messages with exactly one blank line', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => response({ bytes: MESSAGE_BODY })));

    await exportSelectionMbox('pk_test_key', ['msg_a', 'msg_b']);

    const blob = createObjectURL.mock.calls[0]?.[0] as Blob;
    // jsdom's Blob has no `text()`; FileReader is the portable way to read it.
    const text = await new Promise<string>((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result));
      reader.onerror = () => reject(reader.error as Error);
      reader.readAsText(blob);
    });
    // Each document keeps its own trailing CRLF; the archive adds exactly one
    // separator line before the next `From ` line, never two.
    expect(text.match(/^From backup@pigeon\.local /gm)).toHaveLength(2);
    expect(text.match(/body\r\n\nFrom backup@pigeon\.local /g)).toHaveLength(1);
    expect(text).not.toContain('body\r\n\n\n');
    expect(text.endsWith('body\r\n\n')).toBe(true);
  });
});
