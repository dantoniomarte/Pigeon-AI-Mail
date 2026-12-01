import { act, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import MailView from './MailView';
import type { MessageDetail } from '../api';

/**
 * Gitea #27: attachments were rendered as inert spans — the download route
 * (`GET /v1/messages/{id}/attachments/{aid}`) had no client caller, so a user
 * who received a PDF had no way to open or save it.
 *
 * Each attachment row is now a real button (keyboard reachable by default) that
 * fetches the bytes through the authenticated route and hands them to the
 * existing `downloadBlob` helper with the stored filename.
 */

interface AttachmentFixture {
  id: string;
  filename: string;
  size: number;
}

const RECEIPT: AttachmentFixture = { id: 'att_1', filename: 'receipt.pdf', size: 2048 };

function messageWithAttachments(
  attachments: AttachmentFixture[] = [RECEIPT],
  id = 'msg-1',
): MessageDetail {
  return {
    id,
    from_addr: 'sender@example.com',
    to: ['admin@example.com'],
    subject: 'Invoice',
    created_at: '2026-01-01T00:00:00Z',
    body_text: 'Body',
    body_html: '',
    read: true,
    attachments,
    auth: { spf: 'pass', dkim: 'pass', dmarc: 'pass' },
  } as unknown as MessageDetail;
}

function reader(message: MessageDetail, apiKey: string | null): JSX.Element {
  return (
    <MailView
      mode="mail"
      folder="inbox"
      apiKey={apiKey}
      message={message}
      state="ready"
      demo={false}
      onBack={vi.fn()}
      onReply={vi.fn()}
      onForward={vi.fn()}
      onRetry={vi.fn()}
    />
  );
}

function renderReader(
  apiKey: string | null,
  attachments: AttachmentFixture[] = [RECEIPT],
): ReturnType<typeof render> {
  return render(reader(messageWithAttachments(attachments), apiKey));
}

describe('attachment download (Gitea #27)', () => {
  let downloads: string[];

  beforeEach(() => {
    downloads = [];
    Object.defineProperty(URL, 'createObjectURL', { configurable: true, value: vi.fn(() => 'blob:att') });
    Object.defineProperty(URL, 'revokeObjectURL', { configurable: true, value: vi.fn() });
    // jsdom cannot navigate to a blob: URL; record what the download anchor got.
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
      downloads.push(this.download);
    });
  });

  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it('fetches the attachment through the authenticated route and downloads it by name', async () => {
    const bytes = new Blob(['%PDF-1.4'], { type: 'application/pdf' });
    const fetchMock = vi.fn(async () => ({
      ok: true,
      status: 200,
      statusText: '',
      headers: new Headers(),
      blob: async () => bytes,
    }) as unknown as Response);
    vi.stubGlobal('fetch', fetchMock);

    renderReader('pk_test_key');

    const row = screen.getByRole('button', { name: /receipt\.pdf/i });
    await userEvent.click(row);

    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
    const [url, init] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
    // `?sealed=false` is not decoration: the route defaults to the sealed
    // envelope, so a webmail download without it hands the user ciphertext.
    expect(url).toBe('/v1/messages/msg-1/attachments/att_1?sealed=false');
    expect((init.headers as Record<string, string>)['Authorization']).toBe('Bearer pk_test_key');

    await waitFor(() => expect(downloads).toEqual(['receipt.pdf']));
    expect(URL.createObjectURL).toHaveBeenCalledWith(bytes);
  });

  it('tells the user when the download failed instead of failing silently', async () => {
    const fetchMock = vi.fn(async () => ({
      ok: false,
      status: 500,
      statusText: 'Internal Server Error',
      headers: new Headers(),
      blob: async () => new Blob([]),
    }) as unknown as Response);
    vi.stubGlobal('fetch', fetchMock);

    renderReader(null);

    await userEvent.click(screen.getByRole('button', { name: /receipt\.pdf/i }));

    expect(await screen.findByRole('alert')).toHaveTextContent(/could not be downloaded/i);
    expect(downloads).toEqual([]);
  });

  it('disables every attachment row while one download is in flight', async () => {
    // One shared guard (`downloadingAttachment !== null`) rejects a second
    // click; the rows must say so instead of looking clickable and doing
    // nothing when clicked.
    const invoice: AttachmentFixture = { id: 'att_2', filename: 'invoice.txt', size: 12 };
    let release = (): void => {};
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const bytes = new Blob(['%PDF-1.4'], { type: 'application/pdf' });
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        await gate;
        return {
          ok: true,
          status: 200,
          statusText: '',
          headers: new Headers(),
          blob: async () => bytes,
        } as unknown as Response;
      }),
    );

    renderReader('pk_test_key', [RECEIPT, invoice]);

    const first = screen.getByRole('button', { name: /receipt\.pdf/i });
    const second = screen.getByRole('button', { name: /invoice\.txt/i });
    await userEvent.click(first);

    await waitFor(() => expect(first).toBeDisabled());
    expect(second).toBeDisabled();

    release();
    await waitFor(() => expect(first).not.toBeDisabled());
    expect(second).not.toBeDisabled();
    await waitFor(() => expect(downloads).toEqual(['receipt.pdf']));
  });
});

/**
 * Gitea #30: the download was one opaque `await fetchAttachment(...)` behind a
 * disabled row — no progress, no cancel, and a 200 MB attachment showed an
 * apparently frozen control until the timeout. These pins cover the size gate,
 * the streamed progress and the cancel path.
 */

interface StreamingBody {
  body: ReadableStream<Uint8Array>;
  push: (bytes: Uint8Array) => void;
  finish: () => void;
  fail: (error: unknown) => void;
}

/** A response body whose reads resolve only when the test says so. */
function streamingBody(): StreamingBody {
  type ReadResult = { done: boolean; value?: Uint8Array };
  const queue: ReadResult[] = [];
  let resolveRead: ((result: ReadResult) => void) | null = null;
  let rejectRead: ((error: unknown) => void) | null = null;
  let failure: { error: unknown } | null = null;

  const deliver = (item: ReadResult): void => {
    if (resolveRead !== null) {
      const resolve = resolveRead;
      resolveRead = null;
      resolve(item);
      return;
    }
    queue.push(item);
  };

  const reader = {
    read: (): Promise<ReadResult> => {
      const queued = queue.shift();
      if (queued !== undefined) {
        return Promise.resolve(queued);
      }
      if (failure !== null) {
        return Promise.reject(failure.error);
      }
      return new Promise<ReadResult>((resolve, reject) => {
        resolveRead = resolve;
        rejectRead = reject;
      });
    },
    cancel: () => Promise.resolve(),
    releaseLock: (): void => {},
  };

  return {
    body: { getReader: () => reader } as unknown as ReadableStream<Uint8Array>,
    push: (bytes: Uint8Array) => deliver({ done: false, value: bytes }),
    finish: () => deliver({ done: true }),
    fail: (error: unknown) => {
      if (rejectRead !== null) {
        const reject = rejectRead;
        rejectRead = null;
        reject(error);
        return;
      }
      failure = { error };
    },
  };
}

const HUGE: AttachmentFixture = { id: 'att_big', filename: 'video.mp4', size: 84 * 1024 * 1024 };

describe('attachment download progress and size gate (Gitea #30)', () => {
  let downloads: string[];

  beforeEach(() => {
    downloads = [];
    Object.defineProperty(URL, 'createObjectURL', { configurable: true, value: vi.fn(() => 'blob:att') });
    Object.defineProperty(URL, 'revokeObjectURL', { configurable: true, value: vi.fn() });
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
      downloads.push(this.download);
    });
  });

  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it('asks before downloading an attachment above the size warning threshold', async () => {
    const fetchMock = vi.fn(async () => ({
      ok: true,
      status: 200,
      statusText: '',
      headers: new Headers(),
      blob: async () => new Blob(['video'], { type: 'video/mp4' }),
    }) as unknown as Response);
    vi.stubGlobal('fetch', fetchMock);

    renderReader('pk_test_key', [HUGE]);

    await userEvent.click(screen.getByRole('button', { name: /video\.mp4/i }));
    // The first click only asks: an 84 MB transfer is not started by accident.
    expect(fetchMock).not.toHaveBeenCalled();
    expect(screen.getByText('Download 84 MB?')).toBeInTheDocument();

    await userEvent.click(screen.getByRole('button', { name: /^download$/i }));
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
    await waitFor(() => expect(downloads).toEqual(['video.mp4']));
  });

  it('lets the user back out of the size warning without downloading', async () => {
    const fetchMock = vi.fn(async () => ({
      ok: true,
      status: 200,
      statusText: '',
      headers: new Headers(),
      blob: async () => new Blob(['video'], { type: 'video/mp4' }),
    }) as unknown as Response);
    vi.stubGlobal('fetch', fetchMock);

    renderReader('pk_test_key', [HUGE]);

    await userEvent.click(screen.getByRole('button', { name: /video\.mp4/i }));
    await userEvent.click(screen.getByRole('button', { name: 'Cancel' }));

    expect(fetchMock).not.toHaveBeenCalled();
    // Back to a plain row: the download button is offered again.
    expect(screen.getByRole('button', { name: /video\.mp4/i })).toBeInTheDocument();
    expect(screen.queryByText('Download 84 MB?')).not.toBeInTheDocument();
  });

  it('announces the progress of a streaming download', async () => {
    const stream = streamingBody();
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => ({
        ok: true,
        status: 200,
        statusText: '',
        headers: new Headers({ 'Content-Length': '200' }),
        body: stream.body,
      }) as unknown as Response),
    );

    renderReader('pk_test_key');
    await userEvent.click(screen.getByRole('button', { name: /receipt\.pdf/i }));

    await act(async () => {
      stream.push(new Uint8Array(100));
    });
    expect(await screen.findByText('Downloading — 50%')).toBeInTheDocument();

    await act(async () => {
      stream.push(new Uint8Array(100));
    });
    expect(await screen.findByText('Downloading — 100%')).toBeInTheDocument();

    await act(async () => {
      stream.finish();
    });
    await waitFor(() => expect(downloads).toEqual(['receipt.pdf']));
  });

  it('clears a stale download error when the size warning is armed again', async () => {
    // A failed download leaves "could not be downloaded" above the rows. The
    // next click only arms the confirmation panel, so the stale failure must
    // not sit there implying the new attempt already failed.
    vi.stubGlobal(
      'fetch',
      vi.fn(
        async () =>
          ({
            ok: false,
            status: 500,
            statusText: 'Internal Server Error',
            headers: new Headers(),
            blob: async () => new Blob([]),
          }) as unknown as Response,
      ),
    );

    renderReader('pk_test_key', [HUGE]);

    await userEvent.click(screen.getByRole('button', { name: /video\.mp4/i }));
    await userEvent.click(screen.getByRole('button', { name: /^download$/i }));
    expect(await screen.findByRole('alert')).toHaveTextContent(/could not be downloaded/i);

    await userEvent.click(screen.getByRole('button', { name: /video\.mp4/i }));
    expect(screen.getByText('Download 84 MB?')).toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('cancels an in-flight download and returns the row to idle without an error', async () => {
    const stream = streamingBody();
    let signal: AbortSignal | undefined;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (_url: string, init: RequestInit) => {
        signal = init.signal ?? undefined;
        // A real fetch rejects the pending read when the signal aborts.
        signal?.addEventListener('abort', () => {
          stream.fail(new DOMException('The operation was aborted.', 'AbortError'));
        });
        return {
          ok: true,
          status: 200,
          statusText: '',
          headers: new Headers({ 'Content-Length': '200' }),
          body: stream.body,
        } as unknown as Response;
      }),
    );

    renderReader('pk_test_key');
    const row = screen.getByRole('button', { name: /receipt\.pdf/i });
    await userEvent.click(row);

    await waitFor(() => expect(signal).toBeDefined());
    await userEvent.click(screen.getByRole('button', { name: 'Cancel' }));

    expect(signal?.aborted).toBe(true);
    // A cancelled transfer is not a failure: no error toast, and the row is
    // offered again.
    await waitFor(() => expect(screen.getByRole('button', { name: /receipt\.pdf/i })).not.toBeDisabled());
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    expect(downloads).toEqual([]);
  });
});

/**
 * Gitea #30 review: the abort handle must belong to the transfer that owns it.
 * The shared ref used to be nulled by whichever transfer finished last, so a
 * stale transfer completing after a message switch released the *new*
 * transfer's controller and Cancel became a no-op.
 */
describe('attachment download abort ownership (Gitea #30)', () => {
  let downloads: string[];

  beforeEach(() => {
    downloads = [];
    Object.defineProperty(URL, 'createObjectURL', { configurable: true, value: vi.fn(() => 'blob:att') });
    Object.defineProperty(URL, 'revokeObjectURL', { configurable: true, value: vi.fn() });
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
      downloads.push(this.download);
    });
  });

  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  const LATER: AttachmentFixture = { id: 'att_9', filename: 'later.pdf', size: 2048 };

  interface Deferred<T> {
    promise: Promise<T>;
    resolve: (value: T) => void;
    reject: (error: unknown) => void;
  }

  function deferred<T>(): Deferred<T> {
    let resolve: (value: T) => void = () => {};
    let reject: (error: unknown) => void = () => {};
    const promise = new Promise<T>((res, rej) => {
      resolve = res;
      reject = rej;
    });
    return { promise, resolve, reject };
  }

  function blobResponse(bytes: Blob): Response {
    return {
      ok: true,
      status: 200,
      statusText: '',
      headers: new Headers(),
      blob: async () => bytes,
    } as unknown as Response;
  }

  /** A fetch double whose transfer resolves only when the test says so. */
  function gatedFetch(
    pick: (url: string) => Deferred<Response>,
    signals: AbortSignal[],
    rejectOnAbort: (url: string) => boolean = () => true,
  ): ReturnType<typeof vi.fn> {
    const mock = vi.fn(async (url: string, init: RequestInit) => {
      const signal = init.signal as AbortSignal;
      signals.push(signal);
      const gate = pick(url);
      // A real fetch rejects the pending response when the signal aborts. A
      // transfer that is left pending on purpose lets the test settle it after
      // a *later* transfer started, which is the order that clobbered the ref.
      if (rejectOnAbort(url)) {
        signal.addEventListener('abort', () => {
          gate.reject(new DOMException('The operation was aborted.', 'AbortError'));
        });
      }
      return gate.promise;
    });
    vi.stubGlobal('fetch', mock);
    return mock;
  }

  it('aborts the in-flight transfer when the reader switches to another message', async () => {
    const first = deferred<Response>();
    const signals: AbortSignal[] = [];
    // The aborted transfer still resolves here: the point is that its late
    // bytes are not handed to the browser either way.
    gatedFetch(() => first, signals, () => false);

    const { rerender } = renderReader('pk_test_key');
    await userEvent.click(screen.getByRole('button', { name: /receipt\.pdf/i }));
    await waitFor(() => expect(signals).toHaveLength(1));

    rerender(reader(messageWithAttachments([LATER], 'msg-2'), 'pk_test_key'));

    // Switching messages cancels the transfer instead of leaving it running
    // against a reader the user already left.
    expect(signals[0]?.aborted).toBe(true);

    // The stale transfer resolving afterwards is not a failure and not a file.
    await act(async () => {
      first.resolve(blobResponse(new Blob(['old'])));
    });
    expect(downloads).toEqual([]);
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();

    await userEvent.click(screen.getByRole('button', { name: /later\.pdf/i }));
    await waitFor(() => expect(signals).toHaveLength(2));
    expect(signals[1]?.aborted).toBe(false);
  });

  it('aborts the in-flight transfer when the reader closes', async () => {
    const first = deferred<Response>();
    const signals: AbortSignal[] = [];
    gatedFetch(() => first, signals, () => false);

    const { unmount } = renderReader('pk_test_key');
    await userEvent.click(screen.getByRole('button', { name: /receipt\.pdf/i }));
    await waitFor(() => expect(signals).toHaveLength(1));

    // Closing the reader must not leave a transfer running behind it.
    unmount();
    expect(signals[0]?.aborted).toBe(true);
  });

  it('keeps the second transfer cancelable when a stale transfer finishes after a switch', async () => {
    const first = deferred<Response>();
    const second = deferred<Response>();
    const signals: AbortSignal[] = [];
    // Only the second transfer rejects on abort: the first one is settled by the
    // test *after* the second started, which is the sequence that clobbered it.
    gatedFetch((url) => (url.includes('msg-2') ? second : first), signals, (url) =>
      url.includes('msg-2'),
    );

    const { rerender } = renderReader('pk_test_key');
    await userEvent.click(screen.getByRole('button', { name: /receipt\.pdf/i }));
    await waitFor(() => expect(signals).toHaveLength(1));

    rerender(reader(messageWithAttachments([LATER], 'msg-2'), 'pk_test_key'));
    await userEvent.click(screen.getByRole('button', { name: /later\.pdf/i }));
    await waitFor(() => expect(signals).toHaveLength(2));

    // The stale transfer settles *after* the second one started: its cleanup
    // must not release the handle the second transfer now owns.
    await act(async () => {
      first.resolve(blobResponse(new Blob(['old'])));
    });
    expect(signals[1]?.aborted).toBe(false);
    expect(downloads).toEqual([]);
    expect(screen.getByText('Downloading — 0%')).toBeInTheDocument();

    await userEvent.click(screen.getByRole('button', { name: 'Cancel' }));

    // Cancel still reaches the second transfer.
    expect(signals[1]?.aborted).toBe(true);
    await waitFor(() => expect(screen.getByRole('button', { name: /later\.pdf/i })).not.toBeDisabled());
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    expect(downloads).toEqual([]);
  });
});
