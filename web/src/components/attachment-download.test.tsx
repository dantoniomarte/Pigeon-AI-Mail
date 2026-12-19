import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import MailView, { shouldAnnounceProgress } from './MailView';
import type { MessageDetail } from '../api';
import confirmDe from '../i18n/de.json';
import confirmEn from '../i18n/en.json';
import confirmEs from '../i18n/es.json';
import confirmFr from '../i18n/fr.json';
import confirmPt from '../i18n/pt.json';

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
      onReplyAll={vi.fn()}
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

    const row = screen.getByRole('button', { name: 'Download receipt.pdf' });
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

    await userEvent.click(screen.getByRole('button', { name: 'Download receipt.pdf' }));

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

    const first = screen.getByRole('button', { name: 'Download receipt.pdf' });
    const second = screen.getByRole('button', { name: 'Download invoice.txt' });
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
 * Gitea #150 S7 — the received-message case.
 *
 * The owner's report was an inbound email (a tax document, "Documento
 * Tributario Electrónico") whose attachment offered no way to save it. Received
 * parts now reach this same reader, so the fixture uses what a received message
 * really carries instead of the synthetic `msg-1`/`att_1` shapes the older
 * cases kept: the `msg_` id the listing hands back (derived from the row id,
 * `ids::derived`) and the `atc_` id of a stored part.
 */
const INBOUND_MESSAGE_ID = 'msg_0000002a';
const INBOUND_DTE: AttachmentFixture = {
  id: 'atc_0000002b',
  filename: 'DTE-2026-0001.pdf',
  size: 18_432,
};

/**
 * A received message's detail payload. `direction` is the label the agent view
 * gives received mail (`pigeon-mcp`'s `get_message`); the webmail detail payload
 * does not carry it and the reader ignores it — it is recorded here because this
 * fixture stands for received mail, which is the case S7 is about.
 *
 * `skippedParts` is the server's scan marker: parts the inbound size policy
 * dropped, which the reader must surface instead of leaving a silently missing
 * attachment (S4).
 */
function inboundMessage(
  attachments: AttachmentFixture[] = [INBOUND_DTE],
  skippedParts = 0,
): MessageDetail {
  return {
    ...messageWithAttachments(attachments, INBOUND_MESSAGE_ID),
    subject: 'Documento Tributario Electrónico',
    direction: 'inbound',
    delivered_for: 'facturas@example.com',
    skipped_parts: skippedParts,
  } as unknown as MessageDetail;
}

describe('inbound attachment download (Gitea #150 S7)', () => {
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

  it('lists a received part with its stored metadata and downloads it by name', async () => {
    const bytes = new Blob(['%PDF-1.7'], { type: 'application/pdf' });
    const fetchMock = vi.fn(async () => ({
      ok: true,
      status: 200,
      statusText: '',
      headers: new Headers({ 'Content-Type': 'application/pdf' }),
      blob: async () => bytes,
    }) as unknown as Response);
    vi.stubGlobal('fetch', fetchMock);

    render(reader(inboundMessage(), 'pk_test_key'));

    // A received part is a real row carrying the filename and size the server
    // stored — before #150 an inbound message had no rows at all, so there was
    // nothing to click.
    const row = screen.getByRole('button', { name: 'Download DTE-2026-0001.pdf' });
    expect(row).toHaveTextContent('DTE-2026-0001.pdf');
    expect(row).toHaveTextContent('18 kB');

    await userEvent.click(row);

    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
    const [url, init] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
    // The ids are the received message's own (`msg_`/`atc_`), and the download
    // asks for plaintext: the route defaults to the sealed envelope, so a
    // webmail download without the flag saves the ciphertext.
    expect(url).toBe(`/v1/messages/${INBOUND_MESSAGE_ID}/attachments/${INBOUND_DTE.id}?sealed=false`);
    expect((init.headers as Record<string, string>)['Authorization']).toBe('Bearer pk_test_key');

    await waitFor(() => expect(downloads).toEqual(['DTE-2026-0001.pdf']));
    expect(URL.createObjectURL).toHaveBeenCalledWith(bytes);
  });

  it('renders the attachment row and an empty-body note when the message has no body', () => {
    // Gitea #196: an attachment-only message has neither body_text nor
    // body_html; the reader must still list the attachment and show the
    // neutral empty-body note instead of crashing.
    const bodyless = inboundMessage();
    delete bodyless.body_text;
    delete bodyless.body_html;
    render(reader(bodyless, 'pk_test_key'));

    expect(screen.getByRole('button', { name: 'Download DTE-2026-0001.pdf' })).toBeInTheDocument();
    expect(screen.getByText('This message has no readable body.')).toBeInTheDocument();
  });

  it('reports a 404 for a part the server has not extracted yet instead of failing silently', async () => {
    // A historical inbound message answers 404 on the download route until a
    // `decrypt`-authorized message read has extracted its parts (Gitea #150
    // S10). The row is already rendered, so the failure has to be visible.
    const fetchMock = vi.fn(async () => ({
      ok: false,
      status: 404,
      statusText: 'Not Found',
      headers: new Headers(),
      blob: async () => new Blob([]),
    }) as unknown as Response);
    vi.stubGlobal('fetch', fetchMock);

    render(reader(inboundMessage(), 'pk_test_key'));
    await userEvent.click(screen.getByRole('button', { name: 'Download DTE-2026-0001.pdf' }));

    expect(await screen.findByRole('alert')).toHaveTextContent(/could not be downloaded/i);
    expect(downloads).toEqual([]);
    // The row comes back so the user can retry after the message was read.
    await waitFor(() =>
      expect(screen.getByRole('button', { name: 'Download DTE-2026-0001.pdf' })).not.toBeDisabled(),
    );
  });

  it('streams progress and cancels an inbound transfer from the named control', async () => {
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

    render(reader(inboundMessage(), 'pk_test_key'));
    const region = screen.getByRole('status');
    await userEvent.click(screen.getByRole('button', { name: 'Download DTE-2026-0001.pdf' }));

    await act(async () => {
      stream.push(new Uint8Array(100));
    });
    expect(region).toHaveTextContent('Downloading — 50%');

    // Cancel is named by the received filename, not a bare "Cancel".
    await userEvent.click(
      await screen.findByRole('button', { name: 'Cancel download of DTE-2026-0001.pdf' }),
    );

    expect(signal?.aborted).toBe(true);
    // A cancelled transfer is not a failure: no error, row offered again, and
    // the persistent status region is empty again.
    await waitFor(() =>
      expect(screen.getByRole('button', { name: 'Download DTE-2026-0001.pdf' })).not.toBeDisabled(),
    );
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    expect(downloads).toEqual([]);
    expect(region.textContent).toBe('');
  });
});

/**
 * Gitea #150 S4 — what the reader does with the size policy's dropped parts.
 *
 * The server stores the message and skips an oversized part, counting it in
 * `skipped_parts`. Without a notice the user sees an email that quietly lost an
 * attachment (the owner's report), so the count is rendered as a plain note in
 * the attachments section — a dropped part is not a failed download, so it must
 * not borrow the error note's `role="alert"` or the progress live region.
 */
describe('skipped inbound parts notice (Gitea #150 S4)', () => {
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

  function blobFetch(bytes: Blob): ReturnType<typeof vi.fn> {
    const mock = vi.fn(async () => ({
      ok: true,
      status: 200,
      statusText: '',
      headers: new Headers({ 'Content-Type': 'application/pdf' }),
      blob: async () => bytes,
    }) as unknown as Response);
    vi.stubGlobal('fetch', mock);
    return mock;
  }

  it('says parts were dropped and still downloads the ones that arrived', async () => {
    const bytes = new Blob(['%PDF-1.7'], { type: 'application/pdf' });
    const fetchMock = blobFetch(bytes);

    render(reader(inboundMessage([INBOUND_DTE], 2), 'pk_test_key'));

    // The note carries the count the server recorded, in the attachments
    // section the user is already looking at.
    expect(
      screen.getByText('2 attachments were not saved: the message exceeds the attachment limit.'),
    ).toBeInTheDocument();
    // Dropped parts are not an error: no alert role, no live region of its own
    // (the only `status` region is the download progress one).
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    expect(screen.getAllByRole('status')).toHaveLength(1);

    // The part that did arrive is unaffected: still a row, still downloadable.
    await userEvent.click(screen.getByRole('button', { name: 'Download DTE-2026-0001.pdf' }));
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
    await waitFor(() => expect(downloads).toEqual(['DTE-2026-0001.pdf']));
  });

  it('opens the attachments section when every part was skipped', () => {
    blobFetch(new Blob(['%PDF-1.7'], { type: 'application/pdf' }));

    // Nothing survived the caps, so there are no rows to render. The notice is
    // the only signal that the message lost an attachment, and it has to appear
    // without a list to hang off.
    render(reader(inboundMessage([], 2), 'pk_test_key'));

    expect(
      screen.getByText('2 attachments were not saved: the message exceeds the attachment limit.'),
    ).toBeInTheDocument();
    expect(screen.queryAllByRole('button', { name: /^Download / })).toHaveLength(0);
  });

  it('uses the singular copy for exactly one dropped part', () => {
    blobFetch(new Blob(['%PDF-1.7'], { type: 'application/pdf' }));

    render(reader(inboundMessage([INBOUND_DTE], 1), 'pk_test_key'));

    // Pins the `_one` bundle entry: a count-only note would read "1 attachments".
    expect(
      screen.getByText('1 attachment was not saved: the message exceeds the attachment limit.'),
    ).toBeInTheDocument();
  });

  it('stays silent when nothing was skipped', () => {
    blobFetch(new Blob(['%PDF-1.7'], { type: 'application/pdf' }));

    // `0` is the honest answer for a message whose scan dropped nothing — and
    // for one whose scan has not run yet, so both must stay quiet. The pin is
    // on the wording shared by the singular and plural forms: a notice rendered
    // unconditionally would print "0 attachments were not saved".
    const { rerender } = render(reader(inboundMessage([INBOUND_DTE], 0), 'pk_test_key'));
    expect(screen.queryByText(/not saved/)).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Download DTE-2026-0001.pdf' })).toBeInTheDocument();

    // A payload written before the field existed omits it entirely.
    const { skipped_parts: _neverScanned, ...legacy } = inboundMessage();
    rerender(reader(legacy as MessageDetail, 'pk_test_key'));
    expect(screen.queryByText(/not saved/)).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Download DTE-2026-0001.pdf' })).toBeInTheDocument();
  });

  it('carries the notice in all five locales, with a real plural in each', () => {
    // The reader is translated in five languages and the bundles keep exact key
    // parity: a count-only notice that lost its plural (or its `{{count}}`)
    // would ship as "N attachments" in one language only, which nobody reads.
    const bundles = [
      ['en', confirmEn],
      ['es', confirmEs],
      ['pt', confirmPt],
      ['fr', confirmFr],
      ['de', confirmDe],
    ] as const;
    for (const [locale, bundle] of bundles) {
      const one = bundle.mail.attachmentsSkipped_one;
      const other = bundle.mail.attachmentsSkipped_other;
      expect(one, `${locale}: singular copy missing the count`).toContain('{{count}}');
      expect(other, `${locale}: plural copy missing the count`).toContain('{{count}}');
      expect(one, `${locale}: the plural form is never reached`).not.toBe(other);
    }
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

    await userEvent.click(screen.getByRole('button', { name: /confirm download of video\.mp4/i }));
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
    await userEvent.click(screen.getByRole('button', { name: 'Download receipt.pdf' }));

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
    await userEvent.click(screen.getByRole('button', { name: /confirm download of video\.mp4/i }));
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
    const row = screen.getByRole('button', { name: 'Download receipt.pdf' });
    await userEvent.click(row);

    await waitFor(() => expect(signal).toBeDefined());
    await userEvent.click(screen.getByRole('button', { name: /cancel download of receipt\.pdf/i }));

    expect(signal?.aborted).toBe(true);
    // A cancelled transfer is not a failure: no error toast, and the row is
    // offered again.
    await waitFor(() => expect(screen.getByRole('button', { name: 'Download receipt.pdf' })).not.toBeDisabled());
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
    await userEvent.click(screen.getByRole('button', { name: 'Download receipt.pdf' }));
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

    await userEvent.click(screen.getByRole('button', { name: 'Download later.pdf' }));
    await waitFor(() => expect(signals).toHaveLength(2));
    expect(signals[1]?.aborted).toBe(false);
  });

  it('aborts the in-flight transfer when the reader closes', async () => {
    const first = deferred<Response>();
    const signals: AbortSignal[] = [];
    gatedFetch(() => first, signals, () => false);

    const { unmount } = renderReader('pk_test_key');
    await userEvent.click(screen.getByRole('button', { name: 'Download receipt.pdf' }));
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
    await userEvent.click(screen.getByRole('button', { name: 'Download receipt.pdf' }));
    await waitFor(() => expect(signals).toHaveLength(1));

    rerender(reader(messageWithAttachments([LATER], 'msg-2'), 'pk_test_key'));
    await userEvent.click(screen.getByRole('button', { name: 'Download later.pdf' }));
    await waitFor(() => expect(signals).toHaveLength(2));

    // The stale transfer settles *after* the second one started: its cleanup
    // must not release the handle the second transfer now owns.
    await act(async () => {
      first.resolve(blobResponse(new Blob(['old'])));
    });
    expect(signals[1]?.aborted).toBe(false);
    expect(downloads).toEqual([]);
    expect(screen.getByText('Downloading — 0%')).toBeInTheDocument();

    await userEvent.click(screen.getByRole('button', { name: /cancel download of later\.pdf/i }));

    // Cancel still reaches the second transfer.
    expect(signals[1]?.aborted).toBe(true);
    await waitFor(() => expect(screen.getByRole('button', { name: 'Download later.pdf' })).not.toBeDisabled());
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    expect(downloads).toEqual([]);
  });
});

/**
 * Gitea #48, from the #30 review:
 * 1. the aria-live progress span mounted WITH its content already set, which
 *    screen readers announce unreliably;
 * 2. one MailView re-render per stream chunk (1300-5000 for an 84 MB file);
 * 3. the confirm button was a bare "Download" next to the row's "Download
 *    <filename>", with no focus management and no Escape;
 * 4. the threshold edges (exactly 25 MiB, unknown size) were never pinned.
 */
describe('attachment download progress region and confirm controls (Gitea #48)', () => {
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
    vi.useRealTimers();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  const EXACT_WARNING: AttachmentFixture = { id: 'att_exact', filename: 'exact.bin', size: 25 * 1024 * 1024 };
  const UNKNOWN_SIZE: AttachmentFixture = { id: 'att_zero', filename: 'mystery.bin', size: 0 };

  function blobFetch(): ReturnType<typeof vi.fn> {
    const mock = vi.fn(
      async () =>
        ({
          ok: true,
          status: 200,
          statusText: '',
          headers: new Headers(),
          blob: async () => new Blob(['bytes'], { type: 'application/octet-stream' }),
        }) as unknown as Response,
    );
    vi.stubGlobal('fetch', mock);
    return mock;
  }

  it('keeps one persistent status region mounted before, during and after a transfer', async () => {
    // A region that mounts with its text is not reliably announced: the update
    // has to happen inside a region that is already in the accessibility tree.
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

    const region = screen.getByRole('status');
    // Idle: mounted, empty, and the only live region of the attachment section.
    expect(screen.getAllByRole('status')).toHaveLength(1);
    expect(region.textContent).toBe('');

    await userEvent.click(screen.getByRole('button', { name: 'Download receipt.pdf' }));
    await act(async () => {
      stream.push(new Uint8Array(100));
    });

    // The progress lands in the very element that was already there.
    expect(screen.getByRole('status')).toBe(region);
    expect(region).toHaveTextContent('Downloading — 50%');

    await act(async () => {
      stream.finish();
    });
    await waitFor(() => expect(downloads).toEqual(['receipt.pdf']));

    // Back to idle: same region, empty again — never unmounted.
    expect(screen.getByRole('status')).toBe(region);
    expect(region.textContent).toBe('');
  });

  it('coalesces chunk progress to one update per 100 ms and always lands the final state', async () => {
    // Without throttling every chunk re-rendered the whole reader. The gate is
    // time OR percent granularity, whichever is sparser; the last chunk is
    // never swallowed by it.
    vi.useFakeTimers();
    const stream = streamingBody();
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => ({
        ok: true,
        status: 200,
        statusText: '',
        headers: new Headers({ 'Content-Length': '1000' }),
        body: stream.body,
      }) as unknown as Response),
    );

    renderReader('pk_test_key');
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Download receipt.pdf' }));
    });
    const region = screen.getByRole('status');
    expect(region).toHaveTextContent('Downloading — 0%');

    // Three chunks inside the same 100 ms window: only the first is announced.
    await act(async () => {
      stream.push(new Uint8Array(100));
    });
    expect(region).toHaveTextContent('Downloading — 10%');
    await act(async () => {
      stream.push(new Uint8Array(100));
      stream.push(new Uint8Array(100));
    });
    expect(region).toHaveTextContent('Downloading — 10%');

    // Once the window has passed, the next chunk is announced again.
    await act(async () => {
      await vi.advanceTimersByTimeAsync(100);
    });
    await act(async () => {
      stream.push(new Uint8Array(100));
    });
    expect(region).toHaveTextContent('Downloading — 40%');

    // The final chunk is announced even though no time has passed since the
    // last update: a download that ends at 40% would be a lie.
    await act(async () => {
      stream.push(new Uint8Array(600));
    });
    expect(region).toHaveTextContent('Downloading — 100%');

    // `waitFor` polls on a timer, which is faked here: the transfer settles on
    // microtasks, so flushing act is enough.
    await act(async () => {
      stream.finish();
    });
    expect(downloads).toEqual(['receipt.pdf']);
  });

  it('names the confirm control by filename, focuses it, and dismisses with Escape', async () => {
    const fetchMock = blobFetch();

    renderReader('pk_test_key', [HUGE]);

    const row = screen.getByRole('button', { name: 'Download video.mp4' });
    await userEvent.click(row);

    // Two controls, two names: a bare "Download" next to "Download video.mp4"
    // told a screen-reader user nothing about which one asks and which one does.
    const confirm = screen.getByRole('button', { name: 'Confirm download of video.mp4' });
    expect(row).toHaveAccessibleName('Download video.mp4');
    expect(confirm).toHaveAccessibleName('Confirm download of video.mp4');
    // The panel is the next thing to act on, so it takes the focus.
    expect(confirm).toHaveFocus();

    await userEvent.keyboard('{Escape}');

    // Escape is a dismissal, not a download.
    expect(screen.queryByText('Download 84 MB?')).not.toBeInTheDocument();
    expect(fetchMock).not.toHaveBeenCalled();
    // Focus goes back where it came from, not to the document body.
    expect(row).toHaveFocus();
    expect(row).toBeEnabled();
  });

  it('asks for confirmation at exactly the warning size (25 MiB or more)', async () => {
    const fetchMock = blobFetch();

    renderReader('pk_test_key', [EXACT_WARNING]);

    await userEvent.click(screen.getByRole('button', { name: 'Download exact.bin' }));

    // 25 MiB is the documented "or more" boundary: asking is the safer default.
    expect(fetchMock).not.toHaveBeenCalled();
    expect(screen.getByText('Download 25 MB?')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Confirm download of exact.bin' })).toBeInTheDocument();
  });

  it('downloads immediately when the attachment size is unknown (0)', async () => {
    const fetchMock = blobFetch();

    renderReader('pk_test_key', [UNKNOWN_SIZE]);

    await userEvent.click(screen.getByRole('button', { name: 'Download mystery.bin' }));

    // An unknown size cannot be warned about: no gate, no question.
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
    expect(screen.queryByRole('button', { name: 'Confirm download of mystery.bin' })).not.toBeInTheDocument();
    await waitFor(() => expect(downloads).toEqual(['mystery.bin']));
  });
});

describe('attachment download accessibility contracts (Gitea #48 review)', () => {
  // WCAG 2.5.3 Label-in-Name: the accessible name must contain the visible
  // label text, in EVERY locale — voice control says the visible word.
  it('the confirm control contains its visible word in all five locales', () => {
    const bundles = [
      ['en', confirmEn],
      ['es', confirmEs],
      ['pt', confirmPt],
      ['fr', confirmFr],
      ['de', confirmDe],
    ] as const;
    for (const [locale, bundle] of bundles) {
      const visible = bundle.mail.attachmentConfirmStart;
      const accessible = bundle.mail.attachmentConfirmDownload.replace('{{filename}}', 'video.mp4');
      expect(
        accessible.toLowerCase().includes(visible.toLowerCase()),
        `${locale}: visible "${visible}" must appear in accessible "${accessible}"`,
      ).toBe(true);
    }
  });

  it('names the running transfer\u2019s Cancel by its filename, not a bare Cancel', async () => {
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

    // Two rows: the running transfer's Cancel must be distinguishable from the
    // other row's controls (a bare "Cancel" announces nothing about which file
    // it stops).
    renderReader('pk_test_key', [RECEIPT, HUGE]);
    await userEvent.click(screen.getByRole('button', { name: 'Download receipt.pdf' }));

    const cancel = await screen.findByRole('button', {
      name: /cancel download of receipt\.pdf/i,
    });
    expect(cancel).toBeInTheDocument();
    // The other row never grows a Cancel control of its own.
    expect(screen.queryByRole('button', { name: /cancel download of video\.mp4/i })).not.toBeInTheDocument();
  });
});

describe('shouldAnnounceProgress (the streamed-download throttle, Gitea #48)', () => {
  it('announces the first chunk, the final chunk exactly once, and gates the rest', () => {
    // First chunk lands (nothing to measure against yet).
    expect(shouldAnnounceProgress(null, 50, 10000, 0, false)).toEqual({
      announce: true,
      latch: false,
    });
    // received >= total and not yet announced: the final chunk lands and LATCHES.
    expect(shouldAnnounceProgress({ at: 0, received: 5000 }, 10000, 10000, 200, false)).toEqual({
      announce: true,
      latch: true,
    });
    // Latched: a lying Content-Length cannot bypass the throttle forever — the
    // next chunk follows the normal gates (tooSoon here: 50 ms < 100 ms).
    expect(shouldAnnounceProgress({ at: 200, received: 10000 }, 10500, 10000, 250, true)).toEqual({
      announce: false,
      latch: false,
    });
    // Past the window: normal throttling resumes (600/10000 is over 1% —
    // announce).
    expect(shouldAnnounceProgress({ at: 200, received: 10000 }, 10600, 10000, 400, true)).toEqual({
      announce: true,
      latch: false,
    });
  });

  it('gates on one percent of the transfer bytes, not on a rounded percent', () => {
    // 50 of 10000 bytes is 0.5%: swallowed even with the time gate passed —
    // the raw-byte fraction is what the gate measures (the rendered label
    // rounds, so floor-vs-round cannot disagree with it).
    expect(shouldAnnounceProgress({ at: 0, received: 0 }, 50, 10000, 500, false).announce).toBe(false);
    // 100 of 10000 is exactly 1%: announced.
    expect(shouldAnnounceProgress({ at: 0, received: 0 }, 100, 10000, 500, false).announce).toBe(true);
    // An unknown total has no byte gate: only time applies.
    expect(shouldAnnounceProgress({ at: 0, received: 0 }, 10, null, 500, false).announce).toBe(true);
  });
});
