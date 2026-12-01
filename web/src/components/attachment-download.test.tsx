import { render, screen, waitFor } from '@testing-library/react';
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
): MessageDetail {
  return {
    id: 'msg-1',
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

function renderReader(
  apiKey: string | null,
  attachments: AttachmentFixture[] = [RECEIPT],
): void {
  render(
    <MailView
      mode="mail"
      folder="inbox"
      apiKey={apiKey}
      message={messageWithAttachments(attachments)}
      state="ready"
      demo={false}
      onBack={vi.fn()}
      onReply={vi.fn()}
      onForward={vi.fn()}
      onRetry={vi.fn()}
    />,
  );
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
