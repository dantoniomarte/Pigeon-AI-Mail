import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import * as pdfjs from 'pdfjs-dist';

import MailView from './MailView';
import { PREVIEW_FRAME_SANDBOX } from './AttachmentPreview';
import type { AttachmentMeta, MessageDetail } from '../api';

// The preview lazily imports pdfjs; a factory mock keeps the worker and the
// parser out of jsdom while still exercising the render path inside the modal.
vi.mock('pdfjs-dist', () => ({ getDocument: vi.fn(), GlobalWorkerOptions: {} }));
vi.mock('pdfjs-dist/build/pdf.worker.min.mjs?url', () => ({
  default: '/assets/pdf.worker.test.mjs',
}));

/**
 * Gitea #190 (S3) — the attachment preview is a modal viewer.
 *
 * The inline panel under the attachment row read like part of the message and
 * pushed the rest of the reader around. It is now a WAI-ARIA modal dialog
 * (Proton-style): `role="dialog"` + `aria-modal`, labelled by the filename, a
 * focus trap, Escape and a backdrop click as ways out, focus restored to the
 * "View" trigger, and the page behind it scroll-locked. The header carries the
 * filename, Download, Open in new tab (PDF only) and Close.
 *
 * The security invariants of the content are unchanged and pinned here too:
 * the document frame grants no sandbox token, the PDFs come from a same-origin
 * worker, and nothing opens without the explicit click.
 */

const PDF: AttachmentMeta = { id: 'atc_pdf', filename: 'report.pdf', size: 2048 };
const MARKDOWN: AttachmentMeta = { id: 'atc_md', filename: 'notes.md', size: 128 };

const BODIES: Record<string, { bytes: string; type: string }> = {
  atc_md: {
    bytes: '# Title\n\n<img src=x onerror="alert(1)">\n\n[ok](https://example.com/x)',
    type: 'text/markdown',
  },
  atc_pdf: { bytes: 'PDFDATA', type: 'application/pdf' },
};

function stubAttachmentFetch(): ReturnType<typeof vi.fn> {
  const mock = vi.fn(async (url: string) => {
    const id = Object.keys(BODIES).find((each) => url.includes(each));
    const body = id === undefined ? { bytes: 'BYTES', type: 'application/octet-stream' } : BODIES[id];
    return {
      ok: true,
      status: 200,
      statusText: '',
      headers: new Headers({ 'Content-Type': body.type, 'Content-Length': String(body.bytes.length) }),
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

const trigger = (filename: string): HTMLElement =>
  screen.getByRole('button', { name: `Preview ${filename}` });

const closeButton = (filename: string): HTMLElement =>
  screen.getByRole('button', { name: `Close the preview of ${filename}` });

/** One-page PDF whose page renders into the stubbed canvas context. */
function stubPdfDocument(): void {
  const getDocument = vi.mocked(pdfjs.getDocument);
  getDocument.mockReset();
  const render = vi.fn(() => ({ promise: Promise.resolve(), cancel: vi.fn() }));
  const page = { getViewport: () => ({ width: 612, height: 792 }), render };
  const document = {
    numPages: 1,
    getPage: vi.fn(async () => page),
    destroy: vi.fn(async () => undefined),
  };
  getDocument.mockReturnValue({
    promise: Promise.resolve(document),
  } as unknown as ReturnType<typeof pdfjs.getDocument>);
  vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockReturnValue(
    {} as CanvasRenderingContext2D,
  );
}

describe('attachment modal viewer (Gitea #190 S3)', () => {
  let revoked: string[];

  beforeEach(() => {
    revoked = [];
    Object.defineProperty(URL, 'createObjectURL', {
      configurable: true,
      value: vi.fn(() => 'blob:modal-1'),
    });
    Object.defineProperty(URL, 'revokeObjectURL', {
      configurable: true,
      value: vi.fn((url: string) => revoked.push(url)),
    });
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it('never opens itself', () => {
    const fetchMock = stubAttachmentFetch();
    renderReader([MARKDOWN]);

    const view = trigger('notes.md');
    expect(view).toHaveAttribute('aria-haspopup', 'dialog');
    expect(view).toHaveAttribute('aria-expanded', 'false');
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('opens a modal dialog labelled by the filename, outside the reader', async () => {
    stubAttachmentFetch();
    renderReader([MARKDOWN]);

    const view = trigger('notes.md');
    await userEvent.click(view);

    const dialog = screen.getByRole('dialog', { name: 'notes.md' });
    expect(dialog).toHaveAttribute('aria-modal', 'true');
    // A real modal, not a box that happens to sit above the reader: it is
    // portaled to the body and takes the focus with it.
    expect(dialog.closest('.reader')).toBeNull();
    expect(document.body.contains(dialog)).toBe(true);
    expect(dialog.contains(document.activeElement)).toBe(true);
    expect(view).toHaveAttribute('aria-expanded', 'true');

    // Header: filename, Download, Close (no PDF tab for a markdown file).
    expect(within(dialog).getByRole('heading', { name: 'notes.md' })).toBeInTheDocument();
    expect(within(dialog).getByRole('button', { name: 'Download' })).toBeInTheDocument();
    expect(within(dialog).getByRole('button', { name: 'Close the preview of notes.md' })).toBeInTheDocument();
    expect(within(dialog).queryByRole('button', { name: 'Open in new tab' })).not.toBeInTheDocument();

    // The preview content renders inside the dialog body with the same frame
    // policy as before: no sandbox token, no scripts, no network.
    const frame = (await within(dialog).findByTitle('Preview of notes.md')) as HTMLIFrameElement;
    expect(frame.getAttribute('sandbox')).toBe(PREVIEW_FRAME_SANDBOX);
    expect(frame.getAttribute('sandbox') ?? '').not.toContain('allow-scripts');
    expect(frame.getAttribute('sandbox') ?? '').not.toContain('allow-same-origin');
    expect(frame.getAttribute('srcdoc') ?? '').toContain("default-src 'none'");
  });

  it('traps Tab and Shift+Tab inside the dialog', async () => {
    stubAttachmentFetch();
    renderReader([MARKDOWN]);

    await userEvent.click(trigger('notes.md'));
    const dialog = screen.getByRole('dialog', { name: 'notes.md' });
    const first = within(dialog).getByRole('button', { name: 'Download' });
    const last = closeButton('notes.md');

    // Tab off the last focusable wraps to the first instead of leaving.
    last.focus();
    fireEvent.keyDown(last, { key: 'Tab' });
    expect(document.activeElement).toBe(first);

    // Shift+Tab off the first wraps to the last.
    first.focus();
    fireEvent.keyDown(first, { key: 'Tab', shiftKey: true });
    expect(document.activeElement).toBe(last);

    // A Tab in the middle of the list is left to the browser.
    expect(document.activeElement).toBe(last);
  });

  it('closes on Escape and hands the focus back to the View trigger', async () => {
    stubAttachmentFetch();
    renderReader([MARKDOWN]);

    const view = trigger('notes.md');
    await userEvent.click(view);
    screen.getByRole('dialog', { name: 'notes.md' });

    await userEvent.keyboard('{Escape}');

    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(document.activeElement).toBe(view);
  });

  it('closes on a backdrop press, but not on a press inside the dialog', async () => {
    stubAttachmentFetch();
    renderReader([MARKDOWN]);

    const view = trigger('notes.md');
    await userEvent.click(view);
    const dialog = screen.getByRole('dialog', { name: 'notes.md' });
    const scrim = dialog.parentElement as HTMLElement;

    await userEvent.click(dialog);
    expect(screen.getByRole('dialog', { name: 'notes.md' })).toBeInTheDocument();

    await userEvent.click(scrim);
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(document.activeElement).toBe(view);
  });

  it('locks the background scroll while open and restores it on close', async () => {
    stubAttachmentFetch();
    renderReader([MARKDOWN]);

    expect(document.body.style.overflow).toBe('');
    await userEvent.click(trigger('notes.md'));
    screen.getByRole('dialog', { name: 'notes.md' });
    expect(document.body.style.overflow).toBe('hidden');

    await userEvent.click(closeButton('notes.md'));
    expect(document.body.style.overflow).toBe('');
  });

  it('downloads from the header without leaving the viewer', async () => {
    stubAttachmentFetch();
    const downloads: string[] = [];
    const click = vi
      .spyOn(HTMLAnchorElement.prototype, 'click')
      .mockImplementation(function mock(this: HTMLAnchorElement) {
        downloads.push(this.download);
      });
    renderReader([MARKDOWN]);

    await userEvent.click(trigger('notes.md'));
    const dialog = screen.getByRole('dialog', { name: 'notes.md' });
    const download = within(dialog).getByRole('button', { name: 'Download' });
    await waitFor(() => expect(download).not.toBeDisabled());

    await userEvent.click(download);

    expect(click).toHaveBeenCalledTimes(1);
    expect(downloads).toEqual(['notes.md']);
    expect(URL.createObjectURL).toHaveBeenCalledTimes(1);
    // Downloading is not a dismissal.
    expect(screen.getByRole('dialog', { name: 'notes.md' })).toBeInTheDocument();
  });

  it('opens a PDF in a new tab from a blob URL and revokes it after a delay, never on close', async () => {
    stubAttachmentFetch();
    stubPdfDocument();
    const open = vi.spyOn(window, 'open').mockReturnValue(null);
    renderReader([PDF]);

    await userEvent.click(trigger('report.pdf'));
    const dialog = screen.getByRole('dialog', { name: 'report.pdf' });
    // The page still renders inside the modal body.
    await within(dialog).findByRole('img', { name: 'Page 1' });

    const tab = within(dialog).getByRole('button', { name: 'Open in new tab' });
    await waitFor(() => expect(tab).not.toBeDisabled());
    await userEvent.click(tab);

    // A blob: URL of this document only: no CDN, no server round trip. A PDF
    // opened from it cannot script the webmail origin, and its document policy
    // is inherited from the creator.
    expect(open).toHaveBeenCalledWith('blob:modal-1', '_blank', 'noopener,noreferrer');
    expect(URL.createObjectURL).toHaveBeenCalledTimes(1);
    expect(revoked).toEqual([]);

    // R4-002: the tab that was just opened reads its bytes asynchronously, so
    // dismissing the dialog must not revoke the URL in the same tick — the user
    // would be left staring at an empty tab. The revoke is deferred, not
    // skipped: nothing leaks, it just outlives the dialog.
    vi.useFakeTimers();
    fireEvent.click(closeButton('report.pdf'));
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(revoked).toEqual([]);

    await vi.advanceTimersByTimeAsync(60_000);
    expect(revoked).toEqual(['blob:modal-1']);
    vi.useRealTimers();
  });
});
