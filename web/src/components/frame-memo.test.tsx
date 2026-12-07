import { render } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import MailView from './MailView';
import type { MessageDetail } from '../api';
import * as apiModule from '../api';

/**
 * Gitea #19: both reader iframes called `buildEmailFrame(...)` directly in JSX,
 * so a DOMParser parse plus two full tree walks ran on every render — and the
 * reader re-renders on each reported frame height, each image load and each
 * read-state toggle. The frame document is now memoized on its three real
 * inputs (html, remote images, scheme).
 */

const BODY_HTML = '<p>Hello <b>world</b></p>';

function messageWith(html: string): MessageDetail {
  return {
    id: 'msg-1',
    from_addr: 'sender@example.com',
    to: ['admin@example.com'],
    subject: 'Frame',
    created_at: '2026-01-01T00:00:00Z',
    body_html: html,
    read: true,
    attachments: [],
    auth: { spf: 'pass', dkim: 'pass', dmarc: 'pass' },
  } as unknown as MessageDetail;
}

function view(message: MessageDetail): JSX.Element {
  return (
    <MailView
      mode="mail"
      folder="inbox"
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

describe('reader frame memoization (Gitea #19)', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('builds the frame once per (html, images, scheme) change, not per render', () => {
    const spy = vi.spyOn(apiModule, 'buildEmailFrame');
    const first = messageWith(BODY_HTML);
    const rendered = render(view(first));

    expect(spy).toHaveBeenCalledTimes(1);

    // A re-render with a structurally identical message (fresh object identity,
    // exactly what a parent refresh hands over) must not re-parse the document.
    rendered.rerender(view(messageWith(BODY_HTML)));
    rendered.rerender(view(messageWith(BODY_HTML)));
    expect(spy).toHaveBeenCalledTimes(1);

    // The memo is keyed on the body: a different document does rebuild once.
    rendered.rerender(view(messageWith('<p>Different body</p>')));
    expect(spy).toHaveBeenCalledTimes(2);
  });
});
