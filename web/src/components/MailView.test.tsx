import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

import { render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';

import MailView, { EMAIL_FRAME_SANDBOX } from './MailView';
import type { MessageDetail } from '../api';

/**
 * R3-001 (Gitea #160): the reader frame ships a hash-allowlisted height/scroll
 * reporter, so its sandbox must carry `allow-scripts` — exactly once, and never
 * together with `allow-same-origin` (that pair lets the frame remove its own
 * sandbox).
 */
describe('reader frame sandbox (Gitea #160)', () => {
  it('allows the reporter script exactly once and keeps the origin opaque', () => {
    render(
      <MailView
        mode="mail"
        folder="inbox"
        message={
          {
            id: 'msg-1',
            from_addr: 'sender@example.com',
            to: ['admin@example.com'],
            subject: 'Sandbox',
            created_at: '2026-01-01T00:00:00Z',
            body_html: '<p>hi</p>',
            read: true,
            attachments: [],
            auth: { spf: 'pass', dkim: 'pass', dmarc: 'pass' },
          } as unknown as MessageDetail
        }
        state="ready"
        demo={false}
        onBack={vi.fn()}
        onReply={vi.fn()}
        onReplyAll={vi.fn()}
        onForward={vi.fn()}
        onRetry={vi.fn()}
      />,
    );

    const sandbox = screen.getByTitle('Message body').getAttribute('sandbox') ?? '';
    expect(sandbox).toBe(EMAIL_FRAME_SANDBOX);
    expect(sandbox.split(/\s+/).filter((token) => token === 'allow-scripts')).toHaveLength(1);
    expect(sandbox).not.toContain('allow-same-origin');

    // Both reader iframes (received and sent) share the exported contract.
    const source = readFileSync(
      resolve(process.cwd(), 'src', 'components', 'MailView.tsx'),
      'utf8',
    );
    expect(source.match(/sandbox=\{EMAIL_FRAME_SANDBOX\}/g)).toHaveLength(2);
    expect(source).not.toContain('sandbox="');
  });
});
