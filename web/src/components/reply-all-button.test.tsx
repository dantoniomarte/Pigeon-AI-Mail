import { describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import MailView from './MailView';
import type { MessageDetail } from '../api';

function message(): MessageDetail {
  return {
    id: 'eml_row1',
    from_addr: 'Dana <dana@example.org>',
    subject: 'group mail',
    created_at: '2026-01-01T00:00:00Z',
  } as MessageDetail;
}

function mailViewProps(overrides: Partial<Parameters<typeof MailView>[0]> = {}) {
  return {
    mode: 'mail' as const,
    message: message(),
    state: 'ready' as const,
    demo: false,
    onBack: vi.fn(),
    onReply: vi.fn(),
    onReplyAll: vi.fn(),
    onForward: vi.fn(),
    onRetry: vi.fn(),
    ...overrides,
  };
}

describe('MailView reply-all button', () => {
  it('offers Reply all next to Reply and forwards the message on click', async () => {
    const onReplyAll = vi.fn();
    const props = mailViewProps({ onReplyAll });
    render(<MailView {...props} />);

    expect(screen.getByRole('button', { name: 'Reply all' })).toBeInTheDocument();

    await userEvent.click(screen.getByRole('button', { name: 'Reply all' }));
    expect(onReplyAll).toHaveBeenCalledTimes(1);
    expect(onReplyAll).toHaveBeenCalledWith(props.message);
  });

  it('stays hidden for sent mail, like Reply', () => {
    render(<MailView {...mailViewProps({ mode: 'sent' })} />);

    expect(screen.queryByRole('button', { name: 'Reply all' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Reply' })).not.toBeInTheDocument();
  });
});
