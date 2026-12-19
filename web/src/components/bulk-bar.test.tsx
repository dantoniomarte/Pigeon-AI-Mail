import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';

import MailList, { type MailListProps } from './MailList';

/**
 * Gitea #192 S8 — bulk destructive gating.
 *
 * The inbox bulk bar must not expose permanent deletion outside Trash/Sent:
 * mailbox rows stay recoverable (trash), and permanent bulk delete keeps its
 * two-step confirm where it is offered.
 */

const ROW = {
  id: 'row-1',
  from: 'Mara Alvarez <mara@estudio-norte.example>',
  subject: 'Cover final',
  createdAt: '2026-02-03 10:00:00',
  preview: 'Snippet inside the row',
  unread: true,
  encrypted: false,
};

const bulkOutcome = (): Promise<{ applied: string[]; failed: string[] }> =>
  Promise.resolve({ applied: [ROW.id], failed: [] });

function mailListProps(
  view: 'inbox' | 'spam' | 'trash' | 'sent',
  overrides: Partial<MailListProps> = {},
): MailListProps {
  return {
    view,
    items: [ROW],
    state: 'ready',
    selectedId: null,
    demo: false,
    onRetry: vi.fn(),
    onCompose: vi.fn(),
    onSelect: vi.fn(),
    onMarkRead: vi.fn(),
    onMove: vi.fn(),
    onDelete: vi.fn(),
    onMarkReadBulk: vi.fn(bulkOutcome),
    onMoveBulk: vi.fn(bulkOutcome),
    onDeleteBulk: vi.fn(bulkOutcome),
    ...overrides,
  };
}

async function selectTheRow(): Promise<void> {
  const user = userEvent.setup();
  await user.click(screen.getByRole('checkbox', { name: 'Mara Alvarez: Cover final' }));
  expect(screen.getByRole('group', { name: '1 selected' })).toBeInTheDocument();
}

describe('bulk destructive gating (Gitea #192 S8)', () => {
  it('hides permanent bulk delete in the inbox and keeps recoverable trash', async () => {
    const onMoveBulk = vi.fn(bulkOutcome);
    render(<MailList {...mailListProps('inbox', { onMoveBulk })} />);
    await selectTheRow();

    expect(screen.queryByRole('button', { name: 'Delete' })).not.toBeInTheDocument();
    expect(
      screen.queryByRole('button', { name: /permanently/ }),
    ).not.toBeInTheDocument();
    const trash = screen.getByRole('button', { name: 'Trash' });
    expect(trash).toBeInTheDocument();
    await userEvent.click(trash);
    expect(onMoveBulk).toHaveBeenCalledWith([ROW.id], 'trash');
  });

  it('hides permanent bulk delete in spam as well', async () => {
    render(<MailList {...mailListProps('spam')} />);
    await selectTheRow();

    expect(screen.queryByRole('button', { name: 'Delete' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /permanently/ })).not.toBeInTheDocument();
  });

  it('offers permanent bulk delete in trash behind the two-step confirm', async () => {
    const user = userEvent.setup();
    const onDeleteBulk = vi.fn(bulkOutcome);
    render(<MailList {...mailListProps('trash', { onDeleteBulk })} />);
    await selectTheRow();

    const remove = screen.getByRole('button', { name: 'Delete' });
    await user.click(remove);
    expect(onDeleteBulk).not.toHaveBeenCalled();
    const confirm = screen.getByRole('button', { name: 'Delete 1 message permanently?' });
    await user.click(confirm);
    expect(onDeleteBulk).toHaveBeenCalledWith([ROW.id]);
  });

  it('offers permanent bulk delete in sent', async () => {
    render(<MailList {...mailListProps('sent')} />);
    await selectTheRow();

    expect(screen.getByRole('button', { name: 'Delete' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Trash' })).not.toBeInTheDocument();
  });
});
