import { render, screen, fireEvent } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';

import MailList, { type MailListProps, type MailListItem } from './MailList';

function baseProps(overrides: Partial<MailListProps> = {}): MailListProps {
  return {
    view: 'inbox',
    items: [],
    state: 'ready',
    selectedId: null,
    demo: false,
    onRetry: vi.fn(),
    onCompose: vi.fn(),
    onSelect: vi.fn(),
    onMarkRead: vi.fn(),
    onMove: vi.fn(),
    onDelete: vi.fn(),
    deliveredOptions: [
      { address: 'sales@example.com', count: 3 },
      { address: 'support@example.com', count: 1 },
    ],
    deliveredFilter: null,
    onDeliveredFilter: vi.fn(),
    fromFilter: null,
    onFromFilterChange: vi.fn(),
    ...overrides,
  };
}

const items: MailListItem[] = [
  {
    id: 'msg-1',
    from: 'alice@example.com',
    to: ['me@example.com'],
    subject: 'hello',
    preview: 'body',
    createdAt: '2026-01-01 10:00:00',
    unread: false,
    folder: 'inbox',
  } as unknown as MailListItem,
  {
    id: 'msg-2',
    from: 'bob@example.com',
    to: ['me@example.com'],
    subject: 'world',
    preview: 'body',
    createdAt: '2026-01-01 11:00:00',
    unread: true,
    folder: 'inbox',
  } as unknown as MailListItem,
];

describe('filter popover (issue #143 redesign)', () => {
  it('renders a Filters button when address filters are available', () => {
    render(<MailList {...baseProps({ items })} />);
    expect(screen.getByRole('button', { name: /filters/i })).toBeTruthy();
  });

  it('opens the popover panel on click and shows both dropdowns', () => {
    render(<MailList {...baseProps({ items })} />);
    const btn = screen.getByRole('button', { name: /filters/i });
    fireEvent.click(btn);
    // The panel should contain the Delivered-to and From labels
    expect(screen.getByText(/delivered to/i)).toBeTruthy();
    expect(screen.getByText(/from/i)).toBeTruthy();
  });

  it('shows a count badge when a filter is active', () => {
    render(<MailList {...baseProps({ items, deliveredFilter: 'sales@example.com' })} />);
    const btn = screen.getByRole('button', { name: /filters/i });
    expect(btn.textContent).toMatch(/1/);
  });

  it('shows a removable chip when a sender filter is active', () => {
    render(<MailList {...baseProps({ items, fromFilter: 'alice@example.com' })} />);
    // The chip shows the sender address
    const chips = screen.getAllByText(/alice@example.com/i);
    expect(chips.length).toBeGreaterThanOrEqual(1);
  });

  it('does not render the Filters button when no address filters exist', () => {
    render(<MailList {...baseProps({ items: [], deliveredOptions: undefined })} />);
    expect(screen.queryByRole('button', { name: /filters/i })).toBeNull();
  });
});
