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

  /**
   * T3 / audit item 10: the bulk bar sits ABOVE the filters row instead of
   * replacing it.
   *
   * Replacing the segmented control and the Filters button while a selection
   * was live hid the only way to narrow the list — the user had to drop the
   * selection to change which rows they were selecting in the first place.
   * Both stay visible now; the bulk bar keeps every behaviour it had.
   */
  it('keeps the filters row visible while a bulk selection is active', () => {
    const props = baseProps({
      items,
      onMarkReadBulk: vi.fn().mockResolvedValue({ applied: [], failed: [] }),
      onMoveBulk: vi.fn().mockResolvedValue({ applied: [], failed: [] }),
    });
    render(<MailList {...props} />);

    // Idle: the filters row is on screen and no bulk bar exists yet.
    expect(screen.getByRole('button', { name: /filters/i })).toBeTruthy();
    expect(document.querySelector('.bulk-bar')).toBeNull();

    // Select every visible row (the master checkbox) — the bulk bar appears.
    fireEvent.click(screen.getByLabelText('Select all'));
    const bar = document.querySelector('.bulk-bar');
    expect(bar).not.toBeNull();

    // ...and the filter affordances are still there, both of them.
    expect(screen.getByRole('button', { name: /filters/i })).toBeTruthy();
    expect(screen.getByRole('group', { name: 'All' })).toBeTruthy();

    // Both live in the header, bulk bar first: it is an action strip over the
    // filters, not a replacement for them.
    const head = document.querySelector('.mail-list__head') as HTMLElement;
    const filtersRow = head.querySelector('.mail-list__filters') as HTMLElement;
    expect(filtersRow).not.toBeNull();
    expect(
      (bar as HTMLElement).compareDocumentPosition(filtersRow) & Node.DOCUMENT_POSITION_FOLLOWING,
    ).toBeTruthy();

    // The filters still work with the selection live.
    fireEvent.click(screen.getByRole('button', { name: /filters/i }));
    expect(screen.getByText(/delivered to/i)).toBeTruthy();
  });
});
