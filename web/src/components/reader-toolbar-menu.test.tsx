import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { fireEvent, render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';

import MailView from './MailView';
import type { MessageDetail } from '../api';

/**
 * Gitea #188 (S1) — the reader toolbar.
 *
 * The bar had grown to six labeled buttons. Reply/Forward are what a reader
 * reaches for, so those stay visible; everything destructive or rare (read
 * state, spam, trash, permanent delete) moved into one overflow menu. The
 * contract pinned here is the menu's: the disclosure's ARIA, the ways it
 * closes, where the focus goes, and the guarantee that a destructive action is
 * reachable ONLY through it — a single stray click can no longer trash a
 * message from the bar.
 *
 * S1 also requires the date to stay readable at every viewport. jsdom does not
 * compute styles, so the layout contract is pinned by reading the stylesheets
 * (the same way the file's sibling suites pin the bar's wrap and label rules).
 */

function messageFixture(partial: Partial<MessageDetail> = {}): MessageDetail {
  return {
    id: 'msg-1',
    from_addr: 'Mara Alvarez <mara@estudio-norte.example>',
    to: ['admin@example.com'],
    subject: 'Quarterly numbers',
    created_at: '2026-02-03T10:00:00Z',
    body_html: '<p>body</p>',
    read: true,
    attachments: [],
    auth: { spf: 'pass', dkim: 'pass', dmarc: 'pass' },
    ...partial,
  } as unknown as MessageDetail;
}

function readerProps(): Parameters<typeof MailView>[0] {
  return {
    mode: 'mail',
    folder: 'inbox',
    message: messageFixture(),
    state: 'ready',
    demo: false,
    onBack: vi.fn(),
    onReply: vi.fn(),
    onReplyAll: vi.fn(),
    onForward: vi.fn(),
    onRetry: vi.fn(),
    onMarkRead: vi.fn(),
    onMove: vi.fn(),
    onDelete: vi.fn(),
  };
}

const trigger = (): HTMLElement => screen.getByRole('button', { name: 'More actions' });

const readCss = (file: string): string =>
  readFileSync(join(__dirname, '..', 'styles', file), 'utf8');

describe('reader overflow menu (Gitea #188 S1)', () => {
  it('exposes the disclosure contract and starts closed', () => {
    render(<MailView {...readerProps()} />);

    const button = trigger();
    expect(button).toHaveAttribute('aria-haspopup', 'menu');
    expect(button).toHaveAttribute('aria-expanded', 'false');
    // `aria-controls` names the menu even while it is closed: the relationship
    // is declared once, not invented when the panel appears.
    expect(button.getAttribute('aria-controls')).toBeTruthy();
    expect(button.getAttribute('aria-label')).toBe('More actions');
    expect(screen.queryByRole('menu')).not.toBeInTheDocument();
    expect(screen.queryAllByRole('menuitem')).toHaveLength(0);
  });

  it('opens on click, points aria-controls at the menu and focuses its first action', async () => {
    render(<MailView {...readerProps()} />);

    const button = trigger();
    await userEvent.click(button);

    expect(button).toHaveAttribute('aria-expanded', 'true');
    const menu = screen.getByRole('menu', { name: 'More actions' });
    expect(button.getAttribute('aria-controls')).toBe(menu.id);
    // Focus lands inside the menu: a keyboard user acts, not tabs.
    expect(document.activeElement).toBe(within(menu).getAllByRole('menuitem')[0]);
  });

  it('keeps only Reply/Reply all/Forward in the bar, everything else in the menu', async () => {
    render(<MailView {...readerProps()} />);

    const bar = document.querySelector('.reader__bar-actions') as HTMLElement;
    expect(
      within(bar)
        .getAllByRole('button')
        .map((each) => each.getAttribute('aria-label') ?? each.textContent ?? ''),
    ).toEqual(['Reply', 'Reply all', 'Forward', 'More actions']);

    // S2: the destructive and rare actions are not one click away any more.
    for (const label of ['Mark as unread', 'Report spam', 'Move to trash', 'Delete permanently']) {
      expect(screen.queryByRole('button', { name: label })).not.toBeInTheDocument();
    }

    await userEvent.click(trigger());
    const menuItems = within(bar)
      .getAllByRole('menuitem')
      .map((item) => item.textContent ?? '');
    // The fixture message is already read, so the toggle offers "unread".
    expect(menuItems).toEqual(['Mark as unread', 'Report spam', 'Move to trash', 'Delete permanently']);
    // Reply/Forward never moved into the menu.
    expect(within(screen.getByRole('menu')).queryByText('Reply')).not.toBeInTheDocument();
  });

  it('closes on Escape and hands the focus back to the trigger', async () => {
    render(<MailView {...readerProps()} />);

    await userEvent.click(trigger());
    expect(screen.getByRole('menu')).toBeInTheDocument();

    fireEvent.keyDown(document, { key: 'Escape' });

    expect(screen.queryByRole('menu')).not.toBeInTheDocument();
    expect(trigger()).toHaveAttribute('aria-expanded', 'false');
    expect(document.activeElement).toBe(trigger());
  });

  it('closes on a pointer press outside it, and stays open for a press inside', async () => {
    render(<MailView {...readerProps()} />);

    await userEvent.click(trigger());
    // A press on a menu item is not "outside": the press must not close the
    // menu before the click it belongs to lands.
    fireEvent.pointerDown(screen.getByRole('menu'));
    expect(screen.getByRole('menu')).toBeInTheDocument();

    fireEvent.pointerDown(document.body);
    expect(screen.queryByRole('menu')).not.toBeInTheDocument();
  });

  it('closes when the focus leaves it, without pulling the focus back', async () => {
    render(<MailView {...readerProps()} />);

    await userEvent.click(trigger());
    const menu = screen.getByRole('menu');
    const outside = document.createElement('button');
    document.body.appendChild(outside);

    fireEvent.focusOut(menu, { relatedTarget: outside });

    expect(screen.queryByRole('menu')).not.toBeInTheDocument();
    // The control the user moved to keeps the focus: closing is not a focus steal.
    expect(document.activeElement).not.toBe(trigger());
    outside.remove();
  });

  it('walks its items with the arrow keys and Home/End', async () => {
    render(<MailView {...readerProps()} />);

    await userEvent.click(trigger());
    const menu = screen.getByRole('menu');
    const items = within(menu).getAllByRole('menuitem');

    fireEvent.keyDown(menu, { key: 'ArrowDown' });
    expect(document.activeElement).toBe(items[1]);
    fireEvent.keyDown(menu, { key: 'End' });
    expect(document.activeElement).toBe(items[items.length - 1]);
    // Wrapping, so the list is a cycle rather than a dead end.
    fireEvent.keyDown(menu, { key: 'ArrowDown' });
    expect(document.activeElement).toBe(items[0]);
    fireEvent.keyDown(menu, { key: 'ArrowUp' });
    expect(document.activeElement).toBe(items[items.length - 1]);
    fireEvent.keyDown(menu, { key: 'Home' });
    expect(document.activeElement).toBe(items[0]);
  });

  it('runs the action and closes, returning focus to the trigger', async () => {
    const props = readerProps();
    render(<MailView {...props} />);

    await userEvent.click(trigger());
    await userEvent.click(screen.getByRole('menuitem', { name: 'Move to trash' }));

    expect(props.onMove).toHaveBeenCalledWith('msg-1', 'trash');
    expect(screen.queryByRole('menu')).not.toBeInTheDocument();
    expect(document.activeElement).toBe(trigger());
  });

  it('never renders a disclosure with nothing behind it', () => {
    const props: Parameters<typeof MailView>[0] = {
      mode: 'mail',
      message: messageFixture(),
      state: 'ready',
      demo: false,
      onBack: vi.fn(),
      onReply: vi.fn(),
      onReplyAll: vi.fn(),
      onForward: vi.fn(),
      onRetry: vi.fn(),
    };
    render(<MailView {...props} />);
    expect(screen.queryByRole('button', { name: 'More actions' })).not.toBeInTheDocument();
  });

  it('keeps the two-step permanent delete of the sent reader inside the menu', async () => {
    const props = readerProps();
    props.mode = 'sent';
    props.sentStatus = 'sent';
    props.message = messageFixture({ id: 'eml_1', body_html: undefined, body_text: 'sent copy' });
    render(<MailView {...props} />);

    expect(screen.getByRole('button', { name: 'Forward' })).toBeInTheDocument();
    await userEvent.click(trigger());
    const menu = screen.getByRole('menu');

    await userEvent.click(within(menu).getByRole('menuitem', { name: 'Delete permanently' }));
    // Armed, not deleted: the menu stays open on the confirmation step.
    expect(props.onDelete).not.toHaveBeenCalled();
    expect(screen.getByRole('menu')).toBeInTheDocument();
    expect(within(menu).getByRole('menuitem', { name: 'Confirm' })).toBeInTheDocument();

    await userEvent.click(within(menu).getByRole('menuitem', { name: 'Confirm' }));
    expect(props.onDelete).toHaveBeenCalledWith('eml_1');
  });

  it('closes the menu when another message opens', async () => {
    const props = readerProps();
    const { rerender } = render(<MailView {...props} />);

    await userEvent.click(trigger());
    expect(screen.getByRole('menu')).toBeInTheDocument();

    rerender(<MailView {...props} message={messageFixture({ id: 'msg-2' })} />);
    expect(screen.queryByRole('menu')).not.toBeInTheDocument();
    expect(trigger()).toHaveAttribute('aria-expanded', 'false');
  });
});

describe('reader date slot (Gitea #188 S1)', () => {
  it('renders the date as its own element outside the truncating sender block', () => {
    const { container } = render(<MailView {...readerProps()} />);
    const date = container.querySelector('time.reader__date') as HTMLElement;
    expect(date).not.toBeNull();
    expect(date.getAttribute('datetime')).toBe('2026-02-03T10:00:00Z');
    expect(date.textContent).toBeTruthy();
    // The sender block is what truncates; the date must not be inside it.
    expect(date.closest('.reader__identity-text')).toBeNull();
    expect(date.parentElement?.classList.contains('reader__identity')).toBe(true);
  });

  it('never lets the date shrink or ellipsize', () => {
    const css = readCss('components.css');
    const start = css.indexOf('\n.reader__date {');
    expect(start).toBeGreaterThan(0);
    const rule = css.slice(start, css.indexOf('}', start));
    expect(rule).toContain('flex: 0 0 auto');
    expect(rule).toContain('white-space: nowrap');
    expect(rule).not.toContain('text-overflow: ellipsis');
    expect(rule).not.toContain('overflow: hidden');
    expect(rule).not.toContain('max-width: 40%');

    // The sender block is the only part allowed to shrink.
    const text = css.indexOf('\n.reader__identity-text {');
    expect(css.slice(text, css.indexOf('}', text))).toContain('flex: 1 1 auto');
  });

  it('gives the date its own full-width line at the phone breakpoint', () => {
    const responsive = readCss('responsive.css');
    const phones = responsive.slice(
      responsive.indexOf('@media (max-width: 768px)'),
      responsive.indexOf('@media (max-width: 420px)'),
    );
    const start = phones.indexOf('.reader__date {');
    expect(start).toBeGreaterThan(0);
    const rule = phones.slice(start, phones.indexOf('}', start));
    expect(rule).toContain('flex: 1 1 100%');
    expect(rule).toContain('white-space: nowrap');
    expect(rule).not.toContain('text-overflow: ellipsis');
    expect(rule).not.toContain('overflow: hidden');
    expect(rule).not.toContain('max-width: 40%');
    // It wraps onto its own line, which needs a wrapping identity row.
    const identity = phones.indexOf('.reader__identity {');
    expect(phones.slice(identity, phones.indexOf('}', identity))).toContain('flex-wrap: wrap');
  });
});
