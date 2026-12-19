import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';

import MailList, { type MailListProps } from './MailList';

/**
 * Gitea #190 (S1, S2) — the list row's date and its actions.
 *
 * S1: a row that is open/selected must keep its date. The action panel is
 * absolutely positioned, so the two ways to reveal it are separated: a focus
 * inside the row (keyboard) shows it BELOW the date row, on any pointer, while
 * a genuine fine-pointer hover shows it in the top-right corner — the one state
 * in which the date yields its slot. Selection alone reveals nothing.
 *
 * S2: the row's X called `DELETE /v1/messages/{id}` — a permanent delete one
 * stray click away in the inbox, next to a recoverable trash action. A
 * mailbox row now offers read state, spam and trash only; permanent delete
 * exists on list rows solely in Trash and Sent, and only behind a two-step
 * arm (the trash view gained the pattern Sent already had).
 *
 * jsdom computes no styles, so the layout half of S1 is pinned by reading
 * `components.css` (the same way the sibling suites pin the toolbar and the
 * date slot of the reader), and the keyboard reach itself by focusing the row
 * button and tabbing into the panel.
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

function mailListProps(overrides: Partial<MailListProps> = {}): MailListProps {
  return {
    view: 'inbox',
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
    ...overrides,
  };
}

const readCss = (file: string): string =>
  readFileSync(join(__dirname, '..', 'styles', file), 'utf8');

/** Every top-level `@media (...) { ... }` block, with its raw text. */
function mediaBlocks(source: string): Array<{ condition: string; body: string; raw: string }> {
  const blocks: Array<{ condition: string; body: string; raw: string }> = [];
  const opener = /@media([^{]+)\{/g;
  let match = opener.exec(source);
  while (match !== null) {
    const start = match.index;
    const bodyStart = opener.lastIndex;
    let depth = 1;
    let index = bodyStart;
    while (index < source.length && depth > 0) {
      const char = source[index];
      if (char === '{') {
        depth += 1;
      } else if (char === '}') {
        depth -= 1;
      }
      index += 1;
    }
    blocks.push({
      condition: match[1].trim(),
      body: source.slice(bodyStart, index - 1),
      raw: source.slice(start, index),
    });
    opener.lastIndex = index;
    match = opener.exec(source);
  }
  return blocks;
}

/** Rule text of the row-action panel and of the date, outside a media block. */
function withoutBlock(source: string, raw: string): string {
  return source.replace(raw, '');
}

describe('inbox row date (Gitea #190 S1)', () => {
  it('renders the date on a selected row instead of yielding it to the panel', () => {
    const { container } = render(<MailList {...mailListProps({ selectedId: ROW.id })} />);

    const row = container.querySelector('.mail-row.is-selected') as HTMLElement;
    expect(row).not.toBeNull();
    const date = row.querySelector('.mail-row__time') as HTMLElement;
    expect(date).not.toBeNull();
    // The date is real content, not an empty slot the panel can take over.
    expect(date.textContent).toBeTruthy();
    expect(date.getAttribute('title')).toBeTruthy();
    expect(date.getAttribute('aria-hidden')).toBeNull();
    expect(date.hasAttribute('hidden')).toBe(false);
    // Selection is not what reveals the panel: there is no state hook for it.
    const actions = row.parentElement?.querySelector('.mail-row__actions') as HTMLElement;
    expect(actions).not.toBeNull();
    expect(actions.getAttribute('style')).toBeNull();
    expect(actions.className).not.toMatch(/is-open|is-visible/);
  });

  it('reveals the panel below the date for keyboard focus, and in the corner for a fine-pointer hover', () => {
    const css = withoutBlock(readCss('components.css'), '');
    const blocks = mediaBlocks(css);
    const fine = blocks.filter(
      (block) => /hover:\s*hover/.test(block.condition) && /pointer:\s*fine/.test(block.condition),
    );
    expect(fine).toHaveLength(1);
    const fineRules = fine[0]?.body ?? '';

    // Keyboard (R3-001): focus inside the row reveals the panel on ANY pointer,
    // so the reveal cannot hide behind `pointer: fine`. It is `li:focus-within`
    // and not `.mail-row__actions:focus-within`: the panel is display:none until
    // revealed, so the focus can never arrive from inside it — the row button is
    // the way in.
    expect(css).toMatch(/li:focus-within\s+\.mail-row__actions\s*\{[^{}]*display:\s*flex/);
    expect(css).toMatch(/li:focus-within\s+\.mail-row__actions\s*\{[^{}]*opacity:\s*1/);
    // ...below the date row and never on top of it: the base rule holds the
    // keyboard geometry, and the keyboard reveal does not move the panel.
    expect(css).toMatch(/\.mail-row__actions\s*\{[^{}]*top:\s*auto/);
    expect(css).toMatch(/\.mail-row__actions\s*\{[^{}]*bottom:\s*6px/);
    expect(css).not.toMatch(/li:focus-within\s+\.mail-row__actions\s*\{[^{}]*top:/);

    // Hover on a fine pointer keeps the top-right corner...
    expect(fineRules).toMatch(/li:hover\s+\.mail-row__actions\s*\{[^{}]*top:\s*8px/);
    expect(fineRules).toMatch(/li:hover\s+\.mail-row__actions\s*\{[^{}]*bottom:\s*auto/);
    // ...and that is the one state in which the date yields its slot.
    expect(fineRules).toMatch(/li:hover\s+\.mail-row__time/);

    // Selection is not a reveal trigger, and nothing hides the date on focus:
    // this is exactly the regression that took the date off the open message.
    const rest = withoutBlock(css, fine[0]?.raw ?? '');
    expect(css).not.toMatch(/\.mail-row\.is-selected\s*~\s*\.mail-row__actions/);
    expect(rest).not.toMatch(/\.mail-row__time[^{}]*\{[^{}]*opacity:\s*0/);
    expect(fineRules).not.toContain('is-selected');
    // The default is still "no panel at all" until a pointer or the keyboard
    // asks for one.
    expect(rest).toMatch(/\.mail-row__actions\s*\{[^{}]*display:\s*none/);

    // No reserved gutter for a hover panel: the touch reveal lives in normal
    // flow below the row (Gitea #192 S7).
    expect(css).not.toContain('padding-right: 126px');
  });

  it('reaches the actions with the keyboard from an open row, with the date still rendered', async () => {
    const user = userEvent.setup();
    const { container } = render(<MailList {...mailListProps({ selectedId: ROW.id })} />);

    const row = container.querySelector('.mail-row.is-selected') as HTMLElement;
    const actions = row.parentElement?.querySelector('.mail-row__actions') as HTMLElement;
    // The panel is a sibling of the row button inside the same <li>: that is the
    // structure `li:focus-within` needs, because the panel itself is
    // display:none until something reveals it and can never take the focus first.
    expect(actions.parentElement).toBe(row.parentElement);
    expect(row.parentElement?.querySelectorAll(':scope > .mail-row__actions').length).toBe(1);

    // Keyboard: the row button is the way in, and Tab then lands on the first
    // action — the panel is reachable, not a walled-off display:none subtree.
    row.focus();
    await user.tab();
    expect(actions.contains(document.activeElement)).toBe(true);
    expect(document.activeElement).toBe(
      within(actions).getByRole('button', { name: 'Mark as read' }),
    );

    // The date of the open row is still rendered meanwhile: the keyboard reveal
    // is positioned below it (pinned above), and nothing in the DOM hides it.
    const date = row.querySelector('.mail-row__time') as HTMLElement;
    expect(date.textContent).toBeTruthy();
    expect(date.getAttribute('aria-hidden')).toBeNull();
    expect(date.hasAttribute('hidden')).toBe(false);
    expect(date.getAttribute('style')).toBeNull();
  });
});

describe('touch row actions (Gitea #192 S7)', () => {
  it('keeps the recoverable actions visible and tappable below the row on touch', () => {
    const css = readCss('components.css');
    const blocks = mediaBlocks(css);
    const touch = blocks.filter((block) => /hover:\s*none/.test(block.condition));
    expect(touch.length).toBeGreaterThan(0);
    const touchBody = touch.map((block) => block.body).join('\n');

    // The panel is permanently revealed on a surface that never hovers.
    expect(touchBody).toMatch(/\.mail-row__actions\s*\{[^{}]*display:\s*flex/);
    expect(touchBody).toMatch(/\.mail-row__actions\s*\{[^{}]*opacity:\s*1/);
    expect(touchBody).toMatch(/\.mail-row__actions\s*\{[^{}]*pointer-events:\s*auto/);

    // It sits below the row in normal flow instead of taking the top-right
    // corner over `.mail-row__time`, so the date stays visible on touch.
    expect(touchBody).toMatch(/\.mail-row__actions\s*\{[^{}]*position:\s*static/);
    expect(touchBody).not.toMatch(/\.mail-row__actions\s*\{[^{}]*top:\s*\d/);
    expect(touchBody).not.toMatch(/\.mail-row__actions\s*\{[^{}]*right:\s*\d/);
    expect(touchBody).not.toContain('li:hover');
    expect(touchBody).not.toMatch(/\.mail-row__time/);
  });

  it('never exposes a permanent delete on inbox or spam rows, even on touch', () => {
    for (const view of ['inbox', 'spam'] as const) {
      const { container, unmount } = render(<MailList {...mailListProps({ view })} />);
      const actions = container.querySelector('.mail-row__actions') as HTMLElement;
      expect(actions).not.toBeNull();
      const labels = within(actions)
        .getAllByRole('button')
        .map((button) => button.getAttribute('aria-label'));
      expect(labels).not.toContain('Delete permanently');
      expect(container.querySelector('.row-action--danger')).toBeNull();
      unmount();
    }
  });
});

describe('inbox row actions (Gitea #190 S2)', () => {
  const actionNames = (container: HTMLElement): Array<string | null> =>
    within(container.querySelector('.mail-row__actions') as HTMLElement)
      .getAllByRole('button')
      .map((button) => button.getAttribute('aria-label'));

  it('offers read, spam and trash on an inbox row — never a permanent delete', async () => {
    const user = userEvent.setup();
    const onDelete = vi.fn();
    const { container } = render(<MailList {...mailListProps({ onDelete })} />);

    expect(actionNames(container)).toEqual(['Mark as read', 'Report spam', 'Move to trash']);
    // The endpoint that skips the trash is not one click away in the inbox,
    // even though the host passes a delete handler to the list.
    expect(screen.queryByRole('button', { name: 'Delete permanently' })).not.toBeInTheDocument();
    expect(container.querySelector('.row-action--danger')).toBeNull();

    await user.click(screen.getByRole('button', { name: 'Move to trash' }));
    expect(onDelete).not.toHaveBeenCalled();
  });

  it('offers read, not-spam and trash on a spam row — never a permanent delete', () => {
    const { container } = render(<MailList {...mailListProps({ view: 'spam' })} />);

    expect(actionNames(container)).toEqual(['Mark as read', 'Not spam', 'Move to trash']);
    expect(screen.queryByRole('button', { name: 'Delete permanently' })).not.toBeInTheDocument();
    expect(container.querySelector('.row-action--danger')).toBeNull();
  });

  it('deletes from a trash row in two steps: arm, then confirm', async () => {
    const user = userEvent.setup();
    const onDelete = vi.fn();
    const { container } = render(
      <MailList {...mailListProps({ view: 'trash', onDelete })} />,
    );

    // A trash row cannot move to the trash again; its list actions are read
    // state, spam and the permanent delete.
    expect(actionNames(container)).toEqual(['Mark as read', 'Report spam', 'Delete permanently']);

    await user.click(screen.getByRole('button', { name: 'Delete permanently' }));
    expect(onDelete).not.toHaveBeenCalled();
    await user.click(screen.getByRole('button', { name: 'Confirm' }));
    expect(onDelete).toHaveBeenCalledWith(ROW.id);
  });

  it('keeps the sent row delete armed the same way', async () => {
    const user = userEvent.setup();
    const onDelete = vi.fn();
    const { container } = render(
      <MailList {...mailListProps({ view: 'sent', onDelete })} />,
    );

    expect(actionNames(container)).toEqual(['Delete permanently']);
    await user.click(screen.getByRole('button', { name: 'Delete permanently' }));
    expect(onDelete).not.toHaveBeenCalled();
    await user.click(screen.getByRole('button', { name: 'Confirm' }));
    expect(onDelete).toHaveBeenCalledWith(ROW.id);
  });
});
