import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import App from '../App';
import { API_KEY_STORAGE } from '../api';

/**
 * Gitea #7: the folder listing used to be one fixed 100-message page and the
 * `has_more` / `next_offset` fields were never read, so message 101 onwards was
 * unreachable from the webmail while the sidebar badge showed the real total.
 *
 * These pins drive the real App against a two-page API: the load-more control
 * must appear after page one, append page two on click, and disappear once the
 * server has no more rows.
 */

interface Row {
  id: string;
  from_addr: string;
  subject: string;
  created_at: string;
  read: boolean;
}

interface DraftRow {
  id: string;
  from: string;
  to: string[];
  cc: string[];
  bcc: string[];
  subject: string;
  html: string;
  attachments: { filename: string; content: string }[];
  tags: string[];
  updated_at: string;
}

function row(id: string, subject: string): Row {
  return {
    id,
    from_addr: 'Mara Velez <mara@estudio-norte.example>',
    subject,
    created_at: new Date().toISOString(),
    read: true,
  };
}

function draft(id: string, subject: string): DraftRow {
  return {
    id,
    from: 'mara@estudio-norte.example',
    to: ['client@example.com'],
    cc: [],
    bcc: [],
    subject,
    html: '<p>half written</p>',
    attachments: [],
    tags: [],
    updated_at: new Date().toISOString(),
  };
}

interface PageBody {
  items: unknown[];
  page: { total: number; has_more: boolean; next_offset: number | null };
}

function page(items: unknown[], total: number, nextOffset: number | null): PageBody {
  return { items, page: { total, has_more: nextOffset !== null, next_offset: nextOffset } };
}

const PAGE_ONE: Row[] = [row('msg_1', 'Message one'), row('msg_2', 'Message two')];
const PAGE_TWO: Row[] = [row('msg_3', 'Message three'), row('msg_4', 'Message four')];

function jsonResponse(body: unknown, status = 200): Response {
  return {
    ok: status >= 200 && status < 300,
    status,
    statusText: '',
    headers: new Headers(),
    json: async () => body,
  } as unknown as Response;
}

function emptyPage(): unknown {
  return { items: [], page: { total: 0, has_more: false, next_offset: null } };
}

/**
 * Wait until the mount-time listing has settled.
 *
 * The session check resolves after the first render and re-runs the listing
 * effect, so the pane loads twice on mount; the second pass withdraws the
 * previous cursor (correctly) while it is in flight. Driving the control before
 * that pass lands would race it.
 */
async function settleListing(fetchMock: ReturnType<typeof vi.fn>, prefix: string): Promise<void> {
  await waitFor(() => {
    const calls = fetchMock.mock.calls.filter((call) => String(call[0]).startsWith(prefix));
    expect(calls.length).toBeGreaterThanOrEqual(2);
  });
  await new Promise((resolve) => setTimeout(resolve, 0));
}

/** `offset` query parameter of a listing request (`0` when absent). */
function offsetOf(url: string): number {
  const match = /[?&]offset=(\d+)/.exec(url);
  return match === null ? 0 : Number(match[1]);
}

interface ApiRoutes {
  /** `/v1/messages?folder=…` — the active folder's page for this offset. */
  folder?: (offset: number, folder: string) => unknown | Promise<unknown>;
  /** `/v1/emails` — the Sent listing. */
  sent?: (offset: number) => unknown | Promise<unknown>;
  /** `/v1/drafts` — the Drafts listing. */
  drafts?: (offset: number) => unknown | Promise<unknown>;
}

/** Route the endpoints App touches on mount to the pages a test asks for. */
function installApi(routes: ApiRoutes = {}): ReturnType<typeof vi.fn> {
  const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url === '/v1/instance') {
      return jsonResponse({ display_name: null });
    }
    if (url === '/v1/auth/check') {
      return jsonResponse(undefined, 204);
    }
    if (url.startsWith('/v1/messages?folder=')) {
      const folder = /folder=([^&]+)/.exec(url)?.[1] ?? 'inbox';
      if (routes.folder !== undefined) {
        return jsonResponse(await routes.folder(offsetOf(url), folder));
      }
      // Page two is the one the load-more control asks for.
      return jsonResponse(offsetOf(url) === 0 ? page(PAGE_ONE, 4, 2) : page(PAGE_TWO, 4, null));
    }
    if (url.startsWith('/v1/emails')) {
      return jsonResponse(routes.sent !== undefined ? await routes.sent(offsetOf(url)) : emptyPage());
    }
    if (url.startsWith('/v1/drafts')) {
      return jsonResponse(routes.drafts !== undefined ? await routes.drafts(offsetOf(url)) : emptyPage());
    }
    return jsonResponse({}, 404);
  });
  vi.stubGlobal('fetch', fetchMock);
  return fetchMock;
}

describe('folder pagination (Gitea #7)', () => {
  beforeEach(() => {
    localStorage.setItem(API_KEY_STORAGE, 'pk_test_key');
  });

  afterEach(() => {
    localStorage.clear();
    vi.unstubAllGlobals();
  });

  it('loads the next page on demand instead of hiding the rest of the folder', async () => {
    const fetchMock = installApi();
    render(<App />);

    // Page one is on screen and nothing beyond it is fetched automatically.
    await waitFor(() => expect(screen.getByText('Message one')).toBeInTheDocument());
    await settleListing(fetchMock, '/v1/messages?folder=inbox');
    expect(screen.queryByText('Message three')).not.toBeInTheDocument();

    // The control advertises how many rows are still on the server (4 - 2).
    const control = screen.getByRole('button', { name: /load 2 more/i });
    expect(screen.getByText(/showing 2 of 4/i)).toBeInTheDocument();

    await userEvent.click(control);

    await waitFor(() => expect(screen.getByText('Message three')).toBeInTheDocument());
    expect(screen.getByText('Message four')).toBeInTheDocument();
    // Appended, not replaced: page one is still listed.
    expect(screen.getByText('Message one')).toBeInTheDocument();

    // Last page reached: the control is gone.
    await waitFor(() =>
      expect(screen.queryByRole('button', { name: /load \d+ more/i })).not.toBeInTheDocument(),
    );

    // The page was requested with the server's own cursor, not re-fetched from 0.
    const urls = fetchMock.mock.calls.map((call) => String(call[0]));
    expect(urls).toContain('/v1/messages?folder=inbox&limit=100&offset=2');
  });

  it('drops a page that arrives after the list was reloaded', async () => {
    // Hold page two open until the test says so, then let it resolve after a
    // refresh: the rows it carries belong to a listing that no longer exists.
    let releaseSecondPage = (): void => {};
    const gate = new Promise<void>((resolve) => {
      releaseSecondPage = resolve;
    });
    const fetchMock = installApi({
      folder: (offset) => (offset === 0 ? page(PAGE_ONE, 4, 2) : gate.then(() => page(PAGE_TWO, 4, null))),
    });
    render(<App />);

    await waitFor(() => expect(screen.getByText('Message one')).toBeInTheDocument());
    await settleListing(fetchMock, '/v1/messages?folder=inbox');
    await userEvent.click(screen.getByRole('button', { name: /load 2 more/i }));

    // A refresh replaces the listing while page two is still in flight.
    await userEvent.click(screen.getByRole('button', { name: /^refresh$/i }));
    await waitFor(() => expect(screen.getByText('Message two')).toBeInTheDocument());

    releaseSecondPage();
    // Give the stale response every chance to land and be appended.
    await new Promise((resolve) => setTimeout(resolve, 30));

    expect(screen.queryByText('Message three')).not.toBeInTheDocument();
    expect(screen.queryByText('Message four')).not.toBeInTheDocument();
  });

  it('never pages the folder it just left', async () => {
    // Switching folders keeps the previous rows on screen while the new page
    // loads. Their paging cursor belongs to the old listing, so the control must
    // be withdrawn until the new listing is ready — otherwise a click sends the
    // inbox's offset to the trash folder.
    let releaseTrash = (): void => {};
    const trashGate = new Promise<void>((resolve) => {
      releaseTrash = resolve;
    });
    const fetchMock = installApi({
      folder: async (_offset, folder) => {
        if (folder === 'trash') {
          await trashGate;
          return page([row('msg_t1', 'Trashed note')], 3, 1);
        }
        return page(PAGE_ONE, 4, 2);
      },
    });
    render(<App />);

    await waitFor(() => expect(screen.getByText('Message one')).toBeInTheDocument());
    await settleListing(fetchMock, '/v1/messages?folder=inbox');
    const staleControl = screen.getByRole('button', { name: /load 2 more/i });

    await userEvent.click(
      within(await screen.findByRole('complementary', { name: /^mail$/i })).getByRole('button', {
        name: /^trash/i,
      }),
    );

    // While the new folder loads, the old cursor is gone.
    await waitFor(() =>
      expect(screen.queryByRole('button', { name: /load \d+ more/i })).not.toBeInTheDocument(),
    );

    // A click that still lands on the removed control cannot fetch anything.
    fireEvent.click(staleControl);
    expect(
      fetchMock.mock.calls.map((call) => String(call[0])).filter((url) => url.includes('folder=trash')),
    ).toEqual(['/v1/messages?folder=trash&limit=100']);

    releaseTrash();
    await waitFor(() => expect(screen.getByText('Trashed note')).toBeInTheDocument());

    // The control that comes back uses the trash listing's own cursor.
    await userEvent.click(screen.getByRole('button', { name: /load 2 more/i }));
    await waitFor(() =>
      expect(
        fetchMock.mock.calls.map((call) => String(call[0])).filter((url) => url.includes('folder=trash')),
      ).toEqual(['/v1/messages?folder=trash&limit=100', '/v1/messages?folder=trash&limit=100&offset=1']),
    );
  });

  it('does not repeat a row that shifted between pages', async () => {
    // Newest-first paging over an offset window: an arrival between the two
    // requests pushes one row of page one onto page two.
    installApi({
      folder: (offset) =>
        offset === 0
          ? page(PAGE_ONE, 4, 2)
          : page([row('msg_2', 'Message two'), row('msg_3', 'Message three')], 4, null),
    });
    render(<App />);
    await waitFor(() => expect(screen.getByText('Message one')).toBeInTheDocument());
    await userEvent.click(await screen.findByRole('button', { name: /load 2 more/i }));
    await waitFor(() => expect(screen.getByText('Message three')).toBeInTheDocument());

    // The repeated id is skipped: three rows, one of each.
    expect(screen.getAllByText('Message two')).toHaveLength(1);
    expect(document.querySelectorAll('.mail-group__list > li')).toHaveLength(3);
  });

  it('hides the control when the server says there is no next page', async () => {
    installApi({ folder: () => page(PAGE_ONE, 4, null) });
    render(<App />);

    await waitFor(() => expect(screen.getByText('Message one')).toBeInTheDocument());
    // `total` says 4 and the list shows 2, but `has_more` is false: nothing to load.
    expect(screen.queryByRole('button', { name: /load \d+ more/i })).not.toBeInTheDocument();
    expect(screen.queryByText(/showing 2 of 4/i)).not.toBeInTheDocument();
  });

  it('renders the drafts list and its control inside one container', async () => {
    // The drafts pane is one grid column: the list and its "load more" tail must
    // stay in a single child instead of becoming siblings of the pane.
    const fetchMock = installApi({
      drafts: (offset) =>
        offset === 0
          ? page([draft('drf_1', 'Quarterly report'), draft('drf_2', 'Half written')], 4, 2)
          : page([draft('drf_3', 'Third draft')], 4, null),
    });
    const { container } = render(<App />);

    const sidebar = within(await screen.findByRole('complementary', { name: /^mail$/i }));
    // The badge is the server's total (4), not the size of the loaded page (2).
    expect(sidebar.getByRole('button', { name: /^drafts/i })).toHaveTextContent('4');
    await userEvent.click(sidebar.getByRole('button', { name: /^drafts/i }));
    await waitFor(() => expect(screen.getByText('Quarterly report')).toBeInTheDocument());
    await settleListing(fetchMock, '/v1/drafts');

    const scroll = container.querySelector('.mail-list__scroll');
    expect(scroll).not.toBeNull();
    expect(scroll?.children).toHaveLength(1);
    const wrap = scroll?.firstElementChild as HTMLElement;
    expect(wrap.className).toContain('draft-list-wrap');
    expect(wrap.querySelector('.draft-list')).not.toBeNull();
    expect(wrap.querySelector('.mail-list__more')).not.toBeNull();

    // The wrapped control still pages the drafts listing.
    await userEvent.click(screen.getByRole('button', { name: /load 2 more/i }));
    await waitFor(() => expect(screen.getByText('Third draft')).toBeInTheDocument());
    const draftUrls = fetchMock.mock.calls.map((call) => String(call[0])).filter((url) => url.startsWith('/v1/drafts'));
    expect(draftUrls).toContain('/v1/drafts?limit=100&offset=2');
  });
});

/**
 * T3 (approved 04 direction): ONE global search.
 *
 * Production had a search box inside the mail list header — a per-folder search
 * that vanished when the pane did. The approved direction keeps a single
 * search surface for the whole workspace, centred in the top bar, with ⌘K /
 * Ctrl+K focusing it from anywhere. Both are declared-new (S5): the list-local
 * box is gone, and the shortcut did not exist before.
 */
describe('global top-bar search (T3)', () => {
  beforeEach(() => {
    localStorage.setItem(API_KEY_STORAGE, 'pk_test_key');
  });

  afterEach(() => {
    localStorage.clear();
    vi.unstubAllGlobals();
  });

  it('keeps exactly one search input, in the top bar, and filters the list with it', async () => {
    installApi();
    const user = userEvent.setup();
    render(<App />);
    await waitFor(() => expect(screen.getByText('Message one')).toBeInTheDocument());

    // One search surface for the whole document, and it lives in the top bar.
    const inputs = [...document.querySelectorAll<HTMLInputElement>('input[type="search"]')];
    expect(inputs).toHaveLength(1);
    const input = inputs[0];
    expect(input.closest('.topbar-search')).not.toBeNull();
    // The list-local box is gone, not merely hidden.
    expect(document.querySelector('.mail-list__search')).toBeNull();
    expect(input.getAttribute('placeholder')).toBe('Search sender or subject');

    await user.type(input, 'two');
    await waitFor(() => expect(screen.queryByText('Message one')).not.toBeInTheDocument());
    expect(screen.getByText('Message two')).toBeInTheDocument();

    // Clear empties the field and restores the whole listing.
    await user.click(within(input.closest('.global-search') as HTMLElement).getByRole('button', { name: 'Close' }));
    expect(input.value).toBe('');
    await waitFor(() => expect(screen.getByText('Message one')).toBeInTheDocument());
    expect(screen.getByText('Message two')).toBeInTheDocument();
  });

  it('focuses the global search with ⌘K and Ctrl+K, but never while typing', async () => {
    installApi();
    render(<App />);
    await waitFor(() => expect(document.querySelector('.topbar-search input')).not.toBeNull());
    const input = document.querySelector('.topbar-search input') as HTMLInputElement;

    // ⌘K from the document body.
    input.blur();
    fireEvent.keyDown(window, { key: 'k', metaKey: true });
    expect(document.activeElement).toBe(input);

    // Ctrl+K on a non-Apple keyboard does the same.
    input.blur();
    fireEvent.keyDown(window, { key: 'K', ctrlKey: true });
    expect(document.activeElement).toBe(input);

    // A keydown typed into another field is never hijacked: focusing the
    // search would steal the caret out of what the user is writing.
    const other = document.createElement('input');
    document.body.appendChild(other);
    other.focus();
    fireEvent.keyDown(other, { key: 'k', metaKey: true });
    expect(document.activeElement).toBe(other);
    other.remove();

    // An open modal owns the keyboard: ⌘K must not steal focus out of it
    // (Compose declares aria-modal="true"). The keydown fires on a button —
    // not a typing field — so the modal guard itself is what stops the steal.
    input.blur();
    const modal = document.createElement('div');
    modal.setAttribute('role', 'dialog');
    modal.setAttribute('aria-modal', 'true');
    const modalButton = document.createElement('button');
    modalButton.textContent = 'Modal action';
    modal.append(modalButton);
    document.body.append(modal);
    modalButton.focus();
    fireEvent.keyDown(modalButton, { key: 'k', metaKey: true });
    expect(document.activeElement).toBe(modalButton);
    expect(document.activeElement).not.toBe(input);
    modal.remove();
  });
});
