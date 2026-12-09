import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import App from '../App';
import { API_KEY_STORAGE } from '../api';

/**
 * Gitea #118: "Forward" built the compose seed by concatenating the raw
 * `body_text`, and `Compose` assigns that seed with `innerHTML` after a
 * sanitizer that keeps `style`, `<style>`, `img`, `a` and `form`. A
 * `text/plain` mail written by a stranger therefore became live markup in the
 * trusted webmail origin — outside the sandboxed reader frame and outside the
 * "Load images" gate.
 *
 * The forward seed is plain text, so the payload must arrive as literal
 * characters (escaped by `textToHtml`) and never as an element. The assertion
 * is made on the compose editor after the real sink ran, not on an internal
 * string.
 */

const PAYLOAD_BODY = '<img src=x onerror=alert(1)>';
const PAYLOAD_FROM = '<img src=z onerror=alert(3)> <sender@example.com>';
const PAYLOAD_SUBJECT = '<b>Q3</b> numbers';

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

/** Route every endpoint `App` (and the compose box) touches. */
function installApi(): ReturnType<typeof vi.fn> {
  const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    if (url === '/v1/instance') {
      return jsonResponse({ display_name: null });
    }
    if (url === '/v1/auth/check') {
      return jsonResponse(undefined, 204);
    }
    if (url === '/v1/account/org') {
      return jsonResponse({ org_id: null, org_name: null });
    }
    if (url.startsWith('/v1/messages?folder=')) {
      return jsonResponse({
        items: [
          {
            id: 'msg_1',
            from_addr: PAYLOAD_FROM,
            subject: PAYLOAD_SUBJECT,
            created_at: '2026-02-03T10:00:00Z',
            read: true,
          },
        ],
        page: { total: 1, has_more: false, next_offset: null },
      });
    }
    if (url.startsWith('/v1/messages/msg_1')) {
      if (init?.method === undefined || init.method === 'GET') {
        return jsonResponse({
          id: 'msg_1',
          from_addr: PAYLOAD_FROM,
          to: ['victim@example.com'],
          subject: PAYLOAD_SUBJECT,
          created_at: '2026-02-03T10:00:00Z',
          read: true,
          body_text: PAYLOAD_BODY,
        });
      }
      return jsonResponse(undefined, 204);
    }
    if (url.startsWith('/v1/emails') || url.startsWith('/v1/drafts')) {
      return jsonResponse(emptyPage());
    }
    if (url.startsWith('/v1/aliases') || url.startsWith('/v1/templates')) {
      return jsonResponse([]);
    }
    return jsonResponse({});
  });
  vi.stubGlobal('fetch', fetchMock);
  return fetchMock;
}

describe('forward compose seed (Gitea #118)', () => {
  beforeEach(() => {
    localStorage.setItem(API_KEY_STORAGE, 'pk_test_key');
  });

  afterEach(() => {
    localStorage.clear();
    vi.unstubAllGlobals();
  });

  it('seeds the forward body as literal text, never as live markup', async () => {
    installApi();
    const user = userEvent.setup();
    render(<App />);

    // Open the message, then forward it: the seed travels through
    // `handleReply` exactly as a user drives it.
    await user.click(await screen.findByText(PAYLOAD_SUBJECT));
    const forward = await screen.findByRole('button', { name: 'Forward' });
    // The reader bar renders before the detail lands; Forward is disabled
    // until it does, and a disabled click opens nothing.
    await waitFor(() => expect(forward).toBeEnabled());
    await user.click(forward);

    const editor = await waitFor(() => {
      const node = document.querySelector('.compose__editor');
      expect(node).not.toBeNull();
      return node as HTMLElement;
    });

    // Nothing from the sender's body became an element in the app origin:
    // an `<img src=x onerror=…>` would otherwise fetch on insert (read
    // receipt without consent) and carry a handler attribute.
    expect(editor.querySelector('img')).toBeNull();
    expect(editor.querySelector('*[onerror]')).toBeNull();

    // The body is still forwarded — as the characters the sender wrote.
    expect(editor.textContent ?? '').toContain(PAYLOAD_BODY);
    // The header block (forward banner, From and subject lines) goes through
    // the same escaping, so markup in the envelope fields cannot render either.
    expect(editor.textContent ?? '').toContain(PAYLOAD_FROM);
    expect(editor.textContent ?? '').toContain(PAYLOAD_SUBJECT);
    // ...and no stray element from those fields either.
    expect(editor.querySelector('b')).toBeNull();
  });
});
