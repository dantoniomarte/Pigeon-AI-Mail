import { cleanup, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import App from './App';
import { API_KEY_STORAGE } from './api';

/**
 * Branding precedence in the webmail (org-domain isolation, Fix 2).
 *
 * The host's display name (`GET /v1/instance`) is branding-only; the tenant the
 * account belongs to is what the interface should name. `App` therefore asks
 * `GET /v1/account/org` once the session is known and shows `org_name` in the
 * branding spot, falling back to the host display name for an account that
 * belongs to no organization.
 *
 * These pins drive the real `App` against a stubbed API, so the fetch, the
 * precedence and the render are all proven together.
 */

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

/** Route every endpoint `App` touches on mount. */
function installApi(accountOrg: unknown): ReturnType<typeof vi.fn> {
  const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url === '/v1/instance') {
      return jsonResponse({ display_name: 'Host Branding' });
    }
    if (url === '/v1/auth/check') {
      return jsonResponse(undefined, 204);
    }
    if (url === '/v1/account/org') {
      return jsonResponse(accountOrg);
    }
    if (url.startsWith('/v1/messages') || url.startsWith('/v1/emails') || url.startsWith('/v1/drafts')) {
      return jsonResponse(emptyPage());
    }
    return jsonResponse({}, 404);
  });
  vi.stubGlobal('fetch', fetchMock);
  return fetchMock;
}

describe('webmail branding', () => {
  beforeEach(() => {
    localStorage.setItem(API_KEY_STORAGE, 'pk_test_key');
  });

  afterEach(() => {
    // Each test renders the whole App; unmount it so a query cannot match the
    // previous tree (three mounted workspaces would all answer `screen`).
    cleanup();
    localStorage.clear();
    vi.unstubAllGlobals();
  });

  it('shows the organization of the session instead of the host display name', async () => {
    installApi({ org_id: 2, org_name: 'Acme Corp' });
    render(<App />);

    expect(await screen.findByText('· Acme Corp')).toBeInTheDocument();
    expect(screen.queryByText('· Host Branding')).not.toBeInTheDocument();
  });

  it('falls back to the host display name for an account with no organization', async () => {
    installApi({ org_id: null, org_name: null });
    render(<App />);

    expect(await screen.findByText('· Host Branding')).toBeInTheDocument();
    expect(screen.queryByText(/^· Acme Corp$/)).not.toBeInTheDocument();
  });

  it('keeps the default wordmark when the organization lookup fails', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === '/v1/instance') return jsonResponse({ display_name: null });
      if (url === '/v1/auth/check') return jsonResponse(undefined, 204);
      if (url === '/v1/account/org') return jsonResponse({ detail: 'nope' }, 500);
      if (url.startsWith('/v1/messages') || url.startsWith('/v1/emails') || url.startsWith('/v1/drafts')) {
        return jsonResponse(emptyPage());
      }
      return jsonResponse({}, 404);
    });
    vi.stubGlobal('fetch', fetchMock);
    render(<App />);

    // Branding is cosmetic: a failed lookup must not break the workspace, and no
    // name is shown rather than a wrong one.
    await waitFor(() => expect(document.querySelector('.topbar')).not.toBeNull());
    expect(document.querySelector('.topbar')?.textContent ?? '').not.toContain('·');
  });
});
