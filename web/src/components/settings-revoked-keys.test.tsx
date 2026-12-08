import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';

import Settings, { } from './Settings';
import { deleteApiKey } from '../api';
import type { ApiKeyView } from '../api';

// The settings panel reads several endpoints on mount; only the key list drives
// the revoked-visibility behavior under test here.
vi.mock('../api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../api')>();
  return {
    ...actual,
    fetchApiKeys: vi.fn(() => Promise.resolve<ApiKeyView[]>(KEYS)),
    fetchWebhooks: vi.fn(() => Promise.resolve([])),
    fetchTemplates: vi.fn(() => Promise.resolve([])),
    fetchAccountSettings: vi.fn(() => Promise.resolve({ trash_retention_days: 30 })),
    fetchSent: vi.fn(() => Promise.resolve([])),
    deleteApiKey: vi.fn(() => Promise.resolve()),
  };
});

const KEYS: ApiKeyView[] = [
  {
    id: 'key_live',
    name: 'live key',
    scopes: ['read'],
    created_at: '2026-12-08 10:00:00',
    last_used_at: '2026-12-08 11:00:00',
  },
  {
    id: 'key_dead',
    name: 'old revoked key',
    scopes: ['read'],
    created_at: '2026-12-01 10:00:00',
    last_used_at: '2026-12-02 10:00:00',
    revoked: true,
  },
];

function renderSettings() {
  return render(
    <Settings
      apiKey="pk_test"
      lang="en"
      onLangChange={vi.fn()}
      theme="dark"
      onThemeChange={vi.fn()}
      motion={true}
      onMotionChange={vi.fn()}
      onSignOut={vi.fn()}
      notify={vi.fn()}
    />,
  );
}

describe('settings key list revoked visibility', () => {
  it('hides revoked keys by default and offers the toggle', async () => {
    renderSettings();
    expect(await screen.findByText('live key')).toBeTruthy();
    expect(screen.queryByText('old revoked key')).toBeNull();
    const toggle = screen.getByRole('button', { name: /revoked/i });
    expect(toggle.getAttribute('aria-pressed')).toBe('false');
  });

  it('shows revoked keys while the toggle is pressed and hides them again', async () => {
    renderSettings();
    const toggle = await screen.findByRole('button', { name: /revoked/i });
    await userEvent.click(toggle);
    expect(await screen.findByText('old revoked key')).toBeTruthy();
    expect(toggle.getAttribute('aria-pressed')).toBe('true');
    await userEvent.click(toggle);
    await waitFor(() => expect(screen.queryByText('old revoked key')).toBeNull());
  });

  it('keeps the revoke action off revoked rows and offers delete instead', async () => {
    renderSettings();
    await screen.findByText('live key');
    await userEvent.click(screen.getByRole('button', { name: /revoked/i }));
    const deadRow = screen.getByText('old revoked key').closest('li') as HTMLElement;
    expect(within(deadRow).queryByRole('button', { name: /^revoke(\?)?$/i })).toBeNull();
    expect(within(deadRow).getByRole('button', { name: /^delete$/i })).toBeTruthy();
  });

  it('offers delete on a revoked row and removes the row after confirmation', async () => {
    renderSettings();
    await userEvent.click(await screen.findByRole('button', { name: /revoked/i }));
    const deadRow = screen.getByText('old revoked key').closest('li') as HTMLElement;
    const del = within(deadRow).getByRole('button', { name: /^delete$/i });
    await userEvent.click(del);
    const confirm = await screen.findByRole('button', { name: /^delete\?$/i });
    await userEvent.click(confirm);
    await waitFor(() => expect(screen.queryByText('old revoked key')).toBeNull());
    expect(deleteApiKey).toHaveBeenCalledWith('pk_test', 'key_dead');
  });
});
