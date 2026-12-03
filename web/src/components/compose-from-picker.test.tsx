import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';

import Compose, { type ComposeProps } from './Compose';
import type { AliasView } from '../api';

// The compose box reads several endpoints on mount; only the alias list drives
// the From picker under test here.
vi.mock('../api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../api')>();
  return {
    ...actual,
    fetchAliases: vi.fn(() => Promise.resolve<AliasView[]>(ALIASES)),
    fetchApiKeys: vi.fn(() => Promise.resolve([])),
    fetchTemplates: vi.fn(() => Promise.resolve([])),
  };
});

const ALIASES: AliasView[] = [
  {
    id: 9,
    address: 'alias-one@example.org',
    domain: 'example.org',
    assignments: [],
    created_at: '2026-12-01 10:00:00',
  },
  {
    id: 5,
    address: 'opendesign@example.org',
    domain: 'example.org',
    assignments: [],
    created_at: '2026-12-02 09:00:00',
  },
];

function composeProps(seedFrom = 'admin@example.org'): ComposeProps {
  return {
    apiKey: 'test-key',
    seed: { from: seedFrom, to: '', subject: '', body: '' },
    onClose: vi.fn(),
    onSent: vi.fn(),
    onDraftSaved: vi.fn(),
    notify: vi.fn(),
  };
}

describe('compose From picker', () => {
  it('offers the account address and assigned aliases, and picking one fills From', async () => {
    const user = userEvent.setup();
    render(<Compose {...composeProps()} />);

    const picker = await screen.findByRole('combobox', { name: 'Choose sender' });
    const values = [...(picker as HTMLSelectElement).options].map((option) => option.value);
    expect(values).toEqual(['admin@example.org', 'alias-one@example.org', 'opendesign@example.org']);

    await user.selectOptions(picker, 'opendesign@example.org');
    expect(screen.getByLabelText('From')).toHaveValue('opendesign@example.org');
  });

  it('keeps the picker usable with only the seeded address when the alias list fails', async () => {
    vi.mocked(await import('../api')).fetchAliases = vi.fn(() => Promise.reject(new Error('down')));
    render(<Compose {...composeProps()} />);

    const picker = await screen.findByRole('combobox', { name: 'Choose sender' });
    expect([...(picker as HTMLSelectElement).options].map((option) => option.value)).toEqual([
      'admin@example.org',
    ]);
    expect(screen.getByLabelText('From')).toHaveValue('admin@example.org');
  });
});
