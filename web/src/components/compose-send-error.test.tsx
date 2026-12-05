import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeAll, describe, expect, it, vi } from 'vitest';

import { ApiError } from '../api';
import Compose, { type ComposeProps } from './Compose';

const SERVER_DETAIL =
  'opendesign@example.org is neither admin@example.org nor an alias assigned to this account';

// The compose box reads several endpoints on mount; they are irrelevant to the
// send-error path. Only `sendEmail` is replaced, rejecting exactly the way the
// server does when the From address is not the account's own nor an assigned
// alias (403 from-not-allowed), and the generic way (network failure).
vi.mock('../api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../api')>();
  return {
    ...actual,
    fetchAliases: vi.fn(() => Promise.resolve([])),
    fetchApiKeys: vi.fn(() => Promise.resolve([])),
    fetchTemplates: vi.fn(() => Promise.resolve([])),
    sendEmail: vi.fn(),
  };
});

const { sendEmail } = await import('../api');

beforeAll(() => {
  // jsdom does not implement `innerText`; Compose reads it to build the
  // plain-text body from the contentEditable editor.
  Object.defineProperty(HTMLElement.prototype, 'innerText', {
    configurable: true,
    get(this: HTMLElement) {
      return this.textContent ?? '';
    },
  });
});

function composeProps(): ComposeProps {
  return {
    apiKey: 'test-key',
    seed: { from: '', to: '', subject: '', body: '' },
    onClose: vi.fn(),
    onSent: vi.fn(),
    onDraftSaved: vi.fn(),
    notify: vi.fn(),
  };
}

async function fillAndSend(user: ReturnType<typeof userEvent.setup>): Promise<void> {
  await user.type(screen.getByLabelText('From'), 'opendesign@example.org');
  await user.type(screen.getByLabelText('To'), 'support@pigeonmail.dev');
  await user.click(screen.getByRole('button', { name: 'Send' }));
}

describe('compose send error detail', () => {
  it('shows the server problem detail when the send is rejected', async () => {
    vi.mocked(sendEmail).mockRejectedValueOnce(
      new ApiError(SERVER_DETAIL, 403, 'from-not-allowed'),
    );
    const user = userEvent.setup();
    render(<Compose {...composeProps()} />);

    await fillAndSend(user);

    expect(await screen.findByText(`The send failed: ${SERVER_DETAIL}`)).toBeInTheDocument();
  });

  it('falls back to the generic message when the server gave no detail', async () => {
    vi.mocked(sendEmail).mockRejectedValueOnce(new ApiError('network', 0, 'network'));
    const user = userEvent.setup();
    render(<Compose {...composeProps()} />);

    await fillAndSend(user);

    expect(
      await screen.findByText('The send failed. Check the recipients and try again.'),
    ).toBeInTheDocument();
    expect(screen.queryByText(/opendesign@example.org/)).not.toBeInTheDocument();
  });
});
