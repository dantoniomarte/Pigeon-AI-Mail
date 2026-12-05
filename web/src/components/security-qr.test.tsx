import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it, vi } from 'vitest';

import { SecurityPanel } from './SecurityPanel';

// The panel reads the enrollment state at mount; only enroll2fa and activate2fa
// drive the enrollment screen under test here.
vi.mock('../api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../api')>();
  return {
    ...actual,
    activate2fa: vi.fn(),
    enroll2fa: vi.fn(() =>
      Promise.resolve({
        secret_base32: 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP',
        otpauth_uri:
          'otpauth://totp/Pigeon:user@example.com?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Pigeon',
      }),
    ),
  };
});

/** Capture what reaches the clipboard through user-event's own stub (setup()
 *  installs it, so a pre-defined spy would be replaced before the click). */
function captureClipboardWrites(): { written: string[] } {
  const written: string[] = [];
  const clip = navigator.clipboard as { writeText: (text: string) => Promise<void> };
  const real = clip.writeText.bind(clip);
  clip.writeText = (text: string) => {
    written.push(text);
    return real(text);
  };
  return { written };
}

describe('security panel enrollment', () => {
  it('renders a scannable QR and copies the secret when its button is clicked', async () => {
    const user = userEvent.setup();
    const clipboard = captureClipboardWrites();
    render(<SecurityPanel notify={vi.fn()} />);

    await user.click(screen.getByRole('button', { name: 'Enroll 2FA' }));

    expect(await screen.findByRole('img', { name: '2FA QR code' })).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Copy secret' }));
    expect(clipboard.written).toEqual(['JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP']);

    // Each button flashes on its own: the URI one did not change.
    expect(screen.getByRole('button', { name: 'Copied' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Copy otpauth URI' })).toBeInTheDocument();
  });

  it('keeps the manual secret text visible during enrollment', async () => {
    const user = userEvent.setup();
    render(<SecurityPanel notify={vi.fn()} />);

    await user.click(screen.getByRole('button', { name: 'Enroll 2FA' }));

    expect(await screen.findByText('JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP')).toBeInTheDocument();
  });
});

/**
 * Audit S5: the panel's error line carried `settings__error`, a class with no
 * rule anywhere — the failure rendered as unstyled body text next to the styled
 * `.field__error` lines of every other settings panel.
 */
describe('security panel error styling', () => {
  it('renders the failure with the settings error hook that has a rule', async () => {
    const api = await import('../api');
    vi.mocked(api.activate2fa).mockRejectedValueOnce(new Error('bad code'));
    const user = userEvent.setup();
    render(<SecurityPanel notify={vi.fn()} />);

    await user.click(screen.getByRole('button', { name: 'Enroll 2FA' }));
    await screen.findByRole('img', { name: '2FA QR code' });
    await user.type(screen.getByLabelText('6-digit code'), '000000');
    await user.click(screen.getByRole('button', { name: 'Activate' }));

    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('Wrong or expired code');
    // The class must be one the stylesheet actually styles.
    expect(alert.className).toBe('field__error');

    const css = readFileSync(join(__dirname, '..', 'styles', 'components.css'), 'utf8');
    const rule = css.slice(css.indexOf('.field__error {'));
    expect(rule.slice(0, rule.indexOf('}'))).toContain('color: var(--bad)');
  });
});
