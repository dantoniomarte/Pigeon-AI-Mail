import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';

import { SecurityPanel } from './SecurityPanel';

// The panel reads the enrollment state at mount; only enroll2fa drives the
// enrollment screen under test here.
vi.mock('../api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../api')>();
  return {
    ...actual,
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
