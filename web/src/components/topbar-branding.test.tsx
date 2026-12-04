import { render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';

import TopBar from './TopBar';

/**
 * The branding spot itself: `TopBar` renders the resolved name next to the
 * "PigeonMail" wordmark. `App` resolves that name (organization first, host
 * display name second — see `branding.test.ts`), so this test pins that whatever
 * reaches it is actually shown, and that no name leaves the header clean.
 */
function renderTopBar(instanceName: string | null): void {
  render(
    <TopBar
      instanceName={instanceName}
      lang="en"
      onLangChange={vi.fn()}
      theme="light"
      onToggleTheme={vi.fn()}
      motion={false}
      onToggleMotion={vi.fn()}
      onOpenSidebar={vi.fn()}
      sidebarOpen={false}
      onCompose={vi.fn()}
      onSignOut={vi.fn()}
    />,
  );
}

describe('top bar branding', () => {
  it('shows the organization name in the branding spot', () => {
    renderTopBar('Acme Corp');
    expect(screen.getByText('· Acme Corp')).toBeInTheDocument();
  });

  it('shows nothing extra when no name is configured', () => {
    renderTopBar(null);
    expect(screen.queryByText(/^·/)).not.toBeInTheDocument();
  });
});
