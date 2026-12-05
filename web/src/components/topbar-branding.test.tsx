import { render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';

import TopBar from './TopBar';

/**
 * The branding spot itself: `TopBar` renders the resolved name next to the
 * "PigeonMail" wordmark. `App` resolves that name (organization first, host
 * display name second — see `branding.test.ts`), so this test pins that whatever
 * reaches it is actually shown, and that no name leaves the header clean.
 */
function renderTopBar(brandingName: string | null) {
  return render(
    <TopBar
      brandingName={brandingName}
      lang="en"
      onLangChange={vi.fn()}
      theme="light"
      onToggleTheme={vi.fn()}
      motion={false}
      onToggleMotion={vi.fn()}
      onOpenSidebar={vi.fn()}
      sidebarOpen={false}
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

  // Compose lives only in the sidebar head (top-left). A second trigger in
  // the top bar is duplication; this pins its absence structurally so the
  // rule survives copy, icon, or i18n changes.
  it('does not render a compose trigger', () => {
    const { container } = renderTopBar(null);
    expect(container.querySelector('.topbar__compose')).toBeNull();
    expect(container.querySelector('.compose-btn')).toBeNull();
  });

  // Sign-out lives only in the sidebar footer account block. The top-bar
  // icon was a second, competing sign-out; pin its absence structurally.
  it('does not render a sign-out trigger', () => {
    const { container } = renderTopBar(null);
    expect(container.querySelector('.topbar__signout')).toBeNull();
  });
});
