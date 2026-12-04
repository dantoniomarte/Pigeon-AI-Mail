import { describe, expect, it } from 'vitest';

import { brandingName } from './branding';

/**
 * Branding precedence (org-domain isolation, Fix 2).
 *
 * The webmail hostname is branding-only: the tenant an account belongs to is what
 * the interface should name, and the host's display name is the fallback for an
 * account that belongs to no organization (a personal workspace).
 */
describe('branding name precedence', () => {
  it('prefers the organization name over the host display name', () => {
    expect(brandingName('Acme Corp', 'mail.example.com')).toBe('Acme Corp');
  });

  it('falls back to the host display name when the account has no organization', () => {
    expect(brandingName(null, 'Example Mail')).toBe('Example Mail');
    expect(brandingName(undefined, 'Example Mail')).toBe('Example Mail');
  });

  it('falls back when the organization name is blank', () => {
    expect(brandingName('   ', 'Example Mail')).toBe('Example Mail');
    expect(brandingName('', null)).toBeNull();
  });

  it('reports no name when neither is configured', () => {
    expect(brandingName(null, null)).toBeNull();
    expect(brandingName(undefined, undefined)).toBeNull();
  });

  it('trims the name it displays', () => {
    expect(brandingName('  Acme Corp  ', null)).toBe('Acme Corp');
    expect(brandingName(null, '  Example Mail  ')).toBe('Example Mail');
  });
});
