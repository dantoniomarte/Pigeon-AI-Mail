import { describe, expect, it, vi } from 'vitest';

import i18n, { ensureLanguage, initI18n, isLanguageCode, LANGUAGES } from './i18n';

// The shared test setup initializes the shared i18next singleton, so the module's
// init block would early-return here and a pin on it would pin nothing. This file
// runs against its own uninitialized instance instead, which is what actually
// exercises `initialize()`.
vi.mock('i18next', async () => {
  const actual = await vi.importActual<typeof import('i18next')>('i18next');
  return { ...actual, default: actual.createInstance() };
});

/**
 * Gitea #21: only the English bundle is imported statically (fallback language);
 * every other language is a dynamic `import()` registered on demand. These pins
 * keep the bootstrap idempotent and the on-demand path working, since the
 * language switcher depends on it after startup.
 */
describe('i18n bootstrap (Gitea #21)', () => {
  it('initializes i18next from its own init block, once', async () => {
    // i18next only sets the flag in `init()`: undefined until the block runs.
    expect(i18n.isInitialized).not.toBe(true);

    const first = await initI18n();
    expect(first).toBe(i18n);
    expect(first.isInitialized).toBe(true);
    // Only `initialize()` sets this: a missing init block leaves it `false`.
    expect(first.options.supportedLngs).toEqual(['en', 'es', 'pt', 'fr', 'de', 'cimode']);
    // English is imported statically and is always registered.
    expect(first.hasResourceBundle('en', 'translation')).toBe(true);

    // Idempotent: a second call resolves to the same instance.
    expect(await initI18n()).toBe(i18n);
  });

  it('keeps the exported helpers', () => {
    expect(LANGUAGES.map((language) => language.code)).toEqual(['en', 'es', 'pt', 'fr', 'de']);
    expect(isLanguageCode('de')).toBe(true);
    expect(isLanguageCode('xx')).toBe(false);
  });

  it('loads a language bundle on demand and registers it once', async () => {
    // Start from the state a visitor has: only the languages already fetched.
    i18n.removeResourceBundle('de', 'translation');
    expect(i18n.hasResourceBundle('de', 'translation')).toBe(false);

    await ensureLanguage('de');
    expect(i18n.hasResourceBundle('de', 'translation')).toBe(true);
    // The dynamic chunk carries the translations, not just the key names.
    expect(i18n.getResource('de', 'translation', 'mail.loadMore_other')).toContain('{{count}}');

    // A second call is a no-op, not a second registration.
    await ensureLanguage('de');
    expect(i18n.hasResourceBundle('de', 'translation')).toBe(true);
  });
});
