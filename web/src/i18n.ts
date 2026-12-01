import i18n from 'i18next';
import { initReactI18next } from 'react-i18next';

import en from './i18n/en.json';

export type LanguageCode = 'en' | 'es' | 'pt' | 'fr' | 'de';

export interface LanguageOption {
  code: LanguageCode;
  label: string;
}

export const LANGUAGES: readonly LanguageOption[] = [
  { code: 'en', label: 'English' },
  { code: 'es', label: 'Español' },
  { code: 'pt', label: 'Português' },
  { code: 'fr', label: 'Français' },
  { code: 'de', label: 'Deutsch' },
];

export const LANGUAGE_STORAGE_KEY = 'pigeon_lang';

const SUPPORTED: readonly string[] = LANGUAGES.map((language) => language.code);

export function isLanguageCode(value: string): value is LanguageCode {
  return SUPPORTED.includes(value);
}

export function detectLanguage(): LanguageCode {
  try {
    const stored = localStorage.getItem(LANGUAGE_STORAGE_KEY);
    if (stored !== null && isLanguageCode(stored)) {
      return stored;
    }
    const navigatorLanguages = navigator.languages.length > 0 ? navigator.languages : [navigator.language];
    for (const tag of navigatorLanguages) {
      const base = tag.toLowerCase().split('-')[0] ?? '';
      if (isLanguageCode(base)) {
        return base;
      }
    }
  } catch {
    // Storage or navigator access can throw in private modes; fall back to English.
  }
  return 'en';
}

/**
 * Loaders for the non-English bundles (Gitea #21).
 *
 * Only English is imported statically: it is the fallback language and the one
 * every visitor needs at least as a safety net. The other four are ~24 KB each,
 * so shipping all five in the entry chunk made every visitor download every
 * language; a dynamic `import()` gives each one its own chunk, fetched only when
 * it is actually the active language.
 */
const LOCALE_LOADERS: Record<Exclude<LanguageCode, 'en'>, () => Promise<{ default: Record<string, unknown> }>> = {
  es: () => import('./i18n/es.json'),
  pt: () => import('./i18n/pt.json'),
  fr: () => import('./i18n/fr.json'),
  de: () => import('./i18n/de.json'),
};

const loaded = new Map<LanguageCode, Record<string, unknown>>();

async function loadBundle(language: Exclude<LanguageCode, 'en'>): Promise<Record<string, unknown>> {
  const cached = loaded.get(language);
  if (cached !== undefined) {
    return cached;
  }
  const bundle = (await LOCALE_LOADERS[language]()).default;
  loaded.set(language, bundle);
  return bundle;
}

/**
 * Make sure one language's bundle is registered on the live instance.
 *
 * Used by the language switcher: a language chosen after startup was never part
 * of the initial resources, so its chunk is loaded and added before the change
 * is applied. Idempotent — an already-registered bundle is left alone.
 */
export async function ensureLanguage(language: LanguageCode): Promise<void> {
  if (language === 'en' || i18n.hasResourceBundle(language, 'translation')) {
    return;
  }
  i18n.addResourceBundle(language, 'translation', await loadBundle(language), true, true);
}

let initializing: Promise<typeof i18n> | null = null;

/**
 * Initialize i18next with the detected language.
 *
 * `main.tsx` awaits this before the first render so the app never paints English
 * and then swaps. It is idempotent: a second call (HMR, tests) resolves to the
 * same instance, and an already-initialized instance is never re-initialized.
 */
export function initI18n(): Promise<typeof i18n> {
  initializing ??= initialize();
  return initializing;
}

async function initialize(): Promise<typeof i18n> {
  if (i18n.isInitialized) {
    return i18n;
  }
  const language = detectLanguage();
  const resources: Record<string, { translation: Record<string, unknown> }> = {
    en: { translation: en },
  };
  if (language !== 'en') {
    try {
      resources[language] = { translation: await loadBundle(language) };
    } catch {
      // A failed chunk load (offline, stale deploy) must not block the app: it
      // starts in the English fallback instead of never starting.
    }
  }
  await i18n.use(initReactI18next).init({
    resources,
    lng: language,
    fallbackLng: 'en',
    supportedLngs: SUPPORTED,
    interpolation: { escapeValue: false },
    returnNull: false,
  });
  return i18n;
}

export default i18n;
