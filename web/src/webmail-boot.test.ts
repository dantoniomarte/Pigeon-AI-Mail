// @vitest-environment node
// (Importing `vite.config.ts` pulls in esbuild; jsdom's globals break it.)
import { existsSync, readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';

import viteConfig from '../vite.config';

/**
 * The webmail is served under `script-src 'self'` with no `'unsafe-inline'`
 * (Gitea #133). That makes every inline `<script>` in the entry point a dead
 * bootstrap — the browser blocks it and the page never sets the stored theme or
 * motion before first paint, with no build or type error to notice. These
 * assertions keep the two sides of that contract together: the entry point only
 * loads files, the files exist where Vite serves them, and the built bundle adds
 * no inline script of its own.
 */

const webRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const publicDir = typeof viteConfig.publicDir === 'string' ? viteConfig.publicDir : 'public';
const BOOTSTRAPS = ['boot-theme.js', 'boot-motion.js'] as const;
/** The localStorage key each bootstrap applies before the first paint. */
const STORAGE_KEY: Record<(typeof BOOTSTRAPS)[number], string> = {
  'boot-theme.js': 'pigeon_theme',
  'boot-motion.js': 'pigeon_motion',
};

/** The open `<script ...>` tags of a document, attributes only. */
function scriptTags(document: string): string[] {
  return Array.from(document.matchAll(/<script\b([^>]*)>/gi), (match) => match[1] ?? '');
}

/** One attribute value of an open tag, or `null` when it is absent. */
function attribute(tag: string, name: string): string | null {
  const match = new RegExp(`(?:^|\\s)${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)')`, 'i').exec(tag);
  return match === null ? null : (match[1] ?? match[2] ?? null);
}

describe('webmail entry point', () => {
  const html = readFileSync(resolve(webRoot, 'index.html'), 'utf8');

  it("loads every script from a file, so script-src 'self' covers all of them", () => {
    const tags = scriptTags(html);
    expect(tags.length).toBeGreaterThan(0);
    for (const tag of tags) {
      const src = attribute(tag, 'src') ?? '';
      expect(src, `inline <script${tag}> is blocked by script-src 'self' (Gitea #133)`).not.toBe('');
      // A `data:`/`javascript:` source is not 'self' either: it would be
      // blocked exactly like the inline block it replaced.
      expect(src).not.toMatch(/^\s*(?:javascript|data):/i);
    }
  });

  it('runs the theme bootstrap in <head> and the motion one before the app mounts', () => {
    const theme = html.indexOf(BOOTSTRAPS[0]);
    const motion = html.indexOf(BOOTSTRAPS[1]);
    const entry = html.indexOf('/src/main.tsx');
    const body = html.indexOf('<body');
    const root = html.indexOf('id="root"');
    expect(theme, BOOTSTRAPS[0]).toBeGreaterThan(-1);
    expect(motion, BOOTSTRAPS[1]).toBeGreaterThan(-1);
    // The theme script has to run before the app bundle paints anything...
    expect(theme).toBeLessThan(entry);
    // ...and the motion script needs `document.body`, which only exists after
    // <body> opens, yet it must still beat the React container into the DOM.
    expect(motion).toBeGreaterThan(body);
    expect(motion).toBeLessThan(root);
  });

  it('ships the bootstraps from the directory Vite copies verbatim', () => {
    for (const file of BOOTSTRAPS) {
      const path = resolve(webRoot, publicDir, file);
      expect(existsSync(path), `${path} must be served with the bundle`).toBe(true);
      const source = readFileSync(path, 'utf8');
      // The bootstrap has to read the preference it restores, and it must
      // survive storage being unavailable: a throw before the attribute is set
      // is worse than no bootstrap, since the page keeps the default.
      expect(source).toContain(STORAGE_KEY[file]);
      expect(source).toMatch(/catch\s*\(/);
    }
  });

  it('pins the Vite modulepreload polyfill off, so no build step can inline it', () => {
    // Vite has injected this polyfill as an inline `<script>` in index.html
    // (it is version- and chunking-dependent); the CSP blocks that, so the pin
    // keeps a future Vite release from silently shipping a dead polyfill.
    const modulePreload = viteConfig.build?.modulePreload;
    const polyfill = typeof modulePreload === 'object' ? modulePreload.polyfill : undefined;
    expect(polyfill).toBe(false);
  });
});

const builtIndex = resolve(webRoot, 'dist', 'index.html');
const built = existsSync(builtIndex);
// Gitea #160: a missing bundle may only skip locally. CI is the state a
// release is packaged from, so it must fail there instead of quietly running
// a suite that never inspected the artifact.
const isCI = (process.env.CI ?? '') !== '' && process.env.CI !== 'false';

// The workflow below builds the bundle before this suite runs; the CI guard
// keeps a reordered workflow from degrading back into a silent skip.
describe.runIf(built || isCI)('built webmail bundle', () => {
  it('is on disk before the bundle assertions run', () => {
    expect(
      built,
      'dist/index.html is missing: run `npm run build` before `npx vitest run` (CI must build first)',
    ).toBe(true);
  });

  const document = built ? readFileSync(builtIndex, 'utf8') : '';

  it('ships no inline script', () => {
    for (const tag of scriptTags(document)) {
      expect(attribute(tag, 'src') ?? '', `inline <script${tag}> in dist/index.html`).not.toBe('');
    }
  });

  it('references the external bootstraps and copies them into dist', () => {
    for (const file of BOOTSTRAPS) {
      expect(document, `${file} must be referenced by the built page`).toContain(file);
      expect(existsSync(resolve(webRoot, 'dist', file)), `${file} must be copied to dist/`).toBe(true);
    }
  });

  it('keeps the app entry as an external hashed module', () => {
    const moduleTag = scriptTags(document).find((tag) => attribute(tag, 'type') === 'module') ?? '';
    expect(attribute(moduleTag, 'src') ?? '').toMatch(/^\.\/assets\/index-[\w-]+\.js$/);
  });
});

/**
 * Gitea #160: the bundle suite above is only meaningful when CI builds first.
 * Pin the workflow order too — moving the build after the tests would restore
 * the silent skip this issue fixes, even though every local test stays green.
 */
describe('CI builds the webmail before running its tests', () => {
  const workflow = readFileSync(
    resolve(webRoot, '..', '.github', 'workflows', 'ci.yml'),
    'utf8',
  );

  it('runs `npm run build` before `npx vitest run` in the webmail job', () => {
    const jobStart = workflow.indexOf('\n  webmail:\n');
    expect(jobStart, 'the CI workflow must keep a `webmail` job').toBeGreaterThan(-1);
    const rest = workflow.slice(jobStart + 1);
    const nextJob = rest.search(/\n  [A-Za-z][\w-]*:\n/);
    const job = nextJob === -1 ? rest : rest.slice(0, nextJob);
    const build = job.indexOf('npm run build');
    const tests = job.indexOf('vitest run');
    expect(build, 'the webmail job must build the bundle').toBeGreaterThan(-1);
    expect(tests, 'the webmail job must run the vitest suite').toBeGreaterThan(-1);
    expect(build, 'the bundle must exist before vitest runs').toBeLessThan(tests);
  });
});
