#!/usr/bin/env node
/**
 * T4 (S3) render matrix: screenshot every email shape the reader can receive.
 *
 * The reader renders an untrusted message inside a sandboxed `<iframe>` whose
 * document is produced by `buildEmailFrame` (src/api.ts). That document is the
 * only place where sender markup, the frame CSP, the sanitizer and the dark
 * adapter meet, so it is also the only place where a visual regression can be
 * judged. This script:
 *
 *   1. bundles `buildEmailFrame` + `linkifyText` from src/api.ts with esbuild
 *      (no new dependency: esbuild already ships with vite),
 *   2. renders each fixture in src/test-fixtures/email-corpus/ through the real
 *      frame builder, in the light and the dark scheme,
 *   3. screenshots each frame document with headless Chromium at 900x1200,
 *   4. prints a verdict table and writes render-matrix/report.json.
 *
 * Plain-text fixtures (`.txt`) are converted the way the reader shows a
 * text-only message: blank lines split paragraphs, single newlines become
 * line breaks, and URLs become real anchors.
 *
 * Browser resolution, in order: $PIGEON_CHROME, a Chromium in PATH, the
 * Playwright browser cache, the `playwright screenshot` CLI. When none exists
 * the script writes an honest `browserAvailable: false` report and exits 0 —
 * the DOM-level contract is still pinned by src/api.textrender.test.ts.
 *
 * Visual verdicts are authored by a human/agent after looking at the PNGs and
 * kept in render-matrix/visual-verdicts.json; this script merges them into
 * report.json so the report carries both the measurement and the judgement.
 */
import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { basename, dirname, extname, join, relative } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const WEB_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const CORPUS_DIR = join(WEB_ROOT, 'src', 'test-fixtures', 'email-corpus');
const OUT_DIR = join(WEB_ROOT, 'render-matrix');
const ESBUILD = join(WEB_ROOT, 'node_modules', '.bin', 'esbuild');
const VIEWPORT = { width: 900, height: 1200 };
/** The app's dark canvas, so a transparent frame does not screenshot as white. */
const DARK_BACKDROP = '0e1218';

const log = (line) => process.stdout.write(`${line}\n`);

/** Absolute path of an executable in PATH, or null. */
function which(name) {
  const result = spawnSync('which', [name], { encoding: 'utf8' });
  return result.status === 0 ? result.stdout.trim() : null;
}

/** First usable Chromium: env override, PATH, Playwright cache, CLI. */
function resolveBrowser() {
  const fromPath = [process.env.PIGEON_CHROME, 'chromium', 'chromium-browser', 'google-chrome', 'google-chrome-stable', 'brave-browser']
    .filter((candidate) => typeof candidate === 'string' && candidate.length > 0);
  for (const candidate of fromPath) {
    const found = candidate.includes('/') && existsSync(candidate) ? candidate : which(candidate);
    if (found !== null) return { kind: 'chrome', command: found, label: candidate };
  }
  const cache = join(homedir(), '.cache', 'ms-playwright');
  if (existsSync(cache)) {
    // The headless shell is the binary built for `--screenshot`; the full
    // browser is the fallback (it can hang on a desktop-less machine).
    const relativeBins = [
      'chrome-headless-shell-linux64/chrome-headless-shell',
      'chrome-linux64/chrome',
      'chrome-linux/chrome',
    ];
    for (const entry of readdirSync(cache).sort().reverse()) {
      for (const bin of relativeBins) {
        const candidate = join(cache, entry, bin);
        if (existsSync(candidate)) {
          return {
            kind: 'chrome',
            command: candidate,
            label: `playwright cache ${entry}/${bin}`,
            headlessShell: bin.includes('headless-shell'),
          };
        }
      }
    }
  }
  const cli = spawnSync('npx', ['--no-install', 'playwright', '--version'], { encoding: 'utf8', timeout: 60_000 });
  if (cli.status === 0) {
    return { kind: 'playwright-cli', command: 'npx', label: (cli.stdout ?? '').trim() || 'playwright cli' };
  }
  return null;
}

/** Bundle the frame builder once, so the matrix uses the shipped code. */
function loadFrameBuilder(workDir) {
  const entry = join(workDir, 'entry.mjs');
  const bundle = join(workDir, 'frame.mjs');
  writeFileSync(
    entry,
    `export { buildEmailFrame, linkifyText } from ${JSON.stringify(join(WEB_ROOT, 'src', 'api.ts'))};\n`,
  );
  if (!existsSync(ESBUILD)) {
    throw new Error(`esbuild not found at ${ESBUILD} (run npm ci in web/)`);
  }
  execFileSync(ESBUILD, [entry, '--bundle', '--format=esm', '--platform=node', `--outfile=${bundle}`, '--log-level=warning'], {
    stdio: 'pipe',
  });
  return import(pathToFileURL(bundle).href);
}

/** The reader's plain-text rendering, reproduced for the `.txt` fixtures. */
function textToHtml(text, linkifyText) {
  const escape = (value) =>
    value.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  return text
    .split(/\n{2,}/)
    .map((paragraph) => {
      const inner = linkifyText(paragraph)
        .map((token) =>
          token.kind === 'link'
            ? `<a href="${escape(token.href)}" target="_blank" rel="noreferrer">${escape(token.value)}</a>`
            : escape(token.value).replace(/\n/g, '<br>'),
        )
        .join('');
      return `<p>${inner}</p>`;
    })
    .join('\n');
}

/** Screenshot one frame document; returns the PNG path. */
function screenshot(browser, htmlPath, pngPath, scheme, workDir) {
  if (browser.kind === 'playwright-cli') {
    const args = ['--no-install', 'playwright', 'screenshot', `--viewport-size=${VIEWPORT.width},${VIEWPORT.height}`];
    if (scheme === 'dark') args.push('--color-scheme=dark');
    args.push(htmlPath, pngPath);
    execFileSync(browser.command, args, { stdio: 'pipe', timeout: 120_000 });
    return;
  }
  const args = [
    ...(browser.headlessShell ? [] : ['--headless=new']),
    '--disable-gpu',
    '--disable-dev-shm-usage',
    '--no-sandbox',
    '--hide-scrollbars',
    '--force-device-scale-factor=1',
    `--user-data-dir=${join(workDir, 'profile')}`,
    `--window-size=${VIEWPORT.width},${VIEWPORT.height}`,
    `--screenshot=${pngPath}`,
  ];
  if (scheme === 'dark') args.push(`--default-background-color=${DARK_BACKDROP}`);
  args.push(pathToFileURL(htmlPath).href);
  execFileSync(browser.command, args, { stdio: 'pipe', timeout: 120_000 });
}

/** Optional human/agent verdicts, merged so the report carries the judgement. */
function loadVerdicts() {
  const file = join(OUT_DIR, 'visual-verdicts.json');
  if (!existsSync(file)) return {};
  try {
    return JSON.parse(readFileSync(file, 'utf8'));
  } catch (error) {
    log(`! ignoring unreadable ${relative(WEB_ROOT, file)}: ${error.message}`);
    return {};
  }
}

async function main() {
  const fixtures = readdirSync(CORPUS_DIR)
    .filter((name) => /\.(?:html|txt)$/.test(name))
    .sort();
  if (fixtures.length === 0) {
    log(`! no fixtures in ${relative(WEB_ROOT, CORPUS_DIR)}`);
    process.exit(1);
  }
  mkdirSync(OUT_DIR, { recursive: true });
  const workDir = mkdtempSync(join(tmpdir(), 'pigeon-render-matrix-'));
  const browser = resolveBrowser();
  const verdicts = loadVerdicts();
  const report = {
    task: 'T4 (S3) email render matrix',
    generatedAt: new Date().toISOString(),
    viewport: VIEWPORT,
    corpus: relative(WEB_ROOT, CORPUS_DIR),
    browserAvailable: browser !== null,
    browser: browser === null ? null : { kind: browser.kind, label: browser.label },
    fixtures: [],
  };

  if (browser === null) {
    report.status = 'unavailable-browser';
    report.note =
      'No Chromium and no Playwright CLI on this machine, so no PNGs were produced. ' +
      'The DOM-level contract is still pinned by src/api.textrender.test.ts; install a browser and re-run to get pictures.';
    writeFileSync(join(OUT_DIR, 'report.json'), `${JSON.stringify(report, null, 2)}\n`);
    log('! no browser found (chromium/chrome/playwright) — wrote report.json without PNGs');
    log(`  report: ${relative(WEB_ROOT, join(OUT_DIR, 'report.json'))}`);
    return;
  }

  // jsdom is the DOM the frame builder expects; it is already a devDependency.
  const { JSDOM } = await import('jsdom');
  const { window } = new JSDOM('<!doctype html><html><body></body></html>');
  globalThis.DOMParser = window.DOMParser;
  globalThis.document = window.document;
  globalThis.window = window;

  const { buildEmailFrame, linkifyText } = await loadFrameBuilder(workDir);

  log(`browser: ${browser.label} (${browser.kind})`);
  log(`corpus:  ${relative(WEB_ROOT, CORPUS_DIR)} (${fixtures.length} fixtures)`);
  log('');
  log(['fixture'.padEnd(24), 'scheme'.padEnd(7), 'bytes'.padStart(6), 'scripts'.padStart(8), 'png'].join(' '));

  for (const file of fixtures) {
    const id = basename(file, extname(file));
    const raw = readFileSync(join(CORPUS_DIR, file), 'utf8');
    const bodyHtml = extname(file) === '.txt' ? textToHtml(raw, linkifyText) : raw;
    for (const scheme of ['light', 'dark']) {
      const frame = buildEmailFrame(bodyHtml, false, scheme);
      const htmlPath = join(workDir, `${id}.${scheme}.html`);
      const pngPath = join(OUT_DIR, `${id}.${scheme}.png`);
      writeFileSync(htmlPath, frame);
      screenshot(browser, htmlPath, pngPath, scheme, workDir);
      // Scripts are counted on the parse tree: the hostile fixture's mangled
      // `<scr<script>ipt>` converges to an inert tag whose NAME contains
      // `<script`, which a raw string count would misreport as live scripts.
      const parsedFrame = new globalThis.DOMParser().parseFromString(frame, 'text/html');
      const entry = {
        id,
        file,
        scheme,
        bytes: Buffer.byteLength(frame, 'utf8'),
        scripts: parsedFrame.querySelectorAll('script').length,
        scriptTagsRaw: (frame.match(/<script/g) ?? []).length,
        screenshot: relative(WEB_ROOT, pngPath),
        verdict: verdicts[`${id}.${scheme}`] ?? null,
      };
      report.fixtures.push(entry);
      log(
        [
          id.padEnd(24),
          scheme.padEnd(7),
          String(entry.bytes).padStart(6),
          String(entry.scripts).padStart(8),
          entry.screenshot,
        ].join(' '),
      );
    }
  }

  const screenshots = report.fixtures.filter((entry) => existsSync(join(WEB_ROOT, entry.screenshot))).length;
  report.status = screenshots === report.fixtures.length ? 'ok' : 'incomplete';
  report.screenshotCount = screenshots;
  writeFileSync(join(OUT_DIR, 'report.json'), `${JSON.stringify(report, null, 2)}\n`);
  log('');
  log(`${screenshots}/${report.fixtures.length} screenshots written to ${relative(WEB_ROOT, OUT_DIR)}/`);
  log(`report: ${relative(WEB_ROOT, join(OUT_DIR, 'report.json'))}`);
  if (screenshots !== report.fixtures.length) process.exit(1);
}

await main();
