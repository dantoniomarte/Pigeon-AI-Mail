import { createReadStream, cpSync, existsSync, statSync } from 'node:fs';
import { join, normalize, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

import react from '@vitejs/plugin-react';
import { defineConfig, type Plugin } from 'vite';

/**
 * The pdfjs helper tables, copied verbatim under `dist/pdfjs/` (Gitea #188).
 *
 * pdfjs fetches `standard_fonts` and `cmaps` itself from inside its worker, so
 * they have to be real same-origin files with stable names. The build copies
 * them here and this plugin serves the same tree in dev; `AttachmentPreview`
 * resolves both URLs against the document, so a sub-path deployment keeps
 * working. Nothing is fetched from a CDN.
 */
const PDFJS_ASSET_DIRS = ['cmaps', 'standard_fonts'] as const;

function pdfjsAssets(): Plugin {
  const pdfjsRoot = fileURLToPath(new URL('./node_modules/pdfjs-dist', import.meta.url));
  return {
    name: 'pigeon-pdfjs-assets',
    configureServer(server) {
      // Connect strips the mount path, so `request.url` is `/cmaps/x.bcmap`.
      server.middlewares.use('/pdfjs', (request, response, next) => {
        let relative: string;
        try {
          relative = decodeURIComponent((request.url ?? '').split('?')[0] ?? '');
        } catch {
          next();
          return;
        }
        const source = normalize(join(pdfjsRoot, relative.replace(/^\/+/, '')));
        if (
          !source.startsWith(pdfjsRoot + sep) ||
          !existsSync(source) ||
          !statSync(source).isFile()
        ) {
          next();
          return;
        }
        // pdfjs reads these as bytes, so the MIME type is not load-bearing.
        response.setHeader('Content-Type', 'application/octet-stream');
        createReadStream(source).pipe(response);
      });
    },
    writeBundle(options) {
      const target = options.dir;
      if (target === undefined) {
        return;
      }
      for (const directory of PDFJS_ASSET_DIRS) {
        const source = join(pdfjsRoot, directory);
        if (!existsSync(source)) {
          throw new Error(`pdfjs asset directory missing: ${source}`);
        }
        cpSync(source, join(target, 'pdfjs', directory), { recursive: true });
      }
    },
  };
}

// `base: './'` keeps asset URLs relative, so the built `dist/` can be served
// from any path (the API serves it from /usr/local/share/pigeon/web).
//
// `publicDir: 'src/static'` publishes the webmail's pre-paint bootstraps: Vite
// copies that directory into `dist/` verbatim and serves it at the root in dev.
// They have to be real files, because the webmail is served under
// `script-src 'self'` with no `'unsafe-inline'` (Gitea #133) — an inline block
// would be blocked and the page would paint the wrong theme.
export default defineConfig({
  base: './',
  publicDir: 'src/static',
  plugins: [react(), pdfjsAssets()],
  // The sheet preview worker is a module worker that lazy-imports SheetJS
  // (Gitea #192 S2): an ES-module worker build keeps that split as a real
  // same-origin chunk instead of an IIFE blob.
  worker: {
    format: 'es',
  },
  build: {
    outDir: 'dist',
    target: 'es2020',
    sourcemap: false,
    assetsInlineLimit: 4096,
    // Vite has injected the modulepreload polyfill as an INLINE script into
    // index.html (version- and chunking-dependent). `script-src 'self'` blocks
    // that, and the entry point must ship no inline script at all (Gitea #133),
    // so the polyfill is pinned off; the modulepreload links stay.
    modulePreload: { polyfill: false },
  },
});
