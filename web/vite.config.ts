import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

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
  plugins: [react()],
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
