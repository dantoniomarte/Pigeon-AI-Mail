import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

import { afterEach, describe, expect, it, vi } from 'vitest';

import {
  buildEmailFrame,
  demoEnrichment,
  EMAIL_FRAME_REPORTER,
  fetchFolder,
  fetchSent,
  isDemoSentId,
} from './api';
import type { InboxMessage } from './api';

/**
 * Demo mode has no server to count for it, so the offline counts are derived from
 * the bundled sample mail. These pins keep those badges honest: the inbox badge
 * must equal the unread rows the list marks bold, and each folder size must equal
 * the list it stands for. A hand-written constant would drift the moment a sample
 * message is added.
 */
describe('demo folder counts', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  /** Make every read fail at the network layer: the only path into demo mode. */
  function goOffline(): void {
    vi.stubGlobal('fetch', () => Promise.reject(new Error('offline')));
  }

  it('matches the demo inbox it hands over', async () => {
    goOffline();
    const result = await fetchFolder(null, 'inbox');

    expect(result.demo).toBe(true);
    const counts = result.counts;
    expect(counts).toBeDefined();

    const unread = result.data.filter(
      (message) => demoEnrichment(message.id)?.unread === true,
    ).length;
    expect(unread).toBeGreaterThan(0);
    expect(counts?.unread_inbox).toBe(unread);
    expect(counts?.inbox).toBe(result.data.length);
    expect(counts?.unread_spam).toBe(0);
    expect(counts?.unread_trash).toBe(0);
  });

  it('includes the server read field on every demo inbox item', async () => {
    goOffline();
    const result = await fetchFolder(null, 'inbox');

    // The server listing carries `read` per message; the demo fallback must
    // too, or the webmail cannot display read state without a live server.
    for (const message of result.data) {
      expect(typeof message.read).toBe('boolean');
    }

    // The demo `unread` enrichment and the `read` field must agree:
    // unread === true means read === false.
    for (const message of result.data as InboxMessage[]) {
      const demo = demoEnrichment(message.id);
      if (demo) {
        expect(message.read).toBe(!demo.unread);
      }
    }
  });

  it('never reports unread outbound mail', async () => {
    goOffline();
    const sent = await fetchSent(null);

    expect(sent.demo).toBe(true);
    expect(sent.counts?.sent).toBe(sent.data.length);
    // Outbound copies are never unread, so the contract has no member for it:
    // a client must not be able to render an unread Sent badge.
    expect(Object.keys(sent.counts ?? {})).not.toContain('unread_sent');
  });
});

describe('isDemoSentId', () => {
  it('gates the demo delete branch by id shape, not the global demo flag', () => {
    expect(isDemoSentId('eml_demo3f7c1a20')).toBe(true);
    expect(isDemoSentId('eml_6df88cf040747e6d')).toBe(false);
    expect(isDemoSentId('msg_0000000c')).toBe(false);
  });
});

/**
 * Gitea #160: a `srcdoc` reader frame inherits the webmail policy, which no
 * longer allows inline script (Gitea #133). The frame's fixed height/scroll
 * reporter is therefore allowlisted by SHA-256 hash in `WEBMAIL_CSP`
 * (`crates/pigeon/src/main.rs`). These pins keep the two halves of that
 * contract together: the frame embeds one fixed script, and the server policy
 * hashes that exact text. A one-character edit to either side fails here
 * instead of silently killing auto-height and scroll restore in production.
 */
describe('email frame reporter CSP hash (Gitea #160)', () => {
  /** The Rust string literal, with its `\`-newline continuations resolved. */
  function webmailCsp(): string {
    // Vitest's jsdom environment rewrites `import.meta.url` to a served URL,
    // so resolve from the runner's cwd (`cd web && npx vitest run`).
    const source = readFileSync(
      resolve(process.cwd(), '..', 'crates', 'pigeon', 'src', 'main.rs'),
      'utf8',
    );
    const literal = /const WEBMAIL_CSP: &str = "([\s\S]*?)";/.exec(source);
    expect(literal, 'WEBMAIL_CSP not found in crates/pigeon/src/main.rs').not.toBeNull();
    return (literal?.[1] ?? '').replace(/\\\n\s*/g, '');
  }

  function scriptSources(csp: string): string {
    return (
      csp
        .split(';')
        .map((directive) => directive.trim())
        .find((directive) => directive.startsWith('script-src ')) ?? ''
    );
  }

  it('hashes the exact script the frame embeds', () => {
    const embedded = /<script>([\s\S]*?)<\/script>/.exec(buildEmailFrame('<p>hi</p>', false));
    expect(embedded, 'buildEmailFrame must ship the reporter as its only script').not.toBeNull();
    const script = embedded?.[1] ?? '';
    expect(script).toBe(EMAIL_FRAME_REPORTER);

    const hash = createHash('sha256').update(script, 'utf8').digest('base64');
    const sources = scriptSources(webmailCsp());
    expect(sources).toContain(`'sha256-${hash}'`);
    expect(sources).not.toContain("'unsafe-inline'");
    expect(sources).not.toContain("'unsafe-eval'");
  });

  it('ships the same fixed script for every message and scheme', () => {
    const doc = buildEmailFrame('<p>hi</p>', false, 'dark', 'es-AR');
    // Exactly one script, and it is the allowlisted constant: no per-message
    // text can make the frame's script hash drift away from WEBMAIL_CSP.
    expect(doc.match(/<script\b/g)).toHaveLength(1);
    expect(doc).toContain(`<script>${EMAIL_FRAME_REPORTER}</script>`);
    expect(EMAIL_FRAME_REPORTER).not.toContain('${');
    expect(EMAIL_FRAME_REPORTER).not.toContain('es-AR');
  });
});
