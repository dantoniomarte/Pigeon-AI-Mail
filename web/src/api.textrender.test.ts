import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { buildEmailFrame, decodeMimeWords, linkifyText } from './api';

describe('linkifyText', () => {
  it('splits text around an https url and keeps surrounding words', () => {
    expect(linkifyText('See https://ejemplo.com/a?b=1&c=2 now.')).toEqual([
      { kind: 'text', value: 'See ' },
      { kind: 'link', value: 'https://ejemplo.com/a?b=1&c=2', href: 'https://ejemplo.com/a?b=1&c=2' },
      { kind: 'text', value: ' now.' },
    ]);
  });

  it('links www addresses with an https href and drops trailing punctuation', () => {
    expect(linkifyText('visita www.ejemplo.com.ar/path.')).toEqual([
      { kind: 'text', value: 'visita ' },
      { kind: 'link', value: 'www.ejemplo.com.ar/path', href: 'https://www.ejemplo.com.ar/path' },
      { kind: 'text', value: '.' },
    ]);
  });

  it('returns a single text token when there is no url', () => {
    expect(linkifyText('sin enlaces')).toEqual([{ kind: 'text', value: 'sin enlaces' }]);
    expect(linkifyText('')).toEqual([]);
  });

  it('linkifies several urls in one string', () => {
    const tokens = linkifyText('https://a.dev y www.b.dev');
    expect(tokens.filter((token) => token.kind === 'link')).toHaveLength(2);
    expect(tokens[0]).toEqual({ kind: 'link', value: 'https://a.dev', href: 'https://a.dev' });
  });
});

describe('buildEmailFrame', () => {
  const body = '<h2>Title</h2><p>Body copy</p>';

  it('wraps the email html with a strict csp and a blank-target base', () => {
    const doc = buildEmailFrame(body, false);
    expect(doc).toContain('<!doctype html>');
    expect(doc).toContain('<base target="_blank">');
    expect(doc).toContain(body);
    // Scripts are dead twice over: sandbox + default-src 'none'.
    expect(doc).toContain("default-src 'none'");
  });

  it('blocks remote images by default and allows data urls', () => {
    const doc = buildEmailFrame(body, false);
    expect(doc).toContain('img-src data: blob:');
    expect(doc).not.toContain('http:');
    // Long URLs in email markup must wrap, not stretch the frame document;
    // fixed-width newsletter tables and images scale down like mainstream
    // mail readers do.
    expect(doc).toContain('overflow-wrap:anywhere');
    expect(doc).toContain('table{max-width:100%}');
    expect(doc).toContain('img{max-width:100%;height:auto}');
  });

  it('allows remote images only when the reader explicitly asked', () => {
    expect(buildEmailFrame(body, true)).toContain('img-src https: http:');
  });

  it('strips scripts, embeds and inline handlers from the email html', () => {
    const doc = buildEmailFrame(
      '<p>hi</p><script>window.__pwned=1</script><iframe src="https://evil.example"></iframe>' +
        '<object data="x"></object><embed src="x"><img src="https://cdn.example/x.png" onerror="steal()">',
      false,
    );
    // Sender scripts are gone; the frame ships exactly one script (the
    // height bootstrap injected after the body html, not sender markup).
    const body = doc.slice(doc.indexOf('<body>'));
    expect(body).not.toContain('<script');
    expect(doc).not.toContain('<iframe');
    expect(doc).not.toContain('<object');
    expect(doc).not.toContain('<embed');
    expect(doc).not.toContain('onerror');
    expect(doc.match(/<script/g)).toHaveLength(1);
    expect(doc).toContain('pigeon-frame-height');
    expect(doc).toContain("script-src 'unsafe-inline'");
    expect(doc).toContain('<p>hi</p>');
  });
});

describe('decodeMimeWords', () => {
  it('decodes B and Q encoded words for legacy stored subjects', () => {
    expect(decodeMimeWords('=?UTF-8?B?UHJvZHVjdCBwdWxzZSDigJQgRmVicnVhcnk=?=')).toBe('Product pulse — February');
    expect(decodeMimeWords('=?utf-8?Q?Caf=C3=A9_con_leche?=')).toBe('Café con leche');
    expect(decodeMimeWords('=?ISO-8859-1?B?Q2Fm6Q==?=')).toBe('Café');
  });

  it('joins adjacent words without the separating whitespace and keeps prose', () => {
    expect(decodeMimeWords('=?utf-8?Q?Bienvenido?= =?utf-8?Q?de_nuevo?=')).toBe('Bienvenidode nuevo');
    expect(decodeMimeWords('Re: =?utf-8?Q?prueba?= del sistema')).toBe('Re: prueba del sistema');
    expect(decodeMimeWords('asunto normal')).toBe('asunto normal');
    expect(decodeMimeWords('')).toBe('');
  });

  it('passes unknown charsets and malformed markers through verbatim', () => {
    expect(decodeMimeWords('=?koi8-r?B?/v7w8Q==?=')).toBe('=?koi8-r?B?/v7w8Q==?=');
    expect(decodeMimeWords('=?utf-8?')).toBe('=?utf-8?');
  });
});

describe('buildEmailFrame dark scheme', () => {
  const body = '<p>hello</p><table style="background:#ffffff"><tr><td>cell</td></tr></table>';

  it('emits a dark override layer when the scheme is dark', () => {
    const doc = buildEmailFrame(body, false, 'dark');
    expect(doc).toContain('pigeon-dark-email');
    expect(doc).toContain('color-scheme:dark');
    expect(doc).not.toContain('html{background:#fff}');
  });

  it('keeps the light canvas when the scheme is light', () => {
    const doc = buildEmailFrame(body, false, 'light');
    expect(doc).toContain('html{background:#fff;overflow-x:auto');
    expect(doc).not.toContain('pigeon-dark-email');
  });

  it('defaults to light for existing callers', () => {
    expect(buildEmailFrame(body, false)).toContain('html{background:#fff;overflow-x:auto');
  });
});

describe('buildEmailFrame style preservation', () => {
  it('keeps the email own style block and injects it after the base', () => {
    const doc = buildEmailFrame(
      '<html><head><style>pre{background:#1e222e}</style></head><body><pre><code>x</code></pre></body></html>',
      false,
    );
    const styles = doc.match(/<style>([^<]*)<\/style>/g) ?? [];
    expect(styles.length).toBe(2);
    expect(styles[0]).toContain('html{background:#fff;overflow-x:auto');
    expect(styles[1]).toContain('pre{background:#1e222e}');
  });
});

describe('dark painted surfaces preservation', () => {
  // The real-world pattern behind "Visit group"/"View profile" buttons:
  // the fill lives on the enclosing cell (bgcolor), not on the anchor.
  const visitGroup =
    '<table><tr><td bgcolor="#1877f2" style="border-radius:6px">' +
    '<a href="https://groups.example.com/visit" style="display:inline-block;padding:10px 16px;color:#ffffff;font-weight:600">Visit group</a>' +
    '</td></tr></table>';

  it('keeps button-like cells painted with contrasting text in dark', () => {
    const doc = buildEmailFrame(visitGroup, false, 'dark');
    expect(doc).toContain('data-pk=');
    expect(doc).toContain('background-color:rgb(24, 119, 242)!important');
    expect(doc).toContain('color:rgb(255, 255, 255)!important');
    // The anchor itself is painted too, so the clickable area is the button.
    expect(doc).toContain('data-pk=');
  });

  it('keeps OTP-style chips painted (light fill, dark text)', () => {
    const doc = buildEmailFrame(
      '<p style="background:#f0f2f5;padding:14px 20px;border-radius:8px;font-size:34px">03730</p>',
      false,
      'dark',
    );
    expect(doc).toContain('data-pk=');
    expect(doc).toContain('background-color:rgb(240, 242, 245)!important');
    expect(doc).toMatch(/color:#111418!important/);
  });

  it('neutralizes long-text containers (no dark glare)', () => {
    const doc = buildEmailFrame(
      '<div style="background:#0f6b5c;padding:18px"><p>' + 'x'.repeat(120) + '</p></div>',
      false,
      'dark',
    );
    expect(doc).not.toContain('data-pk=');
    expect(doc).toContain('background-color:transparent!important');
  });

  it('escapes hostile fill values (no style escape, no script)', () => {
    const doc = buildEmailFrame(
      '<div style="background:#fff}</style><script>parent.postMessage({type:\'pwned\'},\'*\')</script><style>a:;padding:4px">Verify</div>',
      false,
      'dark',
    );
    // The hostile payload is parsed to nothing: no data-pk, no raw escape,
    // exactly one script (the height bootstrap).
    expect(doc.match(/<script/g)).toHaveLength(1);
    expect(doc).not.toContain('pwned');
    expect(doc).not.toContain('data-pk');
    expect(doc).not.toContain('@layer pigeon-dark-email{[data-pk');
  });

  it('preserves named colors with contrasting text', () => {
    const doc = buildEmailFrame(
      '<div style="background:white;padding:18px">Order shipped</div>',
      false,
      'dark',
    );
    expect(doc).toContain('background-color:rgb(255, 255, 255)!important');
    expect(doc).toContain('color:#111418!important');
  });

  it('treats near-transparent fills as non-surfaces', () => {
    const doc = buildEmailFrame(
      '<div style="background:rgba(255,255,255,0.08);padding:18px">dark panel</div>',
      false,
      'dark',
    );
    expect(doc).not.toContain('data-pk=');
  });

  it('lets a nested CTA keep its own fill over the preserved card', () => {
    const doc = buildEmailFrame(
      '<div style="background:#ffffff;padding:20px"><a style="background:#1877f2;color:#fff;padding:10px 14px">Confirm</a></div>',
      false,
      'dark',
    );
    // The card is preserved (short text) AND the anchor is preserved: the
    // anchor's own rule (0,1,0) must beat the :where() descendant rule.
    expect(doc).toContain('background-color:rgb(24, 119, 242)!important');
    expect(doc).toContain('background-color:rgb(255, 255, 255)!important');
    // Order: card rule first, anchor rule after (document order).
    const cardPos = doc.indexOf('background-color:rgb(255, 255, 255)!important');
    const anchorPos = doc.indexOf('background-color:rgb(24, 119, 242)!important');
    expect(anchorPos).toBeGreaterThan(cardPos);
  });

  it('gives outlined padded anchors a low-key affordance in dark', () => {
    const doc = buildEmailFrame(
      '<a style="display:inline-block;padding:12px 22px;border:2px solid #1877f2;color:#1877f2">Get started</a>',
      false,
      'dark',
    );
    expect(doc).toContain('background-color:rgba(108,178,255,.12)!important');
    expect(doc).toContain('border:1px solid rgba(108,178,255,.5)!important');
  });
});

describe('restore round-trip (JD-B audit)', () => {
  it('accepts the exact END position (value === 1)', () => {
    const doc = buildEmailFrame('<p>long</p>', false, 'dark');
    // The restore listener must not reject value === 1 (END of document).
    expect(doc).toMatch(/d\.value>0&&d\.value<=1/);
    expect(doc).not.toMatch(/d\.value>0&&d\.value<1(?!=)/);
  });

  it('reports scroll immediately (no debounce loss)', () => {
    const doc = buildEmailFrame('<p>long</p>', false, 'dark');
    // The scroll listener calls sendScroll() synchronously on every scroll
    // event; the timer only rate-limits repeats.
    expect(doc).toMatch(/addEventListener\("scroll",function\(\)\{sendScroll\(\);/);
  });

  it('strips javascript: hrefs from email markup', () => {
    const doc = buildEmailFrame(
      '<a href="javascript:alert(1)">click</a><a href="https://ok.example">ok</a>',
      false,
    );
    expect(doc).not.toContain('javascript:');
    expect(doc).toContain('https://ok.example');
  });
});

describe('scheme obfuscation hardening (judge round)', () => {
  it('strips tab/newline/control-char obfuscated schemes', () => {
    const doc = buildEmailFrame(
      '<a href="java\tscript:alert(1)">a</a>' +
        '<a href="java\nscript:alert(1)">b</a>' +
        '<a href="\x01javascript:alert(1)">c</a>',
      false,
    );
    expect(doc).not.toContain('alert(1)');
  });

  it('blocks data:image/svg+xml (scriptable svg) but keeps raster data URIs', () => {
    const doc = buildEmailFrame(
      '<img src="data:image/svg+xml,<svg onload=alert(1)>">' +
        '<img src="data:image/png;base64,iVBORw0KGgo=">',
      false,
    );
    expect(doc).not.toContain('svg+xml');
    expect(doc).toContain('data:image/png;base64');
  });
});

describe('buildEmailFrame reading direction and language', () => {
  /**
   * T4 (S3): an email is written by a stranger in an unknown language, so the
   * frame cannot hardcode `dir="ltr"` and cannot pretend it knows the language.
   * `dir="auto"` resolves direction from the message's own first strong
   * character (senders that mark `dir` on their blocks keep winning), and a
   * `lang` gives hyphenation, font fallback and screen readers a real value
   * instead of a guess.
   */
  it('declares dir=auto and an english default on the document element', () => {
    expect(buildEmailFrame('<p>hi</p>', false)).toContain('<html dir="auto" lang="en">');
  });

  it('keeps dir=auto in the dark scheme too', () => {
    expect(buildEmailFrame('<p>hi</p>', false, 'dark')).toContain('<html dir="auto" lang="en">');
  });

  it('lets an explicit language flow through to the document', () => {
    expect(buildEmailFrame('<p>hola</p>', false, 'light', 'es')).toContain('<html dir="auto" lang="es">');
    expect(buildEmailFrame('<p>مرحبا</p>', false, 'dark', 'ar')).toContain('<html dir="auto" lang="ar">');
  });

  it('keeps a region subtag intact', () => {
    // The ingest sanitizer and this frame share one rule; a stored `es-AR`
    // reaches the document element unchanged.
    expect(buildEmailFrame('<p>hola</p>', false, 'light', 'es-AR')).toContain(
      '<html dir="auto" lang="es-AR">',
    );
  });

  it('falls back to english when the language is empty', () => {
    expect(buildEmailFrame('<p>hi</p>', false, 'light', '')).toContain('lang="en"');
  });

  it('keeps a hostile language from escaping the attribute', () => {
    const doc = buildEmailFrame('<p>x</p>', false, 'light', '"><script>alert(1)</script>');
    // The value is a BCP-47 tag, not markup: only tag characters survive, so
    // the frame still ships exactly one script (its height bootstrap).
    expect(doc.match(/<script/g)).toHaveLength(1);
    expect(doc).not.toContain('<script>alert(1)</script>');
    expect(doc.match(/<html[^>]*>/)?.[0]).toBe('<html dir="auto" lang="scriptalert1script">');
  });

  it('leaves the csp and the existing base pins untouched', () => {
    const doc = buildEmailFrame('<p>hi</p>', false);
    expect(doc).toContain("default-src 'none'");
    expect(doc).toContain('html{background:#fff;overflow-x:auto');
    expect(doc).toContain('table{max-width:100%}');
    expect(doc).toContain('img{max-width:100%;height:auto}');
    expect(doc).toContain('overflow-wrap:anywhere');
  });
});

describe('buildEmailFrame reading typography', () => {
  /**
   * T4 (S3) + the approved reading comfort work: the message document is read
   * at the same 15px/1.65 the reader chrome uses, so the mail and the app
   * around it share one reading scale instead of two. Both numbers are BODY
   * DEFAULTS — inherited values a sender overrides with one declaration — never
   * element rules and never `!important`.
   */
  const baseStyle = (doc: string): string => {
    const match = /<style>([^<]*)<\/style>/.exec(doc);
    if (match === null) throw new Error('frame ships no base stylesheet');
    return match[1] ?? '';
  };

  it('sets 15px/1.65 as the body default in the light base', () => {
    const base = baseStyle(buildEmailFrame('<p>Body</p>', false));
    expect(base).toMatch(/body\{[^}]*font-size:15px;/);
    expect(base).toMatch(/body\{[^}]*line-height:1\.65;/);
    // One font size in the whole base block: it belongs to the body default.
    expect(base.match(/font-size/g)).toHaveLength(1);
    expect(base).not.toContain('!important');
  });

  it('sets the same reading size in the dark base', () => {
    const base = baseStyle(buildEmailFrame('<p>Body</p>', false, 'dark'));
    // The dark block is the base plus the `pigeon-dark-email` override layer;
    // the reading size belongs to the base half, and only the frozen override
    // layer uses `!important`.
    const baseHalf = base.slice(0, base.indexOf('@layer pigeon-dark-email'));
    expect(baseHalf).toMatch(/body\{[^}]*font-size:15px;/);
    expect(baseHalf).toMatch(/body\{[^}]*line-height:1\.65;/);
    expect(baseHalf).not.toContain('!important');
    expect(base).toContain('@layer pigeon-dark-email');
  });

  it('keeps the newsletter scaling pins in the same base block', () => {
    const base = baseStyle(buildEmailFrame('<table><tr><td>x</td></tr></table>', false));
    expect(base).toContain('table{max-width:100%}');
    expect(base).toContain('img{max-width:100%;height:auto}');
    expect(base).toContain('overflow-wrap:break-word');
    expect(base).toContain('td,th{overflow-wrap:anywhere}');
  });

  it('lets the email own stylesheet beat the base reading size', () => {
    const doc = buildEmailFrame(
      '<style>p{font-size:11px;line-height:1.2}</style><p>fine print</p>',
      false,
    );
    const styles = [...doc.matchAll(/<style>([^<]*)<\/style>/g)].map((match) => match[1] ?? '');
    expect(styles).toHaveLength(2);
    // Base first, sender stylesheet second: document order breaks the
    // equal-specificity tie, and the sender rule targets the element while the
    // base only sets an inherited body default.
    expect(styles[0]).toMatch(/body\{[^}]*font-size:15px/);
    expect(styles[1]).toContain('p{font-size:11px');
    expect(doc.indexOf(styles[0])).toBeLessThan(doc.indexOf(styles[1]));
  });

  it('keeps an inline font-size on the element itself', () => {
    const doc = buildEmailFrame('<p style="font-size:11px">fine print</p>', false);
    expect(doc).toContain('style="font-size:11px"');
    expect(doc).toContain('font-size:15px');
    // The base never paints over the sender's own surface rules.
    expect(baseStyle(doc)).toMatch(/^html\{background:#fff/);
  });
});

describe('dark canvas color-scheme pins (open-design newsletter)', () => {
  /** The corpus fixture carries the failure shape whole: a `<style>` block
   *  declaring `:root{color-scheme:light only}`. Re-injected unlayered after
   *  our base, it beat the dark base's `html{color-scheme:dark}` on selector
   *  order, the UA repainted the transparent dark canvas white, and the dark
   *  override's forced light text became invisible on white. */
  const corpus = (name: string): string =>
    readFileSync(join(__dirname, 'test-fixtures', 'email-corpus', name), 'utf8');

  it('never re-injects a sender color-scheme declaration in dark mode', () => {
    const doc = buildEmailFrame(corpus('13-opendesign-dark.html'), false, 'dark');
    // Styles other than our own base+override sheet (the one carrying the
    // pigeon-dark-email layer) must not re-declare the canvas scheme.
    const senderSheets = [...new DOMParser().parseFromString(doc, 'text/html').querySelectorAll('style')]
      .map((node) => node.textContent ?? '')
      .filter((css) => !css.includes('pigeon-dark-email'));
    expect(senderSheets.length).toBeGreaterThan(0);
    for (const css of senderSheets) {
      expect(css.toLowerCase(), 'sender sheet re-declared color-scheme').not.toContain('color-scheme');
    }
    // The dark base's own declaration is still present.
    expect(doc).toContain('color-scheme:dark');
  });

  it('re-asserts the dark canvas with an important declaration as a belt', () => {
    const doc = buildEmailFrame('<p>plain</p>', false, 'dark');
    // Author-important beats the sender's normal declaration regardless of
    // layer ordering, so even a scheme leak cannot repaint the canvas.
    expect(doc).toContain('color-scheme:dark!important');
  });

  it('strips only color-scheme declarations, not lookalike media queries', () => {
    // The strip must not eat 'prefers-color-scheme' media queries (the
    // sender's dark-adaptation block) or custom properties: only a real
    // color-scheme declaration at a declaration boundary goes.
    const doc = buildEmailFrame(
      '<style>@media (prefers-color-scheme: dark){.logo{display:none}}' +
        ':root{--color-scheme:dark;color-scheme:light only}</style><p>x</p>',
      false,
      'dark',
    );
    expect(doc).toContain('@media (prefers-color-scheme: dark)');
    expect(doc).toContain('--color-scheme:dark');
    expect(doc).not.toContain('color-scheme:light only');
  });

  it('leaves light mode untouched: the sender may declare its scheme there', () => {
    const doc = buildEmailFrame('<style>:root{color-scheme:light only}</style><p>x</p>', false, 'light');
    expect(doc).toContain('color-scheme:light only');
    expect(doc).toContain('background:#fff');
    expect(doc).not.toContain('color-scheme:dark');
  });
});

describe('email corpus render pins (S3)', () => {
  /** The 12 real-world shapes the render matrix screenshots, kept as repo
   *  fixtures so the DOM-level contract is pinned even when no browser is
   *  available to take the pictures. */
  const corpus = (name: string): string =>
    readFileSync(join(__dirname, 'test-fixtures', 'email-corpus', name), 'utf8');

  it('ships all thirteen corpus fixtures', () => {
    const names = [
      '01-newsletter-tables.html',
      '02-inline-images.html',
      '03-remote-images.html',
      '04-dark-painted.html',
      '05-light-painted.html',
      '06-rtl.html',
      '07-quoted-reply.html',
      '08-plain-urls.txt',
      '09-hostile-obfuscated.html',
      '10-otp-chip.html',
      '11-long-unicode.html',
      '12-mime-subjects.txt',
      '13-opendesign-dark.html',
    ];
    for (const name of names) {
      expect(corpus(name).length, name).toBeGreaterThan(0);
    }
  });

  it('renders the hostile fixture inert', () => {
    const doc = buildEmailFrame(corpus('09-hostile-obfuscated.html'), false);
    const parsed = new DOMParser().parseFromString(doc, 'text/html');
    // Scripts: the only script left is the frame's own height bootstrap. The
    // fixture's mangled `<scr<script>ipt>` converges to an inert tag named
    // `scr<script`, so this is asserted on the parse tree, not on raw text.
    const scripts = [...parsed.querySelectorAll('script')];
    expect(scripts).toHaveLength(1);
    expect(scripts[0]?.textContent ?? '').toContain('pigeon-frame-height');
    expect(parsed.body.querySelectorAll('script')).toHaveLength(0);

    const bodyNodes = [...parsed.body.querySelectorAll('*')];
    // No inline handler survived, in any casing or element.
    for (const node of bodyNodes) {
      for (const attribute of Array.from(node.attributes)) {
        expect(attribute.name.toLowerCase().startsWith('on'), `${node.tagName}.${attribute.name}`).toBe(false);
        expect(attribute.value).not.toMatch(/^\s*(?:javascript|vbscript)\s*:/i);
      }
    }
    // Hostile payload call sites are gone; the copy around them stays.
    expect(doc).not.toContain('steal(');
    expect(doc).not.toContain('track(');
    // Embedding elements are dropped outright.
    for (const tag of ['iframe', 'object', 'embed', 'svg', 'math']) {
      expect(parsed.querySelectorAll(tag), tag).toHaveLength(0);
    }
    // The sentence after the hostile block still renders: the sanitizer
    // neutralizes, it does not truncate the message.
    expect(parsed.body.textContent ?? '').toContain(
      'After the hostile block, this sentence must render normally.',
    );
    expect(parsed.body.textContent ?? '').toContain('Legit paragraph with hostile attributes');
  });

  it('never lets the hostile stylesheet fetch a remote stylesheet', () => {
    const doc = buildEmailFrame(corpus('09-hostile-obfuscated.html'), false);
    const csp = /<meta http-equiv="Content-Security-Policy" content="([^"]+)"/.exec(doc)?.[1] ?? '';
    // The sender's <style> block is preserved verbatim (CSS is the sender's
    // intent, and the frozen sanitizer zone does not parse stylesheets), so an
    // `@import` may survive as TEXT. What makes it inert is the frame CSP:
    // style-src has no remote origin, so the import cannot load and the
    // fixture stays a dead stylesheet rather than a remote fetch.
    expect(csp).toMatch(/style-src [^;]*'unsafe-inline'/);
    expect(csp).not.toMatch(/style-src [^;]*(?:https?:|\*)/);
    expect(doc.match(/@import/g)?.length ?? 0).toBeLessThanOrEqual(1);
  });

  it('keeps the raster inline image and drops the svg data uri', () => {
    const doc = buildEmailFrame(corpus('02-inline-images.html'), false);
    expect(doc).toContain('data:image/png;base64,');
    expect(doc).not.toContain('svg+xml');
    expect(doc).not.toContain('PHN2Zz48c2NyaXB0');
  });

  it('keeps remote image markup but blocks it in the frame csp', () => {
    const doc = buildEmailFrame(corpus('03-remote-images.html'), false);
    // The markup stays so the reader can offer "load images" for it.
    expect(doc).toContain('https://cdn.example.com/hero.png');
    expect(doc).toContain('https://track.example.com/pixel.gif');
    // ...and the default CSP keeps both locked out (no https/http anywhere).
    const csp = /<meta http-equiv="Content-Security-Policy" content="([^"]+)"/.exec(doc)?.[1] ?? '';
    expect(csp).toContain('img-src data: blob:;');
    expect(csp).not.toContain('https:');
    expect(csp).not.toContain('http:');
  });

  it('carries the rtl fixture direction (dir=auto html, sender dir=rtl block)', () => {
    const doc = buildEmailFrame(corpus('06-rtl.html'), false, 'light', 'ar');
    expect(doc).toContain('<html dir="auto" lang="ar">');
    // The sender's own direction survives sanitization, so the Arabic block
    // keeps flowing right-to-left even while the document is dir=auto.
    expect(doc).toContain('<div dir="rtl" lang="ar"');
    expect(doc).toContain('مرحبا توماس');
    expect(doc).toContain('dir="ltr" lang="he"');
  });

  it('keeps the painted otp chip in both schemes', () => {
    const light = buildEmailFrame(corpus('10-otp-chip.html'), false);
    expect(light).toContain('background:#eef2ff');
    expect(light).toContain('letter-spacing:6px');
    // In dark the chip is a short-text painted surface, so the adapter keeps
    // its fill instead of flattening it into the canvas.
    const dark = buildEmailFrame(corpus('10-otp-chip.html'), false, 'dark');
    expect(dark).toContain('data-pk="1"');
    expect(dark).toContain('background-color:rgb(238, 242, 255)!important');
  });

  it('neutralizes the long light-painted surface in dark', () => {
    const dark = buildEmailFrame(corpus('05-light-painted.html'), false, 'dark');
    // Long text is not a button: the fill is stripped so no white glare.
    expect(dark).not.toContain('data-pk=');
    expect(dark).not.toContain('background:#ffffff');
    // The copy is still there, lifted to the dark palette by the override.
    expect(dark).toContain('White painted surface');
  });

  it('scales the newsletter table instead of overflowing', () => {
    const doc = buildEmailFrame(corpus('01-newsletter-tables.html'), false);
    expect(doc).toContain('<table width="100%"');
    expect(doc).toContain('table{max-width:100%}');
    expect(doc).toContain('@media (max-width:600px)');
  });

  it('keeps a quoted reply nested through its quote levels', () => {
    const doc = buildEmailFrame(corpus('07-quoted-reply.html'), false);
    expect(doc.match(/<blockquote/g)).toHaveLength(2);
    expect(doc).toContain('The rotation window shortened from 90 to 45 days');
    expect(doc).toContain('Answering below.');
    expect(doc).toContain('Break-glass is appendix B');
  });

  it('survives the unicode stress fixture without dropping text', () => {
    const doc = buildEmailFrame(corpus('11-long-unicode.html'), false);
    expect(doc).toContain('ピジョンメールは暗号化されたメールサーバーです');
    expect(doc).toContain('鸽子邮件是一个加密的电子邮件服务器');
    expect(doc).toContain('📨');
    expect(doc).toContain('word-break:break-all');
  });
});

describe('frame navigation gate (Gitea #119)', () => {
  it('drops a sender meta refresh from the built document', () => {
    // The sanitizer runs on the body, so the ONLY `http-equiv` left in the
    // document must be the frame's own CSP meta.
    const doc = buildEmailFrame(
      '<p>Hi</p><meta http-equiv="refresh" content="0; url=https://attacker.example/opened?mid=1">',
      false,
    );
    const body = doc.slice(doc.indexOf('<body>'));
    expect(body).not.toContain('http-equiv');
    expect(body).not.toContain('<meta');
    expect(body).not.toContain('attacker.example');
    expect(body).toContain('<p>Hi</p>');
    expect(doc.match(/http-equiv/g)).toHaveLength(1);
    expect(doc).toContain('Content-Security-Policy');
  });
});
