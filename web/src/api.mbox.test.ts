import { describe, expect, it } from 'vitest';

import { mboxEscapeBytes } from './api';

/** The server's pigeon_api::mime::mbox_escape_bytes, mirrored for drift pins. */
function rustMboxEscapeBytes(document: Uint8Array): Uint8Array {
  // Mirrors the server's empty guard (mime.rs).
  if (document.length === 0) {
    return new Uint8Array(0);
  }
  const out: number[] = [];
  let lineStart = 0;
  for (let index = 0; index <= document.length; index += 1) {
    const atEnd = index === document.length;
    if (atEnd || document[index] === 0x0a) {
      const line = document.subarray(lineStart, index);
      let depth = 0;
      while (depth < line.length && line[depth] === 0x3e) {
        depth += 1;
      }
      const rest = line.subarray(depth);
      const isFrom =
        rest.length >= 5 &&
        rest[0] === 0x46 &&
        rest[1] === 0x72 &&
        rest[2] === 0x6f &&
        rest[3] === 0x6d &&
        rest[4] === 0x20;
      if (isFrom) {
        out.push(0x3e);
      }
      for (const byte of line) {
        out.push(byte);
      }
      if (atEnd && out[out.length - 1] !== 0x0a) {
        out.push(0x0a);
      }
      if (!atEnd) {
        out.push(0x0a);
      }
      lineStart = index + 1;
    }
  }
  return new Uint8Array(out);
}

describe('mboxEscapeBytes (client twin of the server escape)', () => {
  it('matches the Rust escape on every line shape', () => {
    const cases: Uint8Array[] = [
      new TextEncoder().encode('From the top.\r\n>From quoted.\r\n>>From nested.\r\nFrom: untouched\r\ntail'),
      new TextEncoder().encode(''),
      new TextEncoder().encode('no trailing newline From x'),
      new TextEncoder().encode('lone cr\rtail'),
      new TextEncoder().encode('From:\r\n>From:\r\n'),
      new Uint8Array([0x65, 0x73, 0x70, 0x61, 0xf1, 0x6f, 0x6c, 0x0d, 0x0a]),
    ];
    for (const input of cases) {
      expect(Array.from(mboxEscapeBytes(input))).toEqual(Array.from(rustMboxEscapeBytes(input)));
    }
  });

  it('escapes every line-initial From_ so readers never split mid-body', () => {
    const escaped = new TextDecoder().decode(
      mboxEscapeBytes(new TextEncoder().encode('From x\r\n>From y\r\n')),
    );
    expect(escaped).toBe('>From x\r\n>>From y\r\n');
  });

  it('round-trips 8-bit bytes unchanged', () => {
    const latin1 = new Uint8Array([0x65, 0x73, 0x70, 0x61, 0xf1, 0x6f, 0x6c, 0x0d, 0x0a]);
    expect(Array.from(mboxEscapeBytes(latin1))).toEqual([0x65, 0x73, 0x70, 0x61, 0xf1, 0x6f, 0x6c, 0x0d, 0x0a]);
  });
});

/**
 * Gitea #47: the escape used to transpose every document through a `number[]`
 * (~8 bytes per output byte plus growth slack, so a 25 MB message transiently
 * cost 200-350 MB before the Uint8Array copy). It now counts the escaped length
 * first and writes into one right-sized Uint8Array.
 *
 * The allocation itself is not observable from a test: what these pins prove is
 * that the rewrite is byte-identical to the escaping the server implements. The
 * peak-memory bound (about 2x the output size per document, count pass plus
 * write pass) is verified by reading the implementation — a mutation that
 * reintroduces the `number[]` intermediate keeps every test here green, which
 * is stated rather than papered over.
 */
describe('mboxEscapeBytes golden bytes (Gitea #47)', () => {
  /** Captured from the pre-rewrite implementation; the rewrite must not move it. */
  const GOLDEN_FIXTURE = new TextEncoder().encode(
    'From sender@example.com Mon Jan  1 00:00:00 2026\r\n' +
      '>From quoted\r\n' +
      '>>From nested\r\n' +
      '>>>From deeper\r\n' +
      'From: header line\r\n' +
      'Fromage is not From_\r\n' +
      'From\tnot a space\r\n' +
      'body with lone CR\rinside\r\n' +
      'From trailing without newline',
  );
  const GOLDEN_OUTPUT =
    '>From sender@example.com Mon Jan  1 00:00:00 2026\r\n' +
    '>>From quoted\r\n' +
    '>>>From nested\r\n' +
    '>>>>From deeper\r\n' +
    'From: header line\r\n' +
    'Fromage is not From_\r\n' +
    'From\tnot a space\r\n' +
    'body with lone CR\rinside\r\n' +
    '>From trailing without newline\n';

  it('produces exactly the pinned bytes for every escape case', () => {
    const escaped = mboxEscapeBytes(GOLDEN_FIXTURE);
    // ASCII in, ASCII out: comparing the encoded bytes is byte equality, not a
    // text comparison that could hide a transposed byte.
    expect(Array.from(escaped)).toEqual(Array.from(new TextEncoder().encode(GOLDEN_OUTPUT)));
    // One `>` per From_ line (five of them), plus the terminator the document
    // did not have.
    expect(escaped.byteLength).toBe(GOLDEN_FIXTURE.byteLength + 6);
  });

  it('pins the terminator it adds to a document that already ends in LF', () => {
    // `From only`, a blank line, then an 8-bit byte: the escaped form must keep
    // the existing LF terminator (never a second one) and pass 0xF1 through.
    const document = new Uint8Array([
      0x46, 0x72, 0x6f, 0x6d, 0x20, 0x6f, 0x6e, 0x6c, 0x79, 0x0a, 0x0a, 0x65, 0x73, 0x70, 0xf1, 0x6f, 0x6c, 0x0a,
    ]);
    expect(Array.from(mboxEscapeBytes(document))).toEqual([
      0x3e, 0x46, 0x72, 0x6f, 0x6d, 0x20, 0x6f, 0x6e, 0x6c, 0x79, 0x0a, 0x0a, 0x65, 0x73, 0x70, 0xf1, 0x6f, 0x6c,
      0x0a,
    ]);
  });

  it('agrees with the Rust-mirror reference on generated documents', () => {
    // The two-pass rewrite can only break in one place: the counting pass
    // disagreeing with the writing pass. Random documents over the bytes that
    // matter (LF, `>`, `From `) against the reference implementation pin that.
    let seed = 0x9e3779b9;
    const next = (): number => {
      seed = (seed * 1664525 + 1013904223) >>> 0;
      return seed;
    };
    const alphabet = [0x0a, 0x0a, 0x0a, 0x3e, 0x46, 0x72, 0x6f, 0x6d, 0x20, 0x0d, 0xf1];
    for (let round = 0; round < 250; round += 1) {
      const length = next() % 24;
      const document = new Uint8Array(length);
      for (let index = 0; index < length; index += 1) {
        document[index] = alphabet[next() % alphabet.length] ?? 0x0a;
      }
      expect(Array.from(mboxEscapeBytes(document))).toEqual(Array.from(rustMboxEscapeBytes(document)));
    }
  });

  it('returns a Uint8Array view of its own output', () => {
    const escaped = mboxEscapeBytes(new TextEncoder().encode('From x\n'));
    expect(escaped).toBeInstanceOf(Uint8Array);
    expect(new TextDecoder().decode(escaped)).toBe('>From x\n');
  });
});
