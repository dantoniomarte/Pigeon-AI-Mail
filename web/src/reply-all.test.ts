import { describe, expect, it } from 'vitest';
import { replyAllTargets } from './App';
import type { MessageDetail } from './api';

describe('replyAllTargets', () => {
  it('targets the sender plus captured header recipients, cc on its own line', () => {
    const message = {
      from_addr: 'Dana <dana@example.org>',
      to: ['carol@example.com'],
      header_to: ['carol@example.net', 'alice@example.net', 'bob@example.net'],
      header_cc: ['dana@example.org', 'erin@example.net'],
    } as MessageDetail;

    const targets = replyAllTargets(message, 'carol@example.com');

    // The sender lands on `to`, header To/Cc recipients follow in header order.
    expect(targets.to).toEqual([
      'dana@example.org',
      'carol@example.net',
      'alice@example.net',
      'bob@example.net',
    ]);
    expect(targets.cc).toEqual(['erin@example.net']);
  });

  it('excludes the users own address case-insensitively and dedups', () => {
    const message = {
      from_addr: 'dana@example.org',
      to: ['CAROL@example.com'],
      header_to: ['Dana@Example.ORG', 'dana@example.org', 'carol@example.net'],
      header_cc: ['CAROL@example.com'],
    } as unknown as MessageDetail;

    const targets = replyAllTargets(message, 'carol@example.com');

    // Own address (either case, either line) never comes back; the duplicated
    // sender appears once.
    expect(targets.to).toEqual(['dana@example.org', 'carol@example.net']);
    expect(targets.cc).toEqual([]);
  });

  it('falls back to the envelope to list when the server captured no headers', () => {
    const message = {
      from_addr: 'dana@example.org',
      to: ['carol@example.com', 'frank@example.net'],
    } as MessageDetail;

    const targets = replyAllTargets(message, 'carol@example.com');

    expect(targets.to).toEqual(['dana@example.org', 'frank@example.net']);
    expect(targets.cc).toEqual([]);
  });

  it('returns only the sender for a plain one-to-one message', () => {
    const message = {
      from_addr: 'dana@example.org',
      to: ['carol@example.com'],
    } as MessageDetail;

    const targets = replyAllTargets(message, 'carol@example.com');

    expect(targets.to).toEqual(['dana@example.org']);
    expect(targets.cc).toEqual([]);
  });
});
