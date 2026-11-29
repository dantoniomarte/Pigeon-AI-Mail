import { describe, expect, it } from 'vitest';

import { isMessageUnread } from './api';

/**
 * The read/unread display must follow the server's `read` field, not a
 * per-browser localStorage set. The bug: a message the server knew was read
 * showed as unread on any device whose localStorage had not recorded it.
 *
 * `isMessageUnread` encodes the professional pattern: the server is source of
 * truth, and `readOverrides` is an optimistic in-memory overlay that carries
 * a local mutation until the next refresh reconciles it.
 */
describe('isMessageUnread', () => {
  it('uses the server read field as source of truth', () => {
    expect(isMessageUnread({ id: 'a', read: true }, new Map())).toBe(false);
    expect(isMessageUnread({ id: 'b', read: false }, new Map())).toBe(true);
  });

  it('an optimistic read override wins over server unread state', () => {
    // The user just opened the row; the PATCH is in flight but the listing
    // still carries read: false. The override must show it as read.
    const overrides = new Map([['b', true]]);
    expect(isMessageUnread({ id: 'b', read: false }, overrides)).toBe(false);
  });

  it('an optimistic unread override wins over server read state', () => {
    // The user marked unread; the PATCH is in flight but the listing still
    // carries read: true. The override must show it as unread.
    const overrides = new Map([['a', false]]);
    expect(isMessageUnread({ id: 'a', read: true }, overrides)).toBe(true);
  });

  it('an override that agrees with the server is harmless', () => {
    const overrides = new Map([['a', true]]);
    expect(isMessageUnread({ id: 'a', read: true }, overrides)).toBe(false);
  });
});
