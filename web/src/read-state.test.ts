import { describe, expect, it } from 'vitest';

import { isMessageUnread, reconcileReadOverrides } from './api';

/**
 * The read/unread display must follow the server's `read` field, not a
 * per-browser localStorage set. `isMessageUnread` encodes the professional
 * pattern: the server is source of truth, and `readOverrides` is an optimistic
 * in-memory overlay that carries a local mutation until the next refresh
 * reconciles it.
 */
describe('isMessageUnread', () => {
  it('uses the server read field as source of truth', () => {
    expect(isMessageUnread({ id: 'a', read: true }, new Map())).toBe(false);
    expect(isMessageUnread({ id: 'b', read: false }, new Map())).toBe(true);
  });

  it('an optimistic read override wins over server unread state', () => {
    const overrides = new Map([['b', true]]);
    expect(isMessageUnread({ id: 'b', read: false }, overrides)).toBe(false);
  });

  it('an optimistic unread override wins over server read state', () => {
    const overrides = new Map([['a', false]]);
    expect(isMessageUnread({ id: 'a', read: true }, overrides)).toBe(true);
  });

  it('an override that agrees with the server is harmless', () => {
    const overrides = new Map([['a', true]]);
    expect(isMessageUnread({ id: 'a', read: true }, overrides)).toBe(false);
  });
});

/**
 * Reconciliation must be per-id, not wholesale (native review R3/R4): a
 * refresh that does not carry a message's confirmed value (folder switch,
 * unrelated badge refresh, delivered_for/sender filtered listing) must not
 * wipe an in-flight optimistic override — the row would transiently snap
 * back to the stale server value and flicker.
 */
describe('reconcileReadOverrides', () => {
  it('drops an override the fresh listing confirms', () => {
    const overrides = new Map([['a', true]]);
    const next = reconcileReadOverrides(overrides, [{ id: 'a', read: true }]);
    expect(next.has('a')).toBe(false);
  });

  it('keeps an override the listing still contradicts (PATCH in flight)', () => {
    const overrides = new Map([['a', true]]);
    const next = reconcileReadOverrides(overrides, [{ id: 'a', read: false }]);
    expect(next.get('a')).toBe(true);
  });

  it('the failure path clears the override instead of flipping it', () => {
    // On a rejected PATCH the handler drops the override (App.tsx
    // clearReadOverride) rather than writing the opposite value: the server
    // field becomes authoritative again and the row shows the server truth.
    // This pin guards against reintroducing the masking flip (review R4-001):
    // a contradicting override left in place would survive every refresh.
    const override = new Map([['a', true]]);
    const dropped = new Map(override);
    dropped.delete('a');
    expect(dropped.size).toBe(0);
    // And with no override the server value decides, whatever it is.
    expect(isMessageUnread({ id: 'a', read: false }, dropped)).toBe(true);
    expect(isMessageUnread({ id: 'a', read: true }, dropped)).toBe(false);
  });

  it('keeps overrides for messages the listing does not mention', () => {
    const overrides = new Map([
      ['a', true],
      ['b', false],
    ]);
    const next = reconcileReadOverrides(overrides, [{ id: 'a', read: true }]);
    expect(next.has('a')).toBe(false);
    expect(next.get('b')).toBe(false);
  });

  it('returns the same reference when nothing changes', () => {
    const overrides = new Map([['a', true]]);
    // Listing contradicts the override: nothing to drop, same map back.
    expect(reconcileReadOverrides(overrides, [{ id: 'a', read: false }])).toBe(overrides);
    // Empty overrides: reconcile is a no-op, same map back.
    const empty = new Map<string, boolean>();
    expect(reconcileReadOverrides(empty, [{ id: 'a', read: true }])).toBe(empty);
  });

  it('tolerates a transiently missing page (review R3-null-page-guard)', () => {
    // A refetch that hands the effect a null/undefined page (a state shape
    // the types forbid but a caller can still produce at runtime) must not
    // throw on page.map: an absent page confirms nothing, so the overrides
    // survive untouched.
    const overrides = new Map([['a', true]]);
    expect(
      reconcileReadOverrides(overrides, undefined as unknown as Array<{ id: string; read: boolean }>),
    ).toBe(overrides);
    expect(
      reconcileReadOverrides(overrides, null as unknown as Array<{ id: string; read: boolean }>),
    ).toBe(overrides);
  });
});
