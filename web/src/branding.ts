/**
 * The name the webmail brands itself with.
 *
 * Precedence (org-domain isolation, Fix 2): the organization the account belongs
 * to wins, because that is the tenant whose mail this is; the host's display name
 * (`GET /v1/instance`, `PIGEON_INSTANCE_NAMES`) is the fallback for an account
 * that belongs to no organization. A blank name never wins, and `null` means "no
 * name configured": the caller then keeps the default `Pigeon Mail` wordmark.
 */
export function brandingName(
  orgName: string | null | undefined,
  hostDisplayName: string | null | undefined,
): string | null {
  const organization = orgName?.trim() ?? '';
  if (organization.length > 0) {
    return organization;
  }
  const instance = hostDisplayName?.trim() ?? '';
  return instance.length > 0 ? instance : null;
}
