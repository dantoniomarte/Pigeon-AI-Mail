#!/usr/bin/env bash
# Self-test for the private-name gate: proves the email-domain blind spot and
# the DNS-case blind spot stay closed. Builds a throwaway git repo with a
# fixture digest list and tracked files, runs the real checker, and asserts the
# outcomes.
#
# It also self-tests the secret scan in scripts/verify-clean.sh: Pigeon's own
# credential shapes (`pk_` API keys, `whsec_` webhook secrets) must be caught,
# while text that merely mentions the prefixes must not. The tokens are built at
# runtime so this tracked file never contains a literal key-shaped string.
#
# The blind spot (fixed): TOKEN_RE treats `user@blocked.example` as ONE
# token, so the dot-suffix candidates were only `user@blocked.example` and
# `example` — the bare domain digest never matched. An email whose domain
# is blocked must fail the gate.
#
# The case blind spot (fixed): the gate hashed each candidate as typed, so a
# blocked domain re-introduced in different casing (`Blocked.Example`) never
# matched a digest stored for the lowercase form. DNS names and email domains
# are case-insensitive; the gate now hashes the lowercased form too.
set -euo pipefail
TOP="$(git rev-parse --show-toplevel)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# Fixture: a blocked domain whose digest uses the same salt as the real gate.
SALT="pigeon-private-2026-11"
BLOCKED_DOMAIN="blocked.example"
DIGEST="$(python3 -c "import hashlib; print(hashlib.sha256('$SALT$BLOCKED_DOMAIN'.encode()).hexdigest())")"

git -C "$WORK" init -q
git -C "$WORK" config user.email self@test.local
git -C "$WORK" config user.name selftest
mkdir -p "$WORK/scripts"
cp "$TOP/scripts/check_private_names.py" "$WORK/scripts/"
printf '%s  # fixture blocked domain\n' "$DIGEST" > "$WORK/scripts/private-names.sha256"

# Case 1 (the blind spot): an email whose DOMAIN is blocked must fail.
echo 'contact user@blocked.example for details' > "$WORK/leak.txt"
git -C "$WORK" add leak.txt scripts/
git -C "$WORK" commit -qm fixture
if (cd "$WORK" && python3 scripts/check_private_names.py >/dev/null 2>&1); then
  echo "✗ self-test: gate PASSED a blocked-domain email (the @-tokenization blind spot is back)" >&2
  exit 1
fi

# Case 2: the bare blocked domain (no email) must also fail.
git -C "$WORK" rm -q leak.txt
echo 'see blocked.example docs' > "$WORK/leak2.txt"
git -C "$WORK" add leak2.txt
git -C "$WORK" commit -qm fixture2
if (cd "$WORK" && python3 scripts/check_private_names.py >/dev/null 2>&1); then
  echo "✗ self-test: gate PASSED a bare blocked domain" >&2
  exit 1
fi

# Case 3: clean content must pass (no false positive on ordinary emails).
git -C "$WORK" rm -q leak2.txt
echo 'nothing private here: user@example.net' > "$WORK/clean.txt"
git -C "$WORK" add clean.txt
git -C "$WORK" commit -qm clean
(cd "$WORK" && python3 scripts/check_private_names.py >/dev/null)

# Case 4 (the case blind spot): the blocked domain in different casing must
# fail. The fixture digest is the LOWERCASE form, exactly like an operator's
# stored digests — DNS names are case-insensitive, so `Blocked.Example` is the
# same private name.
git -C "$WORK" rm -q clean.txt
echo 'contact user@Blocked.Example for details' > "$WORK/leak3.txt"
git -C "$WORK" add leak3.txt
git -C "$WORK" commit -qm fixture3
if (cd "$WORK" && python3 scripts/check_private_names.py >/dev/null 2>&1); then
  echo "✗ self-test: gate PASSED a blocked domain in different casing (the DNS-case blind spot is back)" >&2
  exit 1
fi

# Case 5: a Pigeon API key (`pk_` + 43 base64url chars) in a tracked file must
# fail the real gate's secret scan. The token is generated at runtime, so no
# literal key material lives in this file.
masked_token() {
  # $1 = prefix (pk_ or whsec_), $2 = fill character; prints prefix + 43 chars.
  local prefix="$1" fill="$2" out="" i
  for i in {1..43}; do out+="$fill"; done
  printf '%s%s\n' "$prefix" "$out"
}

git -C "$WORK" rm -q leak3.txt
masked_token 'pk_' A > "$WORK/leak4.txt"
git -C "$WORK" add leak4.txt
git -C "$WORK" commit -qm fixture4
rc=0
(cd "$WORK" && bash "$TOP/scripts/verify-clean.sh" secrets >/dev/null 2>&1) || rc=$?
case "$rc" in
  1) ;;
  0) echo "✗ self-test: secret scan PASSED a file holding a pk_ API key" >&2; exit 1 ;;
  *) echo "✗ self-test: secret scan could not verify (exit ${rc})" >&2; exit 1 ;;
esac

# Case 6: a webhook signing secret (`whsec_` + 43) must fail the same scan.
git -C "$WORK" rm -q leak4.txt
masked_token 'whsec_' B > "$WORK/leak5.txt"
git -C "$WORK" add leak5.txt
git -C "$WORK" commit -qm fixture5
rc=0
(cd "$WORK" && bash "$TOP/scripts/verify-clean.sh" secrets >/dev/null 2>&1) || rc=$?
case "$rc" in
  1) ;;
  0) echo "✗ self-test: secret scan PASSED a file holding a whsec_ webhook secret" >&2; exit 1 ;;
  *) echo "✗ self-test: secret scan could not verify (exit ${rc})" >&2; exit 1 ;;
esac

# Case 7 (negative control): prose that only names the prefixes is not a secret,
# so the scan must stay green and the cases above are not matching everything.
git -C "$WORK" rm -q leak5.txt
echo 'API keys look like pk_ plus 43 base64url characters; webhook secrets use whsec_ too.' > "$WORK/clean2.txt"
git -C "$WORK" add clean2.txt
git -C "$WORK" commit -qm clean2
rc=0
(cd "$WORK" && bash "$TOP/scripts/verify-clean.sh" secrets >/dev/null 2>&1) || rc=$?
if [ "$rc" -ne 0 ]; then
  echo "✗ self-test: secret scan flagged prefix-only prose (false positive, exit ${rc})" >&2
  exit 1
fi

echo "✓ gate self-test green (private names + credential shapes)"
