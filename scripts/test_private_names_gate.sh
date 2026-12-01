#!/usr/bin/env bash
# Self-test for the private-name gate: proves the email-domain blind spot and
# the DNS-case blind spot stay closed. Builds a throwaway git repo with a
# fixture digest list and tracked files, runs the real checker, and asserts the
# outcomes.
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

echo "✓ private-name gate self-test green"
