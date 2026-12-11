#!/usr/bin/env bash
# Self-test for install.sh's master-key layout step (Gitea #147).
#
# A re-run must keep an EXISTING master key root-owned with the service group at
# 0640 — the layout the startup check accepts (Gitea #94) — instead of chowning
# it to the service account at 0600, and it must log the change it made.
#
# The fixture lives in a throwaway directory: no /etc/pigeon, no service user, no
# production data is read or written. Ownership needs root, so the test re-executes
# itself under fakeroot when it is not root; where neither is available it asserts
# the exact chown the step issues plus the real chmod result, and says so.
#
# Run: bash scripts/test-install.sh
set -euo pipefail

TOP="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
readonly INSTALL="${TOP}/install.sh"

# Re-exec under fakeroot (which fakes uid 0 and file ownership) unless this shell
# is really root. The whole run has to be inside the session: a faked chown is
# only visible to processes in it.
if [[ "${EUID}" -ne 0 && "${PIGEON_INSTALL_TEST_FAKEROOT:-0}" != "1" ]]; then
    if command -v fakeroot >/dev/null 2>&1; then
        PIGEON_INSTALL_TEST_FAKEROOT=1 fakeroot -- "${BASH}" "${BASH_SOURCE[0]}" "$@"
        exit $?
    fi
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# The documented container layout: uid/gid 10001 is the gid the process runs as,
# so `root:10001` `0640` passes the startup check.
readonly SERVICE_GID="10001"

fail() {
    printf '✗ test-install: %s\n' "$*" >&2
    exit 1
}
ok() { printf '==> %s\n' "$*"; }

# Source install.sh's helpers (the PIGEON_INSTALL_SOURCE_ONLY guard stops it
# before the first side effect) and run the layout step on the fixture.
readonly LAYOUT_SCRIPT='export PIGEON_INSTALL_SOURCE_ONLY=1
source "$1" || exit 1
shift
ensure_master_key_layout "$@"'

run_layout() { # <key-file> <group>; prints the step's log
    local key="$1" group="$2"
    if [[ -z "${STUB_CHOWN:-}" ]]; then
        bash -c "$LAYOUT_SCRIPT" _ "$INSTALL" "$key" "$group"
    else
        # No way to become root here: capture the chown the step issues and let
        # the real chmod run (the fixture belongs to this user).
        mkdir -p "$WORK/bin"
        cat >"$WORK/bin/chown" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >"${CHOWN_CAPTURE:?}"
STUB
        chmod +x "$WORK/bin/chown"
        PATH="$WORK/bin:${PATH}" CHOWN_CAPTURE="$WORK/chown.log" \
            bash -c "$LAYOUT_SCRIPT" _ "$INSTALL" "$key" "$group"
    fi
}

STUB_CHOWN=""
[[ "${EUID}" -eq 0 ]] || STUB_CHOWN=1
[[ -n "$STUB_CHOWN" ]] && ok "no root and no fakeroot: asserting the issued chown and the real mode"

# --- fixture: an existing key, as a re-run finds it ------------------------
key="${WORK}/master.key"
openssl rand -hex 32 >"$key"
chmod 0600 "$key"
before="$(stat -c '%u:%g %a' -- "$key")"

log="$(run_layout "$key" "$SERVICE_GID")"
printf '%s\n' "$log"

# 1) The step logs the layout of the key it touched (the operator must see it).
#    The post-state it prints is measured, so only the root/fakeroot branch below
#    can require the root-owned one: the stub branch runs as the caller.
[[ "$log" == *"master key layout"* ]] || fail "the layout step logged nothing: ${log}"
[[ "$log" == *"${key}"* ]] || fail "the log line does not name the key file: ${log}"

# 2) Mode 0640: the startup check accepts root:<service gid> 0640.
mode="$(stat -c '%a' -- "$key")"
[[ "$mode" == "640" ]] || fail "mode is ${mode}, expected 640"

owner="$(stat -c '%u' -- "$key")"
group="$(stat -c '%g' -- "$key")"

# 3) Root-owned with the service gid — or, where the chown can only be stubbed,
#    the issued command plus a truthful (non-root) log line.
if [[ -z "$STUB_CHOWN" ]]; then
    [[ "$log" == *"-> 0:${SERVICE_GID} 640"* ]] ||
        fail "the log line does not state the new layout: ${log}"
    [[ "$owner" == "0" ]] || fail "owner uid is ${owner}, expected 0 (root)"
    [[ "$group" == "$SERVICE_GID" ]] || fail "group gid is ${group}, expected ${SERVICE_GID}"
    ok "existing key kept root:${SERVICE_GID} 0640 (was ${before})"
else
    [[ -f "$WORK/chown.log" ]] || fail "the step issued no chown"
    grep -qxF -- "root:${SERVICE_GID} -- ${key}" "$WORK/chown.log" ||
        fail "the step chowned to '$(cat "$WORK/chown.log")', expected root:${SERVICE_GID}"
    # Without a real chown the fixture keeps the caller's ownership, and the log
    # has to say so instead of claiming a root layout it did not produce.
    [[ "$log" == *"-> ${owner}:${group} ${mode}"* ]] ||
        fail "the log line must report the measured layout: ${log}"
    ok "issued chown root:${SERVICE_GID} and chmod 0640 (ownership asserted from the command, mode ${mode} verified)"
fi

# 4) Wiring: the re-run branch must go through the helper, and the service-owned
#    0600 chown must survive only on the fresh-install path.
grep -qF 'ensure_master_key_layout "$KEY_FILE" "$SERVICE_USER"' "$INSTALL" ||
    fail "the existing-key branch does not call ensure_master_key_layout"
fresh_chowns="$(grep -cF 'chown "${SERVICE_USER}:${SERVICE_USER}" "$KEY_FILE"' "$INSTALL" || true)"
[[ "$fresh_chowns" == "1" ]] ||
    fail "expected exactly one service-owned chown (the fresh-install path), found ${fresh_chowns}"

ok "install.sh master-key layout self-test passed"
