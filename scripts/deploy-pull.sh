#!/bin/bash
# Pull-based auto-deploy for the mail host (Main).
#
# Installed as a systemd timer on the server (pigeon-deploy.timer, every 2
# minutes); safe to run by hand. When origin/main moved since the last
# DEPLOYED commit, it rebuilds the image and recreates the container. A flock
# prevents overlap; a clean exit when there is nothing to deploy keeps the log
# quiet.
set -euo pipefail
SRC=/opt/pigeon-src
LOG=/opt/pigeon/deploy.log
STATE=/opt/pigeon/deployed.commit
BRANCH=main

exec 9>/run/pigeon-deploy.lock
flock -n 9 || { echo "$(date -Is) skip: another deploy holds the lock" >> "$LOG"; exit 0; }

cd "$SRC"
git fetch origin "$BRANCH" 2>>"$LOG"
REMOTE=$(git rev-parse "origin/$BRANCH")
# Compare against the last commit that was DEPLOYED, not the checkout: a
# failed build leaves the checkout at the new commit, and comparing against
# HEAD would never retry it (found in production: a transient npm ci failure
# silenced every later timer run). The state file is written only after a
# successful recreate; a stale or missing file simply triggers a redeploy of
# whatever is already checked out.
DEPLOYED=$(cat "$STATE" 2>/dev/null || echo)
if [ "$DEPLOYED" = "$REMOTE" ]; then exit 0; fi

echo "$(date -Is) deploying ${DEPLOYED:-none} -> ${REMOTE:0:7}" >> "$LOG"
if [ -n "$DEPLOYED" ]; then
    git reset --hard "origin/$BRANCH" >>"$LOG" 2>&1
fi
# The webmail bundle lives in a separate Dockerfile target: the default
# target is binary-only (see docs/DEPLOY.md "The optional webmail bundle").
# A host serving the webmail UI must build the pigeon-webmail target with
# WITH_WEBMAIL=1, or `/` answers 404 with the API routes still alive.
docker build --network host --target pigeon-webmail --build-arg WITH_WEBMAIL=1 \
  -t pigeon-mail:local . >>"$LOG" 2>&1
/opt/pigeon/recreate.sh >>"$LOG" 2>&1
printf '%s\n' "$REMOTE" > "$STATE"
echo "$(date -Is) deployed $(git rev-parse --short HEAD)" >> "$LOG"
