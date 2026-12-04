#!/bin/bash
# Pull-based auto-deploy for the mail host (Main).
#
# Installed as a systemd timer on the server (pigeon-deploy.timer, every 2
# minutes); safe to run by hand. When origin/main moved since the deployed
# commit, it rebuilds the image and recreates the container. A flock prevents
# overlap; a clean exit when there is nothing to deploy keeps the log quiet.
set -euo pipefail
SRC=/opt/pigeon-src
LOG=/opt/pigeon/deploy.log
BRANCH=main

exec 9>/run/pigeon-deploy.lock
flock -n 9 || { echo "$(date -Is) skip: another deploy holds the lock" >> "$LOG"; exit 0; }

cd "$SRC"
git fetch origin "$BRANCH" 2>>"$LOG"
LOCAL=$(git rev-parse HEAD)
REMOTE=$(git rev-parse "origin/$BRANCH")
if [ "$LOCAL" = "$REMOTE" ]; then exit 0; fi

echo "$(date -Is) deploying ${LOCAL:0:7} -> ${REMOTE:0:7}" >> "$LOG"
git reset --hard "origin/$BRANCH" >>"$LOG" 2>&1
docker build --network host -t pigeon-mail:local . >>"$LOG" 2>&1
/opt/pigeon/recreate.sh >>"$LOG" 2>&1
echo "$(date -Is) deployed $(git rev-parse --short HEAD)" >> "$LOG"
