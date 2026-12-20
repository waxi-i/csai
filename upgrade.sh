#!/usr/bin/env bash
# Disabled in the csai fork.
#
# The original script downloaded an upstream tarball over rsync --delete with no
# checksum or signature check. On a fork that overwrites local changes (internal/,
# cmd/, web/, runtime/ are not excluded) and it can be pointed at any tag.
#
# Upgrade paths for csai:
#   - Docker:    docker compose build && docker compose up -d
#   - Source:    git pull --ff-only && go build -o csai ./cmd/server
#   - In-app:    Settings -> Update (tracks update.repo; refuses diverged trees)
set -euo pipefail
echo "upgrade.sh is disabled in this fork; see the comment at the top of this file." >&2
exit 1
