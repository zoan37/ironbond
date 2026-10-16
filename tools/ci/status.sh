#!/bin/sh
# Latest CI run on the CI box (or: status.sh N for the last N run names).
host=$(git config ci.host || echo beelink)
if [ -n "${1:-}" ]; then ssh "$host" "ls -t ci/logs | head -$1"; else ssh "$host" 'cat ci/latest/summary.txt'; fi
