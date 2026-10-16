#!/bin/sh
# wait.sh SHA: block until that commit's CI run is done (up to 2 h), print its
# summary, and exit with its status. Used by the laptop's pre-push notifier.
s=$HOME/ci/status/$1
i=0
while [ $i -lt 7200 ]; do
    if [ -f "$s" ] && read -r rc id <"$s" && [ "$rc" != running ]; then
        tail -25 "$HOME/ci/logs/$id/summary.txt"
        exit "$rc"
    fi
    sleep 5
    i=$((i + 5))
done
echo "timed out waiting for CI on $1"
exit 98
