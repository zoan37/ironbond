#!/bin/bash
# CI runner on the build box (installed as ~/ci/run.sh by tools/ci/setup.sh).
#   run.sh queue     run every commit the post-receive hook queued, oldest first
#   run.sh nightly   the long run (fuzzing for hours) on main's tip
# One run at a time. The work tree is reused (incremental builds); each run gets its
# own log directory, ~/ci/logs/<time>-<sha>-<mode>/, with summary.txt on top.
set -u
CI=$HOME/ci
BARE=$CI/clearsign-wallet.git
exec 9>"$CI/lock"
flock 9
export FUZZ_HOURS=${FUZZ_HOURS:-1}  # nightly: 1 h per fuzz target (3 h total)
export VECENV=$CI/venv/vec TVLENV=$CI/venv/tvl CORPUS=$CI/corpus IDF_PATH=$HOME/esp/esp-idf-v6.0.2 ANVIL=$CI/bin/anvil WC_ORACLE=$CI/wc-oracle

run_one() {  # run_one SHA MODE
    local sha=$1 mode=$2 id logs rc
    id=$(date +%Y%m%d-%H%M%S)-${sha:0:8}-$mode
    logs=$CI/logs/$id
    mkdir -p "$logs" "$CI/status"
    echo "running $id" >"$CI/status/$sha"
    if git -C "$CI/work" fetch -q "$BARE" '+refs/heads/*:refs/remotes/ci/*' &&
        git -C "$CI/work" checkout -q -f "$sha"; then
        LOGS=$logs nice -n 10 "$CI/work/tools/ci.sh" "$mode" >"$logs/summary.txt" 2>&1
        rc=$?
    else
        echo "checkout of $sha failed" >"$logs/summary.txt"
        rc=99
    fi
    ln -sfn "$logs" "$CI/latest"
    echo "$rc $id" >"$CI/status/$sha"  # ci/wait.sh watches for this
}

case ${1:-queue} in
queue)
    while :; do
        next=$(ls -tr "$CI/queue" 2>/dev/null | head -1)
        [ -n "$next" ] || break
        mv "$CI/queue/$next" "$CI/done/$next"
        run_one "$next" quick
    done
    ;;
nightly)
    run_one "$(git -C "$BARE" rev-parse refs/heads/main)" nightly
    ;;
esac
