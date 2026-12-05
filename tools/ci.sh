#!/bin/bash
# Every check the project has, in one place, so a laptop run and a CI run are the
# same thing. Each step logs to $LOGS/<step>.log and prints PASS / FAIL / SKIP; the
# exit status is the number of failed steps.
#   tools/ci.sh             quick: every check, fuzzing 60 s per target (~5 min on 16 cores)
#   tools/ci.sh nightly     the same, with FUZZ_HOURS (default 2) of fuzzing per target
# A step whose tool is missing is reported as SKIP, never silently passed:
#   VECENV    virtualenv with the test oracles (embit, solders, unicorn; see docs/ci.md)
#   TVLENV    virtualenv with Tropic Square's ts-tvl (the TROPIC01 model)
#   IDF_PATH  ESP-IDF (default ~/esp/esp-idf-v6.0.2)
#   CORPUS    where fuzz corpora persist between runs (default build/fuzz)
#   LOGS      where step logs go (default build/ci-logs)
#   ANVIL     Foundry's anvil, for the Ethereum mainnet-fork test (default: anvil on PATH)
#   WC_ORACLE WalletConnect's SDK (npm ci of tools/ci/wc-oracle), for the WalletConnect tests
set -u
mode=${1:-quick}
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root" || exit 99
LOGS=${LOGS:-build/ci-logs}
CORPUS=${CORPUS:-build/fuzz}
: "${IDF_PATH:=$HOME/esp/esp-idf-v6.0.2}"
VPY=${VECENV:+$VECENV/bin/python}
JOBS=$(nproc)
mkdir -p "$LOGS" "$CORPUS"
fails=0
summary=()

run() {  # run NAME COMMAND...
    local name=$1 t0=$SECONDS r
    shift
    "$@" >"$LOGS/$name.log" 2>&1
    case $? in
    0) r=PASS ;;
    77) r=SKIP ;;  # the test itself found a prerequisite missing (its log says which)
    *) r=FAIL fails=$((fails + 1)) ;;
    esac
    summary+=("$(printf '%-4s %-20s %5ss' "$r" "$name" $((SECONDS - t0)))")
    echo "${summary[-1]}"
}
skip() {  # skip NAME REASON
    summary+=("$(printf 'SKIP %-20s %s' "$1" "$2")")
    echo "${summary[-1]}"
}

# ---- steps --------------------------------------------------------------------------------

tests() {
    cmake -S firmware/tests -B build/tests ${TVLENV:+-DTVL_VENV=$TVLENV} &&
        cmake --build build/tests -j"$JOBS" && ctest --test-dir build/tests --output-on-failure -j4
}
host() { cmake -S firmware/ports/host -B build/host && cmake --build build/host -j"$JOBS"; }
u585() {
    cmake -S firmware/ports/stm32u585 -B build/u585 \
        -DCMAKE_TOOLCHAIN_FILE=firmware/ports/stm32u585/toolchain-arm.cmake \
        -DIRONBOND_ALLOW_TEST_BOOT_KEYS=ON &&
        cmake --build build/u585 -j"$JOBS" && tools/check_firmware.sh build/u585/ironbond-u585.elf &&
        arm-none-eabi-size build/u585/ironbond-u585.elf
}
repro() { tools/repro_build.sh build/repro; }
esp() {
    # shellcheck disable=SC1091
    source "$IDF_PATH/export.sh" >/dev/null &&
        idf.py -C firmware/ports/esp32s3 build &&
        tools/check_firmware.sh firmware/ports/esp32s3/build/ironbond-dev.elf
}
fuzz() {
    local secs=$1
    CC=clang cmake -S firmware/fuzz -B build/fuzz && cmake --build build/fuzz -j"$JOBS" &&
        python3 tools/gen_fuzz_corpus.py build/fuzz/seeds || return 1
    local t ok=0
    for t in host frames evm; do
        mkdir -p "$CORPUS/corpus-$t"
        local extra=()
        [ "$t" = host ] && extra=(-max_len=2048 -fork=$((JOBS / 2)) -ignore_crashes=0)
        echo "== fuzz_$t: ${secs}s"
        build/fuzz/fuzz_"$t" "$CORPUS/corpus-$t" build/fuzz/seeds/"$t" -max_total_time="$secs" \
            -artifact_prefix="$LOGS/fuzz-$t-" -print_final_stats=1 "${extra[@]}" || ok=1
    done
    return $ok
}

# ---- run ----------------------------------------------------------------------------------

echo "ironbond CI ($mode) at $(git rev-parse --short HEAD 2>/dev/null) on $(hostname)"
run vendor python3 tools/vendor.py verify
run tests tests
[ -n "${TVLENV:-}" ] || skip tropic01_model "no TVLENV: TROPIC01 model test not run"
command -v valgrind >/dev/null || skip constant_time "no valgrind: constant-time test not run"
run host host
run sim_protocol python3 tools/sim_protocol_test.py
run sim_pq python3 tools/pq_sim_test.py
run sim_monero python3 tools/xmr_sim_test.py
if [ -n "$VPY" ]; then
    run sim_bitcoin "$VPY" tools/btc_sim_test.py
    run sim_solana "$VPY" tools/sol_sim_test.py
else
    skip sim_bitcoin "no VECENV"
    skip sim_solana "no VECENV"
fi
if command -v monerod >/dev/null && [ -n "$VPY" ]; then
    run xmr_regtest "$VPY" tools/xmr_regtest_test.py
    run xmr_spend "$VPY" tools/xmr_spend_regtest_test.py
else
    skip xmr_regtest "no monerod or VECENV"
    skip xmr_spend "no monerod or VECENV"
fi
if command -v bitcoind >/dev/null; then
    run btc_regtest python3 tools/btc_regtest_test.py
else
    skip btc_regtest "no bitcoind"
fi
if command -v chromium >/dev/null || command -v google-chrome-stable >/dev/null; then
    run browser node extension/test/browser.test.mjs
    if [ -n "${WC_ORACLE:-}" ]; then
        run walletconnect sh -c 'node extension/test/walletconnect.interop.test.mjs && node extension/test/walletconnect.browser.test.mjs'
    else
        skip walletconnect "no WC_ORACLE (WalletConnect SDK)"
    fi
    if command -v "${ANVIL:-anvil}" >/dev/null; then
        run eth_mainnet_fork env ANVIL="${ANVIL:-anvil}" node extension/test/anvil.test.mjs
    else
        skip eth_mainnet_fork "no anvil"
    fi
else
    skip browser "no chromium"
fi
if command -v arm-none-eabi-gcc >/dev/null; then
    run u585 u585
    run repro repro
    if [ -n "$VPY" ]; then run faultsim "$VPY" tools/faultsim.py; else skip faultsim "no VECENV"; fi
else
    skip u585 "no arm-none-eabi-gcc"
fi
if [ -f "$IDF_PATH/export.sh" ]; then
    run esp32s3 esp
    run qemu bash tools/qemu_test.sh
else
    skip esp32s3 "no ESP-IDF at $IDF_PATH"
fi
if command -v clang >/dev/null; then
    if [ "$mode" = nightly ]; then
        run fuzz fuzz $((${FUZZ_HOURS:-2} * 3600))
    else
        run fuzz fuzz 60
    fi
else
    skip fuzz "no clang"
fi

echo
echo "== summary ($mode, $(git rev-parse --short HEAD 2>/dev/null))"
printf '%s\n' "${summary[@]}"
grep -h '^ok .*\.bin ' "$LOGS/repro.log" 2>/dev/null | awk '{print "u585 image " $2 " sha256 " $3 " (reproducible)"}'
echo "$fails step(s) failed"
exit "$fails"
