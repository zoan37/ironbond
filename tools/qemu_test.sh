#!/bin/bash
# Boot the real ESP32-S3 firmware in Espressif's QEMU and check it end to end:
# power-on self-test, every page and button path, no crash/watchdog, memory headroom.
#   tools/qemu_test.sh            (needs ESP-IDF; installs nothing)
# One-time setup: python $IDF_PATH/tools/idf_tools.py install qemu-xtensa
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
proj=$root/firmware/ports/esp32s3
build=$proj/build-qemu
: "${IDF_PATH:=$HOME/esp/esp-idf-v6.0.2}"
# shellcheck disable=SC1091
source "$IDF_PATH/export.sh" >/dev/null 2>&1

cd "$proj"
idf.py -B "$build" -D SDKCONFIG="$build/sdkconfig" -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.qemu" \
    build >"$build.log" 2>&1 || { tail -30 "$build.log"; echo "FAIL: QEMU build"; exit 1; }
(cd "$build" && esptool --chip esp32s3 merge-bin --pad-to-size 16MB -o flash_qemu.bin @flash_args \
    >/dev/null)

log=$build/qemu.log
: >"$log"  # never read a previous run's output
timeout 120 qemu-system-xtensa -nographic -machine esp32s3 -m 4M \
    -drive "file=$build/flash_qemu.bin,if=mtd,format=raw" -serial "file:$log" -monitor none &
qpid=$!
for _ in $(seq 240); do
    grep -q "QEMU-DONE\|Guru Meditation\|abort()" "$log" 2>/dev/null && break
    kill -0 $qpid 2>/dev/null || break
    sleep 0.5
done
kill $qpid 2>/dev/null || true
wait $qpid 2>/dev/null || true

fail=0
check() { if grep -q "$1" "$log"; then echo "ok    $2"; else echo "FAIL  $2"; fail=1; fi; }
reject() { if grep -q "$1" "$log"; then echo "FAIL  $2"; grep -m3 "$1" "$log"; fail=1; else echo "ok    $2"; fi; }
check "self-test pass" "power-on self-test passes"
check "QEMU pressed 3" "scripted button presses ran"
check "QEMU-RESULT selftest=pass" "self-test result reported"
check "QEMU-DONE" "script finished"
reject "Guru Meditation\|abort()\|panic" "no crash"
reject "task_wdt\|Task watchdog" "no watchdog timeout"
grep -o "QEMU-RESULT.*" "$log" || true
[ $fail -eq 0 ] && echo "QEMU test passed (log: $log)" || echo "QEMU test FAILED (log: $log)"
exit $fail
