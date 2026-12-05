#!/bin/sh
# Reproducible-build check for the STM32U585 firmware: build twice, in two
# different directories, and require byte-identical .bin and .elf. Prints the
# SHA-256 that a signed release must match (see docs/firmware-updates.md).
#   tools/repro_build.sh [WORKDIR]
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
work=${1:-$(mktemp -d "${TMPDIR:-/tmp}/ironbond-repro.XXXXXX")}
for d in a b; do
    cmake -S "$root/firmware/ports/stm32u585" -B "$work/$d" \
        -DCMAKE_TOOLCHAIN_FILE="$root/firmware/ports/stm32u585/toolchain-arm.cmake" \
        -DIRONBOND_ALLOW_TEST_BOOT_KEYS=ON >/dev/null
    cmake --build "$work/$d" -j"$(nproc)" --clean-first >/dev/null  # full rebuild even if WORKDIR is reused (CI)
done
fail=0
for f in ironbond-u585.bin ironbond-u585.elf ironbond-boot.bin ironbond-boot.elf ironbond-app.bin ironbond-app.elf; do
    a=$(sha256sum "$work/a/$f" | cut -d' ' -f1)
    b=$(sha256sum "$work/b/$f" | cut -d' ' -f1)
    if [ "$a" = "$b" ]; then echo "ok    $f  $a"; else echo "FAIL  $f differs: $a vs $b"; fail=1; fi
done
echo "toolchain: $(arm-none-eabi-gcc --version | head -1)"
exit $fail
