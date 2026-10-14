#!/bin/sh
# Checks a built device firmware ELF for the silent-PRNG-2026 class of bug: the
# wrong RNG (or any simulator/test code) linked into a device image.
#   tools/check_firmware.sh firmware/ports/esp32s3/build/clearsign-dev.elf
set -eu
elf=${1:?usage: check_firmware.sh FIRMWARE.elf}
nm=${NM:-xtensa-esp32s3-elf-nm}
syms=$("$nm" "$elf")
fail=0

if echo "$syms" | grep -qE ' [TtDdBbRr] sim_'; then
    echo "FAIL: simulator symbols (sim_*) are linked into $elf"; fail=1
fi
for bad in random_buffer random_reseed random_uniform; do  # trezor-crypto's rand.c / rand_insecure.c
    if echo "$syms" | grep -qE " [Tt] $bad\$"; then echo "FAIL: $bad is linked in"; fail=1; fi
done
if ! echo "$syms" | grep -qE ' [Tt] hw_rng_fill$'; then
    echo "FAIL: hw_rng_fill not defined"; fail=1
fi
if ! echo "$syms" | grep -qE ' [Tt] esp_fill_random$'; then
    echo "FAIL: hw_rng_fill does not reach the ESP hardware RNG"; fail=1
fi
if ! echo "$syms" | grep -qE ' [Tt] bootloader_random_enable$'; then
    echo "FAIL: RNG entropy source (bootloader_random_enable) not linked"; fail=1
fi
[ $fail -eq 0 ] && echo "ok: $elf uses the hardware RNG and has no simulator code"
exit $fail
