#!/bin/sh
# Checks a built device firmware ELF for the silent-PRNG-2026 class of bug: the
# wrong RNG (or any simulator/test code) linked into a device image. Also
# checks nothing in the build can burn eFuses (the one real way to brick an S3).
#   tools/check_firmware.sh firmware/ports/esp32s3/build/clearsign-dev.elf
set -eu
elf=${1:?usage: check_firmware.sh FIRMWARE.elf}
nm=${NM:-xtensa-esp32s3-elf-nm}
if ! command -v "$nm" >/dev/null; then
    # shellcheck disable=SC1091
    . "${IDF_PATH:-$HOME/esp/esp-idf-v6.0.2}/export.sh" >/dev/null 2>&1
fi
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
# secp256k1-zkp is a test oracle only (docs/anti-exfil.md); it must never reach firmware.
if echo "$syms" | grep -qE ' [Tt] secp256k1_(ecdsa_s2c|anti_exfil|ecdsa_anti_exfil|rangeproof|surjectionproof|pedersen)'; then
    echo "FAIL: secp256k1-zkp code is linked in"; fail=1
fi
if ! echo "$syms" | grep -qE ' [Tt] secp_ae_sign$'; then
    echo "FAIL: anti-exfil signing (secp_ae_sign) missing"; fail=1
fi
# Bricking guard: no code that writes eFuses, and no config that burns them
# (secure boot, flash encryption, disabling download mode) on the dev board.
if echo "$syms" | grep -qE ' [Tt] esp_efuse_(write|burn|set_)'; then
    echo "FAIL: eFuse-writing code is linked in"; fail=1
fi
cfg=$(dirname "$elf")/config/sdkconfig.h
if [ -f "$cfg" ]; then
    for opt in SECURE_BOOT SECURE_FLASH_ENC_ENABLED SECURE_DISABLE_ROM_DL_MODE SECURE_ENABLE_SECURE_ROM_DL_MODE; do
        if grep -qE "define CONFIG_${opt} 1" "$cfg"; then echo "FAIL: CONFIG_$opt is enabled"; fail=1; fi
    done
else
    echo "FAIL: $cfg not found"; fail=1
fi
[ $fail -eq 0 ] && echo "ok: $elf uses the hardware RNG, has no simulator or zkp code, and can't burn eFuses"
exit $fail
