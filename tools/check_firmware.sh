#!/bin/sh
# Checks a built device firmware ELF against silent RNG-fallback bugs: the
# wrong RNG (or any simulator/test code) linked into a device image. Also
# checks nothing in the build can burn eFuses (the one real way to brick an S3).
#   tools/check_firmware.sh firmware/ports/esp32s3/build/ironbond-dev.elf
#   tools/check_firmware.sh build/u585/ironbond-u585.elf
set -eu
elf=${1:?usage: check_firmware.sh FIRMWARE.elf}
if arm-none-eabi-readelf -h "$elf" 2>/dev/null | grep -q 'Machine:.*ARM'; then
    target=stm32; nm=arm-none-eabi-nm
else
    target=esp32; nm=${NM:-xtensa-esp32s3-elf-nm}
fi
if [ $target = esp32 ] && ! command -v "$nm" >/dev/null; then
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
if [ $target = esp32 ]; then
    if ! echo "$syms" | grep -qE ' [Tt] esp_fill_random$'; then
        echo "FAIL: hw_rng_fill does not reach the ESP hardware RNG"; fail=1
    fi
    if ! echo "$syms" | grep -qE ' [Tt] bootloader_random_enable$'; then
        echo "FAIL: RNG entropy source (bootloader_random_enable) not linked"; fail=1
    fi
else
    # hw_stm32.c reads the RNG peripheral directly; no software RNG may exist at all.
    if echo "$syms" | grep -qE ' [Tt] (rand|random|srand|arc4random)$'; then
        echo "FAIL: a libc software RNG is linked in"; fail=1
    fi
    if arm-none-eabi-readelf -lW "$elf" | grep LOAD | grep -q 'RWE'; then
        echo "FAIL: a segment is both writable and executable"; fail=1
    fi
    # Verify persistent seed/mnemonic/passphrase/SE/PQ buffers reside in RDP1-protected SRAM2 (0x20030000..0x2003FFFF).
    for sec_sym in active_seed active_mnemonic active_passphrase pq_sk tr tr_crypto pool; do
        addr=$(echo "$syms" | awk -v s="$sec_sym" '$3 == s { print $1; exit }')
        if [ -z "$addr" ]; then
            echo "FAIL: secret symbol $sec_sym missing from $elf"; fail=1
        else
            dec=$((0x$addr))
            if [ "$dec" -lt $((0x20030000)) ] || [ "$dec" -ge $((0x20040000)) ]; then
                echo "FAIL: $sec_sym at 0x$addr is outside RDP1-protected SRAM2 (0x20030000..0x2003FFFF)"; fail=1
            fi
        fi
    done
fi
# secp256k1-zkp is a test oracle only (docs/anti-exfil.md); it must never reach firmware.
if echo "$syms" | grep -qE ' [Tt] secp256k1_(ecdsa_s2c|anti_exfil|ecdsa_anti_exfil|rangeproof|surjectionproof|pedersen)'; then
    echo "FAIL: secp256k1-zkp code is linked in"; fail=1
fi
if ! echo "$syms" | grep -qE ' [Tt] secp_ae_sign$'; then
    echo "FAIL: anti-exfil signing (secp_ae_sign) missing"; fail=1
fi
if [ $target = stm32 ]; then
    [ $fail -eq 0 ] && echo "ok: $elf uses the hardware RNG, has no simulator or zkp code, and no RWX segment"
    exit $fail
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
