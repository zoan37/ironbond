#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="$ROOT/build/fuzz"
TIME_SEC="${1:-15}"
JOBS="${2:-1}"
mkdir -p "$OUT/corpus_parsers" "$OUT/corpus_storage" "$OUT/corpus_host_sm" "$OUT/corpus_se_bus"

CLANG="${CLANG:-clang}"
SECP="$ROOT/firmware/third_party/secp256k1/upstream"
TC="$ROOT/firmware/third_party/trezor_crypto/upstream"
MLDSA="$ROOT/firmware/third_party/mldsa_native"
OPTIGA="$ROOT/firmware/third_party/optiga"
TROPIC="$ROOT/firmware/third_party/libtropic"

COMMON_CFLAGS=(
    -O2 -g -fno-omit-frame-pointer
    -fsanitize=fuzzer,address,undefined
    -fno-sanitize-recover=all
    -DENABLE_MODULE_RECOVERY=1 -DENABLE_MODULE_EXTRAKEYS=1 -DENABLE_MODULE_SCHNORRSIG=1
    -DECMULT_WINDOW_SIZE=2 -DUSE_MONERO=1
    -Drandom_buffer=ironbond_no_software_rng
    -DMLD_CONFIG_FILE=\"mldsa_ironbond_config.h\"
    -I"$ROOT/firmware/wallet/include"
    -I"$ROOT/firmware/boot/include"
    -I"$ROOT/firmware/ui/include"
    -I"$ROOT/firmware/lcd/include"
    -I"$ROOT/firmware/hw/include"
    -I"$ROOT/firmware/se/include"
    -I"$SECP/include"
    -I"$TC"
    -I"$TC/chacha20poly1305"
    -I"$TC/ed25519-donna"
    -I"$MLDSA"
    -I"$MLDSA/upstream/mldsa"
)

COMMON_SRCS=(
    "$ROOT/firmware/ui/proto.c"
    "$ROOT/firmware/boot/rollback.c"
    "$ROOT/firmware/wallet/"*.c
    "$ROOT/firmware/hw/zeroize.c"
    "$ROOT/firmware/third_party/trezor_crypto/fault_halt.c"
    "$SECP/src/secp256k1.c"
    "$SECP/src/precomputed_ecmult.c"
    "$SECP/src/precomputed_ecmult_gen.c"
    "$TC/sha2.c" "$TC/sha3.c" "$TC/ripemd160.c" "$TC/hmac.c" "$TC/pbkdf2.c"
    "$TC/memzero.c" "$TC/consteq.c" "$TC/chacha20poly1305/"*.c
    "$TC/ed25519-donna/curve25519-donna-32bit.c"
    "$TC/ed25519-donna/curve25519-donna-helpers.c"
    "$TC/ed25519-donna/curve25519-donna-scalarmult-base.c"
    "$TC/ed25519-donna/ed25519-donna-32bit-tables.c"
    "$TC/ed25519-donna/ed25519-donna-basepoint-table.c"
    "$TC/ed25519-donna/ed25519-donna-impl-base.c"
    "$TC/ed25519-donna/modm-donna-32bit.c"
    "$TC/ed25519-donna/ed25519.c"
    "$MLDSA/upstream/mldsa/mldsa_native.c"
)

echo "=== Seeding parser corpus from official vectors ==="
python3 "$ROOT/formal/fuzz/gen_corpus.py" "$OUT/corpus_parsers"

echo "=== Building libFuzzer + ASan/UBSan targets ($("$CLANG" --version | head -n1)) ==="
"$CLANG" "${COMMON_CFLAGS[@]}" "$ROOT/formal/fuzz/fuzz_parsers.c" "${COMMON_SRCS[@]}" -o "$OUT/fuzz_parsers"
"$CLANG" "${COMMON_CFLAGS[@]}" "$ROOT/formal/fuzz/fuzz_storage.c" "$ROOT/firmware/hw/flashstore.c" "${COMMON_SRCS[@]}" -o "$OUT/fuzz_storage"
"$CLANG" "${COMMON_CFLAGS[@]}" "$ROOT/formal/fuzz/fuzz_host_sm.c" \
    "$ROOT/firmware/ui/host.c" "$ROOT/firmware/ui/signflow.c" "$ROOT/firmware/ui/review.c" \
    "$ROOT/firmware/ui/gfx.c" "$ROOT/firmware/ui/font_8x16.c" "${COMMON_SRCS[@]}" -o "$OUT/fuzz_host_sm"

OPTIGA_SRCS=(
    "$OPTIGA/upstream/src/cmd/"*.c "$OPTIGA/upstream/src/common/optiga_lib_common.c"
    "$OPTIGA/upstream/src/comms/"*.c "$OPTIGA/upstream/src/comms/ifx_i2c/"*.c
    "$OPTIGA/upstream/src/crypt/"*.c "$OPTIGA/upstream/src/util/"*.c
)
TROPIC_SRCS=(
    "$TROPIC/upstream/src/libtropic.c" "$TROPIC/upstream/src/lt_crc16.c"
    "$TROPIC/upstream/src/lt_port_wrap.c" "$TROPIC/upstream/src/lt_l1.c"
    "$TROPIC/upstream/src/libtropic_l2.c" "$TROPIC/upstream/src/lt_l2_frame_check.c"
    "$TROPIC/upstream/src/lt_l3_process.c" "$TROPIC/upstream/src/libtropic_l3.c"
    "$TROPIC/upstream/src/lt_hkdf.c" "$TROPIC/upstream/src/lt_asn1_der.c"
    "$TROPIC/upstream/src/lt_tr01_attrs.c" "$TROPIC/upstream/src/libtropic_default_sh0_keys.c"
    "$TROPIC/upstream/src/libtropic_secure_memzero.c"
    "$TROPIC/upstream/cal/trezor_crypto/lt_trezor_crypto_common.c"
    "$TROPIC/upstream/cal/trezor_crypto/lt_trezor_crypto_aesgcm.c"
    "$TROPIC/upstream/cal/trezor_crypto/lt_trezor_crypto_sha256.c"
    "$TROPIC/upstream/cal/trezor_crypto/lt_trezor_crypto_hmac_sha256.c"
    "$TROPIC/upstream/cal/trezor_crypto/lt_trezor_crypto_x25519.c"
)
"$CLANG" "${COMMON_CFLAGS[@]}" -fno-sanitize=function -w -ffunction-sections -fdata-sections -Wl,--gc-sections \
    -DAES_128 -DAES_192 -DAES_VAR \
    -DOPTIGA_LIB_EXTERNAL=\"ironbond_optiga_config.h\" \
    -DLT_LOG_ENABLE_DEBUG=0 -DLT_LOG_ENABLE_INFO=0 -DLT_LOG_ENABLE_WARN=0 -DLT_LOG_ENABLE_ERROR=0 \
    -DLT_SILICON_REV_ACAB -DLT_HELPERS -DLT_CRC_ERR_RETRY_ATTEMPTS=2 -DLT_L1_READ_MAX_TRIES=8 \
    -DLT_L1_READ_RETRY_DELAY_MS=1 -DLT_L1_SPI_TIMEOUT_MS=5 -DLT_L1_INT_TIMEOUT_MS=5 \
    -I"$ROOT/firmware/se" \
    -I"$OPTIGA" -I"$OPTIGA/upstream/include" -I"$OPTIGA/upstream/include/cmd" \
    -I"$OPTIGA/upstream/include/common" -I"$OPTIGA/upstream/include/comms" \
    -I"$OPTIGA/upstream/include/ifx_i2c" -I"$OPTIGA/upstream/include/pal" \
    -I"$TROPIC/upstream/include" -I"$TROPIC/upstream/src" -I"$TROPIC/upstream/cal/trezor_crypto" \
    -I"$ROOT/firmware/third_party/trezor_crypto/shim" \
    "$ROOT/formal/fuzz/fuzz_se_bus.c" \
    "$ROOT/firmware/se/atecc.c" "$ROOT/firmware/se/se_atecc.c" \
    "$ROOT/firmware/se/se_optiga.c" "$ROOT/firmware/se/optiga_pal.c" "$ROOT/firmware/se/p256.c" \
    "$ROOT/firmware/se/se_tropic01.c" "$ROOT/firmware/se/tr01_port.c" \
    "$ROOT/firmware/se/se_secret_store.c" \
    "$ROOT/firmware/hw/zeroize.c" \
    "$ROOT/firmware/third_party/trezor_crypto/fault_halt.c" \
    "$TC/sha2.c" "$TC/hmac.c" "$TC/memzero.c" "$TC/consteq.c" \
    "$TC/chacha20poly1305/"*.c \
    "$TC/ed25519-donna/curve25519-donna-32bit.c" \
    "$TC/ed25519-donna/curve25519-donna-helpers.c" \
    "$TC/ed25519-donna/curve25519-donna-scalarmult-base.c" \
    "$TC/ed25519-donna/ed25519-donna-32bit-tables.c" \
    "$TC/ed25519-donna/ed25519-donna-basepoint-table.c" \
    "$TC/ed25519-donna/ed25519-donna-impl-base.c" \
    "$TC/ed25519-donna/modm-donna-32bit.c" \
    "$TC/ed25519-donna/ed25519.c" \
    "$TC/aes/aescrypt.c" "$TC/aes/aeskey.c" "$TC/aes/aestab.c" \
    "$TC/aes/aes_modes.c" "$TC/aes/aesgcm.c" "$TC/aes/aesccm.c" "$TC/aes/gf128mul.c" \
    "${OPTIGA_SRCS[@]}" "${TROPIC_SRCS[@]}" \
    -o "$OUT/fuzz_se_bus"

echo "=== Fuzzing all 8 Ironbond parsers for ${TIME_SEC}s (${JOBS} worker(s)) ==="
if [ "$JOBS" -gt 1 ]; then
    (cd "$OUT" && "$OUT/fuzz_parsers" "$OUT/corpus_parsers" -max_total_time="$TIME_SEC" -max_len=4096 -jobs="$JOBS" -workers="$JOBS" -print_final_stats=1)
else
    "$OUT/fuzz_parsers" "$OUT/corpus_parsers" -max_total_time="$TIME_SEC" -max_len=4096 -print_final_stats=1
fi

echo "=== Fuzzing flashstore + policy AEAD for ${TIME_SEC}s (${JOBS} worker(s)) ==="
if [ "$JOBS" -gt 1 ]; then
    (cd "$OUT" && "$OUT/fuzz_storage" "$OUT/corpus_storage" -max_total_time="$TIME_SEC" -max_len=8192 -jobs="$JOBS" -workers="$JOBS" -print_final_stats=1)
else
    "$OUT/fuzz_storage" "$OUT/corpus_storage" -max_total_time="$TIME_SEC" -max_len=8192 -print_final_stats=1
fi

echo "=== Fuzzing stateful USB host protocol state machine for ${TIME_SEC}s (${JOBS} worker(s)) ==="
if [ "$JOBS" -gt 1 ]; then
    (cd "$OUT" && "$OUT/fuzz_host_sm" "$OUT/corpus_host_sm" -max_total_time="$TIME_SEC" -max_len=2048 -timeout=5 -jobs="$JOBS" -workers="$JOBS" -print_final_stats=1)
else
    "$OUT/fuzz_host_sm" "$OUT/corpus_host_sm" -max_total_time="$TIME_SEC" -max_len=2048 -timeout=5 -print_final_stats=1
fi

echo "=== Fuzzing hostile SPI/I2C Secure Element bus MITM for ${TIME_SEC}s (${JOBS} worker(s)) ==="
if [ "$JOBS" -gt 1 ]; then
    (cd "$OUT" && "$OUT/fuzz_se_bus" "$OUT/corpus_se_bus" -max_total_time="$TIME_SEC" -max_len=1024 -timeout=5 -jobs="$JOBS" -workers="$JOBS" -print_final_stats=1)
else
    "$OUT/fuzz_se_bus" "$OUT/corpus_se_bus" -max_total_time="$TIME_SEC" -max_len=1024 -timeout=5 -print_final_stats=1
fi
