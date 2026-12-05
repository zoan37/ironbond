#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="$ROOT/build/fuzz"
TIME_SEC="${1:-15}"
JOBS="${2:-1}"
mkdir -p "$OUT/corpus_parsers" "$OUT/corpus_storage" "$OUT/corpus_host_sm"

CLANG="${CLANG:-clang}"
SECP="$ROOT/firmware/third_party/secp256k1/upstream"
TC="$ROOT/firmware/third_party/trezor_crypto/upstream"
MLDSA="$ROOT/firmware/third_party/mldsa_native"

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
