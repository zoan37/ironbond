#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
CBMC="${CBMC:-$(command -v cbmc || echo "$HOME/.local/bin/cbmc")}"

if [ ! -x "$CBMC" ]; then
    echo "cbmc not found (install cbmc or set CBMC=/path/to/cbmc)" >&2
    exit 1
fi

COMMON_FLAGS=(
    --bounds-check
    --pointer-check
    --div-by-zero-check
    --signed-overflow-check
    --undefined-shift-check
    --unwinding-assertions
)

echo "=== CBMC: $( "$CBMC" --version ) ==="

echo "[1/6] Proving rlp.c (memory safety + strict canonicality)..."
"$CBMC" "${COMMON_FLAGS[@]}" --unwind 66 \
    -I"$ROOT/firmware/wallet/include" \
    "$ROOT/formal/cbmc/proof_rlp.c" \
    "$ROOT/firmware/wallet/rlp.c"

echo "[2/6] Proving proto.c (TLV allowlist + no-duplicate + ASCII NUL safety)..."
"$CBMC" "${COMMON_FLAGS[@]}" --unwind 18 \
    -I"$ROOT/firmware/ui/include" \
    "$ROOT/formal/cbmc/proof_proto.c" \
    "$ROOT/firmware/ui/proto.c"

echo "[3/6] Proving u256.c (overflow detection + fail-closed unlimited threshold)..."
"$CBMC" "${COMMON_FLAGS[@]}" --unwind 42 \
    -I"$ROOT/firmware/wallet/include" \
    "$ROOT/formal/cbmc/proof_u256.c" \
    "$ROOT/firmware/wallet/u256.c"

echo "[4/6] Proving signflow.c (approval state machine + guard + hold timing)..."
"$CBMC" "${COMMON_FLAGS[@]}" --unwind 10 \
    -I"$ROOT/firmware/ui/include" \
    -I"$ROOT/firmware/hw/include" \
    -I"$ROOT/firmware/wallet/include" \
    "$ROOT/formal/cbmc/proof_signflow.c" \
    "$ROOT/firmware/ui/signflow.c"

echo "[5/6] Proving fwimage.c + rollback.c (2-of-3 hybrid PQ bootloader + ARM vectors)..."
"$CBMC" "${COMMON_FLAGS[@]}" --slice-formula --unwind 34 --object-bits 10 \
    --unwindset nonzero_bytes.0:6200,fw_signing_hash.0:165,fw_check.0:4,fw_check.1:4,fw_check.2:4,fw_check_arm_vectors.0:18,prove_fw_verify.0:34,prove_fw_verify.1:4,prove_fw_verify.2:4,prove_fw_verify.3:4,prove_fw_verify.4:4,prove_arm_vectors.0:130 \
    -Dmemcmp=cbmc_fast_memcmp \
    -DMLD_CONFIG_FILE=\"mldsa_ironbond_config.h\" \
    -I"$ROOT/firmware/boot/include" \
    -I"$ROOT/firmware/third_party/mldsa_native" \
    -I"$ROOT/firmware/third_party/mldsa_native/upstream/mldsa" \
    -I"$ROOT/firmware/third_party/secp256k1/upstream/include" \
    -I"$ROOT/firmware/third_party/trezor_crypto/upstream" \
    "$ROOT/formal/cbmc/proof_boot.c" \
    "$ROOT/firmware/boot/fwimage.c" \
    "$ROOT/firmware/boot/rollback.c"

echo "[6/6] Proving entropy.c (dice >= 99 + charset + patterns + TRNG RCT fail-closed)..."
"$CBMC" "${COMMON_FLAGS[@]}" --slice-formula --unwind 104 \
    --unwindset entropy_health_check.0:16,entropy_health_check.1:4,entropy_health_check.2:514 \
    -I"$ROOT/firmware/wallet/include" \
    -I"$ROOT/firmware/hw/include" \
    -I"$ROOT/firmware/third_party/trezor_crypto/upstream" \
    "$ROOT/formal/cbmc/proof_entropy.c" \
    "$ROOT/firmware/wallet/entropy.c"

echo "ALL 6 CBMC FORMAL PROOFS SUCCEEDED!"
