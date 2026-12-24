#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
CBMC="${CBMC:-$(command -v cbmc || echo "$HOME/.local/bin/cbmc")}"
CBMC_JOBS="${CBMC_JOBS:-1}"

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

echo "=== CBMC: $( "$CBMC" --version ) (jobs=$CBMC_JOBS) ==="

LOGDIR=""
PIDS=()
LOGFILES=()
LABELS=()

if [ "$CBMC_JOBS" -gt 1 ]; then
    LOGDIR="$(mktemp -d "${TMPDIR:-/tmp}/ironbond-cbmc.XXXXXX")"
    trap 'rm -rf "$LOGDIR"' EXIT
fi

run_proof() {
    local label="$1"
    shift
    if [ "$CBMC_JOBS" -le 1 ]; then
        echo "$label"
        "$CBMC" "${COMMON_FLAGS[@]}" "$@"
        return
    fi

    # Concurrency gate
    while [ "$(jobs -rp | wc -l)" -ge "$CBMC_JOBS" ]; do
        sleep 0.1
    done

    local idx="${#LOGFILES[@]}"
    local logfile="$LOGDIR/job_${idx}.log"
    LOGFILES+=("$logfile")
    LABELS+=("$label")
    (
        echo "$label"
        "$CBMC" "${COMMON_FLAGS[@]}" "$@"
    ) >"$logfile" 2>&1 &
    PIDS+=("$!")
}

run_proof "[1/30] Proving rlp.c (memory safety + strict canonicality)..." \
    --unwind 66 \
    -I"$ROOT/firmware/wallet/include" \
    "$ROOT/formal/cbmc/proof_rlp.c" \
    "$ROOT/firmware/wallet/rlp.c"

run_proof "[2/30] Proving proto.c (TLV allowlist + no-duplicate + ASCII NUL safety)..." \
    --unwind 18 \
    -I"$ROOT/firmware/ui/include" \
    "$ROOT/formal/cbmc/proof_proto.c" \
    "$ROOT/firmware/ui/proto.c"

run_proof "[3/30] Proving u256.c (overflow detection + fail-closed unlimited threshold)..." \
    --unwind 42 \
    -I"$ROOT/firmware/wallet/include" \
    "$ROOT/formal/cbmc/proof_u256.c" \
    "$ROOT/firmware/wallet/u256.c"

run_proof "[4/30] Proving signflow.c (approval state machine + guard + hold timing)..." \
    --unwind 10 \
    -I"$ROOT/firmware/ui/include" \
    -I"$ROOT/firmware/hw/include" \
    -I"$ROOT/firmware/wallet/include" \
    "$ROOT/formal/cbmc/proof_signflow.c" \
    "$ROOT/firmware/ui/signflow.c"

run_proof "[5/30] Proving fwimage.c + rollback.c (2-of-3 hybrid PQ bootloader + Lean equivalence + ARM vectors)..." \
    --slice-formula --unwind 34 --object-bits 10 \
    --unwindset nonzero_bytes.0:6200,fw_signing_hash.0:165,fw_check.0:4,fw_check.1:4,fw_check.2:4,fw_check_arm_vectors_once.0:18,prove_fw_verify.0:34,prove_fw_verify.1:4,prove_fw_verify.2:4,prove_fw_verify.3:4,prove_fw_verify.4:4,prove_fw_verify.5:34,prove_fw_verify.6:4,prove_fw_verify.7:4,prove_arm_vectors.0:130 \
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

run_proof "[6/30] Proving entropy.c (dice >= 99 + charset + patterns + TRNG RCT + Lean equivalence)..." \
    --slice-formula --unwind 104 \
    --unwindset entropy_health_check.0:1026,entropy_health_check.1:514,entropy_health_check.2:4 \
    -I"$ROOT/firmware/wallet/include" \
    -I"$ROOT/firmware/hw/include" \
    -I"$ROOT/firmware/third_party/trezor_crypto/upstream" \
    "$ROOT/formal/cbmc/proof_entropy.c" \
    "$ROOT/firmware/wallet/entropy.c"

run_proof "[7/30] Proving rollback.c (dual-slot monotonicity + ECC faults + tamper refusal + Lean equivalence)..." \
    --slice-formula --unwind 20 \
    --unwindset is_erased.0:68,rb_crc32.0:10,rb_crc32.1:14 \
    -I"$ROOT/firmware/boot/include" \
    "$ROOT/formal/cbmc/proof_rollback.c" \
    "$ROOT/firmware/boot/rollback.c"

run_proof "[8/30] Proving feeguard.c (64-bit fee refusal + monotonic risk + Lean total equivalence)..." \
    --slice-formula --unwind 25 -Dsnprintf=cbmc_snprintf \
    -I"$ROOT/firmware/wallet/include" \
    "$ROOT/formal/cbmc/proof_feeguard.c" \
    "$ROOT/firmware/wallet/feeguard.c"

run_proof "[9/30] Proving keystore.c (constant-time PIN format validation)..." \
    --slice-formula --unwind 24 \
    -I"$ROOT/firmware/wallet/include" \
    -I"$ROOT/firmware/hw/include" \
    -I"$ROOT/firmware/se/include" \
    -I"$ROOT/firmware/third_party/trezor_crypto/upstream" \
    -I"$ROOT/firmware/third_party/trezor_crypto/upstream/chacha20poly1305" \
    "$ROOT/formal/cbmc/proof_keystore.c" \
    "$ROOT/firmware/wallet/keystore.c"

run_proof "[10/30] Proving pq.c + bip32.c (all-hardened PQ paths + alg/index bounds + FIPS 204 ctx guard)..." \
    --slice-formula --unwind 32 \
    -DMLD_CONFIG_FILE=\"mldsa_ironbond_config.h\" \
    -I"$ROOT/firmware/wallet/include" \
    -I"$ROOT/firmware/hw/include" \
    -I"$ROOT/firmware/third_party/mldsa_native" \
    -I"$ROOT/firmware/third_party/mldsa_native/upstream/mldsa" \
    -I"$ROOT/firmware/third_party/secp256k1/upstream/include" \
    -I"$ROOT/firmware/third_party/trezor_crypto/upstream" \
    "$ROOT/formal/cbmc/proof_pq.c" \
    "$ROOT/firmware/wallet/pq.c" \
    "$ROOT/firmware/wallet/bip32.c"

run_proof "[11/30] Proving seaport.c (Seaport 1.6 anti-drainer invariants + Lean equivalence)..." \
    --slice-formula --unwind 34 --object-bits 10 \
    --unwindset seaport_parse_raw.0:3,seaport_parse_raw.1:5,seaport_intent.0:3,seaport_intent.1:5,seaport_intent.2:3,seaport_intent.3:5,find_token.0:2,strip_commas.0:4,le64.0:9 \
    -Dsnprintf=cbmc_snprintf -Dmemcmp=cbmc_fast_memcmp \
    -I"$ROOT/firmware/wallet/include" \
    -I"$ROOT/firmware/third_party/trezor_crypto/upstream" \
    "$ROOT/formal/cbmc/proof_seaport.c" \
    "$ROOT/firmware/wallet/seaport.c"

run_proof "[12/30] Proving evm.c (never blind-sign: EIP-7702 refusal, 7-selector allowlist & DANGER escalation)..." \
    --slice-formula --unwind 34 --object-bits 10 \
    --unwindset evm_chain.0:7,find_token.0:23,decode_intent.1:4 \
    -Dsnprintf=cbmc_snprintf -Dmemcmp=cbmc_fast_memcmp \
    -I"$ROOT/firmware/wallet/include" \
    -I"$ROOT/firmware/third_party/trezor_crypto/upstream" \
    "$ROOT/formal/cbmc/proof_evm.c" \
    "$ROOT/firmware/wallet/evm.c"

run_proof "[13/30] Proving sol.c (never blind-sign: unknown program/v0 ALT/SPL mint + Lean equivalence)..." \
    --slice-formula --unwind 34 --object-bits 10 \
    --unwindset sol_ata.0:2,sol_message_intent.0:5,sol_message_intent.1:3,sol_message_intent.2:4,sol_message_intent.3:4,sol_message_intent.4:3,sol_message_intent.5:2,sol_message_intent.6:3,sol_message_intent.7:2,fmt_units.0:11,fmt_units.1:11,shortvec.0:4,le.0:9 \
    -Dsnprintf=cbmc_snprintf -Dmemcmp=cbmc_fast_memcmp \
    -I"$ROOT/firmware/wallet/include" \
    -I"$ROOT/firmware/third_party/trezor_crypto/upstream" \
    -I"$ROOT/firmware/third_party/trezor_crypto/upstream/ed25519-donna" \
    "$ROOT/formal/cbmc/proof_sol.c" \
    "$ROOT/firmware/wallet/sol.c"

run_proof "[14/30] Proving message.c (EIP-191/SIWE: charset, raw-hex blind-sign, wrong-account + Lean equivalence)..." \
    --slice-formula --unwind 22 --object-bits 10 \
    --unwindset msg_intent.0:240,msg_intent.1:10,msg_intent.2:10,msg_intent.3:60,msg_intent.4:10,siwe_intent.0:43,siwe_intent.1:4,siwe_intent.2:3,siwe_intent.3:10,add_long.0:2,is_hex.0:44,next_line.0:60,host_of.0:26,host_of.1:26,cbmc_fast_memcmp.0:50,cbmc_fast_strcmp.0:65,cbmc_fast_strlen.0:65,prove_bare_hex_refused.0:44,prove_siwe_policy.0:42 \
    -Dsnprintf=cbmc_snprintf -Dmemcmp=cbmc_fast_memcmp -Dstrcmp=cbmc_fast_strcmp -Dstrlen=cbmc_fast_strlen \
    -I"$ROOT/firmware/wallet/include" \
    -I"$ROOT/firmware/third_party/trezor_crypto/upstream" \
    "$ROOT/formal/cbmc/proof_message.c" \
    "$ROOT/firmware/wallet/message.c"

run_proof "[15/30] Proving permit.c (EIP-2612/Permit2: kind/owner/bounds + Lean total equivalence)..." \
    --slice-formula --unwind 34 --object-bits 10 \
    --unwindset token_info.0:2,permit_intent.0:14,permit_intent.1:28 \
    -Dsnprintf=cbmc_snprintf -Dmemcmp=cbmc_fast_memcmp \
    -I"$ROOT/firmware/wallet/include" \
    "$ROOT/formal/cbmc/proof_permit.c" \
    "$ROOT/firmware/wallet/permit.c"

run_proof "[16/30] Proving hyperliquid.c (all 9 actions + bidirectional spot anti-spoof + Lean equivalence)..." \
    --slice-formula --unwind 48 --object-bits 10 \
    -Dsnprintf=cbmc_snprintf \
    -I"$ROOT/firmware/wallet/include" \
    "$ROOT/formal/cbmc/proof_hyperliquid.c" \
    "$ROOT/firmware/wallet/hyperliquid.c"

run_proof "[17/30] Proving btc.c (duplicate-prevout, script allowlist, OP_RETURN refusal, fee cap, fee-rate + Lean equivalence)..." \
    --slice-formula --unwind 44 --object-bits 10 \
    --unwindset cbmc_fast_memcmp.0:38,parse_tx_body.0:4,parse_tx_body.1:4,parse_tx_body.2:3,btc_tx_intent.0:3,btc_tx_intent.1:3,btc_tx_intent.2:3,btc_tx_intent.3:3,btc_tx_intent.4:3,btc_tx_intent.5:3,rd_le.0:9 \
    -Dsnprintf=cbmc_snprintf -Dmemcmp=cbmc_fast_memcmp \
    -I"$ROOT/firmware/wallet/include" \
    -I"$ROOT/firmware/third_party/trezor_crypto/upstream" \
    "$ROOT/formal/cbmc/proof_btc.c" \
    "$ROOT/firmware/wallet/btc.c" \
    "$ROOT/firmware/wallet/feeguard.c"

run_proof "[18/30] Proving monero_tx.c (n_out>=2, lookahead, ring/KI ordering, sum conservation, fee cap + Lean equivalence)..." \
    --slice-formula --unwind 20 --object-bits 10 \
    --unwindset cbmc_fast_memcmp.0:34,xmr_tx_verify_inputs.0:3,xmr_tx_parse_inner.0:2,xmr_tx_parse_inner.1:2,xmr_tx_parse_inner.2:2,xmr_tx_parse_inner.3:2,xmr_tx_parse_inner.4:2,xmr_tx_parse_inner.5:2,xmr_tx_parse_inner.6:3,xmr_tx_parse_inner.7:2,xmr_tx_parse_inner.8:2,xmr_tx_parse_inner.9:17,xmr_tx_parse_inner.10:2,xmr_tx_parse_inner.11:2,xmr_tx_parse_inner.12:3,xmr_tx_parse_inner.13:3,xmr_tx_parse_inner.14:3,xmr_format_amount.0:14,xmr_format_amount.1:14 \
    -Dsnprintf=cbmc_snprintf -Dmemcmp=cbmc_fast_memcmp \
    -I"$ROOT/firmware/wallet/include" \
    -I"$ROOT/firmware/hw/include" \
    -I"$ROOT/firmware/third_party/trezor_crypto/upstream" \
    -I"$ROOT/firmware/third_party/trezor_crypto/upstream/ed25519-donna" \
    "$ROOT/formal/cbmc/proof_monero_tx.c" \
    "$ROOT/firmware/wallet/monero_tx.c" \
    "$ROOT/firmware/wallet/feeguard.c"

for fn in prove_equal_gen_refused prove_newer_bank_wins_and_retires_old prove_anti_rollback_damaged_newer_bank prove_nonvirgin_garbage_refused prove_write_read_and_invalid_names prove_erase_and_reopen prove_committed_tamper_fails_closed prove_lean_fs_select_bank; do
    run_proof "[19/30] Proving flashstore.c::$fn (dual-bank anti-rollback + tamper fail-closed + Lean equivalence)..." \
        --function "$fn" --slice-formula --unwind 20 --object-bits 10 \
        --unwindset reset_flash.0:258,sim_erase.0:130,sim_program.0:18,write_hdr_slot.0:18,is_erased.0:130,crc32.0:10,crc32.1:14,ref_crc32.0:10,ref_crc32.1:14,walk.0:5,erase_bank.0:3,program_bytes.0:3,wipe_buf.0:5,fs_eq_flash.0:4,fs_copy_from_flash.0:4,strlen.0:27 \
        -I"$ROOT/firmware/hw/include" \
        "$ROOT/formal/cbmc/proof_flashstore.c" \
        "$ROOT/firmware/hw/flashstore.c"
done

run_proof "[20/30] Proving bip39.c + eth.c (EIP-55 strict checksum, hex syntax, BIP39 length & ASCII passphrase bounds)..." \
    --slice-formula --unwind 66 --object-bits 10 \
    --unwindset bip39_to_seed.0:260,ct_strlen_public.0:260,hw_zeroize.0:266,prove_bip39_guards.0:18,prove_bip39_guards.1:260 \
    -I"$ROOT/firmware/wallet/include" \
    -I"$ROOT/firmware/hw/include" \
    -I"$ROOT/firmware/third_party/trezor_crypto/upstream" \
    -I"$ROOT/firmware/third_party/secp256k1/upstream/include" \
    "$ROOT/formal/cbmc/proof_bip39_eth.c" \
    "$ROOT/firmware/wallet/bip39.c" \
    "$ROOT/firmware/wallet/eth.c"

run_proof "[21/30] Proving bech32.c + base58.c (SegWit v0/v1 Bech32/Bech32m round-trip, tamper & mixed-case refusal, Base58Check bounds)..." \
    --slice-formula --unwind 40 --object-bits 10 \
    --unwindset base58_encode.0:8,base58_encode.1:10,base58_encode.2:4,base58_encode.3:8,base58_encode.4:8,base58_encode.5:10,convert_bits.0:4,convert_bits.1:56,segwit_addr_encode.0:4,segwit_addr_encode.1:56,segwit_addr_encode.2:8,segwit_addr_encode.3:8,segwit_addr_decode.0:64,segwit_addr_decode.1:64,segwit_addr_decode.2:4,segwit_addr_decode.3:62,strlen.0:64,hrp_checksum.0:4,hrp_checksum.1:4,sha256_Raw.0:34,sha256_Raw.1:34,prove_segwit_v0_roundtrip_and_tamper.2:46,prove_segwit_v1_roundtrip_and_mixed_case.2:66 \
    -Dstrchr=cbmc_fast_strchr \
    -I"$ROOT/firmware/wallet/include" \
    -I"$ROOT/firmware/third_party/trezor_crypto/upstream" \
    "$ROOT/formal/cbmc/proof_bech32_base58.c" \
    "$ROOT/firmware/wallet/bech32.c" \
    "$ROOT/firmware/wallet/base58.c"

run_proof "[22/30] Proving bip32.c + slip10.c (path bounds + hardened-only Ed25519 + Lean equivalence)..." \
    --slice-formula --unwind 68 --object-bits 10 \
    -I"$ROOT/firmware/wallet/include" \
    -I"$ROOT/firmware/hw/include" \
    -I"$ROOT/firmware/third_party/trezor_crypto/upstream" \
    -I"$ROOT/firmware/third_party/secp256k1/upstream/include" \
    "$ROOT/formal/cbmc/proof_slip10_bip32.c" \
    "$ROOT/firmware/wallet/bip32.c" \
    "$ROOT/firmware/wallet/slip10.c"

run_proof "[23/30] Proving signflow.c <-> Lean 4 full-state single-step bisimulation (inductive unbounded trace refinement)..." \
    --unwind 8 \
    -I"$ROOT/firmware/ui/include" \
    -I"$ROOT/firmware/hw/include" \
    -I"$ROOT/firmware/wallet/include" \
    "$ROOT/formal/cbmc/proof_lean_signflow_bisim.c"

run_proof "[24/30] Proving keystore.c <-> Lean 4 vaultUnlock & vaultErase bisimulation (ks_pend + 10th-attempt wipe + flash-first erase)..." \
    --slice-formula --unwind 70 --object-bits 10 \
    -Dsnprintf=cbmc_snprintf \
    -I"$ROOT/firmware/wallet/include" \
    -I"$ROOT/firmware/hw/include" \
    -I"$ROOT/firmware/se/include" \
    -I"$ROOT/firmware/third_party/trezor_crypto/upstream" \
    -I"$ROOT/firmware/third_party/trezor_crypto/upstream/chacha20poly1305" \
    "$ROOT/formal/cbmc/proof_lean_keystore_bisim.c" \
    "$ROOT/firmware/wallet/keystore.c"

run_proof "[25/30] Proving policy.c <-> Lean 4 policySave (25th-word plausible deniability: zero flash writes)..." \
    --slice-formula --unwind 70 --object-bits 10 \
    -Dsnprintf=cbmc_snprintf \
    -I"$ROOT/firmware/wallet/include" \
    -I"$ROOT/firmware/hw/include" \
    -I"$ROOT/firmware/third_party/trezor_crypto/upstream" \
    -I"$ROOT/firmware/third_party/trezor_crypto/upstream/chacha20poly1305" \
    "$ROOT/formal/cbmc/proof_lean_policy_deniability.c" \
    "$ROOT/firmware/wallet/policy.c"

run_proof "[26/30] Proving host.c <-> Lean 4 hostStep full-state USB protocol bisimulation (no sig without approval, busy lock, XMR quota)..." \
    --slice-formula --unwind 34 --object-bits 10 \
    -Dsnprintf=cbmc_snprintf -Dmemcmp=cbmc_fast_memcmp -DMLD_CONFIG_FILE=\"mldsa_ironbond_config.h\" \
    -I"$ROOT/firmware/ui/include" \
    -I"$ROOT/firmware/hw/include" \
    -I"$ROOT/firmware/wallet/include" \
    -I"$ROOT/firmware/third_party/trezor_crypto/upstream" \
    -I"$ROOT/firmware/third_party/trezor_crypto/upstream/ed25519-donna" \
    -I"$ROOT/firmware/third_party/secp256k1/upstream/include" \
    -I"$ROOT/firmware/third_party/mldsa_native" \
    -I"$ROOT/firmware/third_party/mldsa_native/upstream/mldsa" \
    "$ROOT/formal/cbmc/proof_lean_host_bisim.c"

run_proof "[27/30] Proving STM32U585 boot_gates.h + usb_cdc.c <-> Lean 4 (WRP1A/SRAM_RST + USB session epoch)..." \
    --slice-formula --unwind 20 --object-bits 10 \
    -I"$ROOT/formal/cbmc/mock_stm32" \
    -I"$ROOT/firmware/ports/stm32u585" \
    -I"$ROOT/firmware/hw/include" \
    "$ROOT/formal/cbmc/proof_lean_stm32_gates.c"

run_proof "[28/30] Proving STM32U585 boot_stage.h <-> Lean 4 (A/B signed firmware update commit + flash fence)..." \
    --slice-formula --unwind 40 --object-bits 10 \
    -DMLD_CONFIG_FILE=\"mldsa_ironbond_config.h\" \
    -I"$ROOT/firmware/ports/stm32u585" \
    -I"$ROOT/firmware/boot/include" \
    -I"$ROOT/firmware/third_party/mldsa_native" \
    -I"$ROOT/firmware/third_party/mldsa_native/upstream/mldsa" \
    "$ROOT/formal/cbmc/proof_lean_fwupdate.c"

for fn in prove_bad_kind_and_salt_refused prove_denylist_refused prove_int_bounds_and_hex_refused prove_symbolic_wire_safety; do
    run_proof "[29/30] Proving eip712_generic.c::$fn (scalar-only, self-addr, 64b cap, denylist, RISK_DANGER)..." \
        --function "$fn" --slice-formula --unwind 26 --object-bits 10 \
        --unwindset eip712_gen_parse.0:3,eip712_gen_parse.1:26,eip712_gen_parse.2:26,eip712_gen_parse.3:3,eip712_gen_intent.0:3,is_denylisted_type.0:4,is_denylisted_type.1:24,is_denylisted_domain.0:14,ascii_ieq.0:28,ascii_istarts_with.0:16,ascii_icontains.0:18,ascii_icontains.1:28,is_valid_ident.0:28,is_printable_ascii.0:68,is_nonblank_printable_ascii.0:68,looks_like_hex_hash.0:68 \
        -Dsnprintf=cbmc_snprintf \
        -I"$ROOT/firmware/wallet/include" \
        -I"$ROOT/firmware/third_party/trezor_crypto/upstream" \
        "$ROOT/formal/cbmc/proof_eip712_generic.c" \
        "$ROOT/firmware/wallet/eip712_generic.c"
done

run_proof "[29/30] Proving eip712_generic.c::prove_symbolic_scalar_types (20B address + 32B uintN/intN full symbolic)..." \
    --function prove_symbolic_scalar_types --slice-formula --unwind 34 --object-bits 10 \
    --unwindset eip712_gen_parse.0:3,eip712_gen_parse.1:34,eip712_gen_parse.2:34,eip712_gen_parse.3:3,eip712_gen_intent.0:3,is_denylisted_type.0:4,is_denylisted_type.1:24,is_denylisted_domain.0:14,ascii_ieq.0:28,ascii_istarts_with.0:16,ascii_icontains.0:18,ascii_icontains.1:28,is_valid_ident.0:28,is_printable_ascii.0:68,is_nonblank_printable_ascii.0:68,looks_like_hex_hash.0:68 \
    -Dsnprintf=cbmc_snprintf \
    -I"$ROOT/firmware/wallet/include" \
    -I"$ROOT/firmware/third_party/trezor_crypto/upstream" \
    "$ROOT/formal/cbmc/proof_eip712_generic.c" \
    "$ROOT/firmware/wallet/eip712_generic.c"

run_proof "[30/30] Proving monero_wallet.c (XMR path, block-Base58 roundtrip/overflow, mainnet primary/subaddress/integrated + Lean equivalence)..." \
    --slice-formula --unwind 20 --object-bits 10 \
    --unwindset strlen.0:112,cbmc_fast_memcmp.0:34,keccak_256.0:76,xmr_base58_encode.0:12,xmr_base58_encode.1:13,xmr_base58_encode.2:12,xmr_base58_decode.0:10,xmr_base58_decode.1:12,xmr_base58_decode.2:13,xmr_base58_decode.3:12 \
    -DUSE_MONERO=1 -Dstrchr=cbmc_fast_strchr -Dmemcmp=cbmc_fast_memcmp \
    -I"$ROOT/firmware/wallet/include" \
    -I"$ROOT/firmware/hw/include" \
    -I"$ROOT/firmware/third_party/trezor_crypto/upstream" \
    -I"$ROOT/firmware/third_party/trezor_crypto/upstream/ed25519-donna" \
    "$ROOT/formal/cbmc/proof_monero_addr.c" \
    "$ROOT/firmware/wallet/monero_wallet.c"

if [ "$CBMC_JOBS" -gt 1 ]; then
    fail=0
    for i in "${!PIDS[@]}"; do
        if ! wait "${PIDS[$i]}"; then
            echo "=== FAILED: ${LABELS[$i]} ===" >&2
            cat "${LOGFILES[$i]}" >&2
            fail=1
        else
            cat "${LOGFILES[$i]}"
        fi
    done
    if [ "$fail" -ne 0 ]; then
        echo "CBMC FORMAL PROOF SUITE FAILED!" >&2
        exit 1
    fi
fi

echo "ALL 30 CBMC FORMAL PROOFS SUCCEEDED!"
