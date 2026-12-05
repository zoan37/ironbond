# Ironbond Formal Verification & Fuzzing

Three complementary verification layers covering Ironbond's C firmware and high-level security protocol:

## 1. CBMC Bounded Model Checking (`formal/cbmc/`)
Formally verifies the **actual C firmware source code** (no separate model drift) against out-of-bounds memory access, pointer errors, signed/unsigned overflow, division by zero, undefined shifts, and custom security assertions over **all** symbolic inputs:

- [`proof_rlp.c`](cbmc/proof_rlp.c) → `firmware/wallet/rlp.c`: cursor monotonicity, slice containment, strict single-byte and numeric canonicality.
- [`proof_proto.c`](cbmc/proof_proto.c) → `firmware/ui/proto.c`: TLV allowlist enforcement, duplicate-tag rejection, printable-ASCII NUL-termination.
- [`proof_u256.c`](cbmc/proof_u256.c) → `firmware/wallet/u256.c`: exact `u256_mul_u64` overflow checks, fail-closed `decimals > 24` unlimited approval rule, `u256_gte_u64` consistency.
- [`proof_signflow.c`](cbmc/proof_signflow.c) → `firmware/ui/signflow.c`: `ST_REFUSED` can never reach `FLOW_APPROVED`; 500 ms + button-release guard; multi-page and `RISK_WARN`/`RISK_DANGER` hold-duration invariants.
- [`proof_boot.c`](cbmc/proof_boot.c) → `firmware/boot/fwimage.c` + `firmware/boot/rollback.c`: 2-of-3 hybrid Schnorr + ML-DSA-65 threshold, pairwise-distinct keys, unused-slot zero check, monotonic downgrade refusal, and Cortex-M33 ARM vector-table bounds.
- [`proof_entropy.c`](cbmc/proof_entropy.c) → `firmware/wallet/entropy.c`: `< 99` dice refusal, non-`'1'..'6'` refusal, ascending/descending pattern refusal, and fail-closed TRNG source/RCT checks.
- [`proof_rollback.c`](cbmc/proof_rollback.c) → `firmware/boot/rollback.c`: dual-slot rollback monotonicity, symbolic ECC double-error handling, tampered committed-pair refusal, and trailing-garbage refusal.
- [`proof_feeguard.c`](cbmc/proof_feeguard.c) → `firmware/wallet/feeguard.c`: 64-bit fee refusal across all 5 chain limit structs, monotonic risk escalation, and warning buffer NUL-termination.
- [`proof_keystore.c`](cbmc/proof_keystore.c) → `firmware/wallet/keystore.c`: exact 6–16 ASCII digit constant-time PIN validation.

```sh
./formal/cbmc/run_cbmc.sh
```

## 2. Coverage-Guided Fuzzing (`formal/fuzz/`)
Seeds a real vector corpus (`gen_corpus.py`) and builds two Clang **libFuzzer + AddressSanitizer + UndefinedBehaviorSanitizer** (`-fno-sanitize-recover=all`) targets:
- [`fuzz_parsers.c`](fuzz/fuzz_parsers.c): all 8 attack-surface parsers (`proto.c`, `evm.c`/`rlp.c`, `btc.c` PSBT, `sol.c`, `monero_tx.c`, `seaport.c`, `message.c`/SIWE, `rollback.c`/ARM vectors).
- [`fuzz_storage.c`](fuzz/fuzz_storage.c): `flashstore.c` (corrupted/torn flash + ECC recovery) + `policy.c` (tampered AEAD policy books + passphrase zero-flash).

```sh
./formal/fuzz/run_fuzz.sh 30 16   # fuzz 30s x 16 parallel workers
```

## 3. Lean 4 Protocol Theorems (`formal/lean/`)
Zero-dependency Lean 4 machine-checked proofs (`27` theorems, `0 sorry`) of Ironbond's high-level security invariants in [`IronbondProtocol.lean`](lean/IronbondProtocol.lean):

- **Bootloader & rollback:** `boot_rejects_downgrade`, `boot_rejects_duplicate_keys`, `boot_pq_resilience`, `boot_rejects_tainted_slot0`, `rollback_monotonic`
- **Clear-signing UI:** `signflow_refused_never_approves`, `signflow_danger_requires_warning_and_hold`
- **Triple-SE PIN & key binding:** `wiped_never_unlocks`, `tenth_wrong_pin_wipes`, `chained_proof3_binds_prior_secrets`, `master_key_requires_all_four_factors`
- **Anti-exfil:** `antiexfil_signature_unique`
- **4-Chip TRNG + physical dice:** `dice_99_exceeds_255_bits` (`6^99 > 2^255`), `dice_ge_99_exceeds_255_bits`, `framePair_injective`, `seedgen_fails_closed_on_unhealthy_{mcu,tropic,optiga,atecc}`, `seedgen_success_guarantees`, `any_honest_chip_or_dice_changes_seed`
- **25th-word deniability & extension isolation:** `passphrase_policy_writes_zero_flash`, `extension_wallet_switch_hides_accounts`, `extension_wallet_switch_refuses_signing`, `extension_unapproved_origin_refused`
- **Glitch double-check immunity:** `double_check_blocks_glitch_r1`, `double_check_blocks_glitch_r2`

```sh
lean formal/lean/IronbondProtocol.lean
```

## 4. Cortex-M33 Single-Glitch Fault Simulation (`tools/faultsim.py`)
Compiles `fw_verify` and `signflow_tick` for Cortex-M33 and uses Unicorn to skip every single executed instruction one at a time across 6 attack scenarios (7,344 instruction skips, 0 bypasses).
