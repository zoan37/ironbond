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

```sh
./formal/cbmc/run_cbmc.sh
```

## 2. Coverage-Guided Fuzzing (`formal/fuzz/`)
Builds all 8 attack-surface parsers (`proto.c`, `evm.c`/`rlp.c`, `btc.c`, `sol.c`, `monero_tx.c`, `seaport.c`, `message.c`, `rollback.c`) with Clang **libFuzzer + AddressSanitizer + UndefinedBehaviorSanitizer** (`-fno-sanitize-recover=all`):

```sh
./formal/fuzz/run_fuzz.sh 30   # fuzz for 30 seconds (millions of executions)
```

## 3. Lean 4 Protocol Theorems (`formal/lean/`)
Zero-dependency Lean 4 machine-checked proofs (`0 sorry`) of Ironbond's high-level security invariants in [`IronbondProtocol.lean`](lean/IronbondProtocol.lean):

- `boot_rejects_downgrade`, `boot_rejects_duplicate_keys`, `boot_pq_resilience` (2-of-3 post-quantum soundness even if all 3 Schnorr keys break + 1 ML-DSA-65 key is compromised), `boot_rejects_tainted_slot0`, `rollback_monotonic`
- `signflow_refused_never_approves`, `signflow_danger_requires_warning_and_hold`
- `wiped_never_unlocks`, `tenth_wrong_pin_wipes`
- `antiexfil_signature_unique`
- `dice_99_exceeds_255_bits` (`6^99 > 2^255`), `dice_ge_99_exceeds_255_bits`, `framePair_injective`, `seedgen_fails_closed_on_unhealthy_{mcu,tropic,optiga,atecc}`, `seedgen_success_guarantees`, `any_honest_chip_or_dice_changes_seed`

```sh
lean formal/lean/IronbondProtocol.lean
```
