# IronSE-03 (Rev 3.2) — Fail-Closed Fuse & Physical Security Verification Matrix

This document enumerates every **fuse-failure, replay, lockout-bypass, side-channel, and fault-injection scenario** explicitly verified in simulation (`sim/`), unbounded formal verification (`formal/`), and GF180MCU synthesis.

## 1. Fail-Closed Fuse & Anti-Infinite-Guess Tests

| Test ID | Attack / Manufacturing Defect | Expected Behavior | Verified By |
| :--- | :--- | :--- | :--- |
| **FUSE-01** | **Dead / unblowable PLFUSE** (all 5 adjacent cells fail to blow) | `OP_BURN_CTR` returns `op_err = 1, op_ok = 0`; vault returns `ST_EFUSE_ERR` with **0 PIN checks executed** (`S_REL_HMAC` unreachable). | `tb_efuse_vbat` + `tb_ironse03` #8a + SBY Invariant 2 |
| **FUSE-02** | **VPROG starvation / "soft-blow" attack** (attacker lowers 5V rail so fuse reaches ~15 kΩ — reads `1` loose, `0` strict `>50 kΩ`) | Strict `>50 kΩ` write-verify rejects the blow (`op_err = 1`) and loose-syncs RAM `fuse_F` (`ST_CTR_LCHK`); vault aborts `ST_EFUSE_ERR` with **0 PIN checks** (strictly fail-closed & punishes VPROG starvation!). | `tb_efuse_vbat` + `tb_ironse03` #8b + SBY Invariant 2 + Composed SBY |
| **FUSE-03** | **Locked-out fuse-exhaustion DoS** (attacker spams wrong PINs or rips supercap repeatedly after hitting 10 tries) | Pre-burn guard `dirty ? (F - B < 9) : (F - B < 10)` blocks `OP_BURN_CTR` before touching VPROG -> **0 extra fuses burned**. | `tb_ironse03` #10b + SBY Invariant 1 |
| **FUSE-04** | **`IN_PROVISION → IN_NVM_IMP → IN_RELEASE` reset attack (PLFUSE mode)** *(Round-1 Audit P0-1)* | `IN_PROVISION` burns 1 PLFUSE (`F → F+1`) first, AND `IN_NVM_IMP2` forces & dual-rail verifies `vbat_dirty == 1` -> **0 free guesses**! | `tb_ironse03` #9a–9b + SBY Invariant 3 |
| **FUSE-05** | **`IN_PROVISION → IN_NVM_IMP` recharge replay (`MODE_EEPROM=1`)** *(Round-1 Audit P0-1)* | `IN_PROVISION` burns 1 epoch PLFUSE (`F → F+1`), and `IN_NVM_IMP2` rejects any blob with `imp_B != F` -> **`ST_LOCKED`**! | `tb_ironse03` #14 + SBY Invariant 3 |
| **FUSE-06** | **Old external vault blob replay** (attacker snapshots STM32 flash at `B = 1`, exhausts tries to lockout, replays `B = 1` blob) | `F - B_old >= 10` trips pre-burn guard -> immediate **`ST_LOCKED`** with 0 guesses & 0 fuses burned. | `tb_ironse03` #10c + SBY Invariant 1 |
| **FUSE-07** | **Full 32,768-bit address boundary (`addr = 32767`)** *(Round-1 Codex P0-01)* | 16-bit addressing (`{1'b0, addr} < FUSE_BITS[16:0]`) scans & counts all `32,448` counter fuses accurately with zero truncation. | `tb_efuse_vbat` (32,768-bit run) |
| **FUSE-08** | **Post-`PAIRED_LOCK` write-gate** (attempting pulse tuning, QA fuses, `HELPER_HASH`, `CMD_PAIR_ONCE`, or `ee_test_en` after lock) | Permanently blocked in both vault FSM AND `ironse03_efuse_ctrl` hardware (`lock_pop >= 2/8`); `ee_test_sense` permanently gated to `0`. | `tb_ironse03` #3b–3c + SBY Invariant 4 + Composed SBY Property 3 |
| **FUSE-09** | **Inverted DIY EEPROM stuck-1 discharge fault (`MODE_EEPROM=1`)** | Cell fails `1 → 0` readback verify -> `ST_EFUSE_ERR`, **0 PIN checks**. | `tb_ironse03` #13 + SBY Invariant 2 |
| **FUSE-10** | **Inverted DIY EEPROM charge leakage / 125°C bake / UV (`MODE_EEPROM=1`)** | Floating-gate electrons leak `1 → 0` (available → spent) -> fails **CLOSED** (`0000000000` -> `ST_LOCKED`, **0 extra guesses**!). | `tb_ironse03` #15 |
| **FUSE-11** | **Gate-Oxide Antifuse weak breakdown & duds (`MODE_ANTIFUSE=1`)** *(Rev 3.3)* | Weak oxide breakdown (`1..10 kΩ`) fails strict `<1 kΩ` verify (`ST_EFUSE_ERR`, **0 PIN checks**!) & loose-syncs `af_F`; 5 duds fail closed; exact 10-guess lockout + anti-DoS; `mode_eeprom & mode_antifuse -> S_TAMPER`. | `tb_efuse_vbat` (65,536-bit) + `tb_ironse03` #17–23 + Composed SBY |

## 2. Physical, Cryptographic & Lockstep Hardening Tests

| Test ID | Attack / Threat | Defense | Verified By |
| :--- | :--- | :--- | :--- |
| **PHYS-01** | **Delvaux chosen-helper-data attack** (1-bit tamper in PUF dark-bit mask or BCH syndrome) | `SHA-256(dark_mask \|\| syndromes)` checked via dual-rail `eq_256_hlp_m/s` against PLFUSE-pinned `HELPER_HASH` before touching PUF -> `ST_AUTH_FAIL`. | `tb_ironse03` #4a + `tb_puf_bch` |
| **PHYS-02** | **Extreme PUF thermal/aging drift (`7.06%` BER/block)** | `3 × BCH(255, 131, t=18)` corrects 54 simultaneous flips across 765 bits; 19+ flips/block fails closed (`word_out = 0`); `word_out` auto-zeroized after `done`. | `tb_puf_bch` + `tb_ironse03` #4b |
| **PHYS-03** | **VBAT 1-bit laser flip / VDD-off clamp race** *(Round-1 Audit P0-4)* | `vdd_rst_n` write clamp + duplicated `clean_dr_m/s` latches & independent decoders + invalid-codeword scrub -> `vbat_fault` -> `S_TAMPER`. | `tb_efuse_vbat` + SBY Invariants 5–7 + Composed SBY Properties 1–2 |
| **PHYS-04** | **Metal5 frontside FIB cut / backside NIR laser** *(Round-1 Audit P0-6)* | 4 independent coprime LFSRs across 0-cycle combinational M5 loops + 8× `(* blackbox *)` NIR photodiodes -> `S_TAMPER` zeroizing ALL secret shares & buffers. | `tb_ironse03` #11, #16 + SBY Invariant 6 |
| **PHYS-05** | **1st-order DPA & glitch leakage** *(Round-1 P0-3 + Round-2 P0-1)* | Single-domain AND gates clamping EVERY cross-share XOR/compare outside authorized states, 64b/cyc xorshift64 PRNG, 12-cycle registered Kogge-Stone DOM barriers, 1-cycle registered export share barrier, dual-rail comparators. | `tb_sha_hmac_masked` (incl. `unmask_en=0`) + `tb_ironse03` |
| **PHYS-06** | **AEAD keystream tail reuse & seq wraparound** *(Round-1 P0-2 + Round-2 P2-1)* | Separate HMAC domains `"SE03KS0\0"`/`"SE03KS1\0"` and `"SE03RKS0"`/`"SE03RKS1"` for all 288 bits + session close at `sess_seq == 0xFFFF_FFFE`. | `tb_ironse03` #6 |
