# IronSE-03 (Rev 3.3 Triple-Mode / Gen 2) — 100% Open-GDSII, Standalone Zero-CPU Hardware Wallet Secure Element

**Target Process:** GlobalFoundries `GF180MCU` (`gf180mcuD`, 5LM / 11K MetalTop, `wafer.space` **`1x1` `$8k` shuttle**: `3.932 × 5.122 mm`, `~12.6 mm²` core)
**Goal:** Close **all three Gen 1 standalone gaps** on pure open-PDK standard CMOS with **zero NDA black-box IP**, **zero CPU/bootloader/firmware**, **zero battery**, **exact 10 max PIN guesses**, **unlimited daily unlocks**, and **100% decap-verifiable open GDSII to the last transistor** — with **three permanently `PAIRED_LOCK`-selectable counter engines on ONE die**:
1. **Mode `00` (Guaranteed Day-1 Default):** Foundry-qualified **`16,384` or `32,768` `PLFUSE`** + 1-bit `VBAT` supercap island
2. **Mode `01` (Optional Rewritable):** **64-bit Fail-Closed Inverted-Polarity DIY Single-Poly EEPROM** (unlimited unlocks, zero supercap)
3. **Mode `10` (Optional Ultra-Dense OTP):** **`65,536`-bit Gate-Oxide Antifuse Array** (**179.5 yrs @ 1/day, 44.9 yrs @ 4/day** with zero supercap, `<1 mA`, SEM-invisible!)

---

## 1. Locked-In Rev 3.2 Architectural Summary

| Subsystem | `IronSE-03` Rev 3.2 Hardened Spec | Security & UX Guarantee |
| :--- | :--- | :--- |
| **Root Key (Zero NVM Secrets)** | **1,024-pair muxed differential RO PUF** (17-bit signed diff + output isolation buffer + clean 1-cycle post-`bit_valid` `done`) + 5-round temporal majority vote + **dark-bit masking (`1,024 → 765`)** + **`3 × BCH(255, 131, t=18)`** shared GF(2⁸) Berlekamp-Massey core (auto-zeroizing buffers) + **`HELPER_HASH` pinned in `PLFUSE`** | **>316 bits conditional min-entropy** even at 10% spatial bias (condensed to 256-bit `K_puf` via SHA-256 over all 765 corrected bits); tolerates up to 18 errors per 255-bit block (`7.06%`/block; `5.0 × 10⁻⁸` combined 3-block fail rate at 1.5% independent post-masking BER); zero secret bits exist unpowered; Delvaux chosen-helper-data attacks blocked. |
| **Per-Die Bus Pairing & PQ AEAD** | **One-time `CMD_PAIR_ONCE`**: derives `pair_key = HMAC(K_puf, "SE03PAIR")`, loose-verifies all 0-bits of `HELPER_HASH[255:0]` + burns 1-bits + optional `MODE_EEPROM[3:0]` (`>=2/4`) + **8 redundant `PAIRED_LOCK[7:0]` (`>=4/8` burn target, `>=2/8` lock threshold)**; session AEAD uses independent `"SE03KS0\0"`/`"SE03KS1\0"` and `"SE03RKS0"`/`"SE03RKS1"` keystreams (zero tail reuse!) | Zero secrets in eFuses (SEM only sees `PAIRED_LOCK = 1`); immune to dud fuses AND laser unlock; hardware-gates `HELPER_HASH`, `MODE_EEPROM`, QA fuses, `ee_test_sense`, and pulse tuning forever. |
| **Default Mode (`MODE_EEPROM = 0`)** | **16-bit `32,768`-bit banked `PLFUSE` (`16 × 64×32`, `EF.01–EF.19`)** + **dual-threshold margin sensing (`>50 kΩ` strict write-verify vs `>5 kΩ` loose boot read + post-failure loose RAM/NVM sync)** + **ruthlessly simple 1-bit dual-rail `VBAT` island (`vdd_rst_n` write clamp + duplicated `clean_dr_m/s` & `por_dr_m/s` + `vbat_fault` alarm)** | **Exact 10 max PIN guesses** (`dirty ? (F - B < 9) : (F - B < 10)`) proved by unbounded k-induction & composed formal verification in SymbiYosys + Bitwuzla. `32,448` usable counter fuses = **88.9 years** at 1 unlock/day (or **22.2 years** at 4/day) *even with ZERO supercap*, and **0 fuses/day (624 years at 1 typo/wk)** with a `$0.30` SMD supercap! `IN_PROVISION` burns 1 epoch fuse & `IN_NVM_IMP2` forces `VBAT DIRTY` (zero infinite-guess bypass!). |
| **Optional Mode (`MODE_EEPROM = 1`)** | **Fail-Closed Inverted-Polarity 64-Bit DIY Single-Poly EEPROM (`(* blackbox *) ironse03_sp_eeprom_phy64`)** (wired to external `V_EEPROM_TEST` pad; permanently frozen by `PAIRED_LOCK`) | **Charged (`1`) = Try AVAILABLE; Discharged/Equilibrium (`0`) = Try SPENT/LOCKED.** Discharge-and-verify (`1 → 0`) before every PIN check; `IN_PROVISION` burns 1 epoch PLFUSE and `IN_NVM_IMP2` rejects `imp_B != F` (`ST_LOCKED`); any charge leakage, 125°C bake, or UV/X-ray fails **CLOSED** (`0000000000` locked, 0 extra guesses!). |
| **Physical Hardening** | **Glitch-extended 1st-order 2-share DOM-masked SHA-256 & HMAC** (registered `unmask_en` barrier, 64b/cyc xorshift64 PRNG, 16-cycle per-word remask, 12-cycle registered Kogge-Stone DOM barriers, 1-cycle registered export share barrier), **duplicated shadow-rail lockstep comparators (`>1.5 mm` separation on `1x1`)**, **`Metal5` active 4-LFSR combinational-loop tamper shield**, and **8× distributed N-well/P-sub backside NIR photodiodes (`(* blackbox *)`)** | Designed from day 1 to pass real ChipWhisperer TVLA + backside near-IR laser + frontside FIB torture testing; 1-cycle total zeroization of ALL keys, shares, and buffers on any fault. |
| **Optional Mode `10` (`MODE_ANTIFUSE = 1`)** | **`65,536`-bit 3.3V Gate-Oxide Antifuse Array (`(* blackbox *) ironse03_antifuse_macro`, `~0.65 mm²`)** + strict `<1 kΩ` write-verify vs loose `<10 kΩ` boot scan + loose RAM/NVM sync + pre-lock QA (`[0..31]`) | **`65,504` usable counter antifuses = 179.5 years @ 1/day (44.9 yrs @ 4/day) with ZERO supercap**, `<1 mA` blow current, SEM-invisible 1 nm oxide pinholes; shares `V_HV_PROG` pad with `MODE_EEPROM`; permanently frozen by `PAIRED_LOCK` with hardware mutual-exclusion tamper guard (`mode_eeprom & mode_antifuse -> S_TAMPER`)! |

---

## 2. Exact `K = 1, MAX = 10` Lockout & Anti-Bypass Protocol

- **1-Bit Dual-Rail `VBAT` Island (Duplicated `M`/`S` Latches + `vdd_rst_n` Clamp):**
  - Independent `clean_dr_m[1:0]` & `clean_dr_s[1:0]` latches (`2'b10` = `CLEAN (dirty = 0)`; EVERY other state decodes to `DIRTY`, and any mismatch or invalid codeword asserts `vbat_fault` -> 1-cycle `S_TAMPER`!).
  - `vdd_rst_n == 0` clamps write inputs so warm USB unplugs NEVER corrupt `CLEAN` or raise `vbat_fault`.
  - `por_dr_m/s`: `2'b01` = warm (`vbat_por = 0`); POR wakes `vbat_por = 1` and clears on the first PIN attempt so STM32 UI avoids false tamper panic after cold drawer storage while surfacing genuine evil-maid alerts whenever `F > B`.
- **Anti-Bypass Provision & Import Rules (Closes `P0-1`):**
  - `IN_PROVISION` ALWAYS burns 1 monotonic `PLFUSE` (`F → F + 1`, strict `>50 kΩ` verified) BEFORE setting `B = F`, `VBAT = CLEAN`, or recharging EEPROM.
  - `IN_NVM_IMP2` ALWAYS forces & dual-rail verifies `vbat_dirty == 1` in `MODE_EEPROM = 0` (preventing re-provision + import free guesses), and rejects any blob with `imp_B != F` (`ST_LOCKED`) in `MODE_EEPROM = 1`!
- **Exact `INNER_RELEASE` Ordering (`MODE_EEPROM = 0`):**
  1. **Pre-burn lockout & anti-DoS gate (dual-rail `rel_lock_m || rel_lock_s_n`):** Require `prov && !lock && (F >= B)` and **`(dirty ? ((F - B) < 9) : ((F - B) < 10))`**. If false -> immediately return `ST_LOCKED` with **0 fuses burned**!
  2. **If `dirty == 1` (cold wake OR prior wrong guess):**
     - Burn 1 `PLFUSE` (`F → F + 1`) with **strict `>50 kΩ` margin readback** (up to 4 dud retries; any soft-blow advances `F` via loose sync while STILL failing strict so RAM/NVM never lag; fail-closed `ST_EFUSE_ERR` with 0 PIN checks if none strictly blows!).
     - Clear `vbat_por = 0` while keeping `dirty == 1`, then verify dual-rail `vbat_dirty_m == 1 && vbat_dirty_s == 0` on **both lockstep rails**.
  3. **If `dirty == 0` (warm clean unlock — 0 fuses burned!):**
     - Assert dual-rail `set_dirty_m == 1 && set_dirty_s == 0` (`dirty = 1`, `vbat_por = 0`).
     - Wait 1 cycle and verify dual-rail `vbat_dirty_m == 1 && vbat_dirty_s == 0` on **both lockstep rails**.
  4. **2-Share Masked HMAC-SHA256 PIN Check + Dual-Rail 2-Cycle Temporal Re-Check:**
     - **Right PIN (`PIN_OK`):** Unlock (`unlk = 1`), update `B_new = F`, assert dual-rail **`clean_req_m == 1 && clean_req_s == 0`** (routed `>1.5 mm` apart on `1x1`) to reset `CLEAN (dirty = 0)`.
     - **Wrong PIN:** Stay locked (`dirty` remains `1`); if `(F - B) >= 9` set `lock = 1` and return `ST_LOCKED`; else return `ST_BAD_PIN` + `attempts_left = 10 - ((F - B) + 1)`.

---

## 3. `PLFUSE` Map (`32,768`-Bit Banked Array: `16 × 64×32` on `1x1`)

| Bit Range | Count | Purpose | Write-Gated By |
| :--- | :---: | :--- | :--- |
| `[0 .. 31]` | `32` | Factory QA burn/margin-verify test fuses | `~PAIRED_LOCK` |
| `[32 .. 287]` | `256` | `HELPER_HASH = SHA-256(dark_mask[128B] \|\| bch_syndromes[47B])` (0-bits loose-verified before lock!) | `~PAIRED_LOCK` |
| `[288 .. 295]` | `8` | Redundant `PAIRED_LOCK[7:0]` (blow all 8, `>=4/8` burn target; **locked if `>= 2` read blown**) | One-way `0 → 1` |
| `[296 .. 299]` | `4` | Redundant `MODE_EEPROM[3:0]` (**Mode `01` active if `>= 2` read blown**; default `0`) | `~PAIRED_LOCK` |
| `[300 .. 303]` | `4` | Redundant `MODE_ANTIFUSE[3:0]` (**Mode `10` active if `>= 2` read blown**; default `0`; mutually exclusive w/ `MODE_EEPROM`!) | `~PAIRED_LOCK` |
| `[304 .. 319]` | `16` | Reserved / silicon revision / QA flags | `~PAIRED_LOCK` |
| `[320 .. 32767]` | `32,448` | Monotonic unary PIN-epoch counter `F` (88.9 yrs @ 1/day w/o supercap; 624 yrs @ 1 typo/wk w/ supercap!) | Vault FSM only (`!lock`, pre-burn guard) |
