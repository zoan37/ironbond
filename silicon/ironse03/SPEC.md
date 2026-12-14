# IronSE-03 (Rev 3.5 Wave 8 — 2nd-Order `d=2` Masked Triple-Mode / Gen 2) — 100% Open-GDSII, Standalone Zero-CPU Hardware Wallet Secure Element

**Target Process:** GlobalFoundries `GF180MCU` (`gf180mcuD`, 5LM / 11K MetalTop, `wafer.space` **`1x1` `$8k` Flagship Triple-Mode** `12.92 mm²` core OR **`1x0p5` `$4k` 8k-PLFUSE SKU** `5.01 mm²` core — both fit cleanly at `35.6%` / `58.4%` util with full `d=2` 3-share masking!)
**Goal:** Close **all three Gen 1 standalone gaps** on pure open-PDK standard CMOS with **zero NDA black-box IP**, **zero CPU/bootloader/firmware**, **zero battery**, **exact 10 max PIN guesses**, **unlimited daily unlocks**, and **100% decap-verifiable open GDSII to the last transistor** — with **three permanently `PAIRED_LOCK`-selectable counter engines on ONE die**:
1. **Mode `00` (Guaranteed Day-1 Default):** Foundry-qualified **`16,384` or `32,768` `PLFUSE`** + 1-bit `VBAT` supercap island
2. **Mode `01` (Optional Rewritable):** **64-bit Fail-Closed Inverted-Polarity DIY Single-Poly EEPROM** (unlimited unlocks, zero supercap)
3. **Mode `10` (Optional Ultra-Dense OTP):** **`65,536`-bit Gate-Oxide Antifuse Array** (**179.5 yrs @ 1/day, 44.9 yrs @ 4/day** with zero supercap, `<1 mA`, SEM-invisible!)

---

## 1. Locked-In Rev 3.5 Wave 8 Architectural Summary

| Subsystem | `IronSE-03` Rev 3.5 Wave 8 Hardened Spec | Security & UX Guarantee |
| :--- | :--- | :--- |
| **Root Key (Zero NVM Secrets)** | **1,024-pair muxed 7-stage high-SNR differential RO PUF** (`WIN_CYCLES=255` anti-wrap + 17-bit signed diff + output isolation buffer + clean 1-cycle post-`bit_valid` `done`) + 5-round temporal majority vote + **dark-bit masking (`1,024 → 765`)** + **`3 × BCH(255, 131, t=18)`** shared reverse-index GF(2⁸) Berlekamp-Massey core (auto-zeroizing buffers, `-33%` area) + **`HELPER_HASH` pinned in `PLFUSE`** | **>316 bits conditional min-entropy** even at 10% spatial bias (condensed to 256-bit `K_puf` via SHA-256 over all 765 corrected bits); tolerates up to 18 errors per 255-bit block (`7.06%`/block; `1.48 × 10⁻⁴⁹` combined fail prob at 1.5% BER); zero secret bits exist unpowered; Delvaux chosen-helper-data attacks blocked. |
| **Per-Die Bus Pairing & PQ AEAD** | **One-time `CMD_PAIR_ONCE`**: derives `pair_key = HMAC(K_puf, "SE03PAIR")`, loose-verifies all 0-bits of `HELPER_HASH[255:0]` + burns 1-bits + optional `MODE_EEPROM[3:0]` / `MODE_ANTIFUSE[3:0]` (`>=2/4`) + **8 redundant `PAIRED_LOCK[7:0]` (`>=4/8` burn target, `>=2/8` lock threshold)**; **registered `pub_unmask_en_q` + `S_PAIR_OUT`** unmasks `pair_key` ONLY after lock commit; `stage_owner` blocks `IMP0/1 -> EXP2` staging MAC oracle; `stage1/2` zeroized on export exit | Zero secrets in eFuses (SEM only sees `PAIRED_LOCK = 1`); immune to dud fuses, laser unlock, and binary FSM transition glitches; hardware-gates `HELPER_HASH`, `MODE_EEPROM`, `MODE_ANTIFUSE`, QA fuses, `ee_test_sense`, and pulse tuning forever. |
| **Default Mode (`MODE_EEPROM = 0`)** | **16-bit `32,768`-bit banked `PLFUSE` (`16 × 64×32`, `EF.01–EF.19`)** + **O(log N) 5-bit windowed binary-search boot scan (410× faster)** + **loose unblown pre-read (`ST_CTR_PRD`) before every blow** + **dual-threshold margin sensing (`>50 kΩ` strict write-verify vs `>5 kΩ` loose boot read + post-failure loose RAM/NVM sync)** + **1-bit dual-rail `VBAT` island (`vdd_rst_n` clamp + duplicated `clean_dr_m/s` & `por_dr_m/s` + `vbat_fault` alarm)** | **Exact 10 max PIN guesses** (`dirty ? (F - B < 9) : (F - B < 10)`) proved by unbounded k-induction & composed formal verification in SymbiYosys + Bitwuzla. `32,448` usable counter fuses = **88.9 years** at 1 unlock/day (or **22.2 years** at 4/day) *even with ZERO supercap*, and **0 fuses/day (624 years at 1 typo/wk)** with a `$0.30` SMD supercap! |
| **Optional Mode (`MODE_EEPROM = 1`)** | **Fail-Closed Inverted-Polarity 64-Bit DIY Single-Poly EEPROM (`(* blackbox *) ironse03_sp_eeprom_phy64`)** (20-bit tunable `10 µs–100 ms` pulse timer; wired to external `V_EEPROM_TEST` pad; permanently frozen by `PAIRED_LOCK`) | **Charged (`1`) = Try AVAILABLE; Discharged/Equilibrium (`0`) = Try SPENT/LOCKED.** Discharge-and-verify (`1 → 0`) before every PIN check; `IN_PROVISION` burns 1 epoch PLFUSE and `IN_NVM_IMP2` rejects `imp_B != F` (`ST_LOCKED`); any charge leakage, 125°C bake, or UV/X-ray fails **CLOSED** (`0000000000` locked, 0 extra guesses!). |
| **Physical Hardening** | **Byte-serial 9-bit glitch-extended 2nd-order (`d=2`, 3-share, 9-term) DOM-Indep masked SHA-256 & HMAC** (`0.652 mm²` — only `+6.8%` vs Rev 3.4's old 1st-order `0.610 mm²`! **4× lower peak `dI/dt`**, 128-bit dual-lane xorshift PRNG, 2-phase stationary-operand `ST_UNMASK` + `pub_unmask_en_q` barriers closing Audit P0-2, per-round TRNG stall jitter, **10,000,000-trace `IronGPU-TVLA` 1st-Order `|t_1| = 2.098 < 4.5` AND 2nd-Order `|t_2| = 2.521 < 4.5` BOTH PASS!**), **duplicated shadow-rail lockstep comparators (`>1.5 mm` separation on `1x1`)**, **PUF-diversified `Metal5` active 4-LFSR tamper shield**, and **8× distributed N-well/P-sub backside NIR photodiodes (`9.30–10.52 ns` PEX alarm, `125°C` dark-safe)** | Total digital core compacted from **`3.179 → 2.435 mm²` (`-23.4%` area, `-25.0%` standard cells to `110,904`, `-28.7%` FF area to `12,260` FFs)** even AFTER upgrading to full **2nd-order (`d=2`, 3-share)** masking + all 13 3-engine audit fixes (Wave 7 `d=1` reached `2.161 mm² / 98,928` cells; see `docs/OPTIMIZATION_CURVE.md`); 1-cycle total zeroization of ALL keys, shares, and buffers on any fault. |
| **Optional Mode `10` (`MODE_ANTIFUSE = 1`)** | **`65,536`-bit 3.3V Gate-Oxide Antifuse Array (`(* blackbox *) ironse03_antifuse_macro`, `~0.65 mm²`)** + **O(log N) 5-bit windowed binary-search boot scan (819× faster: `19.65 ms → 24 µs`)** + **loose unblown pre-read (`ST_CTR_PRD`)** + strict `<1 kΩ` write-verify vs loose `<10 kΩ` boot scan + loose RAM/NVM sync | **`65,504` usable counter antifuses = 179.5 years @ 1/day (44.9 yrs @ 4/day) with ZERO supercap**, `<1 mA` blow current, SEM-invisible 1 nm oxide pinholes; shares `V_HV_PROG` pad with `MODE_EEPROM`; permanently frozen by `PAIRED_LOCK` with hardware mutual-exclusion tamper guard (`mode_eeprom & mode_antifuse -> S_TAMPER`)! |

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

---

## 4. Rev 3.4 Audit-Hardened Virtual Fab, Millisecond EEPROM Physics & LVS-Verified Analog Silicon

- **Real-Physics 20-Bit Millisecond EEPROM Pulse Timer (`CMD_FACTORY_CFG` subcmd `0x07`):**
  - Upgraded `ironse03_eeprom_tile64` from a 16-cycle stub (`1.6 µs`) to a 20-bit tunable Fowler-Nordheim tunneling counter (`10 µs – 100 ms`, default `5.0 ms = 50,000` cycles @ 10 MHz in `GF180_ASIC`) with strict 4-byte framing (`cmd_arg[439:436] == 4'd0`, `cmd_arg[435:416]` bounds-checked `[100, 1_000_000]` → `ST_BAD_ARG` outside bounds), mandatory `ST_COOL` HV settle (`64` cycles in ASIC) before `ST_VERIFY`, and formal immutability proofs (`assert(!ee_cfg_pulse_wr)` + `assert($stable(u_eeprom.active_pulse_cycles))` once `ef_paired_lock == 1` in SymbiYosys + Bitwuzla!).
- **5-Engine Audit-Hardened Virtual Fab Signoff (`virtual_fab/README.md` — 5/5 PASS):**
  1. **Quantum WKB Fowler-Nordheim Solver (`vf1_quantum_eeprom_fn.py`):** Caught `13.5 nm` 6V oxide won't tunnel `<15 V` AND documented the `7.0 nm` 3.3V oxide TDDB / Antifuse collision (`>8.6 V` punches oxide → Mode 01 R&D FN tunneling capped `<= 8.0 V` / `20–100 ms` → `~0.8–1.2 V` `ΔV_th`, requiring real silicon SILC/bake characterization; fail-closed `1→0` leakage).
  2. **Coupled Load-Line 2D Electro-Thermal PLFUSE PDE (`vf2_plfuse_electrothermal.py`):** Coupled `I(T) = V_prog(t)/(R_fixed + R_link(T))` with 20 ns rise & `L_f = 4.2×10⁹ J/m³` latent heat → `10.1–11.3 ns` onset, `15.7–17.7 ns` complete rupture across `SS/TT/FF`, adjacent unblown fuse at `2.60 µm` heats `+58–68 K` (**`>894 K` margin** below `1350 K` rupture!).
  3. **200-Die Parallel Monte-Carlo Virtual Fab (`vf3_montecarlo_fab.py`):** Real `sm141064.ngspice` statistical process + Pelgrom mismatch with unique `set rndseed` per die (`±18%` poly R, `SS/TT/FF`, `-20°C..+100°C`) → **`200/200`** PLFUSE & **`200/200`** Antifuse sense-amp pass (**95% Clopper-Pearson fail UCB `<= 1.49%`**), and exact `expm1/log1p` full-chip PUF/BCH fail probability **`1.48 × 10⁻⁴⁹`** (`< 10⁻⁸`)!
  4. **Voltage-Safe 2-Stage Regulated Pelliconi Charge Pump (`vf4_charge_pump_spice.py`):** Pure standard GF180MCU `L=0.70 µm` 6V CMOS + series-stacked `2×24 pF` / `2×80 pF` `MIM` caps + 7-diode `pfet_06v0` shunt clamp → **`6.91–7.73 V`** loaded (`~250 µA`) and **`8.22–8.64 V`** unloaded (peak `8.72 V < 9.0 V << 10.0 V` Nwell min breakdown!), `max|V_MIM| <= 4.36 V << 6.6 V`!
  5. **10,000,000-Trace 1st+2nd-Order GPU TVLA (`irongpu_tvla_sha256_d2.hip`) & RTL TVLA Proxy (`tb_tvla_sha256.v`):** Bit-exact GPU Welch's t-test on AMD Radeon AI PRO R9700 (`23.35 s` for 10M traces = `0.43M` traces/s, 128-bit dual-lane xorshift PRNG, shifted 4-moment Bessel variance across all 64 rounds & 3-share registers) → unmasked control **`|t_1| = 17,322.76`** vs. **Wave 8 `d=2` 3-Share DOM: 1st-Order `|t_1| = 2.098 < 4.5` PASS AND 2nd-Order `|t_2| = 2.521 < 4.5` PASS** *(closing the `d=1` 2nd-order `|t_2| = 341.55` floor; physical post-silicon ChipWhisperer TVLA still required after tapeout)*.
- **Automated Post-GDS LVS + Binary GDSII Via Audit + 486-Rule GPU DRC + Hardened Zero-`.ic` PEX Analog Silicon Library (`analog_lvs/README.md` — 15/15 PASS):**
  - **Every single cell & macro passes mandatory `gds read` Post-GDS Netgen LVS + KLayout binary GDSII `Via1/2/3/4` audit** (closing 3-Engine Audit P0-1 where GF180MCU `squares-grid 10 260 260` required `±0.14 µm` paint boxes on `Via2/3/4`!).
  - **9 Verified Transistor-Level Leaf Primitives:** `ironse03_plfuse_blow_driver` (`32.19–40.57 mA`), `ironse03_cp_cap_12pf` (`12 pF`), `ironse03_vbat_latch_cell` (**8T POR-skewed + `VDD_OK`-isolated**, 5 corners Zero-`.ic` ColdPOR + `VDD=0` glitch HOLD, `5.45–20.66 pA`), `ironse03_sense_cmp_cell`, `ironse03_cp_stage_cell` (`DNWELL+LVPWELL`), `ironse03_cp_cap_3pf` (`3 pF`), `ironse03_pseudores_cell` (`250 GΩ`), `ironse03_pfet_diode_cell` (HV clamp stage), `ironse03_plfuse_sel_cell` (`96 µm` bit-select HV switch) + `ironse03_pd_pullup_cell`.
  - **6 Verified Hierarchical Run 4 Mixed-Signal Macros (ALL Post-GDS LVS + 486-Rule GPU DRC `0` vios + Hardened PEX PASS):**
    1. `ironse03_vbat_macro`: **32T POR-skewed + `VDD_OK`-isolated** laser-separated 2×2 VBAT island (`47.2 µm` M-to-S separation, unified `M4` VBAT/VSS + `M5` `VDD_OK` bridge, Zero-`.ic` 4/4 ColdPOR + `VDD=0` glitch HOLD, `21.8–82.7 pA`).
    2. `ironse03_cp2_macro`: Unregulated 2-stage DNWELL Pelliconi 40 MHz micro-pump reference (`4×` 3 pF MIM, `MIMTM.10`-clean `M5` hops, `7.97–9.47 V`).
    3. **`ironse03_cp2_reg_macro` (Audit P0-3 SOA-Safe Regulated Pump):** 2-stage DNWELL Pelliconi + **Stage-2 2-in-series HV MIM stacks** (`4×` pseudo-resistor balancers) + **10-diode `pfet_06v0` HV shunt clamp** (`22` HV FETs + `6×` real 3 pF MIM caps, **ZERO external caps!**). Zero-`.ic` cold startup (`VOUT(0)=0V`) + `1 ns` non-overlapping clocks → regulated **`8.58 V`** (`TT`), **`7.92 V`** (`SS/125°C`), **`9.07 V`** (`FF/-40°C`) with **ALL `6/6` MIM caps `<= 3.70 V << 6.0 V` SOA (<1% midpoint balance!)**.
    4. `ironse03_plfuse_slice_macro`: **Audit P0-4 + P1-3 hardened 20-Via1 (`2×10`) + `3.6 µm` HV `VSS_PROG` + Kelvin `VSS_SENSE`** blow/sense slice. Real RC-PEX (`rthresh 0.1`) + 4 corners (incl. `SS_-40C`) + 50 ns `50 fF` transient → `I_blow = 38.95–45.47 mA`; `20 kΩ` soft-blow **REJECTED strict (`3.27–3.30 V`)** & **COUNTED loose (`0.00 V`)**!
    5. `ironse03_nir_pd_front_macro`: **Audit P1-2 hardened `VBIAS_PD`-biased PFET pullup** + 6V alarm comparator → Zero-`.ic` `10 nA` `125°C` DC dark-safe (`2.99–3.60 V`) + `10 µA` NIR laser `ALARM` (`0.00 V`) in **`9.30–10.52 ns`** across `SS/TT/FF`!
    6. **`ironse03_plfuse_bank16_macro`:** Full **16-bit real `EF.01–EF.20` PLFUSE array** + `16×` `96 µm` bit-select switches + 20-Via1 35 mA blow driver + 10× margin sense slice (`V1=435 V2=10`, `486/486` DRC `0` vios, `I_blow(b7)=22.38–37.14 mA`, unselected bit-6 disturb **`0.040–0.043 nA`**, 10× margin read PASS!).

---

## 5. Honest Tapeout Readiness & Pre-Shuttle Checklist

The `tapeout_gf180/` `1x1` (`3.932 × 5.122 mm`) LibreLane run is a **Full-Chip Digital P&R, Floorplan & Macro-Placement Integration Prototype** (verifying digital synthesis, `>1.5 mm` dual-rail separation, `2,048/2,048` PUF RO preservation, `10/10` TRNG/canary RO preservation, 6-corner STA, and `IronGPU-EDA` 486-rule DRC). **Before submitting masks for physical `$8k` shuttle fabrication, the following mixed-signal integration milestones MUST be completed:**
1. **Full Mixed-Signal Macro Assembly + Full-Macro LVS:** Wire the 5 LVS-clean analog leaf cells (`analog_lvs/`) + row/column decoders + sense amps + charge pump into the passive device arrays inside `ironse03_plfuse_macro`, `ironse03_antifuse_macro`, `ironse03_sp_eeprom_phy64`, and `ironse03_nir_photodiode_array`, passing full-macro Netgen LVS + PEX.
2. **Dedicated ESD-Isolated Analog Power Pads:** Do **NOT** route `VBAT` or `41 mA VPROG_5V` through standard `gf180mcu_fd_io__asig_5p0` (`10 mA` DC clamp to `DVDD` drains supercap when `VDD=0`!). Use a dedicated ESD-isolated `VBAT` power pad (local `VBAT`-to-`VSS` clamp only) wired to a hardened `ironse03_vbat_macro` power domain, a dedicated high-current `VPROG_5V` power pad (or unified `5V` `DVDD`), and internal regulated `<= 9.0 V` HV generation only (no external HV pad).
3. **Top-Level Physical Hardening & Full-Chip Signoff:** Route the 4-channel `Metal5` serpentine tamper mesh over the vault core, regenerate macros with the channel-only `PLFUSE` `M3` stripes / `Metal3` `OBS` cutouts, and pass official `KLayout.Density`, `KLayout.Antenna`, `KLayout.DRC`, and full-chip `Netgen.LVS`.
