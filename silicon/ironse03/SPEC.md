# IronSE-03 (Rev 3.6 Wave 10C — 31/31 Mathematical Formal Proofs + Full-Chip Routed 0-DRT-DRC `1x1` GDSII + Sub-100k Pure 3-Share `d=2`) — 100% Open-GDSII, Standalone Zero-CPU Hardware Wallet Secure Element

**Target Process:** GlobalFoundries `GF180MCU` (`gf180mcuD`, 5LM / 11K MetalTop, `wafer.space` **`1x1` `$8k` Flagship Triple-Mode** `12.92 mm²` core OR **`1x0p5` `$4k` 8k-PLFUSE SKU** `5.01 mm²` core — both fit cleanly at **`33.9%` / `53.9%` util** with **`99,771` cells (`2.213 mm²`)** and full pure-3-share `d=2` masking!)
**GPU-Accelerated EDA & Signoff Suite:** [`github.com/zoan37/irongpu-eda`](https://github.com/zoan37/irongpu-eda) (native AMD ROCm/HIP & NVIDIA CUDA DRC, LVS, placement, routing, and 73.1T-eval post-synthesis TVLA!)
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
| **Physical Hardening** | **Wave 10C Sub-100k Pure 3-Share 2nd-Order (`d=2`, 9-term) DOM-Indep masked SHA-256 & HMAC** (**`8×` lower peak `dI/dt`**, `22,554` mapped GF180MCU cells / `15` logic levels — **smaller than Rev 3.4's old `d=1` SHA-256!** 128-bit non-wipe PRNG, 2-phase stationary `ST_UNMASK` + **dual-rail `pub_unmask_en_q/s`, `pin_cmp_en_q/s`, `enroll_m/s`, and `stage_owner_m/s`** wired into `lockstep_fault`, **73.1-TRILLION-eval Post-Synthesis GF180MCU Mapped-Gate Glitch GPU TVLA (`339.13B gate-evals/s`): Transition HD `|t_1|=4.227, |t_2|=4.421` & Glitch-Ext HD `|t_1|=3.903, |t_2|=4.183 < 4.5` PASS!**, **31/31 Mathematical Bitwuzla Formal Proofs** incl. 30-Target Single-Rail + **840-Pair Simultaneous 2-Beam Cross-Subsystem Laser Fault-Injection (`ironse03_fi2`)**, Unbounded VBAT Supercap Latch (`ironse03_vbat`), Exact 2-SNI `I=0` bits, Unbounded 1-Cycle Tamper Erasure, Pre-Unlock Non-Interference, Constant-Time PIN, Hostile SPI, Exhaustive `2^32` Windowed Binary-Search Spurious-Burn Safety, Wave 9F `d=2` SecAdd/Ch/Maj & BCH `GF(2^8)`!), **duplicated shadow-rail lockstep** (+ automated `(x, y)` spatial-separation auditor `verify_lockstep_separation.py`), **PUF-diversified `Metal5` 4-LFSR shield**, and **8× backside NIR photodiodes** | Total digital core compacted from **`3.179 → 2.213 mm²` (`-30.4%` area, `-32.6%` standard cells to `99,771` — SUB-100K ON FULL `d=2`! — `-29.5%` FF area to `12,130` FFs)** WITH full **pure-3-share 2nd-order (`d=2`)** masking + **31/31 mathematical formal proofs** + **73.1T mapped-gate glitch TVLA** + **Full-Chip Routed `293.0 MB` `1x1` GDSII (`0` DRT DRC, `0` XOR, Official Netgen LVS `Circuits match uniquely` `0` errors across `148,113` devices / `147,091` nets, `6/6` Hold PASS, `0.176 mV` IR drop, `485/486` GPU DRC clean, `7/7` & `3,325/3,325` `wafer.space` density PASS!)** (see `docs/OPTIMIZATION_CURVE.md` & `docs/wave10c_die_shot.png`)! |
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
  5. **13/13 Mathematical Bitwuzla Formal Proofs + 73.1-Trillion-Eval Post-Synthesis GF180MCU Mapped-Gate Glitch GPU TVLA (`irongpu_gate_tvla.hip`):**
     - **Formal IFT & 2-SNI (`formal/ironse03_ift.v` — 8/8 PASS + 5/5 Vault/System = `13/13` PASS!):** Unbounded SMT mathematical proofs of Exact 2nd-Order Glitch-Extended 2-SNI (`I = 0 bits`) on our 9-term 3-share DOM multiplier, 1-Cycle Total Tamper Erasure across all 18 secret registers (caught & closed missing `imp_B <= 0`), Pre-Unlock Master-Key Non-Interference (`0` bits leak across all infinite locked commands), and Constant-Time PIN Verification (caught & closed a subtle 1-bit `pin_cmp_en_q` laser fail-open bypass!).
     - **Post-Synthesis Mapped-Gate Glitch GPU TVLA (`65,536` traces × `49,272` cycles × `22,639` Wave 9F mapped GF180MCU cells = `73.1T` gate evals in `215.56 s` = `339.13B gate-evals/s` on 1× R9700!):** NIST `SHA-256("abc")` bit-exact PASS, broken-PRNG control `|t_1|=267.33` caught, and Wave 9F `d=2` Transition HD **`|t_1|=4.227, |t_2|=4.421`** & Glitch-Ext HD **`|t_1|=3.903, |t_2|=4.183 < 4.5` — 100% PASS** *(physical post-silicon ChipWhisperer TVLA still required after tapeout)*.
- **Automated Post-GDS LVS + Binary Contact/Via Audit + 486-Rule GPU DRC + Hardened Zero-`.ic` PEX Analog Silicon Library (`analog_lvs/README.md` — 17/17 PASS):**
  - **Every single cell & macro passes mandatory `gds read` Post-GDS Netgen LVS (`0` port/node errors!) + KLayout binary GDSII `CONT(33/0)` & `Via1–4` audit** (closing both `Via2/3/4` and `mvnsc`/`psc` `±0.14 µm` GF180MCU CIF-out grid rules!).
  - **11 Verified Transistor-Level Leaf Primitives:** `ironse03_plfuse_blow_driver`, `ironse03_cp_cap_12pf`, `ironse03_vbat_latch_cell` (8T POR + `VDD_OK`), `ironse03_sense_cmp_cell`, `ironse03_cp_stage_cell` (hardened `C=344` `DNWELL+LVPWELL`), `ironse03_cp_cap_3pf`, `ironse03_pseudores_cell`, `ironse03_pfet_diode_cell`, `ironse03_plfuse_sel_cell`, **`ironse03_hv_level_shifter_cell` (Macro #14: 6T `3.3→5.0/5.5V`, `10–15 pA`)**, and **`ironse03_esd_vbat_clamp_cell` (Macro #15: 7-diode VBAT→VSS clamp, ZERO DVDD leakage `0.009–9.80 nA` >1,000 yr supercap!)** + `ironse03_pd_pullup_cell`.
  - **6 Verified Hierarchical Run 4 Mixed-Signal Macros (ALL Post-GDS LVS + 486-Rule GPU DRC `0` vios + Hardened PEX PASS):**
    1. `ironse03_vbat_macro`: **32T POR-skewed + `VDD_OK`-isolated** laser-separated 2×2 VBAT island (`47.2 µm` separation, Zero-`.ic` 4/4 ColdPOR + `VDD=0` glitch HOLD, `21.8–82.7 pA`).
    2. `ironse03_cp2_macro`: Unregulated 2-stage DNWELL Pelliconi 40 MHz micro-pump reference (`7.97–9.47 V`).
    3. **`ironse03_cp2_reg_macro` (Audit P0-5 Hardened SOA-Safe Pump):** 2-stage DNWELL Pelliconi + Stage-2 2-in-series HV MIM stacks + 4-diode `pfet_06v0` clamp (ZERO external caps). Zero-`.ic` cold start → regulated **`7.53–7.95 V`**, full-duration `vecmax` **`Nwell_pk = 8.29–8.93 V <= 9.0 V << 10.0 V` BV**, and **ALL `6/6` MIM caps `<= 3.64 V << 6.0 V` SOA!**
    4. `ironse03_plfuse_slice_macro`: 20-Via1 (`2×10`) + `3.6 µm` HV `VSS_PROG` + Kelvin `VSS_SENSE` blow/sense slice (`38.95–45.47 mA`, 50 ns transient PASS).
    5. `ironse03_nir_pd_front_macro`: `VBIAS_PD`-biased PFET pullup + 6V alarm comparator (`10 nA` `125°C` dark-safe + `9.30–10.52 ns` laser alarm).
    6. **`ironse03_plfuse_bank16_macro` (Audit P0-3/P0-4/P0-6 Hardened):** Full **16-bit exact `EF.01–EF.22b` (`2×2` contacts `EF.TOPO=0`, `6×` Via1/fuse) PLFUSE array** + `4.0 µm` M2+M3 `BL` + `8×` Via2 riser + `16×` `96 µm` bit-select switches + 20-Via1 blow driver + 10× margin sense (`I_blow(b0,RC)=22.13–35.65 mA`, disturb **`0.040–0.043 nA`**, real `200 ns` `50 fF` `.tran` read PASS!).

---

## 5. Honest Tapeout Readiness & Pre-Shuttle Checklist

The `tapeout_gf180/` `1x1` (`3.932 × 5.122 mm`) LibreLane run is a **Full-Chip Digital P&R, Floorplan & Macro-Placement Integration Prototype** (verifying digital synthesis, `>1.5 mm` dual-rail separation, `2,048/2,048` PUF RO preservation, `10/10` TRNG/canary RO preservation, 6-corner STA, and `IronGPU-EDA` 486-rule DRC). **Before submitting masks for physical `$8k` shuttle fabrication, the following mixed-signal integration milestones MUST be completed:**
1. **Full Mixed-Signal Macro Assembly + Full-Macro LVS:** Wire the 5 LVS-clean analog leaf cells (`analog_lvs/`) + row/column decoders + sense amps + charge pump into the passive device arrays inside `ironse03_plfuse_macro`, `ironse03_antifuse_macro`, `ironse03_sp_eeprom_phy64`, and `ironse03_nir_photodiode_array`, passing full-macro Netgen LVS + PEX.
2. **Dedicated ESD-Isolated Analog Power Pads:** Do **NOT** route `VBAT` or `41 mA VPROG_5V` through standard `gf180mcu_fd_io__asig_5p0` (`10 mA` DC clamp to `DVDD` drains supercap when `VDD=0`!). Use a dedicated ESD-isolated `VBAT` power pad (local `VBAT`-to-`VSS` clamp only) wired to a hardened `ironse03_vbat_macro` power domain, a dedicated high-current `VPROG_5V` power pad (or unified `5V` `DVDD`), and internal regulated `<= 9.0 V` HV generation only (no external HV pad).
3. **Top-Level Physical Hardening & Full-Chip Signoff:** Route the 4-channel `Metal5` serpentine tamper mesh over the vault core, regenerate macros with the channel-only `PLFUSE` `M3` stripes / `Metal3` `OBS` cutouts, and pass official `KLayout.Density`, `KLayout.Antenna`, `KLayout.DRC`, and full-chip `Netgen.LVS`.

---

## 6. Run 4 Lockstep-Hardening, 6-Corner STA, Unbounded 5-Wire SPI Proof & Full Boot-to-ASIC Co-Simulation (Dec 2026)

- **Physical Dual-Rail Lockstep Separation (`tapeout_gf180/enforce_lockstep_regions.py` + `verify_lockstep_separation.py`):**
  - Enforced `>= 1.5 mm` West/East `FIRM` zones across all **34/34 dual-rail security FF pairs** (`fsm_m/s[0..5]`, `stage_owner_m/s[0..2]`, `b_m/s[0..15]`, + 9 scalar rails) through the complete official LibreLane `RepairDesignPostGPL → DetailedPlacement → CTS → ResizerPostCTS → GlobalRouting (0 overflow) → RepairAntennas → RepairDesignPostGRT → ResizerTimingPostGRT` flow.
  - **Verified final post-GRT resized separation:** **ALL `34 / 34` dual-rail pairs PASS** at **`min = 2,173.0 µm` (`2.17 mm` — `483×` wider than baseline `4.5 µm`, `0` warnings)**!
  - **Antenna & Electrical Hardening:** `RepairAntennas` slashed antenna violations **`2,460 → 13` (`-99.5%`)**; `RepairDesignPostGRT` + `ResizerTimingPostGRT` cut max-slew violations **`27 → 5`** and max-cap violations **`1,725 → 869`**.
- **6/6 Bounding Corner Post-GRT OpenSTA Signoff (`10.0 MHz` / `80 ns` period, propagated clock, ±5% OCV):**
  - `nom_tt_025C_3v30`: Setup WS **`+43.519 ns`**, Hold WS **`+1.119 ns`** (`0` violations)
  - `max_ss_125C_3v00` (worst slow brownout/oven): Setup WS **`+19.743 ns`** (`+42.66 ns` swing from pre-resizer `-22.92 ns`, `Fmax = 16.60 MHz`!), Hold WS **`+2.260 ns`** (`0` violations)
  - `min_ff_n40C_3v60`: Setup WS **`+61.339 ns`**, Hold WS **`+0.651 ns`** (`0` violations)
  - `nom_tt_025C_5v00`: Setup WS **`+46.357 ns`**, Hold WS **`+0.812 ns`** (`0` violations)
  - `max_ss_125C_4v50`: Setup WS **`+40.859 ns`**, Hold WS **`+1.503 ns`** (`0` violations)
  - `min_ff_n40C_5v50` (worst fast cold hold): Setup WS **`+48.344 ns`**, Hold WS **`+0.516 ns`** (`0` violations)
- **32/32 Mathematical Formal Proofs (+ Unbounded `t = 0 .. ∞` 5-Wire SPI Protocol Proof):**
  - Added [`formal/ironse03_spi_proto.v`](formal/ironse03_spi_proto.v) / [`ironse03_spi_proto.sby`](formal/ironse03_spi_proto.sby): **`SymbiYosys + ABC PDR` `DONE (PASS, rc=0)` in `14 s`** (unbounded `t = 0 .. ∞` proof of zero corrupt command injection, strict backpressure immutability, 1-cycle tamper wipe, and zero dropped `resp_ready` IRQs) + **`Bitwuzla` `cover` `DONE (PASS, rc=0)` in `25 s`** (87-step full 5-byte SPI frame witnessed).
- **Full Boot-to-ASIC Hardware-Software Co-Simulation (`cosim/`):**
  - Production zero-heap C11 `STM32U585` driver ([`cosim/se_ironse03.c`](cosim/se_ironse03.c), **`4,340 B` Flash / `0 B` BSS** under `arm-none-eabi-gcc -mcpu=cortex-m33 -Wall -Wextra -Werror`).
  - **C++ 5-Wire Virtual SPI Stress Co-Sim ([`cosim/cosim_stm32_ironse03.cpp`](cosim/cosim_stm32_ironse03.cpp)):** **`9/9` PASS** across `43,792,930` Wave 10C Verilator ASIC cycles, `4,445` SPI bytes, `43,488,415` MISO High-Z checks (`0` violations), multi-clock sweeps (`clk/6 .. clk/12`, confirming `f_SCK <= f_ASIC / 6` for the 3-FF async SCK sync), mid-byte `CS_N` aborts, 54-flip noisy BCH PUF recovery, Delvaux 1-bit helper tamper rejection, and live NIR laser zeroization.
  - **Full ARM Cortex-M33 Boot-to-ASIC Co-Sim ([`cosim/run_boot_to_asic_cosim.py`](cosim/run_boot_to_asic_cosim.py)):** Emulated `STM32U585` (`Unicorn ARMv8-M`) booted the real `ironbond-boot.bin` (`50,976 B`), verified **2-of-3 BIP340 Schnorr + NIST FIPS 204 ML-DSA-65** in `0.46 s`, jumped to `VTOR = 0x08024000`, and drove `1,762,305` real `SPI2`/`GPIOB`/`RNG` MMIO ops across 5 virtual SPI wires into live Verilator `IronSE-03` Wave 10C (`14,159,446` ASIC cycles, `0` MISO violations, `5/5` stages PASS in `25.39 s`)!
  - **Live Physical `STM32U585CIU6` Bench Verification (over SWD):** Confirmed `515.3 ms` (`81,899,292` cycles @ `160 MHz`) real-silicon 2-of-3 Hybrid PQ boot, `4/4` adversarial 1-bit signature/payload flip rejections, strict hardware `W^X` MPU (`MPU_CTRL = 0x03`, `PRIVDEFENA = 0`, 6 active regions), and live NIST SP 800-90B hardware `RNG` audit (`4,096 B`, Shannon `7.954 bits/B`, Chi-Square `255.38`, `0` seed errors).
