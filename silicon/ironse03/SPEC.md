# IronSE-03 (Rev 3.5 Wave 7 Triple-Mode / Gen 2) — 100% Open-GDSII, Standalone Zero-CPU Hardware Wallet Secure Element

**Target Process:** GlobalFoundries `GF180MCU` (`gf180mcuD`, 5LM / 11K MetalTop, `wafer.space` **`1x1` `$8k` shuttle**: `3.932 × 5.122 mm`, `~12.6 mm²` core)
**Goal:** Close **all three Gen 1 standalone gaps** on pure open-PDK standard CMOS with **zero NDA black-box IP**, **zero CPU/bootloader/firmware**, **zero battery**, **exact 10 max PIN guesses**, **unlimited daily unlocks**, and **100% decap-verifiable open GDSII to the last transistor** — with **three permanently `PAIRED_LOCK`-selectable counter engines on ONE die**:
1. **Mode `00` (Guaranteed Day-1 Default):** Foundry-qualified **`16,384` or `32,768` `PLFUSE`** + 1-bit `VBAT` supercap island
2. **Mode `01` (Optional Rewritable):** **64-bit Fail-Closed Inverted-Polarity DIY Single-Poly EEPROM** (unlimited unlocks, zero supercap)
3. **Mode `10` (Optional Ultra-Dense OTP):** **`65,536`-bit Gate-Oxide Antifuse Array** (**179.5 yrs @ 1/day, 44.9 yrs @ 4/day** with zero supercap, `<1 mA`, SEM-invisible!)

---

## 1. Locked-In Rev 3.5 Wave 7 Architectural Summary

| Subsystem | `IronSE-03` Rev 3.5 Wave 7 Hardened Spec | Security & UX Guarantee |
| :--- | :--- | :--- |
| **Root Key (Zero NVM Secrets)** | **1,024-pair muxed 7-stage high-SNR differential RO PUF** (`WIN_CYCLES=255` anti-wrap + 17-bit signed diff + output isolation buffer + clean 1-cycle post-`bit_valid` `done`) + 5-round temporal majority vote + **dark-bit masking (`1,024 → 765`)** + **`3 × BCH(255, 131, t=18)`** shared reverse-index GF(2⁸) Berlekamp-Massey core (auto-zeroizing buffers, `-33%` area) + **`HELPER_HASH` pinned in `PLFUSE`** | **>316 bits conditional min-entropy** even at 10% spatial bias (condensed to 256-bit `K_puf` via SHA-256 over all 765 corrected bits); tolerates up to 18 errors per 255-bit block (`7.06%`/block; `1.48 × 10⁻⁴⁹` combined fail prob at 1.5% BER); zero secret bits exist unpowered; Delvaux chosen-helper-data attacks blocked. |
| **Per-Die Bus Pairing & PQ AEAD** | **One-time `CMD_PAIR_ONCE`**: derives `pair_key = HMAC(K_puf, "SE03PAIR")`, loose-verifies all 0-bits of `HELPER_HASH[255:0]` + burns 1-bits + optional `MODE_EEPROM[3:0]` / `MODE_ANTIFUSE[3:0]` (`>=2/4`) + **8 redundant `PAIRED_LOCK[7:0]` (`>=4/8` burn target, `>=2/8` lock threshold)**; **registered `pub_unmask_en_q` + `S_PAIR_OUT`** unmasks `pair_key` ONLY after lock commit; `stage_owner` blocks `IMP0/1 -> EXP2` staging MAC oracle; `stage1/2` zeroized on export exit | Zero secrets in eFuses (SEM only sees `PAIRED_LOCK = 1`); immune to dud fuses, laser unlock, and binary FSM transition glitches; hardware-gates `HELPER_HASH`, `MODE_EEPROM`, `MODE_ANTIFUSE`, QA fuses, `ee_test_sense`, and pulse tuning forever. |
| **Default Mode (`MODE_EEPROM = 0`)** | **16-bit `32,768`-bit banked `PLFUSE` (`16 × 64×32`, `EF.01–EF.19`)** + **O(log N) 5-bit windowed binary-search boot scan (410× faster)** + **loose unblown pre-read (`ST_CTR_PRD`) before every blow** + **dual-threshold margin sensing (`>50 kΩ` strict write-verify vs `>5 kΩ` loose boot read + post-failure loose RAM/NVM sync)** + **1-bit dual-rail `VBAT` island (`vdd_rst_n` clamp + duplicated `clean_dr_m/s` & `por_dr_m/s` + `vbat_fault` alarm)** | **Exact 10 max PIN guesses** (`dirty ? (F - B < 9) : (F - B < 10)`) proved by unbounded k-induction & composed formal verification in SymbiYosys + Bitwuzla. `32,448` usable counter fuses = **88.9 years** at 1 unlock/day (or **22.2 years** at 4/day) *even with ZERO supercap*, and **0 fuses/day (624 years at 1 typo/wk)** with a `$0.30` SMD supercap! |
| **Optional Mode (`MODE_EEPROM = 1`)** | **Fail-Closed Inverted-Polarity 64-Bit DIY Single-Poly EEPROM (`(* blackbox *) ironse03_sp_eeprom_phy64`)** (20-bit tunable `10 µs–100 ms` pulse timer; wired to external `V_EEPROM_TEST` pad; permanently frozen by `PAIRED_LOCK`) | **Charged (`1`) = Try AVAILABLE; Discharged/Equilibrium (`0`) = Try SPENT/LOCKED.** Discharge-and-verify (`1 → 0`) before every PIN check; `IN_PROVISION` burns 1 epoch PLFUSE and `IN_NVM_IMP2` rejects `imp_B != F` (`ST_LOCKED`); any charge leakage, 125°C bake, or UV/X-ray fails **CLOSED** (`0000000000` locked, 0 extra guesses!). |
| **Physical Hardening** | **Byte-serial 9-bit glitch-extended 1st-order 2-share DOM-masked SHA-256 & HMAC** (`-29.9%` area, **4× lower peak `dI/dt`**, registered `unmask_en_q` gated-wire `digest`, registered `pin_cmp_en_q` barrier, per-round TRNG stall jitter, **10,000,000-trace `IronGPU-TVLA |t_1| = 2.308 < 4.5` PASS!**), **duplicated shadow-rail lockstep comparators (`>1.5 mm` separation on `1x1`)**, **PUF-diversified `Metal5` active 4-LFSR tamper shield**, and **8× distributed N-well/P-sub backside NIR photodiodes (`9.61 ns` PEX alarm)** | Total digital core compacted from **`3.179 → 2.161 mm²` (`-32.0%` area, `-33.1%` standard cells to `98,928 < 100k`, `-36.4%` FF area to `10,936` FFs)** across Waves 1–7 (see `docs/OPTIMIZATION_CURVE.md`) while strengthening side-channel & fault defenses; 1-cycle total zeroization of ALL keys, shares, and buffers on any fault. |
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
  5. **10,000,000-Trace 1st+2nd-Order GPU TVLA (`irongpu_tvla_sha256.hip`) & RTL TVLA Proxy (`tb_tvla_sha256.v`):** Bit-exact GPU Welch's t-test on AMD Radeon AI PRO R9700 (`12.37 s` for 10M traces = `0.81M` traces/s, realistic 312 kbps stalled TRNG, shifted 4-moment Bessel variance across all 64 rounds & 896 physical masked register bits) → unmasked control **`|t| = 17,331.24`** vs. **IronSE-03 DOM 1st-Order `|t| = 2.308 < 4.5` PASS** (2nd-Order `|t| = 341.55` quantifying the `d=1` Boolean masking floor; physical post-silicon ChipWhisperer TVLA still required after tapeout).
- **Automated LVS + 486-Rule GPU DRC + Post-Layout PEX Analog Silicon Library (`analog_lvs/README.md` — 11/11 PASS):**
  - **7 Verified Transistor-Level Leaf Primitives:** `ironse03_plfuse_blow_driver` (18-finger `nfet_06v0`, `32.19–40.57 mA`), `ironse03_cp_cap_12pf` (`12 pF` MIM), `ironse03_vbat_latch_cell` (6T writable `L=1.0 µm` 6V latch, `10.03 pA`), `ironse03_sense_cmp_cell` (5T shared-diffusion 6V comparator), `ironse03_cp_stage_cell` (`DNWELL+LVPWELL` 4T Pelliconi stage), `ironse03_cp_cap_3pf` (`38.5×38.5 µm` 3 pF MIM, 4× smaller!), and `ironse03_pseudores_cell` (`250 GΩ` sub-threshold `pfet_06v0` pseudo-resistor, `13.97 pA`).
  - **4 Verified Hierarchical Run 4 Mixed-Signal Macros (ALL Netgen LVS + 486-Rule GPU DRC `0` vios + 3-Corner PEX PASS):**
    1. `ironse03_vbat_macro`: 24-transistor laser-separated 2×2 quadrant VBAT island (`47.2 µm` M-to-S diagonal separation, unified M4 VBAT/VSS grid, `40.12 pA` @ TT/25°C, `82.65 pA` @ FF/85°C, `21.82 pA` @ SS/1.8V).
    2. `ironse03_cp2_macro`: 2-stage DNWELL Pelliconi 40 MHz micro-charge-pump + `4×` real `3 pF` MIM caps (`~115×97 µm = 0.011 mm²`, **ZERO external capacitors**, `8.81 V` @ TT/3.3V, `7.97 V` @ SS/3.0V, `9.47 V` @ FF/3.6V across real `mimcap_*` corners).
    3. `ironse03_plfuse_slice_macro`: 35 mA PLFUSE blow driver + 5T 6V margin comparator (`38×17 µm`, `I_blow = 38.95–45.47 mA`; proves `20 kΩ` soft-blow is **REJECTED** by strict `>50 kΩ` verify & **COUNTED** by loose `>5 kΩ` boot read across ALL 3 PVT corners!).
    4. `ironse03_nir_pd_front_macro`: Backside NIR laser photodiode TIA (`250 GΩ` pseudo-resistor pullup + 6V comparator, `~10×21 µm`, `<15 pA` dark standby, triggers full-rail `3.27 V → 0.00 V` `ALARM` in **`9.26–10.13 ns`** on a `10 µA` `50 ns` NIR laser pulse across TT/SS/FF!).

---

## 5. Honest Tapeout Readiness & Pre-Shuttle Checklist

The `tapeout_gf180/` `1x1` (`3.932 × 5.122 mm`) LibreLane run is a **Full-Chip Digital P&R, Floorplan & Macro-Placement Integration Prototype** (verifying digital synthesis, `>1.5 mm` dual-rail separation, `2,048/2,048` PUF RO preservation, `10/10` TRNG/canary RO preservation, 6-corner STA, and `IronGPU-EDA` 486-rule DRC). **Before submitting masks for physical `$8k` shuttle fabrication, the following mixed-signal integration milestones MUST be completed:**
1. **Full Mixed-Signal Macro Assembly + Full-Macro LVS:** Wire the 5 LVS-clean analog leaf cells (`analog_lvs/`) + row/column decoders + sense amps + charge pump into the passive device arrays inside `ironse03_plfuse_macro`, `ironse03_antifuse_macro`, `ironse03_sp_eeprom_phy64`, and `ironse03_nir_photodiode_array`, passing full-macro Netgen LVS + PEX.
2. **Dedicated ESD-Isolated Analog Power Pads:** Do **NOT** route `VBAT` or `41 mA VPROG_5V` through standard `gf180mcu_fd_io__asig_5p0` (`10 mA` DC clamp to `DVDD` drains supercap when `VDD=0`!). Use a dedicated ESD-isolated `VBAT` power pad (local `VBAT`-to-`VSS` clamp only) wired to a hardened `ironse03_vbat_macro` power domain, a dedicated high-current `VPROG_5V` power pad (or unified `5V` `DVDD`), and internal regulated `<= 9.0 V` HV generation only (no external HV pad).
3. **Top-Level Physical Hardening & Full-Chip Signoff:** Route the 4-channel `Metal5` serpentine tamper mesh over the vault core, regenerate macros with the channel-only `PLFUSE` `M3` stripes / `Metal3` `OBS` cutouts, and pass official `KLayout.Density`, `KLayout.Antenna`, `KLayout.DRC`, and full-chip `Netgen.LVS`.
