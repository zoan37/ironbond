# IronSE-03 Silicon Optimization Loss Curve (Rev 3.4 → Rev 3.6 Wave 10C Sub-100k `d=2` + 31/31 Formal Proofs + Routed 0-DRT-DRC `1x1` GDSII!)

Every data point below was measured **apples-to-apples** using Yosys + ABC technology mapping against the official GlobalFoundries `GF180MCU` 5V standard-cell Liberty library (`gf180mcu_fd_sc_mcu7t5v0__tt_025C_5v00.lib`, `-DGF180_ASIC`, including all 2,048 differential RO-PUF ring oscillators and 10 TRNG/canary ROs), and verified across:
- **46 / 46** unit tests (`tb_puf_bch`, `tb_efuse_vbat`, `tb_sha_hmac_masked`)
- **32 / 32** full-chip Verilator E2E tests (`tb_ironse03` across PLFUSE, EEPROM, and Antifuse modes)
- **31 / 31** parallel SymbiYosys + Bitwuzla mathematical proofs (`3` vault k-induction/BMC/cover + `2` 5-module composed system + `8` IFT/2-SNI non-interference & constant-time PIN + **`2` 30-target single-rail laser FI** + **`2` 840-pair simultaneous 2-beam cross-subsystem laser FI** + **`2` unbounded VBAT supercap latch** + **`2` hostile SPI slave** + **`4` real PLFUSE/Antifuse + exhaustive `2^32` binary-search spurious-burn safety** + **`6` Wave 9F `d=2` SecAdd/Ch/Maj & BCH `GF(2^8)` algebraic proofs!**)
- **73.1-TRILLION-eval Post-Synthesis GF180MCU Mapped-Gate Glitch GPU TVLA (`IronGPU-GateTVLA`):** `22,639` Wave 9F mapped GF180MCU cells (`3,706` DFFs, `18,933` comb gates across `15` levels), ALL `49,272` clock cycles × `65,536` traces in `215.56 s` (**`339.13B gate-evals/s`!**) — Transition HD **`|t₁|=4.227, |t₂|=4.421`** AND Glitch-Ext HD **`|t₁|=3.903, |t₂|=4.183 < 4.5` — 100% PASS!**
- **17 / 17** real transistor-level GF180MCU analog cells & hierarchical macros (Binary GDSII Contact/Via Audit + hardened `gds read` Post-GDS Netgen Official LVS `0` port/node errors + 486-rule `IronGPU-EDA` GPU DRC `0` vios + hardened zero-`.ic` multi-corner PEX SPICE — incl. `3.3→5.0V` HV Level Shifter & 7-Diode ESD-Isolated `VBAT` Pad Clamp!)
- **Full-Chip Routed Wave 10C `1x1` Silicon Signoff (`293.0 MB` GDSII, `docs/wave10c_die_shot.png`):**
  - **OpenROAD FastRoute + Detailed Route + Official Netgen LVS:** **`0 / 0 / 0` congestion (`47.14%` util)** → **`0` DRT DRC violations** (Iter 21 → `0`, `31.910 m` WL, `1,471,018` vias, `0` disconnected pins) → **`0` Magic-vs-KLayout GDSII XOR** → **Official Netgen LVS `Circuits match uniquely` (`0` errors across `148,113` devices / `147,091` nets!)**!
  - **6-Corner Post-Route STA + IR Drop:** **`0` Hold violations across ALL `6/6` corners** (`+0.167 ns` worst hold WS); **`5/6` corners `0` Setup violations @ `12.5 MHz`** (`20.4 MHz` @ 3.3V nom, `15.1 MHz` @ `max_ss_125C_4v50`, `29.2 MHz` @ 5.0V nom; `9.71 MHz` @ `max_ss_125C_3v00`); **`0.176 mV` worst-case IR drop** (`41.41 mW` total power)!
  - **Cold Zero-KLayout `IronGPU-EDA` GPU Signoff (`293.0 MB` GDSII on 1× R9700):** `IronGPU-GDSAudit` **`0/0/0/0/0` in `913 ms` (`1.50 ms` GPU)**; **`485/486` GF180MCU GPU DRC rules `0` vios in `22.72 s`** (100% of digital fabric + padring + sealring + fill clean; only placeholder `plfuse` blackbox `EF.TOPO` pending Run 4 real bank drop-in); **`7/7` global & `3,325/3,325` `400×400 µm` `wafer.space` CMP density windows PASS in `117.46 ms`**; `IronGPU-RCX` **`38.53 ms`** (3 PVT corners, `44.56M` segs/s, `319.5 ps` worst Elmore delay)!
  - **GPU End-to-End Routing Frontier (`IronGPU-GR v10` + `IronGPU-DRT v2` on Wave 10C, `145,143` nets):** `IronGPU-GR v10` routed all `145,143` nets in **`22.96 s` (`7.80×` faster than 32-thread FastRoute!)** with **`32.147 m` WL (`-3.44 m` = `-9.66%` shorter!)** and only **`2` 3D ovf out of `3.83M` segs (`99.99995%` clean, `H=0`)**; `IronGPU-DRT v2` routed all `145,143` real `.odb` nets on a full-chip `7,021×9,146×5` (`1.28 GB`) VRAM grid in **`13.11 s` GPU** (`99.85%` strict `0`-short on compact real-pin nets → `3.14M` real copper segs + `2.32M` vias encoded into `.odb`/`.def`)!

---

## Compounding Silicon Loss Curve

| Wave | Key Architectural Optimization | Total Digital Area (`mm²`) | Standard Cells | Sequential FF Area (`mm²`) | Est. CMOS Transistors (`×10³`) | Security / Performance Delta |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| **Rev 3.4 Baseline** | Triple-Mode Vault (32k PLFUSE + 64k Antifuse + 64b EEPROM + 32-bit `d=1` DOM SHA-256 + 11-stage PUF) | **3.179** | **147,956** | **1.095** | ~740k | Baseline (`19.65 ms` 64k AF boot; 32-bit peak `dI/dt`; 1st-order `d=1`) |
| **Rev 3.5 Wave 1** | Shift-reg `dark_mask`/`puf_b` + 3-bit factored HMAC mux + cyclic BCH + **O(log N) windowed binary-search boot scan** + 7-stage high-SNR PUF + PUF-diversified M5 shield | **2.997** | ~137,800 | 1.092 | ~689k | **819× faster** 64k AF boot (`19.65 ms → 24 µs`); stronger PUF SNR & per-die M5 shield |
| **Rev 3.5 Wave 2** | Circular-shift `W_a/W_b` refresh + eliminated 192 temp FFs (`en/an/wt`) + per-round 1-bit TRNG stall jitter + unified dual-rail comparators & gated recombination | **2.936** | ~134,100 | 1.087 | ~671k | Stronger round-desynchronized DPA defense (`|t₁| = 2.21 < 4.5` @ 1M traces) |
| **Rev 3.5 Wave 3** | Eliminated 255-FF `word_out` duplicate in `ironse03_bch255` (1-cycle gated `w_buf`) + flat `resp_payload_w` mux | **2.933** | ~133,800 | 1.071 | ~669k | Zero security compromise (`w_buf` still auto-zeroes next cycle) |
| **Rev 3.5 Wave 4A** | **Byte-Serial 9-Bit Glitch-Extended DOM Kogge-Stone SecAdd** + zero-duplicate `digest_a/b` (`-782` FFs in SHA-256!) | **2.828** | **126,446** | **1.025** | ~632k | **4× lower peak `dI/dt` switching current** on every nonlinear DOM SecAdd! |
| **Rev 3.5 Wave 4B+4C** | Pulled `resp_data`/`io_buf`/`puf_b`/`dark_mask` out of nested `case(fsm_m)` (`-20,700` `$pmux` bits) + eliminated `v_buf` (255 FFs) & `T[0:18]` (152 FFs) via reverse-index in-place BM in `bch255` | **2.697** | **118,679** | **1.005** | ~593k | Zero cycle overhead; exact 18-bit BCH error correction preserved |
| **Rev 3.5 Wave 5A+5B** | Overlaid disjoint `puf_b0..2` onto `stage0..2` (`-765` FFs) + flat `stage0..2` muxes + unified `ch`/`maj`/`t2` into `tmp_a/b` (`-128` FFs, single `d0` DOM lane for `Ch`/`Maj`) | **2.620** | **116,391** | **0.948** | ~582k | `-17.6%` area, `-21.3%` cells, `-13.4%` FF area |
| **Rev 3.5 Wave 5C (3-Engine Hardened)** | Closed ALL 7 3-engine audit findings: registered `pin_cmp_en_q`, `pub_unmask_en_q` + `S_PAIR_OUT`, `stage_owner` MAC-oracle block, registered `unmask_en_q`, `WIN_CYCLES=255` PUF anti-wrap, `ST_CTR_PRD` unblown pre-read, `stage1/2` zeroize | **2.625** | **116,690** | **0.949** | ~583k | **`+0.19%` area cost for 7 major hardening fixes** |
| **Rev 3.5 Wave 6 (Disjoint Overlay)** | Overlaid boot-only `dark_mask[1023:0]` onto `{sess_enc_a/b, sess_mac_a/b}`, `hlp_hash_calc` & `syn_b0..2` onto `{mkey_a/b, pin_hash_a[115:0]}` (1-cycle zeroized on exit), eliminated persistent `pair_key_a/b` (`S_SI_PAIRK`), eliminated `hlp_lat` in `efuse_ctrl` (`-2,420` FFs!) | **2.381** | **105,256** | **0.795** | ~526k | **`-25.1%` area, `-28.9%` cells, `-27.4%` FF area (`12,482` FFs)**; 12 ms faster PUF boot! |
| **Rev 3.5 Wave 7 (`d=1` Floor: `<100k`!)** | Gated-wire `sha256:digest` (`-256` FFs), overlaid `nh_reg/nc_reg` onto `io_buf[287:32]` (`-256` FFs) & `aead_tag_in` onto `stage2[255:128]` (`-128` FFs), zero-copy `ironse03_spi_slave` (`-448` FFs), direct-capture `resp_data` handshake (`-463` FFs = **`-1,551` FFs!**) | **2.161** | **98,928** | **0.697** | **~495k** | **`-32.0%` area (`-1.018 mm²`), `-33.1%` cells (`<100k`!), `-36.4%` FF area (`10,936` FFs), 10M-trace 1st-Order TVLA `|t₁|=2.308` PASS** |
| **Rev 3.5 Wave 8 (`d=2` 3-Share + Audit)** | **Upgraded SHA-256 to 2nd-Order (`d=2`, 3-Share, 9-Term) Glitch-Extended DOM-Indep** + 128-bit dual-lane PRNG + ALL 13 Wave-7 Audit fixes (2-phase `ST_UNMASK`, `pub_unmask_en_q`, `stage_owner` 3-bit, SBY Invariant 8) | **2.435** | **110,904** | **0.781** | **~555k** | **STILL `-23.4%` smaller than Rev 3.4 `d=1` (`-0.744 mm²`) WITH 10M-trace 1st-Order `|t₁|=2.098` AND 2nd-Order `|t₂|=2.521` BOTH PASS!** |
| **Rev 3.5 Wave 8.1 (Pure 3-Share + Gate TVLA)** | **Fresh 3-Engine Wave-8 Audit Closure (`6 P0 + 3 P1 + 4 P2`):** pure 3-share `block_c`/`digest_c`/`inner_c`/`share_out_en`, instant `W_c` masking, non-wipe PRNG, decorrelated decoy, vault scrub hardening, + 56T-eval Mapped-Gate Glitch TVLA PASS | **2.505** | **113,859** | **0.796** | **~569k** | `-21.2%` smaller than Rev 3.4 `d=1`; 56.0T GF180MCU mapped-gate evals PASS! |
| **Rev 3.6 Wave 9F (Word-Stream + 5b DOM + 13/13 IFT)** | 32-bit word-streaming Vault↔HMAC↔SHA bus + Nibble-Serial `5-Bit` `d=2` DOM SecAdd + Unified `op_x/y` & `h` muxes + Formal-IFT P0 fixes (`imp_B` tamper wipe + dual-rail fail-closed `pin_cmp_en_q/s`!) | **2.306** | **103,085** | **0.790** | **~515k** | `-27.5%` smaller than Rev 3.4 `d=1` (`-0.873 mm²`), `8×` lower peak `dI/dt`, 13/13 Formal IFT+2-SNI PASS, **73.1T Gate-TVLA PASS (`339B/s`)**! |
| **Rev 3.6 Wave 10C (`<100k` `d=2` + 27/27 Formal!)** | **Quiescent-0 `inv_1` RO PUF isolation (`-2,112` gating ANDs, `-4,096` iso FETs) + 12-XOR linear `gf_sq` & shared `S`/`C`/`gf_mul` in `bch255` + Unified single-`sel_w8` Vault muxes (`-9` `sel_w16` trees) + Dual-rail `pub_unmask_en`, `enroll_m/s`, `stage_owner_m/s` + `paired_lock_sticky`!** | **2.213** | **99,771** | **0.772** | **~499k** | **SHATTERED `<100k` CELLS ON FULL PURE-3-SHARE `d=2` (`-30.4%` area / `-32.6%` cells vs Rev 3.4 `d=1`!), `27/27` Bitwuzla Proofs PASS (incl. 30-target Laser FI & `2^32` binary search!), `$4k 1x0p5` at `53.9%` util!** |

---

## Per-Module Area Breakdown (Rev 3.4 `d=1` Baseline → Rev 3.5 Wave 8 `d=2` 3-Share)

| Module | Rev 3.4 (`d=1`) Area (`mm²`) | Rev 3.5 Wave 7 (`d=1`) (`mm²`) | Rev 3.5 Wave 8 (`d=2`) (`mm²`) | Wave 8 vs Rev 3.4 Delta | Key Win |
| :--- | :---: | :---: | :---: | :---: | :--- |
| `ironse03_vault_lockstep` | `1.458` | `0.957` | **`0.941`** | **`-35.4%`** (`-516,660 µm²`) | Disjoint key/helper/staging overlays + Audit P0-2/P1-4/P1-5/P1-7/P1-8 (`40,463` cells!) |
| `ironse03_sha256_masked` | `0.610` (`d=1`) | `0.428` (`d=1`) | **`0.652` (`d=2` 3-share!)** | **`+6.8%` for FULL 2nd-Order `d=2`!** | 9-term 3-share byte-serial DOM-Indep fits in ~same area as old 32-bit `d=1` (**10M `|t₁|=2.098, |t₂|=2.521` PASS!**) |
| `ironse03_bch255` | `0.345` | `0.232` | **`0.228`** | **`-33.9%`** (`-117,000 µm²`) | Eliminated `word_out` (255b), `v_buf` (255b), `T[0:18]` (152b) + cyclic shift feeds (`8,081` cells) |
| `2,048× ironse03_ro_ring11` | `0.229` | `0.157` | **`0.157`** | **`-31.4%`** (`-71,932 µm²`) | 11-stage → 7-stage high-SNR differential PUF rings (`1.5×` faster oscillation) |
| `ironse03_spi_slave` | `0.170` | `0.122` | **`0.121`** | **`-29.0%`** (`-49,367 µm²`) | Zero-copy RX payload (`-448` FFs) + Audit P1-1/P1-6 fixes (`4,361` cells) |
| `ironse03_hmac_masked` | `0.102` | `0.102` | **`0.100`** | `-1.5%` | Compact RFC 2104 masked wrapper (`4,872` cells) |
| `ironse03_efuse_ctrl` | `0.114` | `0.074` | **`0.073`** | **`-35.5%`** (`-40,500 µm²`) | O(log N) 5-bit windowed binary search (410× faster) + eliminated `hlp_lat` (`3,247` cells) |
| `ironse03_puf_1024` (ctrl) | `0.067` | `0.067` | **`0.067`** | `0.0%` | Shared 1-counter muxed controller (`3,074` cells) |
| `ironse03_antifuse_ctrl` | `0.018` | `0.030` | **`0.030`** | `+12,010 µm²` | O(log N) 5-bit windowed binary search (**819× faster** boot: `19.65 ms → 24 µs`!) |
| Other (`trng`, `shield`, `canary`, `vbat`, `eeprom_ctrl`, `top`) | `0.066` | `0.064` | **`0.061`** | `-7.6%` | PUF-diversified M5 shield + 20-bit tunable EEPROM timer |
| **TOTAL FLATTENED `ironse03_top`** | **`3.179 mm²`** | **`2.161 mm²`** | **`2.435 mm²`** | **`-23.4%` (`-0.744 mm²`)** | **Full 2nd-Order `d=2` 3-Share DOM + 13 Audit Fixes + 5/5 Formal + 15/15 Post-GDS LVS Analog + `$4k 1x0p5` Fit!** |

---

## Shuttle Slot Feasibility (`wafer.space` GF180MCU Run 4)

| SKU Configuration | Shuttle Slot | Core Area | Wave 8 `d=2` Digital | Analog Macros | Total Utilization | Notes |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **Flagship Triple-Mode** (32k PLFUSE + 64k AF + 64b EEPROM) | **`1x1` (`$8k`)** | `12.92 mm²` | `2.213 mm²` | `~2.17 mm²` | **`33.9%`** | Ultra-roomy routing (`IronGPU-GR` `22.46 s`!), `>1.5 mm` lockstep separation |
| **Compact 8k-PLFUSE SKU** (8k PLFUSE + 64b EEPROM corner) | **`1x0p5` (`$4k`)** | `5.01 mm²` | `2.213 mm²` | `~0.49 mm²` | **`53.9%`** | **Textbook `54%` P&R sweet spot on the `$4k` shuttle WITH sub-100k pure-3-share `d=2` DOM + 27/27 Formal + 73.1T Gate-TVLA!** |

---

## Real Transistor-Level Analog Silicon Library (`analog_lvs/` — 17 / 17 PASS)

Every single cell & hierarchical macro passes **Binary GDSII Contact/Via Audit + Hardened `gds read` Post-GDS Netgen LVS (`0` port/node errors!) + 486-Rule `IronGPU-EDA` GPU DRC (`0` vios) + Hardened Zero-`.ic` Multi-Corner PEX**:

| # | Cell / Hierarchical Macro | Type | Post-GDS LVS + Vias | 486-Rule GPU DRC | Hardened Multi-Corner PEX SPICE (`sm141064.ngspice`) |
| :---: | :--- | :---: | :---: | :---: | :--- |
| 1 | `ironse03_plfuse_blow_driver` | 18-finger `nfet_06v0` | `C=511 V1=114` · PASS | `0 vios` | `32.19–40.57 mA` blow drive across `SS/TT/FF` |
| 2 | `ironse03_cp_cap_12pf` | `77×77 µm` MIM cap | `V4=10149` · PASS | `0 vios` | Exact `12.0 pF` extracted |
| 3 | `ironse03_vbat_latch_cell` | **8T POR+`VDD_OK` latch** | `C=203 V1=28 V2=10` · PASS | `0 vios` | **5 corners Zero-`.ic` ColdPOR=`DIRTY`, `VDD=0` Glitch=`HOLD!`, `5.45–20.66 pA`** |
| 4 | `ironse03_sense_cmp_cell` | 5T 6V diff comparator | `C=168 V1=12 V2=4` · PASS | `0 vios` | `±100 mV → 1.98–2.01 V` swing across `SS/TT/FF` |
| 5 | `ironse03_cp_stage_cell` | `DNWELL` 4T Pelliconi | `C=344 V1=13 V2=7` · PASS | `0 vios` | Regulated 2-stage PEX `6.67–7.71 V` (`max \|V_MIM\|=3.90 V`) |
| 6 | `ironse03_cp_cap_3pf` | `38.5×38.5 µm` MIM cap | `V4=2575` · PASS | `0 vios` | `3.0 pF` 40 MHz micro-pump cap (4× smaller) |
| 7 | `ironse03_pseudores_cell` | `pfet_06v0` pseudo-R | `C=38` M1 · PASS | `0 vios` | `V_mid=3.447 V` @ `7.0 V`, `I_q=13.97 pA` (~`250 GΩ`) |
| 8 | **`ironse03_vbat_macro`** | **32T 2×2 VBAT island** | `C=812 V1..V4` · PASS | `0 vios` | **`47.2 µm` separation; Zero-`.ic` 4/4 ColdPOR, `VDD=0` Glitch=`HOLD`, `21.8–82.7 pA`** |
| 9 | `ironse03_cp2_macro` | Unreg 2-Stage Pump | `V1..V4` · PASS | `0 vios` | `40 MHz`: `8.81 V` (`TT`), `7.97 V` (`SS`), `9.47 V` (`FF`) |
| 10 | **`ironse03_plfuse_slice_macro`** | **20-Via1 Blow + Sense** | `V1=147 V2=6` · PASS | `0 vios` | **RC-PEX + `SS_-40C` + 50 ns transient: `38.95–45.47 mA`; `20 kΩ` soft-blow REJECTED strict / COUNTED loose!** |
| 11 | **`ironse03_nir_pd_front_macro`** | **`VBIAS_PD` NIR TIA+Cmp** | `V1=14 V2=6` · PASS | `0 vios` | **Zero-`.ic` `10 nA` `125°C` dark-safe (`2.99–3.60 V`) + `10 µA` laser `ALARM` in `9.30–10.52 ns`!** |
| 12a | `ironse03_pfet_diode_cell` | `pfet_06v0` HV diode | `C=45 V1=2` · PASS | `0 vios` | Isolated-Nwell clamp stage (`4×` in Macro #12, `7×` in Macro #15) |
| 12 | **`ironse03_cp2_reg_macro`** | **Regulated Series-MIM Pump** | `C=1020 V1..V4` · PASS | `0 vios` | **Zero-`.ic` cold start `7.53–7.95 V`, `Nwell_pk <= 8.93 V << 10.0 V` BV, ALL `6/6` MIM caps `<= 3.64 V << 6.0 V` SOA!** |
| 13a | `ironse03_plfuse_sel_cell` | `96 µm` bit-select FET | `C=341 V1=18` · PASS | `0 vios` | 8-finger `nfet_06v0` HV bitline switch |
| 13 | **`ironse03_plfuse_bank16_macro`** | **16-Bit `EF.01–EF.22b` Bank** | `C=6135 V1=435 V2=62` · PASS | `0 vios` | **`EF.TOPO=0`, `4.0 µm` M2+M3 `BL`, `I_blow(b0,RC)=22.13–35.65 mA`, disturb `0.040 nA`, real `200 ns` `.tran` read PASS!** |
| 14 | **`ironse03_hv_level_shifter_cell`** | **6T `3.3→5.0V` HV-LS** | `C=280 V1=24 V2=8` · PASS | `0 vios` | **Skewed-supply PEX (`3.0–3.6V → 5.0–5.5V`), `I_static = 0.010–0.015 nA` (`10–15 pA`) PASS!** |
| 15 | **`ironse03_esd_vbat_clamp_cell`** | **7-Diode ESD `VBAT→VSS`** | `C=315 V1=14` · PASS | `0 vios` | **ZERO diode to `DVDD`! `I_leak(@3.3V,VDD=0)=0.009–9.80 nA` (>1,000 yr supercap!), clamp `16.4–47.4 µA @ 10.5V` PASS!** |
