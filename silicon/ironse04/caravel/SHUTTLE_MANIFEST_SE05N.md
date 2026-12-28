# IronSE-05N (`"IS5N"`) Gold-Master `v3` ChipFoundry Caravel `sky130B` Shuttle Manifest

- **Target Shuttle:** ChipFoundry Caravel `sky130B` (`2,920 × 3,520 µm` `user_project_wrapper`, `run_caravel_se05n_v2` + `run_ironse05n_v3`)
- **Final GDSII:** `user_project_wrapper.gds` (`269 MB`, `user_project_wrapper.gds.gz` `57 MB`)
- **SHA-256 (`user_project_wrapper.gds`):** `bfe52e9282f229b109a0e6eaa5cb867a68bf70571c29a65d5e21181c781d3122`
- **SHA-256 (`user_project_wrapper.gds.gz`):** `ae03cdf25b5a54aa557108630ea49142d2b9108f4a05c96066f574b092176c62`

## 1. Six Signed-Off Physical Hard Macros (`0` Wrapper Standard Cells)

| Instance | Macro | Dimensions (`µm`) | Placement `[x, y]` | Key Role |
|---|---|---:|---:|---|
| `u_ironse05n` | `ironse05n_top` (`v3`) | `2450.0 × 2450.0` | `[230.0, 340.0]` | Pure 1.8V digital vault (`IronNoise-CA` 16R `IronCA-640 v3` 4-share `d=3`, glitch-free registered `wipe_q`, `IronJitter`, `IronGlitchCanary`, `IronTRNG-Health`, `reset_key` lock, RO-PUF + BCH, active M5 shield, SPI) |
| `u_bridge` | `ironse05n_caravel_bridge` | `560.0 × 180.0` | `[1196.0, 136.0]` | `"IS5N"` (`0x4953354E`) Wishbone MMIO, 2-FF synced sense-amp telemetry, dual-gated `factory_birth_en`, Mgmt-SoC ReRAM write lockout |
| `u_reram_periph` | `ironse05n_reram_periph` | `668.0 × 68.0` | `[1640.0, 3050.0]` | 81-FET 5V thick-oxide HV drivers + active safe-idle pull-downs (`wl=bl=sl=0.000V`) + on-chip CMOS `8 µA` / `1.5 µA` mirrors & BL clamp |
| `u_reram_row_mux16` | `ironse05n_reram_row_mux16` | `654.0 × 182.8` | `[160.0, 2940.0]` | 256-FET 5V-HV 16-row `WL[15:0]` / `SL[15:0]` selector with perimeter `met4` pins |
| `u_reram_col_mux16` | `ironse05n_reram_col_mux16` | `590.0 × 179.6` | `[920.0, 2940.0]` | 224-FET 5V-HV 16-col zero-disturb `BL[15:0]` selector/inhibit (`BL[c'] = sl_bus`) with perimeter `met4` pins |
| `u_reram_array256` | `ironse04_reram_array256` | `78.0 × 88.0` | `[780.0, 3220.0]` | Real SkyWater `sky130B` 256-cell 1T1R HfOx ReRAM array (`hvi` `(75,20)` 5V thick-oxide mask verified in GDS binary!) |

## 2. Foundry Signoff Metrics & Transparent Caveats (`signoff_se05n/`)

- **`ironse05n_top` Core (`ironse05n_metrics.json`, `run_ironse05n_v3`):**
  - `686,860` total instances (`197,638` stdcells, `12,545` sequential FFs — `+1` FF for Round-3 glitch-free registered `wipe_q`), `29.80 mW` total power.
  - Magic `drc(full)` = **`0`**, Official KLayout `sky130B_mr.drc` = **`0`**, KLayout GDS XOR = **`0`**, Official Netgen LVS = **`0`**, Detailed Route DRC = **`0`**, PDN Violations = **`0`**.
  - **Antenna Violations = `0` nets / `0` pins** (`DIODE_ON_PORTS: in`).
  - **9-Corner Setup Violations = `0`** (`WNS = 0.000 ns`, `WS = +10.264 ns`, `0` false paths on `u_ca640_v3`).
  - **9-Corner Hold Violations = `0`** (`WNS = 0.000 ns`, `WS = +0.075 ns`, `0` internal R2R hold violations!).
  - **`IronGlitchCanary` (`H2` OpenSTA Post-Route Extracted):** `24 / 24` `sky130_fd_sc_hd__dlygate4sd3_1` preserved (`min_ff = 8.805–9.044 ns`, `nom_tt = 13.042–13.371 ns`, `max_ss = 25.496–27.660 ns`).
- **Caravel Wrapper (`caravel_metrics.json`, `run_caravel_se05n_v2`):**
  - Magic `drc(full)` = **`0`**, Official KLayout `sky130B_mr.drc` = **`0`**, KLayout GDS XOR = **`0`**, Official Netgen LVS = **`0`**, Detailed Route DRC = **`0`**, PDN Violations = **`0`**, Wrapper Standard Cells = **`0`** (`6` hard macros).
  - **TRUE 9-Corner Per-Corner Liberty STA:** Setup WNS = **`0.000 ns`** (`nom_ss +13.960 ns`, `nom_tt +16.421 ns`, `nom_ff +17.199 ns`, `0` violations); Hold WNS = **`0.000 ns`** (`nom_ss +2.204 ns`, `nom_tt +1.015 ns`, `nom_ff +0.582 ns`, `0` violations).
- **Documented Wrapper & Carrier-Board Caveats (Audited in Round 3 by Codex + Claude Code):**
  1. **Wrapper Antenna (`21` nets):** Caravel forbids standard-cell diodes in `user_project_wrapper` (`0` wrapper stdcells, `PDN_ENABLE_RAILS: false`), leaving `21` long `met3/met4` macro-to-macro wrapper routes flagged by OpenROAD `CheckAntennas`; `u_ironse05n` and `u_bridge` both include internal `DIODE_ON_PORTS: in` input diodes, and `ironse05n_top` itself has **`0`** antenna violations.
  2. **Analog HV Bring-Up Sequencing:** `analog_io[17..25]` sit on Caravel's `vdda2` (`sky130_ef_io__vddio_hvc_clamped_pad`, rated up to `5.5 V` HVC). During ReRAM SET/RESET (`VPP = 4.00 V`), supply `vdda2 = vddio >= 4.0 V` (strictly below `5.0 V` Caravel VDDIO max) and validate carrier-board power sequencing before energizing `VPP`.
  3. **PEX Scope:** The 561-FET `ngspice` signoff extracts full layout capacitance (`ext2spice cthresh 0`) across 3 PVT corners (`SS_125C`, `TT_25C`, `FF_-40C`) driving 4 behavioral 1T1R cells with distributed array capacitance; parasitic resistance (`rtresh`) and full 256-cell transient co-simulation are deferred to silicon bring-up.

## 3. Mixed-Signal PEX SPICE, Formal & AMD R9700 GPU Post-Route Security Proofs

- **561-FET Parasitic-Extracted (`ext2spice cthresh 0`) 3-PVT `ngspice` Signoff:**
  - Zero ideal `E_clamp` / `I_refs` / `I_refl` sources (100% on-chip CMOS mirrors & clamp, single DC `ibias = 8 µA` pad).
  - `SS_125C (1.62V)`, `TT_25C (1.80V)`, `FF_-40C (1.98V)`: **3/3 PASS** (`IdleWL = 0.000 V`, Cell `(3,5)` SET `4.90 nm` → RST `3.30 nm`, Neighbors `(3,6) = 4.850 nm` / `(4,5) = 3.300 nm` = **0.000 nm disturb**, Partial-Bake `4.15 nm` → `S = 0.00 V, L = VDD`!).
- **Formal & E2E Proofs:** Lean 4 `IronNoiseCATheorems.lean` (`6/6 PASS`, `0 sorry`), SymbiYosys Z3 `ironse05n_noise_formal.sby` (`PASS`), SymbiYosys ABC PDR `ironse05_reram_formal.sby` (`PASS`), Verilator E2E + Wire-Sniffer + R3-H1 CA-Fault Test (**15/15 PASS**, `0` plaintext leaks across `3,630` SPI bytes).
- **AMD R9700 GPU Whole-Chip Post-Route Proof Directly on `run_ironse05n_v3/final/` (`701.20B` gate-evals across `95,106` routed gates / `12,545` FFs):**
  - Exhaustive Single-Bit Laser X-Ray (`21,348` hits): **`0` silent escapes (`100.00000%`)** (`18,776` caught, `2,572` benign).
  - Physical 1064 nm NIR 2D LaserMap (`56,928` shots): `d = 2–5 µm` = **`0` escapes (`100.00000%`)**, `d = 10 µm` = **`99.938%`**, `d = 25 µm` = **`98.271%`** (`99.554%` overall).
  - 1st–3rd-Order Glitch-TVLA & 64-Probe 3D EM (`32,768` traces): Positive Control `|t_1| = 228.67` / 64-Probe EM `|t_2| = 34,926.03` → Hardened `IronSE-05N v3`: Transition HD **`|t_1..3| = 2.96 / 2.58 / 1.87`**, Glitch-Ext HD **`3.17 / 2.97 / 1.97`**, 64-Probe EM **`3.81 / 3.65 / 3.64`** (**PASS ALL 192 probes/orders `< 4.5`!**).
