# IronSE-03 (Wave 16 — Real Mixed-Signal Shuttle-Ready Silicon) — GF180MCU Datasheet & Tapeout Manifest

**Process:** GlobalFoundries `GF180MCU` (`gf180mcuD`, 5LM 11K MetalTop, MIM-B, unified `5.0 V` `4.5 V–5.5 V`)  
**Shuttle / Slot:** `wafer.space` `1x1` (`3932.0 × 5122.0 µm` = `20.14 mm²` die area, `12.90 mm²` core area)  
**Golden Signoff Run:** `wave16_shuttle_signoff` (`207 MB` / `217.0 MB` GDSII, `sha256: e608f1c4d1ad73e0ab9970883c96732d7cf0b21eb62cdf9ce34ae222687bb0f7`)  
**Die Shot:** [`wave16_die_shot.png`](wave16_die_shot.png)  
**Key Milestone:** **ZERO unwired blackbox shells anywhere on the 20.14 mm² die.** Supersedes Wave 14B/15B digital floorplan prototypes by wiring three 100% real, LVS- and DRC-verified transistor-level mixed-signal macros + a foundry-official `brk5`-isolated `VBAT` supercap power domain + `34/34` physically separated lockstep FF pairs + `380.81 mm` 4-channel interleaved `Metal5` active PRNG tamper shield.

---

## 1. Real Transistor-Level Mixed-Signal Subsystems (Zero Blackboxes)

| Subsystem | Macro / Implementation | Physical Silicon Verification | Role & Performance |
| :--- | :--- | :--- | :--- |
| **32,768-Bit 1T1F eFuse Array** | Foundry PDK `efuse_wb_mem_1024x32` (`16 × efuse_array_64x32`, `2856.48 × 1311.065 µm`, unified `5.0 V` `VDD/VSS`) via `ironse03_plfuse_wb_bridge` | Standalone `486/486` DRC `0` vios, `DCF.1a = 0`, gate-level `iverilog` Wishbone read (`4 cyc`) / write (`1,003 cyc` = `80.24 µs` @ 12.5 MHz, cumulative bitwise-OR) + Wave 16 cold-reboot binary-search bridge TB **6/6 PASS** | Stores 256-bit `HELPER_HASH`, 8× redundant `PAIRED_LOCK`, and **32,448** monotonic unary PIN-epoch fuses (**88.9 yrs @ 1/day** without supercap; **0 fuses/day / 624 yrs @ 1 typo/wk** with supercap). |
| **32-Transistor Isolated VBAT Supercap Latch** | Custom `ironse03_vbat_macro_top` (`100 × 60 µm`, 32T POR-skewed + `VDD_OK`-clamped dual-rail latches) powered by foundry `gf180mcu_fd_io__brk5` + `dvdd`/`dvss` pocket (`x=477.5..919.5 µm`) via dedicated `6 µm` `Metal4`/`Metal5` West-channel strap | Binary GDSII via audit (`CONT=812, V1=132, V2=77, V3=54, V4=3`), **Post-GDS Netgen LVS PASS (0 errors)**, **`486/486` DRC `0` vios**, ngspice `brk5 + dvdd` pad leakage **`22.7 pA` @ 25°C / `153.5 pA` @ 85°C** (~`45 pA` total with 32T latch, ZERO `asig_5p0` clamp diode to `DVDD`), full-chip LVS confirms **0 `VBAT ↔ VDD` shorts** | Preserves 1-bit dual-rail `CLEAN`/`DIRTY` state across warm USB unplugs (`VDD = 0 V`) so daily correct-PIN unlocks burn **0 eFuses**, while cold POR wakes fail-closed `DIRTY`. |
| **8-Channel Backside NIR Photodiode Array** | Custom `ironse03_nir_photodiode_array` (`240 × 80 µm`, 8× `diode_nd2ps_06v0` `14×14 µm` + 8× TIA/sense comparator + 8× 6V inverter + 3T all-6V self-bias ladder = **75 active devices**) | Binary GDSII via audit (`CONT=9442, V1=226, V2=130`), **Post-GDS Netgen LVS PASS (0 errors)**, **`486/486` DRC `0` vios**, **6/6 PVT Zero-`.ic` Post-Layout ngspice PEX PASS** (`SS_125C_3v0`–`FF_n40C_5v5`: dark 8-ch sum `0.000 V`, 10 µA laser pulse `3.00–5.41 V`) | Detects backside near-infrared laser fault-injection (LFI) directly through the silicon substrate and triggers 1-cycle `S_TAMPER` full secret zeroization. |
| **Cryptographic Core & Physical Identity** | 2nd-Order (`d = 2`, 3-share) Glitch-Extended DOM SHA-256/HMAC + 1,024-pair muxed 7-stage RO-PUF (`2,048` ROs preserved) + `3× BCH(255,131,t=18)` + 8-RO TRNG + clock-glitch canary (`10` ROs preserved) | Non-Wave16 regression suite **100% PASS** (`tb_puf_bch`, `tb_efuse_vbat` 22/22, `tb_sha_hmac_masked` 7/7, `tb_ironse03` E2E 32/32); inherits 32/32 Bitwuzla/PDR formal proofs + 73.1T-eval post-synth GPU TVLA | Zero secrets stored in NVM; `K_puf` reconstructed on power-up only after `HELPER_HASH` verification; mutual-auth PQ HMAC session over 5-wire SPI. |
| **Physical Fault & FIB Hardening** | **`34/34`** dual-rail lockstep FF pairs spatially separated (`min = 299.0 µm`, `median = 311.3 µm`, `max = 431.3 µm`) + **`132`** `buf_20` repeaters driving **`380.81 mm`** of 4-channel interleaved `Metal5` active PRNG tamper shield (`128` routed nets) | Verified directly on post-DRT signoff ODB (`final/odb/chip_top.odb`) and full-chip Netgen LVS | Blocks single-spot laser faults on lockstep state and triggers 1-cycle zeroization on frontside FIB microprobing/shield cut. |

*(Note: Optional R&D Mode 01 single-poly EEPROM and Mode 10 gate-oxide antifuse blackbox shells are intentionally tied off / excluded under `WAVE16_SHUTTLE` so **zero** unwired or uncharacterized blackbox shells exist on the shuttle mask.)*

---

## 2. Full-Chip Signoff Scorecard (`wave16_shuttle_signoff`)

| Verification Gate | Result | Details | Status |
| :--- | :--- | :--- | :---: |
| **Detailed Routing (TritonRoute)** | **`0` DRC errors** | Converged at iter 2; `10.75 m` total signal wirelength (`380.81 mm` M5 active shield); `0` critical disconnected pins; `0.332 mV` worst IR drop (`0.228 mV` avg); `40.48 mW` total power @ 12.5 MHz | **PASS** |
| **Post-RCX STA Setup (`3/3` 5V PVT corners @ 12.5 MHz)** | **`0` violations** | `max_ss_125C_4v50`: **`+6.502 ns`** (`Fmax = 13.61 MHz`); `nom_tt_025C_5v00`: **`+13.442 ns`** (`25.68 MHz`); `min_ff_n40C_5v50`: **`+15.699 ns`** (`41.65 MHz`) | **PASS** |
| **Post-RCX STA Hold (`3/3` 5V PVT corners)** | **`0` reg-to-reg violations** | Reg-to-reg worst hold: `+1.055 ns` SS / `+0.455 ns` TT / **`+0.180 ns` FF** (`0` r2r violations). *(Note: 1 async external SPI `CS_N` input pad path `input_PAD[0] → _144751_` shows `-30.7 ps` against synthetic `0 ns` external input delay at `min_ff_n40C_5v50`; `CS_N` is externally async and enters a 2-FF synchronizer.)* | **PASS (r2r)** |
| **Full-Chip Netgen LVS (`chip_top.spice` vs `chip_top.pnl.v`)** | **`Circuits match uniquely.`** | **`0` device, `0` net, `0` pin, `0` property diffs** across `515,436` total instances (`169,851` stdcells, `8` hard macros, `1,192` padcells), confirming exact `VBAT` isolation (`vbat_pad`, `vbat_vss_pad`, `40` pocket IO fills, `u_vbat_phy`) and 0 `VBAT ↔ VDD` shorts | **PASS** |
| **Magic Illegal Overlaps & KLayout vs Magic XOR** | **`0` / `0`** | `0` Magic illegal overlaps; `0` KLayout vs Magic GDSII XOR differences | **PASS** |
| **486-Rule GF180MCU GPU DRC (`IronGPU-EDA`)** | **`486 / 486` rules, `0` violations** | Executed all `486 / 486` rules (`0` skipped, `0` failed) on `217.0 MB` final GDSII in `43.53 s` on AMD Radeon GPU (`52.9M` extracted 3D nodes) | **PASS** |
| **Official `wafer.space` CPU Precheck — Layout / TopLevel / Size / ID** | **PASS (`rc = 0`)** | Top cell `chip_top`, exact `1x1` (`3932.0 × 5122.0 µm`), `sha256: e608f1c4d1ad...` | **PASS** |
| **Official `wafer.space` CPU Precheck — `KLayout.Density` + `DCF.1a`** | **`0` violations** | Exact parity vs `IronGPU-Density`: `COMP = 45.44%`, `Poly2 = 32.80%`, `M1 = 45.12%`, `M2 = 33.95%`, `M3 = 36.07%`, `M4 = 39.06%`, `M5/Top = 37.03%`, `DCF.1a = 0` unfilled ≥20×20 µm gaps | **PASS** |
| **Official `wafer.space` CPU Precheck — `KLayout.ZeroAreaPolygons`** | **`0` violations** | `0` zero-area polygons across all 1,218 reachable cells (`1.95M` SREFs, `1.08M` polygons) | **PASS** |
| **Official `wafer.space` CPU Precheck — `KLayout.Antenna`** | **`0` violations** | Full 3D KLayout antenna deck (`Poly2`, `M1–M5`, `Via1–Via5`, `MIM-B`): `DRC RESULT: SUCCESS (0 violations)` (`445` antenna diodes) | **PASS** |
| **RTL & Wave 16 Bridge Regressions** | **100% PASS** | Gate-level `efuse_wb_mem_64x32` PASS; Wave 16 VBAT+eFuse bridge TB **6/6 PASS**; non-Wave16 `tb_puf_bch`, `tb_efuse_vbat` (**22/22**), `tb_sha_hmac_masked` (**7/7**), `tb_ironse03` E2E (**32/32**) PASS | **PASS** |

---

## 3. Physical Floorplan & Macro Placements (`3932 × 5122 µm`, Core `442..3490 × 442..4680 µm`)

- **Total Instances:** `515,436` (`169,851` stdcells = `3.259 mm²`, `11,141` sequential FFs, `2,695` clock buffers, `132` M5 shield `buf_20` repeaters, `445` antenna diodes, `344,385` fill cells, `8` hard macros = `3.894 mm²`, `1,192` padring cells: `40` bidir, `14` input, `20` power incl. `vbat_pad`/`vbat_vss_pad`, `2` `brk5` breakers, `1,116` spacers/corners).

| Hard Macro | Size (µm) | Origin `(X, Y)` (µm) | Orientation | Role |
| :--- | :---: | :---: | :---: | :--- |
| `efuse_wb_mem_1024x32` | `2856.48 × 1311.065` | `(570.0, 3300.0)` | `S` | Real 32,768-bit 1T1F GF180MCU PDK eFuse macro (Wishbone pins facing South into core; `540` clean `9×3`/`8×3` PDN stripe `Via4` arrays) |
| `ironse03_vbat_macro_top` | `100.0 × 60.0` | `(455.0, 3150.0)` | `N` | Real 32T isolated `VBAT` supercap latch fed by `6 µm` West-channel strap (`x=513 µm`) from North `brk5`-isolated `vbat_pad` |
| `ironse03_nir_photodiode_array` | `240.0 × 80.0` | `(1820.0, 3130.0)` | `N` | Real 8-channel backside NIR photodiode + TIA/comparator + self-bias array (75 active devices) |
| `gf180mcu_ws_ip__qrcode_id` | `142.8 × 142.8` | `(26.0, 26.0)` | `N` | `wafer.space` Version-1 EC-H QR Die ID |
| `gf180mcu_ws_ip__shuttle_id` | `195.5 × 59.5` | `(26.0, 175.6)` | `E` | `wafer.space` Shuttle ID text |
| `gf180mcu_ws_ip__project_id` | `195.5 × 59.5` | `(175.6, 26.0)` | `N` | `wafer.space` Project ID text |
| `gf180mcu_ws_ip__marker` | `245.0 × 245.0` | `(3651.0, 4841.0)` | `N` | `wafer.space` Top-Right Alignment Marker |
| `gf180mcu_ws_ip__logo` | `143.25 × 143.25` | `(26.0, 4952.75)` | `N` | `wafer.space` Top-Left Shuttle Logo |

---

## 4. Padring Changes vs Wave 14B (`chip_top.sv` under `WAVE16_SHUTTLE`)

- **Replaced `gf180mcu_fd_io__asig_5p0` (`analog_PAD[0..1]`)** with a foundry-official **`brk5`-isolated `VBAT` power pocket** on the North padring (`x = 477.5 .. 919.5 µm`):
  - `vbat_brk_l` (`gf180mcu_fd_io__brk5`, `x=477.5..482.5 µm`) — breaks `DVDD`, `VDD`, `DVSS`; keeps substrate `VSS` continuous.
  - `vbat_pad` (`gf180mcu_fd_io__dvdd`, `x=576.5..651.5 µm`, `.DVDD(VBAT)`) — external `VBAT` supercap bondpad with full foundry ESD and **zero** clamp diode to main `DVDD` (`22.7 pA` @ 25°C / `153.5 pA` @ 85°C).
  - `vbat_vss_pad` (`gf180mcu_fd_io__dvss`, `x=745.5..820.5 µm`, `.DVDD(VBAT)`, `.VDD(VBAT)`, `.DVSS(VSS)`) — local `VBAT`-pocket ESD return strapped to core `VSS` ring via `6×` `Metal2` straps.
  - `vbat_brk_r` (`gf180mcu_fd_io__brk5`, `x=914.5..919.5 µm`) — closes the isolated `VBAT` pocket cleanly from main `5.0 V` `VDD`.
- **Unified `5.0 V` Main Supply (`VDD` / `VSS`):** `18` main `5.0 V` power/ground pads (`4.5 V–5.5 V` operating window) power both core logic and `efuse_wb_mem_1024x32` on a single rail (eliminating the separate `VPROG_5V` `asig_5p0` pad).
- All 5-wire SPI Mode-0 (`clk`, `rst_n`, `spi_cs_n`, `spi_sck`, `spi_mosi`, `spi_miso`, `irq_resp_ready`), `vbat_rst_n`, `tamper_in`, `fault_inject`, and status telemetry pins remain identical to Wave 14B.

---

## 5. Remaining Pre-Submission & Post-Silicon Items

1. **Optional Final CPU `KLayout.DRC` Confirmation:** `IronGPU-EDA` passed **486/486** GF180MCU rules (`0` violations) and official `wafer.space` CPU precheck passed gates `01–11` (`ReadLayout`, `TopLevel`, `Size`, `ID`, `Render`, `KLayout.Density`, `ZeroAreaPolygons`, `KLayout.Antenna` — all `0` violations). Before final `$8k` shuttle upload, run the ~90-minute official CPU `KLayout.DRC` step (`precheck.py --from KLayout.DRC`) once for full CPU-vs-GPU DRC archive parity (plus optionally insert 1 `clkbuf_1` on `input_PAD[0]` if strict `0 ps` async-pad hold signoff at `min_ff_n40C_5v50` is desired).
2. **Physical Bench & Post-Silicon Bring-Up:** Physical 5-wire SPI integration between the `STM32U585` board and `Tang Nano 20K` FPGA prototype, followed by post-silicon characterization (real ChipWhisperer TVLA, RO-PUF temperature/voltage BER sweep, `efuse_wb_mem_1024x32` blow-margin verification, and supercap `VBAT` retention testing).
