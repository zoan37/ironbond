# IronSE-03 Automated Transistor-Level Analog Silicon Library (LVS + 486-Rule GPU DRC + PEX)

Generated parametrically from official GlobalFoundries GF180MCU PDK Magic PCells (`magic::gencell gf180mcu::*`) via [build_and_verify_analog.py](build_and_verify_analog.py) and verified through **all four silicon signoff gates**:

1. **Magic GDSII Layout & Parasitic Extraction** (`extract all`, `ext2spice lvs`, `ext2spice cthresh 0 rthresh 0`)
2. **Netgen Official GF180MCU LVS** (`gf180mcuD_setup.tcl`) — proving physical silicon matches schematic 1-to-1
3. **`IronGPU-EDA` 486-Rule GF180MCU GPU DRC** (`gf180mcuD_5lm_11k.deck`) — fail-closed check requiring `rc=0`, `486/486` rules executed, and `0` violations
4. **Post-Layout Parasitic SPICE (`ngspice-47` PEX)** — simulating the extracted GDSII netlist with real wire/diffusion parasitics across `SS/+125°C`, `TT/+25°C`, and `FF/-40°C`

## Signoff Scorecard (5 / 5 Real Transistor Leaf Cells 100% PASS)

| Analog Silicon Leaf Cell | Physical Devices & Well Isolation | Netgen LVS | `IronGPU-EDA` GPU DRC | Post-Layout PEX `ngspice-47` |
|---|---|---|---|---|
| [ironse03_plfuse_blow_driver](ironse03_plfuse_blow_driver/ironse03_plfuse_blow_driver.gds) | 18-finger `nfet_06v0` (`W=180 µm`, `L=0.70 µm` exact `PL.2`) + Ptap guard ring + `M2` DRAIN/SOURCE + `M1` GATE/BULK | **PASS** (`Circuits match uniquely.`) | **`486/486`, `0` vios** | **`37.10 mA`** (`TT/25°C`), **`32.19 mA`** (`SS/125°C`), **`40.57 mA`** (`FF/-40°C`) — **PASS** |
| [ironse03_cp_cap_12pf](ironse03_cp_cap_12pf/ironse03_cp_cap_12pf.gds) | `77×77 µm` `cap_mim_2f0_m4m5_noshield` (`12.0 pF`; series-stacked in charge pump so `|V_MIM| <= 4.4 V << 6.6 V`) | **PASS** (`Circuits match uniquely.`) | **`486/486`, `0` vios** | Exact `c_width=77u, c_length=77u` (`12 pF`) extracted — **PASS** |
| [ironse03_vbat_latch_cell](ironse03_vbat_latch_cell/ironse03_vbat_latch_cell.gds) | **6-transistor writable** `L=1.0 µm` 6V VBAT retention latch (`2× pfet_06v0` + `2× nfet_06v0` core + `2× nfet_06v0` `SET_CLEAN`/`SET_DIRTY` write pull-downs) | **PASS** (`Circuits match uniquely.`) | **`486/486`, `0` vios** | Active `SET_CLEAN→0.00 mV` & `SET_DIRTY→VBAT`; leakage **`10.03 pA`** (`TT/25°C`), **`20.66 pA`** (`FF/85°C`), **`5.45 pA`** (`SS/1.8V`) — **PASS** |
| [ironse03_sense_cmp_cell](ironse03_sense_cmp_cell/ironse03_sense_cmp_cell.gds) | 5-transistor shared-diffusion 5V/6V differential sense comparator (`nfet_06v0` diff pair + `pfet_06v0` active mirror + tail source) | **PASS** (`Circuits match uniquely.`) | **`486/486`, `0` vios** | `±100 mV` input → **`2.01 V`** swing (`TT`), **`1.98 V`** (`SS/125°C`), **`1.98 V`** (`FF/-40°C`) — **PASS** |
| [ironse03_cp_stage_cell](ironse03_cp_stage_cell/ironse03_cp_stage_cell.gds) | **Real `DNWELL (12,0)` + `LVPWELL (204,0)` + 5V Ntap bias ring (`VOUT`) + outer P-sub `SUB` guard ring (`DN.3`/`DF.18`)** Pelliconi switch stage (`2× nfet_06v0` + `2× pfet_06v0`, `W=10 µm, L=0.70 µm`) | **PASS** (`Circuits match uniquely.`) | **`486/486`, `0` vios** | Voltage-safe 2-stage regulated PEX (`R_load=30 kΩ`): **`7.37 V`** (`TT`), **`6.67 V`** (`SS`), **`7.71 V`** (`FF`, max `7.79 V < 9.0 V << 10 V` Nwell BD), `max|V_MIM| = 3.90 V << 6.6 V` — **PASS** |

## Scope Note (Pre-Shuttle Integration Roadmap)
These 5 cells are **verified transistor-level leaf primitives** (LVS + 486-rule DRC + PEX). Assembling them into full mixed-signal top-level macros (wordline/bitline decoders, muxes, sense amps, and charge pump wired into the passive arrays in `tapeout_gf180/macros/`), adding an ESD-isolated `VBAT` pad and high-current `VPROG_5V` power pad, and passing full-chip Netgen LVS + KLayout density/antenna signoff remain mandatory steps before paying for physical shuttle masks.

## Reproduce on a GF180MCU Host
```bash
python3 build_and_verify_analog.py
```
