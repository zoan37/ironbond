# IronSE-03 Virtual Fab & Pre-Silicon Physics Verification Suite

Before taping out physical GF180MCU silicon (`wafer.space` `1x1` shuttle), every high-risk analog, quantum, electro-thermal, statistical-yield, and side-channel block of **IronSE-03 (Rev 3.4)** is quantitatively simulated against GlobalFoundries `gf180mcuD` foundry BSIM3v3/BSIM4 silicon models (`sm141064.ngspice`, `design.ngspice`), WKB quantum mechanics, coupled load-line electro-thermal PDEs, and Welch's t-test TVLA.

## Verification Scorecard (All 5 Audit-Hardened Virtual Fab Engines PASS)

| # | Simulator | Physics / Foundry Engine | Audit-Hardened Quantitative Result | Status |
|---|---|---|---|---|
| **1** | [vf1_quantum_eeprom_fn.py](vf1_quantum_eeprom_fn.py) | Quantum WKB Fowler-Nordheim tunneling + illustrative Arrhenius scaling | Caught `13.5 nm` 6V oxide won't tunnel `<15 V` AND documented `7.0 nm` 3.3V oxide TDDB / Antifuse collision (`>8.6 V` punches oxide → Mode 01 R&D window capped `<= 8.0 V` / `20–100 ms` → `~0.8–1.2 V` `ΔV_th`, requires real silicon SILC/bake data; fail-closed `1→0` leakage) | **PASS** |
| **2** | [vf2_plfuse_electrothermal.py](vf2_plfuse_electrothermal.py) | 2D coupled load-line electro-thermal PDE (`I(T) = V_prog(t)/(R_fixed + R_link(T))`, 20 ns rise, `L_f = 4.2×10⁹ J/m³` latent heat) | `10.1–11.3 ns` melt onset & `15.7–17.7 ns` latent-heat rupture across `SS/TT/FF`; adjacent unblown link at `2.60 µm` pitch heats `+58–68 K` (**`>894 K` margin** below `1350 K` rupture!) | **PASS** |
| **3** | [vf3_montecarlo_fab.py](vf3_montecarlo_fab.py) | 200-die parallel `ngspice-47` (`sw_stat_global=1`, `sw_stat_mismatch=1`, unique `set rndseed` per die, `±18%` poly R) + exact `expm1/log1p` PUF/BCH yield | **PLFUSE sense amp:** `200/200` (**95% Clopper-Pearson fail UCB `<= 1.49%`**, min margin `+0.679 V`, `σ = 84–128 mV`)<br>**Antifuse sense amp:** `200/200` (**95% UCB `<= 1.49%`**, min margin `+0.755 V`, `σ = 44–92 mV`)<br>**1024-pair RO-PUF + `3×BCH(255,131,t=18)`:** BER = `0.0082%`, full-chip fail prob = **`1.48×10⁻⁴⁹`** (`< 10⁻⁸`) | **PASS** |
| **4** | [vf4_charge_pump_spice.py](vf4_charge_pump_spice.py) | Voltage-safe **2-stage regulated Pelliconi charge pump** (`L=0.70 µm`, 7-diode `pfet_06v0` shunt clamp, series-stacked `2×24 pF` & `2×80 pF` MIM caps) | Loaded (`30 kΩ`, `~250 µA`): **`6.91–7.73 V`**, `max|V_MIM| <= 3.93 V << 6.6 V`<br>Unloaded (`500 kΩ`): **`8.22–8.64 V`** (peak `8.72 V < 9.0 V << 10.0 V` Nwell min breakdown!), `max|V_MIM| <= 4.36 V << 6.6 V` | **PASS** |
| **5** | [tb_tvla_sha256.v](tb_tvla_sha256.v) | 2,000-trace Fixed-vs-Random Welch's t-test RTL TVLA proxy (**true round-commit `st == 5'd15`**, **1,024 physical bits** across state + DOM pipelines, realistic **312 kbps stalled TRNG**) | Unmasked logical control: **`max |t| = 99.97`** (round 9, leak detected)<br>IronSE-03 DOM-masked physical HD: **`max |t| = 2.63`** (round 3, **`< 4.5` PASS — zero 1st-order RTL leak!**; physical post-silicon ChipWhisperer TVLA still required after tapeout) | **PASS** |

## Complementary Foundry Transistor SPICE Suite ([../spice/run_spice_suite.py](../spice/run_spice_suite.py))
All devices strictly enforce GF180MCU `PL.2` (`L >= 0.70 µm` for 5V/6V thick-oxide MOSFETs):
- **PLFUSE 5V Blow Driver (`nfet_06v0`, 18×10 µm, `L=0.70 µm`):** `32.19 mA` (`SS/125°C @ 4.75 V`) .. `40.57 mA` (`FF/-40°C @ 5.25 V`) (>1.6× above 20 mA rupture spec).
- **PVT-Tracking Dual-Threshold PLFUSE Sense Amp (`5 kΩ` loose / `50 kΩ` strict):** `100 Ω → (0,0)`, `15 kΩ soft-blow → (1,0)`, `100 kΩ → (1,1)` across all PVT corners.
- **Isolated `DNWELL` 1-Bit Dual-Rail `VBAT` Retention Latch (`L=1.0 µm` 6V CMOS):** **`20.06 pA`** (`TT/25°C`), **`41.32 pA`** (`FF/85°C`), **`10.91 pA`** (`SS/25°C @ 1.8 V`).
- **Differential 11-Stage RO-PUF Pair:** Tracks cleanly across a 2.1× absolute frequency swing (`546–1,150 MHz`) from `SS/+125°C` to `FF/-40°C` with `+0.34%..+0.42%` stable differential margin and zero sign flips.

## Running the Entire Virtual Fab
```bash
# On a host with GF180MCU PDK + ngspice-47 + verilator:
python3 virtual_fab/vf1_quantum_eeprom_fn.py
python3 virtual_fab/vf2_plfuse_electrothermal.py
python3 virtual_fab/vf3_montecarlo_fab.py 200
python3 virtual_fab/vf4_charge_pump_spice.py
python3 spice/run_spice_suite.py
verilator --binary --Wno-WIDTH --Wno-UNUSED -O3 -DSIMULATION -Irtl virtual_fab/tb_tvla_sha256.v rtl/ironse03_sha256_masked.v --top-module tb_tvla_sha256 --Mdir /tmp/obj_tvla -o /tmp/sim_tvla && /tmp/sim_tvla
```
