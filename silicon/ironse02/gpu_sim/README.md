# `IronGPU-EDA` — 23-Tool Native AMD ROCm/HIP & NVIDIA CUDA Full-Stack GPU-EDA & Silicon Security Suite

A complete **23-tool native AMD ROCm/HIP & NVIDIA CUDA GPU-accelerated EDA, physical signoff, reliability, and silicon-attack verification suite** (also available as a standalone cross-vendor repo `irongpu-eda`!) built to exhaustively laser-fault-prove, side-channel-attack, verify, and stress-test **IronSE-02 Rev 2.7 Golden's real placed-and-routed GlobalFoundries `GF180MCU` (`gf180mcuD`) ASIC** (`59,591` routed comb gates, `8,386` sync FFs, `278,329` placed instances, `134 MB` GDSII) — verified **bit-for-bit identically** on **1× & 4× AMD Radeon AI PRO R9700 (up to `7.07 TRILLION` gate-evals/sec!)** and **NVIDIA DGX Spark `GB10` Blackwell (CUDA 13.0)**!

---

## Why Custom GPU-Accelerated Gate-Level Security Verification?

Formal RTL proofs (`SymbiYosys + Z3`) verify Verilog RTL — **not** what `Yosys / ABC` synthesis and `OpenROAD` place-and-route do to physical transistors:

1. **Rev 2.3 catch (in `575 ms`):** `IronGPU-Sim` discovered a real post-synthesis Yosys/ABC SAT-sweeping optimization (`_074169_`, `buf_1`) that collapsed `D(unlk_m)` and `D(unlk_s)` into one shared buffer + inverter because `lockstep_mismatch` cleared both rails simultaneously. **Rev 2.4** broke that tautology with shadow-only gating (`16 → 0` immediate bypasses).
2. **Rev 2.5 catch (with `3,500`-cycle settle window):** Extending `IronGPU-Sim`'s post-fault settle horizon from `40` → **`3,500` cycles** caught **2 real post-route delayed-unlock single-gate bypasses** (`_048027_` & `_078642_`, both `and2_1`) that jumped coherently from `S_RESP_PREP` into `S_PROV_FILL` and unlocked 288 cycles later on a wrong PIN! **Rev 2.6 / 2.7 Golden** added physically disjoint dual-rail `rel_auth_m/s` + `prov_state_fault(_s)`, driving delayed comb-gate bypasses to **`0 / 238,364`**.

---

## Core Bit-Sliced Simulation Performance (1× AMD Radeon AI PRO R9700)

| Engine | Full-Chip Cycles / sec | Gate Evaluations / sec | Relative Speedup |
| :--- | ---: | ---: | ---: |
| Icarus Verilog (CPU, 1 core) | ~300 – 500 | ~0.02B – 0.03B / s | 1× |
| Verilator (CPU, 1 core) | ~3,000 – 8,000 | ~0.2B – 0.45B / s | ~15× |
| **`IronGPU-Sim` / `SCA` / `Fuzz` (1× AMD R9700)** | **17,910,000 – 29,730,000** | **1.07 – 1.77 TRILLION / s** | **~3,500×–5,000× vs Verilator** |
| **`IronGPU-Fuzz` (4× AMD R9700 Multi-GPU)** | **118,590,000** | **7.07 TRILLION / s** | **~15,000×–20,000× vs Verilator / >200,000× vs Icarus** |

---

## Complete 23-Tool `IronGPU-EDA` Results on Final Routed Rev 2.7 Golden (`rev27_golden_1x0p5`)

| # | Tool | Source | Workload on Real Rev 2.7 Golden `GF180MCU` Silicon | Runtime (1× R9700) | Verified Rev 2.7 Golden Verdict |
| :-: | :--- | :--- | :--- | :---: | :--- |
| 1 | **`IronGPU-Sim` (FF)** | [`irongpu_sim.hip`](irongpu_sim.hip) | Exhaustive ALL `8,386` FFs × `307` consecutive cycles (`S_REL_CHK → S_RESP_PREP`) = **`2,574,502`** full-chip attacks | **`6.90 s`** | **`0 / 2,574,502` bypasses** (`21,490` → `S_TAMPER`) |
| 2 | **`IronGPU-Sim` (Comb-SET)** | [`irongpu_sim.hip`](irongpu_sim.hip) | Exhaustive ALL `59,591` routed comb gates × `4` decision edges × **`3,500`-cycle settle** = **`238,364`** SET attacks | **`51.73 s`** (`1.07T`/s) | **`0 / 238,364` bypasses** (`1,153` → `S_TAMPER`) |
| 3 | **`IronGPU-SCA` (2-Laser + TVLA)** | [`irongpu_sidechannel.hip`](irongpu_sidechannel.hip) | **`16,383`** simultaneous 2-laser dual-FF attacks + `512`-die power TVLA (`256` Fixed vs `256` Random × `600` cyc) | **`29 ms`** + **`6.19 s`** (`1.34T`/s) | **`0 / 16,383` 2-laser bypasses** (`2,062` → `S_TAMPER`) · `575/600` (`95.8%`) `\|t\| ≤ 4.5` |
| 4 | **`IronGPU-3Laser`** | [`irongpu_3laser.hip`](irongpu_3laser.hip) | Exhaustive **ALL $C(66,3) = 45,760$ simultaneous 3-beam triples** across all `66` dual-rail lockstep FFs | **`43 ms`** | **`45,760 / 45,760` (`100.00%`) caught → `S_TAMPER` · `0` bypasses** |
| 5 | **`IronGPU-AuthAudit`** | [`irongpu_auth_audit.hip`](irongpu_auth_audit.hip) | Exhaustive `59,591 × 2 × 3 = 357,546` comb-gate laser attacks on locked `INNER_HMAC`, locked `INNER_NVM_EXPORT`, & forged `S_AEAD_MAC` | **`0.75 s`** | **`0 / 357,546` bypasses** (`561 / 563 / 489` → `S_TAMPER`) |
| 6 | **`IronGPU-Fuzz`** | [`irongpu_fuzz.hip`](irongpu_fuzz.hip) | **`16,384` full routed dies** × `16,384` cycles = **`268.44M` die-cycles (`16.00 TRILLION` gate evals)**: valid-CRC8 SPI chaos, tamper bursts, brownout resets | **`10.69 s`** (`1.50T`/s) | **`0 / 16,384`** bypasses · **`0`** lockstep breaks · **`8,192 / 8,192`** SPI recovery |
| 7 | **`IronGPU-STA`** | [`irongpu_sta.hip`](irongpu_sta.hip) | Full 6-corner real-SDF STA + **`102,400`-die spatial OCV SSTA** (setup + `5.5V/-40°C` hold) + adversarial clock-glitch race proof | **`0.31 ms`** + **`569 ms`** (`10.3B`/s) | **`100.0000%` (`102,400/102,400`)** `SHA256_HMAC` fails before `unlk_m/s` (`+3.12 ns` @ 3.3V / `+6.17 ns` @ 3.0V) · **`100.0000%`** `5.5V/-40°C` hold yield |
| 8 | **`IronGPU-MC`** | [`irongpu_mc.hip`](irongpu_mc.hip) | **`1,000,000`-die** Monte Carlo real-SDF 32-RO PUF physics + Fmax manufacturing yield (`832M` samples) | **`15.37 ms`** | **`100.0000%`** 3.3V yield (`≥20 MHz`) · **`99.9996%`** `3.0V/+125°C` (`≥13.33 MHz`) |
| 9 | **`IronGPU-DRC`** | [`irongpu_drc.hip`](irongpu_drc.hip) | 2D spatial-grid GPU `Metal2–Metal5` width/spacing (`22.03M` pairs) & sliding density on `1,084,554` merged GDSII rects | **`13.20 ms`** | `~20,000×` vs CPU DRC · `34.4% / 57.9% / 48.7% / 55.3%` avg M2–M5 density |
| 10 | **`IronGPU-Place`** | [`irongpu_place.py`](irongpu_place.py) | Native ROCm/PyTorch **2D-FFT Electrostatic *Security-Aware* Global Placer** (`250` FFT iters + dual-rail laser repulsion) | **`1.29 s`** (`194×` vs OpenROAD) | `2.4%` density overflow · separates dual-rail lockstep FF pairs **`649–719 µm`** apart |
| 11 | **`IronGPU-EM`** | [`irongpu_em.hip`](irongpu_em.hip) + [`render_em_heatmap.py`](render_em_heatmap.py) | **`640`-probe (`32×20`) Langer near-field micro-EM spatial TVLA** (`384,000` tests, `z=120 µm`) + 2D heatmap render | **`6.27 s`** | **10-Try LIFO Peak `\|t\| = 2.17` (`0 / 640` probes > 4.5 — 100% PASS!)** |
| 12 | **`IronGPU-CPA`** | [`irongpu_cpa.hip`](irongpu_cpa.hip) | Red-team 256-hypothesis **Correlation Power Analysis (CPA)** key-recovery attack on `INNER_HMAC(master_secret, msg)` (`N=10/100/512`) | **`3.79 s`** | **`0 / 8` key bytes recovered** across `N=10 / 100 / 512` (mean rank `152.2 / 161.9 / 106.5` of `256`) |
| 13 | **`IronGPU-LaserMap`** | [`irongpu_lasermap.hip`](irongpu_lasermap.hip) | Physical multi-FF backside laser-spot scanner across **ALL `8,386` placed FF coords** × `6` spot sizes (`2, 5, 10, 25, 100, 250 µm`, up to `168` FFs/spot) = **`50,316` spots** | **`133 ms`** | **`0 / 50,316` physical laser-spot bypasses** (up to `371` caught → `S_TAMPER` at `250 µm`) |
| 14 | **`IronGPU-IR`** | [`irongpu_ir.hip`](irongpu_ir.hip) | `40,960`-node (`256×160`) 2D Red-Black SOR **dynamic switching power-grid IR-drop PDE solver** (`3,000` iters) | **`32.4 ms`** | `0.048 mV` avg · `1.094 mV` 5× SHA-256 surge · `1.687 mV` 5× surge + open top ring (**`>100×` margin** vs `165 mV`) |
| 15 | **`IronGPU-LVS`** | [`irongpu_lvs.hip`](irongpu_lvs.hip) | **16-round Weisfeiler–Lehman Graph-Isomorphism LVS** (`68,340` devices, `68,089` nets, `222,513` pin edges) | **`2.055 ms`** (**`~94,903×`** vs Netgen!) | **`0` device mismatches · `0` net mismatches = `100% EXACT GRAPH ISOMORPHISM MATCH`** |
| 16 | **`IronGPU-Route`** | [`irongpu_route.hip`](irongpu_route.hip) | Parallel GPU congestion-driven global router (`256×160` 15 µm G-grid, `30,585` RMST subnets, `25` RRR iters) | **`7.09 ms`** | **`0` overflow tracks** · H peak `27/48` (`56.2%`), V peak `15/40` (`37.5%`), `1.43 m` routed WL |
| 17 | **`IronGPU-Synth`** | [`irongpu_synth.hip`](irongpu_synth.hip) | 256-bit parallel GPU **FRAIG & cut-rewrite equivalence analyzer** across all `59,591` comb gates (`36` levels) | **`1.48 ms`** (`10.32B` evals/s) | `28,015 / 41,290` (`67.85%`) unique logic cones + `13,275` intentional lockstep/fanout clones |
| 18 | **`IronGPU-XTalk`** | [`irongpu_xtalk.hip`](irongpu_xtalk.hip) | Full-chip **Metal1–Metal5 capacitive crosstalk & RO injection-locking audit** (`629,521` routed segments, **`307.18M`** pair checks) | **`9.87 ms`** | Lockstep 66-FF max `13.25 fF` (`175 mV`, zero glitch risk) · RO-to-RO/Clk max **`2.88 fF`** (zero injection-lock!) |
| 19 | **`IronGPU-Temp`** | [`irongpu_temp.hip`](irongpu_temp.hip) | `40,960`-node 2D **silicon self-heating thermal PDE solver** (`4,000` SOR iters, `38.4 mW` CoB `R_θJA=45 K/W`) | **`43.42 ms`** | Peak **`+0.774 °C`** (`25.774 °C`) · PUF corner spread **`64.5 mK`** · RO thermal drift **`-0.193%`** |
| 20 | **`IronGPU-Clock`** | [`irongpu_clock.hip`](irongpu_clock.hip) | **`100,000`-die `5.5V/-40°C` clock-skew (`18 ps`) + ext-jitter (`15 ps`) hold Monte Carlo** (`6.40M` short-path checks) | **`1.61 ms`** | **`0 / 100,000` hold violations (`100.0000%` PASS)** · extreme floor `+0.0950 ns` |
| 21 | **`IronGPU-Radiation` + `Aging`** | [`irongpu_radiation.hip`](irongpu_radiation.hip) + [`irongpu_aging.hip`](irongpu_aging.hip) | **21-million-chip-year cosmic-ray SEU** (10M sea-level + 10M 40k ft + 1M LEO) + **100-year BTI/HCI transistor aging & Black's-Eq EM** (`100K` dies/scenario) | **`1.12 ms`** + **`0.94 ms`** | **`0` silent bypasses across 21M chip-years** · **`100.0000%` 100-yr survival** @ 55°C (3.3V) & 85°C (3.0V) · **`>1.8M yr` EM MTTF** |
| 22 | **`IronGPU-FIB`** | [`irongpu_fib.hip`](irongpu_fib.hip) | **3D Focused Ion Beam (FIB) top-down microprobe ray-tracer** (`1.36B` segment-cone checks across all `629,521` Metal1–5 segments at `0.5 / 1.0 / 2.0 µm`) | **`55.74 ms`** | Lockstep **`89.6%` blocked @ 1 µm (`94.7%` @ 2 µm)**, only `1/569` (`0.2%`) on Metal5 · ROs **`0/1,586` on Metal5** (quantifies Gen-2 Active Metal5 Shield!) |
| 23 | **`IronGPU-Antenna` + `Precheck`** | [`irongpu_antenna.hip`](irongpu_antenna.hip) + [`irongpu_precheck.py`](irongpu_precheck.py) | **3D Metal1–5 plasma-charging `ANT.16` checker** (`629,521` segs, `68,119` nets) + 1-command `wafer.space` GPU pre-flight + **4× R9700 `720,720` 4-beam laser sweep** (`116 ms`) | **`1.49 ms`** (`0.32 ms` GB10) · **`60.74 ms`** 6/6 Precheck | **`6/6 PASS`** in `60.74 ms` (vs 45+ min CPU) · **4-beam: `720,360 / 720,720` (`99.95%`) caught**, only exact theoretical 2-pair `{unlk_m, unlk_s}` floor! |

---

## Reproducing on Any AMD ROCm GPU

```bash
# 1. Compile GF180MCU final routed netlist (chip_top.nl.v)
python3 compile_netlist.py /path/to/rev27_golden_1x0p5/final/nl/chip_top.nl.v ironse02_rev27_final

# 2. Build & run exhaustive 2.81M-attack FF + 3,500-cycle Comb-Gate laser proof
hipcc -O3 -std=c++17 --offload-arch=gfx1151 --offload-arch=gfx1201 -I/opt/rocm/include irongpu_sim.hip -o irongpu_sim
./irongpu_sim ironse02_rev27_final 1

# 3. Build & run 3-Laser, AuthAudit, EM, CPA, LaserMap, LVS, XTalk, IR, Temp, Clock, Radiation & Aging
hipcc -O3 -std=c++17 --offload-arch=gfx1151 --offload-arch=gfx1201 -I/opt/rocm/include irongpu_3laser.hip -o irongpu_3laser
./irongpu_3laser ironse02_rev27_final 1
```
