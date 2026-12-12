# IronSE-02 (Rev 2.4) — GlobalFoundries `GF180MCU` (`gf180mcuD`) ASIC Tapeout Package

**Manufacturing-ready `wafer.space` half-slot (`1x0p5`) RTL-to-GDSII silicon tapeout** for **IronSE-02** — a **100% zero-CPU, zero-firmware, post-quantum symmetric, formally-verified, GPU-laser-proved** hardware-wallet secure element.

| Real 2048px GF180MCU GDSII Die Render (`3.93 × 2.53 mm`) | Real Placed Cell Map (`final/def/chip_top.def`) |
| :---: | :---: |
| ![IronSE-02 Rev 2.4 GF180MCU Die Render](ironse02_gf180_die.png) | ![IronSE-02 Rev 2.4 Real Placed Silicon Cell Map](ironse02_gf180_placement_map.png) |

---

## 1. Silicon Signoff Summary (`rev24_tapeout_1x0p5`)

Built with **LibreLane `3.1.0rc1`** + official `wafer.space` **`gf180mcuD`** PDK (`18519922fbe66f4bb44388c662ab9bb1daa19f53`):

| Metric | Verified Result |
| :--- | :--- |
| **Target Foundry / Slot** | GlobalFoundries `GF180MCU` (`gf180mcuD`, 5-metal 5V/3.3V) · `wafer.space` **`1x0p5`** (`3.932 × 2.531 mm`, `5.02 mm²` core, `$4,000–$4,500` shuttle half-slot + CoB breakout compatible) |
| **Final GDSII (`chip_top.gds`)** | `131 MB` · SHA-256 `e0974f084fc79f71204902d3398c437aeb912ad9805fac12cb44b3f71afb2c83` |
| **Active Silicon Cells** | **`57,041`** routed combinational gates + **`8,378`** synchronous FFs + **`46`** async RO ripple FFs (`275,231` total instances incl. decap/fill/taps; `66,820` LVS devices, `65,845` nets) |
| **Detailed Routing DRC (`TritonRoute`)** | **`0`** violations · **`0`** disconnected pins · `36.9%` routing usage (`0 / 0 / 0` GRT congestion) |
| **Authoritative Foundry `KLayout DRC`** | **PASS — `0` violations** (`DRC RESULT: SUCCESS`) |
| **Official `wafer.space` Precheck (`--slot 1x0p5 --cob`)** | **17/17 PASS — `Precheck successfully completed.`** (`ghcr.io/wafer-space/gf180mcu-precheck:latest`: Slot Size `1x0p5`, CoB Pad Mask, QR/Shuttle/Project ID, Density `0`, Zero-Area Polygons `0`, Antenna `0`, KLayout DRC `0`) |
| **Foundry `KLayout Antenna`** | **PASS — `0` violations** |
| **Foundry `KLayout Density`** | **PASS — `0` violations** (`Metal5`/`MetalTop` ~`50.2%`) |
| **Magic vs KLayout GDS XOR** | **PASS — `0` differences** |
| **Netgen LVS** | **PASS — `Circuits match uniquely.`** (`66,820 == 66,820` devices, `65,845 == 65,845` nets) |
| **Power & IR Drop (`OpenROAD.IRDropReport`)** | **`13.1 mW`** total power · **`0.160 mV`** worst-case VDD IR drop (`0.0048%` of 3.3V) · **`0.159 mV`** VSS bounce |
| **Post-Route Structural Audit** | **`42/42`** RO NAND2 heads (`nand2_1`) untouched · **`932/932`** RO body inverters (`inv_1`) untouched · **`60/60`** distinct dual-rail lockstep FFs intact · PUF 16-pair median `\|u_a − u_b\|` HPWL delta = **`29.1 µm`** |

---

## 2. Six-Corner Real Extracted Post-Route Timing (`54-openroad-stapostpnr`)

Simultaneously signed off across **all 6 bounding `3.0V/+125°C` .. `5.5V/-40°C` corners** (`CLOCK_PERIOD = 75 ns` / `13.33 MHz` nominal, matching STM32U585 `160 MHz / 12` MCO):

| Corner (Process / Temp / VDD) | Hold Worst Slack | Hold Vios | Setup Worst Slack | Setup Vios | Effective Fmax |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **`nom_tt_025C_3v30`** *(3.3V typical)* | **`+0.8308 ns`** | **`0`** | **`+38.2910 ns`** *(R2R `+43.70 ns`)* | **`0`** | **`31.9 MHz` R2R / `27.2 MHz` IO** |
| **`max_ss_125C_3v00`** *(3.0V / +125°C)* | **`+1.9363 ns`** | **`0`** | **`+9.1799 ns`** | **`0`** | **`15.19 MHz`** |
| **`min_ff_n40C_3v60`** *(3.6V / −40°C)* | **`+0.3506 ns`** | **`0`** | **`+47.5308 ns`** | **`0`** | **`36.4 MHz`** |
| **`nom_tt_025C_5v00`** *(5.0V typical)* | **`+0.4620 ns`** | **`0`** | **`+44.7284 ns`** *(R2R `+53.00 ns`)* | **`0`** | **`45.5 MHz` R2R / `33.0 MHz` IO** |
| **`max_ss_125C_4v50`** *(4.5V / +125°C)* | **`+1.1082 ns`** | **`0`** | **`+31.8418 ns`** | **`0`** | **`23.2 MHz`** |
| **`min_ff_n40C_5v50`** *(5.5V / −40°C)* | **`+0.1790 ns`** | **`0`** | **`+50.3839 ns`** | **`0`** | **`40.6 MHz`** |
| **Overall (All 6 Corners)** | **`+0.1790 ns`** | **`0`** | **`+9.1799 ns`** | **`0`** | **`15.19 MHz` guaranteed worst-case** |

*SHA-256 critical path closed via a 3:2 Carry-Save Adder (CSA) tree + 5-stage Kogge-Stone parallel-prefix 32-bit adder (`rtl/ironse02_sha256.v`).*

---

## 3. Verification & GPU Exhaustive Silicon Fault Proofs

| Layer | Tool / Suite | Scope | Verdict |
| :--- | :--- | :--- | :--- |
| **Unbounded RTL Formal** | SymbiYosys + Z3 (`prove`) + `btormc` (`cover`) | Dual-rail lockstep (`60` FFs), even-parity state codebook, 1-cycle `S_TAMPER` zeroization, `S_LOCKED`, session re-lock | **PASS (3s + 7s)** |
| **Post-Route GPU FF Laser Proof** | [`IronGPU-Sim`](../gpu_sim/) (AMD Radeon AI PRO R9700) | **ALL `8,378` physical FFs** × `302` consecutive `S_REL_CHK → S_RESP_PREP` cycles on `final/nl/chip_top.nl.v` = **`2,530,156` full-chip attacks** in `6.23 s` (`0.94T` gate-evals/s) | **`0 / 2,530,156` bypasses** (`19,328` → `S_TAMPER`) |
| **Post-Route GPU Comb-Gate SET Proof** | [`IronGPU-Sim`](../gpu_sim/) (AMD Radeon AI PRO R9700) | **ALL `57,041` routed combinational gates** × `4` decision edges on `final/nl/chip_top.nl.v` = **`228,164` SET attacks** in `0.56 s` | **`0 / 228,164` bypasses** (`785` → `S_TAMPER`) |
| **Post-Route GPU 2-Laser Dual-FF** | [`IronGPU-SCA`](../gpu_sim/) (AMD Radeon AI PRO R9700) | **ALL $C(60,2)=1,770$ lockstep FF pairs** + `14,613` vault pairs = **`16,383` simultaneous 2-laser attacks** in `27 ms` (`1.40T` gate-evals/s!) | **`0 / 16,383` bypasses** (`1,392` → `S_TAMPER`) |
| **Post-Route GPU Power TVLA** | [`IronGPU-SCA`](../gpu_sim/) (AMD Radeon AI PRO R9700) | `512` full routed dies (`256` Fixed vs `256` Random PINs, real per-die TRNG masking + jitter) × `600` cycles in `5.83 s` | **`578/600` (`96.3%`) `\|t\| ≤ 4.5`** (`\|t\|<0.9` at 10-try LIFO limit) |
| **Post-Route GPU 6-Corner STA & 102K-Die SSTA** | [`IronGPU-STA`](../gpu_sim/) (AMD Radeon AI PRO R9700) | Full 6-corner real-SDF STA (`0.303 ms`) + `102,400`-die spatial+random OCV SSTA (`5.59B` gate evals in `501 ms`, `11.15B` evals/s) + single-cycle clock-glitch race map | **`102,400 / 102,400` (`100.0000%`)** 3.3V yield (`>=20 MHz`, worst `24.06 MHz`) · **`100.0000%` SHA-256 fails before `unlk_m/s`** (`+6.58 ns` mean / `+3.57 ns` worst-die) · **`5.05 ns` (`9.78 ns` @ 3.0V) natural `unlk_m ↔ unlk_s` delay skew** |
| **Post-Route GPU 16K-Die Chaos Fuzzer** | [`IronGPU-Fuzz`](../gpu_sim/) (AMD Radeon AI PRO R9700) | **`16,384` parallel full routed silicon dies** × `16,384` chaos cycles = **`268.44M` chip-cycles (`15.31 TRILLION` gate evals)** in `9.74 s` (**`1.57T` gate-evals/s!**): SPI chaos, malformed frames, tamper bursts, brownout resets | **`0 / 16,384`** unlock bypasses · **`0 / 16,384`** lockstep/unlatch breaks · **`8,192 / 8,192` (`100%`)** zero-deadlock SPI recovery |
| **Post-Route Bondpad Gate-Level Sim** | `sim/tb_gl_sdf_pad.v` (`final/nl/chip_top.nl.v` + `gf180mcu_fd_io.v`) | Zero-bypass 50,473-clk real 32-RO PUF + 8-RO TRNG boot, High-Z `MISO` (`1'bz`), SPI `CMD_INFO` (`"IRONSE02"`), `CMD_RANDOM` ×2, 4-clk spike reject, 14-clk `S_TAMPER`, clean `rst_n` recovery | **ALL PASS (verified through official GF180MCU bondpads)** |
| **Differential Crypto Fuzzer** | `sim/fuzz_hmac_verilator.py` | Kogge-Stone + CSA SHA-256 / HMAC vs Python `hashlib` | **`2,005 / 2,005` PASS (`0 fails`)** |
| **Adversarial & Chaos Suites** | `tb_ironse02`, `tb_chip_top_gl`, `tb_spi_fuzz`, `tb_rev23_security` | 31 adversarial tests, multi-speed SPI (`h=4,5,6,12,20,64`), 60 SPI chaos iters + 10-miss LIFO lock, `S_REL_CHK2` 1-wire glitch, dead-TRNG `CMD_INFO` | **ALL PASS (`0 fails`)** |
| **Zero-Stub Real GF180 RO Boot** | `sim/tb_real_gf180_ro.v` | All 42 real `nand2_1`/`inv_1` ring oscillators at ~140 MHz + 500 kHz SPI `CMD_INFO` | **PASS (`0 fails`, 50,489 clks)** |

> **Why Rev 2.4 matters:** During Rev 2.3 signoff, `IronGPU-Sim` caught a real post-synthesis Yosys/ABC SAT-sweeping optimization that collapsed `D(unlk_m)` and `D(unlk_s)` into a single shared `buf_1` gate (`_074169_`) because `lockstep_mismatch` cleared both rails simultaneously (making `D(unlk_s) === ~D(unlk_m)` a combinational tautology). Rev 2.4 broke that tautology with strictly shadow-rail tamper gating and 18 additional shadow FFs (`slot_idx_s`, `target_slots_s`, `prov_restore_s`), driving post-route combinational single-gate bypasses from `16` → **`0 / 228,164`**.

---

## 4. Pinout & STM32U585 Breadboard Wiring (`wafer.space` Breakout Compatible)

Directly compatible with `3.3V` **STM32U585CIU6 `SPI2`** (or `5.0V` bench supplies):

| Pad | Signal | Dir | Pull / Electrical | STM32U585 / Bench Connection |
| :--- | :--- | :---: | :--- | :--- |
| `clk_PAD` | `clk` | In | Schmitt (`in_s`) | `12 MHz` crystal/oscillator or STM32 `PA8` MCO (`13.33 MHz` = `160 MHz / 12`) |
| `rst_n_PAD` | `rst_n` | In | Schmitt + PD (`2-FF` sync) | STM32 GPIO (drive HIGH to run; LOW holds chip in reset) |
| `input_PAD[0]` | `spi_cs_n` | In | Schmitt + **PU** | STM32 `SPI2` CS# (active-low; `MISO` is true High-Z when HIGH or in reset) |
| `input_PAD[1]` | `spi_sck` | In | Schmitt + PD | STM32 `SPI2` SCK (`500 kHz` – `1.5 MHz` Mode-0) |
| `input_PAD[2]` | `spi_mosi` | In | Schmitt + PD | STM32 `SPI2` MOSI |
| `input_PAD[3]` | `canary_en` | In | Schmitt + **PU** | Leave floating (ON by default) or tie LOW for bench debug |
| `bidir_PAD[0]` | `spi_miso` | Out | Fast slew, Hi-Z when `cs_n=1` | STM32 `SPI2` MISO |
| `bidir_PAD[1]` | `trng_health_ok` | Out | Slow slew | Status LED / STM32 GPIO |
| `bidir_PAD[2]` | `session_active` | Out | Slow slew | Status LED / STM32 GPIO |
| `bidir_PAD[3]` | `provisioned` | Out | Slow slew | Status LED / STM32 GPIO |
| `bidir_PAD[4]` | `unlocked` | Out | Slow slew | Status LED / STM32 GPIO |
| `bidir_PAD[5]` | `locked` | Out | Slow slew | Status LED / STM32 GPIO |
| `bidir_PAD[6]` | `tamper_alarm` | Out | Registered, slow slew | Status LED / STM32 EXTI |
| `bidir_PAD[7]` | `canary_alarm` | Out | Slow slew | Bench oscilloscope / LED |
| `bidir_PAD[8]` | `puf_ready` | Out | Slow slew | Boot complete indicator |
| `bidir_PAD[9]` | `trng_ready` | Out | Slow slew | 512-bit TRNG ready indicator |
| `bidir_PAD[10]` | `cmd_ready` | Out | Slow slew | Ready for SPI commands |
| `bidir_PAD[11]` | `lockstep_fault` | Out | Registered, slow slew | Fault indicator |
| `bidir_PAD[15:12]` | `attempts_left[3:0]` | Out | Slow slew | Remaining LIFO PIN slots (`0..10`) |
| `bidir_PAD[16]` | `heartbeat` | Out | `clk / 2^23` (~1.6 Hz @ 13.3 MHz) | Alive LED |
| `bidir_PAD[17]` | `ro_mon_out` | Out | Matched 25-stage RO `/1024` | Bench frequency counter (~136 kHz @ 3.3V) |
| `bidir_PAD[18]` | `fault_inject` | In | Schmitt + PD (`8-clk` debounced) | Pushbutton to VDD to test 1-cycle zeroization! |
| `bidir_PAD[26:19]` | `tamper_ext[7:0]` | In | Schmitt + PD (`8-clk` debounced) | Optional enclosure tamper mesh inputs |
| `bidir_PAD[34:27]` | `dev_strap[7:0]` | In | Schmitt + PD (boot-latched) | Optional PCB PUF diversity strap |
| `bidir_PAD[35]` | `puf_bypass` | In | Schmitt + PD (boot-latched) | LOW = real 32-RO PUF ON; tie HIGH for deterministic Rev-1 bring-up root |
| `bidir_PAD[36]` | `resp_ready` | Out | Slow slew | HIGH when SPI response frame is latched & ready to read! |
| `bidir_PAD[37..45]` | *unused* | Hi-Z | Input disabled + PD | Zero board contention |

---

## 5. Honest Rev 1 Open-Silicon Security Scope & Rev 2 Roadmap

**Rev 1 (`GF180MCU` open-shuttle tapeout) is built for bring-up, silicon research, and multi-SE pairing inside Ironbond — NOT standalone custody of high-value funds without Ironbond's other chips:**

- **Public family pairing key (`PAIR_KEY`):** Because `gf180mcuD` open MPW shuttles do not include factory-programmed per-die eFuses/OTP NVM, Rev 1 shares a public pairing key for the SPI session channel (individual die root separation comes from the on-die 32-RO PUF + `dev_strap`).
- **External NVM blob persistence:** Without on-die non-volatile memory, Rev 1 exports PIN+PUF+epoch-authenticated 256-bit NVM blobs to the host MCU (`INNER_NVM_EXPORT`), meaning rollback protection across cold power cycles relies on the host flashstore + Ironbond's companion chips (`STM32U585 SAES` + `OPTIGA Trust M` + `ATECC608B`).
- **Rev 2 Physical-Hardening Roadmap (optional future spin):**
  1. Per-die foundry eFuse / OTP NVM for unique pairing keys + persistent on-die anti-rollback counter.
  2. Optional **Active `Metal5` FIB Tamper Shield** (routing signals on `Metal1–Metal4` and dedicating the top `Metal5` layer to a live PRNG serpentine mesh — `$0` extra foundry fee on a `1x1` slot or smaller node).
