# IronSE-02 (Rev 2.7 Golden) — GlobalFoundries `GF180MCU` (`gf180mcuD`) ASIC Tapeout Package

**Manufacturing-ready `wafer.space` half-slot (`1x0p5`) RTL-to-GDSII silicon tapeout** for **IronSE-02 (Rev 2.7 Golden)** — a **100% zero-CPU, zero-firmware, post-quantum symmetric, formally-verified, 23-tool GPU-EDA-proved** hardware-wallet secure element.

| Real 2048px GF180MCU GDSII Die Render (`3.93 × 2.53 mm`) | Real Placed Cell Map (`final/def/chip_top.def`) | 640-Probe Micro-EM Leakage Heatmap (`IronGPU-EM`) |
| :---: | :---: | :---: |
| ![IronSE-02 Rev 2.7 Golden GF180MCU Die Render](ironse02_gf180_die.png) | ![IronSE-02 Rev 2.7 Golden Real Placed Silicon Cell Map](ironse02_gf180_placement_map.png) | ![IronSE-02 Rev 2.7 Golden 640-Probe Micro-EM Heatmap](ironse02_gf180_em_heatmap.png) |

---

## 1. Silicon Signoff Summary (`rev27_golden_1x0p5`)

Built with **LibreLane `3.1.0rc1`** + official `wafer.space` **`gf180mcuD`** PDK (`18519922fbe66f4bb44388c662ab9bb1daa19f53`):

| Metric | Verified Result |
| :--- | :--- |
| **Target Foundry / Slot** | GlobalFoundries `GF180MCU` (`gf180mcuD`, 5-metal 5V/3.3V) · `wafer.space` **`1x0p5`** (`3.932 × 2.531 mm`, `5.01 mm²` core, `$4,000` shuttle half-slot + CoB breakout compatible) |
| **Final GDSII (`chip_top.gds`)** | **`134 MB`** · SHA-256 `b97fb5ce436d3857d6e10dfda9eaeff18c722002be9831d4df44a0dda7e27359` |
| **Active Silicon & Transistors** | **`59,591`** routed comb gates (`36` logic levels) + **`8,386`** sync FFs + **`48`** async RO ripple FFs + **`42`** physical ROs (**`278,329`** total placed instances · **~`1.33M` real MOSFETs** across `419 rows × 5,442 sites`) |
| **Detailed Routing DRC (`TritonRoute`)** | **`0`** violations · **`0`** disconnected pins · `11.80 m` total wirelength (`0` congestion overflow) |
| **Authoritative Foundry `KLayout DRC`** | **PASS — `0` violations** |
| **Official `wafer.space` Precheck (`--slot 1x0p5 --cob`)** | **17/17 PASS — `Precheck successfully completed.`** (`ghcr.io/wafer-space/gf180mcu-precheck:latest`: Slot Size `1x0p5`, CoB Pad Mask, QR/Shuttle/Project ID, Density `0`, Zero-Area Polygons `0`, Antenna `0`, KLayout DRC `0`) |
| **Foundry `KLayout Antenna`** | **PASS — `0` violations** (`233` antenna diodes inserted cleanly) |
| **Foundry `KLayout Density`** | **PASS — `0` violations** (`Metal2–Metal5` avg `34.4%–57.9%`) |
| **Magic vs KLayout GDS XOR** | **PASS — `0` differences** |
| **Netgen LVS + `IronGPU-LVS`** | **PASS — `0` errors** (`69,353 == 69,353` devices, `68,394 == 68,394` nets; independently confirmed `0` mismatches via 16-round GPU Weisfeiler–Lehman graph isomorphism in `2.055 ms`) |
| **Power & IR Drop (`OpenROAD.IRDropReport`)** | **`36.48 mW`** total power (`+0.774 °C` peak self-heating) · **`0.153 mV`** worst-case VDD IR drop (`0.0046%` of 3.3V) |
| **Post-Route Structural Audit** | **`42/42`** RO NAND2 heads (`nand2_1`) untouched · **`932/932`** RO body inverters (`inv_1`) untouched · **`66/66`** distinct physical dual-rail lockstep FFs intact · **`unlk_m ↔ unlk_s` physical separation = `423.5 µm`** (`5×` wider than Rev 2.4!) · PUF 16-pair median `\|u_a − u_b\|` HPWL delta = **`23.5 µm`** (Pair 7 = `1.1 µm`, Pair 8 = `3.4 µm`) |

---

## 2. Six-Corner Real Extracted Post-Route Timing WITH ±5% OCV Derating (`54-openroad-stapostpnr`)

Signed off across **all 6 bounding `3.0V/+125°C` .. `5.5V/-40°C` corners** with real **±5% on-chip variation (OCV) derating (`early=0.95 / late=1.05`)** active in `chip_top.sdc`. Operating from a dedicated **`10.00 MHz` (`100 ns`) CMOS board oscillator** closes **ALL 6 corners with `0` setup and `0` hold violations (`+10.90 ns` worst-case margin at `3.0V/+125°C`)**:

| Corner (Process / Temp / VDD) | Hold Worst Slack | Hold Vios | Worst R2R Path (±5% OCV) | Setup Slack @ `10.00 MHz` | Guaranteed R2R Fmax |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **`nom_tt_025C_3v30`** *(3.3V typical)* | **`+0.8465 ns`** | **`0`** | `42.60 ns` | **`+57.40 ns` (`0` vios)** | **`23.47 MHz`** |
| **`max_ss_125C_3v00`** *(3.0V / +125°C)* | **`+1.9528 ns`** | **`0`** | `89.10 ns` | **`+10.90 ns` (`0` vios)** | **`11.22 MHz` (worst-case floor)** |
| **`min_ff_n40C_3v60`** *(3.6V / −40°C)* | **`+0.3670 ns`** | **`0`** | `23.49 ns` | **`+76.51 ns` (`0` vios)** | **`42.57 MHz`** |
| **`nom_tt_025C_5v00`** *(5.0V typical)* | **`+0.4849 ns`** | **`0`** | `30.32 ns` | **`+69.68 ns` (`0` vios)** | **`32.98 MHz`** |
| **`max_ss_125C_4v50`** *(4.5V / +125°C)* | **`+1.1254 ns`** | **`0`** | `58.47 ns` | **`+41.53 ns` (`0` vios)** | **`17.10 MHz`** |
| **`min_ff_n40C_5v50`** *(5.5V / −40°C)* | **`+0.1964 ns`** | **`0`** | `18.17 ns` | **`+81.83 ns` (`0` vios)** | **`55.04 MHz`** |
| **Overall (All 6 Corners @ `10.00 MHz`)** | **`+0.1964 ns`** | **`0`** | **`89.10 ns`** | **`+10.90 ns` (`0` vios)** | **`11.22 MHz` guaranteed worst-case** |

*SHA-256 critical path closed via a 3:2 Carry-Save Adder (CSA) tree + 5-stage Kogge-Stone parallel-prefix 32-bit adder (`rtl/ironse02_sha256.v`). At `80 ns` (`12.50 MHz`) STA ceiling, 5 of 6 corners close with `0` setup violations and `max_ss_125C_3v00` reaches `89.10 ns` (`11.22 MHz`), giving `+10.90 ns` guaranteed worst-case setup slack at `10.00 MHz`.*

---

## 3. Verification & 23-Tool AMD R9700 GPU-EDA Proof Suite (`IronGPU-EDA`)

Every proof below ran directly against the **final placed-and-routed Rev 2.7 Golden `GF180MCU` netlist / DEF / GDSII (`rev27_golden_1x0p5`)** on `1× AMD Radeon AI PRO R9700` (see full 23-tool table in [`../gpu_sim/README.md`](../gpu_sim/README.md)):

| Layer | Tool / Suite | Scope on Final Routed Rev 2.7 Golden Silicon | Verdict |
| :--- | :--- | :--- | :--- |
| **Unbounded RTL Formal** | SymbiYosys + Z3 (`prove`) + `btormc` (`cover`) | Dual-rail lockstep (`66` FFs, incl. `rel_auth_m/s` + `prov_state_fault`), even-parity codebook, 1-cycle `S_TAMPER` zeroization, `S_LOCKED`, session re-lock | **PASS (`14 s` + `8 s`, `rc=0`)** |
| **3-Engine Pre-Tapeout Diff-Audit** | Antigravity + Claude Code + Codex (`gpt-6.3-astra`) | Caught & fixed real-world SP 800-90B `RCT C=41 → 60` (`>14,000 yr` MTBF), mid-NVM-import session-replace scrub, same-cycle `hmac_wipe_in`, glitch-free PUF `pair_sel_q` advance, `rev=0x27`, floating-point SDC delays | **ALL FINDINGS FIXED & RE-VERIFIED** |
| **Post-Route GPU FF + 3,500-cyc Comb-SET Proof** | [`IronGPU-Sim`](../gpu_sim/) | **ALL `8,386` FFs** × `307` cycles = **`2,574,502`** attacks (`6.90 s`) + **ALL `59,591` routed comb gates** × `4` edges × **`3,500`-cycle settle** = **`238,364`** attacks (`51.73 s`, **`1.07T` gate-evals/s**) | **`0 / 2,574,502` FF + `0 / 238,364` comb-gate bypasses** (`22,643` → `S_TAMPER`) |
| **Post-Route GPU 3-Laser & 2-Laser Proofs** | [`IronGPU-3Laser`](../gpu_sim/) + [`IronGPU-SCA`](../gpu_sim/) | **ALL $C(66,3)=45,760$ simultaneous 3-beam triples** (`43 ms`) + **`16,383`** 2-beam dual-FF attacks (`29 ms`, **`1.34T` gate-evals/s**) | **`45,760 / 45,760` (`100.00%`) 3-beam caught** · **`0` bypasses** |
| **Post-Route GPU AuthAudit & Physical LaserMap** | [`IronGPU-AuthAudit`](../gpu_sim/) + [`IronGPU-LaserMap`](../gpu_sim/) | **`357,546`** comb-gate attacks across locked `INNER_HMAC`, locked `INNER_NVM_EXPORT` & forged `S_AEAD_MAC` (`0.75 s`) + **`50,316`** physical `2..250 µm` multi-FF laser spots (up to `168` FFs/spot, `0.13 s`) | **`0 / 357,546` AuthAudit + `0 / 50,316` physical-spot bypasses** |
| **Post-Route GPU Micro-EM TVLA & Red-Team CPA** | [`IronGPU-EM`](../gpu_sim/) + [`IronGPU-CPA`](../gpu_sim/) | **`640` Langer micro-EM probes** × `600` cycles = **`384,000`** TVLA tests (`6.27 s`) + 256-hypothesis **CPA key-recovery attack** on `INNER_HMAC` (`N=10/100/512`, `3.79 s`) | **10-Try LIFO EM Peak `\|t\| = 2.17`** (`0/640 > 4.5`) · **`0 / 8` CPA bytes recovered** |
| **Post-Route GPU 16K-Die Chaos Fuzzer** | [`IronGPU-Fuzz`](../gpu_sim/) | **`16,384` full routed dies** × `16,384` cycles = **`268.44M` die-cycles (`16.00 TRILLION` gate evals)** in `10.69 s` (**`1.50T` gate-evals/s**): valid-CRC8 SPI chaos, tamper bursts, brownout resets | **`0 / 16,384`** bypasses · **`0`** lockstep breaks · **`8,192 / 8,192`** SPI recovery |
| **Post-Route GPU Physics & Signoff Suite** | `STA`, `MC`, `DRC`, `Place`, `IR`, `LVS`, `Route`, `Synth`, `XTalk`, `Temp`, `Clock`, `Radiation`, `Aging`, `FIB`, `Antenna`, `Precheck` | 102K-die SSTA (`100%` SHA-256 fails before `unlk_m/s`), 1M-die MC, 22M-pair GDS DRC (`13.2 ms`), `2.06 ms` 16-round WL LVS (`0` diff), `307M`-pair Metal1–5 XTalk (`2.88 fF` RO coupling), 40K-node IR (`1.69 mV` 5× surge) & Thermal (`+0.774 °C`), 100K-die `5.5V/-40°C` jitter hold (`0` vios), **21M-chip-year cosmic-ray SEU** (`0` bypasses), **100-year BTI/HCI aging** (`100%` @ 55°C/85°C, `>1.8M yr` EM MTTF), **1.36B-ray 3D FIB audit** (`89.6%` lockstep occluded @ 1 µm) | **ALL 23/23 GPU-EDA TOOLS PASS** (verified bit-exact on AMD R9700 + NVIDIA GB10, up to `7.07T`/s on 4× R9700!) |
| **Post-Route Bondpad Gate-Level Sim** | `sim/tb_gl_sdf_pad.v` (`final/nl/chip_top.nl.v` + `gf180mcu_fd_io.v`) | Zero-bypass `50,476`-clk real 32-RO PUF + 8-RO TRNG boot, High-Z `MISO` (`1'bz`), SPI `CMD_INFO` (`"IRONSE02"`), `CMD_RANDOM` ×2, 4-clk spike reject, 14-clk `S_TAMPER`, clean `rst_n` recovery | **ALL PASS (`0 fails`, verified through official GF180MCU bondpads)** |
| **RTL & Adversarial Suites** | `tb_ironse02` (`31/31`), `tb_rev25_audit_fixes`, `tb_rev23_security`, `tb_spi_fuzz` (`60/60`), `fuzz_hmac_verilator` (`2,005/2,005`) | Full functional, crypto, mid-NVM-import session-replace scrub, `S_PROV_FILL` jump trap, 3-fail NVM lockout, 10-miss LIFO lock, real `rev=0x27` | **ALL PASS (`0 fails`)** |

> **Why Rev 2.4 → Rev 2.7 matters:**
> 1. **Rev 2.4:** `IronGPU-Sim` caught a real post-synthesis Yosys/ABC SAT-sweeping optimization (`_074169_`) that collapsed `D(unlk_m)` and `D(unlk_s)` into one shared buffer; shadow-only gating drove immediate comb-gate bypasses to `0`.
> 2. **Rev 2.6:** Extending `IronGPU-Sim`'s settle window from `40` → **`3,500` cycles** caught **2 delayed-unlock comb-gate bypasses** (`_048027_` & `_078642_`) that jumped from `S_RESP_PREP` into `S_PROV_FILL` and unlocked 288 cycles later; adding physically disjoint dual-rail `rel_auth_m/s` + `prov_state_fault(_s)` eliminated them (`0 / 238,364`).
> 3. **Rev 2.7 Golden:** Our 3-engine pre-tapeout diff-audit (Antigravity + Claude Code + Codex) caught a real-world silicon bug (`RCT C=41` false-tripping every ~10–20 days → restored `C=60`, MTBF `>14,000 years`), scrubbed mid-NVM-import registers on session replace, wired same-cycle `hmac_wipe_in`, eliminated PUF mux glitches during `pair_sel_q` advance, and documented the dedicated `10–12 MHz` board oscillator (`PA8` is `BTN_APPROVE` on Ironbond v3!).

---

## 4. Pinout & STM32U585 Breadboard Wiring (`wafer.space` Breakout Compatible)

Directly compatible with `3.3V` **STM32U585CIU6 `SPI2`** (or `5.0V` bench supplies):

| Pad | Signal | Dir | Pull / Electrical | STM32U585 / Bench Connection |
| :--- | :--- | :---: | :--- | :--- |
| `clk_PAD` | `clk` | In | Schmitt (`in_s`) | **Dedicated `10.00 MHz` (up to `11.2 MHz` worst-case / `23.5 MHz` typ 3.3V) CMOS oscillator** *(note: `PA8` is `BTN_APPROVE` on Ironbond v3, so use a dedicated board oscillator, not `PA8` MCO!)* |
| `rst_n_PAD` | `rst_n` | In | Schmitt + PD (`2-FF` sync) | STM32 GPIO (drive HIGH to run; LOW holds chip in reset) |
| `input_PAD[0]` | `spi_cs_n` | In | Schmitt + **PU** | STM32 `SPI2` CS# (active-low; `MISO` is true High-Z when HIGH or in reset) |
| `input_PAD[1]` | `spi_sck` | In | Schmitt + PD | STM32 `SPI2` SCK (`500 kHz` – `1.25 MHz` Mode-0) |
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
| `bidir_PAD[16]` | `heartbeat` | Out | `clk / 2^23` (~1.2 Hz @ 10 MHz) | Alive LED |
| `bidir_PAD[17]` | `ro_mon_out` | Out | Matched 25-stage RO `/1024` | Bench frequency counter (~136 kHz @ 3.3V) |
| `bidir_PAD[18]` | `fault_inject` | In | Schmitt + PD (`8-clk` debounced) | Pushbutton to VDD to test 1-cycle zeroization! |
| `bidir_PAD[26:19]` | `tamper_ext[7:0]` | In | Schmitt + PD (`8-clk` debounced) | Optional enclosure tamper mesh inputs |
| `bidir_PAD[34:27]` | `dev_strap[7:0]` | In | Schmitt + PD (boot-latched) | Optional PCB PUF diversity strap |
| `bidir_PAD[35]` | `puf_bypass` | In | Schmitt + PD (boot-latched) | LOW = real 32-RO PUF ON; tie HIGH for deterministic Gen-1 bring-up root |
| `bidir_PAD[36]` | `resp_ready` | Out | Slow slew | HIGH when SPI response frame is latched & ready to read! |
| `bidir_PAD[37..45]` | *unused* | Hi-Z | Input disabled + PD | Zero board contention |

---

## 5. Honest Gen 1 (Open Shuttle) Boundaries & Gen 2 (Commercial Foundry) Roadmap

**Gen 1 (`GF180MCU` open-shuttle Rev 2.7 Golden) is built for real-silicon bring-up, laser/EM/DPA research, and multi-SE defense-in-depth inside Ironbond — NOT standalone custody of real funds without Ironbond's companion chips:**

1. **No on-die Flash / eFuse NVM → external NVM blob power-cycle replay:** Because `gf180mcuD` open MPW shuttles have zero on-die non-volatile memory, Gen 1 exports PIN+PUF+epoch-authenticated 256-bit NVM blobs (`INNER_NVM_EXPORT`) to the host MCU. A physical attacker who clones host Flash can power-cycle the die and replay an older blob unless paired with Ironbond's companion non-volatile counters (`STM32U585 SAES` + `OPTIGA Trust M` + `ATECC608B`).
2. **Shared public family `PAIR_KEY` → live SPI wiretap risk while unlocking:** Without factory-programmed per-die OTP eFuses, Gen 1 uses a public family pairing key for the SPI session channel (so a live physical wiretap on the SPI bus *while the user enters their PIN* can derive the session key — mitigated when locked and whenever chained with Ironbond's companion SEs).
3. **16-bit raw PUF characterization array:** Gen 1's auto-routed 32-RO (16-pair) differential PUF is sized for real-silicon characterization (`~5.04` unbiased Shannon bits + `dev_strap`), not standalone 256-bit PUF key entropy.

See [`../GEN2_ROADMAP.md`](../GEN2_ROADMAP.md) for the complete **Gen 2 (Commercial Foundry)** roadmap: (1) on-die OTP eFuse / embedded Flash for unique per-die `PAIR_KEY` + persistent on-die LIFO anti-rollback, (2) 256-bit custom-symmetrized PUF + BCH fuzzy extractor, (3) optional **Active `Metal5` FIB Tamper Shield** (live PRNG serpentine mesh), and (4) on-die analog laser/temperature/voltage detectors.
