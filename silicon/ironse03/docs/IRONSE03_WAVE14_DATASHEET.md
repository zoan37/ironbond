# IronSE-03 (Rev 3.6 Wave 14) — GF180MCU Silicon Datasheet & Tapeout Manifest

**Process:** GlobalFoundries `GF180MCU` (`gf180mcuD`, 5LM 11K MetalTop, MIM-B, 3.3 V / 5 V)  
**Shuttle / Slot:** `wafer.space` `1x1` (`3932.0 × 5122.0 µm` = `20.14 mm²` die area, `12.90 mm²` core area)  
**Golden Tapeout Run:** `wave14_gpu4_12of12_perfect` (`212.83 MB` GDSII, `sha256: 48e2fe985cc2fcf396d0744db06086f60dca691d597d920489b05e3eeabc3614`)  
**Implementation Flow:** 100% GPU Physical Implementation (`IronGPU-Buffer` + `IronGPU-CTS` + `IronGPU-Sizer` + `IronGPU-HoldFix` + 13-cell surgical `dlyd_1` ECO; zero CPU CTS, zero CPU resizers)

---

## 1. Architecture Summary

- **Cryptographic Core:** 2nd-Order (`d = 2`, 3-share) Glitch-Extended Nibble-Serial DOM SHA-256 / HMAC-SHA256 (`0 / 3,631` FF glitch-domain violations, `0 / 26,098` 3-share recombining cells in post-PnR foundry netlist; `0.000 bits` leaked across all 4 extracted post-PnR DOM circuits on GPU).
- **Vault Controller:** Physically dual-rail lockstep FSM (`*_m` / inverted `*_s`, zero Hamming-1 transitions) with mutual-auth post-quantum HMAC session (`CMD_SESSION_INIT` + `CMD_ENC_WRAP` AEAD).
- **Physical Identity:** 1,024-pair RO-PUF + `BCH(255,131,t=18)` fuzzy extractor.
- **Triple-Mode Monotonic Counter Architecture:**
  1. **32,768-bit `EF.01–EF.22b` PLFUSE Macro** (`ironse03_plfuse_macro`: `8×8 = 64` `NDMY`-protected 512-bit mini-banks)
  2. **65,536-bit 3.3 V Gate-Oxide Antifuse Macro** (`ironse03_antifuse_macro`)
  3. **64-bit Single-Poly Floating-Gate EEPROM Macro** (`ironse03_sp_eeprom_phy64`)
- **Active Physical Defenses:** 8-RO NIST SP 800-90B TRNG, clock-glitch canary, M5 active shield PRNG (`4` differential loops), 8-element backside NIR photodiode array (`ironse03_nir_photodiode_array`), fail-closed VBAT supercap tamper latch (`ST_CLEAN = 2'b10`).

---

## 2. Foundry Signoff Scorecard (`wave14_gpu4_12of12_perfect`)

| Verification Gate | Official Foundry Signoff | `IronGPU-EDA` GPU Parity | Status |
| :--- | :--- | :--- | :---: |
| **Post-RCX STA Setup (`6/6` PVT corners @ 12.5 MHz)** | `0` vios (`+4.23 ns` WNS @ `max_ss_125C_3v00`, `+12.83 ns` @ `nom_tt_025C_3v30`) | `100%` closed by `IronGPU-Sizer` | **PASS** |
| **Post-RCX STA Hold (`6/6` PVT corners)** | `0` vios (`+0.086 ns` WNS @ `min_ff_n40C_5v50`, `+0.702 ns` @ `nom_tt_025C_3v30`) | `100%` closed by `IronGPU-HoldFix` | **PASS** |
| **LVS (`chip_top.spice` vs `chip_top.pnl.v`)** | Official Netgen: `0` device/net/pin/property diffs (`Circuits match uniquely`) | `IronGPU-LVS`: `2.318 ms` + Lean 4 `lvs-cert-chk`: `266 ms` (`214k` nodes, `327k` edges) | **PASS** |
| **KLayout vs Magic XOR** | `0` differences | — | **PASS** |
| **3D Plasma Antenna** | Official `wafer.space` KLayout: `0` violations | `IronGPU-Antenna3D`: `153 ms`, `0` violations | **PASS** |
| **CMP Density + `DCF.1a`** | Official `wafer.space` KLayout (`900.3 s`): **`0` violations** (`DCF.1a=0`, `COMP=41.6671%`, `Poly2=33.2329%`, `M1–M5=34.27%–43.42%`) | `IronGPU-Density` (`209 ms`, `4,281×` faster): exact 6-digit match, `DCF.1a=0` | **PASS** |
| **Zero-Area / Off-Grid / Acute** | Official `wafer.space`: `0` violations | `IronGPU-GDSAudit` (`1.6 ms`): `0/0/0/0` | **PASS** |
| **486-Rule GF180MCU DRC** | Official KLayout: `0` core/FEOL/BEOL/via/dummy/eFUSE vios (`CUP.3=928` padring template only) | `IronGPU-DRC` (`16.7 s` R9700): **`486 / 486` CLEAN (`0` vios)** | **PASS** |
| **160-Rule Magic DRC Deck** | Informational (`ERROR_ON_MAGIC_DRC: False`) | `IronGPU-DRC` (`6.6 s` R9700): **`160 / 160` CLEAN (`0` vios)** | **PASS** |
| **Post-PnR Gate-Level MaskVerify** | — | `0.80 ms` GPU across all 4 SHA-256 DOM circuits: `alg_err=0`, `0.000 bits` leaked | **PASS** |

---

## 3. Physical Floorplan & Macro Placements (`3932 × 5122 µm`, Core `442..3490 × 442..4680 µm`)

- **Total Instances:** `484,122` (`178,187` stdcells, `11,399` sequential FFs, `2,778` clock buffers, `9` hard macros, `1,136` padring cells: `42` bidir, `14` input, `18` power, `1,062` pad spacers/corners).
- **Stdcell Utilization:** `45.21%` (`56.30%` total with hard macros).

| Hard Macro | Size (µm) | Origin `(X, Y)` (µm) | Orientation | Role |
| :--- | :---: | :---: | :---: | :--- |
| `ironse03_plfuse_macro` | `1120 × 1320` | `(560.0, 3260.0)` | `N` | 32,768-bit `EF.01–EF.22b` PLFUSE (`8×8` `NDMY` mini-banks) |
| `ironse03_antifuse_macro` | `880 × 1080` | `(2480.0, 3500.0)` | `N` | 65,536-bit 3.3 V thin gate-oxide antifuse array |
| `ironse03_sp_eeprom_phy64` | `180 × 180` | `(2040.0, 4400.0)` | `N` | 64-bit single-poly floating-gate EEPROM |
| `ironse03_nir_photodiode_array` | `160 × 160` | `(1900.0, 3040.0)` | `N` | 8× backside NIR fault-detection photodiodes |
| `gf180mcu_ws_ip__qrcode_id` | `142.8 × 142.8` | `(26.0, 26.0)` | `N` | `wafer.space` Version-1 EC-H QR Die ID |
| `gf180mcu_ws_ip__shuttle_id` | `195.5 × 59.5` | `(26.0, 175.6)` | `E` | `wafer.space` Shuttle ID text |
| `gf180mcu_ws_ip__project_id` | `195.5 × 59.5` | `(175.6, 26.0)` | `N` | `wafer.space` Project ID text |
| `gf180mcu_ws_ip__marker` | `245.0 × 245.0` | `(3651.0, 4841.0)` | `N` | `wafer.space` Top-Right Alignment Marker |
| `gf180mcu_ws_ip__logo` | `143.25 × 143.25` | `(26.0, 4952.75)` | `N` | `wafer.space` Top-Left Shuttle Logo |

---

## 4. Padring Signal Pinout (`chip_top`)

### Core Clock, Reset & Host 5-Wire SPI Mode-0 Interface
| Pad Port | Signal Name | Direction / Pull | Description |
| :--- | :--- | :---: | :--- |
| `clk_PAD` | `clk` | IN | System clock (`12.5 MHz` signoff; `27 MHz` FPGA verified) |
| `rst_n_PAD` | `rst_n` | IN | Active-low synchronous hardware reset |
| `input_PAD[0]` | `spi_cs_n` | IN (internal PU) | SPI Mode-0 Chip Select (active-low) |
| `input_PAD[1]` | `spi_sck` | IN (internal PD) | SPI Mode-0 Serial Clock (`CPOL=0, CPHA=0`) |
| `input_PAD[2]` | `spi_mosi` | IN (internal PD) | SPI Mode-0 Master-Out Slave-In |
| `bidir_PAD[0]` | `spi_miso` | OUT (Hi-Z when CS#=1) | SPI Mode-0 Master-In Slave-Out (fast slew) |
| `bidir_PAD[1]` | `irq_resp_ready` | OUT | High when response frame is ready for SPI read |

### Security, Tamper, Analog & Bench Telemetry Pads
| Pad Port | Signal Name | Direction / Pull | Description |
| :--- | :--- | :---: | :--- |
| `input_PAD[3]` | `vbat_rst_n` | IN (fail-closed PD, 2-FF sync) | Supercap VBAT POR supervisor |
| `input_PAD[4]` | `tamper_in` | IN (internal PD) | External active-high tamper mesh input |
| `input_PAD[5]` | `fault_inject` | IN (internal PD) | Bench fault-injection test trigger |
| `input_PAD[6]` | `ee_test_en` | IN (internal PD) | Pre-lock EEPROM cell bench probe enable |
| `input_PAD[11:7]` | `ee_test_addr[4:0]` | IN (internal PD) | Pre-lock EEPROM cell address |
| `bidir_PAD[2..10]` | Status Flags | OUT | `paired_lock`, `mode_eeprom`, `mode_antifuse`, `puf_ok`, `provisioned`, `unlocked`, `locked`, `session_active`, `tamper_alarm` |
| `bidir_PAD[11..13]` | Bench Telemetry | OUT | `ee_test_sense`, `heartbeat (clk/2^23)`, `ro_mon_out (RO/1024)` |
| `analog_PAD[0]` | `VPROG_5V` | ANALOG (`asig_5p0`) | 5 V PLFUSE programming supply |
| `analog_PAD[1]` | `VBAT_SUPCAP / V_HV_PROG` | ANALOG (`asig_5p0`) | Supercap backup / high-voltage EEPROM/antifuse programming rail |
| `VDD / VSS` (`18` power pads) | Core + I/O Supply | POWER | `3.3 V` nominal (`3.0 V–5.5 V` PVT signed off) |
