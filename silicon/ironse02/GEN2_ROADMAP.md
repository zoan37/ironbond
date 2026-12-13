# IronSE-02 — Gen 1 (Open Shuttle) vs. Gen 2 (Commercial Foundry) Roadmap

This document records the exact, honest security boundary of **Gen 1 (`GF180MCU` open MPW shuttle)** and the concrete engineering roadmap for **Gen 2 (standalone commercial-foundry custody silicon)**.

---

## 1. Honest Gen 1 (`wafer.space` GF180MCU `1x0p5`) Scope

Gen 1 (`Rev 2.7`) is taped out on GlobalFoundries **`GF180MCU` (`gf180mcuD`)** via an open `$4,000` `wafer.space` half-slot (`3.932 × 2.531 mm`, `1,325,657` MOSFETs). Because open `GF180MCU` MPW shuttles do **not** include on-die non-volatile memory (eFlash/ReRAM/MTP) or factory-programmed per-die OTP eFuses, Gen 1 has **three explicit standalone boundaries**:

1. **No on-die Flash/EEPROM (external NVM backup blobs):** When power is completely removed, Gen 1 loses RAM and reloads its PIN+PUF+epoch-sealed backup blob from the host MCU. Used *standalone* by itself, an attacker who captures the STM32 flash could power-cycle the chip and replay an older blob to reset the 10-try PIN counter.
2. **Shared public SPI pairing key (`PAIR_KEY`):** Without per-die OTP eFuses, the SPI outer session key is public in our open RTL. An attacker who actively wiretaps the PCB SPI trace *while the owner types their PIN* can decrypt that session’s SPI frames (though `master_secret` never leaves the chip on any wire, and a stolen *locked* wallet gives zero shortcut).
3. **16-bit Silicon PUF characterization array (`65,536` IDs):** Gen 1 includes 16 matched pairs of 25-stage ring oscillators (`32` rings total) with raw 16-bit characterization readout in `CMD_INFO` (`PRODUCTION_MODE = 0`) so we can measure real `GF180MCU` bias and temperature drift (`-20°C..+85°C`, `3.0V..5.5V`) on actual fabricated silicon. By itself, 16 bits does not stop offline GPU brute-forcing of a short PIN against a stolen NVM blob.

### Why Gen 1 Is Already Genuinely Useful Inside Ironbond
Inside **Ironbond’s multi-SE split-key chain** (`K_wallet = KDF(STM32U585 SAES || OPTIGA Trust M || ATECC608B || IronSE-02)`):
- **`OPTIGA Trust M` + `ATECC608B` + `STM32U585`** enforce real **on-die Flash anti-rollback PIN counters** and **unique per-chip encrypted bus keys**, closing Gen 1’s exact open-shuttle gaps.
- **`IronSE-02` (Gen 1)** adds a **100% open-RTL, zero-CPU, zero-firmware, post-quantum symmetric** co-signer chip proved with SymbiYosys Z3 and exhaustive AMD R9700 GPU laser & micro-EM scans — protecting Ironbond against closed-source commercial SE firmware zero-days while generating real GF180MCU PUF/TRNG/canary silicon characterization data for Gen 2.

---

## 2. Gen 2 Commercial Standalone Roadmap (`IronSE-03`)

To make `IronSE` safe for **standalone single-chip custody of high-value funds** (zero external NVM blobs, zero public pairing keys):

| Upgrade | Target Implementation | What It Closes |
| :--- | :--- | :--- |
| **1. On-Die Non-Volatile Memory (eFlash / ReRAM / MTP)** | Commercial foundry process with embedded NVM (**X-FAB `XH018`/`XT018`**, **GlobalFoundries `GF55`/`GF22FDX`**, **TSMC `130nm`/`65nm` eFlash**, or **SkyWater `S130` ReRAM**) | Stores `master_secret` + persistent 10-try LIFO counter on-die — **eliminates external NVM blobs and cold-reboot replay completely!** |
| **2. Per-Die 256-Bit OTP eFuses / One-Time Pairing** | Foundry-fused 256-bit `otp_pair_key` + `otp_dev_root_key` (`PRODUCTION_MODE = 1`, ports already wired in `ironse02_vault_lockstep.v`!) or one-time first-boot host pairing | Turns even a live PCB SPI wiretap into unbreakable 256-bit ciphertext; `CMD_INFO` masks `info_tail[31:16] = 0`. |
| **3. Calibrated 256-Bit BCH-Corrected Silicon PUF** | Expand from 16 pairs → `384–512` hard-macroed side-by-side RO pairs (`< 2 µm` wirelength delta) + hardware BCH fuzzy extractor calibrated from Gen 1 silicon drift data | Full 256-bit unclonable silicon root entropy stable across `-40°C..+125°C` with zero stored NVM root key. |
| **4. Optional Active `Metal5` FIB Tamper Shield** | Route all logic on `Metal1–Metal4` and cover the entire die roof with a live PRNG serpentine mesh on `Metal5` feeding `tamper_analog[7:0]` (`$0` extra mask fee!) | Trips 1-cycle `S_TAMPER` zeroization on frontside FIB milling or microprobing. |
| **5. Area & Security-Aware Layout Optimizations** | Unify SPI + Vault 448-bit payload buffers (`-1,000` FFs), swap LIFO/SHA register arrays for compact latch/SRAM banks (`-35%` area), and drive placement with our `IronGPU-Place` dual-rail repulsion (`> 500 µm` rail spacing!) | Shrinks die area ~40% while making simultaneous dual-beam laser attacks physically impossible. |
| **6. Dedicated On-Die Analog Voltage/Temp/Light Sensors** | Bandgap PTAT thermal sensor + VDD glitch comparator + backside photodiode array wired straight into our existing `tamper_analog[7:0]` bus | Catches sub-cycle voltage crowbars and backside NIR laser decapping directly in analog hardware. |

---

## 3. Target Gen 1 Silicon Bring-Up & Characterization Checklist

When Gen 1 `wafer.space` CoB breakout boards arrive:
1. Power at `3.30V` with a dedicated **`10–12 MHz`** CMOS clock oscillator (note: on Ironbond v3 PCB, `PA8` is `BTN_APPROVE`; keep clock stabilized before releasing `rst_n_PAD` HIGH).
2. Measure `ro_mon_out` (`bidir_PAD[17]`, `/1024`) on frequency counter across `3.0V..5.5V` and `-20°C..+85°C` (`~136 kHz` nominal @ `3.3V/25°C`).
3. Verify `SPI2` Mode-0 (`625 kHz`–`1.25 MHz`) `CMD_INFO` (`magic="IRONSE02"`, `rev=0x27`), `CMD_RANDOM` NIST SP 800-90B IID/min-entropy capture (`1M+` bits), and raw 16-bit `puf_raw_bits` repeatability across 10+ dies × temperature sweeps.
4. Test `fault_inject` (`bidir_PAD[18]`) 1-cycle `S_TAMPER` zeroization (`0xDEAD_BEEF`) and cryogenic/brownout `canary_alarm` trip thresholds.
