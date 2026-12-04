# Ironbond Hardware Wallet — Complete Project & Hardware Bring-Up Handoff

> **How to use this document (instructions for Gemini on David's phone):**
> You are assisting **David** live on his electronics workbench via his phone camera as he inspects parts, solders headers, wires breadboards, probes signals, and brings up **Ironbond** — his custom open-source post-quantum DIY hardware wallet.
>
> **When David shows you a photo or video:**
> 1. **Check voltage & shorts first.** Everything runs at **3.3 V**. Never allow 5 V onto any GPIO, display, or secure element pin. Before powering a newly wired breadboard, remind him to check 3V3-to-GND continuity with a multimeter.
> 2. **Read silkscreen labels directly off the board in the photo** — do not assume generic pin orders (especially on the AITRIP 2.0" ST7789 display, where `SCL` = SPI SCK and `SDA` = SPI MOSI, *not* I2C!).
> 3. **Verify breadboard mechanics visually:** check that 6 mm tactile switches straddle the center trench, verify which row each jumper lands in, check STEMMA QT wire colors (**Red = 3V3, Black = GND, Blue = SDA, Yellow = SCL**), and check solder joints for cold joints or bridges.
> 4. **Enforce irreversible-action guardrails** (Section 5 below). **Never** tell David to set STM32 RDP Level 2, lock an ATECC608 zone, set OPTIGA `LcsO = operational`, invalidate TROPIC01 slot 0, or burn ESP32 eFuses without explicitly walking through the spare-chip checklist first.
> 5. **Keep guidance concise, one physical step at a time**, referencing exact pin labels printed on the boards in front of him.

---

## 1. Project Snapshot (`zoan37/ironbond`)

- **Repository:** `https://github.com/zoan37/ironbond` (local path on Linux PC: `/home/zoan/Documents/GitHub/ironbond`)
- **Commit / Status:** `0020a2f` — firmware, simulator, host CLI, Chrome extension, and all 4 rounds of adversarial security audits (Codex) are complete and passing (`15/15` CTest suites incl. Valgrind constant-time checks, byte-identical reproducible STM32U585 build).
- **LIVE SILICON STATUS (VERIFIED 2026-12-04):** WeAct STM32U585CIU6 board #1 + WeAct DAPLink-APM32 (`CMSIS-DAPv2`, `/dev/ttyACM0`) are **connected, flashed, and verified running at 160 MHz**!
  - ✅ SWD (`PA13`/`PA14`) working cleanly via OpenOCD (`STM32U585CIU6`, 2048 KiB dual-bank flash, `TZEN=0`, `RDP=0xAA`).
  - ✅ **160 MHz PLL1 + VOS Range 1 + EPOD Booster + 4WS Flash + 2-way ICACHE** verified live (`SystemCoreClock = 160000000`, `ICACHE->CR = 0x5`).
  - ✅ **NIST SP 800-90B Hardware TRNG** verified live (`RNG->CR = 0x00F00D04`, `RNG->SR = 0x1`, zero errors).
  - ✅ **Full Crypto Power-On Self-Test (`selftest_msg = "pass"`)** passed live on silicon: BIP39 + BIP32 + secp256k1 + **ML-DSA-65 (FIPS 204)** + **SLH-DSA-SHA2-128s (FIPS 205)**!
  - ✅ **Flashstore** initialized on Bank 2 (`0x081F0000–0x081FFFFF`, `store_ok = true`, zero faults).
  - ✅ **Next physical steps on workbench:** Stage 2 (optional 2-wire UART `DAPLink RX → PA9`, `TX → PA10`) → Stage 3 (**2.0" ST7789V display** on SPI1) → Stage 4 (**4 tactile buttons**) → Stage 6/7 (**SE chips one by one**).
- **Goal:** Self-built, open-source, **zero-radio**, **never-blind-signing**, **post-quantum** hardware wallet replacing commercial closed hardware wallets.
- **STM32U585 firmware footprint:** **275 KB Flash** (13.6% of 1,984 KB) · **257 KB RAM** (32.7% of 768 KB) · zero `malloc`, zero software RNG, zero WiFi/BLE.

### Architecture at a Glance

```text
Chrome Extension / CLI (ironbond.py)
   │  (Bring-up: USART1 via DAPLink VCOM; Final: Native USB-C WebHID)
   ▼
STM32U585CIU6 (Main MCU — 2 MB Flash, 768 KB RAM, SAES DHUK, NIST TRNG, NO radios)
   ├── SPI1 ──▶ 2.0" 240×320 IPS ST7789V Display (clear-signing UI)
   ├── GPIO ──▶ 4× Tactile Buttons (LEFT, RIGHT, REJECT, APPROVE)
   ├── SPI2 ──▶ SE #1: TROPIC01 (Tropic Square, open/auditable, MAC-and-Destroy)
   └── I2C1 ──▶ Shared I2C Bus (100 kHz):
                  ├── SE #2: OPTIGA Trust M (Infineon, addr 0x30, shielded AES-CCM I2C)
                  └── SE #3: ATECC608B (Microchip, addr 0x60, encrypted slot + counter match)
```

### Security & Feature Highlights (Already Built in Firmware)
- **Triple-vendor Secure Element PIN keystore (`IBKS` v3):** Seed encrypted with ChaCha20-Poly1305 under `HKDF(s1 || s2 || s3 || SAES_DHUK(PBKDF2(PIN)))`. Chained PIN proofs mean only SE #1 (`TROPIC01`) sees wrong-PIN guesses (hardware MAC-and-Destroy slots); SE #2 (`OPTIGA`) and SE #3 (`ATECC608`) hold reset keys derived from recovery words so a forgotten PIN wipes the device cleanly without bricking the chips. SE pairing secrets (`optiga_pbs`, `atecc_pair`) are stored AEAD-encrypted under STM32U585 SAES DHUK (`IBSE` records).
- **Post-Quantum Native (`docs/post-quantum.md`):**
  - **ML-DSA-65 (NIST FIPS 204)** via pinned `mldsa-native` v2.0.0 + **SLH-DSA-SHA2-128s (NIST FIPS 205)** pure SHA-256 backup.
  - Deterministic keys from the same 24-word BIP39 seed (`m/44'/9991'/<1|2>'/<acct>'/<idx>'`, `ibpq1...` Bech32m).
  - **Hybrid 2-of-3 firmware verifier (`IBFW` v2):** requires *both* BIP340 Schnorr and ML-DSA-65 from 2 of 3 signers.
- **Classical Multi-Chain Clear Signing (Never Blind-Signs):**
  - **Bitcoin & Dogecoin:** SegWit (BIP84) & Taproot (BIP86) PSBTs, change verification, anti-exfil signing.
  - **Ethereum / EVM** (Ethereum, Arbitrum, Base, Optimism, HyperEVM, Sepolia): EIP-1559 transfers, known ERC-20 transfers/approvals, EIP-2612 & Permit2 permits, SIWE / `personal_sign`, **generic ERC-721 NFT transfers** (`safeTransferFrom` / `transferFrom` for *any* collection), and **OpenSea Seaport 1.6** clear-signing (any ERC-721/1155, anti-giveaway & anti-ERC20-disguise checks, Dutch auction schedule display).
  - **Hyperliquid:** `Withdraw`, `UsdSend`, `SpotSend`, `ApproveAgent` (replay-blocked), `CDeposit`, `CWithdraw`, `TokenDelegate`, `UsdClassTransfer`, `ApproveBuilderFee`.
  - **Solana:** Ed25519 / SLIP-10 system & SPL token transfers.
  - **Monero:** Subaddresses, view key export, key image sync, CLSAG spends.
- **Verifiable Seed Generation:** 99+ dice rolls mixed with chip TRNGs, independently verifiable offline via `tools/verify_seed.py`.

---

## 2. Complete Hardware Inventory & Visual Identification Guide

Use this section when identifying boards, cables, and tools shown on camera:

### Final Target Hardware (STM32U585 Rig)

| Part | Qty | Visual ID / Markings | Bus / Power | Important Hardware Notes |
|---|---|---|---|---|
| **WeAct STM32U585CIU6 Core Board** | 3 | BlackPill V3.1 shape (**52.8 × 20.8 mm**), black PCB, USB-C on one end, 2×20 header rows (15.22 mm apart), 4-pin SWD header at opposite end (`GND`, `SCK`, `DIO`, `3V3`). | 3.3 V (via USB-C or SWD 3V3) | Headers ship unsoldered. **Solder headers on boards #1–2 for breadboard dev; keep board #3 bare** (wire directly to pads later for the compact case). |
| **WeAct Mini Debugger (DAPLink-APM32)** | 1 | Small USB debug dongle (CMSIS-DAP). Exposes `SWDIO`, `SWCLK`, `GND`, `3V3` plus UART `TX`/`RX`. | 3.3 V | Use with **pyOCD** or **OpenOCD** (not STM32CubeIDE). Its virtual COM port (`/dev/ttyACM0`) is our bring-up host transport before STM32 USB WebHID is written. |
| **Mikroe Secure Tropic Click (MIKROE-6559)** | 2 | Red/black mikroBUS board (**25.4 × 42.9 mm**) carrying the **TROPIC01** chip. Has a perforated snap-off top section ("Click Snap", 17×13.7 mm, 1.5 mm pitch). | **SPI2**, **3.3 V** | Check board's voltage jumper = **3.3 V**. Keep intact on breadboard (use spare #1 for bring-up); only snap off Click Snap later for the final case build. |
| **Adafruit OPTIGA Trust M (Product 4351)** | 1–2 | Black Adafruit STEMMA QT breakout with Infineon OPTIGA Trust M (`SLS32AIA010`). Two JST-SH STEMMA QT ports + breadboard header. | **I2C1**, addr **`0x30`**, **3.3 V** | Has onboard I2C pull-up resistors. VDD/RST GPIOs are *not* wired (always powered; library does warm reset). |
| **Adafruit ATECC608 (Product 4314)** | 2 | Black Adafruit STEMMA QT breakout (**25.4 × 17.8 mm**). 4-pin header (`VCC`, `GND`, `SCL`, `SDA`) + two STEMMA QT ports. | **I2C1**, addr **`0x60`**, **3.3 V** | Shares I2C1 bus with OPTIGA (`0x30` + `0x60` — zero address conflict). Daisy-chain via STEMMA QT cable or connect both to the same breadboard I2C rows. |
| **AITRIP 2.0" ST7789V IPS TFT** | 2 | Marked **`GMT020-02-8P VER 1.21`** (~36.3 × 61.7 mm), 8-pin header along one short edge. | **SPI1** (write-only), **3.3 V** | **WIRING TRAP!** Pin order printed on PCB is **`GND VCC SCL SDA RST DC CS BL`**. **`SCL` = SPI SCK**, **`SDA` = SPI MOSI** (it is SPI, *not* I2C!). |
| **Adafruit 367 Tactile Buttons** | 20-pack (need 4) | Standard **6 × 6 mm** 4-leg pushbuttons (5 mm tall). | GPIO → GND | Opposite pairs of legs are internally connected; **straddle the breadboard center channel** and wire one side to GPIO, the other to GND (MCU internal pull-ups enabled). |
| **Adafruit 4209 STEMMA QT → Male Header Cables** | 2 | 4-pin JST-SH to Dupont male pins. | I2C + 3.3 V | Standard STEMMA QT color code: **Red = 3V3, Black = GND, Blue = SDA, Yellow = SCL**. |

### Dev Stand-In & Workbench Tools (Already Owned)
- **ESP32-S3 (N16R8) Dev Board** + **2.8" ILI9341 240×320 SPI TFT**: **DEV-ONLY** stand-in (has WiFi/BLE radios on-die — throwaway seeds only!).
- **HiLetgo 8-ch 24 MHz USB Logic Analyzer**: Use with **PulseView (sigrok)** to debug SPI1/SPI2/I2C1 if a display or SE doesn't respond.
- **Breadboard kit** (`4× 830-pt` + `4× 400-pt` + Dupont M-M/M-F/F-F jumpers), **multimeter**, **soldering iron**, **Keystone steel seed plate** (for final seed backup).
- **Unused backup display:** 0.96" SSD1306 I2C OLED (5 pcs) — not used unless switching away from 2.0" ST7789V.

---

## 3. Exact Wiring & Pinout Tables

> **Safety rule:** Wire with USB and debugger **unplugged**. Before plugging in power, buzz `3V3` and `GND` with a multimeter in continuity mode to verify there is no short.

### A. Final Target: WeAct STM32U585CIU6 (`firmware/ports/stm32u585/hw_stm32.c`)

*(Check every pin against the WeAct silkscreen before applying power!)*

#### 1. SWD Debugger & Bring-Up UART (WeAct DAPLink-APM32 → U585)
| DAPLink Pin | STM32U585 Pin | Notes |
|---|---|---|
| `SWDIO` | `PA13` (4-pin SWD `DIO`) | Debug/flash data |
| `SWCLK` | `PA14` (4-pin SWD `SCK`) | Debug/flash clock |
| `GND` | `GND` | Common ground (required!) |
| `3V3` | `3V3` | Power board during SWD bring-up *(do NOT connect both DAPLink 3V3 and USB power simultaneously if uncertain — power from one source at a time)* |
| `RX` (DAPLink RX) | **`PA9`** (USART1 TX, AF7) | Crossed: MCU TX → Debugger RX (115200 8N1) |
| `TX` (DAPLink TX) | **`PA10`** (USART1 RX, AF7) | Crossed: Debugger TX → MCU RX |

#### 2. 2.0" ST7789V IPS Display (`GMT020-02-8P`) → STM32U585 (SPI1, AF5)
| Label on Display PCB | Signal | STM32U585 Pin | Notes |
|---|---|---|---|
| `GND` | Ground | `GND` | |
| `VCC` | Power | `3V3` | **3.3 V only** |
| `SCL` | SPI1 SCK | **`PA5`** | AF5 (max 20 MHz) |
| `SDA` | SPI1 MOSI | **`PA7`** | AF5 (write-only; PA6 MISO unused by LCD) |
| `RST` | Reset | **`PB1`** | GPIO output |
| `DC` | Data/Command | **`PB0`** | GPIO output |
| `CS` | Chip Select | **`PA4`** | GPIO output (active low) |
| `BL` | Backlight | **`PB10`** | GPIO output (switched fully ON, no PWM) |

#### 3. Four Tactile Buttons → STM32U585 (Active-Low with Internal Pull-Up)
| Button Function | STM32U585 Pin | Other Leg |
|---|---|---|
| **LEFT** (`<`) | **`PA1`** | `GND` |
| **RIGHT** (`>`) | **`PA2`** | `GND` |
| **REJECT** (`X`) | **`PA3`** | `GND` |
| **APPROVE** (`OK`) | **`PA8`** | `GND` |

#### 4. I2C Secure Elements: OPTIGA Trust M (`0x30`) + ATECC608 (`0x60`) → STM32U585 (I2C1, AF4, 100 kHz)
| STEMMA QT Wire | Signal | STM32U585 Pin | Notes |
|---|---|---|---|
| **Yellow** | `SCL` | **`PB6`** | I2C1_SCL, AF4, open-drain + weak internal pull-up (breakouts also have pull-ups) |
| **Blue** | `SDA` | **`PB7`** | I2C1_SDA, AF4, open-drain + weak internal pull-up |
| **Red** | `3V3` | `3V3` | **3.3 V only** |
| **Black** | `GND` | `GND` | |

#### 5. SPI Secure Element: Mikroe Secure Tropic Click (TROPIC01) → STM32U585 (SPI2, AF5)
| mikroBUS Label | Signal | STM32U585 Pin | Notes |
|---|---|---|---|
| `SCK` | SPI2 SCK | **`PB13`** | AF5 (conservative 5 MHz max) |
| `SDO` (MISO) | SPI2 MISO | **`PB14`** | AF5 (chip → MCU) |
| `SDI` (MOSI) | SPI2 MOSI | **`PB15`** | AF5 (MCU → chip) |
| `CS` | Chip Select | **`PB12`** | GPIO output (active low) |
| `3V3` | Power | `3V3` | Verify board power jumper is on 3.3 V |
| `GND` | Ground | `GND` | |

#### 6. Native USB-C (Reserved for Final WebHID)
- `PA11` (USB D−), `PA12` (USB D+) — already wired to the WeAct board's USB-C port (kept clear of all other signals!).

---

### B. Dev Stand-In Only: ESP32-S3 N16R8 (Throwaway Seeds Only!)
Defaults in `idf.py menuconfig` → *ironbond dev board* (avoids PSRAM 35–37, USB 19/20, strapping 0/3/45/46):

| Signal | ESP32-S3 GPIO | | Signal | ESP32-S3 GPIO |
|---|---|---|---|---|
| LCD `SCL` (SCK) | `12` | | Button `LEFT` | `4` |
| LCD `SDA` (MOSI) | `11` | | Button `RIGHT` | `5` |
| LCD `CS` | `10` | | Button `REJECT` | `6` |
| LCD `DC` | `9` | | Button `APPROVE` | `7` |
| LCD `RST` | `14` | | I2C `SDA` (OPTIGA + ATECC) | `1` |
| LCD `BL` | `21` (or `3V3`) | | I2C `SCL` | `2` |
| TROPIC01 `SCK / MOSI / MISO / CS` | `40 / 41 / 42 / 39` | | Native USB (console + JTAG + proto) | `19 / 20` (USB port) |

---

## 4. Step-by-Step STM32U585 Hardware Bring-Up Playbook

Bring up **one subsystem at a time** on a breadboard using spare board #1 and spare SE breakouts!

### Stage 0 — Inspect & Solder Headers
1. Visually inspect all boards with phone camera before soldering.
2. Keep **WeAct U585 board #3** bare (no headers) for the final compact enclosure.
3. Solder the 2×20 male headers + 4-pin SWD header onto **WeAct U585 board #1** (use the breadboard as a jig to hold pins straight while tacking corners first, then solder all pins).
4. Inspect solder joints under camera for bridges (especially adjacent `3V3`/`GND` pins) and verify `3V3`-to-`GND` is **not** shorted with a multimeter.

### Stage 1 — Build Firmware & Connect SWD
On Linux PC (`/home/zoan/Documents/GitHub/ironbond`):
```sh
cmake -S firmware/ports/stm32u585 -B build/u585 \
    -DCMAKE_TOOLCHAIN_FILE=$PWD/firmware/ports/stm32u585/toolchain-arm.cmake
cmake --build build/u585 -j
./tools/check_firmware.sh build/u585/ironbond-u585.elf
```
Connect **WeAct DAPLink-APM32** (`SWDIO`→`PA13`, `SWCLK`→`PA14`, `GND`→`GND`, `3V3`→`3V3`) and flash:
```sh
pyocd flash -t stm32u585ciux build/u585/ironbond-u585.bin
```
*(If `pyocd` needs the U585 pack: `pyocd pack install stm32u585ciux`. Alternatively use OpenOCD.)*

### Stage 2 — UART Host Protocol Check
Wire DAPLink UART (`DAPLink RX → PA9`, `DAPLink TX → PA10`) and run:
```sh
python3 tools/ironbond.py /dev/ttyACM0 info
```
**Expected result:** JSON `"status": "ok"`, `"message": "ironbond 0.2-pq on stm32u585 (bring-up), ..."`.
*(If silent: check TX/RX aren't swapped, confirm `/dev/ttyACM0` baud/device name, and verify `SystemCoreClock` matches 4 MHz MSI reset clock in `usart_init()`.)*

### Stage 3 — Display (ST7789V on SPI1)
Wire the 8 display pins (`GND VCC SCL SDA RST DC CS BL` → `GND 3V3 PA5 PA7 PB1 PB0 PA4 PB10`). Power on.
**Expected result:** Ironbond Obsidian/Forged-Gold UI boots showing the crest, `KAT: PASS (PQ+ECC)`, and `RNG` status.
- *Troubleshooting:* Backlight dark → check `PB10` / `BL`. Inverted colors or R/B swapped → check `invert` / BGR flag in `lcd_config_t` (`hw_stm32.c:677`). White/garbled screen → verify `SCL` went to `PA5` and `SDA` went to `PA7` (not swapped!), probe SPI1 with logic analyzer.

### Stage 4 — Buttons (`PA1`, `PA2`, `PA3`, `PA8`)
Wire the 4 tactile switches straddling the breadboard center trench (one side to GPIO, other side to `GND`).
**Expected result:** `LEFT`/`RIGHT` cycle pages (Home → Status → PQ Address → Receive → Settings), `OK`/`X` interact cleanly.

### Stage 5 — Hardware RNG Health Check
Navigate to the **Status** page on the display.
**Expected result:** TRNG health check passes (`RNG: HW`). Note: `rng_init()` runs ST's NIST SP 800-90B `CONDRST` sequence and intentionally halts if `HSI48` or health tests fail (so reaching the UI already proves `rng_init()` passed!).

### Stage 6 — I2C1 Secure Elements: OPTIGA Trust M (`0x30`) & ATECC608 (`0x60`)
Attach **one chip at a time** on `PB6` (SCL) / `PB7` (SDA) + `3V3`/`GND`:
1. Attach **OPTIGA Trust M (Adafruit 4351)** first → check Home/Status page (`OPTG` badge should turn green / `"found"`).
2. Attach **ATECC608 (Adafruit 4314)** on the same I2C bus → check `608B` badge turns green / `"found"`.
- *Troubleshooting:* If neither ACKs, check `SDA`/`SCL` aren't swapped (Blue=`PB7`, Yellow=`PB6`), verify 100 kHz timing (`I2C1->TIMINGR` at 4 MHz PCLK1 in `hw_stm32.c:343`) using PulseView on the logic analyzer.

### Stage 7 — SPI2 Secure Element: TROPIC01 (`Secure Tropic Click`)
Wire `PB13` (SCK), `PB14` (MISO/SDO), `PB15` (MOSI/SDI), `PB12` (CS), `3V3`, `GND`. Confirm Click board power jumper is at **3.3 V**.
Test opening a libtropic secure session using the **factory slot 0** key (never burn I-config or invalidate slot 0 on dev board!).

### Stage 8 — Flash Storage (`flashstore.c`) & SAES Device Binding (DHUK)
- **Important expected behavior on a fresh chip at RDP Level 0:**
  `hw_stm32.c:stm32_rdp_protected()` intentionally **refuses** `hw_device_bind()` when `RDP == 0xAA` (Level 0), because STM32U585 uses a shared development DHUK at RDP 0 and switching to RDP 1 later changes DHUK (invalidating stored SE proofs & `IBSE` pairing records).
- During early bring-up on spare board #1: test flashstore read/write/compaction first; only test SAES DHUK + full PIN keystore once ready to either test with a temporary dev override on spare board #1 OR transition to **RDP Level 1** (reversible via mass erase — **NEVER RDP Level 2**).

### Stage 9 — Remaining Firmware Work Before Production Use
Still TODO in `firmware/ports/stm32u585/` (will be done back on PC after breadboard bring-up works):
1. **Native USB-C WebHID transport** (`PA11`/`PA12`) replacing bring-up USART1.
2. **Hybrid PQ Bootloader (`fwimage.c`)** flashed at `0x08000000` + MPU `XN` on RAM + TrustZone partitioning.
3. **Separate ATECC608 config-lock bring-up script** (`docs/atecc608-config.md`) after spare-chip verification.

---

## 5. CRITICAL "DO NOT BRICK / IRREVERSIBLE" GUARDRAILS

Read before running ANY provisioning, locking, or option-byte command:

1. **NEVER set STM32U585 RDP Level 2 (`0xCC`).** Level 2 permanently disables SWD and bootloader access forever. Level 1 (`!= 0xAA`, `!= 0xCC`, and `!= 0x55` if `TZEN=1`) is reversible via full flash mass erase.
2. **NEVER send ATECC608 `Lock` (Config or Data zone)** until all 6 spare-chip checks in Section 6 are confirmed and the exact config bytes are written, read back, and verified byte-for-byte. Locking an ATECC608 is **permanent**. (Our firmware driver `atecc.c` deliberately omits the Lock command.)
3. **NEVER set OPTIGA Trust M `LcsO = operational`** until all spare-chip checks in Section 6 pass and `F1D2` (reset key) is written with its final metadata. `LcsO = operational` is **irreversible**.
4. **NEVER invalidate TROPIC01 factory pairing slot 0 or write irreversible I-config bits** on a dev board. Only write a custom DHUK-wrapped pairing key to slot 1 and invalidate slot 0 during final production assembly.
5. **NEVER put 5 V on any MCU, LCD, or SE pin.** Check the Secure Tropic Click power jumper is set to **3.3 V**.
6. **NEVER put real funds on ESP32-S3 or the PC simulator.** Real funds only go on the final STM32U585 hardware with real triple SEs, dice-mixed seed, and verified RDP 1.

---

## 6. Spare-Chip Hardware `VERIFY` Checklist (Real Silicon Checks)

Every driver passed extensive host/model tests, and **none has met physical silicon yet**. Confirm these on **spare** boards first:

### STM32U585 (`firmware/ports/stm32u585/hw_stm32.c`)
- [ ] Pin alternate functions (`SPI1` AF5 on PA5/PA7, `SPI2` AF5 on PB13/14/15, `I2C1` AF4 on PB6/PB7, `USART1` AF7 on PA9/PA10) match the WeAct STM32U585CIU6 board pinout.
- [ ] `SPI1`/`SPI2` transfer sequence (`TSIZE`, `CSTART`, `EOT`) works cleanly at 4 MHz reset clock.
- [ ] `I2C1->TIMINGR` (`0x00420F13` at 4 MHz PCLK1) produces clean 100 kHz waveforms (needed for ATECC608 >60 µs wake pulse).
- [ ] Flashstore erase/program on `0x081F0000–0x081FFFFF` (last 64 KB, Bank 2 pages 120–127) works and torn quad-word read triggers recoverable `NMI_Handler` (not HardFault).
- [ ] `SAES` with `SHSI` oscillator + `KEYSEL=1` (DHUK) + `KEYVALID` succeeds at RDP 1.

### OPTIGA Trust M (`firmware/se/se_optiga.c`)
- [ ] `E140` default Change AC allows the first unprotected pairing write (`opt_pair()`).
- [ ] `Luc(E120) AND Conf(E140)` on `F1D0` automatically advances counter `E120` by **exactly 1** per `hmac_verify` (confirming we do not double-charge or under-charge).
- [ ] Metadata is rewritable while `LcsO = creation`; `AND`/`OR` precedence in `md_counter` (`Auto(F1D0) AND Conf OR Auto(F1D2) AND Conf`) allows either PIN or reset key to refill `E120`.
- [ ] Wrong HMAC returns `0x802F` (`OPT_ERR_AUTH_FAIL`).

### ATECC608 (`firmware/se/atecc.c`, `se_atecc.c`) — Verify on Spare Chip Before Locking!
- [ ] Wake pulse (I2C write to `0x00` at 100 kHz, SDA low >60 µs) returns wake frame `04 11 33 43`.
- [ ] `atecc_random()` (Count = 7, 0 data bytes) returns 32 random bytes.
- [ ] `ReqAuth` (`AuthKey = 3`) on slot 4 gates encrypted reads (with slot 1) while still allowing encrypted writes (for `atc_wipe()`).
- [ ] Slot 5 (`WriteKey = 5`, self-authorized) accepts encrypted write with its current value (used for both `atc_check_reset()` and reset-key binding).
- [ ] `CheckMac` on `LimitedUse` slot 3 does *not* double-increment counter 0 alongside `atecc_counter(1, 0)` (if it auto-increments on real silicon, remove the explicit increment in `se_atecc.c:authorize()`).
- [ ] Slot 3 authorization survives the subsequent `Nonce + GenDig` needed to encrypted-read slot 4.

### TROPIC01 (`firmware/se/se_tropic01.c`, `tr01_port.c`)
- [ ] `lt_get_info_cert_store()` + `lt_session_start()` succeeds over SPI2 with factory SH0 key.
- [ ] MAC-and-Destroy (`lt_mac_and_destroy`) provision + unlock + wrong-PIN + refill cycle passes on real chip (already 17/17 against Tropic Square's official `ts-tvl` chip model!).

---

## 7. Quick Reference: Repo Layout & PC Commands

### Key Files
- `firmware/ports/stm32u585/hw_stm32.c` — STM32U585 register-level HAL (GPIO, SysTick, NIST RNG, USART1 RX ring, SPI1/SPI2, I2C1, Flashstore, SAES DHUK, `FLASH_IRQHandler`, `NMI_Handler`).
- `firmware/se/` — Triple-SE drivers (`se_tropic01.c`, `se_optiga.c`, `optiga_pal.c`, `atecc.c`, `se_atecc.c`, `se_secret_store.c`, `hw_se.c`).
- `firmware/wallet/` — Portable wallet core (`bip39.c`, `bip32.c`, `keystore.c`, `evm.c`, `hyperliquid.c`, `seaport.c`, `permit.c`, `btc.c`, `sol.c`, `monero_*.c`, `pq.c`, `slh_dsa.c`).
- `firmware/ui/` — Display graphics (`gfx.c`), clear-signing review UI (`review.c`, `app.c`), PIN flow (`security.c`), host protocol (`proto.c`, `host.c`).
- `docs/wiring.md`, `docs/parts-dimensions.md`, `docs/secure-elements.md`, `docs/key-storage.md`, `docs/post-quantum.md`, `docs/review-2026-12-codex.md`.

### Essential Linux PC Commands (in `/home/zoan/Documents/GitHub/ironbond`)
```sh
# 1. Run all 15 host test suites (incl. Valgrind constant-time + vendored SHA-256 check)
cmake --build build/tests -j && ctest --test-dir build/tests --output-on-failure

# 2. Build & verify STM32U585 firmware (and byte-identical reproducibility)
cmake --build build/u585 -j && ./tools/check_firmware.sh build/u585/ironbond-u585.elf
./tools/repro_build.sh

# 3. Flash STM32U585 via WeAct DAPLink-APM32
pyocd flash -t stm32u585ciux build/u585/ironbond-u585.bin

# 4. Talk to device over DAPLink UART (or simulator via tcp:127.0.0.1:7777)
python3 tools/ironbond.py /dev/ttyACM0 info
python3 tools/ironbond.py /dev/ttyACM0 address --show
python3 tools/ironbond.py /dev/ttyACM0 pq-address --alg mldsa65 --show

# 5. Run live desktop SDL3 simulator
IRONBOND_SIM_PORT=7777 ./build/host/sim-window
```

### Physical Case Dimensions Summary (For Later — Measure Real Parts with Calipers First!)
- **WeAct STM32U585:** 52.81 × 20.78 × 5.3 mm (no headers)
- **AITRIP 2.0" ST7789V:** ~36.3 × 61.7 mm (no CAD drawing — measure with calipers!)
- **TROPIC01 Click Snap (broken off):** ~17.0 × 13.7 mm (1.5 mm pitch; full Click is 25.4 × 42.9 × 12.2 mm)
- **Adafruit ATECC608 (4314):** 25.40 × 17.78 × 4.7 mm
- **Estimated compact portrait case:** ~54 × 100 × 18 mm (U585 under display, USB-C centered at bottom edge, 7×9 cm perfboard cut down or custom carrier PCB).
