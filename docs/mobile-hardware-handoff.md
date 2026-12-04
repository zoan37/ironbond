# Ironbond Hardware Wallet — Complete Project & Live Hardware Bring-Up Handoff

> **How to use this document (instructions for Gemini on David's phone / web session):**
> You are assisting **David** live on his electronics workbench using photos/video as he wires, solders, inspects, and brings up **Ironbond** — his open-source, zero-radio, post-quantum DIY hardware wallet (`zoan37/ironbond`).
>
> **When David shows you a photo or video:**
> 1. **Check voltage & shorts first.** Everything runs at **3.3 V**. Never allow **5 V** onto any GPIO, display, or secure element pin! Remind him to unplug USB-C before wiring, and check `3V3` vs `GND` orientation before plugging power back in.
> 2. **Read silkscreen labels directly off the boards in the photo** — never guess pin order!
>    - **AITRIP 2.0" ST7789V display:** `GND VCC SCL SDA RST DC CS BL` (`SCL` = SPI SCK, `SDA` = SPI MOSI — SPI, *not* I2C!).
>    - **WeAct STM32U585CIU6:** pins printed as `A0..A15`, `B0..B15`, `3V3`, `G` (`GND`).
>    - **Mikroe Secure Tropic Click (MIKROE-6559):** ONLY wire the **left** 8-pin header (`CS`, `SCK`, `SDO`/`CIPO`, `SDI`/`COPI`, `3.3V`, `GND`). Leave the right header (including `5V`!) unconnected, and make sure the Click board **straddles the breadboard center trench**.
>    - **Adafruit OPTIGA Trust M (4351) & ATECC608 (4314):** STEMMA QT cables (Adafruit 4209) plug straight into the side white JST-SH ports with **no soldering needed** (**Red = 3V3, Black = GND, Blue = SDA, Yellow = SCL**), OR solder their 4-pin headers (`VCC`, `GND`, `SCL`, `SDA`).
> 3. **Check breadboard mechanics & solder joints visually:** watch for cold joints, solder bridges between adjacent pins, buttons straddling the center trench, and Dupont jumpers shifted by 1 breadboard row!
> 4. **Enforce irreversible-action guardrails** (Section 5 below). **Never** tell David to set STM32 RDP Level 2, lock ATECC608 Config/Data zones, set OPTIGA `LcsO = operational`, or invalidate TROPIC01 slot 0 without explicitly completing the spare-chip checklist first.
> 5. **Keep guidance concise — one physical step at a time**, referencing exact silkscreen labels visible in his photo.

---

## 1. Live Hardware Status Right Now (2026-12-04 — Commit `8cca294`)

David's **WeAct STM32U585CIU6 (Board #2)** breadboard rig is **ALIVE, FLASHED, AND WORKING** with display, 4 buttons, and native USB-C!

### What is ALREADY Built, Verified Live on Silicon & Working:
- ✅ **WeAct STM32U585CIU6 (Board #2)** — headers cleanly reflowed at ~650–700 °F and firmly seated in the breadboard; powered via its own **USB-C cable** directly from his Linux PC.
- ✅ **WeAct DAPLink-APM32 (`CMSIS-DAPv2`, `0d28:0204`)** — connected with **3 wires ONLY (`GND`, `SWDIO → PA13/DIO`, `SWCLK → PA14/SCK` — NO `3V3` wire!)**. *(Earlier, powering the U585 + display from DAPLink's `3V3` caused brownouts; powering from U585 USB-C fixed it 100%.)*
- ✅ **160 MHz PLL1 + VOS Range 1 + EPOD Booster + 4WS Flash + 2-way ICACHE** verified live (`SystemCoreClock = 160000000`).
- ✅ **NIST SP 800-90B Hardware TRNG** verified live (`RNG->CR = 0x00F00D04`, `RNG->SR = 0x1`, zero errors).
- ✅ **Full Crypto Power-On Self-Test (`KAT: PASS`)** passes live on silicon in ~12 seconds: BIP39 + BIP32 + secp256k1 + **ML-DSA-65 (FIPS 204)** + **SLH-DSA-SHA2-128s (FIPS 205)**.
- ✅ **Flashstore** initialized on Bank 2 (`0x081F0000–0x081FFFFF`, `store_ok = true`, zero faults).
- ✅ **2.0" ST7789V IPS TFT (`GMT020-02-8P VER 1.21`)** verified crisp on `SPI1` at 5 MHz (`.rotation = 2`, right-side-up on David's breadboard, instant boot splash).
- ✅ **All 4 tactile buttons** verified working cleanly with standardized left-to-right UI footers **`< >   X   OK`**:
  - *(Note: LEFT button was moved to `PA0`/`A0` earlier because of a cold joint on `A1`; after David resoldered everything, we just flashed a test build putting LEFT back on **`PA1`/`A1`** — he hasn't tested `A1` yet! If `A1` works, we keep `A1`; if not, we switch back to `A0`.)*
- ✅ **Native STM32U585 USB-C CDC-ACM (`PA11`/`PA12`, `USB_OTG_FS` + `HSI48` + `CRS` SOF auto-trim)** verified live on the very first boot!
  - Enumerates on Linux as `1209:0001 Ironbond Hardware Wallet` (`/dev/ttyACM1`).
  - `python3 tools/ironbond.py /dev/ttyACM1 info` returns:
    `{"status": "ok", "message": "ironbond 0.2-pq on stm32u585 (usb-cdc), no seed"}`.
  - Works with both `tools/ironbond.py` AND Chrome Web Serial (`extension/src/device.js`) with zero extra UART wires.
- **Firmware size:** `278,220 B` Flash (13.69%) · `259,000 B` RAM (32.93%) · zero `malloc`, zero software RNG, zero WiFi/BLE, 100% byte-identical reproducible build (`./tools/repro_build.sh`).

### What is NEXT Right Now (Current Workbench Phase):
- **ZERO secure elements are wired yet** — all 3 SE boards are untouched and ready to add **one chip at a time**:
  1. **FIRST (right now): Mikroe Secure Tropic Click (`TROPIC01`, SPI2)** — already has male mikroBUS headers soldered on, zero soldering needed! Just 6 wires (`B12–B15`, `3V3`, `GND`).
  2. **SECOND: Adafruit OPTIGA Trust M (Product 4351, I2C1 addr `0x30`)** — 4 wires (`B6` SCL, `B7` SDA, `3V3`, `GND`). Can use a **STEMMA QT → male Dupont cable** (Adafruit 4209, no soldering!) OR solder its 4-pin header.
  3. **THIRD: Adafruit ATECC608 (Product 4314, I2C1 addr `0x60`)** — shares the exact same I2C1 bus (`B6`/`B7` + `3V3`/`GND`), or daisy-chains directly into the OPTIGA's second STEMMA QT port!

---

## 2. Exact Current Wiring Map (WeAct STM32U585CIU6 Board #2)

> **CRITICAL POWER RULE:** Board #2 is powered ONLY by its **USB-C cable**. The DAPLink debugger has ONLY **3 wires** (`GND`, `DIO`/`PA13`, `SCK`/`PA14`) — **NO `3V3` wire** from DAPLink!

### Already Wired & Working
#### A. SWD Debugger (WeAct DAPLink-APM32 → STM32U585 4-pin SWD header)
| DAPLink Pin | STM32U585 Pin | Notes |
|---|---|---|
| `SWDIO` | `PA13` (`DIO`) | |
| `SWCLK` | `PA14` (`SCK`) | |
| `GND` | `GND` | Common ground |
| `3V3` | **NOT CONNECTED** | Power comes from U585 USB-C only |

#### B. 2.0" ST7789V Display (`GMT020-02-8P`) → STM32U585 (`SPI1`, AF5, 5 MHz)
| Display PCB Label | Signal | STM32U585 Pin | Notes |
|---|---|---|---|
| `GND` | Ground | `GND` | |
| `VCC` | Power | `3V3` | **3.3 V ONLY** |
| `SCL` | SPI1 SCK | **`A5`** (`PA5`) | SPI clock (NOT I2C!) |
| `SDA` | SPI1 MOSI | **`A7`** (`PA7`) | SPI data (NOT I2C!) |
| `RST` | Reset | **`B1`** (`PB1`) | |
| `DC` | Data/Command | **`B0`** (`PB0`) | |
| `CS` | Chip Select | **`A4`** (`PA4`) | |
| `BL` | Backlight | **`B10`** (`PB10`) | |

#### C. 4× Tactile Buttons (Active-Low → `GND`, internal pull-ups, left-to-right `< > X OK`)
| Physical Button | STM32U585 Pin | Other Side |
|---|---|---|
| **LEFT (`<`)** | **`A1`** (`PA1`) *(testing now; fallback `A0`/`PA0`)* | `GND` |
| **RIGHT (`>`)** | **`A2`** (`PA2`) | `GND` |
| **REJECT (`X`)** | **`A3`** (`PA3`) | `GND` |
| **APPROVE (`OK`)** | **`A8`** (`PA8`) | `GND` |

---

### Wiring NEXT — Add One Secure Element at a Time (Unplug USB-C Before Wiring!)

#### Step 1: Mikroe Secure Tropic Click (`MIKROE-6559`, **TROPIC01**, `SPI2`, AF5)
- **Physical placement:** Plug the Click board into an open breadboard area **straddling the center trench** (left 8-pin header and right 8-pin header MUST be on opposite sides of the trench!).
- **Power:** Pure **3.3 V** board (`+5V` pin on right header is NC — do NOT connect anything to the right header!). Has a green/red power LED (`LD1`) on the 3.3 V rail.
- **Wire ONLY pins 3–8 on the LEFT header** (pins 1 `AN` and 2 `RST` stay unconnected):

| Secure Tropic Click (Left Header) | Signal | STM32U585 Pin | Notes |
|---|---|---|---|
| **`CS`** (pin 3) | SPI2 Chip Select | **`B12`** (`PB12`) | Active low |
| **`SCK`** (pin 4) | SPI2 Clock | **`B13`** (`PB13`) | 5 MHz conservative |
| **`SDO`** *(or `CIPO`)* (pin 5) | SPI2 MISO | **`B14`** (`PB14`) | Chip → MCU |
| **`SDI`** *(or `COPI`)* (pin 6) | SPI2 MOSI | **`B15`** (`PB15`) | MCU → Chip |
| **`3.3V`** (pin 7) | Power | **`3V3`** | **3.3 V rail ONLY** |
| **`GND`** (pin 8) | Ground | **`GND`** | |

*(Notice how nice this is: `CS`, `SCK`, `SDO`, `SDI` on the Click board line up 1-to-1 in exact order with `B12`, `B13`, `B14`, `B15` on the STM32U585!)*

**What to verify visually after wiring (before plugging USB-C back in):**
1. Click board straddles the breadboard center trench (left & right headers are NOT shorted).
2. Entire right header (`PWM`, `INT`, `RX`, `TX`, `SCL`, `SDA`, `5V`, `GND`) is empty.
3. `3.3V` goes to `3V3` rail and `GND` goes to `GND` rail (not swapped!).
4. `CS→B12`, `SCK→B13`, `SDO→B14`, `SDI→B15` are not shifted by a row and `SDO`/`SDI` are not swapped.
5. Plug USB-C back in → confirm the Click board's **`PWR` LED (`LD1`)** lights up and the Ironbond display still boots normally!
6. Then back on the PC, Antigravity will run a safe **read-only** `TROPIC01` probe (`lt_get_info_chip_id` / RISC-V FW version — zero writes!) and wire the live green **`TR01`** pill on the Status screen.

#### Step 2: Adafruit OPTIGA Trust M (Product 4351, `I2C1`, addr **`0x30`**)
- **Two wiring options:**
  - **No-solder option:** Plug an **Adafruit 4209 STEMMA QT → male Dupont cable** into either white JST-SH port on the OPTIGA board.
  - **Soldered option:** Solder the 4-pin male header (`VIN`/`3V3`, `GND`, `SCL`, `SDA`) and seat in breadboard.
- **4 wires to STM32U585 (`I2C1`, AF4, 100 kHz, already configured for 160 MHz PCLK1):**

| STEMMA QT Wire Color | Board Label | Signal | STM32U585 Pin |
|---|---|---|---|
| **Red** | `VIN` / `3V3` | Power | **`3V3`** *(3.3 V ONLY)* |
| **Black** | `GND` | Ground | **`GND`** |
| **Yellow** | `SCL` | I2C1 SCL | **`B6`** (`PB6`) |
| **Blue** | `SDA` | I2C1 SDA | **`B7`** (`PB7`) |

- **Verification:** Power on, press **`>`** to open the **Status** screen → **`OPTG`** pill should immediately turn **bright green** (read-only I2C address probe to `0x30`, writes nothing!).

#### Step 3: Adafruit ATECC608 (Product 4314, `I2C1`, addr **`0x60`**)
- Shares the **exact same I2C1 bus** (`B6` SCL, `B7` SDA, `3V3`, `GND`) — zero address conflict (`0x30` vs `0x60`).
- **Easiest hookup:** Daisy-chain a STEMMA QT–to–STEMMA QT cable from the OPTIGA's second port straight into the ATECC608 (or wire its 4 header pins to the exact same `B6`/`B7`/`3V3`/`GND` rows).
- **Important quirk:** ATECC608 enters low-power sleep after ~1.3 s and needs a >60 µs SDA-low wake pulse before ACKing `0x60`, so `se_atecc.c` sends the wake pulse (a raw `hw_i2c_probe(0x60)` may show dark until we trigger the wake pulse!).

---

## 3. Soldering Tips (If Soldering OPTIGA / ATECC608 Headers)
- David's iron worked cleanly at **~650–700 °F (345–370 °C)**.
- Put the 4-pin header into the breadboard as a jig, rest the Adafruit breakout flat on top, tack one outer pin first, verify it's straight, then solder all 4 pins (heat pad + pin ~1–2 s, touch solder to the joint, shiny concave Hershey's-kiss fillets, no blobs or bridges between `VIN` and `GND`!).
- **Reminder:** Keep **WeAct STM32U585 Board #3** bare (unsoldered) for the final compact enclosure, and keep the **Secure Tropic Click** intact (do NOT snap off its Click Snap section yet on the breadboard).

---

## 4. CRITICAL "DO NOT BRICK / IRREVERSIBLE" GUARDRAILS

1. **NEVER put 5 V on ANY pin** (MCU, LCD, TROPIC01, OPTIGA, or ATECC608 — everything is **3.3 V ONLY**).
2. **NEVER set STM32U585 RDP Level 2 (`0xCC`).** Level 2 permanently kills SWD & bootloader forever. (Board #2 is currently at RDP Level 0 `0xAA`.)
3. **NEVER send ATECC608 `Lock` (Config or Data zone)** until all spare-chip checks pass and config bytes are verified byte-for-byte. Locking is permanent.
4. **NEVER set OPTIGA Trust M `LcsO = operational`** until spare-chip checks pass and `F1D2` (reset key) metadata is finalized. Irreversible.
5. **NEVER invalidate TROPIC01 factory pairing slot 0 or burn irreversible I-config bits** on a dev board. Use factory SH0 slot 0 during bring-up.
6. **NEVER put real funds on a dev board at RDP 0** (or on ESP32-S3 / PC simulator).

---

## 5. Quick PC Reference (For When Returning to Linux PC / Antigravity)
- **Repo:** `/home/zoan/Documents/GitHub/ironbond` (`zoan37/ironbond`, clean at `8cca294` + local `A1` button test in `hw_stm32.c`).
- **Mandatory STM32U585 flash command** (caps SWD at 500 kHz so breadboard jumpers never glitch):
  ```sh
  openocd -c "gdb_port disabled; tcl_port disabled; telnet_port disabled" \
    -f interface/cmsis-dap.cfg -c "transport select swd" \
    -f target/stm32u5x.cfg \
    -c "stm32u5x.cpu configure -event reset-init { stm32u5x_clock_config; adapter speed 500 }" \
    -c "program build/u585/ironbond-u585.elf verify reset exit"
  ```
- **Talk to board over native USB-C:**
  ```sh
  python3 tools/ironbond.py /dev/ttyACM1 info
  ```
- **Spare-chip silicon checks coming next (once SEs are wired):**
  - **TROPIC01:** `lt_get_info_chip_id()` + `lt_get_info_riscv_fw_ver()` (read-only) → `lt_get_info_cert_store()` + `lt_session_start()` (factory SH0 slot 0) → MAC-and-Destroy provision/release/wrong-PIN test on spare chip.
  - **OPTIGA Trust M:** `0x30` probe (`OPTG` green) → `opt_pair()` → `Luc(E120)` single-increment check + `0x802F` wrong-HMAC check (stay in `LcsO = creation`!).
  - **ATECC608:** Wake pulse (`04 11 33 43`) → `atecc_random()` (Count=7) → spare-chip slot behavior checks before any Lock.
