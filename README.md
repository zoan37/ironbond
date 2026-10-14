# clearsign-wallet

A self-built hardware wallet that never blind-signs. It has dual secure elements
(TROPIC01 + ATECC608), uses an STM32U585 as the main MCU, connects over USB only
(no radios), and shows every transaction decoded on screen.

**Plan:** [`docs/plan.md`](docs/plan.md) has the requirements, architecture,
parts, phases and security rules.
**Status:** Phase 0. The ESP32-S3 stand-in runs the portable display, button and
review-screen code while the real parts ship.
The earlier PCB-first design (Rev A) is archived in [`archive/rev-a-pcb/`](archive/rev-a-pcb/).

> **The ESP32-S3 build is for development only.** The S3 has radios on-die and a
> history of secure-boot fault-injection bypasses. Use throwaway seeds only, and
> never put real funds on anything until the full device is done and reviewed.

## Layout

```
firmware/
  hw/              portable hardware interface (gpio, spi, i2c, display, transport, rng, time, zeroize)
  lcd/             ILI9341 / ST7789 SPI driver, written against hw/ only
  ui/              text, buttons, clear-signing review screen, dev app
  wallet/          wallet core (portable C; Phase 2: trezor-crypto, BIP39/32, chains)
  ports/esp32s3/   ESP-IDF project: hw/ implementation + menuconfig pin map
  ports/host/      simulator: same code in a window (SDL3) or headless screenshots
tools/
  gen_font.py      PSF console font -> C table (Terminus, OFL)
  ppm2png.py       simulator screenshots -> PNG
docs/plan.md       the plan
archive/rev-a-pcb/ old KiCad design + docs (tag archive/rev-a-pcb)
```

Only the `ports/` folders include platform headers. Porting to the STM32U585
means writing one more `ports/stm32u585/` that implements `hw/hw.h`.

## ESP32-S3 wiring (defaults)

All pins can be changed in `idf.py menuconfig` → *clearsign dev board*. The defaults
avoid the N16R8's PSRAM pins (35–37), the USB pins (19/20) and the strapping pins (0, 3, 45, 46).

| Part | Pin | ESP32-S3 GPIO |
|---|---|---|
| LCD (ILI9341 2.8" or ST7789) | SCK / MOSI (SDI) / CS / DC / RST | 12 / 11 / 10 / 9 / 14 |
| | LED / BL | 21 (or tie to 3V3) |
| | VCC / GND | 3V3 / GND |
| Buttons, each to GND | Left / Right / Reject / Approve | 4 / 5 / 6 / 7 |
| ATECC608 (Phase 1, STEMMA QT) | SDA / SCL | 1 / 2 |
| TROPIC01 Click (Phase 1, enable in menuconfig) | SCK / MOSI / MISO / CS | 40 / 41 / 42 / 39 |

For an ST7789 panel, pick it under *LCD controller* in menuconfig. The color-inversion
default changes with it; if red and blue come out swapped, toggle *BGR*. The backlight is
switched fully on, never PWM-dimmed.

## Build and flash (ESP32-S3)

```sh
. ~/esp/esp-idf-v6.0.2/export.sh
cd firmware/ports/esp32s3
idf.py menuconfig                 # optional: pins, panel type
idf.py build flash monitor        # use the board's native "USB" port
```

The console and JTAG share that USB port, so `idf.py openocd` and gdb work over the same cable.

## Simulator

Runs the same UI and wallet code on your PC, with no board needed.

```sh
cmake -S firmware/ports/host -B build/host && cmake --build build/host
build/host/sim-window             # live window (needs SDL3); add "320 240" for landscape
```

Keys: ←/A and →/D for left/right, X or Backspace to reject, Enter/Space/O to approve,
Esc/Q to quit. You can also click the buttons drawn under the screen.

Headless screenshots (for docs or checks):

```sh
mkdir -p shots && build/host/sim shots rro    # keys: l r x(reject) o(approve)
python3 tools/ppm2png.py shots/*.ppm
```

The simulator's "TRNG" is a plain PRNG. Never use it for a real seed.

## License

To be decided. trezor-crypto, the planned crypto library, is MIT. The Terminus font is under the OFL.
