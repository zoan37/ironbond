# clearsign-wallet

A self-built hardware wallet that never blind-signs. It has dual secure elements
(TROPIC01 + ATECC608), uses an STM32U585 as the main MCU, connects over USB only
(no radios), and shows every transaction decoded on screen.

**Plan:** [`docs/plan.md`](docs/plan.md) has the requirements, architecture,
parts, phases and security rules.
**Status:** Phase 0–2. The ESP32-S3 stand-in and the simulator run the display, buttons and
review screens. The wallet core already turns a BIP39 seed into ETH/Hyperliquid addresses
(checked against the official test vectors). It has no signing yet and holds no real seeds.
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
  wallet/          wallet core: BIP39, BIP32, ETH addresses, seed entropy + RNG health checks
  third_party/     pinned, hash-checked outside code (libsecp256k1, trezor-crypto hashes, BIP data)
  tests/           host tests: official vectors, known addresses, entropy safeguards
  ports/esp32s3/   ESP-IDF project: hw/ implementation + menuconfig pin map
  ports/host/      simulator: same code in a window (SDL3) or headless screenshots
tools/
  vendor.py        fetch/verify third_party/ against pinned commits + MANIFEST.sha256
  check_firmware.sh  device ELF: hardware RNG linked, no simulator code, no eFuse burning
  qemu_test.sh     boot the real firmware in QEMU and check self-test, pages, crashes, memory
  gen_wordlist.py, gen_vectors.py   BIP39 wordlist / test-vector generators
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
| | (AITRIP 2.0" labels: SCL = SCK, SDA = MOSI; its pin order is GND VCC SCL SDA RST DC CS BL) | |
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

## Tests

```sh
cmake -S firmware/tests -B build/tests && cmake --build build/tests && ctest --test-dir build/tests
tools/check_firmware.sh firmware/ports/esp32s3/build/clearsign-dev.elf   # after an ESP build
tools/qemu_test.sh       # boots the real ESP32-S3 firmware in QEMU (no board needed)
```

`qemu_test.sh` builds a QEMU variant of the firmware and boots it in Espressif's QEMU.
That variant swaps the LCD for a RAM framebuffer, moves the console to UART0, and presses
the buttons from a script. The test then checks the power-on self-test, every page and
button path, that nothing crashes or trips the watchdog, and how much heap and stack are
left. One-time setup: `python $IDF_PATH/tools/idf_tools.py install qemu-xtensa`.

The device runs the same self-test at every boot (seed → known address) and shows the
result on the status page.

**Can this brick the S3?** Not by flashing: the first-stage bootloader is in ROM, and
BOOT+RESET always gets you back to download mode. The only real risks are burning eFuses
and wiring mistakes, like 5 V on a GPIO pin. `check_firmware.sh` fails if any eFuse-writing
code, secure boot, flash encryption or download-mode lockout ends up in the build.

The tests cover the official BIP39 vectors (24) and BIP32 vectors (17), known MetaMask
addresses for the public test mnemonics, EIP-55 checksums, malformed mnemonics and paths,
and the seed-entropy rules. They also check that the vendored files are unchanged.

## Randomness rules

These rules come out of the 2026 commercial hardware wallet incident, where a build quietly used a weak
PRNG for seeds.

- A seed always mixes at least 99 dice rolls with every chip RNG. The dice alone carry ~256 bits.
- Each chip RNG sample has to pass health tests (repetition count, adaptive proportion), or
  seed creation stops with an error. There is no fallback.
- `hw_rng_is_hardware()` is false in the simulator, and the UI marks the RNG as SIMULATED.
- `tools/check_firmware.sh` checks that the device ELF links the hardware RNG and no simulator
  or trezor-crypto `rand.c` code.
- All our code builds with `-Wundef`, so `#if SOME_TYPO` is an error instead of silently 0.

## License

To be decided. Vendored code is MIT/BSD (see `firmware/third_party/README.md`). The Terminus font is under the OFL.
