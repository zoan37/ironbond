# clearsign-wallet

A self-built hardware wallet that never blind-signs. It has dual secure elements
(TROPIC01 + ATECC608), uses an STM32U585 as the main MCU, connects over USB only
(no radios), and shows every transaction decoded on screen.

**Plan:** [`docs/plan.md`](docs/plan.md) has the requirements, architecture,
parts, phases and security rules.
**Status:** firmware running in the simulator and in QEMU, real parts arriving.
- **Clear signing:** EIP-1559 transactions and Hyperliquid user actions (withdraw, usdSend,
  spotSend, approveAgent) are decoded and shown, then signed. Signatures match eth-account
  and the official Hyperliquid SDK byte for byte.
- **Danger screens and refusals:** unlimited approvals and NFT operator grants get a red
  warning and hold-to-confirm. Unknown contracts, unknown tokens and EIP-7702 are refused.
- **Seed creation:** dice plus device randomness, verifiable offline with
  `tools/verify_seed.py`, plus a backup check.
- **Host protocol, CLI and a Chrome-extension skeleton.**
- **BIP39 passphrase:** entered on the device, with a wallet-fingerprint check.
- **PIN:** the seed is encrypted under PIN + 3 secure elements + device binding. The device
  boots locked, wipes after 10 wrong PINs, and can optionally remember the passphrase.

The secure elements are simulated in software (`firmware/wallet/soft_se.c`) until the real
chips arrive; see `docs/key-storage.md`. Drivers for all three chips are in `firmware/se/`:
TROPIC01 runs against Tropic Square's official chip model, and OPTIGA and ATECC608 are tested
without hardware (reference vectors, a fake chip); see `docs/secure-elements.md`.

> **The ESP32-S3 build is for development only.** The S3 has radios on-die and a
> history of secure-boot fault-injection bypasses. Use throwaway seeds only, and
> never put real funds on anything until the full device is done and reviewed.

## Layout

```
firmware/
  hw/              portable hardware interface (gpio, spi, i2c, display, transport, rng, time, zeroize)
  lcd/             ILI9341 / ST7789 SPI driver, written against hw/ only
  wallet/          wallet core: BIP39/32, entropy, EVM (RLP, EIP-1559, EIP-712), Hyperliquid, intents
  ui/              review/warning/refusal screens, signing flow, seed flow, host protocol (proto.c, host.c)
  third_party/     pinned, hash-checked outside code (libsecp256k1, trezor-crypto hashes, BIP data)
  tests/           host tests: official vectors, known addresses, entropy safeguards
  ports/esp32s3/   ESP-IDF project: hw/ implementation + menuconfig pin map
  ports/host/      simulator: same code in a window (SDL3) or headless screenshots
tools/
  vendor.py        fetch/verify third_party/ against pinned commits + MANIFEST.sha256
  cswallet.py      host CLI for the device protocol (TCP to the simulator, or serial)
  verify_seed.py   recompute a seed offline from the device words + dice
  gen_signing_vectors.py   EVM/HL vectors from eth-account + the Hyperliquid SDK
  sim_protocol_test.py     end-to-end protocol test against the simulator
  check_firmware.sh  device ELF: hardware RNG linked, no simulator code, no eFuse burning
  qemu_test.sh     boot the real firmware in QEMU and check self-test, pages, crashes, memory
  gen_wordlist.py, gen_vectors.py   BIP39 wordlist / test-vector generators
  gen_font.py      PSF console font -> C table (Terminus, OFL)
  ppm2png.py       simulator screenshots -> PNG
extension/         Chrome extension skeleton (EIP-1193/6963 provider, Web Serial device tab)
docs/plan.md       the plan
docs/key-storage.md  PIN + three secure elements: unlock KDF, counters, flash format
docs/secure-elements.md  SE library vetting and the three chip drivers' PIN schemes
docs/ci.md         tools/ci.sh (every check) and CI on the Beelink: per push, nightly fuzzing
docs/walletconnect.md  using the device from Rabby (WalletConnect bridge in the extension)
docs/research/     first-principles hardware wallet research report
archive/rev-a-pcb/ old KiCad design + docs (tag archive/rev-a-pcb)
```

Only the `ports/` folders include platform headers. `ports/stm32u585/` is the final
MCU's port. It builds cleanly (134 KB of flash, 120 KB of RAM) but is untested on
hardware: SPI, I2C, flash storage and SAES binding are stubs that fail closed.

```sh
sudo pacman -S arm-none-eabi-gcc arm-none-eabi-newlib      # once
cmake -S firmware/ports/stm32u585 -B build/u585 -DCMAKE_TOOLCHAIN_FILE=$PWD/firmware/ports/stm32u585/toolchain-arm.cmake
cmake --build build/u585 && tools/check_firmware.sh build/u585/clearsign-u585.elf
tools/repro_build.sh      # two builds in different directories must be byte-identical
```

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

The tests cover:
- the official BIP39 vectors (24) and BIP32 vectors (17)
- EVM, Hyperliquid and permit signatures against eth-account and the Hyperliquid SDK
- anti-exfil signing against secp256k1-zkp (an out-of-tree oracle only), including tampered signatures
- the extension's RLP and signed transactions against eth-account, and its Keccak and EIP-712 hashing
- Bitcoin: BIP350/84/143 vectors from the pinned BIP documents, PSBTs signed identically to embit, refusals (`docs/bitcoin.md`)
- personal_sign / SIWE against eth-account
- Solana: SLIP-10 vectors from the pinned spec, Phantom's address, messages and token transfers signed identically to solders (`docs/solana.md`)
- Monero: Trezor's own device-test addresses and view keys (pinned), subaddresses against monero-python, key-image primitives against Monero's own `tests/crypto` vectors (`docs/monero.md`)
- secure-element drivers: TROPIC01 against Tropic Square's chip model, OPTIGA and ATECC608 without hardware (`docs/secure-elements.md`)
- fee guard: every chain warns, escalates and refuses absurd fees (`docs/fees.md`)
- firmware images: BIP340 vectors, an image signed by `tools/sign_firmware.py` verified by the C bootloader code, tampering (`docs/firmware-updates.md`)
- risk levels and refusals
- strict RLP and the protocol framing (log noise, corrupt frames, duplicate TLVs)
- seed mixing against the independent Python verifier
- the vendored files being unchanged

End to end:

```sh
python3 tools/sim_protocol_test.py          # CLI -> protocol -> on-screen flow -> signature
node extension/test/protocol.test.mjs       # extension codec, HL/permit/SIWE mapping, anti-exfil flow
node extension/test/browser.test.mjs        # the real extension in headless Chromium, against the simulator
/tmp/vec/bin/python tools/btc_sim_test.py   # PSBTs through the simulator, checked with embit
/tmp/vec/bin/python tools/sol_sim_test.py   # Solana messages through the simulator, checked with solders
/tmp/vec/bin/python tools/faultsim.py       # glitch simulation: skip each instruction, nothing may get through
python3 tools/xmr_sim_test.py               # Monero addresses, subaddresses, view key through the simulator
```

**Against real chain software** (CI runs these on every push; see `docs/ci.md`):
- `tools/btc_regtest_test.py`: Bitcoin Core builds, finalizes and mines the device's
  signed PSBTs.
- `extension/test/anvil.test.mjs`: a mainnet fork, where the real USDC and Permit2
  contracts accept the device's transfers and permits.
- `tools/xmr_regtest_test.py`: monerod plus a view-only `monero-wallet-rpc` wallet
  import the device's key images.
- `tools/xmr_spend_regtest_test.py`: the device signs Monero transfers, and monerod
  accepts and mines them.

`tools/ci.sh` runs everything above.

Try it by hand:

```sh
CLEARSIGN_SIM_PORT=7777 build/host/sim-window &
tools/cswallet.py tcp:127.0.0.1:7777 sign-hl withdraw --to 0x7a16ff8270133f063aab6c9977183d9e72835428 --amount 25
```

That request then shows up on the simulator screen for you to approve or reject. Add
`CLEARSIGN_SIM_STATE=some/dir` to keep the PIN and the encrypted seed across simulator restarts.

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
