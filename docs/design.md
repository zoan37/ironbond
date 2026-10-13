# clearsign-wallet: design notes

## Goal

An open hardware wallet you can audit by looking at it. The clear case shows
every component, the firmware is open source with reproducible builds, and you
can build the hardware yourself from parts bought through authorized distributors.

Chains: Bitcoin, Dogecoin, Ethereum + EVM L2s (Arbitrum, Base, Robinhood Chain),
Hyperliquid, Solana, Monero.

## Threat model (what the design defends against)

| Threat | Defense |
|---|---|
| Supply-chain tampering (extra chips, implants, swapped boards) | Clear case + published reference photos; per-unit glitter-epoxy seal fingerprint; DIY builders buy MCU/SE themselves |
| Closed firmware exfiltrating seeds | Open firmware (trezor-firmware fork, GPLv3), reproducible builds, own signing key |
| Physical seed extraction (voltage glitching on STM32) | Seed encrypted with key derived from PIN + secret held in the OPTIGA Trust M; BIP39 passphrase recommended; optional stateless mode |
| Blind signing (phishing, malicious EIP-712 / Solana instructions) | Clear-signing UI: network banner on every EVM screen, decoded Hyperliquid actions, Solana program decoding |
| Wrong-chain signing (same address on ETH/Arb/Base/HL/Robinhood) | Large color-coded network banner + chain ID on confirm screen; EIP-155 replay protection |
| Case opened while running | Tamper loop (J5) on TAMP_IN pins wipes the backup-domain key share |

Out of scope for Rev A: decapping and lab attacks on the secure element itself, and
attacks that need the device to be powered off with a coin cell installed.

## Architecture

```
USB-C ──ESD──fuse──LDO 3.3V──┬─ STM32U585 (TrustZone, AES/PKA/HASH, TRNG)
                             │     ├─ I2C4 ── OPTIGA Trust M  (own bus, P-FET power switch)
                             │     ├─ SPI1 ── 2.0" IPS LCD    (backlight = DAC DC level, no PWM)
                             │     ├─ GPIO ── 4 buttons
                             │     ├─ DCMI ── OV2640 camera   (QR air-gap, optional)
                             │     └─ SWD / UART / expansion / tamper headers
                             └─ (no radios, no battery)
```

### Why these parts

- **STM32U585**, LQFP-100, LDO variant (no `Q` suffix): TrustZone, hardware crypto,
  better glitch hardening than the F4 parts in older wallets, and the Trezor Safe 5
  uses the same family. The leaded package can be hand-soldered and inspected.
- **OPTIGA Trust M**: trezor-firmware already integrates it (Safe 3/5), so this is
  the least firmware work. Footprint for an ATECC608B (SOIC-8) is on the board
  as a DNP alternative.
- **IPS LCD, not OLED, with DC dimming**: the DAC sets a steady backlight level.
  Nothing on the board PWMs the backlight, so it doesn't flicker at any brightness.
- **Buttons over touch**: they can't be spoofed by a screen overlay, and they're
  easy to inspect through the case.
- **No radios**: no BLE/NFC/Wi-Fi attack surface.

### Security model

Trezor-style, not Ledger-style: the MCU runs the coin apps and stores the seed
encrypted; the key needs your PIN plus a secret held in the OPTIGA, which also
enforces the PIN retry limit. Ledger-style secure elements are closed and under NDA,
which would break the open-firmware goal. See `review-2026-10-13.md` for the
TROPIC01 option for Rev B.

## Firmware plan

Base the port on trezor-firmware's **T3B1 (Safe 3)** model: same STM32U585, same
OPTIGA, also buttons. The display and UI layout are the main differences (see the review).

1. Run the trezor-firmware emulator; test all chains on testnet against Sparrow
   (BTC), Rabby (EVM + Hyperliquid), Solflare / Trezor Suite (SOL), Feather
   (XMR) and Trezor Suite (DOGE).
2. Bring up the port on a NUCLEO-U575ZI-Q while Rev A PCBs are being made.
3. Port to Rev A: display, buttons, OPTIGA, then USB.
4. Add the clearsign layer: network banner, own signed network and token
   definitions (Robinhood Chain stock tokens, Hyperliquid actions).

## Rev A vs Rev B

| | Rev A (this) | Rev B |
|---|---|---|
| Purpose | Bring-up / debug board | The wallet |
| Display | Plug-in module on 1x8 header | Bare panel on FPC + constant-current backlight driver |
| Debug | SWD + UART + test points + solder jumpers | SWD pads only, RDP2 set |
| Camera | 2x9 module header | Module or bare sensor, decided after Rev A |
| Case | Any | Clear, glitter-epoxy seal, standoffs on the M2 holes |

**Never set RDP level 2 on Rev A.** It permanently disables SWD.

## Verify before ordering boards

These came from datasheets and common practice. Check each one before ordering:

- [ ] OPTIGA footprint vs Infineon's recommended land pattern (made from the
      package drawing in datasheet rev 3.70, Fig. 6).
- [ ] OPTIGA exposed pad to GND (Infineon support's answer on their forum; the
      datasheet just says "n.c., connect to copper").
- [ ] VCAP value (4.7 uF) and decoupling against ST AN5373 (STM32U5 hardware getting started).
- [ ] LSE load caps (8.2 pF) vs crystal CL and board stray capacitance.
- [ ] LCD module pin order (header assumes VCC GND DIN CLK CS DC RST BL).
- [ ] Camera module pin order (header assumes the common OV7670/OV2640 18-pin order).
- [ ] Whether the LCD module's BL input dims linearly from a DC level (otherwise
      add a CC driver on Rev A).

## Sources

- OPTIGA Trust M datasheet (rev 3.70): https://www.infineon.com/assets/row/public/documents/30/49/infineon-optiga-trust-m-sls32aia-datasheet-en.pdf
- Trust M centre-pad discussion: https://community.infineon.com/t5/OPTIGA-Trust/Trust-M-centre-pad-connection/m-p/333127
- STM32U585 pin/alternate-function data: KiCad 10 `MCU_ST_STM32U5` symbol library
