# clearsign-wallet

An open hardware wallet designed to be audited by eye: a clear case, open firmware, and
parts you can buy and solder yourself.

**Status:** Rev A schematic done (bring-up board). KiCad ERC is clean, and KiCad's netlist
was checked pin by pin against the design. PCB layout has not started.

- Chains: BTC, DOGE, ETH, Arbitrum, Base, Robinhood Chain, Hyperliquid, Solana, Monero
- MCU: STM32U585 (LQFP-100) · Secure element: Infineon OPTIGA Trust M
- 2.0" IPS LCD, flicker-free DC-dimmed backlight · 4 buttons · optional OV2640 camera for
  QR air-gap · USB-C · no radios

## Layout

```
hardware/          KiCad 10 project (generated; open clearsign-wallet.kicad_pro)
  lib/             custom symbol + footprint (OPTIGA Trust M)
  bom.csv          bill of materials (generated)
docs/
  design.md        goals, threat model, part choices, verify-before-fab checklist
  review-2026-10-13.md   full design review (requirements, Ledger vs Trezor model, UI gap)
  chains.md        per-chain support plan and clear-signing rules
  parts.md         key parts, dev kit, tools, sourcing rules
  landscape.md     why a clear case, and where wallets are heading
  pinmap.md        STM32 pin assignments (generated)
  clearsign-wallet-revA.pdf   schematic PDF
tools/
  build_schematic.py   the schematic, as code
  kigen.py, sexp.py    tiny KiCad file writer
  kicad_remote.sh      run kicad-cli (Docker) on a build host
```

## Regenerating

The schematic is generated, so edit `tools/build_schematic.py`, not the `.kicad_sch` files.

```sh
python3 tools/build_schematic.py --kicad-symbols /usr/share/kicad/symbols
kicad-cli sch erc hardware/clearsign-wallet.kicad_sch
```

The generator checks every MCU alternate function against KiCad's STM32U585 symbol. It
refuses to write a sheet if two nets would land on the same point.

## License

Hardware: CERN-OHL-S-2.0 (proposed). Firmware will be a trezor-firmware fork, so GPLv3.
