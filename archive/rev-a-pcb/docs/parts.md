# Parts, tools and sourcing

The exact Rev A bill of materials is generated: `hardware/bom.csv`. This page covers
the choices behind it, plus what to buy for firmware work and assembly.

## Rev A board, key parts

| Function | Part | Notes |
|---|---|---|
| MCU | STM32U585VIT6 (LQFP-100, LDO variant) | Same family as Trezor Safe 3/5; leaded package can be hand-soldered |
| Secure element | Infineon OPTIGA Trust M, SLS32AIA010MHUSON10XTMA2 | USON-10; needs a hot plate. Custom footprint in `hardware/lib` |
| Alt. secure element | Microchip ATECC608B-SSHDA (SOIC-8) | DNP; standalone I2C driver, not supported by trezor-firmware |
| SE power switch | AO3401A P-FET + 100 Ω / 10k | Firmware can hard power-cycle the SE (Infineon datasheet Fig. 4) |
| Display | 2.0" IPS 240x320 ST7789V module on a 1x8 header | Rev B: bare panel on FPC with a constant-current driver |
| Backlight | DAC1_OUT1 DC level | Never PWM, so no flicker |
| Buttons | 4x Omron B3F-1000 (+ RESET, BOOT) | |
| Camera | OV2640 module on a 2x9 header | Optional, for QR air-gap |
| USB-C | GCT USB4105-GF-A + USBLC6-2SC6 ESD + 500 mA polyfuse | 5.1k CC pull-downs |
| Regulator | AP2112K-3.3 (600 mA LDO) | |
| Crystal | 32.768 kHz Abracon ABS07 (CL 7 pF) | RTC and tamper timestamps |
| Debug | ARM 10-pin SWD (1.27 mm), UART, 2x8 expansion, tamper loop | |

Deliberately left out: Bluetooth, Wi-Fi, NFC, battery.

## For firmware work

- NUCLEO-U575ZI-Q: port the firmware while Rev A boards are being made
- STLINK-V3MINIE: SWD for Rev A (fits the 10-pin header via its STDC14 cable)
- OPTIGA Trust M Shield2Go: secure element on a breakout, for the Nucleo
- Waveshare 2" IPS LCD (ST7789V), the same module Rev A plugs in

## Assembly tools

Fine-tip iron, flux, wick, tweezers, a small reflow hot plate (for the USON-10), a USB
microscope and a multimeter.

## Sourcing rules (supply-chain safety)

1. Buy the MCU and secure element **only** from authorized distributors (Digi-Key,
   Mouser, Arrow). Never AliExpress or eBay.
2. Bare PCBs from JLCPCB or PCBWay are fine. Their assembly service is fine for passives;
   **solder the MCU and secure element yourself**.
3. Under the microscope, check that markings and date codes match the distributor listing.
4. Photograph every board before it goes into the case, and publish the reference photo.
