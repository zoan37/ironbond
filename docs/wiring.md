# Breadboard wiring

Everything runs at **3.3 V**. Never put 5 V on a GPIO pin. Wire with the board unplugged,
check every connection before powering up, and use the multimeter's continuity beep to
check 3V3 and GND aren't shorted.

## Shared parts

| Part | Bus | Notes |
|---|---|---|
| AITRIP 2.0" ST7789 | SPI (write-only) | Use the labels printed on the board: **GND VCC SCL SDA RST DC CS BL**. SCL = clock, SDA = MOSI (it's SPI, not I2C). |
| Secure Tropic Click (TROPIC01) | SPI | mikroBUS pins SCK, MISO (SDO), MOSI (SDI), CS, 3V3, GND. Set the board's power jumper to 3.3 V if it has one. |
| OPTIGA Trust M (Adafruit 4351) | I2C, address **0x30** | STEMMA QT cable: red 3V3, black GND, blue SDA, yellow SCL. Board has pull-ups. |
| ATECC608 (Adafruit 4314) | I2C, address **0x60** | Same I2C bus as the OPTIGA (daisy-chain the STEMMA QT ports, or both cables to the same rows). |
| 4 buttons (6 mm) | GPIO | Each button between its GPIO and GND (internal pull-ups). On standard 6×6 mm tactile switches, legs across the wider `6.5 mm` side are internally paired and legs `4.5 mm` apart close when pressed; straddle the breadboard channel across the `6.5 mm` span. |

## ESP32-S3 dev board (now)

These are the defaults in `idf.py menuconfig` → *ironbond dev board*.

| Signal | GPIO | | Signal | GPIO |
|---|---|---|---|---|
| LCD SCL (SCK) | 12 | | Button LEFT | 4 |
| LCD SDA (MOSI) | 11 | | Button RIGHT | 5 |
| LCD CS | 10 | | Button REJECT | 6 |
| LCD DC | 9 | | Button APPROVE | 7 |
| LCD RST | 14 | | I2C SDA (OPTIGA + ATECC) | 1 |
| LCD BL | 21 (or 3V3) | | I2C SCL | 2 |
| TROPIC01 SCK / MOSI / MISO / CS | 40 / 41 / 42 / 39 (enable in menuconfig) | | | |

Use the board's **USB** port (native, GPIO 19/20). It carries the console, JTAG and the
host protocol.

## STM32U585 WeAct board (when it arrives)

Pin choices are in `firmware/ports/stm32u585/hw_stm32.c`. **Every one needs checking**
against the WeAct pinout drawing and the STM32U585 datasheet's alternate-function table
before wiring.

| Signal | Pin | | Signal | Pin |
|---|---|---|---|---|
| LCD SCK / MOSI | PA5 / PA7 (SPI1, AF5) | | Button LEFT / RIGHT | PA1 / PA2 |
| LCD CS / DC / RST / BL | PA4 / PB0 / PB1 / PB10 | | Button REJECT / APPROVE | PA3 / PA8 |
| TROPIC01 SCK / MISO / MOSI / CS | PB13 / PB14 / PB15 / PB12 (SPI2, AF5) | | I2C1 SCL / SDA | PB6 / PB7 (AF4) |
| Debug UART TX / RX (to DAPLink) | PA9 / PA10 (USART1, AF7) | | USB D- / D+ | PA11 / PA12 (on-board USB-C) |

**DAPLink (WeAct Mini Debugger) to the U585 board:** SWDIO → PA13 (DIO), SWCLK → PA14 (SCK),
GND → GND, 3V3 → 3V3. The DAPLink's UART: its RX → PA9, its TX → PA10.

Flash with `pyocd flash -t stm32u585ciux build/u585/ironbond-u585.bin` or with OpenOCD.
**Never set RDP level 2.**

## Bring-up order on the U585

1. Power, SWD connect, flash, and step through `main` in a debugger.
2. UART transport: `tools/ironbond.py /dev/ttyACM0 info` through the DAPLink's virtual COM port.
3. SPI1 → the screen shows the app.
4. Buttons.
5. RNG: check the status page's TRNG health line.
6. I2C1 → OPTIGA and ATECC608 show as "found".
7. SPI2 → TROPIC01 (libtropic).
8. Flash storage and SAES binding → PIN setup works.
9. USB → WebHID.
