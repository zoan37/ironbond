# Part dimensions (for the case)

Collected 2026-10-14 from the manufacturers' CAD files and drawings (WeAct, Mikroe and
Waveshare STEP files, Mikroe DXF, Adafruit EagleCAD) unless noted. Units are mm.
**Measure the real parts with calipers before ordering a case.** Rows marked
UNCONFIRMED have no source. Positions are from the board's bottom-left corner, top view.

## WeAct STM32U585CIU6 core board (BlackPill V3.1 shape)
- Outline **52.81 × 20.78**, small corner chamfers. PCB about 1.5 (UNCONFIRMED). No mounting holes.
- Headers: 2 × 20 at 2.54 pitch, **15.22 between rows**, 2.79 in from each long edge.
  Pin 1 (5V/B12) at the USB end, X = 1.40. Headers ship loose.
- SWD: 4 pins at X = 45.87, Y = 14.25 GND, 11.71 SCK, 9.17 DIO, 6.63 3V3.
- USB-C at the X = 0 end, centered at Y ≈ 10.4. Body 8.94 wide, 7.9 deep, 3.25 tall.
  Sits 0.15 inside the edge (no overhang).
- Height without headers about **5.3** (top 3.25, bottom 0.56).
- Source: https://github.com/WeActStudio/WeActStudio.STM32U585Cx_CoreBoard (Hardware/, STEP + outline PDF)

## Mikroe Secure Tropic Click (MIKROE-6559, TROPIC01)
- Size M: **25.40 × 42.93**, PCB 1.59.
- mikroBUS: 2 × 8 at 2.54, **22.86 between rows**. Pins soldered on: **12.19 tall overall**
  (8.52 below the PCB).
- **Click Snap:** the top end (X 4.19–21.21, Y 29.21–42.93, about 17.0 × 13.7) holds the
  TROPIC01 itself and **breaks off**. It has 8 pins at **1.5 pitch** (not breadboard pitch)
  and 4 holes of about Ø2.2 in a 13.46 × 7.11 pattern (UNCONFIRMED). Snapped off, it makes a
  much smaller SE module for the case build.
- Source: https://www.mikroe.com/secure-tropic-click (2D/3D zip on that page)

## Adafruit ATECC608 STEMMA QT (4314)
- **25.40 × 17.78**, R2.54 corners, 4.7 tall overall.
- 4 plated Ø2.5 holes, 2.54 in from every edge (a 20.32 × 12.70 pattern).
- Header: 4 holes along Y = 2.54 at X = 8.89 / 11.43 / 13.97 / 16.51: VCC, GND, SCL, SDA.
- STEMMA QT (JST-SH) connectors on both short sides, centered at Y = 8.89, no overhang.
- Board file is the 2019 revision; Adafruit mentions a 2023 revision (UNCONFIRMED differences).
- Source: https://github.com/adafruit/Adafruit-ATECC608-PCB

## Adafruit 367 tactile buttons
- 6.0 × 6.0 body, **5.0 tall overall** (housing 3.4, Ø3.5 actuator).
- Pins 6.5 × 4.5 apart. Generic parts; dimensions are from Omron's B3F datasheet.

## AITRIP 2.0" ST7789V module (the one ordered)
- Board marked "GMT020-02-8P VER 1.21". **No drawing exists, so measure it.**
- Photo estimate: about **36.3 × 61.7**, with 4 corner holes and an 8-pin header centered on a
  short edge. Glass looks like 36.0 × 51.8 × 2.45; active area 30.60 × 40.80.
- **Pin order (printed on the board): GND, VCC, SCL, SDA, RST, DC, CS, BL.** This differs from
  Waveshare's order. SCL = SPI clock and SDA = SPI data (MOSI), not I2C. Wire by the labels.
- Closest similar drawing: LCDwiki MSP2008, https://lcdwiki.com/2.0inch_IPS_Module

## For comparison: Waveshare 2inch LCD Module
- 58.00 × 35.00 × 1.6, holes in a 53.0 × 30.0 pattern, 4.0 thick to the glass.
- https://www.waveshare.com/wiki/2inch_LCD_Module

## What this means for the case
- The U585 board (52.8 long) and the screen (about 61.7 long) set the length. A portrait
  layout with the U585 under the screen and USB-C at the bottom edge fits a cavity of
  about 42 × 88, so the case comes out around **54 × 100 × 18**. The carrier is a 7×9 cm
  perfboard cut down; an uncut 5×7 is too short.
- Use the TROPIC01's snap-off piece, not the full Click board: the full board with its
  pins is 12 mm tall and 43 mm long.
