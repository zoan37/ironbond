#!/usr/bin/env python3
"""
Ironbond v2 Carrier PCB Generator — Roomy Zero-Calipers Edition
(KiCad 8/9/10 + RS-274X Gerbers + Excellon Drill + SVG/PNG + Strict DRC).

Generates a complete, DRC-verified 2-layer carrier PCB (64.0 x 128.0 x 1.6 mm)
using the exact off-the-shelf modules already proven on Ironbond v1 (100%
firmware-binary compatible with firmware/ports/stm32u585/hw_stm32.c):
  - Front (+Z): AITRIP 2.0" ST7789V IPS LCD (standard 1x8 2.54mm header — no
                LCD M2 mounting holes needed, zero LCD caliper checks!)
                + 4x 6x6x5.0mm tactile buttons (4-in-a-row, 12mm pitch)
  - Back  (-Z): WeAct STM32U585CIU6 core board (USB-C centered bottom),
                FULL UNSNAPPED Mikroe Secure TROPIC Click (MIKROE-6559,
                standard 2x8 2.54mm mikroBUS headers — zero snapping, zero
                1.5mm fine-pitch soldering, zero Pin 1/2 ambiguity!),
                Adafruit OPTIGA Trust M (4351, 5-pin 2.54mm header),
                Adafruit ATECC608B (4314, 4-pin 2.54mm header),
                3-pin debug UART header + 2x 0805 decoupling footprints (C1/C2).

Every single header on the entire board is standard 2.54 mm (0.1") pitch!
(The earlier ultra-compact 54x116 mm Click-Snap design is preserved in
hardware/v2-compact/ and case/v2-compact/.)

Coordinate system internally:
  Front-view math coordinates: X in [0, BOARD_W] left->right, Y in [0, BOARD_H] bottom->top.
  KiCad export flips Y -> BOARD_H - Y so KiCad's top view matches Front-view orientation.
"""
from __future__ import annotations

import json
import math
import subprocess
import sys
import uuid
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

# =============================================================================
# 1. PARAMETRIC DIMENSIONS (all industry-standard 2.54mm headers — zero calipers!)
# =============================================================================
BOARD_W = 64.0           # Generous portrait width (mm)
BOARD_H = 128.0          # Generous portrait length (mm)
CORNER_R = 4.0           # Board corner radius (mm)
CASE_HOLE_INSET = 4.5    # 4x M2.5 corner mounting holes -> 55.0 x 119.0 mm pattern
CASE_HOLE_DRILL = 2.8    # Generous M2.5 clearance hole (mm)
CASE_HOLE_KEEPOUT = 4.2  # Zero copper within 4.2mm of any corner hole center (clears Ø8mm boss!)

# AITRIP 2.0" ST7789V LCD (nominal outline for silkscreen reference only; mounted via 1x8 header + foam pad)
LCD_W = 36.3
LCD_H = 61.7
LCD_HDR_Y = 56.00        # 8-pin 2.54mm header Y (Front view); clears WeAct (52.81) & TROPIC01 (61.50)!
LCD_HDR_FROM_BOT = 2.54  # Nominal offset from LCD bottom edge to 8-pin header center

# WeAct STM32U585Cx CoreBoard V3.1 (exact from WeActStudio official Board Shape PDF)
WEACT_W = 20.78
WEACT_H = 52.81
WEACT_ROW_PITCH = 15.24  # 600 mil (standard 2.54mm grid)
WEACT_PIN1_Y = 1.40      # Pin 1 (USB-C end) Y from bottom edge of board

# FULL UNSNAPPED Mikroe Secure TROPIC Click (MIKROE-6559, Size M: 42.93 x 25.40 mm)
# Mounted horizontally on BACK (components OUT, Click Snap on Back-LEFT, mikroBUS PWR LED on Back-RIGHT),
# matching the exact orientation verified in docs/ironbond-v1-breadboard.jpg!
TR01_LEN = 42.93         # Horizontal length (along 8-pin mikroBUS rows)
TR01_WID = 25.40         # Vertical width (across the two mikroBUS rows)
TR01_ROW_PITCH = 22.86   # 900 mil standard mikroBUS inter-row spacing
TR01_PIN8_FROM_EDGE = 3.81  # Standard 150 mil from mikroBUS end to Pin 8 (GND)
TR01_Y0 = 61.50          # Bottom edge of Click board (Y = 61.50 .. 86.90, clears J_LCD @ 56.00!)

# Adafruit OPTIGA Trust M (4351) & ATECC608B (4314) — exact from official Eagle .brd XML!
ADA_W = 25.40
ADA_H = 17.78
ADA_Y0 = 91.50           # Bottom edge of both Adafruit boards (Y = 91.50 .. 109.28, far from MH3/MH4 @ 123.5!)
OPTG_X0 = 4.60           # Front-view LEFT (Back-view RIGHT): X = 4.60 .. 30.00
ATECC_X0 = 34.00         # Front-view RIGHT (Back-view LEFT): X = 34.00 .. 59.40 (4.0mm gap between boards!)

# Design rules (conservative for JLCPCB 2-layer Matte Black: min 0.127mm Cu, 0.254mm Matte Black mask dam)
TRACE_SIG = 0.25         # Signal trace width (mm)
TRACE_PWR = 0.60         # +3V3 trace width (mm)
TRACE_GND = 0.80         # Low-impedance GND backbone width (mm)
VIA_DRILL = 0.30         # Via drill (mm)
VIA_DIA = 0.65           # Via annular diameter (mm)
MIN_CLEARANCE = 0.22     # DRC enforced copper-to-copper clearance (mm, >> 0.127mm JLCPCB min)
MASK_EXP = 0.10          # +0.05mm per side soldermask expansion
MIN_MASK_BRIDGE = 0.30   # Enforced >= 0.30mm soldermask dam (> 0.254mm JLCPCB Matte Black min!)


# =============================================================================
# 2. DATA STRUCTURES
# =============================================================================
@dataclass
class Pad:
    ref: str
    num: str
    x: float
    y: float
    net: str
    drill: float         # 0 for SMD
    size_x: float
    size_y: float
    shape: str = "circle"  # circle | rect | oval
    layers: str = "ALL"    # ALL (THT) | F.Cu | B.Cu


@dataclass
class Hole:
    ref: str
    x: float
    y: float
    drill: float
    keepout_r: float
    note: str = ""


@dataclass
class Trace:
    net: str
    layer: str           # F.Cu | B.Cu
    width: float
    pts: List[Tuple[float, float]]


@dataclass
class Via:
    net: str
    x: float
    y: float
    drill: float = VIA_DRILL
    dia: float = VIA_DIA


@dataclass
class SilkLine:
    layer: str           # F.SilkS | B.SilkS
    x1: float
    y1: float
    x2: float
    y2: float
    width: float = 0.15


@dataclass
class SilkText:
    layer: str           # F.SilkS | B.SilkS
    text: str
    x: float
    y: float
    size: float = 1.0
    angle: float = 0.0


@dataclass
class FootprintBox:
    ref: str
    side: str            # F | B
    x0: float
    y0: float
    x1: float
    y1: float
    label: str


@dataclass
class Board:
    pads: List[Pad] = field(default_factory=list)
    holes: List[Hole] = field(default_factory=list)
    traces: List[Trace] = field(default_factory=list)
    vias: List[Via] = field(default_factory=list)
    silk_lines: List[SilkLine] = field(default_factory=list)
    silk_texts: List[SilkText] = field(default_factory=list)
    boxes: List[FootprintBox] = field(default_factory=list)

    def add_rect_silk(self, layer: str, x0: float, y0: float, x1: float, y1: float, w: float = 0.15):
        self.silk_lines.append(SilkLine(layer, x0, y0, x1, y0, w))
        self.silk_lines.append(SilkLine(layer, x1, y0, x1, y1, w))
        self.silk_lines.append(SilkLine(layer, x1, y1, x0, y1, w))
        self.silk_lines.append(SilkLine(layer, x0, y1, x0, y0, w))

    def pad(self, ref: str, num: str) -> Pad:
        for p in self.pads:
            if p.ref == ref and p.num == num:
                return p
        raise KeyError(f"Pad {ref}.{num} not found")

    def route(self, net: str, layer: str, pts: List[Tuple[float, float]], width: Optional[float] = None):
        if width is None:
            if net == "GND":
                width = TRACE_GND
            elif net == "+3V3":
                width = TRACE_PWR
            else:
                width = TRACE_SIG
        self.traces.append(Trace(net, layer, width, pts))

    def via(self, net: str, x: float, y: float):
        self.vias.append(Via(net, x, y))


# =============================================================================
# 3. BUILD PLACEMENT & VERIFIED NETLIST
# =============================================================================
def build_board() -> Board:
    b = Board()
    cx = BOARD_W / 2.0  # 32.0 mm

    # --- 4x Case Corner Mounting Holes (M2.5, NPTH, 4.2mm copper keepout radius) ---
    for idx, (hx, hy) in enumerate([
        (CASE_HOLE_INSET, CASE_HOLE_INSET),
        (BOARD_W - CASE_HOLE_INSET, CASE_HOLE_INSET),
        (CASE_HOLE_INSET, BOARD_H - CASE_HOLE_INSET),
        (BOARD_W - CASE_HOLE_INSET, BOARD_H - CASE_HOLE_INSET),
    ], 1):
        b.holes.append(Hole(f"MH{idx}", hx, hy, CASE_HOLE_DRILL, CASE_HOLE_KEEPOUT, "Case M2.5"))

    # --- FRONT: AITRIP 2.0" ST7789V LCD (J_LCD, 1x8 standard 2.54mm header) ---
    lcd_y0 = LCD_HDR_Y - LCD_HDR_FROM_BOT  # 53.46
    lcd_x0 = cx - LCD_W / 2.0              # 13.85
    b.boxes.append(FootprintBox("J_LCD", "F", lcd_x0, lcd_y0, lcd_x0 + LCD_W, lcd_y0 + LCD_H, '2.0" ST7789V LCD'))
    # Draw clean corner brackets for LCD outline (avoids crossing any through-hole pads!)
    br = 4.0
    for (bx, by, dx, dy) in [
        (lcd_x0, lcd_y0, br, br),
        (lcd_x0 + LCD_W, lcd_y0, -br, br),
        (lcd_x0, lcd_y0 + LCD_H, br, -br),
        (lcd_x0 + LCD_W, lcd_y0 + LCD_H, -br, -br),
    ]:
        b.silk_lines.append(SilkLine("F.SilkS", bx, by, bx + dx, by))
        b.silk_lines.append(SilkLine("F.SilkS", bx, by, bx, by + dy))
    b.silk_texts.append(SilkText("F.SilkS", "IRONBOND v2.1", cx, lcd_y0 + LCD_H - 5.5, 1.5))
    b.silk_texts.append(SilkText("F.SilkS", "2.0\" ST7789V (FRONT)", cx, lcd_y0 + LCD_H - 9.0, 1.0))

    # Front-view left->right verified directly against docs/ironbond-v1-breadboard.jpg:
    lcd_pins = [
        ("1", "GND",     "GND"),
        ("2", "+3V3",    "VCC"),
        ("3", "LCD_SCL", "SCL"),
        ("4", "LCD_SDA", "SDA"),
        ("5", "LCD_RST", "RST"),
        ("6", "LCD_DC",  "DC"),
        ("7", "LCD_CS",  "CS"),
        ("8", "LCD_BL",  "BL"),
    ]
    for i, (num, net, lbl) in enumerate(lcd_pins):
        px = cx + (i - 3.5) * 2.54  # 23.11 .. 40.89
        b.pads.append(Pad("J_LCD", num, px, LCD_HDR_Y, net, 1.0, 1.65, 1.65, "rect" if num == "1" else "circle"))
        b.silk_texts.append(SilkText("F.SilkS", lbl, px, LCD_HDR_Y + 3.0, 1.0, 90.0))

    # --- FRONT: 4x Tactile Switches (Hilitchi / Adafruit 367 6x6x5.0mm THT, 4-in-a-row, 12mm pitch) ---
    # Pins 1,2 (top, y+2.25) -> GND; Pins 3,4 (bottom, y-2.25) -> GPIO (active-low with internal pull-ups).
    switches = [
        ("SW1", 14.0, 44.0, "BTN_LEFT",    "<"),
        ("SW2", 26.0, 44.0, "BTN_RIGHT",   ">"),
        ("SW3", 38.0, 44.0, "BTN_REJECT",  "X"),
        ("SW4", 50.0, 44.0, "BTN_APPROVE", "OK"),
    ]
    for ref, sx, sy, net, lbl in switches:
        b.boxes.append(FootprintBox(ref, "F", sx - 3.0, sy - 3.0, sx + 3.0, sy + 3.0, lbl))
        # Short top/bottom/side silkscreen bars strictly BETWEEN pads (never overlapping pads!)
        b.silk_lines.append(SilkLine("F.SilkS", sx - 1.8, sy + 3.0, sx + 1.8, sy + 3.0))
        b.silk_lines.append(SilkLine("F.SilkS", sx - 1.8, sy - 3.0, sx + 1.8, sy - 3.0))
        b.silk_lines.append(SilkLine("F.SilkS", sx - 3.0, sy - 0.9, sx - 3.0, sy + 0.9))
        b.silk_lines.append(SilkLine("F.SilkS", sx + 3.0, sy - 0.9, sx + 3.0, sy + 0.9))
        b.silk_texts.append(SilkText("F.SilkS", lbl, sx, sy - 5.2, 1.1))
        b.pads.append(Pad(ref, "1", sx - 3.25, sy + 2.25, "GND", 1.0, 1.70, 1.70))
        b.pads.append(Pad(ref, "2", sx + 3.25, sy + 2.25, "GND", 1.0, 1.70, 1.70))
        b.pads.append(Pad(ref, "3", sx - 3.25, sy - 2.25, net,   1.0, 1.70, 1.70))
        b.pads.append(Pad(ref, "4", sx + 3.25, sy - 2.25, net,   1.0, 1.70, 1.70))

    # --- BACK: WeAct STM32U585Cx CoreBoard V3.1 (face-out on BACK, USB-C centered at bottom Y=0) ---
    # 2x 15-pin headers (Pins 1..15, Y=1.40..36.96mm): 100% of used nets live on 1..15, leaving Y=39..52mm
    # free of WeAct header pins for the 4-in-a-row tactile buttons.
    weact_x0 = cx - WEACT_W / 2.0  # 21.61
    b.boxes.append(FootprintBox("U_MCU", "B", weact_x0, 0.0, weact_x0 + WEACT_W, WEACT_H, "WeAct STM32U585"))
    b.add_rect_silk("B.SilkS", weact_x0, 0.2, weact_x0 + WEACT_W, WEACT_H)
    b.silk_texts.append(SilkText("B.SilkS", "WEACT", cx, 26.8, 1.05))
    b.silk_texts.append(SilkText("B.SilkS", "STM32U585", cx, 23.8, 1.0))
    b.silk_texts.append(SilkText("B.SilkS", "15-PIN", cx, 20.8, 1.0))
    b.silk_texts.append(SilkText("B.SilkS", "USB-C", cx, 3.2, 1.0))

    # Looking at the BACK (component side UP, USB-C at bottom):
    #   - Back-LEFT  = P1 (5V, GND, 3V3, PB10..PA0) -> Front-view RIGHT (X = cx + 7.62 = 39.62)
    #   - Back-RIGHT = P2 (PB12..PB7)               -> Front-view LEFT  (X = cx - 7.62 = 24.38)
    p1_nets = [
        ("1",  "NC_5V_1"), ("2",  "GND"),       ("3",  "+3V3"),      ("4",  "LCD_BL"),
        ("5",  "NC_PB2"),  ("6",  "LCD_RST"),   ("7",  "LCD_DC"),    ("8",  "LCD_SDA"),
        ("9",  "NC_PA6"),  ("10", "LCD_SCL"),   ("11", "LCD_CS"),    ("12", "BTN_REJECT"),
        ("13", "BTN_RIGHT"), ("14", "BTN_LEFT"), ("15", "NC_PA0"),
    ]
    p2_nets = [
        ("1",  "TR01_CS"),  ("2",  "TR01_SCK"), ("3",  "TR01_MISO"), ("4",  "TR01_MOSI"),
        ("5",  "BTN_APPROVE"), ("6", "UART_TX"), ("7", "UART_RX"),   ("8",  "NC_PA11"),
        ("9",  "NC_PA12"),  ("10", "NC_PA15"),  ("11", "NC_PB3"),    ("12", "NC_PB4"),
        ("13", "NC_PB5"),   ("14", "I2C_SCL"),  ("15", "I2C_SDA"),
    ]
    x_p1 = cx + WEACT_ROW_PITCH / 2.0  # 39.62
    x_p2 = cx - WEACT_ROW_PITCH / 2.0  # 24.38
    for i, (num, net) in enumerate(p1_nets):
        py = WEACT_PIN1_Y + i * 2.54
        b.pads.append(Pad("U_MCU_P1", num, x_p1, py, net, 1.0, 1.65, 1.65, "rect" if num == "1" else "circle"))
    for i, (num, net) in enumerate(p2_nets):
        py = WEACT_PIN1_Y + i * 2.54
        b.pads.append(Pad("U_MCU_P2", num, x_p2, py, net, 1.0, 1.65, 1.65, "rect" if num == "1" else "circle"))
    # Pin-1 markers placed OUTSIDE WeAct outline so they remain visible while positioning the module!
    b.silk_texts.append(SilkText("B.SilkS", "5V",  weact_x0 + WEACT_W + 2.6, WEACT_PIN1_Y + 0.3, 1.0))
    b.silk_texts.append(SilkText("B.SilkS", "B12", weact_x0 - 3.0,           WEACT_PIN1_Y + 0.3, 1.0))

    # --- BACK: FULL UNSNAPPED Mikroe Secure TROPIC Click (MIKROE-6559, 42.93 x 25.40 mm) ---
    # Horizontal on BACK, components facing OUT, Click Snap on Back-LEFT (high Front X),
    # mikroBUS PWR LED edge on Back-RIGHT (low Front X = 10.535).
    # Verified 1:1 against David's working breadboard photo (docs/ironbond-v1-breadboard.jpg)!
    tr_x0 = cx - TR01_LEN / 2.0  # 10.535 .. 53.465
    tr_y0 = TR01_Y0              # 61.50  .. 86.90
    b.boxes.append(FootprintBox("U_TR01", "B", tr_x0, tr_y0, tr_x0 + TR01_LEN, tr_y0 + TR01_WID, "TROPIC01 Click (Full)"))
    b.add_rect_silk("B.SilkS", tr_x0, tr_y0, tr_x0 + TR01_LEN, tr_y0 + TR01_WID)
    b.silk_texts.append(SilkText("B.SilkS", "TROPIC01 CLICK", cx + 6.0, tr_y0 + 15.0, 1.1))
    b.silk_texts.append(SilkText("B.SilkS", "SE #1 - FULL", cx + 6.0, tr_y0 + 11.8, 1.0))
    b.silk_texts.append(SilkText("B.SilkS", "PWR", tr_x0 + 2.2, tr_y0 + 12.7, 1.0, 90.0))
    b.silk_texts.append(SilkText("B.SilkS", "SNAP", tr_x0 + TR01_LEN - 2.6, tr_y0 + 12.7, 1.0, 90.0))

    tr_h1_y = tr_y0 + (TR01_WID - TR01_ROW_PITCH) / 2.0  # 61.50 + 1.27 = 62.77 (bottom mikroBUS row)
    tr_h2_y = tr_h1_y + TR01_ROW_PITCH                   # 85.63 (top mikroBUS row)
    tr_pin8_x = tr_x0 + TR01_PIN8_FROM_EDGE              # 14.345 (Pin 8 GND, Back-RIGHT)

    # Bottom row (H1): Back-view LEFT->RIGHT = Pin 1..8 (Front-view X = 32.125 down to 14.345)
    tr_h1_pins = [
        ("1", "NC_TR_AN",  "NC"),
        ("2", "NC_TR_RST", "NC"),
        ("3", "TR01_CS",   "CS"),
        ("4", "TR01_SCK",  "SCK"),
        ("5", "TR01_MISO", "SDO"),
        ("6", "TR01_MOSI", "SDI"),
        ("7", "+3V3",      "3V3"),
        ("8", "GND",       "GND"),
    ]
    for idx, (num, net, lbl) in enumerate(tr_h1_pins):
        px = tr_pin8_x + (7 - idx) * 2.54  # idx=0 (Pin1) -> 32.125; idx=7 (Pin8) -> 14.345
        b.pads.append(Pad("U_TR01_H1", num, px, tr_h1_y, net, 1.0, 1.65, 1.65, "rect" if num == "8" else "circle"))
        if lbl != "NC":
            b.silk_texts.append(SilkText("B.SilkS", lbl, px, tr_h1_y + 3.2, 1.0, 90.0))

    # Top row (H2): Back-view LEFT->RIGHT = Pin 1..8 (Front-view X = 32.125 down to 14.345)
    tr_h2_pins = [
        ("1", "NC_TR_PWM", "NC"),
        ("2", "NC_TR_GPO", "GPO"),
        ("3", "NC_TR_RX",  "NC"),
        ("4", "NC_TR_TX",  "NC"),
        ("5", "NC_TR_SCL", "NC"),
        ("6", "NC_TR_SDA", "NC"),
        ("7", "NC_TR_5V",  "NC"),
        ("8", "GND",       "GND"),
    ]
    for idx, (num, net, lbl) in enumerate(tr_h2_pins):
        px = tr_pin8_x + (7 - idx) * 2.54
        b.pads.append(Pad("U_TR01_H2", num, px, tr_h2_y, net, 1.0, 1.65, 1.65, "rect" if num == "8" else "circle"))
        if lbl != "NC":
            b.silk_texts.append(SilkText("B.SilkS", lbl, px, tr_h2_y - 3.2, 1.0, 90.0))

    # --- BACK: Adafruit OPTIGA Trust M (4351, Back-view RIGHT / Front-view LEFT, 5-pin header) ---
    b.boxes.append(FootprintBox("U_OPTG", "B", OPTG_X0, ADA_Y0, OPTG_X0 + ADA_W, ADA_Y0 + ADA_H, "OPTIGA Trust M"))
    b.add_rect_silk("B.SilkS", OPTG_X0, ADA_Y0, OPTG_X0 + ADA_W, ADA_Y0 + ADA_H)
    b.silk_texts.append(SilkText("B.SilkS", "OPTIGA TRUST M", OPTG_X0 + ADA_W / 2.0, ADA_Y0 + 13.4, 1.0))
    b.silk_texts.append(SilkText("B.SilkS", "SE #2 - 0X30",   OPTG_X0 + ADA_W / 2.0, ADA_Y0 + 10.4, 1.0))

    optg_pins = [
        ("1", 7.62,  "+3V3",       "VCC"),
        ("2", 10.16, "GND",        "GND"),
        ("3", 12.70, "I2C_SCL",    "SCL"),
        ("4", 15.24, "I2C_SDA",    "SDA"),
        ("5", 17.78, "NC_OPT_RST", "RST"),
    ]
    for num, xloc, net, lbl in optg_pins:
        px = OPTG_X0 + (ADA_W - xloc)  # 22.38, 19.84, 17.30, 14.76, 12.22
        py = ADA_Y0 + 2.54             # 94.04
        b.pads.append(Pad("U_OPTG", num, px, py, net, 1.0, 1.65, 1.65, "rect" if num == "1" else "circle"))
        b.silk_texts.append(SilkText("B.SilkS", lbl, px, py + 3.2, 1.0, 90.0))

    # --- BACK: Adafruit ATECC608B (4314, Back-view LEFT / Front-view RIGHT, 4-pin header) ---
    b.boxes.append(FootprintBox("U_ATECC", "B", ATECC_X0, ADA_Y0, ATECC_X0 + ADA_W, ADA_Y0 + ADA_H, "ATECC608B"))
    b.add_rect_silk("B.SilkS", ATECC_X0, ADA_Y0, ATECC_X0 + ADA_W, ADA_Y0 + ADA_H)
    b.silk_texts.append(SilkText("B.SilkS", "ATECC608B",    ATECC_X0 + ADA_W / 2.0, ADA_Y0 + 13.4, 1.0))
    b.silk_texts.append(SilkText("B.SilkS", "SE #3 - 0X60", ATECC_X0 + ADA_W / 2.0, ADA_Y0 + 10.4, 1.0))

    atecc_pins = [
        ("1", 8.89,  "+3V3",    "VCC"),
        ("2", 11.43, "GND",     "GND"),
        ("3", 13.97, "I2C_SCL", "SCL"),
        ("4", 16.51, "I2C_SDA", "SDA"),
    ]
    for num, xloc, net, lbl in atecc_pins:
        px = ATECC_X0 + (ADA_W - xloc)  # 50.51, 47.97, 45.43, 42.89
        py = ADA_Y0 + 2.54              # 94.04
        b.pads.append(Pad("U_ATECC", num, px, py, net, 1.0, 1.65, 1.65, "rect" if num == "1" else "circle"))
        b.silk_texts.append(SilkText("B.SilkS", lbl, px, py + 3.2, 1.0, 90.0))

    # --- BACK: 3-pin Debug UART Header (J_UART: 1=TX/PA9, 2=RX/PA10, 3=GND) ---
    uart_x = 9.00
    for idx, (num, net, lbl) in enumerate([("1", "UART_TX", "TX"), ("2", "UART_RX", "RX"), ("3", "GND", "GND")]):
        py = 14.10 + idx * 2.54
        b.pads.append(Pad("J_UART", num, uart_x, py, net, 1.0, 1.65, 1.65, "rect" if num == "1" else "circle"))
        b.silk_texts.append(SilkText("B.SilkS", lbl, uart_x - 3.8, py, 1.0))
    b.silk_texts.append(SilkText("B.SilkS", "UART", uart_x, 11.0, 1.0))

    # --- BACK: 2x 0805 Decoupling Capacitors (recommend 10uF on C1 near LCD/TROPIC + 100nF on C2 near SEs) ---
    # Both GND vias are offset cleanly OUTSIDE pads (zero via-in-pad!).
    b.pads.append(Pad("C1", "1", 49.0, 56.0, "+3V3", 0.0, 1.3, 1.1, "rect", "B.Cu"))
    b.pads.append(Pad("C1", "2", 49.0, 58.0, "GND",  0.0, 1.3, 1.1, "rect", "B.Cu"))
    b.silk_texts.append(SilkText("B.SilkS", "C1 10U", 49.0, 53.6, 1.0))

    b.pads.append(Pad("C2", "1", 32.0, 94.0, "+3V3", 0.0, 1.3, 1.1, "rect", "B.Cu"))
    b.pads.append(Pad("C2", "2", 32.0, 96.0, "GND",  0.0, 1.3, 1.1, "rect", "B.Cu"))
    b.silk_texts.append(SilkText("B.SilkS", "C2 100N", 32.0, 100.8, 1.0))

    # =========================================================================
    # 4. EXPLICIT PLANAR ROUTING (F.Cu = vertical corridors, B.Cu = horizontal)
    # =========================================================================
    def P(ref: str, num: str) -> Tuple[float, float]:
        p = b.pad(ref, num)
        return (p.x, p.y)

    # --- A. LCD SPI1 + Control Signals (6 nets, U_MCU_P1 @ X=39.62 -> J_LCD.3..8) ---
    # Open gap between SW2 & SW3 (X=30.6..32.4) carries SCL, SDA, RST on F.Cu.
    # Open center of SW3 (X=36.0..37.6) carries DC, CS, BL on F.Cu (keeps LCD_BL >1.0mm clear of WeAct P1 hand-solder pads!).
    lcd_routes = [
        ("LCD_SCL", "10", "3", 30.60, 52.00),
        ("LCD_SDA", "8",  "4", 31.50, 52.80),
        ("LCD_RST", "6",  "5", 32.40, 53.60),
        ("LCD_DC",  "7",  "6", 36.00, 53.60),
        ("LCD_CS",  "11", "7", 36.80, 52.80),
        ("LCD_BL",  "4",  "8", 37.60, 52.00),
    ]
    for net, p1n, lcdn, lx, hy in lcd_routes:
        x0, y0 = P("U_MCU_P1", p1n)
        x1, y1 = P("J_LCD", lcdn)
        b.route(net, "B.Cu", [(x0, y0), (lx, y0)])
        b.via(net, lx, y0)
        b.route(net, "F.Cu", [(lx, y0), (lx, hy), (x1, hy), (x1, y1)])

    # --- B. TROPIC01 SPI2 (4 nets, U_MCU_P2.1..4 @ X=24.38 -> U_TR01_H1.3..6 @ Y=62.77) ---
    # Runs straight up open center of SW1 (X=13.0..15.7) on F.Cu, completely clear of J_LCD.1 (23.11),
    # then hops onto B.Cu at Y=58.4..60.8 straight into U_TR01_H1.6..3 (zero crossings!).
    spi2_routes = [
        ("TR01_MOSI", "4", "6", 15.70, 60.80),
        ("TR01_MISO", "3", "5", 14.80, 60.00),
        ("TR01_SCK",  "2", "4", 13.90, 59.20),
        ("TR01_CS",   "1", "3", 13.00, 58.40),
    ]
    for net, p2n, trn, rx, by in spi2_routes:
        x0, y0 = P("U_MCU_P2", p2n)
        x1, y1 = P("U_TR01_H1", trn)
        b.route(net, "B.Cu", [(x0, y0), (rx, y0)])
        b.via(net, rx, y0)
        b.route(net, "F.Cu", [(rx, y0), (rx, by)])
        b.via(net, rx, by)
        b.route(net, "B.Cu", [(rx, by), (x1, by), (x1, y1)])

    # --- C. I2C1 Bus (U_MCU_P2.14=SCL, P2.15=SDA -> OPTIGA + ATECC @ Y=94.04) ---
    # Runs up LEFT of SW1 (X=8.2 & 9.1) on F.Cu, then across at Y=89.4 / 90.5 (above +3V3 B.Cu bus @ 88.0!).
    x_sda0, y_sda0 = P("U_MCU_P2", "15")
    x_scl0, y_scl0 = P("U_MCU_P2", "14")
    x_atc_sda, y_atc_sda = P("U_ATECC", "4")
    x_atc_scl, y_atc_scl = P("U_ATECC", "3")
    x_opt_sda, y_opt_sda = P("U_OPTG", "4")
    x_opt_scl, y_opt_scl = P("U_OPTG", "3")

    b.route("I2C_SDA", "B.Cu", [(x_sda0, y_sda0), (9.10, y_sda0)])
    b.via("I2C_SDA", 9.10, y_sda0)
    b.route("I2C_SDA", "F.Cu", [(9.10, y_sda0), (9.10, 89.40), (x_atc_sda, 89.40)])
    b.via("I2C_SDA", x_opt_sda, 89.40)
    b.route("I2C_SDA", "B.Cu", [(x_opt_sda, 89.40), (x_opt_sda, y_opt_sda)])
    b.via("I2C_SDA", x_atc_sda, 89.40)
    b.route("I2C_SDA", "B.Cu", [(x_atc_sda, 89.40), (x_atc_sda, y_atc_sda)])

    b.route("I2C_SCL", "B.Cu", [(x_scl0, y_scl0), (8.20, y_scl0)])
    b.via("I2C_SCL", 8.20, y_scl0)
    b.route("I2C_SCL", "F.Cu", [(8.20, y_scl0), (8.20, 90.50), (x_atc_scl, 90.50)])
    b.via("I2C_SCL", x_opt_scl, 90.50)
    b.route("I2C_SCL", "B.Cu", [(x_opt_scl, 90.50), (x_opt_scl, y_opt_scl)])
    b.via("I2C_SCL", x_atc_scl, 90.50)
    b.route("I2C_SCL", "B.Cu", [(x_atc_scl, 90.50), (x_atc_scl, y_atc_scl)])

    # --- D. 4x Tactile Buttons (GPIO on bottom row Y=41.75) ---
    # BTN_LEFT (P1.14 @ 39.62, 34.42 -> SW1.4/3 @ 17.25/10.75, 41.75)
    p1_14 = P("U_MCU_P1", "14")
    b.route("BTN_LEFT", "B.Cu", [p1_14, (28.0, p1_14[1]), (28.0, 39.0), (17.25, 39.0), P("SW1", "4"), P("SW1", "3")])

    # BTN_RIGHT (P1.13 @ 39.62, 31.88 -> SW2.4/3 @ 29.25/22.75, 41.75)
    p1_13 = P("U_MCU_P1", "13")
    b.route("BTN_RIGHT", "B.Cu", [p1_13, (29.25, p1_13[1])])
    b.via("BTN_RIGHT", 29.25, p1_13[1])
    b.route("BTN_RIGHT", "F.Cu", [(29.25, p1_13[1]), (29.25, 40.0)])
    b.via("BTN_RIGHT", 29.25, 40.0)
    b.route("BTN_RIGHT", "B.Cu", [(29.25, 40.0), P("SW2", "4"), P("SW2", "3")])

    # BTN_REJECT (P1.12 @ 39.62, 29.34 -> SW3.3/4 @ 34.75/41.25, 41.75)
    p1_12 = P("U_MCU_P1", "12")
    b.route("BTN_REJECT", "B.Cu", [p1_12, (34.75, p1_12[1])])
    b.via("BTN_REJECT", 34.75, p1_12[1])
    b.route("BTN_REJECT", "F.Cu", [(34.75, p1_12[1]), (34.75, 40.0)])
    b.via("BTN_REJECT", 34.75, 40.0)
    b.route("BTN_REJECT", "B.Cu", [(34.75, 40.0), P("SW3", "3"), P("SW3", "4")])

    # BTN_APPROVE (P2.5 @ 24.38, 11.56 -> SW4.3/4 @ 46.75/53.25, 41.75)
    p2_5 = P("U_MCU_P2", "5")
    b.route("BTN_APPROVE", "B.Cu", [p2_5, (33.5, p2_5[1]), (33.5, 12.83), (46.75, 12.83)])
    b.via("BTN_APPROVE", 46.75, 12.83)
    b.route("BTN_APPROVE", "F.Cu", [(46.75, 12.83), (46.75, 40.0)])
    b.via("BTN_APPROVE", 46.75, 40.0)
    b.route("BTN_APPROVE", "B.Cu", [(46.75, 40.0), P("SW4", "3"), P("SW4", "4")])

    # --- E. Debug UART (direct short horizontal B.Cu stubs from P2.6/P2.7 to J_UART) ---
    b.route("UART_TX", "B.Cu", [P("U_MCU_P2", "6"), P("J_UART", "1")])
    b.route("UART_RX", "B.Cu", [P("U_MCU_P2", "7"), P("J_UART", "2")])

    # --- F. +3V3 Power Distribution (0.60mm wide, low drop, well clear of MH2!) ---
    p1_3 = P("U_MCU_P1", "3")
    lcd_vcc = P("J_LCD", "2")
    tr_vcc = P("U_TR01_H1", "7")
    opt_vcc = P("U_OPTG", "1")
    atc_vcc = P("U_ATECC", "1")
    c1_vcc = P("C1", "1")
    c2_vcc = P("C2", "1")

    # Main +3V3 trunk on B.Cu @ X=56.0 (clears entire squared MH2 corner pier [55.3..64, 0..8.8] by >1.5mm!)
    b.route("+3V3", "B.Cu", [p1_3, (52.5, p1_3[1]), (52.5, 10.5), (56.0, 13.0), (56.0, 88.0)])
    # Feed LCD VCC + C1.1 on B.Cu at Y=50.5 (above SW1..SW4 @ 46.25, below J_LCD @ 56.00)
    b.route("+3V3", "B.Cu", [(56.0, 50.5), (lcd_vcc[0], 50.5), lcd_vcc])
    b.route("+3V3", "B.Cu", [(56.0, 56.0), c1_vcc])
    # Short F.Cu hop from J_LCD.2 (25.65, 56.00) straight to U_TR01_H1.7 (16.885, 62.77) — clears H1 pads cleanly!
    b.route("+3V3", "F.Cu", [lcd_vcc, (lcd_vcc[0], 60.50), (tr_vcc[0], 60.50), tr_vcc])
    # Feed OPTIGA + C2.1 + ATECC on B.Cu at Y=88.0 (strictly below I2C vias @ 89.4/90.5 -> zero crossings!)
    b.route("+3V3", "B.Cu", [(56.0, 88.0), (atc_vcc[0], 88.0), (c2_vcc[0], 88.0), (opt_vcc[0], 88.0), opt_vcc])
    b.route("+3V3", "B.Cu", [(atc_vcc[0], 88.0), atc_vcc])
    b.route("+3V3", "B.Cu", [(c2_vcc[0], 88.0), c2_vcc])

    # --- G. Low-Impedance GND Backbone Mesh (0.80mm wide, short return paths everywhere!) ---
    p1_2 = P("U_MCU_P1", "2")
    lcd_gnd = P("J_LCD", "1")
    tr_gnd1 = P("U_TR01_H1", "8")
    tr_gnd2 = P("U_TR01_H2", "8")
    opt_gnd = P("U_OPTG", "2")
    atc_gnd = P("U_ATECC", "2")
    ju_gnd = P("J_UART", "3")
    c1_gnd = P("C1", "2")
    c2_gnd = P("C2", "2")

    # 1. Direct center-right F.Cu GND trunk straight up X=43.5 from U_MCU_P1.2 to SW3/SW4 bus!
    b.route("GND", "F.Cu", [p1_2, (43.5, p1_2[1]), (43.5, 46.25)])
    b.via("GND", 43.5, 46.25)

    # 2. Right F.Cu GND spine (X=58.2, jogging around entire squared MH2 pier [55.3..64, 0..8.8] with >1.5mm margin!),
    #    Top F.Cu GND bus (Y=98.2), and Left F.Cu GND spine (X=5.8) with explicit junction vertices!
    b.route("GND", "F.Cu", [(43.5, p1_2[1]), (52.5, p1_2[1]), (52.5, 11.2), (58.2, 14.5), (58.2, 46.25), (58.2, 59.5), (58.2, 98.2),
                            (atc_gnd[0], 98.2), (32.0, 98.2), (opt_gnd[0], 98.2),
                            (5.8, 98.2), (5.8, tr_gnd2[1]), (5.8, tr_gnd1[1]), (5.8, 46.25), (5.8, ju_gnd[1]), ju_gnd])
    b.route("GND", "F.Cu", [(atc_gnd[0], 98.2), atc_gnd])
    b.route("GND", "F.Cu", [(opt_gnd[0], 98.2), opt_gnd])

    # 3. Switch top-row GND bus (B.Cu, Y=46.25) tied to Left spine (5.8), Center trunk (43.5),
    #    and SW4.2 bridged on F.Cu across to Right spine (58.2) (clears +3V3 B.Cu @ X=56.0!)
    b.route("GND", "B.Cu", [(5.8, 46.25), P("SW1", "1"), P("SW1", "2"), P("SW2", "1"), P("SW2", "2"),
                            P("SW3", "1"), P("SW3", "2"), (43.5, 46.25), P("SW4", "1"), P("SW4", "2")])
    b.via("GND", 5.8, 46.25)
    b.route("GND", "F.Cu", [P("SW4", "2"), (58.2, 46.25)])

    # 4. Short direct LCD GND (J_LCD.1 -> SW2.1 on F.Cu, only 9.8mm to the triple-anchored GND bus!)
    b.route("GND", "F.Cu", [lcd_gnd, (lcd_gnd[0], 48.0), P("SW2", "1")])

    # 5. TROPIC01 both GND pins (H1.8 & H2.8) tied on B.Cu to Left GND spine (X=5.8) (clears I2C on F.Cu!),
    #    plus direct short B.Cu bridge from H2.8 up to U_OPTG.2 (clears H2 pads, I2C vias @ 14.76/17.30, and +3V3 @ 22.38!)
    b.route("GND", "B.Cu", [tr_gnd1, (5.8, tr_gnd1[1])])
    b.via("GND", 5.8, tr_gnd1[1])
    b.route("GND", "B.Cu", [tr_gnd2, (5.8, tr_gnd2[1])])
    b.via("GND", 5.8, tr_gnd2[1])
    b.route("GND", "B.Cu", [tr_gnd1, tr_gnd2])
    b.route("GND", "B.Cu", [tr_gnd2, (tr_gnd2[0], 87.50), (opt_gnd[0], 87.50), opt_gnd])

    # 6. C1.2 GND -> offset via at (49.0, 59.5) (NO via-in-pad!) -> F.Cu right spine (58.2, 59.5)
    b.route("GND", "B.Cu", [c1_gnd, (49.0, 59.5)])
    b.via("GND", 49.0, 59.5)
    b.route("GND", "F.Cu", [(49.0, 59.5), (58.2, 59.5)])

    # 7. C2.2 GND -> offset via at (32.0, 98.2) (NO via-in-pad!) -> Top F.Cu GND bus (32.0, 98.2)
    b.route("GND", "B.Cu", [c2_gnd, (32.0, 98.2)])
    b.via("GND", 32.0, 98.2)

    return b


# =============================================================================
# 5. STRICT AUTOMATED ELECTRICAL, MECHANICAL & DFM DRC VERIFIER
# =============================================================================
def seg_point_dist(px: float, py: float, x1: float, y1: float, x2: float, y2: float) -> float:
    dx, dy = x2 - x1, y2 - y1
    l2 = dx * dx + dy * dy
    if l2 < 1e-12:
        return math.hypot(px - x1, py - y1)
    t = max(0.0, min(1.0, ((px - x1) * dx + (py - y1) * dy) / l2))
    return math.hypot(px - (x1 + t * dx), py - (y1 + t * dy))


def seg_seg_dist(a1, a2, b1, b2) -> float:
    def ccw(p1, p2, p3):
        return (p3[1] - p1[1]) * (p2[0] - p1[0]) - (p2[1] - p1[1]) * (p3[0] - p1[0])

    d1, d2 = ccw(a1, a2, b1), ccw(a1, a2, b2)
    d3, d4 = ccw(b1, b2, a1), ccw(b1, b2, a2)
    if ((d1 > 0 and d2 < 0) or (d1 < 0 and d2 > 0)) and ((d3 > 0 and d4 < 0) or (d3 < 0 and d4 > 0)):
        return 0.0
    return min(
        seg_point_dist(a1[0], a1[1], b1[0], b1[1], b2[0], b2[1]),
        seg_point_dist(a2[0], a2[1], b1[0], b1[1], b2[0], b2[1]),
        seg_point_dist(b1[0], b1[1], a1[0], a1[1], a2[0], a2[1]),
        seg_point_dist(b2[0], b2[1], a1[0], a1[1], a2[0], a2[1]),
    )


def run_drc(b: Board) -> Tuple[List[str], Dict[str, float]]:
    errors: List[str] = []
    stats: Dict[str, float] = {"min_cu_clear": 999.0, "min_mask_bridge": 999.0, "max_gnd_return_mm": 0.0}

    # 1. Mechanical bounding box overlaps (same side)
    for i in range(len(b.boxes)):
        for j in range(i + 1, len(b.boxes)):
            a, c = b.boxes[i], b.boxes[j]
            if a.side != c.side:
                continue
            if a.x0 < c.x1 and a.x1 > c.x0 and a.y0 < c.y1 and a.y1 > c.y0:
                errors.append(f"MECH OVERLAP ({a.side}): {a.ref} overlaps {c.ref}")

    # 2. Pad-to-pad clearance & Matte Black soldermask bridge check
    for i in range(len(b.pads)):
        for j in range(i + 1, len(b.pads)):
            p1, p2 = b.pads[i], b.pads[j]
            if p1.layers != "ALL" and p2.layers != "ALL" and p1.layers != p2.layers:
                continue
            d_cu = math.hypot(p1.x - p2.x, p1.y - p2.y) - (max(p1.size_x, p1.size_y) + max(p2.size_x, p2.size_y)) / 2.0
            d_mask = d_cu - MASK_EXP
            if d_mask < stats["min_mask_bridge"]:
                stats["min_mask_bridge"] = d_mask
            if d_mask < MIN_MASK_BRIDGE:
                errors.append(f"MASK BRIDGE {d_mask:.3f}mm (< {MIN_MASK_BRIDGE}mm): {p1.ref}.{p1.num} vs {p2.ref}.{p2.num}")
            if p1.net == p2.net:
                continue
            if d_cu < stats["min_cu_clear"]:
                stats["min_cu_clear"] = d_cu
            if d_cu < MIN_CLEARANCE:
                errors.append(f"PAD-PAD CLEARANCE {d_cu:.3f}mm: {p1.ref}.{p1.num}({p1.net}) vs {p2.ref}.{p2.num}({p2.net})")

    # 3. Zero-length trace check & segment flattening
    segs: List[Tuple[str, str, float, Tuple[float, float], Tuple[float, float]]] = []
    for tr in b.traces:
        for k in range(len(tr.pts) - 1):
            p1, p2 = tr.pts[k], tr.pts[k + 1]
            if math.hypot(p2[0] - p1[0], p2[1] - p1[1]) < 0.01:
                errors.append(f"ZERO-LENGTH TRACE ({tr.layer}): net {tr.net} @ {p1}")
                continue
            segs.append((tr.net, tr.layer, tr.width, p1, p2))

    # 4. Trace-to-pad, trace-to-via, trace-to-hole keepout & board edge check
    for net, layer, w, p1, p2 in segs:
        for px, py in (p1, p2):
            edge_d = min(px, BOARD_W - px, py, BOARD_H - py) - w / 2.0
            if edge_d < 0.50:
                errors.append(f"TRACE-EDGE {edge_d:.3f}mm ({layer}): net {net} @ ({px:.2f},{py:.2f})")
        for pad in b.pads:
            if pad.net == net:
                continue
            if pad.layers != "ALL" and pad.layers != layer:
                continue
            d = seg_point_dist(pad.x, pad.y, p1[0], p1[1], p2[0], p2[1]) - (w / 2.0 + max(pad.size_x, pad.size_y) / 2.0)
            if d < stats["min_cu_clear"]:
                stats["min_cu_clear"] = d
            if d < MIN_CLEARANCE:
                errors.append(f"TRACE-PAD CLEARANCE {d:.3f}mm ({layer}): net {net} {p1}->{p2} vs {pad.ref}.{pad.num}({pad.net})")
        for v in b.vias:
            if v.net == net:
                continue
            d = seg_point_dist(v.x, v.y, p1[0], p1[1], p2[0], p2[1]) - (w / 2.0 + v.dia / 2.0)
            if d < stats["min_cu_clear"]:
                stats["min_cu_clear"] = d
            if d < MIN_CLEARANCE:
                errors.append(f"TRACE-VIA CLEARANCE {d:.3f}mm ({layer}): net {net} vs via({v.net}) @ ({v.x:.2f},{v.y:.2f})")
        for h in b.holes:
            d_center = seg_point_dist(h.x, h.y, p1[0], p1[1], p2[0], p2[1]) - w / 2.0
            if d_center < h.keepout_r:
                errors.append(f"TRACE-HOLE KEEPOUT {d_center:.3f}mm (< {h.keepout_r}mm) ({layer}): net {net} vs {h.ref}")

    # 5. Trace-to-trace clearance (same layer, different nets)
    for i in range(len(segs)):
        n1, l1, w1, a1, a2 = segs[i]
        for j in range(i + 1, len(segs)):
            n2, l2, w2, b1, b2 = segs[j]
            if l1 != l2 or n1 == n2:
                continue
            d = seg_seg_dist(a1, a2, b1, b2) - (w1 + w2) / 2.0
            if d < stats["min_cu_clear"]:
                stats["min_cu_clear"] = d
            if d < MIN_CLEARANCE:
                errors.append(f"TRACE-TRACE CLEARANCE {d:.3f}mm ({l1}): {n1} {a1}->{a2} vs {n2} {b1}->{b2}")

    # 6. Via checks: no via-in-pad (even same net!), clearances, hole keepout
    for v in b.vias:
        for pad in b.pads:
            d_c = math.hypot(v.x - pad.x, v.y - pad.y)
            if pad.drill == 0.0 and d_c < (v.dia / 2.0 + max(pad.size_x, pad.size_y) / 2.0 + 0.15):
                errors.append(f"VIA-IN-SMD-PAD: via({v.net})@({v.x:.2f},{v.y:.2f}) too close to {pad.ref}.{pad.num}")
            if pad.net == v.net:
                continue
            d = d_c - (v.dia / 2.0 + max(pad.size_x, pad.size_y) / 2.0)
            if d < stats["min_cu_clear"]:
                stats["min_cu_clear"] = d
            if d < MIN_CLEARANCE:
                errors.append(f"VIA-PAD CLEARANCE {d:.3f}mm: via({v.net})@({v.x:.2f},{v.y:.2f}) vs {pad.ref}.{pad.num}({pad.net})")
        for h in b.holes:
            d_center = math.hypot(v.x - h.x, v.y - h.y) - v.dia / 2.0
            if d_center < h.keepout_r:
                errors.append(f"VIA-HOLE KEEPOUT {d_center:.3f}mm: via({v.net}) vs {h.ref}")

    for i in range(len(b.vias)):
        for j in range(i + 1, len(b.vias)):
            v1, v2 = b.vias[i], b.vias[j]
            if v1.net == v2.net:
                continue
            d = math.hypot(v1.x - v2.x, v1.y - v2.y) - (v1.dia + v2.dia) / 2.0
            if d < stats["min_cu_clear"]:
                stats["min_cu_clear"] = d
            if d < MIN_CLEARANCE:
                errors.append(f"VIA-VIA CLEARANCE {d:.3f}mm: {v1.net} vs {v2.net}")

    # 7. Pad-to-NPTH hole keepout & board edge check
    for pad in b.pads:
        edge_d = min(pad.x, BOARD_W - pad.x, pad.y, BOARD_H - pad.y) - max(pad.size_x, pad.size_y) / 2.0
        if edge_d < 0.50:
            errors.append(f"PAD-EDGE {edge_d:.3f}mm: {pad.ref}.{pad.num}")
        for h in b.holes:
            d_center = math.hypot(pad.x - h.x, pad.y - h.y) - max(pad.size_x, pad.size_y) / 2.0
            if d_center < h.keepout_r:
                errors.append(f"PAD-HOLE KEEPOUT {d_center:.3f}mm: {pad.ref}.{pad.num} vs {h.ref}")

    # 8. Full Net Connectivity + Dijkstra GND Return-Path Length Check
    nets: Dict[str, List[Pad]] = {}
    for p in b.pads:
        if p.net.startswith("NC_"):
            continue
        nets.setdefault(p.net, []).append(p)

    for net, npads in sorted(nets.items()):
        if len(npads) < 2:
            continue
        nodes: List[Tuple[str, float, float]] = []
        adj: List[List[Tuple[int, float]]] = []

        def add_node(layer: str, x: float, y: float) -> int:
            for idx, (nl, nx, ny) in enumerate(nodes):
                if nl == layer and math.hypot(nx - x, ny - y) < 0.08:
                    return idx
            nodes.append((layer, x, y))
            adj.append([])
            return len(nodes) - 1

        def connect(u: int, v: int, dist: float):
            adj[u].append((v, dist))
            adj[v].append((u, dist))

        pad_nodes = []
        for p in npads:
            if p.layers == "ALL":
                u = add_node("F.Cu", p.x, p.y)
                v = add_node("B.Cu", p.x, p.y)
                connect(u, v, 0.0)
                pad_nodes.append(u)
            else:
                u = add_node(p.layers, p.x, p.y)
                pad_nodes.append(u)

        for v in b.vias:
            if v.net == net:
                u1 = add_node("F.Cu", v.x, v.y)
                u2 = add_node("B.Cu", v.x, v.y)
                connect(u1, u2, 0.0)

        net_segs = [(l, p1, p2) for (nn, l, _, p1, p2) in segs if nn == net]
        for l, p1, p2 in net_segs:
            u = add_node(l, p1[0], p1[1])
            v = add_node(l, p2[0], p2[1])
            connect(u, v, math.hypot(p2[0] - p1[0], p2[1] - p1[1]))

        # Connect T-junction nodes lying along segments
        for idx in range(len(nodes)):
            nl, nx, ny = nodes[idx]
            for l, p1, p2 in net_segs:
                if l != nl:
                    continue
                if seg_point_dist(nx, ny, p1[0], p1[1], p2[0], p2[1]) < 0.08:
                    u = add_node(l, p1[0], p1[1])
                    v = add_node(l, p2[0], p2[1])
                    connect(idx, u, math.hypot(nx - p1[0], ny - p1[1]))
                    connect(idx, v, math.hypot(nx - p2[0], ny - p2[1]))

        # Dijkstra from first pad (or U_MCU_P1.2 for GND)
        start_idx = 0
        if net == "GND":
            for k, p in enumerate(npads):
                if p.ref == "U_MCU_P1" and p.num == "2":
                    start_idx = k
                    break
        import heapq
        dist_map = [float("inf")] * len(nodes)
        dist_map[pad_nodes[start_idx]] = 0.0
        pq = [(0.0, pad_nodes[start_idx])]
        while pq:
            dcur, u = heapq.heappop(pq)
            if dcur > dist_map[u]:
                continue
            for nxt, wlen in adj[u]:
                nd = dcur + wlen
                if nd < dist_map[nxt]:
                    dist_map[nxt] = nd
                    heapq.heappush(pq, (nd, nxt))

        missing = [npads[k] for k, pn in enumerate(pad_nodes) if math.isinf(dist_map[pn])]
        if missing:
            names = ", ".join(f"{m.ref}.{m.num}" for m in missing)
            errors.append(f"UNROUTED NET {net}: disconnected pads [{names}]")
        elif net == "GND":
            p0 = npads[start_idx]
            for k, p in enumerate(npads):
                d_gnd = dist_map[pad_nodes[k]]
                manh = abs(p.x - p0.x) + abs(p.y - p0.y)
                if d_gnd > stats["max_gnd_return_mm"]:
                    stats["max_gnd_return_mm"] = d_gnd
                limit = max(120.0, 1.45 * manh)
                if d_gnd > limit:
                    errors.append(f"LONG GND RETURN {d_gnd:.1f}mm (> {limit:.1f}mm, manhattan={manh:.1f}mm): {p.ref}.{p.num}")

    # 9. No orphan vias (every via connects copper on BOTH F.Cu & B.Cu)
    for v in b.vias:
        for lyr in ("F.Cu", "B.Cu"):
            has_seg = any(
                nn == v.net and ll == lyr and seg_point_dist(v.x, v.y, p1[0], p1[1], p2[0], p2[1]) < 0.08
                for (nn, ll, _, p1, p2) in segs
            )
            has_pad = any(
                p.net == v.net and (p.layers == "ALL" or p.layers == lyr) and math.hypot(p.x - v.x, p.y - v.y) < 0.08
                for p in b.pads
            )
            if not (has_seg or has_pad):
                errors.append(f"ORPHAN VIA ({lyr}): via({v.net}) @ ({v.x:.2f},{v.y:.2f})")

    # 10. Silkscreen font completeness, JLCPCB >= 1.00mm text height, and 0 stroke-over-mask-opening check
    for st in b.silk_texts:
        if st.size < 1.00:
            errors.append(f"SMALL SILK TEXT {st.size:.2f}mm (< 1.00mm): '{st.text}'")
        for ch in st.text.upper():
            if ch != " " and ch not in GERBER_FONT:
                errors.append(f"MISSING SILK GLYPH '{ch}' in '{st.text}'")
        # Check every rendered text stroke against same-side pad mask openings
        mirror = (st.layer == "B.SilkS")
        txt = st.text.upper()
        sc = st.size / 6.0
        adv = 5.4 * sc
        total_w = len(txt) * adv - 1.4 * sc
        rad = math.radians(st.angle)
        ca, sa = math.cos(rad), math.sin(rad)
        for idx, ch in enumerate(txt):
            strokes = GERBER_FONT.get(ch)
            if not strokes:
                continue
            x_off = -total_w / 2.0 + idx * adv
            for poly in strokes:
                pts_r = []
                for gx, gy in poly:
                    lx = x_off + gx * sc
                    ly = (gy - 3.0) * sc
                    rx_l = lx * ca - ly * sa
                    ry_l = lx * sa + ly * ca
                    if mirror:
                        rx_l = -rx_l
                    pts_r.append((st.x + rx_l, st.y + ry_l))
                for k in range(len(pts_r) - 1):
                    a1, a2 = pts_r[k], pts_r[k + 1]
                    for pad in b.pads:
                        if pad.layers != "ALL" and ((st.layer == "F.SilkS" and pad.layers != "F.Cu") or (st.layer == "B.SilkS" and pad.layers != "B.Cu")):
                            continue
                        d = seg_point_dist(pad.x, pad.y, a1[0], a1[1], a2[0], a2[1]) - (max(pad.size_x, pad.size_y) / 2.0 + MASK_EXP / 2.0 + 0.08)
                        if d < 0.0:
                            errors.append(f"SILK-TEXT OVER PAD ({st.layer}): '{st.text}' hits {pad.ref}.{pad.num} ({d:.3f}mm)")
                            break

    return errors, stats


# =============================================================================
# 6. KICAD 8/9/10 EXPORTERS (.kicad_pro, .kicad_sch, .kicad_pcb)
# =============================================================================
def kicad_uuid(seed: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_DNS, f"ironbond-v2-roomy:{seed}"))


def rounded_rect_pts(w: float, h: float, r: float, segs_per_corner: int = 8) -> List[Tuple[float, float]]:
    pts = []
    corners = [
        (w - r, r, -math.pi / 2, 0.0),
        (w - r, h - r, 0.0, math.pi / 2),
        (r, h - r, math.pi / 2, math.pi),
        (r, r, math.pi, 3 * math.pi / 2),
    ]
    for cx, cy, a0, a1 in corners:
        for k in range(segs_per_corner + 1):
            a = a0 + (a1 - a0) * k / segs_per_corner
            pts.append((cx + r * math.cos(a), cy + r * math.sin(a)))
    return pts


def ky(y: float) -> float:
    return BOARD_H - y


def export_kicad_pro(out_dir: Path):
    pro = {
        "board": {
            "design_settings": {
                "rules": {
                    "min_clearance": 0.20,
                    "min_track_width": 0.20,
                    "min_via_annular_width": 0.15,
                    "min_via_diameter": 0.60,
                }
            }
        },
        "meta": {"filename": "ironbond-v2.kicad_pro", "version": 1},
        "sheets": [[kicad_uuid("root-sch"), "Root"]],
    }
    (out_dir / "ironbond-v2.kicad_pro").write_text(json.dumps(pro, indent=2) + "\n")


def export_kicad_pcb(b: Board, out_dir: Path):
    net_names = [""] + sorted({p.net for p in b.pads if not p.net.startswith("NC_")} | {t.net for t in b.traces})
    net_id = {n: i for i, n in enumerate(net_names)}

    lines: List[str] = [
        '(kicad_pcb (version 20240108) (generator "ironbond-v2-gen") (generator_version "2.1")',
        '  (general (thickness 1.6) (legacy_teardrops no))',
        '  (paper "A4")',
        '  (layers',
        '    (0 "F.Cu" signal)',
        '    (31 "B.Cu" signal)',
        '    (36 "B.SilkS" user "B.Silkscreen")',
        '    (37 "F.SilkS" user "F.Silkscreen")',
        '    (38 "B.Mask" user)',
        '    (39 "F.Mask" user)',
        '    (44 "Edge.Cuts" user)',
        '    (48 "B.Fab" user)',
        '    (49 "F.Fab" user)',
        '  )',
        '  (setup (pad_to_mask_clearance 0.05) (allow_soldermask_bridges_in_footprints no))',
    ]
    for i, n in enumerate(net_names):
        lines.append(f'  (net {i} "{n}")')

    outline = rounded_rect_pts(BOARD_W, BOARD_H, CORNER_R, 12)
    for k in range(len(outline)):
        x1, y1 = outline[k]
        x2, y2 = outline[(k + 1) % len(outline)]
        lines.append(f'  (gr_line (start {x1:.3f} {ky(y1):.3f}) (end {x2:.3f} {ky(y2):.3f}) (stroke (width 0.1) (type default)) (layer "Edge.Cuts") (uuid "{kicad_uuid(f"edge-{k}")}"))')

    for idx, sl in enumerate(b.silk_lines):
        lines.append(f'  (gr_line (start {sl.x1:.3f} {ky(sl.y1):.3f}) (end {sl.x2:.3f} {ky(sl.y2):.3f}) (stroke (width {sl.width:.2f}) (type default)) (layer "{sl.layer}") (uuid "{kicad_uuid(f"sl-{idx}")}"))')
    for idx, st in enumerate(b.silk_texts):
        just = " (justify mirror)" if st.layer == "B.SilkS" else ""
        esc = st.text.replace('"', '\\"')
        lines.append(f'  (gr_text "{esc}" (at {st.x:.3f} {ky(st.y):.3f} {st.angle:.1f}) (layer "{st.layer}") (uuid "{kicad_uuid(f"st-{idx}")}") (effects (font (size {st.size:.2f} {st.size:.2f}) (thickness 0.15)){just}))')

    by_ref: Dict[str, List[Pad]] = {}
    for p in b.pads:
        by_ref.setdefault(p.ref, []).append(p)

    back_refs = {"U_MCU_P1", "U_MCU_P2", "U_TR01_H1", "U_TR01_H2", "U_OPTG", "U_ATECC", "J_UART", "C1", "C2"}
    for ref, plist in by_ref.items():
        fx, fy = plist[0].x, plist[0].y
        fp_layer = "B.Cu" if (ref in back_refs or all(p.layers == "B.Cu" for p in plist)) else "F.Cu"
        fab_layer = "B.Fab" if fp_layer == "B.Cu" else "F.Fab"
        lines.append(f'  (footprint "Ironbond:{ref}" (layer "{fp_layer}") (uuid "{kicad_uuid(f"fp-{ref}")}") (at {fx:.3f} {ky(fy):.3f})')
        lines.append(f'    (property "Reference" "{ref}" (at 0 -2) (layer "{fab_layer}") (uuid "{kicad_uuid(f"ref-{ref}")}") (effects (font (size 0.8 0.8) (thickness 0.12))))')
        for p in plist:
            dx = p.x - fx
            dy = ky(p.y) - ky(fy)
            nid = net_id.get(p.net, 0)
            nname = p.net if nid else ""
            if p.drill > 0:
                ptype = "thru_hole"
                lyrs = '"*.Cu" "*.Mask"'
                drill_s = f' (drill {p.drill:.2f})'
            else:
                ptype = "smd"
                mask = "F.Mask" if p.layers == "F.Cu" else "B.Mask"
                lyrs = f'"{p.layers}" "{mask}"'
                drill_s = ""
            lines.append(f'    (pad "{p.num}" {ptype} {p.shape} (at {dx:.3f} {dy:.3f}) (size {p.size_x:.2f} {p.size_y:.2f}){drill_s} (layers {lyrs}) (net {nid} "{nname}") (uuid "{kicad_uuid(f"pad-{ref}-{p.num}")}"))')
        lines.append('  )')

    for h in b.holes:
        lines.append(f'  (footprint "Ironbond:NPTH_{h.drill:.1f}" (layer "F.Cu") (uuid "{kicad_uuid(f"h-{h.ref}")}") (at {h.x:.3f} {ky(h.y):.3f})')
        lines.append(f'    (pad "" np_thru_hole circle (at 0 0) (size {h.drill:.2f} {h.drill:.2f}) (drill {h.drill:.2f}) (layers "*.Cu" "*.Mask") (uuid "{kicad_uuid(f"hp-{h.ref}")}"))')
        lines.append('  )')

    seg_i = 0
    for tr in b.traces:
        nid = net_id[tr.net]
        for k in range(len(tr.pts) - 1):
            x1, y1 = tr.pts[k]
            x2, y2 = tr.pts[k + 1]
            lines.append(f'  (segment (start {x1:.3f} {ky(y1):.3f}) (end {x2:.3f} {ky(y2):.3f}) (width {tr.width:.2f}) (layer "{tr.layer}") (net {nid}) (uuid "{kicad_uuid(f"seg-{seg_i}")}"))')
            seg_i += 1

    for idx, v in enumerate(b.vias):
        nid = net_id[v.net]
        lines.append(f'  (via (at {v.x:.3f} {ky(v.y):.3f}) (size {v.dia:.2f}) (drill {v.drill:.2f}) (layers "F.Cu" "B.Cu") (net {nid}) (uuid "{kicad_uuid(f"via-{idx}")}"))')

    # Keepout rule areas around MH1..MH4 (circumscribed >= 4.20mm radius) so KiCad GND zone refills preserve corner-boss clearance!
    for h in b.holes:
        r_poly = h.keepout_r / math.cos(math.pi / 24.0)
        lines.append(f'  (zone (net 0) (net_name "") (layers "F.Cu" "B.Cu") (uuid "{kicad_uuid(f"ko-{h.ref}")}")')
        lines.append('    (hatch edge 0.5)')
        lines.append('    (keepout (tracks not_allowed) (vias not_allowed) (pads not_allowed) (copperpour not_allowed) (footprints allowed))')
        lines.append('    (polygon (pts')
        for k in range(24):
            a = 2.0 * math.pi * k / 24.0
            lines.append(f'      (xy {h.x + r_poly * math.cos(a):.2f} {ky(h.y + r_poly * math.sin(a)):.2f})')
        lines.append('    ))')
        lines.append('  )')

    # Optional GND Copper Zones on BOTH layers in KiCad (explicit 0.80mm GND mesh already handles return current!)
    gnd_id = net_id["GND"]
    zone_pts = [(x + 0.5, y + 0.5) for (x, y) in rounded_rect_pts(BOARD_W - 1.0, BOARD_H - 1.0, CORNER_R - 0.5, 8)]
    for zl in ("F.Cu", "B.Cu"):
        lines.append(f'  (zone (net {gnd_id}) (net_name "GND") (layer "{zl}") (uuid "{kicad_uuid(f"zone-{zl}")}")')
        lines.append('    (hatch edge 0.5) (connect_pads (clearance 0.25)) (min_thickness 0.2)')
        lines.append('    (fill (thermal_gap 0.3) (thermal_bridge_width 0.35))')
        lines.append('    (polygon (pts')
        for x, y in zone_pts:
            lines.append(f'      (xy {x:.2f} {ky(y):.2f})')
        lines.append('    ))')
        lines.append('  )')

    lines.append(')')
    (out_dir / "ironbond-v2.kicad_pcb").write_text("\n".join(lines) + "\n")


def export_kicad_sch(b: Board, out_dir: Path):
    lines = [
        '(kicad_sch (version 20231120) (generator "ironbond-v2-gen") (generator_version "2.1")',
        f'  (uuid "{kicad_uuid("root-sch")}")',
        '  (paper "A3")',
        '  (title_block (title "Ironbond v2 Carrier PCB (Roomy)") (rev "2.1") (company "Ironbond"))',
    ]
    by_ref: Dict[str, List[Pad]] = {}
    for p in b.pads:
        by_ref.setdefault(p.ref, []).append(p)
    col_x = 30.0
    for idx, (ref, plist) in enumerate(by_ref.items()):
        x = col_x + (idx % 4) * 95.0
        y = 30.0 + (idx // 4) * 100.0
        lines.append(f'  (text "{ref}" (at {x:.1f} {y - 5.0:.1f} 0) (effects (font (size 2.0 2.0) bold)) (uuid "{kicad_uuid(f"sch-h-{ref}")}"))')
        for k, p in enumerate(plist):
            py = y + k * 3.81
            lines.append(f'  (global_label "{p.net}" (shape bidirectional) (at {x + 15.0:.2f} {py:.2f} 0) (effects (font (size 1.27 1.27))) (uuid "{kicad_uuid(f"sch-l-{ref}-{p.num}")}"))')
            lines.append(f'  (text "Pin {p.num}" (at {x:.2f} {py:.2f} 0) (effects (font (size 1.1 1.1))) (uuid "{kicad_uuid(f"sch-p-{ref}-{p.num}")}"))')
    lines.append(')')
    (out_dir / "ironbond-v2.kicad_sch").write_text("\n".join(lines) + "\n")


# =============================================================================
# 7. RS-274X GERBER + EXCELLON DRILL EXPORTERS (JLCPCB-READY!)
# =============================================================================
GERBER_FONT: Dict[str, List[List[Tuple[float, float]]]] = {
    "A": [[(0, 0), (0, 4), (2, 6), (4, 4), (4, 0)], [(0, 2.5), (4, 2.5)]],
    "B": [[(0, 0), (0, 6), (3, 6), (4, 5), (4, 3.5), (3, 3), (0, 3)], [(3, 3), (4, 2.5), (4, 1), (3, 0), (0, 0)]],
    "C": [[(4, 5), (3, 6), (1, 6), (0, 5), (0, 1), (1, 0), (3, 0), (4, 1)]],
    "D": [[(0, 0), (0, 6), (2.5, 6), (4, 4.5), (4, 1.5), (2.5, 0), (0, 0)]],
    "E": [[(4, 6), (0, 6), (0, 0), (4, 0)], [(0, 3), (3, 3)]],
    "F": [[(4, 6), (0, 6), (0, 0)], [(0, 3), (3, 3)]],
    "G": [[(4, 5), (3, 6), (1, 6), (0, 5), (0, 1), (1, 0), (3, 0), (4, 1), (4, 3), (2, 3)]],
    "H": [[(0, 0), (0, 6)], [(4, 0), (4, 6)], [(0, 3), (4, 3)]],
    "I": [[(1, 6), (3, 6)], [(2, 6), (2, 0)], [(1, 0), (3, 0)]],
    "J": [[(1, 6), (4, 6)], [(3, 6), (3, 1), (2, 0), (1, 0), (0, 1)]],
    "K": [[(0, 0), (0, 6)], [(4, 6), (0, 3), (4, 0)]],
    "L": [[(0, 6), (0, 0), (4, 0)]],
    "M": [[(0, 0), (0, 6), (2, 3), (4, 6), (4, 0)]],
    "N": [[(0, 0), (0, 6), (4, 0), (4, 6)]],
    "O": [[(1, 0), (3, 0), (4, 1), (4, 5), (3, 6), (1, 6), (0, 5), (0, 1), (1, 0)]],
    "P": [[(0, 0), (0, 6), (3, 6), (4, 5), (4, 4), (3, 3), (0, 3)]],
    "Q": [[(1, 0), (3, 0), (4, 1), (4, 5), (3, 6), (1, 6), (0, 5), (0, 1), (1, 0)], [(2.5, 1.5), (4, 0)]],
    "R": [[(0, 0), (0, 6), (3, 6), (4, 5), (4, 4), (3, 3), (0, 3)], [(2, 3), (4, 0)]],
    "S": [[(4, 5), (3, 6), (1, 6), (0, 5), (0, 4), (1, 3), (3, 3), (4, 2), (4, 1), (3, 0), (1, 0), (0, 1)]],
    "T": [[(0, 6), (4, 6)], [(2, 6), (2, 0)]],
    "U": [[(0, 6), (0, 1), (1, 0), (3, 0), (4, 1), (4, 6)]],
    "V": [[(0, 6), (2, 0), (4, 6)]],
    "W": [[(0, 6), (1, 0), (2, 3), (3, 0), (4, 6)]],
    "X": [[(0, 6), (4, 0)], [(4, 6), (0, 0)]],
    "Y": [[(0, 6), (2, 3), (4, 6)], [(2, 3), (2, 0)]],
    "Z": [[(0, 6), (4, 6), (0, 0), (4, 0)]],
    "0": [[(1, 0), (3, 0), (4, 1), (4, 5), (3, 6), (1, 6), (0, 5), (0, 1), (1, 0)], [(0.5, 1), (3.5, 5)]],
    "1": [[(1, 5), (2, 6), (2, 0)], [(1, 0), (3, 0)]],
    "2": [[(0, 5), (1, 6), (3, 6), (4, 5), (4, 4), (0, 0), (4, 0)]],
    "3": [[(0, 5), (1, 6), (3, 6), (4, 5), (4, 4), (2.5, 3), (4, 2), (4, 1), (3, 0), (1, 0), (0, 1)]],
    "4": [[(3, 0), (3, 6), (0, 2), (4, 2)]],
    "5": [[(4, 6), (0, 6), (0, 3.5), (3, 3.5), (4, 2.5), (4, 1), (3, 0), (1, 0), (0, 1)]],
    "6": [[(3, 6), (1, 6), (0, 5), (0, 1), (1, 0), (3, 0), (4, 1), (4, 2.5), (3, 3.5), (0, 3.5)]],
    "7": [[(0, 6), (4, 6), (1.5, 0)]],
    "8": [[(1, 3), (0, 4), (0, 5), (1, 6), (3, 6), (4, 5), (4, 4), (3, 3), (1, 3), (0, 2), (0, 1), (1, 0), (3, 0), (4, 1), (4, 2), (3, 3)]],
    "9": [[(4, 3), (1, 3), (0, 4), (0, 5), (1, 6), (3, 6), (4, 5), (4, 1), (3, 0), (1, 0)]],
    "-": [[(0.5, 3), (3.5, 3)]],
    ".": [[(1.8, 0.2), (2.2, 0.2)]],
    "<": [[(3.5, 5.5), (0.5, 3), (3.5, 0.5)]],
    ">": [[(0.5, 5.5), (3.5, 3), (0.5, 0.5)]],
    "(": [[(3, 6), (1.5, 4.5), (1.5, 1.5), (3, 0)]],
    ")": [[(1, 6), (2.5, 4.5), (2.5, 1.5), (1, 0)]],
    "#": [[(1, 0), (1, 6)], [(3, 0), (3, 6)], [(0, 2), (4, 2)], [(0, 4), (4, 4)]],
    "\"": [[(1.2, 6), (1.2, 4.5)], [(2.8, 6), (2.8, 4.5)]],
}


def gcoord(v: float) -> str:
    return str(int(round(v * 1_000_000)))


def write_gerber_layer(path: Path, title: str, apertures: Dict[int, str], ops: List[str]):
    out = [
        f"G04 Ironbond v2.1 Carrier PCB (Roomy) - {title}*",
        "%FSLAX46Y46*%",
        "%MOMM*%",
        "%LPD*%",
        "G01*",
    ]
    for dcode, defn in sorted(apertures.items()):
        out.append(f"%ADD{dcode}{defn}*%")
    out.extend(ops)
    out.append("M02*")
    path.write_text("\n".join(out) + "\n")


def export_gerbers(b: Board, gdir: Path):
    gdir.mkdir(parents=True, exist_ok=True)

    def make_copper(layer: str, filename: str):
        ap_map: Dict[str, int] = {}
        ap_defs: Dict[int, str] = {}
        ops: List[str] = []

        def get_ap(defn: str) -> int:
            if defn not in ap_map:
                code = 10 + len(ap_map)
                ap_map[defn] = code
                ap_defs[code] = defn
            return ap_map[defn]

        for p in b.pads:
            if p.layers != "ALL" and p.layers != layer:
                continue
            defn = f"R,{p.size_x:.4f}X{p.size_y:.4f}" if p.shape == "rect" else f"C,{p.size_x:.4f}"
            ops.append(f"D{get_ap(defn)}*")
            ops.append(f"X{gcoord(p.x)}Y{gcoord(p.y)}D03*")
        for v in b.vias:
            ops.append(f"D{get_ap(f'C,{v.dia:.4f}')}*")
            ops.append(f"X{gcoord(v.x)}Y{gcoord(v.y)}D03*")
        for tr in b.traces:
            if tr.layer != layer:
                continue
            ops.append(f"D{get_ap(f'C,{tr.width:.4f}')}*")
            ops.append(f"X{gcoord(tr.pts[0][0])}Y{gcoord(tr.pts[0][1])}D02*")
            for x, y in tr.pts[1:]:
                ops.append(f"X{gcoord(x)}Y{gcoord(y)}D01*")
        write_gerber_layer(gdir / filename, layer, ap_defs, ops)

    def make_mask(layer: str, filename: str):
        ap_map: Dict[str, int] = {}
        ap_defs: Dict[int, str] = {}
        ops: List[str] = []

        def get_ap(defn: str) -> int:
            if defn not in ap_map:
                code = 10 + len(ap_map)
                ap_map[defn] = code
                ap_defs[code] = defn
            return ap_map[defn]

        for p in b.pads:
            if p.layers != "ALL" and p.layers != layer:
                continue
            defn = f"R,{p.size_x + MASK_EXP:.4f}X{p.size_y + MASK_EXP:.4f}" if p.shape == "rect" else f"C,{p.size_x + MASK_EXP:.4f}"
            ops.append(f"D{get_ap(defn)}*")
            ops.append(f"X{gcoord(p.x)}Y{gcoord(p.y)}D03*")
        write_gerber_layer(gdir / filename, f"{layer} Mask", ap_defs, ops)

    def make_silk(layer: str, filename: str):
        ap_defs = {10: "C,0.1600"}
        ops = ["D10*"]
        for sl in b.silk_lines:
            if sl.layer != layer:
                continue
            ops.append(f"X{gcoord(sl.x1)}Y{gcoord(sl.y1)}D02*")
            ops.append(f"X{gcoord(sl.x2)}Y{gcoord(sl.y2)}D01*")
        mirror = (layer == "B.SilkS")
        for st in b.silk_texts:
            if st.layer != layer:
                continue
            txt = st.text.upper()
            sc = st.size / 6.0
            adv = 5.4 * sc
            total_w = len(txt) * adv - 1.4 * sc
            rad = math.radians(st.angle)
            ca, sa = math.cos(rad), math.sin(rad)
            for idx, ch in enumerate(txt):
                strokes = GERBER_FONT.get(ch)
                if not strokes:
                    continue
                x_off = -total_w / 2.0 + idx * adv
                for poly in strokes:
                    for k, (gx, gy) in enumerate(poly):
                        lx = x_off + gx * sc
                        ly = (gy - 3.0) * sc
                        # Rotate in local text space FIRST, then mirror X for Back Silkscreen
                        # so 90° rotated pin labels read bottom-to-top cleanly on the back!
                        rx_l = lx * ca - ly * sa
                        ry_l = lx * sa + ly * ca
                        if mirror:
                            rx_l = -rx_l
                        rx = st.x + rx_l
                        ry = st.y + ry_l
                        ops.append(f"X{gcoord(rx)}Y{gcoord(ry)}{'D02' if k == 0 else 'D01'}*")
        write_gerber_layer(gdir / filename, layer, ap_defs, ops)

    def make_edge(filename: str):
        ap_defs = {10: "C,0.1000"}
        ops = ["D10*"]
        pts = rounded_rect_pts(BOARD_W, BOARD_H, CORNER_R, 16)
        ops.append(f"X{gcoord(pts[0][0])}Y{gcoord(pts[0][1])}D02*")
        for x, y in pts[1:] + [pts[0]]:
            ops.append(f"X{gcoord(x)}Y{gcoord(y)}D01*")
        write_gerber_layer(gdir / filename, "Edge.Cuts", ap_defs, ops)

    def make_excellon(filename: str, drills: List[Tuple[float, float, float]]):
        by_d: Dict[float, List[Tuple[float, float]]] = {}
        for x, y, d in drills:
            by_d.setdefault(round(d, 3), []).append((x, y))
        out = ["M48", "FMAT,2", "METRIC"]
        tmap = {}
        for i, d in enumerate(sorted(by_d), 1):
            tmap[d] = i
            out.append(f"T{i:02d}C{d:.3f}")
        out.append("%")
        out.append("G90")
        out.append("G05")
        for d, pts in sorted(by_d.items()):
            out.append(f"T{tmap[d]:02d}")
            for x, y in pts:
                out.append(f"X{x:.3f}Y{y:.3f}")
        out.append("M30")
        (gdir / filename).write_text("\n".join(out) + "\n")

    make_copper("F.Cu", "ironbond-v2-F_Cu.gtl")
    make_copper("B.Cu", "ironbond-v2-B_Cu.gbl")
    make_mask("F.Cu", "ironbond-v2-F_Mask.gts")
    make_mask("B.Cu", "ironbond-v2-B_Mask.gbs")
    make_silk("F.SilkS", "ironbond-v2-F_SilkS.gto")
    make_silk("B.SilkS", "ironbond-v2-B_SilkS.gbo")
    make_edge("ironbond-v2-Edge_Cuts.gm1")

    pth = [(p.x, p.y, p.drill) for p in b.pads if p.drill > 0] + [(v.x, v.y, v.drill) for v in b.vias]
    npth = [(h.x, h.y, h.drill) for h in b.holes]
    make_excellon("ironbond-v2-PTH.drl", pth)
    make_excellon("ironbond-v2-NPTH.drl", npth)

    zpath = gdir / "ironbond-v2-jlcpcb.zip"
    with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as zf:
        for f in sorted(gdir.iterdir()):
            if f.name.endswith(".zip"):
                continue
            zf.write(f, f.name)


# =============================================================================
# 8. HIGH-RES SVG / PNG INSPECTION RENDERS (FRONT & BACK VIEWS)
# =============================================================================
def export_svg(b: Board, out_dir: Path):
    scale = 10.0  # 10 px / mm -> 640 x 1280 px
    pad_m = 44
    W = int(BOARD_W * scale + 2 * pad_m)
    H = int(BOARD_H * scale + 2 * pad_m)

    for view in ("front", "back"):
        def tx(x: float) -> float:
            return pad_m + (x if view == "front" else BOARD_W - x) * scale

        def ty(y: float) -> float:
            return pad_m + (BOARD_H - y) * scale

        svg = [
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}">',
            f'<rect width="{W}" height="{H}" fill="#0f1218"/>',
            f'<text x="{W/2}" y="26" fill="#e6edf3" font-family="monospace" font-size="16" font-weight="bold" text-anchor="middle">IRONBOND v2.1 ROOMY PCB — {view.upper()} VIEW ({BOARD_W:.0f} x {BOARD_H:.0f} mm)</text>',
        ]
        pts = rounded_rect_pts(BOARD_W, BOARD_H, CORNER_R, 12)
        d_edge = " ".join(f"{'M' if i==0 else 'L'}{tx(x):.1f},{ty(y):.1f}" for i, (x, y) in enumerate(pts)) + " Z"
        svg.append(f'<path d="{d_edge}" fill="#141a24" stroke="#f0c040" stroke-width="2"/>')

        side_key = "F" if view == "front" else "B"
        for bx in b.boxes:
            if bx.side != side_key:
                continue
            x0, x1 = min(tx(bx.x0), tx(bx.x1)), max(tx(bx.x0), tx(bx.x1))
            y0, y1 = min(ty(bx.y0), ty(bx.y1)), max(ty(bx.y0), ty(bx.y1))
            svg.append(f'<rect x="{x0:.1f}" y="{y0:.1f}" width="{x1-x0:.1f}" height="{y1-y0:.1f}" fill="#1f2c3d" fill-opacity="0.45" stroke="#58a6ff" stroke-width="1.4" stroke-dasharray="5,3"/>')
            lbl_esc = bx.label.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
            svg.append(f'<text x="{(x0+x1)/2:.1f}" y="{y0+15:.1f}" fill="#79c0ff" font-family="monospace" font-size="11" text-anchor="middle">{lbl_esc}</text>')

        order = [("B.Cu", "#2ea043", 0.45), ("F.Cu", "#ff5555", 0.92)] if view == "front" else [("F.Cu", "#ff5555", 0.45), ("B.Cu", "#3fb950", 0.92)]
        for lyr, col, op in order:
            for tr in b.traces:
                if tr.layer != lyr:
                    continue
                col_use = "#ffa657" if tr.net == "+3V3" else ("#8b949e" if tr.net == "GND" else col)
                pstr = " ".join(f"{tx(x):.1f},{ty(y):.1f}" for x, y in tr.pts)
                svg.append(f'<polyline points="{pstr}" fill="none" stroke="{col_use}" stroke-width="{tr.width*scale:.1f}" stroke-linecap="round" stroke-linejoin="round" opacity="{op}"/>')

        for v in b.vias:
            svg.append(f'<circle cx="{tx(v.x):.1f}" cy="{ty(v.y):.1f}" r="{v.dia*scale/2:.1f}" fill="#d2a8ff" stroke="#111" stroke-width="0.6"/>')
            svg.append(f'<circle cx="{tx(v.x):.1f}" cy="{ty(v.y):.1f}" r="{v.drill*scale/2:.1f}" fill="#0f1218"/>')

        for p in b.pads:
            if p.layers != "ALL" and p.layers != ("F.Cu" if view == "front" else "B.Cu"):
                continue
            col = "#f0c040" if p.net == "+3V3" else ("#a0aab8" if p.net == "GND" else "#e3b341")
            cxp, cyp = tx(p.x), ty(p.y)
            if p.shape == "rect":
                svg.append(f'<rect x="{cxp-p.size_x*scale/2:.1f}" y="{cyp-p.size_y*scale/2:.1f}" width="{p.size_x*scale:.1f}" height="{p.size_y*scale:.1f}" fill="{col}" stroke="#111" stroke-width="0.8"/>')
            else:
                svg.append(f'<circle cx="{cxp:.1f}" cy="{cyp:.1f}" r="{p.size_x*scale/2:.1f}" fill="{col}" stroke="#111" stroke-width="0.8"/>')
            if p.drill > 0:
                svg.append(f'<circle cx="{cxp:.1f}" cy="{cyp:.1f}" r="{p.drill*scale/2:.1f}" fill="#0f1218"/>')

        for h in b.holes:
            svg.append(f'<circle cx="{tx(h.x):.1f}" cy="{ty(h.y):.1f}" r="{h.keepout_r*scale:.1f}" fill="none" stroke="#f85149" stroke-width="0.8" stroke-dasharray="3,3" opacity="0.5"/>')
            svg.append(f'<circle cx="{tx(h.x):.1f}" cy="{ty(h.y):.1f}" r="{h.drill*scale/2:.1f}" fill="#0f1218" stroke="#f85149" stroke-width="1.5"/>')

        slyr = "F.SilkS" if view == "front" else "B.SilkS"
        for st in b.silk_texts:
            if st.layer != slyr:
                continue
            esc = st.text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            rot = f' transform="rotate({-st.angle:.0f} {tx(st.x):.1f} {ty(st.y):.1f})"' if st.angle else ""
            svg.append(f'<text x="{tx(st.x):.1f}" y="{ty(st.y):.1f}" fill="#e6edf3" font-family="monospace" font-size="{st.size*scale*0.9:.1f}" text-anchor="middle"{rot}>{esc}</text>')

        svg.append('</svg>')
        svg_path = out_dir / f"preview-{view}.svg"
        svg_path.write_text("\n".join(svg) + "\n")
        png_path = out_dir / f"preview-{view}.png"
        subprocess.run(["magick", str(svg_path), str(png_path)], check=False)


def main() -> int:
    out_dir = Path(__file__).resolve().parent
    b = build_board()
    errs, stats = run_drc(b)
    if errs:
        print(f"DRC FAILED with {len(errs)} error(s):")
        for e in errs:
            print("  [ERR]", e)
        return 1
    export_kicad_pro(out_dir)
    export_kicad_sch(b, out_dir)
    export_kicad_pcb(b, out_dir)
    export_gerbers(b, out_dir / "gerbers")
    export_svg(b, out_dir)
    nets = sorted({p.net for p in b.pads if not p.net.startswith("NC_")})
    print(f"DRC PASSED: 0 errors | {len(nets)}/{len(nets)} nets 100% connected!")
    print(f"  Board: {BOARD_W} x {BOARD_H} mm | Pads: {len(b.pads)} | Vias: {len(b.vias)} | Traces: {len(b.traces)} | Holes: {len(b.holes)}")
    print(f"  Min Cu clearance: {stats['min_cu_clear']:.3f} mm | Min mask dam: {stats['min_mask_bridge']:.3f} mm | Max GND return: {stats['max_gnd_return_mm']:.1f} mm")
    print(f"  Outputs written to {out_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
