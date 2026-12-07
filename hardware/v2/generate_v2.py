#!/usr/bin/env python3
"""
Ironbond v2 Carrier PCB Generator (KiCad 8/9/10 + RS-274X Gerbers + Excellon Drill + SVG + DRC).

Generates a complete, DRC-verified 2-layer carrier PCB for Ironbond v2 using the exact
off-the-shelf modules already proven on Ironbond v1 (100% firmware-binary compatible with
firmware/ports/stm32u585/hw_stm32.c):
  - Front (+Z): AITRIP 2.0" ST7789V IPS LCD (8-pin 2.54mm header) + 4x 6x6mm tactile buttons (4-in-a-row)
  - Back  (-Z): WeAct STM32U585CIU6 core board (USB-C centered bottom),
                Mikroe TROPIC01 Click Snap (8-pin 1.5mm header),
                Adafruit OPTIGA Trust M (4351, 5-pin 2.54mm header),
                Adafruit ATECC608B (4314, 4-pin 2.54mm header),
                optional 3-pin UART bring-up header + 2 optional 100nF decoupling footprints.

Coordinate system internally:
  Front-view math coordinates: X in [0, BOARD_W] left->right, Y in [0, BOARD_H] bottom->top.
  KiCad export flips Y -> BOARD_H - Y so KiCad's top view matches Front-view orientation.
"""
from __future__ import annotations

import json
import math
import os
import subprocess
import sys
import uuid
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

# =============================================================================
# 1. PARAMETRIC DIMENSIONS (verify MEASURE items with calipers before fab!)
# =============================================================================
BOARD_W = 54.0          # Credit-card width (mm)
BOARD_H = 116.0         # Portrait length (mm)
CORNER_R = 3.0          # Board corner radius (mm)
CASE_HOLE_INSET = 3.5   # 4x M2.5 corner mounting holes -> 47.0 x 109.0 mm pattern
CASE_HOLE_DRILL = 2.7   # M2.5 clearance hole (mm)

# AITRIP 2.0" ST7789V LCD (MEASURE before fab — defaults from GMT020-02-8P VER 1.21)
LCD_W = 36.3
LCD_H = 61.7
LCD_HDR_Y = 54.80       # 8-pin 2.54mm header Y (Front view); clears WeAct PCB edge (52.81) by >1.1mm!
LCD_HDR_FROM_BOT = 2.54 # Distance from bottom edge of LCD PCB to 8-pin header center (MEASURE)
LCD_HOLE_DX = 31.0      # Horizontal spacing between LCD M2 corner holes (MEASURE)
LCD_HOLE_DY = 56.4      # Vertical spacing between LCD M2 corner holes (MEASURE)
LCD_HOLE_DRILL = 2.2    # M2 clearance hole

# WeAct STM32U585Cx CoreBoard V3.1 (exact from WeActStudio official Board Shape PDF)
WEACT_W = 20.78
WEACT_H = 52.81
WEACT_ROW_PITCH = 15.24 # 600 mil (WeAct drawing 15.22mm; standard 15.24mm fits 1.0mm holes cleanly)
WEACT_PIN1_Y = 1.40     # Pin 1 (USB-C end) Y from bottom edge of board

# Mikroe TROPIC01 Click Snap (MIKROE-6559 snapped piece, rotated 90° CW on back -> pins on bottom)
TR01_W = 17.02          # Along 8-pin header (1.5mm pitch)
TR01_H = 13.72          # Perpendicular to header (across QFN)
TR01_HDR_Y = 63.00      # 8-pin 1.5mm header Y (Front view)
TR01_PITCH = 1.50
TR01_HOLE_DX = 13.46    # MEASURE on snapped board
TR01_HOLE_DY = 7.11     # MEASURE on snapped board
TR01_HOLE_Y0 = 65.70    # Lower pair of Click Snap mounting holes (MEASURE)
TR01_PIN1_IS_GND = True # VERIFY with multimeter beep on spare Click board: Pin 1 vs Pin 2 = GND!

# Adafruit OPTIGA Trust M (4351) & ATECC608B (4314) — exact from official Eagle .brd XML!
ADA_W = 25.40
ADA_H = 17.78
ADA_Y0 = 84.00          # Bottom edge of both Adafruit boards on back
OPTG_X0 = 0.80          # Left edge of OPTIGA (Front view: 0.80 .. 26.20)
ATECC_X0 = 27.80        # Left edge of ATECC608B (Front view: 27.80 .. 53.20)

# Design rules (conservative for JLCPCB 2-layer standard: min 0.127mm/0.127mm)
TRACE_SIG = 0.25        # Signal trace width (mm)
TRACE_PWR = 0.50        # +3V3 / GND trace width (mm)
VIA_DRILL = 0.30        # Via drill (mm)
VIA_DIA = 0.65          # Via annular diameter (mm)
MIN_CLEARANCE = 0.18    # DRC enforced copper-to-copper clearance (mm, > 0.127mm JLCPCB min)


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
    drill: float        # 0 for SMD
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
    note: str = ""


@dataclass
class Trace:
    net: str
    layer: str          # F.Cu | B.Cu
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
    layer: str          # F.SilkS | B.SilkS
    x1: float
    y1: float
    x2: float
    y2: float
    width: float = 0.15


@dataclass
class SilkText:
    layer: str          # F.SilkS | B.SilkS
    text: str
    x: float
    y: float
    size: float = 1.0
    angle: float = 0.0


@dataclass
class FootprintBox:
    ref: str
    side: str           # F | B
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
            width = TRACE_PWR if net in ("+3V3", "GND") else TRACE_SIG
        self.traces.append(Trace(net, layer, width, pts))

    def via(self, net: str, x: float, y: float):
        self.vias.append(Via(net, x, y))


# =============================================================================
# 3. BUILD PLACEMENT & VERIFIED NETLIST
# =============================================================================
def build_board() -> Board:
    b = Board()
    cx = BOARD_W / 2.0  # 27.0 mm

    # --- 4x Case Mounting Holes (M2.5) ---
    for idx, (hx, hy) in enumerate([
        (CASE_HOLE_INSET, CASE_HOLE_INSET),
        (BOARD_W - CASE_HOLE_INSET, CASE_HOLE_INSET),
        (CASE_HOLE_INSET, BOARD_H - CASE_HOLE_INSET),
        (BOARD_W - CASE_HOLE_INSET, BOARD_H - CASE_HOLE_INSET),
    ], 1):
        b.holes.append(Hole(f"MH{idx}", hx, hy, CASE_HOLE_DRILL, "Case M2.5"))

    # --- FRONT: AITRIP 2.0" ST7789V LCD (J_LCD) ---
    lcd_y0 = LCD_HDR_Y - LCD_HDR_FROM_BOT
    lcd_x0 = cx - LCD_W / 2.0
    b.boxes.append(FootprintBox("J_LCD", "F", lcd_x0, lcd_y0, lcd_x0 + LCD_W, lcd_y0 + LCD_H, '2.0" ST7789V LCD'))
    b.add_rect_silk("F.SilkS", lcd_x0, lcd_y0, lcd_x0 + LCD_W, lcd_y0 + LCD_H)
    b.silk_texts.append(SilkText("F.SilkS", "IRONBOND v2.0", cx, lcd_y0 + LCD_H - 6.0, 1.4))
    b.silk_texts.append(SilkText("F.SilkS", "2.0\" ST7789V (FRONT)", cx, lcd_y0 + LCD_H - 9.0, 0.9))

    # Front-view left->right verified against real breadboard photo (lcd_hi.png):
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
        px = cx + (i - 3.5) * 2.54
        b.pads.append(Pad("J_LCD", num, px, LCD_HDR_Y, net, 1.0, 1.65, 1.65, "rect" if num == "1" else "circle"))
        b.silk_texts.append(SilkText("F.SilkS", lbl, px, LCD_HDR_Y + 2.1, 0.75, 90.0))

    # 4x LCD M2 mounting holes (centered on LCD module)
    lcd_cy = lcd_y0 + LCD_H / 2.0
    for idx, (sx, sy) in enumerate([(-1, -1), (1, -1), (-1, 1), (1, 1)], 1):
        b.holes.append(Hole(f"H_LCD{idx}", cx + sx * LCD_HOLE_DX / 2.0, lcd_cy + sy * LCD_HOLE_DY / 2.0, LCD_HOLE_DRILL, "LCD M2"))

    # --- FRONT: 4x Tactile Switches (Hilitchi / Adafruit 367 6x6mm THT, 4-in-a-row right under LCD!) ---
    # 10.0mm pitch (30.0mm total span) -> 1-to-1 aligned directly beneath < > X OK on the 30.6mm LCD,
    # effortless one-handed thumb reach!
    # Pins 1,2 (top, y+2.25) -> GND bus; Pins 3,4 (bottom, y-2.25, facing WeAct MCU) -> GPIO!
    switches = [
        ("SW1", 12.0, 44.0, "BTN_LEFT",    "<"),
        ("SW2", 22.0, 44.0, "BTN_RIGHT",   ">"),
        ("SW3", 32.0, 44.0, "BTN_REJECT",  "X"),
        ("SW4", 42.0, 44.0, "BTN_APPROVE", "OK"),
    ]
    for ref, sx, sy, net, lbl in switches:
        b.boxes.append(FootprintBox(ref, "F", sx - 3.0, sy - 3.0, sx + 3.0, sy + 3.0, lbl))
        b.add_rect_silk("F.SilkS", sx - 3.0, sy - 3.0, sx + 3.0, sy + 3.0)
        b.silk_texts.append(SilkText("F.SilkS", lbl, sx, sy - 4.8, 1.0))
        b.pads.append(Pad(ref, "1", sx - 3.25, sy + 2.25, "GND", 1.0, 1.70, 1.70))
        b.pads.append(Pad(ref, "2", sx + 3.25, sy + 2.25, "GND", 1.0, 1.70, 1.70))
        b.pads.append(Pad(ref, "3", sx - 3.25, sy - 2.25, net,   1.0, 1.70, 1.70))
        b.pads.append(Pad(ref, "4", sx + 3.25, sy - 2.25, net,   1.0, 1.70, 1.70))

    # --- BACK: WeAct STM32U585Cx CoreBoard V3.1 (face-out on BACK, USB-C centered at bottom Y=0) ---
    # Solder 15-pin headers on each side (Pins 1..15, Y=1.40..36.96mm): 100% of used pins live on 1..15,
    # leaving Y=39..52mm completely clear of WeAct pins for the 4-in-a-row through-hole buttons!
    weact_x0 = cx - WEACT_W / 2.0
    b.boxes.append(FootprintBox("U_MCU", "B", weact_x0, 0.0, weact_x0 + WEACT_W, WEACT_H, "WeAct STM32U585"))
    b.add_rect_silk("B.SilkS", weact_x0, 0.1, weact_x0 + WEACT_W, WEACT_H)
    b.silk_texts.append(SilkText("B.SilkS", "WeAct STM32U585", cx, 24.0, 1.0))
    b.silk_texts.append(SilkText("B.SilkS", "(15-PIN HEADERS)", cx, 21.3, 0.72))
    b.silk_texts.append(SilkText("B.SilkS", "USB-C", cx, 3.0, 0.9))

    # Verified directly against WeActStudio Board Shape PDF Page 2 & Page 3 (Pins 1..15):
    # WeAct mounts on the BACK (-Z) with components facing OUT and USB-C at the bottom (Y=0).
    # Looking at the BACK (component side up, USB-C bottom):
    #   - Left column  = P1 (5V, GND, 3V3, PB10..PA0) -> Front-view RIGHT (X = cx + 7.62 = 34.62)
    #   - Right column = P2 (PB12..PB7)               -> Front-view LEFT  (X = cx - 7.62 = 19.38)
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
    x_p1 = cx + WEACT_ROW_PITCH / 2.0  # 34.62 (LEFT when viewing Back!)
    x_p2 = cx - WEACT_ROW_PITCH / 2.0  # 19.38 (RIGHT when viewing Back!)
    for i, (num, net) in enumerate(p1_nets):
        py = WEACT_PIN1_Y + i * 2.54
        b.pads.append(Pad("U_MCU_P1", num, x_p1, py, net, 1.0, 1.65, 1.65, "rect" if num == "1" else "circle"))
    for i, (num, net) in enumerate(p2_nets):
        py = WEACT_PIN1_Y + i * 2.54
        b.pads.append(Pad("U_MCU_P2", num, x_p2, py, net, 1.0, 1.65, 1.65, "rect" if num == "1" else "circle"))
    b.silk_texts.append(SilkText("B.SilkS", "5V",  x_p1 + 2.3, WEACT_PIN1_Y, 0.7))
    b.silk_texts.append(SilkText("B.SilkS", "B12", x_p2 - 2.6, WEACT_PIN1_Y, 0.7))

    # --- BACK: TROPIC01 Click Snap (MIKROE-6559, 90° CW on back -> 8-pin 1.5mm header along bottom) ---
    tr_x0 = cx - TR01_W / 2.0
    tr_y0 = TR01_HDR_Y - 2.0
    b.boxes.append(FootprintBox("U_TR01", "B", tr_x0, tr_y0, tr_x0 + TR01_W, tr_y0 + TR01_H, "TROPIC01 Click Snap"))
    b.add_rect_silk("B.SilkS", tr_x0, tr_y0, tr_x0 + TR01_W, tr_y0 + TR01_H)
    b.silk_texts.append(SilkText("B.SilkS", "TROPIC01 SNAP", cx, tr_y0 + TR01_H - 3.0, 0.85))

    # Front-view right->left = Pin 1..8 (verified against tropic_traces.png + 90° CW back mount)
    # Pin 1 = rightmost (X=32.25), Pin 8 = leftmost (X=21.75)
    tr01_opt_net = "TR01_P2_OPT" if TR01_PIN1_IS_GND else "TR01_P1_OPT"
    tr01_pins = [
        ("1", "GND" if TR01_PIN1_IS_GND else tr01_opt_net, "1:GND" if TR01_PIN1_IS_GND else "1"),
        ("2", tr01_opt_net if TR01_PIN1_IS_GND else "GND", "2" if TR01_PIN1_IS_GND else "2:GND"),
        ("3", "TR01_CS",   "CS"),
        ("4", "TR01_SCK",  "SCK"),
        ("5", "TR01_MISO", "SDO"),
        ("6", "TR01_MOSI", "SDI"),
        ("7", "+3V3",      "3V3"),
        ("8", "TR01_GPO",  "GPO"),
    ]
    for idx, (num, net, lbl) in enumerate(tr01_pins):
        px = cx + (3.5 - idx) * TR01_PITCH  # idx=0 (Pin 1) -> +5.25 = 32.25; idx=7 (Pin 8) -> -5.25 = 21.75
        b.pads.append(Pad("U_TR01", num, px, TR01_HDR_Y, net, 0.75, 1.18, 1.18, "rect" if num == "1" else "circle"))
    b.silk_texts.append(SilkText("B.SilkS", "1", cx + 3.5 * TR01_PITCH, TR01_HDR_Y - 1.5, 0.7))
    b.silk_texts.append(SilkText("B.SilkS", "8", cx - 3.5 * TR01_PITCH, TR01_HDR_Y - 1.5, 0.7))

    # Optional solder jumper JP_TR01 OUTSIDE the Click Snap outline (X=38.0..39.8, Y=63.0) so it stays
    # accessible with a soldering iron even after the Click Snap board is mounted!
    b.pads.append(Pad("JP_TR01", "1", 38.0, 63.0, tr01_opt_net, 0.0, 1.0, 1.2, "rect", "B.Cu"))
    b.pads.append(Pad("JP_TR01", "2", 39.8, 63.0, "GND",        0.0, 1.0, 1.2, "rect", "B.Cu"))
    b.silk_texts.append(SilkText("B.SilkS", "JP1", 38.9, 64.7, 0.65))

    # 4x Click Snap M2 mounting holes
    for idx, (sx, sy) in enumerate([(-1, 0), (1, 0), (-1, 1), (1, 1)], 1):
        b.holes.append(Hole(f"H_TR{idx}", cx + sx * TR01_HOLE_DX / 2.0, TR01_HOLE_Y0 + sy * TR01_HOLE_DY, 2.2, "TR01 M2"))

    # --- BACK: Adafruit OPTIGA Trust M (4351, left half, components OUT, 5-pin header at bottom) ---
    b.boxes.append(FootprintBox("U_OPTG", "B", OPTG_X0, ADA_Y0, OPTG_X0 + ADA_W, ADA_Y0 + ADA_H, "OPTIGA Trust M"))
    b.add_rect_silk("B.SilkS", OPTG_X0, ADA_Y0, OPTG_X0 + ADA_W, ADA_Y0 + ADA_H)
    b.silk_texts.append(SilkText("B.SilkS", "OPTIGA Trust M", OPTG_X0 + ADA_W / 2.0, ADA_Y0 + 11.5, 0.85))
    b.silk_texts.append(SilkText("B.SilkS", "(SE #2 · 0x30)", OPTG_X0 + ADA_W / 2.0, ADA_Y0 + 9.0, 0.7))

    # Exact from Adafruit Eagle trustm.brd mirrored to Front-view:
    # X_front = OPTG_X0 + (25.40 - X_local), Y = ADA_Y0 + 2.54 = 84.54
    optg_pins = [
        ("1", 7.62,  "+3V3",    "VCC"),
        ("2", 10.16, "GND",     "GND"),
        ("3", 12.70, "I2C_SCL", "SCL"),
        ("4", 15.24, "I2C_SDA", "SDA"),
        ("5", 17.78, "NC_OPT_RST", "RST"),
    ]
    for num, xloc, net, lbl in optg_pins:
        px = OPTG_X0 + (ADA_W - xloc)
        py = ADA_Y0 + 2.54
        b.pads.append(Pad("U_OPTG", num, px, py, net, 1.0, 1.65, 1.65, "rect" if num == "1" else "circle"))
        b.silk_texts.append(SilkText("B.SilkS", lbl, px, py + 2.2, 0.65, 90.0))
    for idx, (mx, my) in enumerate([(2.54, 2.54), (22.86, 2.54), (2.54, 15.24), (22.86, 15.24)], 1):
        b.holes.append(Hole(f"H_OPT{idx}", OPTG_X0 + mx, ADA_Y0 + my, 2.5, "OPTIGA M2.5"))

    # --- BACK: Adafruit ATECC608B (4314, right half, components OUT, 4-pin header at bottom) ---
    b.boxes.append(FootprintBox("U_ATECC", "B", ATECC_X0, ADA_Y0, ATECC_X0 + ADA_W, ADA_Y0 + ADA_H, "ATECC608B"))
    b.add_rect_silk("B.SilkS", ATECC_X0, ADA_Y0, ATECC_X0 + ADA_W, ADA_Y0 + ADA_H)
    b.silk_texts.append(SilkText("B.SilkS", "ATECC608B", ATECC_X0 + ADA_W / 2.0, ADA_Y0 + 11.5, 0.85))
    b.silk_texts.append(SilkText("B.SilkS", "(SE #3 · 0x60)", ATECC_X0 + ADA_W / 2.0, ADA_Y0 + 9.0, 0.7))

    # Exact from Adafruit Eagle atecc.brd mirrored to Front-view:
    atecc_pins = [
        ("1", 8.89,  "+3V3",    "VCC"),
        ("2", 11.43, "GND",     "GND"),
        ("3", 13.97, "I2C_SCL", "SCL"),
        ("4", 16.51, "I2C_SDA", "SDA"),
    ]
    for num, xloc, net, lbl in atecc_pins:
        px = ATECC_X0 + (ADA_W - xloc)
        py = ADA_Y0 + 2.54
        b.pads.append(Pad("U_ATECC", num, px, py, net, 1.0, 1.65, 1.65, "rect" if num == "1" else "circle"))
        b.silk_texts.append(SilkText("B.SilkS", lbl, px, py + 2.2, 0.65, 90.0))
    for idx, (mx, my) in enumerate([(2.54, 2.54), (22.86, 2.54), (2.54, 15.24), (22.86, 15.24)], 1):
        b.holes.append(Hole(f"H_ATC{idx}", ATECC_X0 + mx, ADA_Y0 + my, 2.5, "ATECC M2.5"))

    # --- BACK: Optional 3-pin Debug UART pads (J_UART: 1=TX/PA9, 2=RX/PA10, 3=GND) ---
    # Placed on the left beside U_MCU_P2.6/P2.7 (X=19.38) for short direct B.Cu stubs!
    uart_x = 8.0
    for idx, (num, net, lbl) in enumerate([("1", "UART_TX", "TX"), ("2", "UART_RX", "RX"), ("3", "GND", "GND")]):
        py = 14.10 + idx * 2.54
        b.pads.append(Pad("J_UART", num, uart_x, py, net, 1.0, 1.65, 1.65, "rect" if num == "1" else "circle"))
        b.silk_texts.append(SilkText("B.SilkS", lbl, uart_x - 2.5, py, 0.75))
    b.silk_texts.append(SilkText("B.SilkS", "UART", uart_x, 11.8, 0.75))

    # --- BACK: 2x Optional 100nF 0805 Decoupling Capacitors (DNP by default; modules have onboard caps) ---
    b.pads.append(Pad("C1", "1", 26.0, 78.5, "+3V3", 0.0, 1.3, 1.1, "rect", "B.Cu"))
    b.pads.append(Pad("C1", "2", 26.0, 76.5, "GND",  0.0, 1.3, 1.1, "rect", "B.Cu"))
    b.silk_texts.append(SilkText("B.SilkS", "C1 100n", 26.0, 79.9, 0.65))
    b.pads.append(Pad("C2", "1", 43.0, 65.5, "+3V3", 0.0, 1.3, 1.1, "rect", "B.Cu"))
    b.pads.append(Pad("C2", "2", 43.0, 63.5, "GND",  0.0, 1.3, 1.1, "rect", "B.Cu"))
    b.silk_texts.append(SilkText("B.SilkS", "C2 100n", 43.0, 67.1, 0.65))

    # =========================================================================
    # 4. EXPLICIT PLANAR ROUTING (F.Cu = vertical corridors, B.Cu = horizontal)
    # =========================================================================
    def P(ref: str, num: str) -> Tuple[float, float]:
        p = b.pad(ref, num)
        return (p.x, p.y)

    # --- A. LCD SPI1 + Control Signals (6 nets, U_MCU_P1 @ X=34.62 -> J_LCD.3..8) ---
    # SW2 pads @ X=18.75 & 25.25 -> open center X=21.25..22.75 carries SCL, SDA, RST on F.Cu!
    # SW3 pads @ X=28.75 & 35.25 -> open center X=31.25..32.75 carries DC, CS, BL on F.Cu!
    lcd_routes = [
        ("LCD_SCL", "10", "3", 21.25, 52.80),
        ("LCD_SDA", "8",  "4", 22.00, 52.00),
        ("LCD_RST", "6",  "5", 22.75, 51.20),
        ("LCD_DC",  "7",  "6", 31.25, 52.80),
        ("LCD_CS",  "11", "7", 32.00, 52.00),
        ("LCD_BL",  "4",  "8", 32.75, 51.20),
    ]
    for net, p1n, lcdn, lx, hy in lcd_routes:
        x0, y0 = P("U_MCU_P1", p1n)
        x1, y1 = P("J_LCD", lcdn)
        b.route(net, "B.Cu", [(x0, y0), (lx, y0)])
        b.via(net, lx, y0)
        b.route(net, "F.Cu", [(lx, y0), (lx, hy), (x1, hy), (x1, y1)])

    # --- B. TROPIC01 SPI2 (4 nets, U_MCU_P2.1..4 @ X=19.38 -> U_TR01 pins 3..6) ---
    # Runs cleanly up SW1 center (X=10.50..12.90) on F.Cu, then jogs slightly right above SW1
    # (X=13.70..16.10) to clear H_LCD1 (11.50, r=1.1) on the left and J_LCD.1 (18.11) on the right!
    # Coming from the left, leftmost target pin (MOSI @ 24.75) takes highest Y (60.5) so zero B.Cu crossings.
    spi2_routes = [
        ("TR01_MOSI", "4", "6", 12.90, 16.10, 48.0, 50.0, 60.5),
        ("TR01_MISO", "3", "5", 12.10, 15.30, 48.6, 50.6, 59.5),
        ("TR01_SCK",  "2", "4", 11.30, 14.50, 49.2, 51.2, 58.5),
        ("TR01_CS",   "1", "3", 10.50, 13.70, 49.8, 51.8, 57.5),
    ]
    for net, p2n, trn, rx, rx_top, y_jog0, y_jog1, by in spi2_routes:
        x0, y0 = P("U_MCU_P2", p2n)
        x1, y1 = P("U_TR01", trn)
        b.route(net, "B.Cu", [(x0, y0), (rx, y0)])
        b.via(net, rx, y0)
        b.route(net, "F.Cu", [(rx, y0), (rx, y_jog0), (rx_top, y_jog1), (rx_top, by)])
        b.via(net, rx_top, by)
        b.route(net, "B.Cu", [(rx_top, by), (x1, by), (x1, y1)])

    # --- C. Click Snap Pin 1/2 optional solder jumper JP_TR01 (works for BOTH TR01_PIN1_IS_GND=True & False!) ---
    opt_pin = "2" if TR01_PIN1_IS_GND else "1"
    gnd_pin = "1" if TR01_PIN1_IS_GND else "2"
    x_opt, y_opt = P("U_TR01", opt_pin)
    x_j1, y_j1 = P("JP_TR01", "1")
    if TR01_PIN1_IS_GND:
        # Pin 2 (30.75) goes straight up between Click Snap pins and H_TR2 (33.73, 65.70) to Y=68.2, then over to JP1.1
        b.route(tr01_opt_net, "B.Cu", [(x_opt, y_opt), (x_opt, 68.2), (x_j1, 68.2), (x_j1, y_j1)])
    else:
        # Pin 1 is rightmost; direct horizontal B.Cu stub to JP1.1
        b.route(tr01_opt_net, "B.Cu", [(x_opt, y_opt), (x_j1, y_j1)])

    # --- D. I2C1 Bus (U_MCU_P2.14=SCL, P2.15=SDA @ X=19.38 -> OPTIGA + ATECC) ---
    # Runs cleanly up LEFT of SW1 (8.75) and H_LCD1 (11.50) at X=6.45 (SCL) & X=7.15 (SDA) on F.Cu!
    x_sda0, y_sda0 = P("U_MCU_P2", "15")
    x_scl0, y_scl0 = P("U_MCU_P2", "14")
    x_atc_sda, y_atc_sda = P("U_ATECC", "4")
    x_atc_scl, y_atc_scl = P("U_ATECC", "3")
    x_opt_sda, y_opt_sda = P("U_OPTG", "4")
    x_opt_scl, y_opt_scl = P("U_OPTG", "3")

    b.route("I2C_SDA", "B.Cu", [(x_sda0, y_sda0), (7.15, y_sda0)])
    b.via("I2C_SDA", 7.15, y_sda0)
    b.route("I2C_SDA", "F.Cu", [(7.15, y_sda0), (7.15, 80.60), (x_atc_sda, 80.60)])
    b.via("I2C_SDA", x_opt_sda, 80.60)
    b.route("I2C_SDA", "B.Cu", [(x_opt_sda, 80.60), (x_opt_sda, y_opt_sda)])
    b.via("I2C_SDA", x_atc_sda, 80.60)
    b.route("I2C_SDA", "B.Cu", [(x_atc_sda, 80.60), (x_atc_sda, y_atc_sda)])

    b.route("I2C_SCL", "B.Cu", [(x_scl0, y_scl0), (6.45, y_scl0)])
    b.via("I2C_SCL", 6.45, y_scl0)
    b.route("I2C_SCL", "F.Cu", [(6.45, y_scl0), (6.45, 81.80), (x_atc_scl, 81.80)])
    b.via("I2C_SCL", x_opt_scl, 81.80)
    b.route("I2C_SCL", "B.Cu", [(x_opt_scl, 81.80), (x_opt_scl, y_opt_scl)])
    b.via("I2C_SCL", x_atc_scl, 81.80)
    b.route("I2C_SCL", "B.Cu", [(x_atc_scl, 81.80), (x_atc_scl, y_atc_scl)])

    # --- E. 4x Tactile Buttons (GPIO on bottom row Y=41.75 facing WeAct MCU right below!) ---
    # BTN_LEFT (P1.14 @ 34.62,34.42 -> SW1.4/3) runs cleanly across on B.Cu at Y=38.8
    p1_14 = P("U_MCU_P1", "14")
    b.route("BTN_LEFT", "B.Cu", [p1_14, (24.5, p1_14[1]), (24.5, 38.8), (15.25, 38.8), P("SW1", "4"), P("SW1", "3")])
    # BTN_RIGHT (P1.13 @ 34.62,31.88 -> SW2.4/3) hops up on F.Cu @ X=26.8 to clear BTN_LEFT
    p1_13 = P("U_MCU_P1", "13")
    b.route("BTN_RIGHT", "B.Cu", [p1_13, (26.8, p1_13[1])])
    b.via("BTN_RIGHT", 26.8, p1_13[1])
    b.route("BTN_RIGHT", "F.Cu", [(26.8, p1_13[1]), (26.8, 40.0)])
    b.via("BTN_RIGHT", 26.8, 40.0)
    b.route("BTN_RIGHT", "B.Cu", [(26.8, 40.0), (25.25, 40.0), P("SW2", "4"), P("SW2", "3")])
    # BTN_REJECT (P1.12 @ 34.62,29.34 -> SW3.3/4) hops up on F.Cu @ X=29.2
    p1_12 = P("U_MCU_P1", "12")
    b.route("BTN_REJECT", "B.Cu", [p1_12, (29.2, p1_12[1])])
    b.via("BTN_REJECT", 29.2, p1_12[1])
    b.route("BTN_REJECT", "F.Cu", [(29.2, p1_12[1]), (29.2, 40.2)])
    b.via("BTN_REJECT", 29.2, 40.2)
    b.route("BTN_REJECT", "B.Cu", [(29.2, 40.2), (28.75, 40.2), P("SW3", "3"), P("SW3", "4")])
    # BTN_APPROVE (P2.5 @ 19.38,11.56 -> SW4.3/4) threads between P1.5 & P1.6 at Y=12.83, then up F.Cu @ X=39.5
    p2_5 = P("U_MCU_P2", "5")
    b.route("BTN_APPROVE", "B.Cu", [p2_5, (28.0, p2_5[1]), (28.0, 12.83), (39.5, 12.83)])
    b.via("BTN_APPROVE", 39.5, 12.83)
    b.route("BTN_APPROVE", "F.Cu", [(39.5, 12.83), (39.5, 40.0)])
    b.via("BTN_APPROVE", 39.5, 40.0)
    b.route("BTN_APPROVE", "B.Cu", [(39.5, 40.0), (38.75, 40.0), P("SW4", "3"), P("SW4", "4")])

    # --- F. Debug UART (direct short horizontal B.Cu stubs from P2.6/P2.7 @ X=19.38 to J_UART @ X=8.0!) ---
    b.route("UART_TX", "B.Cu", [P("U_MCU_P2", "6"), P("J_UART", "1")])
    b.route("UART_RX", "B.Cu", [P("U_MCU_P2", "7"), P("J_UART", "2")])

    # --- G. +3V3 Power Distribution (0.50mm wide, runs up RIGHT side @ X=46.90 on B.Cu!) ---
    p1_3 = P("U_MCU_P1", "3")
    lcd_vcc = P("J_LCD", "2")
    tr_vcc = P("U_TR01", "7")
    opt_vcc = P("U_OPTG", "1")
    atc_vcc = P("U_ATECC", "1")
    c1_vcc = P("C1", "1")
    c2_vcc = P("C2", "1")

    b.route("+3V3", "B.Cu", [p1_3, (46.90, p1_3[1]), (46.90, 78.50)])
    b.route("+3V3", "B.Cu", [(46.90, 50.40), (lcd_vcc[0], 50.40), lcd_vcc])
    b.route("+3V3", "F.Cu", [lcd_vcc, (lcd_vcc[0], 61.30), (tr_vcc[0], 61.30), tr_vcc])
    b.route("+3V3", "B.Cu", [(46.90, 65.50), c2_vcc])
    b.route("+3V3", "B.Cu", [(46.90, 78.50), (atc_vcc[0], 78.50), c1_vcc, (opt_vcc[0], 78.50), opt_vcc])
    b.route("+3V3", "B.Cu", [(atc_vcc[0], 78.50), atc_vcc])

    # --- H. Explicit GND Backbone Traces (0.50mm wide; 0 floating vias — every via connects F.Cu & B.Cu!) ---
    p1_2 = P("U_MCU_P1", "2")
    lcd_gnd = P("J_LCD", "1")
    tr_gnd = P("U_TR01", gnd_pin)
    jp_gnd = P("JP_TR01", "2")
    opt_gnd = P("U_OPTG", "2")
    atc_gnd = P("U_ATECC", "2")
    ju_gnd = P("J_UART", "3")
    c1_gnd = P("C1", "2")
    c2_gnd = P("C2", "2")

    # Right GND spine @ X=48.50 on F.Cu from P1.2 up to ATECC + OPTIGA + Left GND spine @ X=5.55
    b.route("GND", "F.Cu", [p1_2, (48.50, p1_2[1]), (48.50, 89.80), (atc_gnd[0], 89.80), (opt_gnd[0], 89.80), (5.55, 89.80), (5.55, ju_gnd[1]), ju_gnd])
    b.route("GND", "F.Cu", [(atc_gnd[0], 89.80), atc_gnd])
    b.route("GND", "F.Cu", [(opt_gnd[0], 89.80), opt_gnd])
    # Top row of tactile switches (SW1..SW4 pins 1 & 2 @ Y=46.25) tied directly to left & right GND spines
    b.route("GND", "B.Cu", [(5.55, 46.25), P("SW1", "1"), P("SW1", "2"), P("SW2", "1"), P("SW2", "2"), P("SW3", "1"), P("SW3", "2"), P("SW4", "1"), P("SW4", "2")])
    b.via("GND", 5.55, 46.25)
    # Route J_LCD.1 (18.11, 54.80) GND straight down on F.Cu to SW2.1 (18.75, 46.25) — short, zero vias!
    b.route("GND", "F.Cu", [lcd_gnd, (lcd_gnd[0], 48.00), P("SW2", "1")])
    # TROPIC01 GND pin + JP_TR01.2 + C2.2 -> connect on B.Cu to C2.2 & via to F.Cu -> right spine (48.50)
    if TR01_PIN1_IS_GND:
        b.route("GND", "B.Cu", [tr_gnd, (32.25, 61.30), (39.80, 61.30), jp_gnd])
    else:
        b.route("GND", "B.Cu", [tr_gnd, (30.75, 61.30), (39.80, 61.30), jp_gnd])
    b.route("GND", "B.Cu", [jp_gnd, (39.80, 63.50), c2_gnd])
    b.via("GND", 43.00, 61.30)
    b.route("GND", "B.Cu", [c2_gnd, (43.00, 61.30)])
    b.route("GND", "F.Cu", [(43.00, 61.30), (48.50, 61.30)])
    # C1.2 GND (26.0, 76.5) -> via to F.Cu -> right GND spine @ 48.50 (clears I2C on F.Cu @ 80.6/81.8 & SPI2 below 60.5!)
    b.via("GND", 26.00, 76.50)
    b.route("GND", "B.Cu", [(26.00, 76.50), c1_gnd])
    b.route("GND", "F.Cu", [(26.00, 76.50), (48.50, 76.50)])

    return b


# =============================================================================
# 5. AUTOMATED ELECTRICAL & MECHANICAL DRC VERIFIER
# =============================================================================
def seg_point_dist(px: float, py: float, x1: float, y1: float, x2: float, y2: float) -> float:
    dx, dy = x2 - x1, y2 - y1
    l2 = dx * dx + dy * dy
    if l2 < 1e-12:
        return math.hypot(px - x1, py - y1)
    t = max(0.0, min(1.0, ((px - x1) * dx + (py - y1) * dy) / l2))
    return math.hypot(px - (x1 + t * dx), py - (y1 + t * dy))


def seg_seg_dist(a1, a2, b1, b2) -> float:
    # Check intersection first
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


def run_drc(b: Board) -> List[str]:
    errors: List[str] = []

    # 1. Mechanical bounding box overlaps (same side)
    for i in range(len(b.boxes)):
        for j in range(i + 1, len(b.boxes)):
            a, c = b.boxes[i], b.boxes[j]
            if a.side != c.side:
                continue
            if a.x0 < c.x1 and a.x1 > c.x0 and a.y0 < c.y1 and a.y1 > c.y0:
                errors.append(f"MECH OVERLAP ({a.side}): {a.ref} overlaps {c.ref}")

    # 2. Pad-to-pad clearance (different nets)
    for i in range(len(b.pads)):
        for j in range(i + 1, len(b.pads)):
            p1, p2 = b.pads[i], b.pads[j]
            if p1.net == p2.net:
                continue
            if p1.layers != "ALL" and p2.layers != "ALL" and p1.layers != p2.layers:
                continue
            d = math.hypot(p1.x - p2.x, p1.y - p2.y) - (max(p1.size_x, p1.size_y) + max(p2.size_x, p2.size_y)) / 2.0
            if d < MIN_CLEARANCE:
                errors.append(f"PAD-PAD CLEARANCE {d:.3f}mm: {p1.ref}.{p1.num}({p1.net}) vs {p2.ref}.{p2.num}({p2.net})")

    # 3. Trace-to-pad and trace-to-via clearance (different nets)
    segs: List[Tuple[str, str, float, Tuple[float, float], Tuple[float, float]]] = []
    for tr in b.traces:
        for k in range(len(tr.pts) - 1):
            segs.append((tr.net, tr.layer, tr.width, tr.pts[k], tr.pts[k + 1]))

    for net, layer, w, p1, p2 in segs:
        for pad in b.pads:
            if pad.net == net:
                continue
            if pad.layers != "ALL" and pad.layers != layer:
                continue
            d = seg_point_dist(pad.x, pad.y, p1[0], p1[1], p2[0], p2[1]) - (w / 2.0 + max(pad.size_x, pad.size_y) / 2.0)
            if d < MIN_CLEARANCE:
                errors.append(f"TRACE-PAD CLEARANCE {d:.3f}mm ({layer}): net {net} {p1}->{p2} vs {pad.ref}.{pad.num}({pad.net}) @ ({pad.x:.2f},{pad.y:.2f})")
        for v in b.vias:
            if v.net == net:
                continue
            d = seg_point_dist(v.x, v.y, p1[0], p1[1], p2[0], p2[1]) - (w / 2.0 + v.dia / 2.0)
            if d < MIN_CLEARANCE:
                errors.append(f"TRACE-VIA CLEARANCE {d:.3f}mm ({layer}): net {net} vs via({v.net}) @ ({v.x:.2f},{v.y:.2f})")
        for h in b.holes:
            d = seg_point_dist(h.x, h.y, p1[0], p1[1], p2[0], p2[1]) - (w / 2.0 + h.drill / 2.0)
            if d < 0.30:
                errors.append(f"TRACE-HOLE CLEARANCE {d:.3f}mm ({layer}): net {net} vs {h.ref} @ ({h.x:.2f},{h.y:.2f})")

    # 4. Trace-to-trace clearance (same layer, different nets)
    for i in range(len(segs)):
        n1, l1, w1, a1, a2 = segs[i]
        for j in range(i + 1, len(segs)):
            n2, l2, w2, b1, b2 = segs[j]
            if l1 != l2 or n1 == n2:
                continue
            d = seg_seg_dist(a1, a2, b1, b2) - (w1 + w2) / 2.0
            if d < MIN_CLEARANCE:
                errors.append(f"TRACE-TRACE CLEARANCE {d:.3f}mm ({l1}): {n1} {a1}->{a2} vs {n2} {b1}->{b2}")

    # 5. Via-to-pad and via-to-via clearance (different nets)
    for v in b.vias:
        for pad in b.pads:
            if pad.net == v.net:
                continue
            d = math.hypot(v.x - pad.x, v.y - pad.y) - (v.dia / 2.0 + max(pad.size_x, pad.size_y) / 2.0)
            if d < MIN_CLEARANCE:
                errors.append(f"VIA-PAD CLEARANCE {d:.3f}mm: via({v.net})@({v.x:.2f},{v.y:.2f}) vs {pad.ref}.{pad.num}({pad.net})")
        for h in b.holes:
            d = math.hypot(v.x - h.x, v.y - h.y) - (v.dia / 2.0 + h.drill / 2.0)
            if d < 0.30:
                errors.append(f"VIA-HOLE CLEARANCE {d:.3f}mm: via({v.net}) vs {h.ref}")

    for i in range(len(b.vias)):
        for j in range(i + 1, len(b.vias)):
            v1, v2 = b.vias[i], b.vias[j]
            if v1.net == v2.net:
                continue
            d = math.hypot(v1.x - v2.x, v1.y - v2.y) - (v1.dia + v2.dia) / 2.0
            if d < MIN_CLEARANCE:
                errors.append(f"VIA-VIA CLEARANCE {d:.3f}mm: {v1.net} vs {v2.net}")

    # 6. Pad-to-NPTH hole clearance
    for pad in b.pads:
        for h in b.holes:
            d = math.hypot(pad.x - h.x, pad.y - h.y) - (max(pad.size_x, pad.size_y) / 2.0 + h.drill / 2.0)
            if d < 0.30:
                errors.append(f"PAD-HOLE CLEARANCE {d:.3f}mm: {pad.ref}.{pad.num} vs {h.ref}")

    # 7. Full Net Connectivity Check (0 unrouted / opens!)
    nets: Dict[str, List[Pad]] = {}
    for p in b.pads:
        if p.net.startswith("NC_"):
            continue
        nets.setdefault(p.net, []).append(p)

    for net, npads in sorted(nets.items()):
        if len(npads) < 2:
            continue
        # Build graph of (layer, x, y) copper nodes on this net
        nodes: List[Tuple[str, float, float]] = []
        adj: List[List[int]] = []

        def add_node(layer: str, x: float, y: float) -> int:
            for idx, (nl, nx, ny) in enumerate(nodes):
                if nl == layer and math.hypot(nx - x, ny - y) < 0.08:
                    return idx
            nodes.append((layer, x, y))
            adj.append([])
            return len(nodes) - 1

        def connect(u: int, v: int):
            if v not in adj[u]:
                adj[u].append(v)
            if u not in adj[v]:
                adj[v].append(u)

        pad_nodes = []
        for p in npads:
            if p.layers == "ALL":
                u = add_node("F.Cu", p.x, p.y)
                v = add_node("B.Cu", p.x, p.y)
                connect(u, v)
                pad_nodes.append(u)
            else:
                u = add_node(p.layers, p.x, p.y)
                pad_nodes.append(u)

        for v in b.vias:
            if v.net == net:
                u1 = add_node("F.Cu", v.x, v.y)
                u2 = add_node("B.Cu", v.x, v.y)
                connect(u1, u2)

        net_segs = [(l, p1, p2) for (nn, l, _, p1, p2) in segs if nn == net]
        for l, p1, p2 in net_segs:
            u = add_node(l, p1[0], p1[1])
            v = add_node(l, p2[0], p2[1])
            connect(u, v)

        # Also connect any node lying ON a same-layer segment (T-junctions!)
        for idx, (nl, nx, ny) in enumerate(nodes):
            for l, p1, p2 in net_segs:
                if l != nl:
                    continue
                if seg_point_dist(nx, ny, p1[0], p1[1], p2[0], p2[1]) < 0.08:
                    u = add_node(l, p1[0], p1[1])
                    connect(idx, u)

        # BFS from first pad
        seen = set()
        q = [pad_nodes[0]]
        seen.add(pad_nodes[0])
        while q:
            cur = q.pop()
            for nxt in adj[cur]:
                if nxt not in seen:
                    seen.add(nxt)
                    q.append(nxt)
        missing = [npads[k] for k, pn in enumerate(pad_nodes) if pn not in seen]
        if missing:
            names = ", ".join(f"{m.ref}.{m.num}" for m in missing)
            errors.append(f"UNROUTED NET {net}: disconnected pads [{names}]")

    # 8. Every via must connect copper on BOTH F.Cu and B.Cu (no orphan/floating stitching vias!)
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
                errors.append(f"ORPHAN VIA ({lyr}): via({v.net}) @ ({v.x:.2f},{v.y:.2f}) has no copper on {lyr}")

    return errors


# =============================================================================
# 6. KICAD 8/9/10 EXPORTERS (.kicad_pro, .kicad_sch, .kicad_pcb)
# =============================================================================
def kicad_uuid(seed: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_DNS, f"ironbond-v2:{seed}"))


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
    """Convert Front-view bottom-up Y to KiCad top-down Y."""
    return BOARD_H - y


def export_kicad_pro(out_dir: Path):
    pro = {
        "board": {
            "design_settings": {
                "rules": {
                    "min_clearance": 0.15,
                    "min_track_width": 0.15,
                    "min_via_annular_width": 0.13,
                    "min_via_diameter": 0.50,
                }
            }
        },
        "meta": {"filename": "ironbond-v2.kicad_pro", "version": 1},
        "sheets": [[kicad_uuid("root-sch"), "Root"]],
    }
    (out_dir / "ironbond-v2.kicad_pro").write_text(json.dumps(pro, indent=2) + "\n")


def export_kicad_pcb(b: Board, out_dir: Path):
    # Collect net IDs
    net_names = [""] + sorted({p.net for p in b.pads if not p.net.startswith("NC_")} | {t.net for t in b.traces})
    net_id = {n: i for i, n in enumerate(net_names)}

    lines: List[str] = []
    lines.append('(kicad_pcb (version 20240108) (generator "ironbond-v2-gen") (generator_version "1.0")')
    lines.append('  (general (thickness 1.6) (legacy_teardrops no))')
    lines.append('  (paper "A4")')
    lines.append('  (layers')
    lines.append('    (0 "F.Cu" signal)')
    lines.append('    (31 "B.Cu" signal)')
    lines.append('    (36 "B.SilkS" user "B.Silkscreen")')
    lines.append('    (37 "F.SilkS" user "F.Silkscreen")')
    lines.append('    (38 "B.Mask" user)')
    lines.append('    (39 "F.Mask" user)')
    lines.append('    (44 "Edge.Cuts" user)')
    lines.append('    (48 "B.Fab" user)')
    lines.append('    (49 "F.Fab" user)')
    lines.append('  )')
    lines.append('  (setup (pad_to_mask_clearance 0.05) (allow_soldermask_bridges_in_footprints no))')
    for i, n in enumerate(net_names):
        lines.append(f'  (net {i} "{n}")')

    # Edge.Cuts rounded outline
    outline = rounded_rect_pts(BOARD_W, BOARD_H, CORNER_R, 12)
    for k in range(len(outline)):
        x1, y1 = outline[k]
        x2, y2 = outline[(k + 1) % len(outline)]
        lines.append(f'  (gr_line (start {x1:.3f} {ky(y1):.3f}) (end {x2:.3f} {ky(y2):.3f}) (stroke (width 0.1) (type default)) (layer "Edge.Cuts") (uuid "{kicad_uuid(f"edge-{k}")}"))')

    # Silkscreen lines & text
    for idx, sl in enumerate(b.silk_lines):
        lines.append(f'  (gr_line (start {sl.x1:.3f} {ky(sl.y1):.3f}) (end {sl.x2:.3f} {ky(sl.y2):.3f}) (stroke (width {sl.width:.2f}) (type default)) (layer "{sl.layer}") (uuid "{kicad_uuid(f"sl-{idx}")}"))')
    for idx, st in enumerate(b.silk_texts):
        just = " (justify mirror)" if st.layer == "B.SilkS" else ""
        esc = st.text.replace('"', '\\"')
        lines.append(f'  (gr_text "{esc}" (at {st.x:.3f} {ky(st.y):.3f} {st.angle:.1f}) (layer "{st.layer}") (uuid "{kicad_uuid(f"st-{idx}")}") (effects (font (size {st.size:.2f} {st.size:.2f}) (thickness 0.15)){just}))')

    # Group pads by component ref into KiCad footprints
    by_ref: Dict[str, List[Pad]] = {}
    for p in b.pads:
        by_ref.setdefault(p.ref, []).append(p)

    for ref, plist in by_ref.items():
        fx, fy = plist[0].x, plist[0].y
        fp_layer = "B.Cu" if all(p.layers == "B.Cu" for p in plist) else "F.Cu"
        lines.append(f'  (footprint "Ironbond:{ref}" (layer "{fp_layer}") (uuid "{kicad_uuid(f"fp-{ref}")}") (at {fx:.3f} {ky(fy):.3f})')
        lines.append(f'    (property "Reference" "{ref}" (at 0 -2) (layer "F.Fab") (uuid "{kicad_uuid(f"ref-{ref}")}") (effects (font (size 0.8 0.8) (thickness 0.12))))')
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

    # NPTH Mounting holes
    for h in b.holes:
        lines.append(f'  (footprint "Ironbond:NPTH_{h.drill:.1f}" (layer "F.Cu") (uuid "{kicad_uuid(f"h-{h.ref}")}") (at {h.x:.3f} {ky(h.y):.3f})')
        lines.append(f'    (pad "" np_thru_hole circle (at 0 0) (size {h.drill:.2f} {h.drill:.2f}) (drill {h.drill:.2f}) (layers "*.Cu" "*.Mask") (uuid "{kicad_uuid(f"hp-{h.ref}")}"))')
        lines.append('  )')

    # Traces
    seg_i = 0
    for tr in b.traces:
        nid = net_id[tr.net]
        for k in range(len(tr.pts) - 1):
            x1, y1 = tr.pts[k]
            x2, y2 = tr.pts[k + 1]
            lines.append(f'  (segment (start {x1:.3f} {ky(y1):.3f}) (end {x2:.3f} {ky(y2):.3f}) (width {tr.width:.2f}) (layer "{tr.layer}") (net {nid}) (uuid "{kicad_uuid(f"seg-{seg_i}")}"))')
            seg_i += 1

    # Vias
    for idx, v in enumerate(b.vias):
        nid = net_id[v.net]
        lines.append(f'  (via (at {v.x:.3f} {ky(v.y):.3f}) (size {v.dia:.2f}) (drill {v.drill:.2f}) (layers "F.Cu" "B.Cu") (net {nid}) (uuid "{kicad_uuid(f"via-{idx}")}"))')

    # Solid GND Copper Zones on BOTH layers (F.Cu and B.Cu), inset 0.4mm inside rounded Edge.Cuts
    gnd_id = net_id["GND"]
    zone_pts = [(x + 0.4, y + 0.4) for (x, y) in rounded_rect_pts(BOARD_W - 0.8, BOARD_H - 0.8, CORNER_R - 0.4, 8)]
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
    """Export clean netlist-complete KiCad schematic representing all module headers and global labels."""
    lines = [
        '(kicad_sch (version 20231120) (generator "ironbond-v2-gen") (generator_version "1.0")',
        f'  (uuid "{kicad_uuid("root-sch")}")',
        '  (paper "A3")',
        '  (title_block (title "Ironbond v2 Carrier PCB") (rev "2.0") (company "Ironbond"))',
    ]
    # Place clean human-readable schematic blocks as text + net labels per component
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
            net_lbl = p.net
            lines.append(f'  (global_label "{net_lbl}" (shape bidirectional) (at {x + 15.0:.2f} {py:.2f} 0) (effects (font (size 1.27 1.27))) (uuid "{kicad_uuid(f"sch-l-{ref}-{p.num}")}"))')
            lines.append(f'  (text "Pin {p.num}" (at {x:.2f} {py:.2f} 0) (effects (font (size 1.1 1.1))) (uuid "{kicad_uuid(f"sch-p-{ref}-{p.num}")}"))')
    lines.append(')')
    (out_dir / "ironbond-v2.kicad_sch").write_text("\n".join(lines) + "\n")


# =============================================================================
# 7. RS-274X GERBER + EXCELLON DRILL EXPORTERS (JLCPCB-READY!)
# =============================================================================
def gcoord(v: float) -> str:
    """Format mm coordinate in 4.6 metric Gerber format (unit = 1e-6 mm -> integer * 1e6? Standard is %FSLAX46Y46*% -> 10^6)."""
    return str(int(round(v * 1_000_000)))


def write_gerber_layer(path: Path, title: str, apertures: Dict[int, str], ops: List[str]):
    out = [
        f"G04 Ironbond v2 Carrier PCB - {title}*",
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

        # Pads
        for p in b.pads:
            if p.layers != "ALL" and p.layers != layer:
                continue
            defn = f"R,{p.size_x:.4f}X{p.size_y:.4f}" if p.shape == "rect" else f"C,{p.size_x:.4f}"
            ops.append(f"D{get_ap(defn)}*")
            ops.append(f"X{gcoord(p.x)}Y{gcoord(p.y)}D03*")
        # Vias
        for v in b.vias:
            ops.append(f"D{get_ap(f'C,{v.dia:.4f}')}*")
            ops.append(f"X{gcoord(v.x)}Y{gcoord(v.y)}D03*")
        # Traces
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

        exp = 0.10  # +0.05mm per side soldermask expansion
        for p in b.pads:
            if p.layers != "ALL" and p.layers != layer:
                continue
            defn = f"R,{p.size_x + exp:.4f}X{p.size_y + exp:.4f}" if p.shape == "rect" else f"C,{p.size_x + exp:.4f}"
            ops.append(f"D{get_ap(defn)}*")
            ops.append(f"X{gcoord(p.x)}Y{gcoord(p.y)}D03*")
        # Vias are tented (no mask opening) for cleaner hand-soldering!
        write_gerber_layer(gdir / filename, f"{layer} Mask", ap_defs, ops)

    # Minimal clean 4x6 vector stroke font for RS-274X silkscreen text (printable by JLCPCB!)
    FONT: Dict[str, List[List[Tuple[float, float]]]] = {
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

    def make_silk(layer: str, filename: str):
        ap_defs = {10: "C,0.1500"}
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
                strokes = FONT.get(ch)
                if not strokes:
                    continue
                x_off = -total_w / 2.0 + idx * adv
                for poly in strokes:
                    for k, (gx, gy) in enumerate(poly):
                        lx = x_off + gx * sc
                        ly = (gy - 3.0) * sc
                        if mirror:
                            lx = -lx
                        rx = st.x + lx * ca - ly * sa
                        ry = st.y + lx * sa + ly * ca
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
    scale = 10.0  # 10 px / mm -> 540 x 1140 px
    pad_m = 40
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
            f'<text x="{W/2}" y="24" fill="#e6edf3" font-family="monospace" font-size="16" font-weight="bold" text-anchor="middle">IRONBOND v2 CARRIER PCB — {view.upper()} VIEW ({BOARD_W:.0f} x {BOARD_H:.0f} mm)</text>',
        ]
        # Board substrate
        pts = rounded_rect_pts(BOARD_W, BOARD_H, CORNER_R, 12)
        d_edge = " ".join(f"{'M' if i==0 else 'L'}{tx(x):.1f},{ty(y):.1f}" for i, (x, y) in enumerate(pts)) + " Z"
        svg.append(f'<path d="{d_edge}" fill="#141a24" stroke="#f0c040" stroke-width="2"/>')

        # Module ghost boxes on this side
        side_key = "F" if view == "front" else "B"
        for bx in b.boxes:
            if bx.side != side_key:
                continue
            x0, x1 = min(tx(bx.x0), tx(bx.x1)), max(tx(bx.x0), tx(bx.x1))
            y0, y1 = min(ty(bx.y0), ty(bx.y1)), max(ty(bx.y0), ty(bx.y1))
            svg.append(f'<rect x="{x0:.1f}" y="{y0:.1f}" width="{x1-x0:.1f}" height="{y1-y0:.1f}" fill="#1f2c3d" fill-opacity="0.45" stroke="#58a6ff" stroke-width="1.4" stroke-dasharray="5,3"/>')
            lbl_esc = bx.label.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
            svg.append(f'<text x="{(x0+x1)/2:.1f}" y="{y0+15:.1f}" fill="#79c0ff" font-family="monospace" font-size="11" text-anchor="middle">{lbl_esc}</text>')

        # Traces (other side faded, this side bright)
        order = [("B.Cu", "#2ea043", 0.45), ("F.Cu", "#ff5555", 0.92)] if view == "front" else [("F.Cu", "#ff5555", 0.45), ("B.Cu", "#3fb950", 0.92)]
        for lyr, col, op in order:
            for tr in b.traces:
                if tr.layer != lyr:
                    continue
                col_use = "#ffa657" if tr.net == "+3V3" else ("#8b949e" if tr.net == "GND" else col)
                pstr = " ".join(f"{tx(x):.1f},{ty(y):.1f}" for x, y in tr.pts)
                svg.append(f'<polyline points="{pstr}" fill="none" stroke="{col_use}" stroke-width="{tr.width*scale:.1f}" stroke-linecap="round" stroke-linejoin="round" opacity="{op}"/>')

        # Vias
        for v in b.vias:
            svg.append(f'<circle cx="{tx(v.x):.1f}" cy="{ty(v.y):.1f}" r="{v.dia*scale/2:.1f}" fill="#d2a8ff" stroke="#111" stroke-width="0.6"/>')
            svg.append(f'<circle cx="{tx(v.x):.1f}" cy="{ty(v.y):.1f}" r="{v.drill*scale/2:.1f}" fill="#0f1218"/>')

        # Pads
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

        # Mounting holes
        for h in b.holes:
            svg.append(f'<circle cx="{tx(h.x):.1f}" cy="{ty(h.y):.1f}" r="{h.drill*scale/2:.1f}" fill="#0f1218" stroke="#f85149" stroke-width="1.5"/>')

        # Silkscreen labels for this side
        slyr = "F.SilkS" if view == "front" else "B.SilkS"
        for st in b.silk_texts:
            if st.layer != slyr:
                continue
            esc = st.text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            svg.append(f'<text x="{tx(st.x):.1f}" y="{ty(st.y):.1f}" fill="#e6edf3" font-family="monospace" font-size="{st.size*scale*0.95:.1f}" text-anchor="middle">{esc}</text>')

        svg.append('</svg>')
        svg_path = out_dir / f"preview-{view}.svg"
        svg_path.write_text("\n".join(svg) + "\n")
        png_path = out_dir / f"preview-{view}.png"
        subprocess.run(["magick", str(svg_path), str(png_path)], check=False)


def main() -> int:
    out_dir = Path(__file__).resolve().parent
    b = build_board()
    errs = run_drc(b)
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
    print(f"DRC PASSED: 0 clearance errors, 0 mechanical overlaps, {len(nets)}/{len(nets)} nets 100% connected!")
    print(f"Board: {BOARD_W} x {BOARD_H} mm | Pads: {len(b.pads)} | Vias: {len(b.vias)} | Traces: {len(b.traces)} | Holes: {len(b.holes)}")
    print(f"Outputs written to {out_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
