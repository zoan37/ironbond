#!/usr/bin/env python3
"""
Ironbond v3.1 Native SMT Single-Board 4-Layer PCB Generator
(KiCad 8/9 + 4-Layer RS-274X Gerbers + Paste + Excellon G85 Drill + JLCPCB BOM/CPL + Strict Exact-Geometry DRC).

Generates a complete, DRC-verified 4-layer single-board PCB (46.0 x 92.0 x 1.2 mm, ENIG, Green mask)
housing all active silicon natively with zero breakout boards and 100% firmware binary
compatibility with firmware/ports/stm32u585/hw_stm32.c:
  - L1 (F.Cu):   4x low-profile SMD tactile switches (XKB TS-1187A-B-A-B 5.1x5.1x1.5 mm, 10 mm pitch),
                 bare 2.0" ST7789V 240x320 IPS LCD mounting zone (ER-TFT020-2 / GMT020-01 12-pin FPC),
                 milled 9.0x1.8 mm FPC ribbon slot, coupled USB D+/D- pair over In1 GND, 3x fiducials.
  - L2 (In1.Cu): Solid uninterrupted rounded-corner GND plane (R=2.65mm, antipad-sliver-free).
  - L3 (In2.Cu): Solid uninterrupted rounded-corner +3V3 power plane (R=2.65mm, antipad-sliver-free).
  - L4 (B.Cu):   Glass-back showcase of all silicon:
                   U1 STM32U585CIU6 (UFQFPN-48 7x7mm, LCSC C5271026, crystal-less MSIS+HSI48/CRS)
                   U2 TROPIC01 TR01-C2P-T301 (QFN-32 4x4mm 0.4mm pitch, TS1702 verified, Consignment)
                   U3 OPTIGA Trust M SLS32AIA010MK (PG-USON-10-4 3x3mm, Global Sourcing)
                   U4 ATECC608B-MAHDA-T (UDFN-8 2x3mm, LCSC C17561150)
                   U5 AP2112K-3.3TRG1 600mA LDO (SOT-23-5, LCSC C51118)
                   U6 USBLC6-2SC6 USB ESD (SOT-23-6, LCSC C2827654)
                   Q1 AO3400A LCD Backlight N-MOSFET (SOT-23, LCSC C20917)
                   J1 HRO TYPE-C-31-M-12 16-pin USB-C (LCSC C165948, Excellon G85 plated slots)
                   J2 XUNPU FPC-05FB-12PH20 12-pin 0.5mm Dual-Contact ZIF (LCSC C2856829)
                   J3 6-pad 1.27mm SWD/Recovery pogo strip
                   SW5/SW6 rear RST & BOOT0 micro-tactile buttons (XUNPU TS-1088-AR02016, LCSC C720477)
                   + 0603 passives (including 1uF VDDA, 4.7R backlight) + 3x fiducials.

Coordinate system internally:
  Front-view math coordinates: X in [0, BOARD_W] left->right, Y in [0, BOARD_H] bottom->top.
  KiCad export flips Y -> BOARD_H - Y so KiCad's top view matches Front-view orientation.
  For B.Cu footprints, local top-of-package +X maps to Front-view -X (exact physical mirror
  when looking directly at the back of the PCB).
"""
from __future__ import annotations

import csv
import heapq
import json
import math
import subprocess
import sys
import uuid
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

# =============================================================================
# 1. PARAMETRIC BOARD DIMENSIONS (4-Layer 1.2 mm ENIG, Green Soldermask)
# =============================================================================
BOARD_W = 46.0
BOARD_H = 92.0
CORNER_R = 3.0
BOARD_THICK = 1.2

MOUNT_HOLES: List[Tuple[float, float]] = [
    (3.5, 3.5),
    (BOARD_W - 3.5, 3.5),
    (3.5, BOARD_H - 3.5),
    (BOARD_W - 3.5, BOARD_H - 3.5),
]
MOUNT_DRILL = 2.4       # M2 generous clearance hole (NPTH, 0.4mm radial/diametral margin)
MOUNT_KEEPOUT_R = 2.4   # Copper & inner-plane keepout radius around each M2 hole

# Milled FPC ribbon pass-through slot below bare 2.0" LCD chin (10.0 x 2.0 mm, R=0.8mm rounded ends!)
FPC_SLOT_CX = 23.0
FPC_SLOT_CY = 30.2
FPC_SLOT_W = 10.0
FPC_SLOT_H = 2.0
FPC_SLOT_R = 0.8

# Bare 2.0" ST7789V 240x320 IPS LCD panel (EastRising ER-TFT020-3: 34.60 x 47.80 x 2.00 mm, 14-pin 0.50mm ZIF!)
LCD_CX = 23.0
LCD_CY = 57.2
LCD_W = 34.6
LCD_H = 47.8
LCD_AA_CX = 23.0
LCD_AA_CY = 58.6
LCD_AA_W = 30.6
LCD_AA_H = 40.8

# JLCPCB 4-layer standard PCBA rules (well above JLCPCB 0.09 mm 4-layer min!)
MIN_CLEARANCE = 0.11       # mm copper-to-copper (between different nets)
MIN_TRACE_W = 0.14         # mm signal trace width
USB_TRACE_W = 0.18         # mm USB diff pair trace width (90 ohm target on 4-layer stackup)
PWR_TRACE_W = 0.28         # mm power rail width
VIA_DRILL = 0.20           # mm (JLCPCB 4-layer standard min 0.15/0.20 mm)
VIA_SIZE = 0.45            # mm (0.125 mm annular ring, avoids JLCPCB <0.45mm via surcharge!)
VIA_MIN_CENTER = 0.46      # mm minimum drill center-to-center across ALL nets (0.26mm edge gap > 0.20mm JLC min)
EDGE_CLEAR = 0.30          # mm copper clearance from outer edge / milled slot
PLANE_INSET = 0.35         # mm inner plane inset from true rounded board edge

# Exposed thermal pads where JLCPCB Epoxy Filled & Capped via-in-pad is intentional
THERMAL_EP_PADS: Set[str] = {"U1.49", "U2.33", "U3.11", "U4.9"}

OUT_DIR = Path(__file__).resolve().parent
GERBER_DIR = OUT_DIR / "gerbers"

# Minimal crisp 5x7 uppercase/symbol vector font (coordinates in 0..1 width, 0..1 height)
_STROKE_FONT: Dict[str, List[List[Tuple[float, float]]]] = {
    "A": [[(0, 0), (0.5, 1), (1, 0)], [(0.2, 0.35), (0.8, 0.35)]],
    "B": [[(0, 0), (0, 1), (0.7, 1), (0.95, 0.8), (0.95, 0.65), (0.7, 0.5), (0, 0.5)],
          [(0.7, 0.5), (1, 0.35), (1, 0.15), (0.7, 0), (0, 0)]],
    "C": [[(1, 0.8), (0.75, 1), (0.25, 1), (0, 0.75), (0, 0.25), (0.25, 0), (0.75, 0), (1, 0.2)]],
    "D": [[(0, 0), (0, 1), (0.65, 1), (1, 0.75), (1, 0.25), (0.65, 0), (0, 0)]],
    "E": [[(1, 1), (0, 1), (0, 0), (1, 0)], [(0, 0.5), (0.75, 0.5)]],
    "F": [[(1, 1), (0, 1), (0, 0)], [(0, 0.5), (0.75, 0.5)]],
    "G": [[(1, 0.8), (0.75, 1), (0.25, 1), (0, 0.75), (0, 0.25), (0.25, 0), (0.8, 0), (1, 0.2), (1, 0.48), (0.55, 0.48)]],
    "H": [[(0, 0), (0, 1)], [(1, 0), (1, 1)], [(0, 0.5), (1, 0.5)]],
    "I": [[(0.2, 1), (0.8, 1)], [(0.5, 1), (0.5, 0)], [(0.2, 0), (0.8, 0)]],
    "J": [[(0.2, 1), (1, 1)], [(0.75, 1), (0.75, 0.2), (0.5, 0), (0.2, 0), (0, 0.2)]],
    "K": [[(0, 0), (0, 1)], [(1, 1), (0, 0.45), (1, 0)]],
    "L": [[(0, 1), (0, 0), (1, 0)]],
    "M": [[(0, 0), (0, 1), (0.5, 0.45), (1, 1), (1, 0)]],
    "N": [[(0, 0), (0, 1), (1, 0), (1, 1)]],
    "O": [[(0.25, 0), (0.75, 0), (1, 0.25), (1, 0.75), (0.75, 1), (0.25, 1), (0, 0.75), (0, 0.25), (0.25, 0)]],
    "P": [[(0, 0), (0, 1), (0.75, 1), (1, 0.8), (1, 0.65), (0.75, 0.45), (0, 0.45)]],
    "Q": [[(0.25, 0), (0.75, 0), (1, 0.25), (1, 0.75), (0.75, 1), (0.25, 1), (0, 0.75), (0, 0.25), (0.25, 0)],
          [(0.6, 0.3), (1, 0)]],
    "R": [[(0, 0), (0, 1), (0.75, 1), (1, 0.8), (1, 0.65), (0.75, 0.48), (0, 0.48)], [(0.55, 0.48), (1, 0)]],
    "S": [[(1, 0.85), (0.75, 1), (0.25, 1), (0, 0.8), (0, 0.65), (0.25, 0.5), (0.75, 0.5), (1, 0.35), (1, 0.18), (0.75, 0), (0.25, 0), (0, 0.15)]],
    "T": [[(0, 1), (1, 1)], [(0.5, 1), (0.5, 0)]],
    "U": [[(0, 1), (0, 0.2), (0.25, 0), (0.75, 0), (1, 0.2), (1, 1)]],
    "V": [[(0, 1), (0.5, 0), (1, 1)]],
    "W": [[(0, 1), (0.2, 0), (0.5, 0.55), (0.8, 0), (1, 1)]],
    "X": [[(0, 1), (1, 0)], [(0, 0), (1, 1)]],
    "Y": [[(0, 1), (0.5, 0.5), (1, 1)], [(0.5, 0.5), (0.5, 0)]],
    "Z": [[(0, 1), (1, 1), (0, 0), (1, 0)]],
    "0": [[(0.25, 0), (0.75, 0), (1, 0.25), (1, 0.75), (0.75, 1), (0.25, 1), (0, 0.75), (0, 0.25), (0.25, 0)],
          [(0.15, 0.15), (0.85, 0.85)]],
    "1": [[(0.25, 0.8), (0.55, 1), (0.55, 0)], [(0.2, 0), (0.85, 0)]],
    "2": [[(0, 0.8), (0.25, 1), (0.75, 1), (1, 0.8), (1, 0.6), (0, 0), (1, 0)]],
    "3": [[(0, 0.85), (0.25, 1), (0.75, 1), (1, 0.8), (0.7, 0.52), (0.35, 0.52)],
          [(0.7, 0.52), (1, 0.32), (1, 0.15), (0.75, 0), (0.25, 0), (0, 0.15)]],
    "4": [[(0.75, 0), (0.75, 1), (0, 0.35), (1, 0.35)]],
    "5": [[(1, 1), (0, 1), (0, 0.55), (0.75, 0.55), (1, 0.35), (1, 0.15), (0.75, 0), (0.2, 0), (0, 0.15)]],
    "6": [[(0.85, 0.9), (0.6, 1), (0.25, 1), (0, 0.7), (0, 0.2), (0.25, 0), (0.75, 0), (1, 0.2), (1, 0.4), (0.75, 0.55), (0, 0.55)]],
    "7": [[(0, 1), (1, 1), (0.35, 0)]],
    "8": [[(0.25, 0.5), (0, 0.7), (0.25, 1), (0.75, 1), (1, 0.7), (0.75, 0.5), (0.25, 0.5), (0, 0.25), (0.25, 0), (0.75, 0), (1, 0.25), (0.75, 0.5)]],
    "9": [[(0.15, 0.1), (0.4, 0), (0.75, 0), (1, 0.3), (1, 0.8), (0.75, 1), (0.25, 1), (0, 0.8), (0, 0.6), (0.25, 0.45), (1, 0.45)]],
    "<": [[(0.85, 0.9), (0.15, 0.5), (0.85, 0.1)]],
    ">": [[(0.15, 0.9), (0.85, 0.5), (0.15, 0.1)]],
    "-": [[(0.15, 0.5), (0.85, 0.5)]],
    ".": [[(0.42, 0.05), (0.58, 0.05), (0.58, 0.18), (0.42, 0.18), (0.42, 0.05)]],
    " ": [],
}


# =============================================================================
# 2. DATA STRUCTURES
# =============================================================================
@dataclass
class Pad:
    num: str
    lx: float           # local X in top-of-package coordinates (+X right)
    ly: float           # local Y in top-of-package coordinates (+Y up)
    sx: float           # pad width along local X
    sy: float           # pad height along local Y
    net: str = ""
    kind: str = "smd"   # "smd", "thru_hole", "np_thru_hole"
    shape: str = "rect" # "rect", "roundrect", "circle", "oval"
    drill_x: float = 0.0
    drill_y: float = 0.0
    paste: bool = True
    mask: bool = True
    wx: float = 0.0
    wy: float = 0.0
    wsx: float = 0.0
    wsy: float = 0.0
    wdrill_x: float = 0.0
    wdrill_y: float = 0.0
    layer: str = "B.Cu"


@dataclass
class Component:
    ref: str
    value: str
    footprint: str
    x: float
    y: float
    rot: float = 0.0
    layer: str = "B.Cu"
    body_w: float = 2.0
    body_h: float = 2.0
    lcsc: str = ""
    mpn: str = ""
    source: str = "LCSC"
    cpl_rot_offset: float = 0.0
    mask_exp_side: float = 0.05  # per-side soldermask expansion (mm)
    pads: List[Pad] = field(default_factory=list)
    silk_label: Optional[str] = None
    pin1_dot: Optional[Tuple[float, float]] = None  # local (lx, ly)


@dataclass
class Trace:
    x1: float
    y1: float
    x2: float
    y2: float
    width: float
    layer: str
    net: str


@dataclass
class Via:
    x: float
    y: float
    net: str
    drill: float = VIA_DRILL
    size: float = VIA_SIZE


@dataclass
class SilkText:
    layer: str
    text: str
    x: float
    y: float
    size: float = 1.0


@dataclass
class Board:
    components: List[Component] = field(default_factory=list)
    traces: List[Trace] = field(default_factory=list)
    vias: List[Via] = field(default_factory=list)
    silk_texts: List[SilkText] = field(default_factory=list)
    nets: Dict[str, int] = field(default_factory=lambda: {"": 0})

    def net_id(self, name: str) -> int:
        if name not in self.nets:
            self.nets[name] = len(self.nets)
        return self.nets[name]

    def local_to_world(self, c: Component, lx: float, ly: float) -> Tuple[float, float]:
        rad = math.radians(c.rot)
        ca, sa = math.cos(rad), math.sin(rad)
        rx = lx * ca - ly * sa
        ry = lx * sa + ly * ca
        wx = round(c.x - rx, 4) if c.layer == "B.Cu" else round(c.x + rx, 4)
        wy = round(c.y + ry, 4)
        return wx, wy

    def add_comp(self, c: Component) -> Component:
        swap_wh = abs(round(c.rot) % 180) == 90
        for p in c.pads:
            p.wx, p.wy = self.local_to_world(c, p.lx, p.ly)
            p.wsx = round(p.sy if swap_wh else p.sx, 4)
            p.wsy = round(p.sx if swap_wh else p.sy, 4)
            p.wdrill_x = round(p.drill_y if swap_wh else p.drill_x, 4)
            p.wdrill_y = round(p.drill_x if swap_wh else p.drill_y, 4)
            p.layer = "ALL" if p.kind in ("thru_hole", "np_thru_hole") else c.layer
            if p.net:
                self.net_id(p.net)
        self.components.append(c)
        return c

    def pad_pos(self, ref: str, num: str) -> Tuple[float, float]:
        p = self.pad_obj(ref, num)
        return (p.wx, p.wy)

    def pad_obj(self, ref: str, num: str) -> Pad:
        for c in self.components:
            if c.ref == ref:
                for p in c.pads:
                    if p.num == num:
                        return p
        raise KeyError(f"Pad {ref}.{num} not found")

    def route(self, pts: List[Tuple[float, float]], width: float, layer: str, net: str):
        self.net_id(net)
        for (x1, y1), (x2, y2) in zip(pts, pts[1:]):
            if math.hypot(x2 - x1, y2 - y1) > 1e-4:
                rx1, ry1, rx2, ry2 = round(x1, 4), round(y1, 4), round(x2, 4), round(y2, 4)
                # Deduplicate identical segments on same layer/net
                dup = False
                for t in self.traces:
                    if t.layer == layer and t.net == net and abs(t.width - width) < 1e-4:
                        if ((t.x1 == rx1 and t.y1 == ry1 and t.x2 == rx2 and t.y2 == ry2) or
                            (t.x1 == rx2 and t.y1 == ry2 and t.x2 == rx1 and t.y2 == ry1)):
                            dup = True
                            break
                if not dup:
                    self.traces.append(Trace(rx1, ry1, rx2, ry2, width, layer, net))

    def add_via(self, x: float, y: float, net: str, drill: float = VIA_DRILL, size: float = VIA_SIZE):
        self.net_id(net)
        rx, ry = round(x, 4), round(y, 4)
        # Deduplicate exact/coincident same-net vias automatically
        for v in self.vias:
            if v.net == net and math.hypot(v.x - rx, v.y - ry) < 0.05:
                return
        self.vias.append(Via(rx, ry, net, drill, size))


# =============================================================================
# 3. OFFICIAL DATASHEET-VERIFIED FOOTPRINT BUILDERS
# =============================================================================
def fp_ufqfpn48_stm32u585(net_map: Dict[str, str]) -> List[Pad]:
    """ST DS13086 Fig.10 / KiCad QFN-48-1EP_7x7mm_P0.5mm_EP5.6x5.6mm."""
    pads: List[Pad] = []
    for i in range(12):
        n = str(i + 1)
        pads.append(Pad(n, -3.4375, 2.75 - i * 0.5, 0.875, 0.25, net_map.get(n, ""), shape="roundrect"))
    for i in range(12):
        n = str(13 + i)
        pads.append(Pad(n, -2.75 + i * 0.5, -3.4375, 0.25, 0.875, net_map.get(n, ""), shape="roundrect"))
    for i in range(12):
        n = str(25 + i)
        pads.append(Pad(n, 3.4375, -2.75 + i * 0.5, 0.875, 0.25, net_map.get(n, ""), shape="roundrect"))
    for i in range(12):
        n = str(37 + i)
        pads.append(Pad(n, 2.75 - i * 0.5, 3.4375, 0.25, 0.875, net_map.get(n, ""), shape="roundrect"))
    # Exact ST recommended 5.60 x 5.60 mm central exposed thermal pad (0.20mm gap to inner pad edge)
    pads.append(Pad("49", 0.0, 0.0, 5.60, 5.60, net_map.get("49", "GND"), shape="rect"))
    return pads


def fp_qfn32_tropic01(net_map: Dict[str, str]) -> List[Pad]:
    """Tropic Square ODD_TR01_datasheet_vA_10 Table 21 / TS1702 QFN-32-1EP_4x4mm_P0.4mm_EP2.65x2.65mm."""
    pads: List[Pad] = []
    for i in range(8):
        n = str(i + 1)
        corner = i in (0, 7)
        cx, sx = (-2.025, 0.65) if corner else (-1.95, 0.80)
        pads.append(Pad(n, cx, 1.40 - i * 0.40, sx, 0.20, net_map.get(n, ""), shape="roundrect"))
    for i in range(8):
        n = str(9 + i)
        corner = i in (0, 7)
        cy, sy = (-2.025, 0.65) if corner else (-1.95, 0.80)
        pads.append(Pad(n, -1.40 + i * 0.40, cy, 0.20, sy, net_map.get(n, ""), shape="roundrect"))
    for i in range(8):
        n = str(17 + i)
        corner = i in (0, 7)
        cx, sx = (2.025, 0.65) if corner else (1.95, 0.80)
        pads.append(Pad(n, cx, -1.40 + i * 0.40, sx, 0.20, net_map.get(n, ""), shape="roundrect"))
    for i in range(8):
        n = str(25 + i)
        corner = i in (0, 7)
        cy, sy = (2.025, 0.65) if corner else (1.95, 0.80)
        pads.append(Pad(n, 1.40 - i * 0.40, cy, 0.20, sy, net_map.get(n, ""), shape="roundrect"))
    pads.append(Pad("33", 0.0, 0.0, 2.65, 2.65, net_map.get("33", "GND"), shape="rect"))
    return pads


def fp_uson10_optiga(net_map: Dict[str, str]) -> List[Pad]:
    """Infineon OPTIGA Trust M Datasheet v3.70 PG-USON-10-4 / -2 (3x3mm, 0.5mm pitch, EP 1.60x2.40mm)."""
    pads: List[Pad] = []
    for i in range(5):
        n = str(i + 1)
        pads.append(Pad(n, -1.45, 1.00 - i * 0.50, 0.70, 0.26, net_map.get(n, ""), shape="roundrect"))
    for i in range(5):
        n = str(6 + i)
        pads.append(Pad(n, 1.45, -1.00 + i * 0.50, 0.70, 0.26, net_map.get(n, ""), shape="roundrect"))
    pads.append(Pad("11", 0.0, 0.0, 1.60, 2.40, net_map.get("11", "GND"), shape="rect"))
    return pads


def fp_udfn8_atecc(net_map: Dict[str, str]) -> List[Pad]:
    """Microchip DS40002239A Page 20 C04-23355-Q4B UDFN-8 (3x2mm, 0.5mm pitch, 0.85x0.30mm lands)."""
    pads: List[Pad] = []
    for i in range(4):
        n = str(i + 1)
        pads.append(Pad(n, -1.45, 0.75 - i * 0.50, 0.85, 0.30, net_map.get(n, ""), shape="rect"))
    for i in range(4):
        n = str(5 + i)
        pads.append(Pad(n, 1.45, -0.75 + i * 0.50, 0.85, 0.30, net_map.get(n, ""), shape="rect"))
    pads.append(Pad("9", 0.0, 0.0, 1.36, 1.46, net_map.get("9", "GND"), shape="rect"))
    return pads


def fp_sot23_5(net_map: Dict[str, str]) -> List[Pad]:
    """Diodes Inc. AP2112K SOT-25 recommended land pattern (0.55x0.85mm, 2.40mm row pitch)."""
    return [
        Pad("1", -0.95, -1.20, 0.55, 0.85, net_map.get("1", "")),
        Pad("2",  0.00, -1.20, 0.55, 0.85, net_map.get("2", "")),
        Pad("3",  0.95, -1.20, 0.55, 0.85, net_map.get("3", "")),
        Pad("4",  0.95,  1.20, 0.55, 0.85, net_map.get("4", "")),
        Pad("5", -0.95,  1.20, 0.55, 0.85, net_map.get("5", "")),
    ]


def fp_sot23_6(net_map: Dict[str, str]) -> List[Pad]:
    """USBLC6-2SC6 SOT-23-6L recommended land pattern (0.60x1.10mm, 2.30mm row pitch)."""
    return [
        Pad("1", -0.95, -1.15, 0.60, 1.10, net_map.get("1", "")),
        Pad("2",  0.00, -1.15, 0.60, 1.10, net_map.get("2", "")),
        Pad("3",  0.95, -1.15, 0.60, 1.10, net_map.get("3", "")),
        Pad("4",  0.95,  1.15, 0.60, 1.10, net_map.get("4", "")),
        Pad("5",  0.00,  1.15, 0.60, 1.10, net_map.get("5", "")),
        Pad("6", -0.95,  1.15, 0.60, 1.10, net_map.get("6", "")),
    ]


def fp_sot23_3(net_map: Dict[str, str]) -> List[Pad]:
    """AOS AO3400A SOT-23 recommended land pattern (0.80x0.90mm, 2.40mm row pitch)."""
    return [
        Pad("1", -0.95, -1.20, 0.80, 0.90, net_map.get("1", "")),
        Pad("2",  0.95, -1.20, 0.80, 0.90, net_map.get("2", "")),
        Pad("3",  0.00,  1.20, 0.80, 0.90, net_map.get("3", "")),
    ]


def fp_0603(net1: str, net2: str) -> List[Pad]:
    return [
        Pad("1", -0.80, 0.0, 0.80, 0.90, net1),
        Pad("2",  0.80, 0.0, 0.80, 0.90, net2),
    ]


def fp_usbc_hro_m12(net_map: Dict[str, str]) -> List[Pad]:
    """Official KiCad USB_C_Receptacle_HRO_TYPE-C-31-M-12 (LCSC C165948) with routed plated slots."""
    return [
        Pad("A1",  -3.25,  4.045, 0.60, 1.45, net_map["GND"],  shape="roundrect"),
        Pad("A4",  -2.45,  4.045, 0.60, 1.45, net_map["VBUS"], shape="roundrect"),
        Pad("B8",  -1.75,  4.045, 0.30, 1.45, "",              shape="roundrect"),
        Pad("A5",  -1.25,  4.045, 0.30, 1.45, net_map["CC1"],  shape="roundrect"),
        Pad("B7",  -0.75,  4.045, 0.30, 1.45, net_map["DN"],   shape="roundrect"),
        Pad("A6",  -0.25,  4.045, 0.30, 1.45, net_map["DP"],   shape="roundrect"),
        Pad("A7",   0.25,  4.045, 0.30, 1.45, net_map["DN"],   shape="roundrect"),
        Pad("B6",   0.75,  4.045, 0.30, 1.45, net_map["DP"],   shape="roundrect"),
        Pad("A8",   1.25,  4.045, 0.30, 1.45, "",              shape="roundrect"),
        Pad("B5",   1.75,  4.045, 0.30, 1.45, net_map["CC2"],  shape="roundrect"),
        Pad("A9",   2.45,  4.045, 0.60, 1.45, net_map["VBUS"], shape="roundrect"),
        Pad("A12",  3.25,  4.045, 0.60, 1.45, net_map["GND"],  shape="roundrect"),
        Pad("",    -2.89,  2.60,  0.65, 0.65, "", kind="np_thru_hole", shape="circle", drill_x=0.65, drill_y=0.65, paste=False, mask=False),
        Pad("",     2.89,  2.60,  0.65, 0.65, "", kind="np_thru_hole", shape="circle", drill_x=0.65, drill_y=0.65, paste=False, mask=False),
        Pad("SH1", -4.32,  3.13,  1.00, 2.10, net_map["GND"], kind="thru_hole", shape="oval", drill_x=0.60, drill_y=1.70, paste=False),
        Pad("SH2", -4.32, -1.05,  1.00, 1.60, net_map["GND"], kind="thru_hole", shape="oval", drill_x=0.60, drill_y=1.20, paste=False),
        Pad("SH3",  4.32,  3.13,  1.00, 2.10, net_map["GND"], kind="thru_hole", shape="oval", drill_x=0.60, drill_y=1.70, paste=False),
        Pad("SH4",  4.32, -1.05,  1.00, 1.60, net_map["GND"], kind="thru_hole", shape="oval", drill_x=0.60, drill_y=1.20, paste=False),
    ]


def fp_fpc14_xunpu(net_map: Dict[str, str]) -> List[Pad]:
    """Official XUNPU FPC-05F-14PH20 (LCSC C2856800, 14-pin 0.50mm pitch ZIF for ER-TFT020-3).
    From XUNPU FPC-05F-NPH20 official drawing (N=14):
      Body: (14-1)*0.5 + 4.90 = 11.40 x 5.12 mm, H=2.00 mm.
      Signal pads: 14x (0.30x1.25mm) at 0.50mm pitch, lx=-3.25+i*0.50, ly=+1.60mm.
      Anchor pads: 2x (2.00x2.50mm), 0.70mm below signal pads -> ly=-0.975mm, outer edge 2.69mm past pin1 -> lx=+-4.94mm."""
    pads: List[Pad] = []
    for i in range(14):
        n = str(i + 1)
        pads.append(Pad(n, -3.25 + i * 0.50, 1.60, 0.30, 1.25, net_map.get(n, "")))
    pads.append(Pad("MP1", -4.94, -0.975, 2.00, 2.50, "GND"))
    pads.append(Pad("MP2",  4.94, -0.975, 2.00, 2.50, "GND"))
    return pads


def fp_tact_smd_5x5(sig_net: str) -> List[Pad]:
    """Official XKB TS-1187A-B-A-B (LCSC C318884) drawing: outer 7.0mm, inner 5.0mm -> (+-3.0, +-1.875), 1.00x0.75mm."""
    return [
        Pad("1", -3.00,  1.875, 1.00, 0.75, sig_net),
        Pad("2",  3.00,  1.875, 1.00, 0.75, sig_net),
        Pad("3", -3.00, -1.875, 1.00, 0.75, "GND"),
        Pad("4",  3.00, -1.875, 1.00, 0.75, "GND"),
    ]


def fp_tact_micro_3x4(sig_net: str, other_net: str = "GND") -> List[Pad]:
    """Official XUNPU TS-1088-AR02016 (LCSC C720477) drawing: 4.15mm pitch, 1.35x1.80mm lands."""
    return [
        Pad("1", -2.075, 0.0, 1.35, 1.80, sig_net),
        Pad("2",  2.075, 0.0, 1.35, 1.80, other_net),
    ]


def fp_swd6_pogo(nets: List[str]) -> List[Pad]:
    return [
        Pad(str(i + 1), (-2.5 + i) * 1.27, 0.0, 0.85, 1.80, nets[i], shape="roundrect", paste=False)
        for i in range(6)
    ]


def fp_fiducial() -> List[Pad]:
    return [Pad("1", 0.0, 0.0, 1.0, 1.0, "", shape="circle", paste=False, mask=True)]


# =============================================================================
# 4. GEOMETRY HELPERS (INCLUDING TRUE ROUNDED-CORNER BOARD DISTANCE)
# =============================================================================
def _dist_to_board_edge(x: float, y: float) -> float:
    """Signed distance inside the true rounded-corner board outline (positive = inside)."""
    r = CORNER_R
    # Clamp to inner rectangle of corner centers
    cx = max(r, min(BOARD_W - r, x))
    cy = max(r, min(BOARD_H - r, y))
    if (x < r or x > BOARD_W - r) and (y < r or y > BOARD_H - r):
        return r - math.hypot(x - cx, y - cy)
    return min(x, BOARD_W - x, y, BOARD_H - y)


def _rounded_rect_pts(x0: float, y0: float, x1: float, y1: float, r: float, segs: int = 12) -> List[Tuple[float, float]]:
    pts: List[Tuple[float, float]] = []
    corners = [
        (x1 - r, y0 + r, -90.0,   0.0),
        (x1 - r, y1 - r,   0.0,  90.0),
        (x0 + r, y1 - r,  90.0, 180.0),
        (x0 + r, y0 + r, 180.0, 270.0),
    ]
    for cx, cy, a0, a1 in corners:
        for k in range(segs + 1):
            ang = math.radians(a0 + (a1 - a0) * k / segs)
            pts.append((cx + r * math.cos(ang), cy + r * math.sin(ang)))
    return pts


def _dist_pt_rect(px: float, py: float, rx: float, ry: float, rw: float, rh: float) -> float:
    dx = max(abs(px - rx) - rw / 2.0, 0.0)
    dy = max(abs(py - ry) - rh / 2.0, 0.0)
    return math.hypot(dx, dy)


def _dist_rect_rect(x1: float, y1: float, w1: float, h1: float,
                    x2: float, y2: float, w2: float, h2: float) -> float:
    dx = max(abs(x1 - x2) - (w1 + w2) / 2.0, 0.0)
    dy = max(abs(y1 - y2) - (h1 + h2) / 2.0, 0.0)
    return math.hypot(dx, dy)


def _dist_pt_seg(px: float, py: float, x1: float, y1: float, x2: float, y2: float) -> float:
    dx, dy = x2 - x1, y2 - y1
    l2 = dx * dx + dy * dy
    if l2 < 1e-12:
        return math.hypot(px - x1, py - y1)
    t = max(0.0, min(1.0, ((px - x1) * dx + (py - y1) * dy) / l2))
    return math.hypot(px - (x1 + t * dx), py - (y1 + t * dy))


def _seg_intersect(a1, a2, b1, b2) -> bool:
    def ccw(p, q, r):
        return (r[1] - p[1]) * (q[0] - p[0]) > (q[1] - p[1]) * (r[0] - p[0])
    return (ccw(a1, b1, b2) != ccw(a2, b1, b2)) and (ccw(a1, a2, b1) != ccw(a1, a2, b2))


def _dist_seg_seg(ax1, ay1, ax2, ay2, bx1, by1, bx2, by2) -> float:
    if _seg_intersect((ax1, ay1), (ax2, ay2), (bx1, by1), (bx2, by2)):
        return 0.0
    return min(
        _dist_pt_seg(ax1, ay1, bx1, by1, bx2, by2),
        _dist_pt_seg(ax2, ay2, bx1, by1, bx2, by2),
        _dist_pt_seg(bx1, by1, ax1, ay1, ax2, ay2),
        _dist_pt_seg(bx2, by2, ax1, ay1, ax2, ay2),
    )


def _dist_seg_rect(x1: float, y1: float, x2: float, y2: float,
                   rx: float, ry: float, rw: float, rh: float) -> float:
    hw, hh = rw / 2.0, rh / 2.0
    if abs(x1 - rx) <= hw and abs(y1 - ry) <= hh:
        return 0.0
    if abs(x2 - rx) <= hw and abs(y2 - ry) <= hh:
        return 0.0
    corners = [(rx - hw, ry - hh), (rx + hw, ry - hh), (rx + hw, ry + hh), (rx - hw, ry + hh)]
    best = 1e9
    for i in range(4):
        c1, c2 = corners[i], corners[(i + 1) % 4]
        d = _dist_seg_seg(x1, y1, x2, y2, c1[0], c1[1], c2[0], c2[1])
        if d < best:
            best = d
    return best


# =============================================================================
# 5. EXACT-CLEARANCE 2-SIGNAL-LAYER GRID ROUTER (NO VIA-IN-PAD, NO TOUCHING DRILLS)
# =============================================================================
class GridRouter:
    """Exact-obstacle 0.20mm-grid A* router across F.Cu & B.Cu."""
    def __init__(self, b: Board, step: float = 0.20):
        self.b = b
        self.step = step
        self.nx = int(round(BOARD_W / step)) + 1
        self.ny = int(round(BOARD_H / step)) + 1

    def to_g(self, x: float, y: float) -> Tuple[int, int]:
        return (max(1, min(self.nx - 2, int(round(x / self.step)))),
                max(1, min(self.ny - 2, int(round(y / self.step)))))

    def to_w(self, gx: int, gy: int) -> Tuple[float, float]:
        return (round(gx * self.step, 4), round(gy * self.step, 4))

    def _build_blocked(self, net: str, width: float):
        nx, ny, step = self.nx, self.ny, self.step
        bf = [bytearray(ny) for _ in range(nx)]
        bb = [bytearray(ny) for _ in range(nx)]
        bv = [bytearray(ny) for _ in range(nx)]

        # True rounded-corner board border keepout
        edge_tr = EDGE_CLEAR + width / 2.0 + 0.12
        edge_vi = EDGE_CLEAR + VIA_SIZE / 2.0 + 0.12
        for gx in range(nx):
            wx = gx * step
            for gy in range(ny):
                wy = gy * step
                de = _dist_to_board_edge(wx, wy)
                if de < edge_tr:
                    bf[gx][gy] = bb[gx][gy] = 1
                if de < edge_vi:
                    bv[gx][gy] = 1

        def mark_rect(grid, cx, cy, rw, rh, pad_extra):
            x0 = max(0, int(math.floor((cx - rw / 2 - pad_extra) / step)))
            x1 = min(nx - 1, int(math.ceil((cx + rw / 2 + pad_extra) / step)))
            y0 = max(0, int(math.floor((cy - rh / 2 - pad_extra) / step)))
            y1 = min(ny - 1, int(math.ceil((cy + rh / 2 + pad_extra) / step)))
            for gx in range(x0, x1 + 1):
                col = grid[gx]
                for gy in range(y0, y1 + 1):
                    col[gy] = 1

        def mark_circle(grid, cx, cy, rad):
            x0 = max(0, int(math.floor((cx - rad) / step)))
            x1 = min(nx - 1, int(math.ceil((cx + rad) / step)))
            y0 = max(0, int(math.floor((cy - rad) / step)))
            y1 = min(ny - 1, int(math.ceil((cy + rad) / step)))
            r2 = rad * rad
            for gx in range(x0, x1 + 1):
                dx = gx * step - cx
                col = grid[gx]
                for gy in range(y0, y1 + 1):
                    dy = gy * step - cy
                    if dx * dx + dy * dy <= r2:
                        col[gy] = 1

        tr_pad = MIN_CLEARANCE + width / 2.0 + 0.05
        via_pad = MIN_CLEARANCE + VIA_SIZE / 2.0 + 0.05

        # FPC slot + mounting holes
        for g, ex in [(bf, EDGE_CLEAR + width / 2 + 0.06), (bb, EDGE_CLEAR + width / 2 + 0.06), (bv, EDGE_CLEAR + VIA_SIZE / 2 + 0.06)]:
            mark_rect(g, FPC_SLOT_CX, FPC_SLOT_CY, FPC_SLOT_W, FPC_SLOT_H, ex)
        for mx, my in MOUNT_HOLES:
            mark_circle(bf, mx, my, MOUNT_KEEPOUT_R + width / 2 + 0.05)
            mark_circle(bb, mx, my, MOUNT_KEEPOUT_R + width / 2 + 0.05)
            mark_circle(bv, mx, my, MOUNT_KEEPOUT_R + VIA_SIZE / 2 + 0.05)

        # Pads:
        #   - NPTH: block traces & vias
        #   - Fiducials: block traces & vias across full 2.0mm mask keepout on their layer!
        #   - ALL pads (EVEN SAME NET!): block `bv` so the router NEVER drops a via inside an SMD or pogo pad!
        #   - Different-net pads: block traces & vias with clearance margin.
        for c in self.b.components:
            is_fid = c.ref.startswith("FID")
            for p in c.pads:
                if p.kind == "np_thru_hole":
                    mark_circle(bf, p.wx, p.wy, p.wdrill_x / 2 + EDGE_CLEAR + width / 2)
                    mark_circle(bb, p.wx, p.wy, p.wdrill_x / 2 + EDGE_CLEAR + width / 2)
                    mark_circle(bv, p.wx, p.wy, p.wdrill_x / 2 + EDGE_CLEAR + VIA_SIZE / 2)
                    continue
                if is_fid:
                    # Keep copper & vias completely outside the 2.0mm fiducial mask opening
                    g = bf if p.layer == "F.Cu" else bb
                    mark_circle(g, p.wx, p.wy, 1.0 + MIN_CLEARANCE + width / 2 + 0.05)
                    mark_circle(bv, p.wx, p.wy, 1.0 + MIN_CLEARANCE + VIA_SIZE / 2 + 0.05)
                    continue
                # NEVER allow router vias inside ANY pad (even same net!)
                mark_rect(bv, p.wx, p.wy, p.wsx, p.wsy, VIA_SIZE / 2.0 + 0.06)
                if p.net == net:
                    continue
                if p.layer in ("F.Cu", "ALL"):
                    mark_rect(bf, p.wx, p.wy, p.wsx, p.wsy, tr_pad)
                if p.layer in ("B.Cu", "ALL"):
                    mark_rect(bb, p.wx, p.wy, p.wsx, p.wsy, tr_pad)
                mark_rect(bv, p.wx, p.wy, p.wsx, p.wsy, via_pad)

        # Vias:
        #   - SAME-NET vias: block `bv` within VIA_MIN_CENTER so we NEVER create touching or duplicate drills!
        #   - OTHER-NET vias: block traces & vias with copper clearance AND >= 0.67mm whenever one is a plane via (GND/3V3)
        #     so opposite-net inner-plane antipads (d=0.85mm) NEVER clip a plane via's 0.45mm inner annular ring!
        for v in self.b.vias:
            if v.net == net:
                mark_circle(bv, v.x, v.y, VIA_MIN_CENTER + 0.04)
                continue
            r_tr = v.size / 2 + MIN_CLEARANCE + width / 2 + 0.05
            plane_guard = 0.68 if (v.net in ("GND", "3V3") or net in ("GND", "3V3")) else 0.0
            r_vi = max(v.size / 2 + MIN_CLEARANCE + VIA_SIZE / 2 + 0.05, VIA_MIN_CENTER + 0.04, plane_guard)
            mark_circle(bf, v.x, v.y, r_tr)
            mark_circle(bb, v.x, v.y, r_tr)
            mark_circle(bv, v.x, v.y, r_vi)

        # Traces of OTHER nets
        for t in self.b.traces:
            if t.net == net:
                continue
            g = bf if t.layer == "F.Cu" else bb
            r_tr = t.width / 2 + MIN_CLEARANCE + width / 2 + 0.05
            r_vi = t.width / 2 + MIN_CLEARANCE + VIA_SIZE / 2 + 0.05
            x0 = max(0, int(math.floor((min(t.x1, t.x2) - r_vi) / step)))
            x1 = min(nx - 1, int(math.ceil((max(t.x1, t.x2) + r_vi) / step)))
            y0 = max(0, int(math.floor((min(t.y1, t.y2) - r_vi) / step)))
            y1 = min(ny - 1, int(math.ceil((max(t.y1, t.y2) + r_vi) / step)))
            for gx in range(x0, x1 + 1):
                wx = gx * step
                for gy in range(y0, y1 + 1):
                    wy = gy * step
                    d = _dist_pt_seg(wx, wy, t.x1, t.y1, t.x2, t.y2)
                    if d <= r_tr:
                        g[gx][gy] = 1
                    if d <= r_vi:
                        bv[gx][gy] = 1
        return bf, bb, bv

    def route_two(self, start: Tuple[float, float], start_layer: str,
                  goal: Tuple[float, float], goal_layer: str,
                  net: str, width: float = MIN_TRACE_W, prefer_layer: Optional[str] = None):
        bf, bb, bv = self._build_blocked(net, width)
        sx, sy = self.to_g(*start)
        tx, ty = self.to_g(*goal)
        sl = 0 if start_layer == "F.Cu" else 1
        tl = 0 if goal_layer == "F.Cu" else 1
        grids = (bf, bb)
        grids[sl][sx][sy] = 0
        grids[tl][tx][ty] = 0

        pq = [(abs(tx - sx) + abs(ty - sy), 0, sx, sy, sl, -1)]
        best: Dict[Tuple[int, int, int], int] = {(sx, sy, sl): 0}
        prev: Dict[Tuple[int, int, int], Tuple[int, int, int]] = {}
        dirs = ((1, 0), (-1, 0), (0, 1), (0, -1))
        found = None

        while pq:
            f, g, x, y, l, dprev = heapq.heappop(pq)
            if x == tx and y == ty and l == tl:
                found = (x, y, l)
                break
            if g > best.get((x, y, l), 10**9):
                continue
            for di, (dx, dy) in enumerate(dirs):
                nx_, ny_ = x + dx, y + dy
                if 1 <= nx_ < self.nx - 1 and 1 <= ny_ < self.ny - 1 and not grids[l][nx_][ny_]:
                    step_cost = 10
                    if prefer_layer:
                        pl = 0 if prefer_layer == "F.Cu" else 1
                        if l != pl:
                            step_cost += 2
                    if dprev != -1 and dprev != di:
                        step_cost += 4
                    ng = g + step_cost
                    st = (nx_, ny_, l)
                    if ng < best.get(st, 10**9):
                        best[st] = ng
                        prev[st] = (x, y, l)
                        h = (abs(tx - nx_) + abs(ty - ny_)) * 10
                        heapq.heappush(pq, (ng + h, ng, nx_, ny_, l, di))
            ol = 1 - l
            if not bv[x][y] and not grids[ol][x][y]:
                ng = g + 45
                st = (x, y, ol)
                if ng < best.get(st, 10**9):
                    best[st] = ng
                    prev[st] = (x, y, l)
                    h = (abs(tx - x) + abs(ty - y)) * 10
                    heapq.heappush(pq, (ng + h, ng, x, y, ol, -1))

        if not found:
            raise RuntimeError(f"Router could not connect net {net}: {start}({start_layer}) -> {goal}({goal_layer})")

        chain = []
        cur = found
        while True:
            chain.append(cur)
            if cur not in prev:
                break
            cur = prev[cur]
        chain.reverse()

        p0 = self.to_w(chain[0][0], chain[0][1])
        self.b.route([start, p0], width, start_layer, net)

        seg_pts = [p0]
        cur_l = chain[0][2]
        for gx, gy, l in chain[1:]:
            pt = self.to_w(gx, gy)
            if l != cur_l:
                self._emit_compressed(seg_pts, width, "F.Cu" if cur_l == 0 else "B.Cu", net)
                self.b.add_via(pt[0], pt[1], net)
                cur_l = l
                seg_pts = [pt]
            else:
                seg_pts.append(pt)
        self._emit_compressed(seg_pts, width, "F.Cu" if cur_l == 0 else "B.Cu", net)
        self.b.route([seg_pts[-1], goal], width, goal_layer, net)

    def _emit_compressed(self, pts: List[Tuple[float, float]], width: float, layer: str, net: str):
        if len(pts) < 2:
            return
        comp = [pts[0]]
        for p in pts[1:]:
            if len(comp) >= 2:
                a, b_ = comp[-2], comp[-1]
                if abs((b_[0] - a[0]) * (p[1] - a[1]) - (b_[1] - a[1]) * (p[0] - a[0])) < 1e-6:
                    comp[-1] = p
                    continue
            comp.append(p)
        self.b.route(comp, width, layer, net)


# =============================================================================
# 6. BUILD THE IRONBOND v3.1 BOARD (100% AUDIT-VERIFIED NETLIST & ROUTING)
# =============================================================================
def build_v3() -> Board:
    b = Board()

    # U1: STM32U585CIU6 (UFQFPN-48 7x7mm, LCSC C5271026) on B.Cu center (23.0, 54.0)
    # Verified directly from ST DS13086 Rev 10 Figure 10 (Page 96)
    stm32_nets = {
        "1": "3V3",          # VBAT
        "7": "NRST",         # NRST
        "8": "GND",          # VSSA
        "9": "3V3",          # VDDA
        "11": "BTN_LEFT",    # PA1
        "12": "BTN_RIGHT",   # PA2
        "13": "BTN_REJECT",  # PA3
        "14": "LCD_CS",      # PA4
        "15": "LCD_SCK",     # PA5 (SPI1_SCK)
        "17": "LCD_MOSI",    # PA7 (SPI1_MOSI)
        "18": "LCD_DC",      # PB0
        "19": "LCD_RST",     # PB1
        "20": "OPT_RST",     # PB2
        "21": "LCD_BL",      # PB10
        "22": "VCAP",        # VCAP (4.7uF to GND per DS13086!)
        "23": "GND",         # VSS
        "24": "3V3",         # VDD
        "25": "TR_CS",       # PB12 (SPI2_NSS -> TROPIC01 CSN)
        "26": "TR_SCK",      # PB13 (SPI2_SCK -> TROPIC01 SCK)
        "27": "TR_MISO",     # PB14 (SPI2_MISO -> TROPIC01 SDO)
        "28": "TR_MOSI",     # PB15 (SPI2_MOSI -> TROPIC01 SDI)
        "29": "BTN_APPROVE", # PA8
        "32": "USB_DM",      # PA11 (USB_OTG_FS_DM)
        "33": "USB_DP",      # PA12 (USB_OTG_FS_DP)
        "34": "SWDIO",       # PA13
        "35": "GND",         # VSS
        "36": "3V3",         # VDD
        "37": "SWCLK",       # PA14
        "42": "I2C_SCL",     # PB6 (I2C1_SCL)
        "43": "I2C_SDA",     # PB7 (I2C1_SDA)
        "44": "BOOT0",       # PH3-BOOT0
        "47": "GND",         # VSS
        "48": "3V3",         # VDD
        "49": "GND",         # Exposed Thermal Pad (5.60x5.60mm)
    }
    b.add_comp(Component(
        ref="U1", value="STM32U585CIU6", footprint="Package_DFN_QFN:QFN-48-1EP_7x7mm_P0.5mm_EP5.6x5.6mm",
        x=23.0, y=54.0, rot=0.0, layer="B.Cu", body_w=7.0, body_h=7.0,
        lcsc="C5271026", mpn="STM32U585CIU6", source="LCSC",
        cpl_rot_offset=270.0, mask_exp_side=0.020,  # 0.020mm/side -> 0.120mm corner mask dams!
        pads=fp_ufqfpn48_stm32u585(stm32_nets), pin1_dot=(-3.9, 3.9),
    ))

    # U2: TROPIC01 (TR01-C2P-T301, QFN-32 4x4mm 0.4mm pitch, JLCPCB Consignment)
    tropic_nets = {
        "1": "3V3", "2": "GND", "3": "GND",
        "5": "TR_MOSI", "6": "TR_MISO", "7": "TR_SCK", "8": "TR_CS",
        "9": "GND", "10": "GND", "11": "3V3", "12": "GND",
        "22": "3V3", "23": "GND", "24": "3V3",
        "30": "GND", "31": "GND", "33": "GND",
    }
    b.add_comp(Component(
        ref="U2", value="TROPIC01", footprint="tropic01:QFN-32-1EP_4x4mm_P0.4mm_EP2.65x2.65mm",
        x=11.0, y=52.8, rot=0.0, layer="B.Cu", body_w=4.0, body_h=4.0,
        lcsc="CONSIGNMENT", mpn="TR01-C2P-T301", source="Consignment",
        cpl_rot_offset=270.0, mask_exp_side=0.025,  # 0.150mm mask dam on 0.4mm pitch!
        pads=fp_qfn32_tropic01(tropic_nets), pin1_dot=(-2.5, 2.5),
    ))

    # U3: OPTIGA Trust M (SLS32AIA010MKUSON10XTMB2, PG-USON-10-4, Global Sourcing)
    b.add_comp(Component(
        ref="U3", value="OPTIGA-Trust-M", footprint="Package_SON:Infineon_PG-USON-10-4",
        x=32.5, y=69.5, rot=0.0, layer="B.Cu", body_w=3.0, body_h=3.0,
        lcsc="GLOBAL-DK", mpn="SLS32AIA010MKUSON10XTMB2", source="GlobalSourcing",
        cpl_rot_offset=270.0, mask_exp_side=0.030,
        pads=fp_uson10_optiga({"1": "GND", "3": "I2C_SDA", "8": "I2C_SCL", "9": "OPT_RST", "10": "3V3", "11": "GND"}),
        pin1_dot=(-2.1, 1.8),
    ))

    # U4: ATECC608B-MAHDA-T (UDFN-8 3x2mm, LCSC C17561150)
    b.add_comp(Component(
        ref="U4", value="ATECC608B", footprint="Package_DFN_QFN:DFN-8-1EP_3x2mm_P0.5mm_EP1.36x1.46mm",
        x=13.5, y=69.5, rot=0.0, layer="B.Cu", body_w=3.0, body_h=2.0,
        lcsc="C17561150", mpn="ATECC608B-MAHDA-T", source="LCSC",
        cpl_rot_offset=270.0, mask_exp_side=0.030,
        pads=fp_udfn8_atecc({"4": "GND", "5": "I2C_SDA", "6": "I2C_SCL", "8": "3V3", "9": "GND"}),
        pin1_dot=(-2.1, 1.4),
    ))

    # J1: USB-C (HRO TYPE-C-31-M-12, LCSC C165948) with routed plated slots
    b.add_comp(Component(
        ref="J1", value="USB-C-16P", footprint="Connector_USB:USB_C_Receptacle_HRO_TYPE-C-31-M-12",
        x=23.0, y=3.2, rot=0.0, layer="B.Cu", body_w=8.94, body_h=7.30,
        lcsc="C165948", mpn="TYPE-C-31-M-12", source="LCSC",
        cpl_rot_offset=180.0, mask_exp_side=0.025,
        pads=fp_usbc_hro_m12({
            "GND": "GND", "VBUS": "VBUS", "CC1": "USB_CC1", "CC2": "USB_CC2",
            "DP": "USB_DP_RAW", "DN": "USB_DM_RAW",
        }),
    ))

    # U6: USBLC6-2SC6 (heavily stocked LCSC C2827654), placed at Y=13.4 close to J1
    b.add_comp(Component(
        ref="U6", value="USBLC6-2SC6", footprint="Package_TO_SOT_SMD:SOT-23-6",
        x=23.0, y=13.4, rot=0.0, layer="B.Cu", body_w=2.9, body_h=1.6,
        lcsc="C2827654", mpn="USBLC6-2SC6", source="LCSC",
        cpl_rot_offset=180.0, mask_exp_side=0.040,
        pads=fp_sot23_6({
            "1": "USB_DP_RAW", "2": "GND", "3": "USB_DM_RAW",
            "4": "USB_DM", "5": "VBUS", "6": "USB_DP",
        }), pin1_dot=(-1.6, -1.7),
    ))

    # U5: AP2112K-3.3TRG1 600mA LDO (LCSC C51118)
    b.add_comp(Component(
        ref="U5", value="AP2112K-3.3", footprint="Package_TO_SOT_SMD:SOT-23-5",
        x=12.0, y=14.2, rot=0.0, layer="B.Cu", body_w=2.9, body_h=1.6,
        lcsc="C51118", mpn="AP2112K-3.3TRG1", source="LCSC",
        cpl_rot_offset=180.0, mask_exp_side=0.040,
        pads=fp_sot23_5({"1": "VBUS", "2": "GND", "3": "VBUS", "4": "", "5": "3V3"}),
        pin1_dot=(-1.6, -1.7),
    ))

    # Q1: AO3400A LCD Backlight N-MOSFET (LCSC C20917, AOS 2.40mm row pitch)
    b.add_comp(Component(
        ref="Q1", value="AO3400A", footprint="Package_TO_SOT_SMD:SOT-23",
        x=35.0, y=17.5, rot=0.0, layer="B.Cu", body_w=2.9, body_h=1.3,
        lcsc="C20917", mpn="AO3400A", source="LCSC",
        cpl_rot_offset=180.0, mask_exp_side=0.040,
        pads=fp_sot23_3({"1": "LCD_BL", "2": "GND", "3": "LCD_LEDK"}),
        pin1_dot=(-1.85, -1.95),
    ))

    # J2: XUNPU FPC-05F-14PH20 14-Pin 0.50mm ZIF Connector (LCSC C2856800)
    # Placed at Y=24.6 -> anchor pads at Y=25.575 (2.375mm below slot edge at Y=29.2 for relaxed S-bend & clean SW2/SW3 clearance!)
    # Locked to EastRising ER-TFT020-3 (true 0.50mm ZIF plug-in 2.0" ST7789V IPS!) exact 14-pin pinout:
    #   1=NC, 2=GND, 3=LED-, 4=LED+, 5=GND, 6=/RESET, 7=RS(DC), 8=SDA(MOSI), 9=SCK, 10=VDD(3V3), 11=IOVDD(3V3), 12=CS, 13=GND, 14=NC
    b.add_comp(Component(
        ref="J2", value="FPC-14P-0.5mm", footprint="Connector_FFC-FPC:XUNPU_FPC-05F-14PH20_1x14-2MP_P0.50mm",
        x=23.0, y=24.6, rot=180.0, layer="B.Cu", body_w=11.40, body_h=5.12,
        lcsc="C2856800", mpn="FPC-05F-14PH20", source="LCSC",
        cpl_rot_offset=0.0, mask_exp_side=0.025,
        pads=fp_fpc14_xunpu({
            "1": "", "2": "GND", "3": "LCD_LEDK", "4": "LCD_LEDA",
            "5": "GND", "6": "LCD_RST", "7": "LCD_DC", "8": "LCD_MOSI",
            "9": "LCD_SCK", "10": "3V3", "11": "3V3", "12": "LCD_CS",
            "13": "GND", "14": "",
        }), pin1_dot=(-3.8, 2.3),
    ))

    # J3: 6-Pad 1.27mm SWD / Recovery Pogo Strip (pin 1 = 3V3 marked with silk dot!)
    b.add_comp(Component(
        ref="J3", value="SWD-6P-1.27mm", footprint="Ironbond:SWD_Pogo_1x06_P1.27mm",
        x=23.0, y=85.0, rot=0.0, layer="B.Cu", body_w=8.0, body_h=2.2,
        lcsc="DNP", mpn="PCB-PADS", source="DNP",
        pads=fp_swd6_pogo(["3V3", "SWDIO", "SWCLK", "NRST", "GND", "BOOT0"]),
        pin1_dot=(-3.8, 1.2),
    ))

    # Front SMD Tactile Switches (F.Cu, 10.0mm pitch, Y=19.0, exact XKB TS-1187A-B-A-B land pattern)
    for ref, lbl, bx, net in [
        ("SW1", "LEFT",    8.0, "BTN_LEFT"),
        ("SW2", "RIGHT",  18.0, "BTN_RIGHT"),
        ("SW3", "REJECT", 28.0, "BTN_REJECT"),
        ("SW4", "APPROVE",38.0, "BTN_APPROVE"),
    ]:
        b.add_comp(Component(
            ref=ref, value=f"BTN_{lbl}", footprint="Button_Switch_SMD:SW_SPST_TS1187A_5.1x5.1mm",
            x=bx, y=19.0, rot=0.0, layer="F.Cu", body_w=5.1, body_h=5.1,
            lcsc="C318884", mpn="TS-1187A-B-A-B", source="LCSC",
            cpl_rot_offset=0.0,
            pads=fp_tact_smd_5x5(net), silk_label=lbl,
        ))

    # Rear micro tactile recovery switches (exact XUNPU TS-1088-AR02016 land pattern)
    b.add_comp(Component(
        ref="SW5", value="RST", footprint="Button_Switch_SMD:SW_SPST_XUNPU_TS1088_4x3mm",
        x=38.5, y=54.0, rot=90.0, layer="B.Cu", body_w=4.0, body_h=3.0,
        lcsc="C720477", mpn="TS-1088-AR02016", source="LCSC",
        cpl_rot_offset=0.0,
        pads=fp_tact_micro_3x4("NRST", "GND"),
    ))
    b.add_comp(Component(
        ref="SW6", value="BOOT0", footprint="Button_Switch_SMD:SW_SPST_XUNPU_TS1088_4x3mm",
        x=38.5, y=44.5, rot=90.0, layer="B.Cu", body_w=4.0, body_h=3.0,
        lcsc="C720477", mpn="TS-1088-AR02016", source="LCSC",
        cpl_rot_offset=0.0,
        pads=fp_tact_micro_3x4("BOOT0", "3V3"),
    ))

    # Passives (0603 JLCPCB Basic)
    def add_0603(ref: str, val: str, x: float, y: float, rot: float, n1: str, n2: str, lcsc: str, mpn: str):
        b.add_comp(Component(
            ref=ref, value=val,
            footprint="Resistor_SMD:R_0603_1608Metric" if ref.startswith("R") else "Capacitor_SMD:C_0603_1608Metric",
            x=x, y=y, rot=rot, layer="B.Cu", body_w=1.6, body_h=0.8,
            lcsc=lcsc, mpn=mpn, source="LCSC", pads=fp_0603(n1, n2),
        ))

    # R1 (CC1 -> right side, next to A5 at X=24.25), R2 (CC2 -> left side, next to B5 at X=21.25)
    add_0603("R1", "5.1k", 29.5, 9.2, 0.0, "GND", "USB_CC1", "C23186", "0603WAF5101T5E")
    add_0603("R2", "5.1k", 16.5, 9.2, 0.0, "USB_CC2", "GND", "C23186", "0603WAF5101T5E")
    # R3: TROPIC01 CSN 47k pull-up (per verified TS1702 schematic); R10: TROPIC01 MISO 47k pull-up (prevents floating SDO)
    add_0603("R3",  "47k", 11.0, 46.5, 0.0, "TR_CS",   "3V3", "C25819", "0603WAF4702T5E")
    add_0603("R10", "47k", 15.2, 46.5, 0.0, "TR_MISO", "3V3", "C25819", "0603WAF4702T5E")
    # R4, R5: I2C1 4.7k pull-ups
    add_0603("R4", "4.7k", 21.5, 70.5, 90.0, "I2C_SCL", "3V3", "C23162", "0603WAF4701T5E")
    add_0603("R5", "4.7k", 24.5, 70.5, 90.0, "I2C_SDA", "3V3", "C23162", "0603WAF4701T5E")
    # R6 (OPTIGA RST 10k pull-up), R7 (BOOT0 10k pull-down), R8 (Q1 Gate 10k pull-down), R9 (Backlight 10R Basic -> 35-40mA safe!)
    add_0603("R6", "10k",  37.5, 69.5, 90.0, "OPT_RST", "3V3", "C25804", "0603WAF1002T5E")
    add_0603("R7", "10k",  28.5, 63.0, 90.0, "BOOT0",   "GND", "C25804", "0603WAF1002T5E")
    add_0603("R8", "10k",  35.0, 12.8,  0.0, "LCD_BL",  "GND", "C25804", "0603WAF1002T5E")
    add_0603("R9", "10R",  35.0, 23.0,  0.0, "3V3", "LCD_LEDA", "C22775", "0603WAF1000T5E")

    # C1: STM32 VCAP 4.7uF tucked right below U1.22 (Y=47.45 -> >=0.25mm mask-to-GND-trace clearance, ~2.5mm VCAP stub!)
    add_0603("C1", "4.7uF", 20.95, 47.45, -90.0, "VCAP", "GND", "C19666", "CL10A475KO8NNNC")
    # STM32 VDD/VDDA/VBAT decoupling caps pulled tightly against their supply pins!
    add_0603("C2",  "100nF", 29.8, 57.2, 90.0, "3V3", "GND", "C14663", "CC0603KRX7R9BB104")  # near U1.1 VBAT & U1.48 VDD
    add_0603("C3",  "100nF", 29.8, 52.6, 90.0, "3V3", "GND", "C14663", "CC0603KRX7R9BB104")  # near U1.9 VDDA (100nF)
    add_0603("C15", "1uF",   31.8, 52.6, 90.0, "3V3", "GND", "C15849", "CL10A105KB8NNNC")    # near U1.9 VDDA (1uF per AN5373!)
    add_0603("C4",  "100nF", 16.8, 60.2,  0.0, "3V3", "GND", "C14663", "CC0603KRX7R9BB104")  # near U1.36 VDD
    add_0603("C5",  "100nF", 18.0, 48.0, 90.0, "3V3", "GND", "C14663", "CC0603KRX7R9BB104")  # near U1.24 VDD
    add_0603("C6",  "10uF",  31.2, 44.5, 90.0, "3V3", "GND", "C19702", "CL10A106KP8NNNC")    # 10uF MCU bulk 3V3 (per ST DS13086!)
    # TROPIC01 3x 100nF VCC decoupling (C8/C9 spaced cleanly so inner-plane antipads keep full 0.45mm ring!)
    add_0603("C7", "100nF", 11.2, 57.4,  0.0, "3V3", "GND", "C14663", "CC0603KRX7R9BB104")
    add_0603("C8", "100nF",  6.4, 55.1, 90.0, "3V3", "GND", "C14663", "CC0603KRX7R9BB104")
    add_0603("C9", "100nF",  6.4, 50.1, 90.0, "3V3", "GND", "C14663", "CC0603KRX7R9BB104")
    # OPTIGA + ATECC 100nF decoupling
    add_0603("C10", "100nF", 32.5, 73.6, 0.0, "3V3", "GND", "C14663", "CC0603KRX7R9BB104")
    add_0603("C11", "100nF", 13.5, 73.6, 0.0, "3V3", "GND", "C14663", "CC0603KRX7R9BB104")
    # LDO 1uF in / 4.7uF out adjacent to U5 + local 100nF VBUS bypass near U6 + NRST 100nF close to U1.7
    add_0603("C12", "1uF",   8.2, 13.6, 90.0, "VBUS", "GND", "C15849", "CL10A105KB8NNNC")
    add_0603("C13", "4.7uF", 10.8, 17.8,  0.0, "3V3",  "GND", "C19666", "CL10A475KO8NNNC")
    add_0603("C16", "100nF", 26.8, 13.6, 90.0, "VBUS", "GND", "C14663", "CC0603KRX7R9BB104")
    add_0603("C14", "100nF", 33.4, 56.5, 90.0, "NRST", "GND", "C14663", "CC0603KRX7R9BB104")

    # 3x Optical Fiducials on BOTH sides (fixed: explicit pads=fp_fiducial() keyword arg; FID6 moved to (40.5, 79.0)!)
    for idx, (fx, fy) in enumerate([(7.5, 7.0), (38.5, 7.0), (38.5, 81.0)], 1):
        b.add_comp(Component(
            ref=f"FID{idx}", value="FID", footprint="Fiducial:Fiducial_1mm_Mask2mm",
            x=fx, y=fy, rot=0.0, layer="B.Cu", body_w=2.0, body_h=2.0,
            lcsc="DNP", mpn="FID", source="DNP", mask_exp_side=0.50,
            pads=fp_fiducial(),
        ))
    for idx, (fx, fy) in enumerate([(7.5, 11.5), (38.5, 11.5), (40.5, 79.0)], 4):
        b.add_comp(Component(
            ref=f"FID{idx}", value="FID", footprint="Fiducial:Fiducial_1mm_Mask2mm",
            x=fx, y=fy, rot=0.0, layer="F.Cu", body_w=2.0, body_h=2.0,
            lcsc="DNP", mpn="FID", source="DNP", mask_exp_side=0.50,
            pads=fp_fiducial(),
        ))

    # =========================================================================
    # 7. PLANE FANOUT VIAS (GND -> In1.Cu, 3V3 -> In2.Cu)
    # =========================================================================
    # Thermal via grids inside Exposed Pads (all GND, JLCPCB Epoxy Filled & Capped)
    for dx in (-1.5, 0.0, 1.5):
        for dy in (-1.5, 0.0, 1.5):
            b.add_via(23.0 + dx, 54.0 + dy, "GND")
    for dx in (-0.65, 0.65):
        for dy in (-0.65, 0.65):
            b.add_via(11.0 + dx, 52.8 + dy, "GND")
    for dy in (-0.55, 0.55):
        b.add_via(32.5, 69.5 + dy, "GND")
    b.add_via(13.5, 69.5, "GND")

    def fanout_plane(ref: str, num: str, dx: float, dy: float, w: float = 0.18, vert_first: Optional[bool] = None):
        p = b.pad_obj(ref, num)
        assert p.net in ("GND", "3V3")
        vx, vy = round(p.wx + dx, 4), round(p.wy + dy, 4)
        if vert_first is True and abs(dx) > 1e-4 and abs(dy) > 1e-4:
            b.route([(p.wx, p.wy), (p.wx, vy), (vx, vy)], w, p.layer, p.net)
        elif vert_first is False and abs(dx) > 1e-4 and abs(dy) > 1e-4:
            b.route([(p.wx, p.wy), (vx, p.wy), (vx, vy)], w, p.layer, p.net)
        else:
            b.route([(p.wx, p.wy), (vx, vy)], w, p.layer, p.net)
        b.add_via(vx, vy, p.net)

    # U1 STM32 GND & 3V3 fanouts
    fanout_plane("U1", "1",   0.85,  0.20, 0.18)  # VBAT (3V3)
    fanout_plane("U1", "8",   0.85,  0.00, 0.18)  # VSSA (GND)
    fanout_plane("U1", "9",   1.55, -0.15, 0.18)  # VDDA (3V3)
    fanout_plane("U1", "23", -0.80, -1.45, 0.18, vert_first=True)  # VSS (GND)
    fanout_plane("U1", "24", -1.00, -0.85, 0.18, vert_first=True)  # VDD (3V3)
    fanout_plane("U1", "35", -0.85,  0.00, 0.18)  # VSS (GND)
    fanout_plane("U1", "36", -0.85,  0.65, 0.18)  # VDD (3V3)
    fanout_plane("U1", "47",  0.00,  0.90, 0.18)  # VSS (GND)
    fanout_plane("U1", "48",  0.80,  0.90, 0.18)  # VDD (3V3)

    # U2 TROPIC01 GND/PULLDN & 3V3/PULLUP fanouts
    fanout_plane("U2", "1",   0.75,  0.65, 0.14)  # VCC
    fanout_plane("U2", "2",   0.85,  0.00, 0.14)  # GND
    p2, p3 = b.pad_pos("U2", "2"), b.pad_pos("U2", "3")
    b.route([p3, (p3[0] + 0.85, p3[1]), (p2[0] + 0.85, p2[1])], 0.14, "B.Cu", "GND")
    p9, p10 = b.pad_pos("U2", "9"), b.pad_pos("U2", "10")
    b.route([p9, (p9[0], p9[1] - 0.80), (p10[0], p10[1] - 0.80), p10], 0.14, "B.Cu", "GND")
    b.add_via((p9[0] + p10[0]) / 2, p9[1] - 0.80, "GND")
    fanout_plane("U2", "11",  0.00, -1.45, 0.14, vert_first=True)
    fanout_plane("U2", "12", -0.85, -0.90, 0.14, vert_first=True)
    fanout_plane("U2", "22", -1.00, -0.70, 0.14, vert_first=False)
    fanout_plane("U2", "23", -1.75,  0.00, 0.14, vert_first=False)
    fanout_plane("U2", "24", -1.00,  0.70, 0.14, vert_first=False)
    p30, p31 = b.pad_pos("U2", "30"), b.pad_pos("U2", "31")
    b.route([p30, (p30[0], p30[1] + 0.80), (p31[0], p31[1] + 0.80), p31], 0.14, "B.Cu", "GND")
    b.add_via((p30[0] + p31[0]) / 2, p30[1] + 0.80, "GND")

    # U3 OPTIGA & U4 ATECC608B
    fanout_plane("U3", "1",   0.85,  0.25, 0.18)
    fanout_plane("U3", "10", -0.85,  0.25, 0.18)
    fanout_plane("U4", "4",   0.85, -0.25, 0.18)
    fanout_plane("U4", "8",  -0.85,  0.25, 0.18)

    # U5, U6, Q1, J1, J2, J3, SW1..6
    fanout_plane("U5", "2",  0.00, -1.05, 0.22)
    fanout_plane("U5", "5",  0.00,  1.05, 0.28)
    fanout_plane("U6", "2",  0.00, -0.95, 0.20)
    fanout_plane("Q1", "2", -0.95,  0.00, 0.22)
    fanout_plane("J1", "A1",  0.40, 1.30, 0.22)
    fanout_plane("J1", "A12",-0.40, 1.30, 0.22)

    # J2 14-pin FPC power/GND pins (ER-TFT020-3: 2=GND, 5=GND, 10=VDD, 11=IOVDD, 13=GND)
    fanout_plane("J2", "2",   0.00, -1.05, 0.16)
    fanout_plane("J2", "5",   0.00, -1.05, 0.16)
    p10_j2, p11_j2 = b.pad_pos("J2", "10"), b.pad_pos("J2", "11")
    b.route([p10_j2, (p10_j2[0], p10_j2[1] - 1.05), (p11_j2[0], p11_j2[1] - 1.05), p11_j2], 0.16, "B.Cu", "3V3")
    b.add_via((p10_j2[0] + p11_j2[0]) / 2.0, p10_j2[1] - 1.05, "3V3")
    fanout_plane("J2", "13",  0.00, -1.05, 0.16)
    # MP1 & MP2: place GND vias cleanly BELOW anchor pads (clear of USB_DM at X=16.40 and J2 signal pads!)
    fanout_plane("J2", "MP1",  0.00, -1.65, 0.26)
    fanout_plane("J2", "MP2",  0.00, -1.65, 0.26)

    fanout_plane("J3", "1",  0.00,  1.50, 0.20)
    fanout_plane("J3", "5",  0.00,  1.50, 0.20)

    for sw in ("SW1", "SW2", "SW3", "SW4"):
        p3, p4 = b.pad_pos(sw, "3"), b.pad_pos(sw, "4")
        b.route([p3, p4], 0.22, "F.Cu", "GND")
        b.add_via((p3[0] + p4[0]) / 2, p3[1], "GND")
    fanout_plane("SW5", "2", 0.0, -1.45, 0.20)
    fanout_plane("SW6", "2", 0.0, -1.45, 0.20)

    # All 0603 passives GND / 3V3 fanouts (cleanly outside pads!)
    for c in b.components:
        if c.ref[0] in ("R", "C"):
            for p in c.pads:
                if p.net in ("GND", "3V3"):
                    dx, dy = p.wx - c.x, p.wy - c.y
                    L = math.hypot(dx, dy) or 1.0
                    vx, vy = round(p.wx + (dx / L) * 0.90, 4), round(p.wy + (dy / L) * 0.90, 4)
                    b.route([(p.wx, p.wy), (vx, vy)], 0.20, "B.Cu", p.net)
                    b.add_via(vx, vy, p.net)

    # =========================================================================
    # 8. HAND-CRAFTED CRITICAL SHORT ROUTES (VCAP, SPI2, COUPLED USB D+/D- PAIR)
    # =========================================================================
    # 8A. STM32 VCAP (Pin 22 at X=21.25, Y=50.5625) -> C1.1 (X=20.95, Y=48.50) — <=2.1mm stub!
    u1_vc, c1_1 = b.pad_pos("U1", "22"), b.pad_pos("C1", "1")
    b.route([u1_vc, (u1_vc[0], c1_1[1]), c1_1], 0.24, "B.Cu", "VCAP")

    # 8B. SPI2: STM32(25..28) -> TROPIC01(8..5) — 4 parallel traces on B.Cu with clean F.Cu tap on TR_MISO for R10!
    # Fan out slightly at X=14.1..15.5 so a Ø0.45mm via on TR_MISO at (14.80, 52.20) has >0.35mm clearance to SCK & MOSI!
    p_s_cs,   p_t_cs   = b.pad_pos("U1", "25"), b.pad_pos("U2", "8")
    p_s_sck,  p_t_sck  = b.pad_pos("U1", "26"), b.pad_pos("U2", "7")
    p_s_miso, p_t_miso = b.pad_pos("U1", "27"), b.pad_pos("U2", "6")
    p_s_mosi, p_t_mosi = b.pad_pos("U1", "28"), b.pad_pos("U2", "5")
    b.route([p_s_cs,   (17.2, p_s_cs[1]),   (17.2, 51.10), (14.1, 51.10), (14.1, p_t_cs[1]),   p_t_cs],   MIN_TRACE_W, "B.Cu", "TR_CS")
    b.route([p_s_sck,  (16.8, p_s_sck[1]),  (16.8, 51.55), (14.3, 51.55), (14.3, p_t_sck[1]),  p_t_sck],  MIN_TRACE_W, "B.Cu", "TR_SCK")
    b.route([p_s_miso, (16.4, p_s_miso[1]), (16.4, 52.20), (14.8, 52.20), p_t_miso],                      MIN_TRACE_W, "B.Cu", "TR_MISO")
    b.add_via(14.80, 52.20, "TR_MISO")
    b.route([p_s_mosi, (16.8, p_s_mosi[1]), (16.8, 52.90), (14.3, 52.90), (14.3, p_t_mosi[1]), p_t_mosi], MIN_TRACE_W, "B.Cu", "TR_MOSI")

    # 8C. USB-C A6/B6 (DP) & A7/B7 (DN) -> U6(1, 3) clean bridge
    j1_b6, j1_a7, j1_a6, j1_b7 = [b.pad_pos("J1", n) for n in ("B6", "A7", "A6", "B7")]
    u6_1, u6_3 = b.pad_pos("U6", "1"), b.pad_pos("U6", "3")
    b.route([j1_b7, (23.75, 8.7)], USB_TRACE_W, "B.Cu", "USB_DM_RAW")
    b.add_via(23.75, 8.7, "USB_DM_RAW")
    b.route([j1_a7, (22.75, 9.4)], USB_TRACE_W, "B.Cu", "USB_DM_RAW")
    b.add_via(22.75, 9.4, "USB_DM_RAW")
    b.route([(23.75, 8.7), (22.05, 8.7), (22.05, 10.6)], USB_TRACE_W, "F.Cu", "USB_DM_RAW")
    b.route([(22.75, 9.4), (22.05, 9.4)], USB_TRACE_W, "F.Cu", "USB_DM_RAW")
    b.add_via(22.05, 10.6, "USB_DM_RAW")
    b.route([(22.05, 10.6), u6_3], USB_TRACE_W, "B.Cu", "USB_DM_RAW")

    b.route([j1_a6, (23.25, 10.6), (23.95, 10.6), u6_1], USB_TRACE_W, "B.Cu", "USB_DP_RAW")
    b.route([j1_b6, (22.25, 10.1), (23.25, 10.1), (23.25, 10.6)], USB_TRACE_W, "B.Cu", "USB_DP_RAW")

    # 8D. COUPLED USB D+/D- DIFFERENTIAL PAIR ON F.Cu OVER SOLID In1.Cu GND!
    # U6.4 (USB_DM at 22.05, 14.55) & U6.6 (USB_DP at 23.95, 14.55) ->
    # Outer L-bend: USB_DP lower horizontal (Y=15.55) -> left vertical (X=13.55 -> 16.00) -> U1.33 (Y=55.25).
    # Inner L-bend: USB_DM upper horizontal (Y=16.15 -> 15.95) -> right vertical (X=13.95 -> 16.40) -> U1.32 (Y=54.75).
    # Zero crossings, tight 0.40mm center pitch (0.22mm gap), flanked by GND stitching vias!
    u6_4, u6_6 = b.pad_pos("U6", "4"), b.pad_pos("U6", "6")
    u1_32, u1_33 = b.pad_pos("U1", "32"), b.pad_pos("U1", "33")
    b.route([u6_4, (22.05, 16.15)], USB_TRACE_W, "B.Cu", "USB_DM")
    b.add_via(22.05, 16.15, "USB_DM")
    b.route([u6_6, (23.95, 15.55)], USB_TRACE_W, "B.Cu", "USB_DP")
    b.add_via(23.95, 15.55, "USB_DP")
    # GND stitching vias flanking USB launch
    b.add_via(21.10, 14.80, "GND")
    b.add_via(24.90, 15.55, "GND")

    b.route([
        (22.05, 16.15), (20.80, 16.15), (20.60, 15.95), (13.95, 15.95), (13.95, 22.80),
        (16.40, 25.25), (16.40, 54.75), (18.20, 54.75),
    ], USB_TRACE_W, "F.Cu", "USB_DM")
    b.route([
        (23.95, 15.55), (13.55, 15.55), (13.55, 23.00),
        (16.00, 25.45), (16.00, 55.25), (17.60, 55.25),
    ], USB_TRACE_W, "F.Cu", "USB_DP")
    b.add_via(18.20, 54.75, "USB_DM")
    b.add_via(17.60, 55.25, "USB_DP")
    b.add_via(17.50, 54.15, "GND")
    b.route([(18.20, 54.75), u1_32], USB_TRACE_W, "B.Cu", "USB_DM")
    b.route([(17.60, 55.25), u1_33], USB_TRACE_W, "B.Cu", "USB_DP")

    # Front switch pairs (pins 1 & 2 bridged on F.Cu)
    for sw, net in [("SW1", "BTN_LEFT"), ("SW2", "BTN_RIGHT"), ("SW3", "BTN_REJECT"), ("SW4", "BTN_APPROVE")]:
        b.route([b.pad_pos(sw, "1"), b.pad_pos(sw, "2")], 0.20, "F.Cu", net)

    # =========================================================================
    # 9. PRE-EMIT ALL ESCAPE FANOUT STUBS BEFORE ROUTING (ZERO CROSSINGS!)
    # =========================================================================
    router = GridRouter(b, step=0.20)

    def esc(ref: str, num: str, dx: float = 0.0, dy: float = 0.0, w: float = MIN_TRACE_W,
            vert_first: bool = True) -> Tuple[Tuple[float, float], str]:
        p = b.pad_obj(ref, num)
        ex, ey = round(p.wx + dx, 4), round(p.wy + dy, 4)
        if abs(dx) > 1e-4 or abs(dy) > 1e-4:
            if abs(dx) > 1e-4 and abs(dy) > 1e-4:
                if vert_first:
                    b.route([(p.wx, p.wy), (p.wx, ey), (ex, ey)], w, p.layer, p.net)
                else:
                    b.route([(p.wx, p.wy), (ex, p.wy), (ex, ey)], w, p.layer, p.net)
            else:
                b.route([(p.wx, p.wy), (ex, ey)], w, p.layer, p.net)
        return (ex, ey), p.layer

    def conn(a: Tuple[Tuple[float, float], str], tgt: Tuple[Tuple[float, float], str],
             net: str, width: float = MIN_TRACE_W, prefer: Optional[str] = None):
        router.route_two(a[0], a[1], tgt[0], tgt[1], net, width=width, prefer_layer=prefer)

    # Power & USB-C CC escapes
    e_j1a4 = esc("J1", "A4", 0.0, 1.35, PWR_TRACE_W)
    e_j1a9 = esc("J1", "A9", 0.0, 1.35, PWR_TRACE_W)
    e_u6_5 = esc("U6", "5",  0.0, 0.95, PWR_TRACE_W)
    e_c16  = esc("C16","1",  0.0, 0.0,  PWR_TRACE_W)
    e_u5_1 = esc("U5", "1",  0.0, -0.80, PWR_TRACE_W)
    e_u5_3 = esc("U5", "3",  0.0, -0.80, PWR_TRACE_W)
    e_c12  = esc("C12","1",  0.0, 0.0,  PWR_TRACE_W)

    e_cc1_j1, e_cc1_r1 = esc("J1", "A5", 0.0, 1.35, 0.16), esc("R1", "2", 0.0, 0.0, 0.16)
    e_cc2_j1, e_cc2_r2 = esc("J1", "B5", 0.0, 1.35, 0.16), esc("R2", "1", 0.0, 0.0, 0.16)

    e_r3_1  = esc("R3",  "1", 0.0, 0.0)
    e_r10_1 = esc("R10", "1", 0.0, 0.0)

    e_scl_u1 = esc("U1", "42",  0.00, 0.95, 0.16)
    e_scl_r4 = esc("R4", "1",   0.00, 0.00, 0.16)
    e_scl_u3 = esc("U3", "8",  -0.90, 0.00, 0.16, vert_first=False)
    e_scl_u4 = esc("U4", "6",  -0.90, 0.00, 0.16, vert_first=False)

    e_sda_u1 = esc("U1", "43",  0.00, 1.45, 0.16)
    e_sda_r5 = esc("R5", "1",   0.00, 0.00, 0.16)
    e_sda_u3 = esc("U3", "3",   0.90, 0.00, 0.16, vert_first=False)
    e_sda_u4 = esc("U4", "5",  -0.45, -1.00, 0.16, vert_first=True)

    # Monotonic vertical-first staircase on U1 bottom pins (13..21)
    e_btn3_u1   = esc("U1", "13",  2.20, -1.00, MIN_TRACE_W, vert_first=True)
    e_cs_u1     = esc("U1", "14",  2.00, -1.50, MIN_TRACE_W, vert_first=True)
    e_sck_u1    = esc("U1", "15",  1.80, -2.00, MIN_TRACE_W, vert_first=True)
    e_mosi_u1   = esc("U1", "17",  2.10, -2.50, MIN_TRACE_W, vert_first=True)
    e_dc_u1     = esc("U1", "18",  1.90, -3.00, MIN_TRACE_W, vert_first=True)
    e_rst_u1    = esc("U1", "19",  1.70, -3.50, MIN_TRACE_W, vert_first=True)
    e_optrst_u1 = esc("U1", "20",  1.50, -4.00, MIN_TRACE_W, vert_first=True)
    e_bl_u1     = esc("U1", "21",  1.30, -4.50, MIN_TRACE_W, vert_first=True)

    # Non-crossing vertical-first fanout on J2 14-pin FPC pins (ER-TFT020-3: 3=LEDK, 4=LEDA, 6=RST, 7=DC, 8=MOSI, 9=SCK, 12=CS)
    e_ledk_j2 = esc("J2", "3",  -1.40, -2.00, 0.22, vert_first=True)
    e_leda_j2 = esc("J2", "4",  -0.80, -3.40, 0.22, vert_first=True)
    e_rst_j2  = esc("J2", "6",   0.00, -2.40, MIN_TRACE_W, vert_first=True)
    e_dc_j2   = esc("J2", "7",   0.00, -3.00, MIN_TRACE_W, vert_first=True)
    e_mosi_j2 = esc("J2", "8",   0.00, -3.60, MIN_TRACE_W, vert_first=True)
    e_sck_j2  = esc("J2", "9",   0.50, -4.20, MIN_TRACE_W, vert_first=True)
    e_cs_j2   = esc("J2", "12",  1.00, -2.20, MIN_TRACE_W, vert_first=True)

    e_optrst_u3 = esc("U3", "9", -0.90,  0.00, MIN_TRACE_W, vert_first=False)
    e_optrst_r6 = esc("R6", "1",  0.00,  0.00)
    e_bl_q1     = esc("Q1", "1",  0.00, -0.95)
    e_bl_r8     = esc("R8", "1",  0.00,  0.00)
    e_ledk_q1   = esc("Q1", "3",  0.00,  0.95, 0.22)
    e_leda_r9   = esc("R9", "2",  0.00,  0.00, 0.22)

    e_btn1_u1 = esc("U1", "11",  1.10,  0.00, MIN_TRACE_W, vert_first=False)
    e_btn2_u1 = esc("U1", "12",  1.70, -0.45, MIN_TRACE_W, vert_first=False)
    e_btn4_u1 = esc("U1", "29", -1.10,  0.00, MIN_TRACE_W, vert_first=False)
    e_sw1, e_sw2, e_sw3, e_sw4 = [esc(sw, "1", 0.0, 0.0) for sw in ("SW1", "SW2", "SW3", "SW4")]

    e_swclk_u1 = esc("U1", "37",  0.00,  1.35)
    e_swdio_u1 = esc("U1", "34", -1.25,  0.00, MIN_TRACE_W, vert_first=False)
    e_swdio_j3 = esc("J3", "2",   0.00, -1.60)
    e_swclk_j3 = esc("J3", "3",   0.00, -2.20)
    e_nrst_u1  = esc("U1", "7",   0.90,  0.00, MIN_TRACE_W, vert_first=False)
    e_nrst_c14 = esc("C14","1",   0.00,  0.00)
    e_nrst_sw5 = esc("SW5","1",   0.00,  0.00)
    e_nrst_j3  = esc("J3", "4",   0.00, -3.20)
    e_boot_u1  = esc("U1", "44",  0.00,  1.10)
    e_boot_r7  = esc("R7", "1",   0.00,  0.00)
    e_boot_sw6 = esc("SW6","1",   0.00,  0.00)
    e_boot_j3  = esc("J3", "6",   0.00, -1.60)

    # Route EVERY net with full obstacle awareness
    conn(e_j1a4, e_u6_5, "VBUS", PWR_TRACE_W, prefer="B.Cu")
    conn(e_u6_5, e_c16,  "VBUS", PWR_TRACE_W, prefer="B.Cu")
    conn(e_j1a9, e_u5_3, "VBUS", PWR_TRACE_W, prefer="B.Cu")
    conn(e_u5_3, e_u6_5, "VBUS", PWR_TRACE_W, prefer="F.Cu")
    conn(e_u5_1, e_c12,  "VBUS", PWR_TRACE_W, prefer="B.Cu")
    conn(e_u5_1, e_u5_3, "VBUS", PWR_TRACE_W, prefer="B.Cu")

    conn(e_cc1_j1, e_cc1_r1, "USB_CC1", 0.16, prefer="B.Cu")
    conn(e_cc2_j1, e_cc2_r2, "USB_CC2", 0.16, prefer="B.Cu")

    conn(e_r3_1,  ((15.0, 51.10), "B.Cu"), "TR_CS",   MIN_TRACE_W, prefer="B.Cu")
    conn(e_r10_1, ((14.80, 52.20), "F.Cu"), "TR_MISO", MIN_TRACE_W, prefer="F.Cu")

    conn(e_scl_u1, e_scl_r4, "I2C_SCL", 0.16, prefer="B.Cu")
    conn(e_scl_r4, e_scl_u4, "I2C_SCL", 0.16, prefer="B.Cu")
    conn(e_scl_r4, e_scl_u3, "I2C_SCL", 0.16, prefer="B.Cu")

    conn(e_sda_u1, e_sda_r5, "I2C_SDA", 0.16, prefer="F.Cu")
    conn(e_sda_r5, e_sda_u3, "I2C_SDA", 0.16, prefer="F.Cu")
    conn(e_sda_r5, e_sda_u4, "I2C_SDA", 0.16, prefer="F.Cu")

    conn(e_optrst_u1, e_optrst_r6, "OPT_RST", MIN_TRACE_W, prefer="F.Cu")
    conn(e_optrst_r6, e_optrst_u3, "OPT_RST", MIN_TRACE_W, prefer="B.Cu")

    conn(e_cs_u1,   e_cs_j2,   "LCD_CS",   MIN_TRACE_W, prefer="F.Cu")
    conn(e_sck_u1,  e_sck_j2,  "LCD_SCK",  MIN_TRACE_W, prefer="F.Cu")
    conn(e_mosi_u1, e_mosi_j2, "LCD_MOSI", MIN_TRACE_W, prefer="F.Cu")
    conn(e_dc_u1,   e_dc_j2,   "LCD_DC",   MIN_TRACE_W, prefer="F.Cu")
    conn(e_rst_u1,  e_rst_j2,  "LCD_RST",  MIN_TRACE_W, prefer="F.Cu")

    conn(e_bl_u1, e_bl_q1, "LCD_BL", MIN_TRACE_W, prefer="F.Cu")
    conn(e_bl_q1, e_bl_r8, "LCD_BL", MIN_TRACE_W, prefer="B.Cu")

    conn(e_ledk_q1, e_ledk_j2, "LCD_LEDK", 0.22, prefer="B.Cu")
    conn(e_leda_r9, e_leda_j2, "LCD_LEDA", 0.22, prefer="F.Cu")

    conn(e_btn1_u1, e_sw1, "BTN_LEFT",    MIN_TRACE_W, prefer="F.Cu")
    conn(e_btn2_u1, e_sw2, "BTN_RIGHT",   MIN_TRACE_W, prefer="F.Cu")
    conn(e_btn3_u1, e_sw3, "BTN_REJECT",  MIN_TRACE_W, prefer="F.Cu")
    conn(e_btn4_u1, e_sw4, "BTN_APPROVE", MIN_TRACE_W, prefer="F.Cu")

    conn(e_swclk_u1, e_swclk_j3, "SWCLK", MIN_TRACE_W, prefer="F.Cu")
    conn(e_swdio_u1, e_swdio_j3, "SWDIO", MIN_TRACE_W, prefer="F.Cu")

    conn(e_nrst_u1,  e_nrst_c14, "NRST", MIN_TRACE_W, prefer="B.Cu")
    conn(e_nrst_c14, e_nrst_sw5, "NRST", MIN_TRACE_W, prefer="B.Cu")
    conn(e_nrst_c14, e_nrst_j3,  "NRST", MIN_TRACE_W, prefer="F.Cu")

    conn(e_boot_u1, e_boot_r7,  "BOOT0", MIN_TRACE_W, prefer="B.Cu")
    conn(e_boot_r7, e_boot_sw6, "BOOT0", MIN_TRACE_W, prefer="F.Cu")
    conn(e_boot_r7, e_boot_j3,  "BOOT0", MIN_TRACE_W, prefer="F.Cu")

    # =========================================================================
    # 10. SILKSCREEN BRANDING & CLEAR LABELS (NO UNESCAPED QUOTES!)
    # =========================================================================
    b.silk_texts.extend([
        SilkText("F.SilkS", "IRONBOND V3", 23.0, 10.0, 1.3),
        SilkText("F.SilkS", "2.0IN ST7789V IPS", 23.0, 57.6, 1.1),
        SilkText("F.SilkS", "<",   8.0, 14.0, 1.2),
        SilkText("F.SilkS", ">",  18.0, 14.0, 1.2),
        SilkText("F.SilkS", "X",  28.0, 14.0, 1.2),
        SilkText("F.SilkS", "OK", 38.0, 14.0, 1.2),
        SilkText("B.SilkS", "IRONBOND V3 3XSE PQ", 23.0, 89.2, 1.0),
        SilkText("B.SilkS", "U1 STM32U585", 23.0, 61.2, 0.85),
        SilkText("B.SilkS", "U2 TROPIC01",  11.0, 60.6, 0.85),
        SilkText("B.SilkS", "U3 OPTIGA",    32.5, 76.8, 0.85),
        SilkText("B.SilkS", "U4 ATECC608B", 13.5, 76.8, 0.85),
        SilkText("B.SilkS", "SWD",          14.8, 85.0, 0.85),
        SilkText("B.SilkS", "RST",          38.5, 58.6, 0.85),
        SilkText("B.SilkS", "BOOT",         38.5, 49.0, 0.85),
    ])

    return b


# =============================================================================
# 11. STRICT EXACT-GEOMETRY DRC (COPPER, DRILL SPACING, VIA-IN-PAD, ROUNDED EDGE, NETLIST)
# =============================================================================
def run_drc(b: Board) -> Tuple[List[str], Dict[str, float]]:
    errors: List[str] = []
    stats = {
        "min_pad_pad": 99.0, "min_trace_trace": 99.0, "min_trace_pad": 99.0,
        "min_via_other": 99.0, "min_drill_edge_gap": 99.0, "min_edge_clear": 99.0,
    }

    all_pads: List[Tuple[str, Component, Pad]] = []
    for c in b.components:
        for p in c.pads:
            if p.kind == "np_thru_hole":
                continue
            all_pads.append((f"{c.ref}.{p.num}", c, p))

    # 0. Verify all 6 fiducials actually exist with pads!
    fids = [c for c in b.components if c.ref.startswith("FID")]
    if len(fids) != 6 or any(len(c.pads) != 1 for c in fids):
        errors.append(f"FIDUCIALS MISSING: found {len(fids)} fiducials, pad counts={[len(c.pads) for c in fids]}")

    # 1. Pad-to-pad clearance
    for i in range(len(all_pads)):
        n1, c1, p1 = all_pads[i]
        for j in range(i + 1, len(all_pads)):
            n2, c2, p2 = all_pads[j]
            if p1.net and p1.net == p2.net:
                continue
            if p1.layer != "ALL" and p2.layer != "ALL" and p1.layer != p2.layer:
                continue
            d = _dist_rect_rect(p1.wx, p1.wy, p1.wsx, p1.wsy, p2.wx, p2.wy, p2.wsx, p2.wsy)
            if d < stats["min_pad_pad"]:
                stats["min_pad_pad"] = d
            if d < MIN_CLEARANCE - 1e-6:
                errors.append(f"PAD-PAD {n1}({p1.net}) <-> {n2}({p2.net}) gap={d:.3f}mm < {MIN_CLEARANCE}mm")

    # 2. Trace-to-trace clearance + true rounded board edge clearance
    for i, t1 in enumerate(b.traces):
        for px, py in ((t1.x1, t1.y1), (t1.x2, t1.y2)):
            de = _dist_to_board_edge(px, py) - t1.width / 2.0
            if de < stats["min_edge_clear"]:
                stats["min_edge_clear"] = de
            if de < EDGE_CLEAR - 1e-6:
                errors.append(f"TRACE-EDGE {t1.layer}:{t1.net} ({px},{py}) gap={de:.3f}mm < {EDGE_CLEAR}mm")
        for j in range(i + 1, len(b.traces)):
            t2 = b.traces[j]
            if t1.layer != t2.layer or t1.net == t2.net:
                continue
            d = _dist_seg_seg(t1.x1, t1.y1, t1.x2, t1.y2, t2.x1, t2.y1, t2.x2, t2.y2) - (t1.width + t2.width) / 2.0
            if d < stats["min_trace_trace"]:
                stats["min_trace_trace"] = d
            if d < MIN_CLEARANCE - 1e-6:
                errors.append(f"TRACE-TRACE {t1.layer} {t1.net}({t1.x1},{t1.y1})-({t1.x2},{t1.y2}) <-> {t2.net}({t2.x1},{t2.y1})-({t2.x2},{t2.y2}) gap={d:.3f}mm")

    # 3. Trace-to-pad clearance + mask-opening-to-trace clearance (>= 0.09mm JLCPCB rule!)
    for t in b.traces:
        for pname, c, p in all_pads:
            if p.net == t.net:
                continue
            if p.layer != "ALL" and p.layer != t.layer:
                continue
            d = _dist_seg_rect(t.x1, t.y1, t.x2, t.y2, p.wx, p.wy, p.wsx, p.wsy) - t.width / 2.0
            if d < stats["min_trace_pad"]:
                stats["min_trace_pad"] = d
            if d < MIN_CLEARANCE - 1e-6:
                errors.append(f"TRACE-PAD {t.layer} {t.net}({t.x1},{t.y1})-({t.x2},{t.y2}) <-> {pname}({p.net}) gap={d:.3f}mm")
            if p.mask and not c.ref.startswith("FID"):
                dm = _dist_seg_rect(t.x1, t.y1, t.x2, t.y2, p.wx, p.wy, p.wsx + 2 * c.mask_exp_side, p.wsy + 2 * c.mask_exp_side) - t.width / 2.0
                if dm < 0.090 - 1e-6:
                    errors.append(f"MASK-TRACE {t.layer} {t.net}({t.x1},{t.y1})-({t.x2},{t.y2}) <-> {pname} mask_gap={dm:.4f}mm < 0.090mm")

    # 4. Via clearances (ALL-NET drill spacing + inner-plane antipad ring + non-thermal via-in-pad prohibition + edge/slot/mount)
    for i, v in enumerate(b.vias):
        vr = v.size / 2.0
        de = _dist_to_board_edge(v.x, v.y) - vr
        if de < stats["min_edge_clear"]:
            stats["min_edge_clear"] = de
        if de < EDGE_CLEAR - 1e-6:
            errors.append(f"VIA-EDGE {v.net}({v.x},{v.y}) gap={de:.3f}mm < {EDGE_CLEAR}mm")
        for j in range(i + 1, len(b.vias)):
            v2 = b.vias[j]
            cc = math.hypot(v.x - v2.x, v.y - v2.y)
            drill_gap = cc - (v.drill + v2.drill) / 2.0
            if drill_gap < stats["min_drill_edge_gap"]:
                stats["min_drill_edge_gap"] = drill_gap
            if drill_gap < 0.20 - 1e-6:
                errors.append(f"DRILL-DRILL {v.net}({v.x},{v.y}) <-> {v2.net}({v2.x},{v2.y}) hole_gap={drill_gap:.3f}mm < 0.20mm")
            if v.net == v2.net:
                continue
            d = cc - (v.size + v2.size) / 2.0
            if d < stats["min_via_other"]:
                stats["min_via_other"] = d
            if d < MIN_CLEARANCE - 1e-6:
                errors.append(f"VIA-VIA {v.net}({v.x},{v.y}) <-> {v2.net}({v2.x},{v2.y}) gap={d:.3f}mm")
            # Inner-plane antipad-to-plane-via annular ring check: an opposite-net antipad (d = v.size + 0.40) must NOT clip a plane via's copper!
            if (v.net in ("GND", "3V3")) or (v2.net in ("GND", "3V3")):
                req_cc = (v.size + v2.size + 0.40) / 2.0
                if cc < req_cc - 1e-6:
                    errors.append(f"PLANE-ANTIPAD-CLIP {v.net}({v.x},{v.y}) <-> {v2.net}({v2.x},{v2.y}) cc={cc:.3f}mm < {req_cc:.3f}mm")
        for pname, c, p in all_pads:
            d_pad = _dist_pt_rect(v.x, v.y, p.wx, p.wy, p.wsx, p.wsy) - vr
            if p.net == v.net:
                # Forbid via-in-pad on ALL ordinary SMD/pogo pads (only allow thermal EP pads!)
                if pname not in THERMAL_EP_PADS and d_pad < 0.0:
                    errors.append(f"VIA-IN-PAD (NON-THERMAL) {v.net}({v.x},{v.y}) intersects {pname}")
                continue
            if d_pad < stats["min_via_other"]:
                stats["min_via_other"] = d_pad
            if d_pad < MIN_CLEARANCE - 1e-6:
                errors.append(f"VIA-PAD {v.net}({v.x},{v.y}) <-> {pname}({p.net}) gap={d_pad:.3f}mm")
        for t in b.traces:
            if t.net == v.net:
                continue
            d = _dist_pt_seg(v.x, v.y, t.x1, t.y1, t.x2, t.y2) - vr - t.width / 2.0
            if d < stats["min_via_other"]:
                stats["min_via_other"] = d
            if d < MIN_CLEARANCE - 1e-6:
                errors.append(f"VIA-TRACE {v.net}({v.x},{v.y}) <-> {t.layer}:{t.net} gap={d:.3f}mm")
        ds = _dist_pt_rect(v.x, v.y, FPC_SLOT_CX, FPC_SLOT_CY, FPC_SLOT_W, FPC_SLOT_H) - vr
        if ds < EDGE_CLEAR:
            errors.append(f"VIA-SLOT {v.net}({v.x},{v.y}) gap={ds:.3f}mm")
        for mx, my in MOUNT_HOLES:
            dm = math.hypot(v.x - mx, v.y - my) - vr
            if dm < MOUNT_KEEPOUT_R - 0.5:
                errors.append(f"VIA-MOUNT {v.net}({v.x},{v.y}) near ({mx},{my}) d={dm:.3f}mm")

    for t in b.traces:
        ds = _dist_seg_rect(t.x1, t.y1, t.x2, t.y2, FPC_SLOT_CX, FPC_SLOT_CY, FPC_SLOT_W, FPC_SLOT_H) - t.width / 2.0
        if ds < EDGE_CLEAR:
            errors.append(f"TRACE-SLOT {t.layer}:{t.net} ({t.x1},{t.y1})-({t.x2},{t.y2}) gap={ds:.3f}mm")

    # 5. Soldermask dam check on every IC/connector
    for c in b.components:
        if len(c.pads) < 4:
            continue
        sm_pads = [p for p in c.pads if p.kind == "smd" and p.mask]
        exp = c.mask_exp_side
        for i in range(len(sm_pads)):
            p1 = sm_pads[i]
            for j in range(i + 1, len(sm_pads)):
                p2 = sm_pads[j]
                web = _dist_rect_rect(p1.wx, p1.wy, p1.wsx + 2 * exp, p1.wsy + 2 * exp,
                                      p2.wx, p2.wy, p2.wsx + 2 * exp, p2.wsy + 2 * exp)
                if web < 0.095:
                    errors.append(f"MASK-DAM {c.ref}.{p1.num}<->{p2.num} web={web:.4f}mm < 0.10mm")

    # 6. 100% Netlist Connectivity Check
    net_nodes: Dict[str, List[Tuple[str, float, float, str]]] = {}
    for pname, c, p in all_pads:
        if p.net:
            net_nodes.setdefault(p.net, []).append((pname, p.wx, p.wy, p.layer))
    for i, v in enumerate(b.vias):
        net_nodes.setdefault(v.net, []).append((f"V{i}", v.x, v.y, "ALL"))

    pad_lookup = {pname: p for pname, c, p in all_pads}
    for net, nodes in net_nodes.items():
        if len(nodes) <= 1:
            continue
        parent = list(range(len(nodes)))
        def find(a):
            while parent[a] != a:
                parent[a] = parent[parent[a]]
                a = parent[a]
            return a
        def union(a, c_):
            ra, rc = find(a), find(c_)
            if ra != rc:
                parent[ra] = rc
        if net in ("GND", "3V3"):
            plane_idxs = [i for i, n in enumerate(nodes) if n[3] == "ALL"]
            for i in range(1, len(plane_idxs)):
                union(plane_idxs[0], plane_idxs[i])
        for i in range(len(nodes)):
            for j in range(i + 1, len(nodes)):
                if nodes[i][3] == "ALL" or nodes[j][3] == "ALL" or nodes[i][3] == nodes[j][3]:
                    if math.hypot(nodes[i][1] - nodes[j][1], nodes[i][2] - nodes[j][2]) < 0.08:
                        union(i, j)
                    elif nodes[i][0] in pad_lookup and nodes[j][0].startswith("V"):
                        p = pad_lookup[nodes[i][0]]
                        if _dist_pt_rect(nodes[j][1], nodes[j][2], p.wx, p.wy, p.wsx, p.wsy) <= 0.05:
                            union(i, j)
                    elif nodes[j][0] in pad_lookup and nodes[i][0].startswith("V"):
                        p = pad_lookup[nodes[j][0]]
                        if _dist_pt_rect(nodes[i][1], nodes[i][2], p.wx, p.wy, p.wsx, p.wsy) <= 0.05:
                            union(i, j)
        traces_n = [t for t in b.traces if t.net == net]
        t_parent = list(range(len(traces_n)))
        def tfind(a):
            while t_parent[a] != a:
                t_parent[a] = t_parent[t_parent[a]]
                a = t_parent[a]
            return a
        for i, t1 in enumerate(traces_n):
            for j in range(i + 1, len(traces_n)):
                t2 = traces_n[j]
                if t1.layer == t2.layer and _dist_seg_seg(t1.x1, t1.y1, t1.x2, t1.y2, t2.x1, t2.y1, t2.x2, t2.y2) < 0.05:
                    ra, rc = tfind(i), tfind(j)
                    if ra != rc:
                        t_parent[ra] = rc
        cluster_node: Dict[int, int] = {}
        for ti, t in enumerate(traces_n):
            cl = tfind(ti)
            for ni, (name, nx, ny, nl) in enumerate(nodes):
                if nl != "ALL" and nl != t.layer:
                    continue
                if name in pad_lookup:
                    p = pad_lookup[name]
                    hit = _dist_seg_rect(t.x1, t.y1, t.x2, t.y2, p.wx, p.wy, p.wsx, p.wsy) <= 0.05
                else:
                    hit = _dist_pt_seg(nx, ny, t.x1, t.y1, t.x2, t.y2) <= 0.05
                if hit:
                    if cl in cluster_node:
                        union(cluster_node[cl], ni)
                    else:
                        cluster_node[cl] = ni
        pad_idxs = [i for i, n in enumerate(nodes) if not n[0].startswith("V")]
        roots = {find(i) for i in pad_idxs}
        if len(roots) > 1:
            groups = {}
            for i in pad_idxs:
                groups.setdefault(find(i), []).append(nodes[i][0])
            errors.append(f"DISCONNECTED NET {net}: {list(groups.values())}")

    return errors, stats


# =============================================================================
# 12. EXPORTERS (KiCad 8/9, 4-Layer Gerbers + Paste + G85 Drill, BOM/CPL, SVG/PNG)
# =============================================================================
def _uid(seed: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_DNS, f"ironbond-v3-{seed}"))


def _sexp_esc(s: str) -> str:
    return s.replace("\\", "\\\\").replace('"', '\\"')


def export_kicad_pcb(b: Board, path: Path):
    def ky(y: float) -> float:
        return round(BOARD_H - y, 4)

    lines = [
        '(kicad_pcb (version 20240108) (generator "ironbond_v3_gen")',
        '  (general (thickness 1.2) (legacy_teardrops no))',
        '  (paper "A4")',
        '  (layers',
        '    (0 "F.Cu" signal)',
        '    (1 "In1.Cu" power "GND")',
        '    (2 "In2.Cu" power "3V3")',
        '    (31 "B.Cu" signal)',
        '    (32 "B.Adhes" user "B.Adhesive")',
        '    (33 "F.Adhes" user "F.Adhesive")',
        '    (34 "B.Paste" user)',
        '    (35 "F.Paste" user)',
        '    (36 "B.SilkS" user "B.Silkscreen")',
        '    (37 "F.SilkS" user "F.Silkscreen")',
        '    (38 "B.Mask" user)',
        '    (39 "F.Mask" user)',
        '    (44 "Edge.Cuts" user)',
        '    (46 "B.CrtYd" user "B.Courtyard")',
        '    (47 "F.CrtYd" user "F.Courtyard")',
        '    (48 "B.Fab" user)',
        '    (49 "F.Fab" user)',
        '  )',
        '  (setup',
        '    (stackup',
        '      (layer "F.SilkS" (type "Top Silk Screen"))',
        '      (layer "F.Paste" (type "Top Solder Paste"))',
        '      (layer "F.Mask" (type "Top Solder Mask") (thickness 0.01) (color "Green"))',
        '      (layer "F.Cu" (type "copper") (thickness 0.035))',
        '      (layer "dielectric 1" (type "prepreg") (thickness 0.10) (material "FR4") (epsilon_r 4.05))',
        '      (layer "In1.Cu" (type "copper") (thickness 0.0152))',
        '      (layer "dielectric 2" (type "core") (thickness 0.8996) (material "FR4") (epsilon_r 4.5))',
        '      (layer "In2.Cu" (type "copper") (thickness 0.0152))',
        '      (layer "dielectric 3" (type "prepreg") (thickness 0.10) (material "FR4") (epsilon_r 4.05))',
        '      (layer "B.Cu" (type "copper") (thickness 0.035))',
        '      (layer "B.Mask" (type "Bottom Solder Mask") (thickness 0.01) (color "Green"))',
        '      (layer "B.Paste" (type "Bottom Solder Paste"))',
        '      (layer "B.SilkS" (type "Bottom Silk Screen"))',
        '      (copper_finish "ENIG")',
        '    )',
        '    (pad_to_mask_clearance 0.05)',
        '  )',
    ]
    for name, nid in sorted(b.nets.items(), key=lambda kv: kv[1]):
        lines.append(f'  (net {nid} "{_sexp_esc(name)}")')

    # Exact 12-segment rounded outline matching Gerber Edge.Cuts
    ec_pts = _rounded_rect_pts(0.0, 0.0, BOARD_W, BOARD_H, CORNER_R, segs=12)
    for i in range(len(ec_pts)):
        x1, y1 = ec_pts[i]
        x2, y2 = ec_pts[(i + 1) % len(ec_pts)]
        if math.hypot(x2 - x1, y2 - y1) > 1e-5:
            lines.append(f'  (gr_line (start {x1:.4f} {ky(y1):.4f}) (end {x2:.4f} {ky(y2):.4f}) (stroke (width 0.1) (type solid)) (layer "Edge.Cuts") (uuid "{_uid(f"ec-{i}")}"))')

    sx0, sx1 = FPC_SLOT_CX - FPC_SLOT_W / 2, FPC_SLOT_CX + FPC_SLOT_W / 2
    sy0, sy1 = FPC_SLOT_CY - FPC_SLOT_H / 2, FPC_SLOT_CY + FPC_SLOT_H / 2
    slot_pts = _rounded_rect_pts(sx0, sy0, sx1, sy1, FPC_SLOT_R, segs=8)
    for i in range(len(slot_pts)):
        x1, y1 = slot_pts[i]
        x2, y2 = slot_pts[(i + 1) % len(slot_pts)]
        if math.hypot(x2 - x1, y2 - y1) > 1e-5:
            lines.append(f'  (gr_line (start {x1:.4f} {ky(y1):.4f}) (end {x2:.4f} {ky(y2):.4f}) (stroke (width 0.1) (type solid)) (layer "Edge.Cuts") (uuid "{_uid(f"slot-{i}")}"))')

    for idx, (mx, my) in enumerate(MOUNT_HOLES, 1):
        lines.append(f'  (footprint "MountingHole:MountingHole_2.4mm_M2" (layer "F.Cu") (at {mx:.3f} {ky(my):.3f}) (uuid "{_uid(f"mh-{idx}")}")')
        lines.append(f'    (pad "" np_thru_hole circle (at 0 0) (size {MOUNT_DRILL:.2f} {MOUNT_DRILL:.2f}) (drill {MOUNT_DRILL:.2f}) (layers "*.Cu" "*.Mask") (uuid "{_uid(f"mhp-{idx}")}"))')
        lines.append('  )')

    for c in b.components:
        lines.append(f'  (footprint "{_sexp_esc(c.footprint)}" (layer "{c.layer}") (at {c.x:.4f} {ky(c.y):.4f}) (uuid "{_uid(c.ref)}")')
        lines.append(f'    (property "Reference" "{_sexp_esc(c.ref)}" (at 0 0) (layer "{c.layer[0]}.Fab") (hide yes) (uuid "{_uid(c.ref + "-r")}"))')
        lines.append(f'    (property "Value" "{_sexp_esc(c.value)}" (at 0 0) (layer "{c.layer[0]}.Fab") (hide yes) (uuid "{_uid(c.ref + "-v")}"))')
        for idx, p in enumerate(c.pads):
            rx = round(p.wx - c.x, 4)
            ry = round(ky(p.wy) - ky(c.y), 4)
            if p.kind == "np_thru_hole":
                lay, dr, net_s = '"*.Cu" "*.Mask"', f'(drill {p.wdrill_x:.3f})', ''
            elif p.kind == "thru_hole":
                lay = '"*.Cu" "*.Mask"'
                dr = f'(drill oval {p.wdrill_x:.3f} {p.wdrill_y:.3f})' if abs(p.wdrill_x - p.wdrill_y) > 0.01 else f'(drill {p.wdrill_x:.3f})'
                net_s = f'(net {b.net_id(p.net)} "{_sexp_esc(p.net)}")' if p.net else ''
            else:
                side = c.layer[0]
                ls = [f'"{side}.Cu"']
                if p.mask: ls.append(f'"{side}.Mask"')
                if p.paste: ls.append(f'"{side}.Paste"')
                lay, dr = " ".join(ls), ''
                net_s = f'(net {b.net_id(p.net)} "{_sexp_esc(p.net)}")' if p.net else ''
            rr = ' (roundrect_rratio 0.25)' if p.shape == 'roundrect' else ''
            sm = f' (solder_mask_margin {c.mask_exp_side:.3f})' if p.mask else ''
            lines.append(f'    (pad "{_sexp_esc(p.num)}" {p.kind} {p.shape} (at {rx:.4f} {ry:.4f}) (size {p.wsx:.4f} {p.wsy:.4f}) {dr} (layers {lay}) {net_s}{rr}{sm} (uuid "{_uid(f"{c.ref}-{idx}-{p.num}")}"))')
        lines.append('  )')

    for i, t in enumerate(b.traces):
        lines.append(f'  (segment (start {t.x1:.4f} {ky(t.y1):.4f}) (end {t.x2:.4f} {ky(t.y2):.4f}) (width {t.width:.3f}) (layer "{t.layer}") (net {b.net_id(t.net)}) (uuid "{_uid(f"seg-{i}")}"))')
    for i, v in enumerate(b.vias):
        lines.append(f'  (via (at {v.x:.4f} {ky(v.y):.4f}) (size {v.size:.3f}) (drill {v.drill:.3f}) (layers "F.Cu" "B.Cu") (net {b.net_id(v.net)}) (uuid "{_uid(f"via-{i}")}"))')

    # True rounded-corner inner planes inset by PLANE_INSET (R = CORNER_R - PLANE_INSET = 2.65mm)
    pl_pts = _rounded_rect_pts(PLANE_INSET, PLANE_INSET, BOARD_W - PLANE_INSET, BOARD_H - PLANE_INSET, CORNER_R - PLANE_INSET, segs=12)
    pts_str = " ".join(f"(xy {x:.3f} {ky(y):.3f})" for x, y in pl_pts)
    for layer_name, net_name in [("In1.Cu", "GND"), ("In2.Cu", "3V3")]:
        lines.extend([
            f'  (zone (net {b.net_id(net_name)}) (net_name "{net_name}") (layer "{layer_name}") (uuid "{_uid(f"zone-{layer_name}")}")',
            '    (hatch edge 0.5)',
            '    (connect_pads (clearance 0.20))',
            '    (min_thickness 0.20)',
            '    (fill yes (thermal_gap 0.25) (thermal_bridge_width 0.30))',
            f'    (polygon (pts {pts_str}))',
            '  )',
        ])

    for i, st in enumerate(b.silk_texts):
        just = '(justify mirror)' if st.layer == "B.SilkS" else ''
        lines.append(f'  (gr_text "{_sexp_esc(st.text)}" (at {st.x:.3f} {ky(st.y):.3f}) (layer "{st.layer}") (uuid "{_uid(f"txt-{i}")}") (effects (font (size {st.size:.2f} {st.size:.2f}) (thickness 0.15)) {just}))')

    lines.append(')')
    path.write_text("\n".join(lines) + "\n")


def export_kicad_pro_and_sch(b: Board, pro_path: Path, sch_path: Path):
    pro = {
        "board": {"design_settings": {"rules": {"min_clearance": MIN_CLEARANCE, "min_track_width": MIN_TRACE_W, "min_via_diameter": VIA_SIZE, "min_via_annular_width": 0.125}}},
        "meta": {"filename": pro_path.name, "version": 1},
    }
    pro_path.write_text(json.dumps(pro, indent=2) + "\n")
    sch = [
        '(kicad_sch (version 20231120) (generator "ironbond_v3_gen")',
        f'  (uuid "{_uid("sch-root")}")',
        '  (paper "A3")',
        '  (title_block (title "Ironbond v3.1 Native SMT Single-Board Wallet") (rev "3.1") (comment 1 "STM32U585CIU6 + TROPIC01 + OPTIGA Trust M + ATECC608B + Bare 2.0in ST7789V FPC"))',
    ]
    for idx, c in enumerate(b.components):
        col, row = idx % 6, idx // 6
        sch.append(f'  (text "{_sexp_esc(c.ref)}: {_sexp_esc(c.value)} ({_sexp_esc(c.mpn)} / {_sexp_esc(c.lcsc)})" (at {35.0 + col*58.0:.1f} {35.0 + row*28.0:.1f} 0) (effects (font (size 1.5 1.5))) (uuid "{_uid(f"st-{c.ref}")}"))')
    sch.append(')')
    sch_path.write_text("\n".join(sch) + "\n")


def export_bom_and_cpl(b: Board, bom_path: Path, cpl_path: Path):
    groups: Dict[Tuple[str, str, str, str, str], List[str]] = {}
    for c in b.components:
        if c.source == "DNP":
            continue
        groups.setdefault((c.value, c.footprint, c.mpn, c.lcsc, c.source), []).append(c.ref)
    with bom_path.open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["Comment", "Designator", "Footprint", "MPN", "LCSC Part #", "Sourcing Channel", "Qty"])
        for (val, fp, mpn, lcsc, src), refs in groups.items():
            lcsc_col = lcsc if (lcsc.startswith("C") and lcsc[1:].isdigit()) else ""
            w.writerow([val, ",".join(refs), fp, mpn, lcsc_col, src, len(refs)])

    with cpl_path.open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["Designator", "Mid X", "Mid Y", "Layer", "Rotation"])
        for c in b.components:
            if c.source == "DNP":
                continue
            layer_str = "Top" if c.layer == "F.Cu" else "Bottom"
            # JLCPCB Bottom-layer CPL convention adds 180 deg relative to Top-layer rotation offset
            rot_val = ((180.0 if c.layer == "B.Cu" else 0.0) + c.rot + c.cpl_rot_offset) % 360.0
            w.writerow([c.ref, f"{c.x:.4f}mm", f"{c.y:.4f}mm", layer_str, f"{rot_val:.1f}"])


def export_gerbers_and_drill(b: Board, out_dir: Path) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    def gcoord(v: float) -> int:
        return int(round(v * 10000))

    class GerberWriter:
        def __init__(self, fn_comment: str):
            self.aps: Dict[Tuple, int] = {}
            self.cmds: List[str] = []
            self.fn = fn_comment

        def ap(self, kind: str, *dims: float) -> int:
            key = (kind, tuple(round(d, 4) for d in dims))
            if key not in self.aps:
                self.aps[key] = 10 + len(self.aps)
            return self.aps[key]

        def flash_circle(self, x: float, y: float, d: float):
            aid = self.ap("C", d)
            self.cmds.append(f"D{aid}*")
            self.cmds.append(f"X{gcoord(x)}Y{gcoord(y)}D03*")

        def flash_rect(self, x: float, y: float, w: float, h: float):
            aid = self.ap("R", w, h)
            self.cmds.append(f"D{aid}*")
            self.cmds.append(f"X{gcoord(x)}Y{gcoord(y)}D03*")

        def flash_obround(self, x: float, y: float, w: float, h: float):
            aid = self.ap("O", w, h)
            self.cmds.append(f"D{aid}*")
            self.cmds.append(f"X{gcoord(x)}Y{gcoord(y)}D03*")

        def line(self, x1: float, y1: float, x2: float, y2: float, w: float):
            aid = self.ap("C", w)
            self.cmds.append(f"D{aid}*")
            self.cmds.append(f"X{gcoord(x1)}Y{gcoord(y1)}D02*")
            self.cmds.append(f"X{gcoord(x2)}Y{gcoord(y2)}D01*")

        def region_poly(self, pts: List[Tuple[float, float]], dark: bool = True):
            self.cmds.append("%LPD*%" if dark else "%LPC*%")
            self.cmds.append("G36*")
            x0, y0 = pts[0]
            self.cmds.append(f"X{gcoord(x0)}Y{gcoord(y0)}D02*")
            for x, y in pts[1:]:
                self.cmds.append(f"X{gcoord(x)}Y{gcoord(y)}D01*")
            self.cmds.append(f"X{gcoord(x0)}Y{gcoord(y0)}D01*")
            self.cmds.append("G37*")
            if not dark:
                self.cmds.append("%LPD*%")

        def region_rect(self, x0: float, y0: float, x1: float, y1: float, dark: bool = True):
            self.region_poly([(x0, y0), (x1, y0), (x1, y1), (x0, y1)], dark=dark)

        def write(self, path: Path):
            hdr = [f"G04 Ironbond v3.1 {self.fn}*", "%FSLAX44Y44*%", "%MOMM*%", "%LPD*%"]
            for (kind, dims), aid in sorted(self.aps.items(), key=lambda kv: kv[1]):
                if kind == "C":
                    hdr.append(f"%ADD{aid}C,{dims[0]:.4f}*%")
                elif kind == "O":
                    hdr.append(f"%ADD{aid}O,{dims[0]:.4f}X{dims[1]:.4f}*%")
                else:
                    hdr.append(f"%ADD{aid}R,{dims[0]:.4f}X{dims[1]:.4f}*%")
            hdr.extend(self.cmds)
            hdr.append("M02*")
            path.write_text("\n".join(hdr) + "\n")

    layers = {
        "F.Cu":    ("ironbond-v3-F_Cu.gtl", GerberWriter("Top Copper")),
        "In1.Cu":  ("ironbond-v3-In1_Cu.g2l", GerberWriter("Inner L2 GND Plane")),
        "In2.Cu":  ("ironbond-v3-In2_Cu.g3l", GerberWriter("Inner L3 3V3 Plane")),
        "B.Cu":    ("ironbond-v3-B_Cu.gbl", GerberWriter("Bottom Copper")),
        "F.Mask":  ("ironbond-v3-F_Mask.gts", GerberWriter("Top Soldermask")),
        "B.Mask":  ("ironbond-v3-B_Mask.gbs", GerberWriter("Bottom Soldermask")),
        "F.Paste": ("ironbond-v3-F_Paste.gtp", GerberWriter("Top Solder Paste")),
        "B.Paste": ("ironbond-v3-B_Paste.gbp", GerberWriter("Bottom Solder Paste")),
        "F.SilkS": ("ironbond-v3-F_SilkS.gto", GerberWriter("Top Silkscreen")),
        "B.SilkS": ("ironbond-v3-B_SilkS.gbo", GerberWriter("Bottom Silkscreen")),
        "Edge":    ("ironbond-v3-Edge_Cuts.gm1", GerberWriter("Board Outline & FPC Slot")),
    }

    # True rounded-corner inner planes (inset PLANE_INSET = 0.35mm from rounded outline!)
    plane_poly = _rounded_rect_pts(PLANE_INSET, PLANE_INSET, BOARD_W - PLANE_INSET, BOARD_H - PLANE_INSET, CORNER_R - PLANE_INSET, segs=16)
    for lname, net_keep in [("In1.Cu", "GND"), ("In2.Cu", "3V3")]:
        gw = layers[lname][1]
        gw.region_poly(plane_poly, dark=True)
        gw.region_rect(FPC_SLOT_CX - FPC_SLOT_W / 2 - 0.30, FPC_SLOT_CY - FPC_SLOT_H / 2 - 0.30,
                       FPC_SLOT_CX + FPC_SLOT_W / 2 + 0.30, FPC_SLOT_CY + FPC_SLOT_H / 2 + 0.30, dark=False)
        gw.cmds.append("%LPC*%")
        # Full 2.40mm radius (4.80mm diameter) mounting-hole keepout
        for mx, my in MOUNT_HOLES:
            gw.flash_circle(mx, my, MOUNT_KEEPOUT_R * 2.0)
        # Collect opposite-net antipads and merge any narrow <0.18mm copper slivers between adjacent antipads!
        antipads: List[Tuple[float, float, float]] = []
        for v in b.vias:
            if v.net != net_keep:
                ap_d = round(v.size + 0.40, 4)
                gw.flash_circle(v.x, v.y, ap_d)
                antipads.append((v.x, v.y, ap_d))
        for i in range(len(antipads)):
            x1, y1, d1 = antipads[i]
            for j in range(i + 1, len(antipads)):
                x2, y2, d2 = antipads[j]
                gap = math.hypot(x2 - x1, y2 - y1) - (d1 + d2) / 2.0
                if 0.0 < gap < 0.18:
                    # Bridge adjacent antipads with clear stroke to eliminate unmanufacturable <0.18mm slivers
                    gw.line(x1, y1, x2, y2, min(d1, d2))
        for c in b.components:
            for p in c.pads:
                if p.kind in ("thru_hole", "np_thru_hole") and p.net != net_keep:
                    if p.shape == "circle":
                        gw.flash_circle(p.wx, p.wy, p.wsx + 0.60)
                    else:
                        gw.flash_obround(p.wx, p.wy, p.wsx + 0.60, p.wsy + 0.60)
        # Merge J1 locating-hole antipads with adjacent SH1/SH3 shield-slot antipads on In2.Cu (eliminates 5um copper slivers!)
        if net_keep != "GND":
            gw.line(18.68, 5.80, 20.11, 5.80, 1.25)
            gw.line(25.89, 5.80, 27.32, 5.80, 1.25)
        gw.cmds.append("%LPD*%")

    # Track mask keepout rectangles/circles per side so silkscreen is 100% clipped clear of ALL mask openings!
    mask_keepouts: Dict[str, List[Tuple[str, float, float, float, float]]] = {"F.SilkS": [], "B.SilkS": []}

    for c in b.components:
        for p in c.pads:
            if p.kind == "np_thru_hole":
                continue
            for cl in (["F.Cu", "B.Cu"] if p.layer == "ALL" else [p.layer]):
                gw = layers[cl][1]
                if p.shape == "circle":
                    gw.flash_circle(p.wx, p.wy, p.wsx)
                elif p.shape == "oval":
                    gw.flash_obround(p.wx, p.wy, p.wsx, p.wsy)
                else:
                    gw.flash_rect(p.wx, p.wy, p.wsx, p.wsy)

                if p.mask:
                    ml = "F.Mask" if cl == "F.Cu" else "B.Mask"
                    sl = "F.SilkS" if cl == "F.Cu" else "B.SilkS"
                    exp2 = c.mask_exp_side * 2.0
                    if p.shape == "circle":
                        layers[ml][1].flash_circle(p.wx, p.wy, p.wsx + exp2)
                        mask_keepouts[sl].append(("C", p.wx, p.wy, (p.wsx + exp2) / 2.0 + 0.18, 0.0))
                    elif p.shape == "oval":
                        layers[ml][1].flash_obround(p.wx, p.wy, p.wsx + exp2, p.wsy + exp2)
                        mask_keepouts[sl].append(("R", p.wx, p.wy, p.wsx + exp2 + 0.36, p.wsy + exp2 + 0.36))
                    else:
                        layers[ml][1].flash_rect(p.wx, p.wy, p.wsx + exp2, p.wsy + exp2)
                        mask_keepouts[sl].append(("R", p.wx, p.wy, p.wsx + exp2 + 0.36, p.wsy + exp2 + 0.36))

                if p.paste and p.kind == "smd":
                    pl = "F.Paste" if cl == "F.Cu" else "B.Paste"
                    pname = f"{c.ref}.{p.num}"
                    if pname == "U1.49":
                        # Segmented 3x3 windowpane stencil (~50.0% paste coverage on 5.60x5.60mm EP!)
                        for dx in (-1.82, 0.0, 1.82):
                            for dy in (-1.82, 0.0, 1.82):
                                layers[pl][1].flash_rect(p.wx + dx, p.wy + dy, 1.32, 1.32)
                    elif pname == "U2.33":
                        # Segmented 2x2 windowpane stencil (~51.4% paste coverage on 2.65x2.65mm EP!)
                        for dx in (-0.66, 0.66):
                            for dy in (-0.66, 0.66):
                                layers[pl][1].flash_rect(p.wx + dx, p.wy + dy, 0.95, 0.95)
                    elif pname in ("U3.11", "U4.9"):
                        layers[pl][1].flash_rect(p.wx, p.wy, p.wsx * 0.72, p.wsy * 0.72)
                    else:
                        layers[pl][1].flash_rect(p.wx, p.wy, p.wsx, p.wsy)

    for t in b.traces:
        layers[t.layer][1].line(t.x1, t.y1, t.x2, t.y2, t.width)
    for v in b.vias:
        for cl in ("F.Cu", "B.Cu"):
            layers[cl][1].flash_circle(v.x, v.y, v.size)

    # Helper: clip any silkscreen segment so ZERO silkscreen touches any solder-mask opening!
    def _pt_blocked_silk(sl: str, x: float, y: float) -> bool:
        if _dist_to_board_edge(x, y) < 0.25:
            return True
        if _dist_pt_rect(x, y, FPC_SLOT_CX, FPC_SLOT_CY, FPC_SLOT_W, FPC_SLOT_H) < 0.25:
            return True
        for mx, my in MOUNT_HOLES:
            if math.hypot(x - mx, y - my) < MOUNT_DRILL / 2.0 + 0.30:
                return True
        for kind, kx, ky, kw, kh in mask_keepouts[sl]:
            if kind == "C":
                if math.hypot(x - kx, y - ky) < kw:
                    return True
            else:
                if abs(x - kx) < kw / 2.0 and abs(y - ky) < kh / 2.0:
                    return True
        return False

    def emit_clipped_silk_line(sl: str, x1: float, y1: float, x2: float, y2: float, w: float = 0.15):
        L = math.hypot(x2 - x1, y2 - y1)
        if L < 1e-4:
            return
        steps = max(4, int(math.ceil(L / 0.08)))
        seg_start = None
        for i in range(steps + 1):
            t = i / steps
            px, py = x1 + (x2 - x1) * t, y1 + (y2 - y1) * t
            blocked = _pt_blocked_silk(sl, px, py)
            if not blocked and seg_start is None:
                seg_start = (px, py)
            elif blocked and seg_start is not None:
                prev_t = (i - 1) / steps
                ex, ey = x1 + (x2 - x1) * prev_t, y1 + (y2 - y1) * prev_t
                if math.hypot(ex - seg_start[0], ey - seg_start[1]) >= 0.20:
                    layers[sl][1].line(seg_start[0], seg_start[1], ex, ey, w)
                seg_start = None
        if seg_start is not None:
            if math.hypot(x2 - seg_start[0], y2 - seg_start[1]) >= 0.20:
                layers[sl][1].line(seg_start[0], seg_start[1], x2, y2, w)

    # Pad-clear component silkscreen outlines (>= 0.15mm JLCPCB minimum stroke!) + explicit pin-1 dots!
    for c in b.components:
        if c.ref.startswith("FID"):
            continue
        sl = "F.SilkS" if c.layer == "F.Cu" else "B.SilkS"
        swap_wh = abs(round(c.rot) % 180) == 90
        bw = c.body_h if swap_wh else c.body_w
        bh = c.body_w if swap_wh else c.body_h
        x0, x1, y0, y1 = c.x - bw / 2, c.x + bw / 2, c.y - bh / 2, c.y + bh / 2
        for a, d in [((x0, y0), (x1, y0)), ((x1, y0), (x1, y1)), ((x1, y1), (x0, y1)), ((x0, y1), (x0, y0))]:
            emit_clipped_silk_line(sl, a[0], a[1], d[0], d[1], 0.15)
        if c.pin1_dot is not None:
            dx, dy = b.local_to_world(c, c.pin1_dot[0], c.pin1_dot[1])
            # Check dot perimeter (r=0.225mm) clear of all mask keepouts
            dot_ok = not _pt_blocked_silk(sl, dx, dy)
            if dot_ok:
                for ox, oy in ((0.225, 0), (-0.225, 0), (0, 0.225), (0, -0.225), (0.16, 0.16), (-0.16, 0.16), (0.16, -0.16), (-0.16, -0.16)):
                    if _pt_blocked_silk(sl, dx + ox, dy + oy):
                        dot_ok = False
                        break
            if dot_ok:
                layers[sl][1].flash_circle(dx, dy, 0.45)

    # LCD alignment silkscreen outline on F.SilkS
    lx0, lx1, ly0, ly1 = LCD_CX - LCD_W / 2, LCD_CX + LCD_W / 2, LCD_CY - LCD_H / 2, LCD_CY + LCD_H / 2
    for a, d in [((lx0, ly0), (lx1, ly0)), ((lx1, ly0), (lx1, ly1)), ((lx1, ly1), (lx0, ly1)), ((lx0, ly1), (lx0, ly0))]:
        emit_clipped_silk_line("F.SilkS", a[0], a[1], d[0], d[1], 0.15)

    # Vector silkscreen text rendered directly into Gerber silkscreens (mirrored on B.SilkS, clipped clear of mask!)
    for st in b.silk_texts:
        txt = st.text.upper()
        cw = st.size * 0.62
        adv = st.size * 0.85
        total_w = len(txt) * adv - (adv - cw)
        mirror = (st.layer == "B.SilkS")
        for idx, ch in enumerate(txt):
            strokes = _STROKE_FONT.get(ch, [])
            x_off = -total_w / 2.0 + idx * adv
            for poly in strokes:
                for (ux1, uy1), (ux2, uy2) in zip(poly, poly[1:]):
                    rx1, rx2 = x_off + ux1 * cw, x_off + ux2 * cw
                    if mirror:
                        px1, px2 = st.x - rx1, st.x - rx2
                    else:
                        px1, px2 = st.x + rx1, st.x + rx2
                    py1 = st.y - st.size / 2.0 + uy1 * st.size
                    py2 = st.y - st.size / 2.0 + uy2 * st.size
                    emit_clipped_silk_line(st.layer, px1, py1, px2, py2, 0.15)

    # Board Outline & Milled FPC Slot (Edge.Cuts)
    ew = layers["Edge"][1]
    ec_pts = _rounded_rect_pts(0.0, 0.0, BOARD_W, BOARD_H, CORNER_R, segs=12)
    for i in range(len(ec_pts)):
        x1, y1 = ec_pts[i]
        x2, y2 = ec_pts[(i + 1) % len(ec_pts)]
        if math.hypot(x2 - x1, y2 - y1) > 1e-5:
            ew.line(x1, y1, x2, y2, 0.10)
    sx0, sx1, sy0, sy1 = FPC_SLOT_CX - FPC_SLOT_W / 2, FPC_SLOT_CX + FPC_SLOT_W / 2, FPC_SLOT_CY - FPC_SLOT_H / 2, FPC_SLOT_CY + FPC_SLOT_H / 2
    slot_pts = _rounded_rect_pts(sx0, sy0, sx1, sy1, FPC_SLOT_R, segs=8)
    for i in range(len(slot_pts)):
        x1, y1 = slot_pts[i]
        x2, y2 = slot_pts[(i + 1) % len(slot_pts)]
        if math.hypot(x2 - x1, y2 - y1) > 1e-5:
            ew.line(x1, y1, x2, y2, 0.10)

    written: List[Path] = []
    for fname, gw in layers.values():
        p = out_dir / fname
        gw.write(p)
        written.append(p)

    # Excellon PTH drills + G85 routed plated slots!
    pth_holes: Dict[float, List[Tuple[float, float]]] = {}
    pth_slots: Dict[float, List[Tuple[float, float, float, float]]] = {}
    for v in b.vias:
        pth_holes.setdefault(round(v.drill, 3), []).append((v.x, v.y))
    for c in b.components:
        for p in c.pads:
            if p.kind == "thru_hole":
                dx, dy = round(p.wdrill_x, 3), round(p.wdrill_y, 3)
                if abs(dx - dy) > 0.01:
                    d_tool = min(dx, dy)
                    if dy > dx:
                        half = (dy - dx) / 2.0
                        pth_slots.setdefault(d_tool, []).append((p.wx, round(p.wy - half, 4), p.wx, round(p.wy + half, 4)))
                    else:
                        half = (dx - dy) / 2.0
                        pth_slots.setdefault(d_tool, []).append((round(p.wx - half, 4), p.wy, round(p.wx + half, 4), p.wy))
                else:
                    pth_holes.setdefault(dx, []).append((p.wx, p.wy))

    def write_drl(path: Path, holes: Dict[float, List[Tuple[float, float]]],
                  slots: Optional[Dict[float, List[Tuple[float, float, float, float]]]] = None):
        slots = slots or {}
        all_diams = sorted(set(holes.keys()) | set(slots.keys()))
        tmap = {d: idx for idx, d in enumerate(all_diams, 1)}
        out = ["M48", "METRIC,TZ"]
        for d in all_diams:
            out.append(f"T{tmap[d]}C{d:.3f}")
        out.append("%")
        out.append("G90")
        out.append("G05")
        for d in all_diams:
            out.append(f"T{tmap[d]}")
            for x, y in holes.get(d, []):
                out.append(f"X{x:.3f}Y{y:.3f}")
            for x1, y1, x2, y2 in slots.get(d, []):
                out.append(f"X{x1:.3f}Y{y1:.3f}G85X{x2:.3f}Y{y2:.3f}")
        out.append("M30")
        path.write_text("\n".join(out) + "\n")

    pth_path = out_dir / "ironbond-v3-PTH.drl"
    write_drl(pth_path, pth_holes, pth_slots)
    written.append(pth_path)

    npth_holes: Dict[float, List[Tuple[float, float]]] = {MOUNT_DRILL: list(MOUNT_HOLES)}
    for c in b.components:
        for p in c.pads:
            if p.kind == "np_thru_hole":
                npth_holes.setdefault(round(p.wdrill_x, 3), []).append((p.wx, p.wy))
    npth_path = out_dir / "ironbond-v3-NPTH.drl"
    write_drl(npth_path, npth_holes)
    written.append(npth_path)

    zip_path = out_dir / "ironbond-v3-gerbers.zip"
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for f in written:
            zf.write(f, f.name)
    return zip_path


def export_svg_and_png(b: Board, side: str, svg_path: Path, png_path: Path):
    scale, margin = 12.0, 4.0
    W_mm, H_mm = BOARD_W + 2 * margin, BOARD_H + 2 * margin
    W, H = W_mm * scale, H_mm * scale
    flip_x = (side == "back")

    def sx(x: float) -> float:
        return (margin + ((BOARD_W - x) if flip_x else x)) * scale

    def sy(y: float) -> float:
        return (margin + (BOARD_H - y)) * scale

    cu_layer = "F.Cu" if side == "front" else "B.Cu"
    silk_layer = "F.SilkS" if side == "front" else "B.SilkS"
    trace_col = "#2e9c63" if side == "front" else "#278856"
    s = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W_mm:.2f}mm" height="{H_mm:.2f}mm" viewBox="0 0 {W:.1f} {H:.1f}">',
        f'<rect width="{W:.1f}" height="{H:.1f}" fill="#0c1016"/>',
        f'<rect x="{margin*scale:.1f}" y="{margin*scale:.1f}" width="{BOARD_W*scale:.1f}" height="{BOARD_H*scale:.1f}" rx="{CORNER_R*scale:.1f}" fill="#0d4a2b" stroke="#7dd3a8" stroke-width="1.5"/>',
        f'<rect x="{sx(FPC_SLOT_CX + (FPC_SLOT_W/2 if flip_x else -FPC_SLOT_W/2)):.1f}" y="{sy(FPC_SLOT_CY + FPC_SLOT_H/2):.1f}" width="{FPC_SLOT_W*scale:.1f}" height="{FPC_SLOT_H*scale:.1f}" rx="3" fill="#0c1016" stroke="#94a3b8" stroke-width="1.2"/>',
    ]
    for mx, my in MOUNT_HOLES:
        s.append(f'<circle cx="{sx(mx):.1f}" cy="{sy(my):.1f}" r="{(MOUNT_DRILL/2)*scale:.1f}" fill="#0c1016" stroke="#d4af37" stroke-width="2"/>')
    if side == "front":
        s.append(f'<rect x="{sx(LCD_CX - LCD_W/2):.1f}" y="{sy(LCD_CY + LCD_H/2):.1f}" width="{LCD_W*scale:.1f}" height="{LCD_H*scale:.1f}" rx="6" fill="rgba(15,23,42,0.55)" stroke="#94a3b8" stroke-dasharray="6,4" stroke-width="1.5"/>')
        s.append(f'<rect x="{sx(LCD_AA_CX - LCD_AA_W/2):.1f}" y="{sy(LCD_AA_CY + LCD_AA_H/2):.1f}" width="{LCD_AA_W*scale:.1f}" height="{LCD_AA_H*scale:.1f}" fill="rgba(16,185,129,0.12)" stroke="#34d399" stroke-width="1.2"/>')
    for t in b.traces:
        if t.layer == cu_layer:
            s.append(f'<line x1="{sx(t.x1):.1f}" y1="{sy(t.y1):.1f}" x2="{sx(t.x2):.1f}" y2="{sy(t.y2):.1f}" stroke="{trace_col}" stroke-width="{max(1.4, t.width*scale):.1f}" stroke-linecap="round"/>')
    for v in b.vias:
        s.append(f'<circle cx="{sx(v.x):.1f}" cy="{sy(v.y):.1f}" r="{(v.size/2)*scale:.1f}" fill="#d4af37"/>')
        s.append(f'<circle cx="{sx(v.x):.1f}" cy="{sy(v.y):.1f}" r="{(v.drill/2)*scale:.1f}" fill="#0c1016"/>')
    for c in b.components:
        if c.layer != cu_layer and not any(p.layer == "ALL" for p in c.pads):
            continue
        if c.layer == cu_layer and not c.ref.startswith("FID"):
            swap_wh = abs(round(c.rot) % 180) == 90
            bw = c.body_h if swap_wh else c.body_w
            bh = c.body_w if swap_wh else c.body_h
            bx0 = sx(c.x + (bw / 2 if flip_x else -bw / 2))
            by0 = sy(c.y + bh / 2)
            fill = "#161b24" if c.ref[0] in ("U", "Q") else ("#334155" if c.ref.startswith("J") else "#1e293b")
            s.append(f'<rect x="{bx0:.1f}" y="{by0:.1f}" width="{bw*scale:.1f}" height="{bh*scale:.1f}" rx="2" fill="{fill}" stroke="#cbd5e1" stroke-width="1"/>')
            if c.pin1_dot is not None:
                dx, dy = b.local_to_world(c, c.pin1_dot[0], c.pin1_dot[1])
                s.append(f'<circle cx="{sx(dx):.1f}" cy="{sy(dy):.1f}" r="2.6" fill="#f8fafc"/>')
        for p in c.pads:
            if p.layer != cu_layer and p.layer != "ALL":
                continue
            if p.kind == "np_thru_hole":
                s.append(f'<circle cx="{sx(p.wx):.1f}" cy="{sy(p.wy):.1f}" r="{(p.wdrill_x/2)*scale:.1f}" fill="#0c1016"/>')
                continue
            px0 = sx(p.wx + (p.wsx / 2 if flip_x else -p.wsx / 2))
            py0 = sy(p.wy + p.wsy / 2)
            if p.shape == "circle":
                s.append(f'<circle cx="{sx(p.wx):.1f}" cy="{sy(p.wy):.1f}" r="{(p.wsx/2)*scale:.1f}" fill="#e6c15a"/>')
            else:
                s.append(f'<rect x="{px0:.1f}" y="{py0:.1f}" width="{p.wsx*scale:.1f}" height="{p.wsy*scale:.1f}" rx="1" fill="#e6c15a"/>')
            if p.kind == "thru_hole":
                s.append(f'<rect x="{sx(p.wx + (p.wdrill_x/2 if flip_x else -p.wdrill_x/2)):.1f}" y="{sy(p.wy + p.wdrill_y/2):.1f}" width="{p.wdrill_x*scale:.1f}" height="{p.wdrill_y*scale:.1f}" rx="2" fill="#0c1016"/>')
    for st in b.silk_texts:
        if st.layer == silk_layer:
            esc_txt = st.text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
            s.append(f'<text x="{sx(st.x):.1f}" y="{sy(st.y):.1f}" fill="#e2e8f0" font-family="monospace" font-weight="bold" font-size="{st.size*scale*1.15:.1f}" text-anchor="middle" dominant-baseline="middle">{esc_txt}</text>')
    s.append("</svg>")
    svg_path.write_text("\n".join(s) + "\n")
    try:
        subprocess.run(["rsvg-convert", "-w", "920", str(svg_path), "-o", str(png_path)], check=True, capture_output=True)
    except Exception:
        pass


def main():
    b = build_v3()
    errors, stats = run_drc(b)
    print(f"Ironbond v3.2 4-Layer SMT PCB: {BOARD_W} x {BOARD_H} x {BOARD_THICK} mm")
    print(f"  Components: {len(b.components)} | Traces: {len(b.traces)} | Vias: {len(b.vias)} | Nets: {len(b.nets)-1}")
    print(
        f"  Exact-geometry DRC min gaps: pad-pad={stats['min_pad_pad']:.3f}mm  "
        f"trace-trace={stats['min_trace_trace']:.3f}mm  trace-pad={stats['min_trace_pad']:.3f}mm  "
        f"via-other={stats['min_via_other']:.3f}mm  drill-edge={stats['min_drill_edge_gap']:.3f}mm  "
        f"board-edge={stats['min_edge_clear']:.3f}mm"
    )
    if errors:
        print(f"DRC FAILED ({len(errors)} violations):")
        for e in errors[:40]:
            print("  -", e)
        sys.exit(1)
    print("  DRC: PASS (0 violations, 100% nets connected, 0 non-thermal via-in-pad, >=0.20mm drill spacing, >=0.10mm mask dams!)")

    export_kicad_pcb(b, OUT_DIR / "ironbond-v3.kicad_pcb")
    export_kicad_pro_and_sch(b, OUT_DIR / "ironbond-v3.kicad_pro", OUT_DIR / "ironbond-v3.kicad_sch")
    export_bom_and_cpl(b, OUT_DIR / "bom-jlcpcb.csv", OUT_DIR / "cpl-jlcpcb.csv")
    z = export_gerbers_and_drill(b, GERBER_DIR)
    export_svg_and_png(b, "front", OUT_DIR / "preview-front.svg", OUT_DIR / "preview-front.png")
    export_svg_and_png(b, "back", OUT_DIR / "preview-back.svg", OUT_DIR / "preview-back.png")
    print(f"  Exported KiCad 8/9 PCB/SCH/PRO, BOM/CPL, SVG/PNG, and {z.name}")


if __name__ == "__main__":
    main()
