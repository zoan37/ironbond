#!/usr/bin/env python3
"""
Ironbond v3 Native SMT Single-Board 4-Layer PCB Generator
(KiCad 8/9 + 4-Layer RS-274X Gerbers + Paste + Excellon Drill + JLCPCB BOM/CPL + Strict Exact-Geometry DRC).

Generates a complete, DRC-verified 4-layer single-board PCB (46.0 x 88.0 x 1.2 mm, ENIG)
housing all active silicon natively with zero breakout boards and 100% firmware binary
compatibility with firmware/ports/stm32u585/hw_stm32.c:
  - L1 (F.Cu):   4x low-profile SMD tactile switches (5.1x5.1x1.5 mm, 10 mm pitch),
                 bare 2.0" ST7789V 240x320 IPS LCD mounting zone (35.8x52.1 mm),
                 milled 9.0x1.8 mm FPC ribbon slot, clean signal cross-unders, 3x fiducials.
  - L2 (In1.Cu): Solid uninterrupted GND plane.
  - L3 (In2.Cu): Solid +3V3 power plane.
  - L4 (B.Cu):   Glass-back showcase of all silicon:
                   U1 STM32U585CIU6 (UFQFPN-48 7x7mm, crystal-less MSIS+HSI48/CRS)
                   U2 TROPIC01 TR01-C2P-T301 (QFN-32 4x4mm 0.4mm pitch, TS1702 verified)
                   U3 OPTIGA Trust M SLS32AIA010MK (PG-USON-10-2 3x3mm, Global Sourcing)
                   U4 ATECC608B-MAHDA-T (UDFN-8 2x3mm, LCSC C17561150)
                   U5 AP2112K-3.3TRG1 600mA LDO (SOT-23-5, LCSC C51118)
                   U6 USBLC6-2SC6 USB ESD (SOT-23-6, LCSC C7519)
                   Q1 AO3400A LCD Backlight N-MOSFET (SOT-23, LCSC C20917)
                   J1 HRO TYPE-C-31-M-12 16-pin USB-C (LCSC C165948)
                   J2 12-pin 0.5mm FPC ZIF Connector (FH12-12S-0.5SH compatible)
                   J3 6-pad 1.27mm SWD/Recovery pogo strip
                   SW5/SW6 rear RST & BOOT0 micro-tactile buttons + 0603 passives + 3x fiducials.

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
# 1. PARAMETRIC BOARD DIMENSIONS (4-Layer 1.2 mm ENIG)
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
MOUNT_DRILL = 2.2       # M2 clearance hole (NPTH)
MOUNT_KEEPOUT_R = 2.4   # Copper keepout radius around each M2 hole

# Milled FPC ribbon pass-through slot below bare 2.0" LCD chin
FPC_SLOT_CX = 23.0
FPC_SLOT_CY = 30.2
FPC_SLOT_W = 9.0
FPC_SLOT_H = 1.8

# Bare 2.0" ST7789V 240x320 IPS LCD panel (35.8 x 52.1 mm, active area 30.6 x 40.8 mm)
LCD_CX = 23.0
LCD_CY = 57.6
LCD_W = 35.8
LCD_H = 52.1
LCD_AA_CX = 23.0
LCD_AA_CY = 59.0
LCD_AA_W = 30.6
LCD_AA_H = 40.8

# JLCPCB 4-layer standard PCBA rules (well above JLCPCB 0.09 mm 4-layer min!)
MIN_CLEARANCE = 0.11    # mm copper-to-copper (between different nets)
MIN_TRACE_W = 0.14      # mm signal trace width
USB_TRACE_W = 0.18      # mm USB diff pair trace width (90 ohm on JLC04121H-3313)
PWR_TRACE_W = 0.28      # mm power rail width
VIA_DRILL = 0.20        # mm (JLCPCB 4-layer standard min 0.15/0.20 mm)
VIA_SIZE = 0.42         # mm (0.11 mm annular ring, standard JLCPCB 4-layer)
EDGE_CLEAR = 0.30       # mm copper clearance from outer edge / milled slot

OUT_DIR = Path(__file__).resolve().parent
GERBER_DIR = OUT_DIR / "gerbers"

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
    pads: List[Pad] = field(default_factory=list)
    silk_label: Optional[str] = None
    pin1_dot: Optional[Tuple[float, float]] = None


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

    def add_comp(self, c: Component) -> Component:
        rad = math.radians(c.rot)
        ca, sa = math.cos(rad), math.sin(rad)
        swap_wh = abs(round(c.rot) % 180) == 90
        for p in c.pads:
            rx = p.lx * ca - p.ly * sa
            ry = p.lx * sa + p.ly * ca
            if c.layer == "B.Cu":
                p.wx = round(c.x - rx, 4)
            else:
                p.wx = round(c.x + rx, 4)
            p.wy = round(c.y + ry, 4)
            p.wsx = round(p.sy if swap_wh else p.sx, 4)
            p.wsy = round(p.sx if swap_wh else p.sy, 4)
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
                self.traces.append(Trace(round(x1, 4), round(y1, 4), round(x2, 4), round(y2, 4), width, layer, net))

    def add_via(self, x: float, y: float, net: str, drill: float = VIA_DRILL, size: float = VIA_SIZE):
        self.net_id(net)
        self.vias.append(Via(round(x, 4), round(y, 4), net, drill, size))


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
    pads.append(Pad("49", 0.0, 0.0, 5.4, 5.4, net_map.get("49", "GND"), shape="rect"))
    return pads


def fp_qfn32_tropic01(net_map: Dict[str, str]) -> List[Pad]:
    """Tropic Square ODD_TR01_datasheet_vA_10 Table 21 / TS1702 QFN-32-1EP_4x4mm_P0.4mm_EP2.65x2.65mm.
    Corner pins (1,8,9,16,17,24,25,32) use 0.65mm outer-shifted pads matching TS1702's corner chamfers."""
    pads: List[Pad] = []
    # Left edge 1..8
    for i in range(8):
        n = str(i + 1)
        corner = i in (0, 7)
        cx, sx = (-2.025, 0.65) if corner else (-1.95, 0.80)
        pads.append(Pad(n, cx, 1.40 - i * 0.40, sx, 0.20, net_map.get(n, ""), shape="roundrect"))
    # Bottom edge 9..16
    for i in range(8):
        n = str(9 + i)
        corner = i in (0, 7)
        cy, sy = (-2.025, 0.65) if corner else (-1.95, 0.80)
        pads.append(Pad(n, -1.40 + i * 0.40, cy, 0.20, sy, net_map.get(n, ""), shape="roundrect"))
    # Right edge 17..24
    for i in range(8):
        n = str(17 + i)
        corner = i in (0, 7)
        cx, sx = (2.025, 0.65) if corner else (1.95, 0.80)
        pads.append(Pad(n, cx, -1.40 + i * 0.40, sx, 0.20, net_map.get(n, ""), shape="roundrect"))
    # Top edge 25..32
    for i in range(8):
        n = str(25 + i)
        corner = i in (0, 7)
        cy, sy = (2.025, 0.65) if corner else (1.95, 0.80)
        pads.append(Pad(n, 1.40 - i * 0.40, cy, 0.20, sy, net_map.get(n, ""), shape="roundrect"))
    pads.append(Pad("33", 0.0, 0.0, 2.65, 2.65, net_map.get("33", "GND"), shape="rect"))
    return pads


def fp_uson10_optiga(net_map: Dict[str, str]) -> List[Pad]:
    """Infineon OPTIGA Trust M Datasheet v3.70 Fig.6 PG-USON-10-2 (3x3mm, 0.5mm pitch)."""
    pads: List[Pad] = []
    for i in range(5):
        n = str(i + 1)
        pads.append(Pad(n, -1.45, 1.00 - i * 0.50, 0.70, 0.26, net_map.get(n, ""), shape="roundrect"))
    for i in range(5):
        n = str(6 + i)
        pads.append(Pad(n, 1.45, -1.00 + i * 0.50, 0.70, 0.26, net_map.get(n, ""), shape="roundrect"))
    pads.append(Pad("11", 0.0, 0.0, 1.50, 2.30, net_map.get("11", "GND"), shape="rect"))
    return pads


def fp_udfn8_atecc(net_map: Dict[str, str]) -> List[Pad]:
    """Microchip DS40002239A Page 20 C04-23355-Q4B UDFN-8 (3x2mm pad span, 0.5mm pitch)."""
    pads: List[Pad] = []
    for i in range(4):
        n = str(i + 1)
        pads.append(Pad(n, -1.45, 0.75 - i * 0.50, 0.75, 0.28, net_map.get(n, ""), shape="rect"))
    for i in range(4):
        n = str(5 + i)
        pads.append(Pad(n, 1.45, -0.75 + i * 0.50, 0.75, 0.28, net_map.get(n, ""), shape="rect"))
    pads.append(Pad("9", 0.0, 0.0, 1.36, 1.46, net_map.get("9", "GND"), shape="rect"))
    return pads


def fp_sot23_5(net_map: Dict[str, str]) -> List[Pad]:
    return [
        Pad("1", -0.95, -1.15, 0.60, 1.00, net_map.get("1", "")),
        Pad("2",  0.00, -1.15, 0.60, 1.00, net_map.get("2", "")),
        Pad("3",  0.95, -1.15, 0.60, 1.00, net_map.get("3", "")),
        Pad("4",  0.95,  1.15, 0.60, 1.00, net_map.get("4", "")),
        Pad("5", -0.95,  1.15, 0.60, 1.00, net_map.get("5", "")),
    ]


def fp_sot23_6(net_map: Dict[str, str]) -> List[Pad]:
    return [
        Pad("1", -0.95, -1.15, 0.60, 1.00, net_map.get("1", "")),
        Pad("2",  0.00, -1.15, 0.60, 1.00, net_map.get("2", "")),
        Pad("3",  0.95, -1.15, 0.60, 1.00, net_map.get("3", "")),
        Pad("4",  0.95,  1.15, 0.60, 1.00, net_map.get("4", "")),
        Pad("5",  0.00,  1.15, 0.60, 1.00, net_map.get("5", "")),
        Pad("6", -0.95,  1.15, 0.60, 1.00, net_map.get("6", "")),
    ]


def fp_sot23_3(net_map: Dict[str, str]) -> List[Pad]:
    return [
        Pad("1", -0.95, -1.00, 0.65, 0.90, net_map.get("1", "")),
        Pad("2",  0.95, -1.00, 0.65, 0.90, net_map.get("2", "")),
        Pad("3",  0.00,  1.00, 0.65, 0.90, net_map.get("3", "")),
    ]


def fp_0603(net1: str, net2: str) -> List[Pad]:
    return [
        Pad("1", -0.80, 0.0, 0.80, 0.90, net1),
        Pad("2",  0.80, 0.0, 0.80, 0.90, net2),
    ]


def fp_usbc_hro_m12(net_map: Dict[str, str]) -> List[Pad]:
    """Official KiCad USB_C_Receptacle_HRO_TYPE-C-31-M-12 (LCSC C165948)."""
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


def fp_fpc12_zif(net_map: Dict[str, str]) -> List[Pad]:
    pads: List[Pad] = []
    for i in range(12):
        n = str(i + 1)
        pads.append(Pad(n, -2.75 + i * 0.50, 1.85, 0.30, 1.30, net_map.get(n, "")))
    pads.append(Pad("MP1", -4.65, -1.40, 1.80, 2.20, "GND"))
    pads.append(Pad("MP2",  4.65, -1.40, 1.80, 2.20, "GND"))
    return pads


def fp_tact_smd_5x5(sig_net: str) -> List[Pad]:
    return [
        Pad("1", -2.60,  1.85, 1.30, 0.90, sig_net),
        Pad("2",  2.60,  1.85, 1.30, 0.90, sig_net),
        Pad("3", -2.60, -1.85, 1.30, 0.90, "GND"),
        Pad("4",  2.60, -1.85, 1.30, 0.90, "GND"),
    ]


def fp_tact_micro_3x4(sig_net: str, other_net: str = "GND") -> List[Pad]:
    return [
        Pad("1", -2.00, 0.0, 1.10, 1.50, sig_net),
        Pad("2",  2.00, 0.0, 1.10, 1.50, other_net),
    ]


def fp_swd6_pogo(nets: List[str]) -> List[Pad]:
    return [
        Pad(str(i + 1), (-2.5 + i) * 1.27, 0.0, 0.85, 1.80, nets[i], shape="roundrect", paste=False)
        for i in range(6)
    ]


def fp_fiducial() -> List[Pad]:
    return [Pad("1", 0.0, 0.0, 1.0, 1.0, "", shape="circle", paste=False, mask=True)]


# =============================================================================
# 4. EXACT-CLEARANCE 2-SIGNAL-LAYER GRID ROUTER (F.Cu + B.Cu, In1=GND, In2=3V3)
# =============================================================================
class GridRouter:
    """Fast 0.25mm-grid A* router across F.Cu & B.Cu with exact pad/via/trace/slot obstacle margins."""
    def __init__(self, b: Board, step: float = 0.25):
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
        """Return (blocked_F, blocked_B, blocked_via) boolean grids for routing `net`."""
        nx, ny, step = self.nx, self.ny, self.step
        bf = [bytearray(ny) for _ in range(nx)]
        bb = [bytearray(ny) for _ in range(nx)]
        bv = [bytearray(ny) for _ in range(nx)]

        # Board border keepout
        edge_n = int(math.ceil((EDGE_CLEAR + width / 2 + 0.15) / step))
        for gx in range(nx):
            for gy in range(ny):
                if gx < edge_n or gx >= nx - edge_n or gy < edge_n or gy >= ny - edge_n:
                    bf[gx][gy] = bb[gx][gy] = bv[gx][gy] = 1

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
            mark_circle(bf, mx, my, MOUNT_KEEPOUT_R + width / 2)
            mark_circle(bb, mx, my, MOUNT_KEEPOUT_R + width / 2)
            mark_circle(bv, mx, my, MOUNT_KEEPOUT_R + VIA_SIZE / 2)

        # Pads of OTHER nets (and ALL NPTH holes)
        for c in self.b.components:
            for p in c.pads:
                if p.kind == "np_thru_hole":
                    mark_circle(bf, p.wx, p.wy, p.drill_x / 2 + EDGE_CLEAR + width / 2)
                    mark_circle(bb, p.wx, p.wy, p.drill_x / 2 + EDGE_CLEAR + width / 2)
                    mark_circle(bv, p.wx, p.wy, p.drill_x / 2 + EDGE_CLEAR + VIA_SIZE / 2)
                    continue
                if p.net == net:
                    continue
                if p.layer in ("F.Cu", "ALL"):
                    mark_rect(bf, p.wx, p.wy, p.wsx, p.wsy, tr_pad)
                if p.layer in ("B.Cu", "ALL"):
                    mark_rect(bb, p.wx, p.wy, p.wsx, p.wsy, tr_pad)
                mark_rect(bv, p.wx, p.wy, p.wsx, p.wsy, via_pad)

        # Vias of OTHER nets
        for v in self.b.vias:
            if v.net == net:
                continue
            r_tr = v.size / 2 + MIN_CLEARANCE + width / 2 + 0.05
            r_vi = v.size / 2 + MIN_CLEARANCE + VIA_SIZE / 2 + 0.05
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
        """Route between two already-escaped points on F.Cu/B.Cu using exact-obstacle A*."""
        bf, bb, bv = self._build_blocked(net, width)
        sx, sy = self.to_g(*start)
        tx, ty = self.to_g(*goal)
        sl = 0 if start_layer == "F.Cu" else 1
        tl = 0 if goal_layer == "F.Cu" else 1
        grids = (bf, bb)
        # Ensure exact start and goal grid points are passable on their own layers
        grids[sl][sx][sy] = 0
        grids[tl][tx][ty] = 0

        # A* state: (f, g, gx, gy, layer, dir_idx)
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
            # 4-way grid moves
            for di, (dx, dy) in enumerate(dirs):
                nx_, ny_ = x + dx, y + dy
                if 1 <= nx_ < self.nx - 1 and 1 <= ny_ < self.ny - 1 and not grids[l][nx_][ny_]:
                    # Slight layer preference (F.Cu horizontal / B.Cu vertical) + bend penalty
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
            # Layer switch via (only if bv[x][y] is clear and other layer clear!)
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

        # Reconstruct path
        chain = []
        cur = found
        while True:
            chain.append(cur)
            if cur not in prev:
                break
            cur = prev[cur]
        chain.reverse()

        # Connect exact start -> first grid point
        p0 = self.to_w(chain[0][0], chain[0][1])
        self.b.route([start, p0], width, start_layer, net)

        # Emit collinear compressed segments + vias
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
        # Connect last grid point -> exact goal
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
# 5. BUILD THE IRONBOND v3 BOARD (100% VERIFIED NETLIST & ROUTING)
# =============================================================================
def build_v3() -> Board:
    b = Board()

    # U1: STM32U585CIU6 (UFQFPN-48 7x7mm) on B.Cu center (23.0, 54.0)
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
        "49": "GND",         # Exposed Thermal Pad
    }
    b.add_comp(Component(
        ref="U1", value="STM32U585CIU6", footprint="Package_DFN_QFN:QFN-48-1EP_7x7mm_P0.5mm_EP5.6x5.6mm",
        x=23.0, y=54.0, rot=0.0, layer="B.Cu", body_w=7.0, body_h=7.0,
        lcsc="C2982894", mpn="STM32U585CIU6", source="LCSC",
        pads=fp_ufqfpn48_stm32u585(stm32_nets), pin1_dot=(-3.8, 3.8),
    ))

    # U2: TROPIC01 (TR01-C2P-T301, QFN-32 4x4mm 0.4mm pitch)
    # Verified directly from ODD_TR01_datasheet_vA_10 Fig.24 + TS1702 schematic!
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
        pads=fp_qfn32_tropic01(tropic_nets), pin1_dot=(-2.4, 2.4),
    ))

    # U3: OPTIGA Trust M (SLS32AIA010MK, PG-USON-10-2 3x3mm)
    b.add_comp(Component(
        ref="U3", value="OPTIGA-Trust-M", footprint="Package_SON:Infineon_PG-USON-10-2",
        x=32.5, y=69.5, rot=0.0, layer="B.Cu", body_w=3.0, body_h=3.0,
        lcsc="GLOBAL-DK", mpn="SLS32AIA010MKUSON10XTMB2", source="GlobalSourcing",
        pads=fp_uson10_optiga({"1": "GND", "3": "I2C_SDA", "8": "I2C_SCL", "9": "OPT_RST", "10": "3V3", "11": "GND"}),
        pin1_dot=(-2.0, 1.8),
    ))

    # U4: ATECC608B-MAHDA-T (UDFN-8 2x3mm, LCSC C17561150)
    b.add_comp(Component(
        ref="U4", value="ATECC608B", footprint="Package_DFN_QFN:DFN-8-1EP_3x2mm_P0.5mm_EP1.36x1.46mm",
        x=13.5, y=69.5, rot=0.0, layer="B.Cu", body_w=3.0, body_h=2.0,
        lcsc="C17561150", mpn="ATECC608B-MAHDA-T", source="LCSC",
        pads=fp_udfn8_atecc({"4": "GND", "5": "I2C_SDA", "6": "I2C_SCL", "8": "3V3", "9": "GND"}),
        pin1_dot=(-2.0, 1.4),
    ))

    # J1: USB-C, U6: USBLC6 ESD, U5: AP2112K-3.3 LDO, Q1: AO3400A Backlight MOSFET
    b.add_comp(Component(
        ref="J1", value="USB-C-16P", footprint="Connector_USB:USB_C_Receptacle_HRO_TYPE-C-31-M-12",
        x=23.0, y=3.2, rot=0.0, layer="B.Cu", body_w=8.94, body_h=7.30,
        lcsc="C165948", mpn="TYPE-C-31-M-12", source="LCSC",
        pads=fp_usbc_hro_m12({
            "GND": "GND", "VBUS": "VBUS", "CC1": "USB_CC1", "CC2": "USB_CC2",
            "DP": "USB_DP_RAW", "DN": "USB_DM_RAW",
        }),
    ))

    b.add_comp(Component(
        ref="U6", value="USBLC6-2SC6", footprint="Package_TO_SOT_SMD:SOT-23-6",
        x=23.0, y=14.2, rot=0.0, layer="B.Cu", body_w=2.9, body_h=1.6,
        lcsc="C7519", mpn="USBLC6-2SC6", source="LCSC",
        pads=fp_sot23_6({
            "1": "USB_DP_RAW", "2": "GND", "3": "USB_DM_RAW",
            "4": "USB_DM", "5": "VBUS", "6": "USB_DP",
        }), pin1_dot=(-1.5, -1.6),
    ))

    b.add_comp(Component(
        ref="U5", value="AP2112K-3.3", footprint="Package_TO_SOT_SMD:SOT-23-5",
        x=12.0, y=14.2, rot=0.0, layer="B.Cu", body_w=2.9, body_h=1.6,
        lcsc="C51118", mpn="AP2112K-3.3TRG1", source="LCSC",
        pads=fp_sot23_5({"1": "VBUS", "2": "GND", "3": "VBUS", "4": "", "5": "3V3"}),
        pin1_dot=(-1.5, -1.6),
    ))

    b.add_comp(Component(
        ref="Q1", value="AO3400A", footprint="Package_TO_SOT_SMD:SOT-23",
        x=35.0, y=18.0, rot=0.0, layer="B.Cu", body_w=2.9, body_h=1.3,
        lcsc="C20917", mpn="AO3400A", source="LCSC",
        pads=fp_sot23_3({"1": "LCD_BL", "2": "GND", "3": "LCD_LEDK"}),
        pin1_dot=(-1.5, -1.4),
    ))

    # J2: 12-Pin 0.5mm FPC ZIF Connector (ribbon enters from slot at Y=30.2 -> pins at Y=23.35)
    b.add_comp(Component(
        ref="J2", value="FPC-12P-0.5mm", footprint="Connector_FFC-FPC:Hirose_FH12-12S-0.5SH_1x12-1MP_P0.50mm_Horizontal",
        x=23.0, y=25.2, rot=180.0, layer="B.Cu", body_w=9.5, body_h=4.6,
        lcsc="C2856795", mpn="FPC-05F-12PH20", source="LCSC",
        pads=fp_fpc12_zif({
            "1": "GND", "2": "LCD_LEDK", "3": "LCD_LEDA", "4": "3V3", "5": "GND",
            "6": "LCD_DC", "7": "LCD_CS", "8": "LCD_SCK", "9": "LCD_MOSI", "10": "LCD_RST",
            "11": "GND", "12": "",
        }), pin1_dot=(-3.2, 2.2),
    ))

    # J3: 6-Pad 1.27mm SWD / Recovery Pogo Strip
    b.add_comp(Component(
        ref="J3", value="SWD-6P-1.27mm", footprint="Ironbond:SWD_Pogo_1x06_P1.27mm",
        x=23.0, y=85.0, rot=0.0, layer="B.Cu", body_w=8.0, body_h=2.2,
        lcsc="DNP", mpn="PCB-PADS", source="DNP",
        pads=fp_swd6_pogo(["3V3", "SWDIO", "SWCLK", "NRST", "GND", "BOOT0"]),
    ))

    # Front SMD Tactile Switches (F.Cu, 10.0mm pitch, Y=19.0)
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
            pads=fp_tact_smd_5x5(net), silk_label=lbl,
        ))

    # Rear micro tactile recovery switches
    b.add_comp(Component(
        ref="SW5", value="RST", footprint="Button_Switch_SMD:SW_SPST_3x4mm",
        x=38.5, y=54.0, rot=90.0, layer="B.Cu", body_w=4.0, body_h=3.0,
        lcsc="C720477", mpn="TS-1088R-02526", source="LCSC",
        pads=fp_tact_micro_3x4("NRST", "GND"),
    ))
    b.add_comp(Component(
        ref="SW6", value="BOOT0", footprint="Button_Switch_SMD:SW_SPST_3x4mm",
        x=38.5, y=45.0, rot=90.0, layer="B.Cu", body_w=4.0, body_h=3.0,
        lcsc="C720477", mpn="TS-1088R-02526", source="LCSC",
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
    add_0603("R1", "5.1k", 29.5, 9.5, 0.0, "GND", "USB_CC1", "C23186", "0603WAF5101T5E")
    add_0603("R2", "5.1k", 16.5, 9.5, 0.0, "USB_CC2", "GND", "C23186", "0603WAF5101T5E")
    # R3: TROPIC01 CSN 47k pull-up (per TS1702)
    add_0603("R3", "47k", 11.0, 46.5, 0.0, "TR_CS", "3V3", "C25819", "0603WAF4702T5E")
    # R4, R5: I2C1 4.7k pull-ups
    add_0603("R4", "4.7k", 21.5, 70.5, 90.0, "I2C_SCL", "3V3", "C23162", "0603WAF4701T5E")
    add_0603("R5", "4.7k", 24.5, 70.5, 90.0, "I2C_SDA", "3V3", "C23162", "0603WAF4701T5E")
    # R6 (OPTIGA RST 10k pull-up), R7 (BOOT0 10k pull-down), R8 (Q1 Gate 10k pull-down), R9 (Backlight 10R)
    add_0603("R6", "10k", 37.5, 69.5, 90.0, "OPT_RST", "3V3", "C25804", "0603WAF1002T5E")
    add_0603("R7", "10k", 28.5, 63.0, 90.0, "BOOT0", "GND", "C25804", "0603WAF1002T5E")
    add_0603("R8", "10k", 35.0, 13.5, 0.0, "LCD_BL", "GND", "C25804", "0603WAF1002T5E")
    add_0603("R9", "10R", 35.0, 23.0, 0.0, "3V3", "LCD_LEDA", "C22859", "0603WAF100JT5E")

    # C1: STM32 VCAP 4.7uF rotated 90 deg right below Pin 22 (shifted slightly left to X=20.70 to clear LCD_BL!)
    add_0603("C1", "4.7uF", 20.70, 46.8, -90.0, "VCAP", "GND", "C19666", "CL10A475KO8NNNC")
    # STM32 VDD/VDDA/VBAT decoupling caps (spaced cleanly outside U1 courtyard)
    add_0603("C2", "100nF", 30.8, 57.5, 90.0, "3V3", "GND", "C14663", "CC0603KRX7R9BB104")
    add_0603("C3", "100nF", 30.8, 51.0, 90.0, "3V3", "GND", "C14663", "CC0603KRX7R9BB104")
    add_0603("C4", "100nF", 16.5, 62.0, 0.0,  "3V3", "GND", "C14663", "CC0603KRX7R9BB104")
    add_0603("C5", "100nF", 17.5, 46.5, 0.0,  "3V3", "GND", "C14663", "CC0603KRX7R9BB104")
    add_0603("C6", "4.7uF", 30.8, 45.0, 90.0, "3V3", "GND", "C19666", "CL10A475KO8NNNC")
    # TROPIC01 3x 100nF VCC decoupling (exact match to TS1702!)
    add_0603("C7", "100nF", 11.0, 58.2, 0.0,  "3V3", "GND", "C14663", "CC0603KRX7R9BB104")
    add_0603("C8", "100nF",  5.5, 55.2, 90.0, "3V3", "GND", "C14663", "CC0603KRX7R9BB104")
    add_0603("C9", "100nF",  5.5, 50.2, 90.0, "3V3", "GND", "C14663", "CC0603KRX7R9BB104")
    # OPTIGA + ATECC 100nF decoupling
    add_0603("C10", "100nF", 32.5, 74.5, 0.0, "3V3", "GND", "C14663", "CC0603KRX7R9BB104")
    add_0603("C11", "100nF", 13.5, 74.5, 0.0, "3V3", "GND", "C14663", "CC0603KRX7R9BB104")
    # LDO 1uF in / 4.7uF out + NRST 100nF
    add_0603("C12", "1uF",   7.2, 14.2, 90.0, "VBUS", "GND", "C15849", "CL10A105KB8NNNC")
    add_0603("C13", "4.7uF", 12.0, 19.5, 0.0, "3V3",  "GND", "C19666", "CL10A475KO8NNNC")
    add_0603("C14", "100nF", 34.5, 54.0, 90.0, "NRST", "GND", "C14663", "CC0603KRX7R9BB104")

    # 3x Optical Fiducials on BOTH sides
    for idx, (fx, fy) in enumerate([(7.5, 7.0), (38.5, 7.0), (38.5, 81.0)], 1):
        b.add_comp(Component(f"FID{idx}", "FID", "Fiducial:Fiducial_1mm_Mask2mm", fx, fy, 0.0, "B.Cu", 2.0, 2.0, "DNP", "FID", "DNP", fp_fiducial()))
    for idx, (fx, fy) in enumerate([(7.5, 11.5), (38.5, 11.5), (38.5, 79.0)], 4):
        b.add_comp(Component(f"FID{idx}", "FID", "Fiducial:Fiducial_1mm_Mask2mm", fx, fy, 0.0, "F.Cu", 2.0, 2.0, "DNP", "FID", "DNP", fp_fiducial()))

    # =========================================================================
    # 6. PLANE FANOUT VIAS (GND -> In1.Cu, 3V3 -> In2.Cu)
    # =========================================================================
    # Thermal via grids inside Exposed Pads (all GND)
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

    # U1 STM32 GND & 3V3 fanouts (staggered so neighbor 0.5mm-pitch pads have >=0.20mm via clearance!)
    fanout_plane("U1", "1",   0.85,  0.20, 0.18)  # VBAT (3V3)
    fanout_plane("U1", "8",   0.85,  0.00, 0.18)  # VSSA (GND)
    fanout_plane("U1", "9",   1.55, -0.15, 0.18)  # VDDA (3V3)
    fanout_plane("U1", "23", -0.10, -0.90, 0.18)  # VSS (GND)
    fanout_plane("U1", "24", -0.85, -0.90, 0.18)  # VDD (3V3)
    fanout_plane("U1", "35", -0.85,  0.00, 0.18)  # VSS (GND)
    fanout_plane("U1", "36", -0.85,  0.65, 0.18)  # VDD (3V3)
    fanout_plane("U1", "47",  0.00,  0.90, 0.18)  # VSS (GND)
    fanout_plane("U1", "48",  0.80,  0.90, 0.18)  # VDD (3V3)

    # U2 TROPIC01 GND/PULLDN & 3V3/PULLUP fanouts
    fanout_plane("U2", "1",   0.75,  0.65, 0.14)  # VCC
    fanout_plane("U2", "2",   0.85,  0.00, 0.14)  # GND
    p2, p3 = b.pad_pos("U2", "2"), b.pad_pos("U2", "3")
    b.route([p3, (p3[0] + 0.85, p3[1]), (p2[0] + 0.85, p2[1])], 0.14, "B.Cu", "GND")
    # Bottom edge: 9=GND, 10=GND, 11=3V3, 12=GND (staggered)
    p9, p10 = b.pad_pos("U2", "9"), b.pad_pos("U2", "10")
    b.route([p9, (p9[0], p9[1] - 0.80), (p10[0], p10[1] - 0.80), p10], 0.14, "B.Cu", "GND")
    b.add_via((p9[0] + p10[0]) / 2, p9[1] - 0.80, "GND")
    fanout_plane("U2", "11",  0.00, -1.45, 0.14, vert_first=True)
    fanout_plane("U2", "12", -0.85, -0.90, 0.14, vert_first=True)
    # Right edge (board -X): 22=3V3, 23=GND, 24=3V3 (escape horizontally first so we never clip U2.21!)
    fanout_plane("U2", "22", -1.45, -0.55, 0.14, vert_first=False)
    fanout_plane("U2", "23", -0.85,  0.00, 0.14, vert_first=False)
    fanout_plane("U2", "24", -1.45,  0.65, 0.14, vert_first=False)
    # Top edge: 30=GND, 31=GND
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
    fanout_plane("U6", "2",  0.00, -1.05, 0.20)
    fanout_plane("Q1", "2", -0.85,  0.00, 0.22)
    fanout_plane("J1", "A1",  0.40, 1.30, 0.22)
    fanout_plane("J1", "A12",-0.40, 1.30, 0.22)
    # J2 FPC power/GND pins: stagger Y so 0.5mm-pitch vias never touch!
    fanout_plane("J2", "1",  0.00, -1.10, 0.16)
    fanout_plane("J2", "4",  0.00, -1.10, 0.16)
    fanout_plane("J2", "5",  0.00, -1.85, 0.16)
    fanout_plane("J2", "11", 0.00, -1.10, 0.16)
    b.add_via(*b.pad_pos("J2", "MP1"), "GND")
    b.add_via(*b.pad_pos("J2", "MP2"), "GND")
    fanout_plane("J3", "1",  0.00,  1.45, 0.20)
    fanout_plane("J3", "5",  0.00,  1.45, 0.20)

    for sw in ("SW1", "SW2", "SW3", "SW4"):
        p3, p4 = b.pad_pos(sw, "3"), b.pad_pos(sw, "4")
        b.route([p3, p4], 0.22, "F.Cu", "GND")
        b.add_via((p3[0] + p4[0]) / 2, p3[1], "GND")
    fanout_plane("SW5", "2", 0.0, -1.15, 0.20)
    fanout_plane("SW6", "2", 0.0, -1.15, 0.20)

    # All 0603 passives GND / 3V3 fanouts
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
    # 7. HAND-CRAFTED CRITICAL SHORT ROUTES (SPI2, VCAP, USB-C ESCAPE)
    # =========================================================================
    # 7A. STM32 VCAP (Pin 22) -> C1 (4.7uF) clean orthogonal 2mm stub!
    u1_vc, c1_1 = b.pad_pos("U1", "22"), b.pad_pos("C1", "1")
    b.route([u1_vc, (u1_vc[0], 49.0), (c1_1[0], 49.0), c1_1], 0.24, "B.Cu", "VCAP")

    # 7B. SPI2: STM32(25..28) -> TROPIC01(8..5) — 4 dead-straight parallel traces on B.Cu!
    # Check exact Y of U1(25..28) = [51.25, 51.75, 52.25, 52.75], U2(8..5) = [51.40, 51.80, 52.20, 52.60]!
    for idx, (stm_p, tr_p, net) in enumerate([
        ("25", "8", "TR_CS"),
        ("26", "7", "TR_SCK"),
        ("27", "6", "TR_MISO"),
        ("28", "5", "TR_MOSI"),
    ]):
        p_s, p_t = b.pad_pos("U1", stm_p), b.pad_pos("U2", tr_p)
        mid_x = 16.9 - idx * 0.40
        b.route([p_s, (mid_x, p_s[1]), (mid_x, p_t[1]), p_t], MIN_TRACE_W, "B.Cu", net)

    # 7C. USB-C A6/B6 (DP) & A7/B7 (DN) -> U6(1, 3) clean bridge (zero crossing!)
    # On B.Cu: B6(22.25), A7(22.75), A6(23.25), B7(23.75) at Y=7.245!
    # A6(23.25) & B6(22.25) are DP; A7(22.75) & B7(23.75) are DN.
    # Escape B7(23.75) & A7(22.75) to F.Cu vias at Y=9.5 (staggered Y=9.4 and Y=10.3) -> join on F.Cu -> U6.3!
    # Keep A6(23.25) & B6(22.25) on B.Cu? Wait: A7 is BETWEEN B6 and A6!
    # So drop A7 straight down/up to a via at (22.75, 9.2) onto F.Cu, and jump A6(23.25)->(23.25,10.6)->(22.25,10.6)->B6(22.25) on B.Cu ABOVE the via? No, a via blocks B.Cu too!
    # Textbook HRO TYPE-C-31-M-12 trick:
    #   - B6(22.25) goes UP on B.Cu to Y=10.8 -> right to A6(23.25) -> U6.1(23.95, 13.05)!
    #   - A7(22.75) goes UP on B.Cu to Y=9.3 -> via to F.Cu -> right on F.Cu to (23.75, 9.3) -> via to B.Cu -> B7(23.75) -> UP on B.Cu to U6.3(22.05, 13.05)!
    #   - Wait: on B.Cu, U6.1 is at X=23.95 (right!) and U6.3 is at X=22.05 (left!), so let's keep DP on RIGHT (23.95) and DN on LEFT (22.05) cleanly!
    j1_b6, j1_a7, j1_a6, j1_b7 = [b.pad_pos("J1", n) for n in ("B6", "A7", "A6", "B7")]
    u6_1, u6_3 = b.pad_pos("U6", "1"), b.pad_pos("U6", "3")
    # DN (B7=23.75 & A7=22.75): B7 -> (23.75, 8.9) via F.Cu -> (22.05, 8.9) -> (22.05, 11.4) via B.Cu -> U6.3(22.05, 13.05); A7 -> (22.75, 9.8) via F.Cu -> (22.05, 9.8)
    b.route([j1_b7, (23.75, 8.8)], USB_TRACE_W, "B.Cu", "USB_DM_RAW")
    b.add_via(23.75, 8.8, "USB_DM_RAW")
    b.route([j1_a7, (22.75, 9.7)], USB_TRACE_W, "B.Cu", "USB_DM_RAW")
    b.add_via(22.75, 9.7, "USB_DM_RAW")
    b.route([(23.75, 8.8), (22.05, 8.8), (22.05, 11.4)], USB_TRACE_W, "F.Cu", "USB_DM_RAW")
    b.route([(22.75, 9.7), (22.05, 9.7)], USB_TRACE_W, "F.Cu", "USB_DM_RAW")
    b.add_via(22.05, 11.4, "USB_DM_RAW")
    b.route([(22.05, 11.4), u6_3], USB_TRACE_W, "B.Cu", "USB_DM_RAW")

    # DP (A6=23.25 & B6=22.25): stay completely on B.Cu ABOVE the DN vias -> U6.1(23.95, 13.05)!
    b.route([j1_a6, (23.25, 11.2), (23.95, 11.2), u6_1], USB_TRACE_W, "B.Cu", "USB_DP_RAW")
    b.route([j1_b6, (22.25, 10.6), (23.25, 10.6), (23.25, 11.2)], USB_TRACE_W, "B.Cu", "USB_DP_RAW")

    # Front switch pairs (pins 1 & 2 bridged on F.Cu)
    for sw, net in [("SW1", "BTN_LEFT"), ("SW2", "BTN_RIGHT"), ("SW3", "BTN_REJECT"), ("SW4", "BTN_APPROVE")]:
        b.route([b.pad_pos(sw, "1"), b.pad_pos(sw, "2")], 0.20, "F.Cu", net)

    # =========================================================================
    # 8. PRE-EMIT ALL ESCAPE FANOUT STUBS BEFORE ROUTING (ZERO CROSSINGS!)
    # =========================================================================
    router = GridRouter(b, step=0.20)

    def esc(ref: str, num: str, dx: float = 0.0, dy: float = 0.0, w: float = MIN_TRACE_W,
            vert_first: bool = True) -> Tuple[Tuple[float, float], str]:
        """Emit clean orthogonal escape stub and return escaped (x, y) on pad's layer."""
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

    # Pre-emit ALL escapes first so the A* router sees every single stub as an obstacle!
    e_j1a4 = esc("J1", "A4", 0.0, 1.35, PWR_TRACE_W)
    e_j1a9 = esc("J1", "A9", 0.0, 1.35, PWR_TRACE_W)
    e_u6_5 = esc("U6", "5",  0.0, 0.85, PWR_TRACE_W)
    e_u5_1 = esc("U5", "1",  0.0, -0.75, PWR_TRACE_W)
    e_u5_3 = esc("U5", "3",  0.0, -0.75, PWR_TRACE_W)
    e_c12  = esc("C12","1",  0.0, 0.0,  PWR_TRACE_W)

    e_cc1_j1, e_cc1_r1 = esc("J1", "A5", 0.0, 1.35, 0.16), esc("R1", "2", 0.0, 0.0, 0.16)
    e_cc2_j1, e_cc2_r2 = esc("J1", "B5", 0.0, 1.35, 0.16), esc("R2", "1", 0.0, 0.0, 0.16)

    e_dp_u6, e_dp_u1 = esc("U6", "6", 0.0, 0.90, USB_TRACE_W), esc("U1", "33", -0.85, 0.0, USB_TRACE_W, vert_first=False)
    e_dm_u6, e_dm_u1 = esc("U6", "4", 0.0, 0.90, USB_TRACE_W), esc("U1", "32", -1.45, 0.0, USB_TRACE_W, vert_first=False)

    e_r3_1 = esc("R3", "1", 0.0, 0.0)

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

    # Monotonic vertical-first fanout on J2 FPC pins (2, 3, 6..10)
    e_ledk_j2 = esc("J2", "2",  -1.50, -2.60, 0.22, vert_first=True)
    e_leda_j2 = esc("J2", "3",  -1.20, -3.20, 0.22, vert_first=True)
    e_dc_j2   = esc("J2", "6",  -0.80, -3.00, MIN_TRACE_W, vert_first=True)
    e_cs_j2   = esc("J2", "7",  -0.30, -3.60, MIN_TRACE_W, vert_first=True)
    e_sck_j2  = esc("J2", "8",   0.20, -4.20, MIN_TRACE_W, vert_first=True)
    e_mosi_j2 = esc("J2", "9",   0.70, -2.60, MIN_TRACE_W, vert_first=True)
    e_rst_j2  = esc("J2", "10",  1.20, -1.80, MIN_TRACE_W, vert_first=True)

    e_optrst_u3 = esc("U3", "9", -0.90,  0.00, MIN_TRACE_W, vert_first=False)
    e_optrst_r6 = esc("R6", "1",  0.00,  0.00)
    e_bl_q1     = esc("Q1", "1",  0.00, -0.85)
    e_bl_r8     = esc("R8", "1",  0.00,  0.00)
    e_ledk_q1   = esc("Q1", "3",  0.00,  0.85, 0.22)
    e_leda_r9   = esc("R9", "2",  0.00,  0.00, 0.22)

    e_btn1_u1 = esc("U1", "11",  1.10,  0.00, MIN_TRACE_W, vert_first=False)
    e_btn2_u1 = esc("U1", "12",  1.70, -0.45, MIN_TRACE_W, vert_first=False)
    e_btn4_u1 = esc("U1", "29", -1.10,  0.00, MIN_TRACE_W, vert_first=False)
    e_sw1, e_sw2, e_sw3, e_sw4 = [esc(sw, "1", 0.0, 0.0) for sw in ("SW1", "SW2", "SW3", "SW4")]

    e_swclk_u1 = esc("U1", "37",  0.00,  1.35)
    e_swdio_u1 = esc("U1", "34", -1.25,  0.00, MIN_TRACE_W, vert_first=False)
    e_swdio_j3 = esc("J3", "2",   0.00, -1.40)
    e_swclk_j3 = esc("J3", "3",   0.00, -2.00)
    e_nrst_u1  = esc("U1", "7",   0.90,  0.00, MIN_TRACE_W, vert_first=False)
    e_nrst_c14 = esc("C14","1",   0.00,  0.00)
    e_nrst_sw5 = esc("SW5","1",   0.00,  0.00)
    e_nrst_j3  = esc("J3", "4",   0.00, -3.20)
    e_boot_u1  = esc("U1", "44",  0.00,  1.10)
    e_boot_r7  = esc("R7", "1",   0.00,  0.00)
    e_boot_sw6 = esc("SW6","1",   0.00,  0.00)
    e_boot_j3  = esc("J3", "6",   0.00, -1.40)

    # Now route EVERY connection with full obstacle awareness!
    conn(e_j1a4, e_u6_5, "VBUS", PWR_TRACE_W, prefer="F.Cu")
    conn(e_j1a9, e_u5_3, "VBUS", PWR_TRACE_W, prefer="B.Cu")
    conn(e_u5_3, e_u6_5, "VBUS", PWR_TRACE_W, prefer="F.Cu")
    conn(e_u5_1, e_c12,  "VBUS", PWR_TRACE_W, prefer="B.Cu")
    conn(e_u5_1, e_u5_3, "VBUS", PWR_TRACE_W, prefer="F.Cu")

    conn(e_cc1_j1, e_cc1_r1, "USB_CC1", 0.16, prefer="B.Cu")
    conn(e_cc2_j1, e_cc2_r2, "USB_CC2", 0.16, prefer="B.Cu")

    conn(e_dp_u6, e_dp_u1, "USB_DP", USB_TRACE_W, prefer="F.Cu")
    conn(e_dm_u6, e_dm_u1, "USB_DM", USB_TRACE_W, prefer="F.Cu")

    conn(e_r3_1, ((16.9, 51.4), "B.Cu"), "TR_CS", MIN_TRACE_W, prefer="B.Cu")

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
    # 9. SILKSCREEN BRANDING & CLEAR LABELS
    # =========================================================================
    b.silk_texts.extend([
        SilkText("F.SilkS", "IRONBOND v3", 23.0, 10.5, 1.3),
        SilkText("F.SilkS", "2.0\" ST7789V IPS", 23.0, 57.6, 1.1),
        SilkText("F.SilkS", "<",  8.0, 13.8, 1.2),
        SilkText("F.SilkS", ">", 18.0, 13.8, 1.2),
        SilkText("F.SilkS", "X", 28.0, 13.8, 1.2),
        SilkText("F.SilkS", "OK",38.0, 13.8, 1.2),
        SilkText("B.SilkS", "IRONBOND v3 · 3xSE PQ", 23.0, 89.2, 1.05),
        SilkText("B.SilkS", "U1 STM32U585", 23.0, 60.0, 0.85),
        SilkText("B.SilkS", "U2 TROPIC01",  11.0, 60.5, 0.85),
        SilkText("B.SilkS", "U3 OPTIGA",    32.5, 76.8, 0.85),
        SilkText("B.SilkS", "U4 ATECC608B", 13.5, 76.8, 0.85),
        SilkText("B.SilkS", "SWD",          15.5, 85.0, 0.85),
        SilkText("B.SilkS", "RST",          38.5, 58.2, 0.85),
        SilkText("B.SilkS", "BOOT",         38.5, 49.2, 0.85),
    ])

    return b


# =============================================================================
# 10. EXACT RECTANGLE-AWARE DRC & 100% NETLIST CONNECTIVITY AUDIT
# =============================================================================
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


def run_drc(b: Board) -> Tuple[List[str], Dict[str, float]]:
    errors: List[str] = []
    stats = {"min_pad_pad": 99.0, "min_trace_trace": 99.0, "min_trace_pad": 99.0, "min_via_other": 99.0}

    all_pads: List[Tuple[str, Pad]] = []
    for c in b.components:
        for p in c.pads:
            if p.kind == "np_thru_hole":
                continue
            all_pads.append((f"{c.ref}.{p.num}", p))

    # 1. Pad-to-pad clearance
    for i in range(len(all_pads)):
        n1, p1 = all_pads[i]
        for j in range(i + 1, len(all_pads)):
            n2, p2 = all_pads[j]
            if p1.net and p1.net == p2.net:
                continue
            if p1.layer != "ALL" and p2.layer != "ALL" and p1.layer != p2.layer:
                continue
            d = _dist_rect_rect(p1.wx, p1.wy, p1.wsx, p1.wsy, p2.wx, p2.wy, p2.wsx, p2.wsy)
            if d < stats["min_pad_pad"]:
                stats["min_pad_pad"] = d
            if d < MIN_CLEARANCE - 1e-6:
                errors.append(f"PAD-PAD {n1}({p1.net}) <-> {n2}({p2.net}) gap={d:.3f}mm < {MIN_CLEARANCE}mm")

    # 2. Trace-to-trace clearance
    for i, t1 in enumerate(b.traces):
        for j in range(i + 1, len(b.traces)):
            t2 = b.traces[j]
            if t1.layer != t2.layer or t1.net == t2.net:
                continue
            d = _dist_seg_seg(t1.x1, t1.y1, t1.x2, t1.y2, t2.x1, t2.y1, t2.x2, t2.y2) - (t1.width + t2.width) / 2.0
            if d < stats["min_trace_trace"]:
                stats["min_trace_trace"] = d
            if d < MIN_CLEARANCE - 1e-6:
                errors.append(f"TRACE-TRACE {t1.layer} {t1.net}({t1.x1},{t1.y1})-({t1.x2},{t1.y2}) <-> {t2.net}({t2.x1},{t2.y1})-({t2.x2},{t2.y2}) gap={d:.3f}mm")

    # 3. Trace-to-pad clearance
    for t in b.traces:
        for pname, p in all_pads:
            if p.net == t.net:
                continue
            if p.layer != "ALL" and p.layer != t.layer:
                continue
            d = _dist_seg_rect(t.x1, t.y1, t.x2, t.y2, p.wx, p.wy, p.wsx, p.wsy) - t.width / 2.0
            if d < stats["min_trace_pad"]:
                stats["min_trace_pad"] = d
            if d < MIN_CLEARANCE - 1e-6:
                errors.append(f"TRACE-PAD {t.layer} {t.net}({t.x1},{t.y1})-({t.x2},{t.y2}) <-> {pname}({p.net}) gap={d:.3f}mm")

    # 4. Via clearances
    for i, v in enumerate(b.vias):
        vr = v.size / 2.0
        for j in range(i + 1, len(b.vias)):
            v2 = b.vias[j]
            if v.net == v2.net:
                continue
            d = math.hypot(v.x - v2.x, v.y - v2.y) - (v.size + v2.size) / 2.0
            if d < stats["min_via_other"]:
                stats["min_via_other"] = d
            if d < MIN_CLEARANCE - 1e-6:
                errors.append(f"VIA-VIA {v.net}({v.x},{v.y}) <-> {v2.net}({v2.x},{v2.y}) gap={d:.3f}mm")
        for pname, p in all_pads:
            if p.net == v.net:
                continue
            d = _dist_pt_rect(v.x, v.y, p.wx, p.wy, p.wsx, p.wsy) - vr
            if d < stats["min_via_other"]:
                stats["min_via_other"] = d
            if d < MIN_CLEARANCE - 1e-6:
                errors.append(f"VIA-PAD {v.net}({v.x},{v.y}) <-> {pname}({p.net}) gap={d:.3f}mm")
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

    # 5. 100% Netlist Connectivity Check
    net_nodes: Dict[str, List[Tuple[str, float, float, str]]] = {}
    for pname, p in all_pads:
        if p.net:
            net_nodes.setdefault(p.net, []).append((pname, p.wx, p.wy, p.layer))
    for i, v in enumerate(b.vias):
        net_nodes.setdefault(v.net, []).append((f"V{i}", v.x, v.y, "ALL"))

    pad_lookup = {pname: p for pname, p in all_pads}
    for net, nodes in net_nodes.items():
        if len(nodes) <= 1:
            continue
        parent = list(range(len(nodes)))
        def find(a):
            while parent[a] != a:
                parent[a] = parent[parent[a]]
                a = parent[a]
            return a
        def union(a, c):
            ra, rc = find(a), find(c)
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
# 11. EXPORTERS (KiCad 8/9, 4-Layer Gerbers + Paste + Drill, BOM/CPL, SVG/PNG)
# =============================================================================
def _uid(seed: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_DNS, f"ironbond-v3-{seed}"))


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
        '      (layer "F.Mask" (type "Top Solder Mask") (thickness 0.01))',
        '      (layer "F.Cu" (type "copper") (thickness 0.035))',
        '      (layer "dielectric 1" (type "prepreg") (thickness 0.1) (material "FR4") (epsilon_r 4.05))',
        '      (layer "In1.Cu" (type "copper") (thickness 0.0152))',
        '      (layer "dielectric 2" (type "core") (thickness 0.8) (material "FR4") (epsilon_r 4.5))',
        '      (layer "In2.Cu" (type "copper") (thickness 0.0152))',
        '      (layer "dielectric 3" (type "prepreg") (thickness 0.1) (material "FR4") (epsilon_r 4.05))',
        '      (layer "B.Cu" (type "copper") (thickness 0.035))',
        '      (layer "B.Mask" (type "Bottom Solder Mask") (thickness 0.01))',
        '      (layer "B.Paste" (type "Bottom Solder Paste"))',
        '      (layer "B.SilkS" (type "Bottom Silk Screen"))',
        '      (copper_finish "ENIG")',
        '    )',
        '    (pad_to_mask_clearance 0.05)',
        '  )',
    ]
    for name, nid in sorted(b.nets.items(), key=lambda kv: kv[1]):
        lines.append(f'  (net {nid} "{name}")')

    r = CORNER_R
    for x1, y1, x2, y2 in [(r, 0, BOARD_W - r, 0), (BOARD_W, r, BOARD_W, BOARD_H - r),
                           (BOARD_W - r, BOARD_H, r, BOARD_H), (0, BOARD_H - r, 0, r)]:
        lines.append(f'  (gr_line (start {x1:.3f} {ky(y1):.3f}) (end {x2:.3f} {ky(y2):.3f}) (stroke (width 0.1) (type solid)) (layer "Edge.Cuts") (uuid "{_uid(f"ec-{x1}-{y1}-{x2}-{y2}")}"))')
    for cx, cy, a0, a1 in [(BOARD_W - r, r, -90, 0), (BOARD_W - r, BOARD_H - r, 0, 90),
                           (r, BOARD_H - r, 90, 180), (r, r, 180, 270)]:
        pts = [(cx + r * math.cos(math.radians(a0 + (a1 - a0) * k / 8)), cy + r * math.sin(math.radians(a0 + (a1 - a0) * k / 8))) for k in range(9)]
        for (x1, y1), (x2, y2) in zip(pts, pts[1:]):
            lines.append(f'  (gr_line (start {x1:.4f} {ky(y1):.4f}) (end {x2:.4f} {ky(y2):.4f}) (stroke (width 0.1) (type solid)) (layer "Edge.Cuts") (uuid "{_uid(f"arc-{x1}-{y1}")}"))')

    sx0, sx1 = FPC_SLOT_CX - FPC_SLOT_W / 2, FPC_SLOT_CX + FPC_SLOT_W / 2
    sy0, sy1 = FPC_SLOT_CY - FPC_SLOT_H / 2, FPC_SLOT_CY + FPC_SLOT_H / 2
    for x1, y1, x2, y2 in [(sx0, sy0, sx1, sy0), (sx1, sy0, sx1, sy1), (sx1, sy1, sx0, sy1), (sx0, sy1, sx0, sy0)]:
        lines.append(f'  (gr_line (start {x1:.3f} {ky(y1):.3f}) (end {x2:.3f} {ky(y2):.3f}) (stroke (width 0.1) (type solid)) (layer "Edge.Cuts") (uuid "{_uid(f"slot-{x1}-{y1}-{x2}")}"))')

    for idx, (mx, my) in enumerate(MOUNT_HOLES, 1):
        lines.append(f'  (footprint "MountingHole:MountingHole_2.2mm_M2" (layer "F.Cu") (at {mx:.3f} {ky(my):.3f}) (uuid "{_uid(f"mh-{idx}")}")')
        lines.append(f'    (pad "" np_thru_hole circle (at 0 0) (size {MOUNT_DRILL:.2f} {MOUNT_DRILL:.2f}) (drill {MOUNT_DRILL:.2f}) (layers "*.Cu" "*.Mask") (uuid "{_uid(f"mhp-{idx}")}"))')
        lines.append('  )')

    for c in b.components:
        lines.append(f'  (footprint "{c.footprint}" (layer "{c.layer}") (at {c.x:.4f} {ky(c.y):.4f}) (uuid "{_uid(c.ref)}")')
        lines.append(f'    (property "Reference" "{c.ref}" (at 0 0) (layer "{c.layer[0]}.Fab") (hide yes) (uuid "{_uid(c.ref + "-r")}"))')
        lines.append(f'    (property "Value" "{c.value}" (at 0 0) (layer "{c.layer[0]}.Fab") (hide yes) (uuid "{_uid(c.ref + "-v")}"))')
        for idx, p in enumerate(c.pads):
            rx = round(p.wx - c.x, 4)
            ry = round(ky(p.wy) - ky(c.y), 4)
            if p.kind == "np_thru_hole":
                lay, dr, net_s = '"*.Cu" "*.Mask"', f'(drill {p.drill_x:.3f})', ''
            elif p.kind == "thru_hole":
                lay = '"*.Cu" "*.Mask"'
                dr = f'(drill oval {p.drill_x:.3f} {p.drill_y:.3f})' if abs(p.drill_x - p.drill_y) > 0.01 else f'(drill {p.drill_x:.3f})'
                net_s = f'(net {b.net_id(p.net)} "{p.net}")' if p.net else ''
            else:
                side = c.layer[0]
                ls = [f'"{side}.Cu"']
                if p.mask: ls.append(f'"{side}.Mask"')
                if p.paste: ls.append(f'"{side}.Paste"')
                lay, dr = " ".join(ls), ''
                net_s = f'(net {b.net_id(p.net)} "{p.net}")' if p.net else ''
            rr = ' (roundrect_rratio 0.25)' if p.shape == 'roundrect' else ''
            lines.append(f'    (pad "{p.num}" {p.kind} {p.shape} (at {rx:.4f} {ry:.4f}) (size {p.wsx:.4f} {p.wsy:.4f}) {dr} (layers {lay}) {net_s}{rr} (uuid "{_uid(f"{c.ref}-{idx}-{p.num}")}"))')
        lines.append('  )')

    for i, t in enumerate(b.traces):
        lines.append(f'  (segment (start {t.x1:.4f} {ky(t.y1):.4f}) (end {t.x2:.4f} {ky(t.y2):.4f}) (width {t.width:.3f}) (layer "{t.layer}") (net {b.net_id(t.net)}) (uuid "{_uid(f"seg-{i}")}"))')
    for i, v in enumerate(b.vias):
        lines.append(f'  (via (at {v.x:.4f} {ky(v.y):.4f}) (size {v.size:.3f}) (drill {v.drill:.3f}) (layers "F.Cu" "B.Cu") (net {b.net_id(v.net)}) (uuid "{_uid(f"via-{i}")}"))')

    for layer_name, net_name in [("In1.Cu", "GND"), ("In2.Cu", "3V3")]:
        ins = 0.35
        lines.extend([
            f'  (zone (net {b.net_id(net_name)}) (net_name "{net_name}") (layer "{layer_name}") (uuid "{_uid(f"zone-{layer_name}")}")',
            '    (hatch edge 0.5)',
            '    (connect_pads (clearance 0.20))',
            '    (min_thickness 0.20)',
            '    (fill yes (thermal_gap 0.25) (thermal_bridge_width 0.30))',
            f'    (polygon (pts (xy {ins:.2f} {ky(ins):.2f}) (xy {BOARD_W-ins:.2f} {ky(ins):.2f}) (xy {BOARD_W-ins:.2f} {ky(BOARD_H-ins):.2f}) (xy {ins:.2f} {ky(BOARD_H-ins):.2f})))',
            '  )',
        ])

    for i, st in enumerate(b.silk_texts):
        just = '(justify mirror)' if st.layer == "B.SilkS" else ''
        lines.append(f'  (gr_text "{st.text}" (at {st.x:.3f} {ky(st.y):.3f}) (layer "{st.layer}") (uuid "{_uid(f"txt-{i}")}") (effects (font (size {st.size:.2f} {st.size:.2f}) (thickness 0.15)) {just}))')

    lines.append(')')
    path.write_text("\n".join(lines) + "\n")


def export_kicad_pro_and_sch(b: Board, pro_path: Path, sch_path: Path):
    pro = {
        "board": {"design_settings": {"rules": {"min_clearance": MIN_CLEARANCE, "min_track_width": MIN_TRACE_W, "min_via_diameter": VIA_SIZE, "min_via_annular_width": 0.11}}},
        "meta": {"filename": pro_path.name, "version": 1},
    }
    pro_path.write_text(json.dumps(pro, indent=2) + "\n")
    sch = [
        '(kicad_sch (version 20231120) (generator "ironbond_v3_gen")',
        f'  (uuid "{_uid("sch-root")}")',
        '  (paper "A3")',
        '  (title_block (title "Ironbond v3 Native SMT Single-Board Wallet") (rev "3.0") (comment 1 "STM32U585CIU6 + TROPIC01 + OPTIGA Trust M + ATECC608B + Bare 2.0in ST7789V FPC"))',
    ]
    for idx, c in enumerate(b.components):
        col, row = idx % 6, idx // 6
        sch.append(f'  (text "{c.ref}: {c.value} ({c.mpn} / {c.lcsc})" (at {35.0 + col*58.0:.1f} {35.0 + row*28.0:.1f} 0) (effects (font (size 1.5 1.5))) (uuid "{_uid(f"st-{c.ref}")}"))')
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
            rot_val = (c.rot + c.cpl_rot_offset) % 360.0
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

        def line(self, x1: float, y1: float, x2: float, y2: float, w: float):
            aid = self.ap("C", w)
            self.cmds.append(f"D{aid}*")
            self.cmds.append(f"X{gcoord(x1)}Y{gcoord(y1)}D02*")
            self.cmds.append(f"X{gcoord(x2)}Y{gcoord(y2)}D01*")

        def region_rect(self, x0: float, y0: float, x1: float, y1: float, dark: bool = True):
            self.cmds.append("%LPD*%" if dark else "%LPC*%")
            self.cmds.append("G36*")
            self.cmds.append(f"X{gcoord(x0)}Y{gcoord(y0)}D02*")
            self.cmds.append(f"X{gcoord(x1)}Y{gcoord(y0)}D01*")
            self.cmds.append(f"X{gcoord(x1)}Y{gcoord(y1)}D01*")
            self.cmds.append(f"X{gcoord(x0)}Y{gcoord(y1)}D01*")
            self.cmds.append(f"X{gcoord(x0)}Y{gcoord(y0)}D01*")
            self.cmds.append("G37*")
            if not dark:
                self.cmds.append("%LPD*%")

        def write(self, path: Path):
            hdr = [f"G04 Ironbond v3 {self.fn}*", "%FSLAX44Y44*%", "%MOMM*%", "%LPD*%"]
            for (kind, dims), aid in sorted(self.aps.items(), key=lambda kv: kv[1]):
                hdr.append(f"%ADD{aid}C,{dims[0]:.4f}*%" if kind == "C" else f"%ADD{aid}R,{dims[0]:.4f}X{dims[1]:.4f}*%")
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

    for lname, net_keep in [("In1.Cu", "GND"), ("In2.Cu", "3V3")]:
        gw = layers[lname][1]
        gw.region_rect(0.35, 0.35, BOARD_W - 0.35, BOARD_H - 0.35, dark=True)
        gw.region_rect(FPC_SLOT_CX - FPC_SLOT_W / 2 - 0.30, FPC_SLOT_CY - FPC_SLOT_H / 2 - 0.30,
                       FPC_SLOT_CX + FPC_SLOT_W / 2 + 0.30, FPC_SLOT_CY + FPC_SLOT_H / 2 + 0.30, dark=False)
        gw.cmds.append("%LPC*%")
        for mx, my in MOUNT_HOLES:
            gw.flash_circle(mx, my, MOUNT_DRILL + 1.0)
        for v in b.vias:
            if v.net != net_keep:
                gw.flash_circle(v.x, v.y, v.size + 0.40)
        for c in b.components:
            for p in c.pads:
                if p.kind in ("thru_hole", "np_thru_hole") and p.net != net_keep:
                    gw.flash_rect(p.wx, p.wy, p.wsx + 0.50, p.wsy + 0.50)
        gw.cmds.append("%LPD*%")

    for c in b.components:
        for p in c.pads:
            if p.kind == "np_thru_hole":
                continue
            for cl in (["F.Cu", "B.Cu"] if p.layer == "ALL" else [p.layer]):
                gw = layers[cl][1]
                (gw.flash_circle(p.wx, p.wy, p.wsx) if p.shape == "circle" else gw.flash_rect(p.wx, p.wy, p.wsx, p.wsy))
                if p.mask:
                    ml = "F.Mask" if cl == "F.Cu" else "B.Mask"
                    exp = 1.0 if c.ref.startswith("FID") else 0.10
                    (layers[ml][1].flash_circle(p.wx, p.wy, p.wsx + exp) if p.shape == "circle"
                     else layers[ml][1].flash_rect(p.wx, p.wy, p.wsx + exp, p.wsy + exp))
                if p.paste and p.kind == "smd":
                    pl = "F.Paste" if cl == "F.Cu" else "B.Paste"
                    if p.wsx >= 1.3 and p.wsy >= 1.3 and c.ref.startswith("U"):
                        layers[pl][1].flash_rect(p.wx, p.wy, p.wsx * 0.72, p.wsy * 0.72)
                    else:
                        layers[pl][1].flash_rect(p.wx, p.wy, p.wsx, p.wsy)

    for t in b.traces:
        layers[t.layer][1].line(t.x1, t.y1, t.x2, t.y2, t.width)
    for v in b.vias:
        for cl in ("F.Cu", "B.Cu"):
            layers[cl][1].flash_circle(v.x, v.y, v.size)

    for c in b.components:
        if c.ref.startswith("FID"):
            continue
        sl = "F.SilkS" if c.layer == "F.Cu" else "B.SilkS"
        x0, x1, y0, y1 = c.x - c.body_w / 2, c.x + c.body_w / 2, c.y - c.body_h / 2, c.y + c.body_h / 2
        for a, d in [((x0, y0), (x1, y0)), ((x1, y0), (x1, y1)), ((x1, y1), (x0, y1)), ((x0, y1), (x0, y0))]:
            layers[sl][1].line(a[0], a[1], d[0], d[1], 0.12)
    lx0, lx1, ly0, ly1 = LCD_CX - LCD_W / 2, LCD_CX + LCD_W / 2, LCD_CY - LCD_H / 2, LCD_CY + LCD_H / 2
    for a, d in [((lx0, ly0), (lx1, ly0)), ((lx1, ly0), (lx1, ly1)), ((lx1, ly1), (lx0, ly1)), ((lx0, ly1), (lx0, ly0))]:
        layers["F.SilkS"][1].line(a[0], a[1], d[0], d[1], 0.15)

    ew, r = layers["Edge"][1], CORNER_R
    for x1, y1, x2, y2 in [(r, 0, BOARD_W - r, 0), (BOARD_W, r, BOARD_W, BOARD_H - r),
                           (BOARD_W - r, BOARD_H, r, BOARD_H), (0, BOARD_H - r, 0, r)]:
        ew.line(x1, y1, x2, y2, 0.10)
    for cx, cy, a0, a1 in [(BOARD_W - r, r, -90, 0), (BOARD_W - r, BOARD_H - r, 0, 90),
                           (r, BOARD_H - r, 90, 180), (r, r, 180, 270)]:
        pts = [(cx + r * math.cos(math.radians(a0 + (a1 - a0) * k / 12)), cy + r * math.sin(math.radians(a0 + (a1 - a0) * k / 12))) for k in range(13)]
        for (x1, y1), (x2, y2) in zip(pts, pts[1:]):
            ew.line(x1, y1, x2, y2, 0.10)
    sx0, sx1, sy0, sy1 = FPC_SLOT_CX - FPC_SLOT_W / 2, FPC_SLOT_CX + FPC_SLOT_W / 2, FPC_SLOT_CY - FPC_SLOT_H / 2, FPC_SLOT_CY + FPC_SLOT_H / 2
    for a, d in [((sx0, sy0), (sx1, sy0)), ((sx1, sy0), (sx1, sy1)), ((sx1, sy1), (sx0, sy1)), ((sx0, sy1), (sx0, sy0))]:
        ew.line(a[0], a[1], d[0], d[1], 0.10)

    written: List[Path] = []
    for fname, gw in layers.values():
        p = out_dir / fname
        gw.write(p)
        written.append(p)

    pth_tools: Dict[float, List[Tuple[float, float]]] = {}
    for v in b.vias:
        pth_tools.setdefault(round(v.drill, 3), []).append((v.x, v.y))
    for c in b.components:
        for p in c.pads:
            if p.kind == "thru_hole":
                pth_tools.setdefault(round(p.drill_x, 3), []).append((p.wx, p.wy))

    def write_drl(path: Path, tools: Dict[float, List[Tuple[float, float]]]):
        out = ["M48", "METRIC,TZ"]
        tmap = {d: idx for idx, d in enumerate(sorted(tools.keys()), 1)}
        for d, idx in tmap.items():
            out.append(f"T{idx}C{d:.3f}")
        out.append("%")
        for d, pts in sorted(tools.items()):
            out.append(f"T{tmap[d]}")
            for x, y in pts:
                out.append(f"X{x:.3f}Y{y:.3f}")
        out.append("M30")
        path.write_text("\n".join(out) + "\n")

    pth_path = out_dir / "ironbond-v3-PTH.drl"
    write_drl(pth_path, pth_tools)
    written.append(pth_path)

    npth_tools: Dict[float, List[Tuple[float, float]]] = {MOUNT_DRILL: list(MOUNT_HOLES)}
    for c in b.components:
        for p in c.pads:
            if p.kind == "np_thru_hole":
                npth_tools.setdefault(round(p.drill_x, 3), []).append((p.wx, p.wy))
    npth_path = out_dir / "ironbond-v3-NPTH.drl"
    write_drl(npth_path, npth_tools)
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
            bx0 = sx(c.x + (c.body_w / 2 if flip_x else -c.body_w / 2))
            by0 = sy(c.y + c.body_h / 2)
            fill = "#161b24" if c.ref[0] in ("U", "Q") else ("#334155" if c.ref.startswith("J") else "#1e293b")
            s.append(f'<rect x="{bx0:.1f}" y="{by0:.1f}" width="{c.body_w*scale:.1f}" height="{c.body_h*scale:.1f}" rx="2" fill="{fill}" stroke="#cbd5e1" stroke-width="1"/>')
        for p in c.pads:
            if p.layer != cu_layer and p.layer != "ALL":
                continue
            if p.kind == "np_thru_hole":
                s.append(f'<circle cx="{sx(p.wx):.1f}" cy="{sy(p.wy):.1f}" r="{(p.drill_x/2)*scale:.1f}" fill="#0c1016"/>')
                continue
            px0 = sx(p.wx + (p.wsx / 2 if flip_x else -p.wsx / 2))
            py0 = sy(p.wy + p.wsy / 2)
            if p.shape == "circle":
                s.append(f'<circle cx="{sx(p.wx):.1f}" cy="{sy(p.wy):.1f}" r="{(p.wsx/2)*scale:.1f}" fill="#e6c15a"/>')
            else:
                s.append(f'<rect x="{px0:.1f}" y="{py0:.1f}" width="{p.wsx*scale:.1f}" height="{p.wsy*scale:.1f}" rx="1" fill="#e6c15a"/>')
            if p.kind == "thru_hole":
                s.append(f'<rect x="{sx(p.wx + (p.drill_x/2 if flip_x else -p.drill_x/2)):.1f}" y="{sy(p.wy + p.drill_y/2):.1f}" width="{p.drill_x*scale:.1f}" height="{p.drill_y*scale:.1f}" rx="2" fill="#0c1016"/>')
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
    print(f"Ironbond v3 4-Layer SMT PCB: {BOARD_W} x {BOARD_H} x {BOARD_THICK} mm")
    print(f"  Components: {len(b.components)} | Traces: {len(b.traces)} | Vias: {len(b.vias)} | Nets: {len(b.nets)-1}")
    print(f"  Exact-geometry DRC min gaps: pad-pad={stats['min_pad_pad']:.3f}mm  trace-trace={stats['min_trace_trace']:.3f}mm  trace-pad={stats['min_trace_pad']:.3f}mm  via-other={stats['min_via_other']:.3f}mm")
    if errors:
        print(f"DRC FAILED ({len(errors)} violations):")
        for e in errors[:30]:
            print("  -", e)
        sys.exit(1)
    print("  DRC: PASS (0 violations, 100% nets connected!)")

    export_kicad_pcb(b, OUT_DIR / "ironbond-v3.kicad_pcb")
    export_kicad_pro_and_sch(b, OUT_DIR / "ironbond-v3.kicad_pro", OUT_DIR / "ironbond-v3.kicad_sch")
    export_bom_and_cpl(b, OUT_DIR / "bom-jlcpcb.csv", OUT_DIR / "cpl-jlcpcb.csv")
    z = export_gerbers_and_drill(b, GERBER_DIR)
    export_svg_and_png(b, "front", OUT_DIR / "preview-front.svg", OUT_DIR / "preview-front.png")
    export_svg_and_png(b, "back", OUT_DIR / "preview-back.svg", OUT_DIR / "preview-back.png")
    print(f"  Exported KiCad 8/9 PCB/SCH/PRO, BOM/CPL, SVG/PNG, and {z.name}")


if __name__ == "__main__":
    main()
