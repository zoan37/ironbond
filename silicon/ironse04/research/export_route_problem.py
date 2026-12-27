#!/usr/bin/env python3
"""
IronGPU-Route Problem Exporter:
Parses a real OpenROAD placed/CTS DEF (`ironse05_top.def`) into a compact
GPU-ready 3D Global Routing binary (`route_problem.bin`) + `net_names.txt`.
"""
import os
import re
import struct
import sys

DEF_PATH = sys.argv[1]
OUT_DIR  = sys.argv[2]
GCELL_UM = float(sys.argv[3]) if len(sys.argv) > 3 else 15.0
os.makedirs(OUT_DIR, exist_ok=True)

dbu = 1000.0
die_x0 = die_y0 = 0.0
die_x1 = die_y1 = 2050.0
comp_xy = {}
pin_xy  = {}
macro_boxes = []

section = None
cur_pin = None
cur_net = None
cur_pins = []
nets = [] # list of (name, [(x, y), ...])

comp_re = re.compile(r"^\s*-\s+(\S+)\s+(\S+).*?\+\s+(?:PLACED|FIXED)\s+\(\s*(-?\d+)\s+(-?\d+)\s*\)")
pin_start_re = re.compile(r"^\s*-\s+(\S+)\s+\+\s+NET")
placed_re = re.compile(r"\+\s+(?:PLACED|FIXED)\s+\(\s*(-?\d+)\s+(-?\d+)\s*\)")
conn_re = re.compile(r"\(\s*(\S+)\s+(\S+)\s*\)")

with open(DEF_PATH) as f:
    for line in f:
        s = line.strip()
        if not s:
            continue
        if s.startswith("UNITS DISTANCE MICRONS"):
            dbu = float(s.split()[3])
        elif s.startswith("DIEAREA"):
            nums = [int(x) for x in re.findall(r"-?\d+", s)]
            if len(nums) >= 4:
                die_x0, die_y0 = nums[0] / dbu, nums[1] / dbu
                die_x1, die_y1 = nums[2] / dbu, nums[3] / dbu
        elif s.startswith("COMPONENTS "):
            section = "COMP"
        elif s.startswith("END COMPONENTS"):
            section = None
        elif s.startswith("PINS "):
            section = "PINS"
        elif s.startswith("END PINS"):
            section = None
        elif s.startswith("NETS "):
            section = "NETS"
        elif s.startswith("END NETS"):
            if cur_net is not None:
                nets.append((cur_net, cur_pins))
                cur_net = None
            section = None
        elif section == "COMP":
            m = comp_re.match(line)
            if m:
                cname, master = m.group(1), m.group(2)
                cx, cy = int(m.group(3)) / dbu, int(m.group(4)) / dbu
                comp_xy[cname] = (cx, cy)
                if "reram_array256" in master:
                    macro_boxes.append((cx, cy, cx + 78.0, cy + 84.0))
        elif section == "PINS":
            pm = pin_start_re.match(line)
            if pm:
                cur_pin = pm.group(1)
            pl = placed_re.search(line)
            if pl and cur_pin is not None:
                pin_xy[cur_pin] = (int(pl.group(1)) / dbu, int(pl.group(2)) / dbu)
            if ";" in s:
                cur_pin = None
        elif section == "NETS":
            if s.startswith("- "):
                if cur_net is not None:
                    nets.append((cur_net, cur_pins))
                cur_net = s.split()[1]
                cur_pins = []
            if cur_net is not None:
                for cm in conn_re.finditer(line):
                    inst, p = cm.group(1), cm.group(2)
                    if inst == "PIN":
                        if p in pin_xy:
                            cur_pins.append(pin_xy[p])
                    elif inst in comp_xy:
                        cur_pins.append(comp_xy[inst])
                if ";" in s:
                    nets.append((cur_net, cur_pins))
                    cur_net = None
                    cur_pins = []

gx = max(1, int((die_x1 - die_x0) / GCELL_UM) + 1)
gy = max(1, int((die_y1 - die_y0) / GCELL_UM) + 1)

# Filter to real multi-pin signal nets & deduplicate G-cell pins per net
valid_nets = []
pin_gx = []
pin_gy = []
net_off = [0]
max_deg = 0
for name, pts in nets:
    if name in ("VPWR", "VGND", "vccd1", "vssd1"):
        continue
    # Map pins to G-cells and deduplicate exact same G-cell
    seen = set()
    gpts = []
    for (x, y) in pts:
        ix = max(0, min(gx - 1, int((x - die_x0) / GCELL_UM)))
        iy = max(0, min(gy - 1, int((y - die_y0) / GCELL_UM)))
        if (ix, iy) not in seen:
            seen.add((ix, iy))
            gpts.append((ix, iy))
    if len(gpts) < 2:
        continue
    # Cap ultra-high fanout reset/const nets into chunks of 64 for bounded GPU MST registers
    if len(gpts) > 64:
        gpts.sort()
        for k in range(0, len(gpts) - 1, 63):
            chunk = gpts[k:k + 64]
            if len(chunk) >= 2:
                valid_nets.append(f"{name}__part{k//63}")
                for (ix, iy) in chunk:
                    pin_gx.append(ix); pin_gy.append(iy)
                net_off.append(len(pin_gx))
                max_deg = max(max_deg, len(chunk))
    else:
        valid_nets.append(name)
        for (ix, iy) in gpts:
            pin_gx.append(ix); pin_gy.append(iy)
        net_off.append(len(pin_gx))
        max_deg = max(max_deg, len(gpts))

# Real sky130B track capacities per 15 um G-cell (minus ~15% pin/PDN blockage):
#   met1 (H, 0.34 um pitch -> 44 tracks * 0.72 = 32), met2 (V, 0.46 um -> 33 * 0.90 = 30),
#   met3 (H, 0.68 um -> 22 * 0.90 = 20), met4 (V, 0.92 um -> 16 * 0.85 = 14), met5 (H, 3.40 um -> 4)
cap_h_l = [32, 0, 20, 0, 4]  # Total H cap = 56 tracks/G-cell
cap_v_l = [0, 30, 0, 14, 0]  # Total V cap = 44 tracks/G-cell

with open(os.path.join(OUT_DIR, "route_problem.bin"), "wb") as fb:
    fb.write(struct.pack("<4I4f", gx, gy, len(valid_nets), len(pin_gx), die_x0, die_y0, GCELL_UM, float(len(macro_boxes))))
    fb.write(struct.pack("<5I", *cap_h_l))
    fb.write(struct.pack("<5I", *cap_v_l))
    for (x0, y0, x1, y1) in macro_boxes:
        bx0 = max(0, min(gx - 1, int((x0 - die_x0) / GCELL_UM)))
        by0 = max(0, min(gy - 1, int((y0 - die_y0) / GCELL_UM)))
        bx1 = max(0, min(gx - 1, int((x1 - die_x0) / GCELL_UM)))
        by1 = max(0, min(gy - 1, int((y1 - die_y0) / GCELL_UM)))
        fb.write(struct.pack("<4I", bx0, by0, bx1, by1))
    fb.write(struct.pack(f"<{len(net_off)}I", *net_off))
    fb.write(struct.pack(f"<{len(pin_gx)}H", *pin_gx))
    fb.write(struct.pack(f"<{len(pin_gy)}H", *pin_gy))

with open(os.path.join(OUT_DIR, "net_names.txt"), "w") as fn:
    for nm in valid_nets:
        fn.write(nm + "\n")

print(f"[ROUTE EXPORT] Die={die_x1-die_x0:.1f}x{die_y1-die_y0:.1f} um | Grid={gx}x{gy}x5 (G={GCELL_UM:.1f} um)")
print(f"[ROUTE EXPORT] Components={len(comp_xy)} | RawNets={len(nets)} | MultiGCellNets={len(valid_nets)} | Pins={len(pin_gx)} | MaxDeg={max_deg} | Macros={len(macro_boxes)}")
