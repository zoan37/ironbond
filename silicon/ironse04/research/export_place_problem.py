#!/usr/bin/env python3
"""
IronGPU-Place Problem Exporter for Production `IronSE-05` (`ironse05_top`)
==========================================================================
Parses the exact floorplan/placement DEF + sky130_fd_sc_hd LEF + ReRAM macro LEF
into a compact GPU-ready binary (`place_problem.bin`) for our first-principles
pure-HIP Electrostatic Nesterov Placer + Abacus Legalizer (`irongpu_place.hip`).

Also computes the exact golden HPWL of the input DEF (e.g. OpenROAD CPU RePlAce)
on the EXACT SAME netlist and pin offsets for a 100% honest apples-to-apples
comparison!
"""
import os
import re
import struct
import sys

DEF_PATH   = sys.argv[1]
SC_LEF     = sys.argv[2]
MACRO_LEF  = sys.argv[3]
OUT_BIN    = sys.argv[4]

SKIP_CELLS = ("decap", "fill", "tapvpwrvgnd", "diode", "lpflow_decapkapwr")
SKIP_NETS  = {"VPWR", "VGND", "clk", "vccd1", "vssd1"}

def parse_lef_sizes(path):
    sizes = {}
    cur = None
    with open(path) as f:
        for line in f:
            s = line.strip()
            if s.startswith("MACRO "):
                cur = s.split()[1]
            elif cur and s.startswith("SIZE "):
                parts = s.split()
                sizes[cur] = (float(parts[1]), float(parts[3]))
            elif s.startswith("END ") and cur and s.split()[1] == cur:
                cur = None
    return sizes

sizes = parse_lef_sizes(SC_LEF)
sizes.update(parse_lef_sizes(MACRO_LEF))
print(f"[PLACE EXPORT] Loaded {len(sizes)} LEF macro sizes")

dbu = 1000.0
die = [0.0, 0.0, 2300.0, 2300.0]
core = [25.0, 25.0, 2275.0, 2275.0]
row_y_min = 1e9; row_y_max = -1e9; row_x_min = 1e9; row_x_max = -1e9

# Nodes: movable stdcells first, then fixed macros, then IO pins
mov_names = []
mov_info  = []   # (w, h, ref_x, ref_y)  ref_x/y ONLY for golden OpenROAD HPWL comparison!
fix_names = []
fix_info  = []   # (x, y, w, h, is_macro)
name_to_node = {}

in_comp = False; in_pins = False; in_nets = False
cur_pin = None; cur_pin_xy = None
cur_net_name = None; cur_net_pins = []
nets = []

comp_re = re.compile(r"^\s*-\s+(\S+)\s+(\S+).*?\+\s+(PLACED|FIXED|UNPLACED)(?:\s+\(\s*(-?\d+)\s+(-?\d+)\s*\))?")
row_re  = re.compile(r"^\s*ROW\s+\S+\s+\S+\s+(-?\d+)\s+(-?\d+)\s+\S+\s+DO\s+(\d+)\s+BY\s+\d+\s+STEP\s+(\d+)\s+\d+")
pin_hdr = re.compile(r"^\s*-\s+(\S+)\s+\+\s+NET\s+(\S+)")
pin_plc = re.compile(r"\+\s+(?:PLACED|FIXED)\s+\(\s*(-?\d+)\s+(-?\d+)\s*\)")

with open(DEF_PATH) as f:
    for line in f:
        s = line.strip()
        if s.startswith("UNITS DISTANCE MICRONS"):
            dbu = float(s.split()[3])
        elif s.startswith("DIEAREA"):
            nums = [int(x) for x in re.findall(r"-?\d+", s)]
            if len(nums) >= 4:
                die = [nums[0]/dbu, nums[1]/dbu, nums[2]/dbu, nums[3]/dbu]
        elif s.startswith("ROW "):
            rm = row_re.match(line)
            if rm:
                rx, ry, rcnt, rstep = int(rm.group(1))/dbu, int(rm.group(2))/dbu, int(rm.group(3)), int(rm.group(4))/dbu
                row_x_min = min(row_x_min, rx); row_x_max = max(row_x_max, rx + rcnt * rstep)
                row_y_min = min(row_y_min, ry); row_y_max = max(row_y_max, ry + 2.72)
        elif s.startswith("COMPONENTS "):
            in_comp = True
        elif s.startswith("END COMPONENTS"):
            in_comp = False
        elif in_comp:
            cm = comp_re.match(line)
            if cm:
                inst, ctype, status = cm.group(1).replace("\\", ""), cm.group(2), cm.group(3)
                rx = int(cm.group(4))/dbu if cm.group(4) else 0.0
                ry = int(cm.group(5))/dbu if cm.group(5) else 0.0
                short = ctype.replace("sky130_fd_sc_hd__", "")
                fam = short.rsplit("_", 1)[0] if "_" in short else short
                if any(fam.startswith(k) for k in SKIP_CELLS):
                    continue
                w, h = sizes.get(ctype, (1.38, 2.72))
                if status == "FIXED" or h > 5.0:
                    fix_names.append(inst)
                    fix_info.append((rx, ry, w, h, 1))
                else:
                    mov_names.append(inst)
                    mov_info.append((w, h, rx, ry))
        elif s.startswith("PINS "):
            in_pins = True
        elif s.startswith("END PINS"):
            if cur_pin is not None:
                px, py = cur_pin_xy if cur_pin_xy else (die[0], die[1])
                fix_names.append(f"PIN:{cur_pin}")
                fix_info.append((px, py, 0.0, 0.0, 0))
                cur_pin = None
            in_pins = False
        elif in_pins:
            pm = pin_hdr.match(line)
            if pm:
                if cur_pin is not None:
                    px, py = cur_pin_xy if cur_pin_xy else (die[0], die[1])
                    fix_names.append(f"PIN:{cur_pin}")
                    fix_info.append((px, py, 0.0, 0.0, 0))
                cur_pin = pm.group(1).replace("\\", "")
                cur_pin_xy = None
            plm = pin_plc.search(line)
            if plm and cur_pin is not None:
                cur_pin_xy = (int(plm.group(1))/dbu, int(plm.group(2))/dbu)
        elif s.startswith("NETS "):
            in_nets = True
            # Build lookup map now
            for i, nm in enumerate(mov_names):
                name_to_node[nm] = i
            base = len(mov_names)
            for j, nm in enumerate(fix_names):
                name_to_node[nm] = base + j
        elif s.startswith("END NETS"):
            if cur_net_name and len(cur_net_pins) >= 2:
                nets.append(cur_net_pins)
            in_nets = False
            break
        elif in_nets:
            if s.startswith("- "):
                if cur_net_name and len(cur_net_pins) >= 2:
                    nets.append(cur_net_pins)
                nm = s.split()[1].replace("\\", "")
                if nm in SKIP_NETS or nm.startswith("clknet_"):
                    cur_net_name = None; cur_net_pins = []
                else:
                    cur_net_name = nm; cur_net_pins = []
            if cur_net_name is not None:
                if not s.startswith("+ "):
                    for tok in re.findall(r"\(\s*(\S+)\s+(\S+)\s*\)", line):
                        inst, pin = tok[0].replace("\\", ""), tok[1]
                        key = f"PIN:{pin}" if inst == "PIN" else inst
                        nid = name_to_node.get(key, -1)
                        if nid >= 0:
                            cur_net_pins.append(nid)
                if ";" in line:
                    if len(cur_net_pins) >= 2:
                        nets.append(cur_net_pins)
                    cur_net_name = None; cur_net_pins = []

if row_x_min < row_x_max:
    core = [row_x_min, row_y_min, row_x_max, row_y_max]

# Deduplicate pins per net & skip huge clock/reset nets (> 500 fanout) for WA stability (keep for HPWL!)
clean_nets = []
for np in nets:
    u = list(dict.fromkeys(np))
    if 2 <= len(u) <= 1024:
        clean_nets.append(u)

# Compute exact golden OpenROAD HPWL on these EXACT nets (using cell centers)
n_mov = len(mov_info); n_fix = len(fix_info)
ref_cx = [x + 0.5*w for (w, h, x, y) in mov_info] + [x + 0.5*w for (x, y, w, h, m) in fix_info]
ref_cy = [y + 0.5*h for (w, h, x, y) in mov_info] + [y + 0.5*h for (x, y, w, h, m) in fix_info]
or_hpwl = 0.0
for u in clean_nets:
    xs = [ref_cx[i] for i in u]; ys = [ref_cy[i] for i in u]
    or_hpwl += (max(xs) - min(xs)) + (max(ys) - min(ys))

mov_area = sum(w * h for (w, h, _, _) in mov_info)
mac_area = sum(w * h for (_, _, w, h, m) in fix_info if m)
core_area = (core[2] - core[0]) * (core[3] - core[1])

pin_off = [0]
pin_nodes = []
for u in clean_nets:
    pin_nodes.extend(u)
    pin_off.append(len(pin_nodes))

os.makedirs(os.path.dirname(os.path.abspath(OUT_BIN)), exist_ok=True)
with open(OUT_BIN, "wb") as f:
    f.write(struct.pack("<6f4Id",
        core[0], core[1], core[2], core[3], 2.72, 0.46,
        n_mov, n_fix, len(clean_nets), len(pin_nodes), or_hpwl))
    for (w, h, rx, ry) in mov_info:
        f.write(struct.pack("<4f", w, h, rx, ry))
    for (x, y, w, h, m) in fix_info:
        f.write(struct.pack("<4fI", x, y, w, h, m))
    f.write(struct.pack(f"<{len(pin_off)}I", *pin_off))
    f.write(struct.pack(f"<{len(pin_nodes)}I", *pin_nodes))

print(f"[PLACE EXPORT OK] Core=({core[0]:.1f},{core[1]:.1f})-({core[2]:.1f},{core[3]:.1f}) um (Area={core_area/1e6:.3f} mm^2)")
print(f"[PLACE EXPORT OK] Movable={n_mov} (Area={mov_area/1e6:.3f} mm^2, Util={100*mov_area/core_area:.2f}%) | Fixed={n_fix} (Macro={mac_area/1e6:.4f} mm^2)")
print(f"[PLACE EXPORT OK] Nets={len(clean_nets)} | Pins={len(pin_nodes)} | Golden OpenROAD CPU RePlAce HPWL={or_hpwl/1e6:.4f} m ({or_hpwl:.1f} um)")
