#!/usr/bin/env python3
"""
Whole-Chip Post-Route Exporter for Production `IronSE-05` (`ironse05_top`):
Parses the EXACT taped-out `run_ironse05_vault_v2/final/nl/ironse05_top.nl.v`
and `final/def/ironse05_top.def` (~91,000 routed sky130_fd_sc_hd gates, ~9,813
placed FFs) into GPU-ready binary files for:
  1. Exhaustive Single-Bit Post-Route Laser X-Ray (ALL u_ca640_v3 + u_vault FSM FFs!)
  2. Physical 1064 nm NIR 2D LaserMap (d = 2, 5, 10, 25 um on real DEF coords!)
  3. Whole-Chip 1st-3rd-Order Glitch-Extended TVLA + 64-Probe Biot-Savart EM!
"""
import os
import re
import struct
import sys
from collections import deque

NL_PATH  = sys.argv[1]
DEF_PATH = sys.argv[2]
OUT_DIR  = sys.argv[3]
os.makedirs(OUT_DIR, exist_ok=True)

CELL_MAP = {
    "conb": (0, []),
    "buf": (2, ["A"]), "clkbuf": (2, ["A"]), "dlygate": (2, ["A"]),
    "dlygate4sd3": (2, ["A"]), "dlymetal": (2, ["A"]), "clkdlybuf4s50": (2, ["A"]),
    "clkdlybuf4s25": (2, ["A"]), "clkdlybuf4s15": (2, ["A"]), "clkdlybuf4s18": (2, ["A"]),
    "inv": (3, ["A"]), "clkinv": (3, ["A"]), "clkinvlp": (3, ["A"]), "bufinv": (3, ["A"]),
    "and2": (4, ["A", "B"]), "nand2": (5, ["A", "B"]),
    "or2": (6, ["A", "B"]), "nor2": (7, ["A", "B"]),
    "xor2": (8, ["A", "B"]), "xnor2": (9, ["A", "B"]),
    "mux2": (10, ["A0", "A1", "S"]),
    "and3": (11, ["A", "B", "C"]), "nand3": (12, ["A", "B", "C"]),
    "or3": (13, ["A", "B", "C"]), "nor3": (14, ["A", "B", "C"]),
    "and4": (15, ["A", "B", "C", "D"]), "nand4": (16, ["A", "B", "C", "D"]),
    "or4": (17, ["A", "B", "C", "D"]), "nor4": (18, ["A", "B", "C", "D"]),
    "a21oi": (19, ["A1", "A2", "B1"]), "o21ai": (20, ["A1", "A2", "B1"]),
    "a22oi": (21, ["A1", "A2", "B1", "B2"]), "o22ai": (22, ["A1", "A2", "B1", "B2"]),
    "a21o": (23, ["A1", "A2", "B1"]), "o21a": (24, ["A1", "A2", "B1"]),
    "a22o": (25, ["A1", "A2", "B1", "B2"]), "o22a": (26, ["A1", "A2", "B1", "B2"]),
    "and2b": (27, ["A_N", "B"]), "nor2b": (28, ["B_N", "A"]),
    "nand2b": (29, ["A_N", "B"]), "or2b": (30, ["B_N", "A"]),
    "a211oi": (31, ["A1", "A2", "B1", "C1"]), "o211ai": (32, ["A1", "A2", "B1", "C1"]),
    "a211o": (33, ["A1", "A2", "B1", "C1"]), "o211a": (34, ["A1", "A2", "B1", "C1"]),
    "a221oi": (35, ["A1", "A2", "B1", "B2", "C1"]), "o221ai": (36, ["A1", "A2", "B1", "B2", "C1"]),
    "and3b": (37, ["A_N", "B", "C"]), "or3b": (38, ["C_N", "A", "B"]),
    "nand3b": (39, ["A_N", "B", "C"]), "nor3b": (40, ["C_N", "A", "B"]),
    "a31o": (41, ["A1", "A2", "A3", "B1"]), "o31a": (42, ["A1", "A2", "A3", "B1"]),
    "a31oi": (43, ["A1", "A2", "A3", "B1"]), "o31ai": (44, ["A1", "A2", "A3", "B1"]),
    "a21boi": (45, ["A1", "A2", "B1_N"]), "o21bai": (46, ["A1", "A2", "B1_N"]),
    "a21bo": (47, ["A1", "A2", "B1_N"]), "o21ba": (48, ["A1", "A2", "B1_N"]),
    "a221o": (49, ["A1", "A2", "B1", "B2", "C1"]), "o221a": (50, ["A1", "A2", "B1", "B2", "C1"]),
    "and4b": (51, ["A_N", "B", "C", "D"]), "or4b": (52, ["D_N", "A", "B", "C"]),
    "nand4b": (53, ["A_N", "B", "C", "D"]), "nor4b": (54, ["D_N", "A", "B", "C"]),
    "maj3": (55, ["A", "B", "C"]),
}
SKIP_FAM = {"decap", "fill", "tapvpwrvgnd", "diode", "lpflow_decapkapwr"}

def norm_net(s):
    s = s.strip()
    if s in ("1'b0", "0"): return "0"
    if s in ("1'b1", "1"): return "1"
    if s.startswith("\\"): s = s[1:].strip()
    s = re.sub(r"\s+\[", "[", s)
    return s

net_map = {"0": 0, "1": 1}
def get_net(name):
    n = norm_net(name)
    if n not in net_map: net_map[n] = len(net_map)
    return net_map[n]

# Primary inputs of ironse05_top (excluding clk):
pi_names = ["rst_n", "spi_sck", "spi_mosi", "spi_cs_n",
            "shield_rx[0]", "shield_rx[1]", "shield_rx[2]", "shield_rx[3]",
            "tamper_in", "factory_birth_en"]
pi_nets = [get_net(p) for p in pi_names]

# Key outputs to observe:
po_names = ["tamper_o", "busy_o", "locked_o", "ca_done", "ca_fault_alarm",
            "shield_tx[0]", "shield_tx[1]", "shield_tx[2]", "shield_tx[3]"]
po_nets = [get_net(p) for p in po_names]

text = open(NL_PATH).read()
inst_re = re.compile(r"(sky130_fd_sc_hd__[a-z0-9_]+)\s+(\S+)\s*\((.*?)\);", re.S)
pin_re  = re.compile(r"\.([A-Za-z0-9_]+)\s*\(([^()]*)\)")

raw_gates = []
ffs = []
ff_meta = []
unknown = set()

for m in inst_re.finditer(text):
    ctype, cname_raw, body = m.group(1), m.group(2), m.group(3)
    short = ctype.replace("sky130_fd_sc_hd__", "")
    fam = short.rsplit("_", 1)[0]
    if fam in SKIP_FAM:
        continue
    cname = norm_net(cname_raw)
    # Skip intentional asynchronous ring-oscillator combinational loop cells inside u_trng / u_puf
    if ("u_head" in cname or "u_nand" in cname or "u_ro" in cname or "u_inv" in cname) and (cname.startswith("u_trng.") or cname.startswith("u_puf.")):
        continue
    conns = {pm.group(1): norm_net(pm.group(2)) for pm in pin_re.finditer(body)}
    if fam == "edfxtp":
        d = get_net(conns["D"]); de = get_net(conns["DE"]); q = get_net(conns["Q"])
        d_eff = len(net_map); net_map[f"__ed_{cname}"] = d_eff
        raw_gates.append((10, 3, d_eff, [q, d, de, 0, 0]))
        ffs.append((d_eff, q, 0xFFFFFFFF, 0))
        ff_meta.append((cname, conns["Q"]))
    elif fam in ("dfxtp", "dfrtp", "dfstp", "dfrtn", "dfstn", "dfxtn"):
        d = get_net(conns["D"]); q = get_net(conns["Q"])
        if fam in ("dfrtp", "dfrtn"): rn, rv = get_net(conns["RESET_B"]), 0
        elif fam in ("dfstp", "dfstn"): rn, rv = get_net(conns["SET_B"]), 1
        else: rn, rv = 0xFFFFFFFF, 0
        ffs.append((d, q, rn, rv))
        ff_meta.append((cname, conns["Q"]))
    elif fam == "conb":
        if "HI" in conns: raw_gates.append((1, 0, get_net(conns["HI"]), [0,0,0,0,0]))
        if "LO" in conns: raw_gates.append((0, 0, get_net(conns["LO"]), [0,0,0,0,0]))
    elif fam == "mux2i":
        tmp = len(net_map); net_map[f"__tmp_{cname}"] = tmp
        raw_gates.append((10, 3, tmp, [get_net(conns["A0"]), get_net(conns["A1"]), get_net(conns["S"]), 0, 0]))
        raw_gates.append((3, 1, get_net(conns["Y"]), [tmp, 0, 0, 0, 0]))
    elif fam == "a222oi":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((4, 2, t0, [get_net(conns["C1"]), get_net(conns["C2"]), 0, 0, 0]))
        raw_gates.append((35, 5, get_net(conns["Y"]), [get_net(conns["A1"]), get_net(conns["A2"]), get_net(conns["B1"]), get_net(conns["B2"]), t0]))
    elif fam == "a2111oi":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((6, 2, t0, [get_net(conns["C1"]), get_net(conns["D1"]), 0, 0, 0]))
        raw_gates.append((31, 4, get_net(conns["Y"]), [get_net(conns["A1"]), get_net(conns["A2"]), get_net(conns["B1"]), t0, 0]))
    elif fam == "a2111o":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((6, 2, t0, [get_net(conns["C1"]), get_net(conns["D1"]), 0, 0, 0]))
        raw_gates.append((33, 4, get_net(conns["X"]), [get_net(conns["A1"]), get_net(conns["A2"]), get_net(conns["B1"]), t0, 0]))
    elif fam == "o2111ai":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((4, 2, t0, [get_net(conns["C1"]), get_net(conns["D1"]), 0, 0, 0]))
        raw_gates.append((32, 4, get_net(conns["Y"]), [get_net(conns["A1"]), get_net(conns["A2"]), get_net(conns["B1"]), t0, 0]))
    elif fam == "o2111a":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((4, 2, t0, [get_net(conns["C1"]), get_net(conns["D1"]), 0, 0, 0]))
        raw_gates.append((34, 4, get_net(conns["X"]), [get_net(conns["A1"]), get_net(conns["A2"]), get_net(conns["B1"]), t0, 0]))
    elif fam == "a311oi":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((6, 2, t0, [get_net(conns["B1"]), get_net(conns["C1"]), 0, 0, 0]))
        raw_gates.append((43, 4, get_net(conns["Y"]), [get_net(conns["A1"]), get_net(conns["A2"]), get_net(conns["A3"]), t0, 0]))
    elif fam == "a311o":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((6, 2, t0, [get_net(conns["B1"]), get_net(conns["C1"]), 0, 0, 0]))
        raw_gates.append((41, 4, get_net(conns["X"]), [get_net(conns["A1"]), get_net(conns["A2"]), get_net(conns["A3"]), t0, 0]))
    elif fam == "o311ai":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((4, 2, t0, [get_net(conns["B1"]), get_net(conns["C1"]), 0, 0, 0]))
        raw_gates.append((44, 4, get_net(conns["Y"]), [get_net(conns["A1"]), get_net(conns["A2"]), get_net(conns["A3"]), t0, 0]))
    elif fam == "o311a":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((4, 2, t0, [get_net(conns["B1"]), get_net(conns["C1"]), 0, 0, 0]))
        raw_gates.append((42, 4, get_net(conns["X"]), [get_net(conns["A1"]), get_net(conns["A2"]), get_net(conns["A3"]), t0, 0]))
    elif fam == "a32o":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((4, 2, t0, [get_net(conns["B1"]), get_net(conns["B2"]), 0, 0, 0]))
        raw_gates.append((41, 4, get_net(conns["X"]), [get_net(conns["A1"]), get_net(conns["A2"]), get_net(conns["A3"]), t0, 0]))
    elif fam == "a32oi":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((4, 2, t0, [get_net(conns["B1"]), get_net(conns["B2"]), 0, 0, 0]))
        raw_gates.append((43, 4, get_net(conns["Y"]), [get_net(conns["A1"]), get_net(conns["A2"]), get_net(conns["A3"]), t0, 0]))
    elif fam == "o32a":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((6, 2, t0, [get_net(conns["B1"]), get_net(conns["B2"]), 0, 0, 0]))
        raw_gates.append((42, 4, get_net(conns["X"]), [get_net(conns["A1"]), get_net(conns["A2"]), get_net(conns["A3"]), t0, 0]))
    elif fam == "o32ai":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((6, 2, t0, [get_net(conns["B1"]), get_net(conns["B2"]), 0, 0, 0]))
        raw_gates.append((44, 4, get_net(conns["Y"]), [get_net(conns["A1"]), get_net(conns["A2"]), get_net(conns["A3"]), t0, 0]))
    elif fam == "a41o":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((15, 4, t0, [get_net(conns["A1"]), get_net(conns["A2"]), get_net(conns["A3"]), get_net(conns["A4"]), 0]))
        raw_gates.append((6, 2, get_net(conns["X"]), [t0, get_net(conns["B1"]), 0, 0, 0]))
    elif fam == "a41oi":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((15, 4, t0, [get_net(conns["A1"]), get_net(conns["A2"]), get_net(conns["A3"]), get_net(conns["A4"]), 0]))
        raw_gates.append((7, 2, get_net(conns["Y"]), [t0, get_net(conns["B1"]), 0, 0, 0]))
    elif fam == "o41a":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((17, 4, t0, [get_net(conns["A1"]), get_net(conns["A2"]), get_net(conns["A3"]), get_net(conns["A4"]), 0]))
        raw_gates.append((4, 2, get_net(conns["X"]), [t0, get_net(conns["B1"]), 0, 0, 0]))
    elif fam == "o41ai":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((17, 4, t0, [get_net(conns["A1"]), get_net(conns["A2"]), get_net(conns["A3"]), get_net(conns["A4"]), 0]))
        raw_gates.append((5, 2, get_net(conns["Y"]), [t0, get_net(conns["B1"]), 0, 0, 0]))
    elif fam == "o2bb2ai":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((5, 2, t0, [get_net(conns["A1_N"]), get_net(conns["A2_N"]), 0, 0, 0]))
        raw_gates.append((20, 3, get_net(conns["Y"]), [get_net(conns["B1"]), get_net(conns["B2"]), t0, 0, 0]))
    elif fam == "o2bb2a":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((5, 2, t0, [get_net(conns["A1_N"]), get_net(conns["A2_N"]), 0, 0, 0]))
        raw_gates.append((24, 3, get_net(conns["X"]), [get_net(conns["B1"]), get_net(conns["B2"]), t0, 0, 0]))
    elif fam == "a2bb2oi":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((7, 2, t0, [get_net(conns["A1_N"]), get_net(conns["A2_N"]), 0, 0, 0]))
        raw_gates.append((19, 3, get_net(conns["Y"]), [get_net(conns["B1"]), get_net(conns["B2"]), t0, 0, 0]))
    elif fam == "a2bb2o":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((7, 2, t0, [get_net(conns["A1_N"]), get_net(conns["A2_N"]), 0, 0, 0]))
        raw_gates.append((23, 3, get_net(conns["X"]), [get_net(conns["B1"]), get_net(conns["B2"]), t0, 0, 0]))
    elif fam == "lpflow_inputiso1p":
        raw_gates.append((6, 2, get_net(conns["X"]), [get_net(conns["A"]), get_net(conns["SLEEP"]), 0, 0, 0]))
    elif fam == "lpflow_isobufsrc":
        raw_gates.append((28, 2, get_net(conns["X"]), [get_net(conns["A"]), get_net(conns["SLEEP"]), 0, 0, 0]))
    elif fam == "lpflow_inputiso0n":
        raw_gates.append((4, 2, get_net(conns["X"]), [get_net(conns["A"]), get_net(conns["SLEEP_B"]), 0, 0, 0]))
    elif fam == "lpflow_inputiso0p":
        raw_gates.append((28, 2, get_net(conns["X"]), [get_net(conns["A"]), get_net(conns["SLEEP"]), 0, 0, 0]))
    elif fam == "lpflow_inputiso1n":
        raw_gates.append((30, 2, get_net(conns["X"]), [get_net(conns["SLEEP_B"]), get_net(conns["A"]), 0, 0, 0]))
    elif fam == "or4bb":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        t1 = len(net_map); net_map[f"__t1_{cname}"] = t1
        raw_gates.append((6, 2, t0, [get_net(conns["A"]), get_net(conns["B"]), 0, 0, 0]))
        raw_gates.append((5, 2, t1, [get_net(conns["C_N"]), get_net(conns["D_N"]), 0, 0, 0]))
        raw_gates.append((6, 2, get_net(conns["X"]), [t0, t1, 0, 0, 0]))
    elif fam == "and4bb":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        t1 = len(net_map); net_map[f"__t1_{cname}"] = t1
        raw_gates.append((4, 2, t0, [get_net(conns["C"]), get_net(conns["D"]), 0, 0, 0]))
        raw_gates.append((7, 2, t1, [get_net(conns["A_N"]), get_net(conns["B_N"]), 0, 0, 0]))
        raw_gates.append((4, 2, get_net(conns["X"]), [t0, t1, 0, 0, 0]))
    elif fam == "nor4bb":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        t1 = len(net_map); net_map[f"__t1_{cname}"] = t1
        raw_gates.append((7, 2, t0, [get_net(conns["A"]), get_net(conns["B"]), 0, 0, 0]))
        raw_gates.append((4, 2, t1, [get_net(conns["C_N"]), get_net(conns["D_N"]), 0, 0, 0]))
        raw_gates.append((4, 2, get_net(conns["Y"]), [t0, t1, 0, 0, 0]))
    elif fam == "nand4bb":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        t1 = len(net_map); net_map[f"__t1_{cname}"] = t1
        raw_gates.append((4, 2, t0, [get_net(conns["C"]), get_net(conns["D"]), 0, 0, 0]))
        raw_gates.append((7, 2, t1, [get_net(conns["A_N"]), get_net(conns["B_N"]), 0, 0, 0]))
        raw_gates.append((5, 2, get_net(conns["Y"]), [t0, t1, 0, 0, 0]))
    elif fam == "xor3":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((8, 2, t0, [get_net(conns["A"]), get_net(conns["B"]), 0, 0, 0]))
        raw_gates.append((8, 2, get_net(conns["X"]), [t0, get_net(conns["C"]), 0, 0, 0]))
    elif fam == "xnor3":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((8, 2, t0, [get_net(conns["A"]), get_net(conns["B"]), 0, 0, 0]))
        raw_gates.append((9, 2, get_net(conns["X"]), [t0, get_net(conns["C"]), 0, 0, 0]))
    elif fam == "mux4":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        t1 = len(net_map); net_map[f"__t1_{cname}"] = t1
        raw_gates.append((10, 3, t0, [get_net(conns["A0"]), get_net(conns["A1"]), get_net(conns["S0"]), 0, 0]))
        raw_gates.append((10, 3, t1, [get_net(conns["A2"]), get_net(conns["A3"]), get_net(conns["S0"]), 0, 0]))
        raw_gates.append((10, 3, get_net(conns["X"]), [t0, t1, get_net(conns["S1"]), 0, 0]))
    elif fam in CELL_MAP:
        op, in_pins = CELL_MAP[fam]
        out_pin = "Y" if "Y" in conns else ("X" if "X" in conns else None)
        if out_pin is None: continue
        out_net_name = conns[out_pin]
        if out_net_name.startswith("clknet_") or (in_pins and conns[in_pins[0]] == "clk"):
            continue
        ins = [get_net(conns[p]) for p in in_pins]
        while len(ins) < 5: ins.append(0)
        raw_gates.append((op, len(in_pins), get_net(out_net_name), ins))
    else:
        unknown.add(fam)

if unknown:
    print("FATAL unknown cell families:", sorted(unknown), file=sys.stderr)
    sys.exit(1)

# Topological sort
n_nets = len(net_map)
ready = [False] * n_nets
ready[0] = True; ready[1] = True
for n in pi_nets: ready[n] = True
for (_, q, _, _) in ffs: ready[q] = True
driven = {g[2] for g in raw_gates}
for i in range(n_nets):
    if i not in driven: ready[i] = True

indeg = [0] * len(raw_gates)
fanout = [[] for _ in range(n_nets)]
q_topo = deque()
for gi, (op, nin, out_n, ins) in enumerate(raw_gates):
    c = 0
    for k in range(nin):
        if not ready[ins[k]]:
            c += 1; fanout[ins[k]].append(gi)
    indeg[gi] = c
    if c == 0: q_topo.append(gi)

sorted_gates = []
while q_topo:
    gi = q_topo.popleft()
    sorted_gates.append(raw_gates[gi])
    out_n = raw_gates[gi][2]
    if not ready[out_n]:
        ready[out_n] = True
        for nxt in fanout[out_n]:
            indeg[nxt] -= 1
            if indeg[nxt] == 0: q_topo.append(nxt)

# Placed DEF coords
dbu = 1000.0
die_w = 2300.0; die_h = 2300.0
ff_inst_set = {inst for inst, _ in ff_meta}
inst_xy = {}
in_comp = False
comp_re = re.compile(r"^\s*-\s+(\S+)\s+\S+.*?\+\s+(?:PLACED|FIXED)\s+\(\s*(-?\d+)\s+(-?\d+)\s*\)")
with open(DEF_PATH) as fd:
    for line in fd:
        if line.startswith("UNITS DISTANCE MICRONS"): dbu = float(line.split()[3])
        elif line.startswith("DIEAREA"):
            nums = [int(x) for x in re.findall(r"-?\d+", line)]
            if len(nums) >= 4: die_w, die_h = (nums[2]-nums[0])/dbu, (nums[3]-nums[1])/dbu
        elif line.startswith("COMPONENTS"): in_comp = True
        elif line.startswith("END COMPONENTS"): break
        elif in_comp:
            cm = comp_re.match(line)
            if cm:
                nm = cm.group(1).replace("\\", "")
                if nm in ff_inst_set: inst_xy[nm] = (int(cm.group(2))/dbu, int(cm.group(3))/dbu)

fx = []; fy = []; matched_xy = 0
for inst, _ in ff_meta:
    if inst in inst_xy:
        x, y = inst_xy[inst]; fx.append(x); fy.append(y); matched_xy += 1
    else:
        fx.append(-1.0); fy.append(-1.0)

# Build exact FF index lookup tables for GPU stimulation & laser targeting:
q_to_ff = {q: idx for idx, (_, q) in enumerate(ff_meta)}
def find_bus(prefix, width):
    out = []
    for i in range(width):
        key = f"{prefix}[{i}]"
        out.append(q_to_ff.get(key, 0xFFFFFFFF))
    return out

# Special named FFs & groups
ro_ffs = [idx for idx, (_, q) in enumerate(ff_meta) if q.startswith("u_trng.") and any(k in q for k in (".ro_s1[", ".ro_s2["))]
wh_ffs = [idx for idx, (_, q) in enumerate(ff_meta) if q.startswith("u_trng.") and any(k in q for k in (".s0[", ".s1[", ".s2[", ".s3[", ".t_s0[", ".t_s1[", ".t_s2[", ".t_s3["))]
trng_ffs = wh_ffs + ro_ffs
ca_target_ffs = [idx for idx, (inst, q) in enumerate(ff_meta) if q.startswith("u_ca640_v3.") or inst.startswith("u_ca640_v3.")]
vault_fsm_ffs = [idx for idx, (_, q) in enumerate(ff_meta) if q.startswith("u_vault.st") or q.startswith("u_vault.job") or q.startswith("u_vault.pin_verified") or q.startswith("u_vault.kdev_ready") or q.startswith("u_vault.prov_ready")]

# Build initialization map for launching K_dev[255:128] absorb + round 15 cleanly!
def get_ff_or_none(name): return q_to_ff.get(name, 0xFFFFFFFF)
vault_st      = find_bus("u_vault.st", 7)
vault_st_inv  = find_bus("u_vault.st_inv", 7)
vault_job     = find_bus("u_vault.job_q", 6)
vault_job_inv = find_bus("u_vault.job_inv", 6)
vault_blk     = find_bus("u_vault.blk_idx", 3)
ca_rnd_idx    = find_bus("u_ca640_v3.rnd_idx", 5)
ca_rnd_inv    = find_bus("u_ca640_v3.rnd_idx_inv", 5)
kdev_s0       = find_bus("u_vault.kdev_s0", 256)
kdev_s1       = find_bus("u_vault.kdev_s1", 256)
kdev_s2       = find_bus("u_vault.kdev_s2", 256)
kdev_s3       = find_bus("u_vault.kdev_s3", 256)
kdev_rdy      = get_ff_or_none("u_vault.kdev_ready_q")
kdev_rdy_inv  = get_ff_or_none("u_vault.kdev_ready_inv")
# Also record all 4-share state bitplane FFs (x0..x4_s0..s3 or wire-aliased sr_s0..s3[0..639]!)
obs_s0 = []; obs_s1 = []; obs_s2 = []; obs_s3 = []
for p in range(5):
    for b in range(1, 128):
        f0 = q_to_ff.get(f"u_ca640_v3.x{p}_s0[{b}]", 0xFFFFFFFF)
        f1 = q_to_ff.get(f"u_ca640_v3.x{p}_s1[{b}]", 0xFFFFFFFF)
        f2 = q_to_ff.get(f"u_ca640_v3.x{p}_s2[{b}]", 0xFFFFFFFF)
        f3 = q_to_ff.get(f"u_ca640_v3.x{p}_s3[{b}]", 0xFFFFFFFF)
        if 0xFFFFFFFF not in (f0, f1, f2, f3):
            obs_s0.append(ffs[f0][1]); obs_s1.append(ffs[f1][1])
            obs_s2.append(ffs[f2][1]); obs_s3.append(ffs[f3][1])
if len(obs_s0) == 0:
    for i in range(640):
        f0 = q_to_ff.get(f"u_ca640_v3.sr_s0[{i}]", 0xFFFFFFFF)
        f1 = q_to_ff.get(f"u_ca640_v3.sr_s1[{i}]", 0xFFFFFFFF)
        f2 = q_to_ff.get(f"u_ca640_v3.sr_s2[{i}]", 0xFFFFFFFF)
        f3 = q_to_ff.get(f"u_ca640_v3.sr_s3[{i}]", 0xFFFFFFFF)
        if 0xFFFFFFFF not in (f0, f1, f2, f3):
            obs_s0.append(ffs[f0][1]); obs_s1.append(ffs[f1][1])
            obs_s2.append(ffs[f2][1]); obs_s3.append(ffs[f3][1])

# Trace shield_tx[0..3] backwards through any output buffers to their exact FF Q-nets for 0-cycle PCB loopback!
gate_drv = {g[2]: (g[0], g[3][0]) for g in raw_gates}
ff_qset  = {q for (_, q, _, _) in ffs}
for bit in range(4):
    cur_n = po_nets[5 + bit]
    for _ in range(12):
        if cur_n in ff_qset:
            break
        if cur_n in gate_drv and gate_drv[cur_n][0] == 2: # buf / clkbuf / dlygate
            cur_n = gate_drv[cur_n][1]
        else:
            break
    po_nets[5 + bit] = cur_n

with open(os.path.join(OUT_DIR, "se05_vault_netlist.bin"), "wb") as fb:
    fb.write(struct.pack("<4I2f", n_nets, len(sorted_gates), len(ffs), len(pi_nets), die_w, die_h))
    fb.write(struct.pack(f"<{len(pi_nets)}I", *pi_nets))
    fb.write(struct.pack(f"<{len(po_nets)}I", *po_nets))
    for (op, nin, out_n, ins) in sorted_gates:
        fb.write(struct.pack("<BBH6I", op, nin, 0, out_n, ins[0], ins[1], ins[2], ins[3], ins[4]))
    for (d, q, rn, rv) in ffs:
        fb.write(struct.pack("<3IB3x", d, q, rn, rv))

with open(os.path.join(OUT_DIR, "se05_vault_meta.bin"), "wb") as fm:
    fm.write(struct.pack("<4I", len(trng_ffs), len(ca_target_ffs), len(vault_fsm_ffs), len(obs_s0)))
    fm.write(struct.pack("<7I7I6I6I3I5I5I2I",
        *(vault_st + vault_st_inv + vault_job + vault_job_inv + vault_blk + ca_rnd_idx + ca_rnd_inv + [kdev_rdy, kdev_rdy_inv])))
    fm.write(struct.pack("<256I256I256I256I", *(kdev_s0 + kdev_s1 + kdev_s2 + kdev_s3)))
    fm.write(struct.pack(f"<{len(trng_ffs)}I", *trng_ffs))
    fm.write(struct.pack(f"<{len(ca_target_ffs)}I", *ca_target_ffs))
    fm.write(struct.pack(f"<{len(vault_fsm_ffs)}I", *vault_fsm_ffs))
    fm.write(struct.pack(f"<{len(obs_s0)}I", *obs_s0))
    fm.write(struct.pack(f"<{len(obs_s1)}I", *obs_s1))
    fm.write(struct.pack(f"<{len(obs_s2)}I", *obs_s2))
    fm.write(struct.pack(f"<{len(obs_s3)}I", *obs_s3))

with open(os.path.join(OUT_DIR, "se05_vault_ffxy.bin"), "wb") as fxy:
    fxy.write(struct.pack("<I", len(ffs)))
    fxy.write(struct.pack(f"<{len(ffs)}f", *fx))
    fxy.write(struct.pack(f"<{len(ffs)}f", *fy))

with open(os.path.join(OUT_DIR, "se05_vault_ff_names.txt"), "w") as fn:
    for inst, q in ff_meta: fn.write(f"{inst} {q}\n")

inv_net = {v: k for k, v in net_map.items()}
with open(os.path.join(OUT_DIR, "se05_vault_gate_names.txt"), "w") as fg:
    for (op, nin, out_n, ins) in sorted_gates:
        fg.write(f"op={op} out={inv_net.get(out_n, str(out_n))}\n")

print(f"[VAULT EXPORT OK] Die={die_w:.0f}x{die_h:.0f} um | Nets={n_nets} | Gates={len(sorted_gates)}/{len(raw_gates)} | FFs={len(ffs)} ({matched_xy} DEF xy)")
kdev_matched = sum(1 for x in (kdev_s0 + kdev_s1 + kdev_s2 + kdev_s3) if x != 0xFFFFFFFF)
st_matched = sum(1 for x in (vault_st + vault_st_inv + vault_job + vault_job_inv) if x != 0xFFFFFFFF)
print(f"[VAULT EXPORT OK] trng_ffs={len(trng_ffs)} | ca_target_ffs={len(ca_target_ffs)} | vault_fsm_ffs={len(vault_fsm_ffs)} | obs_state_bits={len(obs_s0)} | kdev_matched={kdev_matched}/1024 | st_matched={st_matched}/26")
assert kdev_matched == 1024 and st_matched >= 18 and len(obs_s0) >= 635, f"Missing stimulus FFs: kdev={kdev_matched} st={st_matched} obs={len(obs_s0)}"
