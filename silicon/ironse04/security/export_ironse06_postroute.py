#!/usr/bin/env python3
"""
Whole-Chip Post-Synth / Post-Route Exporter for Production `IronSE-06` (`ironse06_chip_top`):
Parses `ironse06_chip_top.nl.v` (and optional DEF for real 2D NIR LaserMap coords!)
into GPU-ready binary files for AMD R9700 verification:
  1. Whole-Chip 1st-3rd-Order Glitch-Extended TVLA + Per-Gate Diagnostic
     (Fixed vs Random Multi-Vendor `eff_sk = sk ^ ext_sk` in 4-share domain!)
  2. Exhaustive Single-Bit Laser X-Ray across ALL `u_ca` + `u_signer` + `u_hud` FFs!
"""
import os
import re
import struct
import sys
from collections import deque

NL_PATH  = sys.argv[1]
DEF_PATH = sys.argv[2]  # pass "NONE" for post-synthesis without DEF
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

# Primary inputs of ironse06_chip_top (excluding clk):
pi_names = (
    ["rst_n", "host_we"] +
    [f"host_addr[{i}]" for i in range(8)] +
    [f"host_wdata[{i}]" for i in range(8)] +
    ["factory_birth_en", "btn_confirm_n", "btn_cancel_n"] +
    [f"shield_rx[{i}]" for i in range(4)] +
    ["tamper_in"]
)
pi_nets = [get_net(p) for p in pi_names]

# Key outputs to observe:
po_names = [
    "tamper_o", "busy_o", "wysiwys_ok_o", "sign_done_o", "elem_valid_o",
    "shield_tx[0]", "shield_tx[1]", "shield_tx[2]", "shield_tx[3]"
]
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
    if ("u_head" in cname or "u_nand" in cname or "u_ro" in cname or "u_inv" in cname) and ("u_trng" in cname):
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

# Optional DEF coords
die_w = 1800.0; die_h = 1800.0
fx = [-1.0] * len(ffs); fy = [-1.0] * len(ffs); matched_xy = 0
if DEF_PATH != "NONE" and os.path.exists(DEF_PATH):
    dbu = 1000.0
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
    for idx, (inst, _) in enumerate(ff_meta):
        if inst in inst_xy:
            fx[idx], fy[idx] = inst_xy[inst]; matched_xy += 1

q_to_ff = {q: idx for idx, (_, q) in enumerate(ff_meta)}
def find_bus(prefix, width):
    return [q_to_ff.get(f"{prefix}[{i}]", 0xFFFFFFFF) for i in range(width)]
def get_ff(name):
    return q_to_ff.get(name, 0xFFFFFFFF)

trng_ffs = [idx for idx, (_, q) in enumerate(ff_meta) if "u_trng." in q]
ca_target_ffs = [idx for idx, (inst, q) in enumerate(ff_meta) if "u_signer.u_ca." in q or "u_signer.u_ca." in inst]
ctrl_target_ffs = [
    idx for idx, (_, q) in enumerate(ff_meta)
    if (q.startswith("u_se06.u_signer.st") or q.startswith("u_se06.u_signer.phase") or
        q.startswith("u_se06.u_signer.ca_wait") or q.startswith("u_se06.u_signer.perm_cyc") or
        q.startswith("u_se06.u_hud.st") or q.startswith("u_se06.u_hud.wysiwys_ok") or
        q.startswith("u_se06.tx_lock") or q.startswith("u_se06.disp_done") or
        q.startswith("u_se06.ext_chain_ok") or q.startswith("u_se06.reram_burned_ok"))
]

# Stimulus FF maps for active Multi-Vendor eff_sk = sk ^ ext_sk signing!
sig_st       = find_bus("u_se06.u_signer.st", 6)
sig_st_inv   = find_bus("u_se06.u_signer.st_inv", 6)
sig_ph       = find_bus("u_se06.u_signer.phase", 4)
sig_ph_inv   = find_bus("u_se06.u_signer.phase_inv", 4)
hud_st       = find_bus("u_se06.u_hud.st", 6)
hud_st_inv   = find_bus("u_se06.u_hud.st_inv", 6)
tokens = [
    get_ff("u_se06.tx_lock_m"),          get_ff("u_se06.tx_lock_s_n"),
    get_ff("u_se06.disp_done_m"),        get_ff("u_se06.disp_done_s_n"),
    get_ff("u_se06.u_hud.wysiwys_ok_m"), get_ff("u_se06.u_hud.wysiwys_ok_s_n"),
    get_ff("u_se06.reram_burned_ok"),    get_ff("u_se06.reram_burned_ok_inv"),
    get_ff("ext_chain_en_r"),
    get_ff("u_se06.ext_chain_ok_m"),     get_ff("u_se06.ext_chain_ok_s_n"),
]
sk_s0  = find_bus("sk_s0", 256); sk_s1 = find_bus("sk_s1", 256)
sk_s2  = find_bus("sk_s2", 256); sk_s3 = find_bus("sk_s3", 256)
esk_s0 = find_bus("u_se06.ext_sk_s0", 256); esk_s1 = find_bus("u_se06.ext_sk_s1", 256)
esk_s2 = find_bus("u_se06.ext_sk_s2", 256); esk_s3 = find_bus("u_se06.ext_sk_s3", 256)

# Trace shield_tx[0..3] backwards through output buffers to exact FF Q-nets for 0-cycle PCB loopback
gate_drv = {g[2]: (g[0], g[3][0]) for g in raw_gates}
ff_qset  = {q for (_, q, _, _) in ffs}
for bit in range(4):
    cur_n = po_nets[5 + bit]
    for _ in range(12):
        if cur_n in ff_qset: break
        if cur_n in gate_drv and gate_drv[cur_n][0] == 2: cur_n = gate_drv[cur_n][1]
        else: break
    po_nets[5 + bit] = cur_n

# Collect observable 4-share u_ca state Q-nets
obs_s0 = []; obs_s1 = []; obs_s2 = []; obs_s3 = []
for i in range(640):
    f0 = q_to_ff.get(f"u_se06.u_signer.u_ca.sr_s0[{i}]", 0xFFFFFFFF)
    f1 = q_to_ff.get(f"u_se06.u_signer.u_ca.sr_s1[{i}]", 0xFFFFFFFF)
    f2 = q_to_ff.get(f"u_se06.u_signer.u_ca.sr_s2[{i}]", 0xFFFFFFFF)
    f3 = q_to_ff.get(f"u_se06.u_signer.u_ca.sr_s3[{i}]", 0xFFFFFFFF)
    if 0xFFFFFFFF not in (f0, f1, f2, f3):
        obs_s0.append(ffs[f0][1]); obs_s1.append(ffs[f1][1])
        obs_s2.append(ffs[f2][1]); obs_s3.append(ffs[f3][1])
if len(obs_s0) == 0:
    for p in range(5):
        for b in range(128):
            f0 = q_to_ff.get(f"u_se06.u_signer.u_ca.x{p}_s0[{b}]", 0xFFFFFFFF)
            f1 = q_to_ff.get(f"u_se06.u_signer.u_ca.x{p}_s1[{b}]", 0xFFFFFFFF)
            f2 = q_to_ff.get(f"u_se06.u_signer.u_ca.x{p}_s2[{b}]", 0xFFFFFFFF)
            f3 = q_to_ff.get(f"u_se06.u_signer.u_ca.x{p}_s3[{b}]", 0xFFFFFFFF)
            if 0xFFFFFFFF not in (f0, f1, f2, f3):
                obs_s0.append(ffs[f0][1]); obs_s1.append(ffs[f1][1])
                obs_s2.append(ffs[f2][1]); obs_s3.append(ffs[f3][1])

with open(os.path.join(OUT_DIR, "se06_netlist.bin"), "wb") as fb:
    fb.write(struct.pack("<4I2f", n_nets, len(sorted_gates), len(ffs), len(pi_nets), die_w, die_h))
    fb.write(struct.pack(f"<{len(pi_nets)}I", *pi_nets))
    fb.write(struct.pack(f"<{len(po_nets)}I", *po_nets))
    for (op, nin, out_n, ins) in sorted_gates:
        fb.write(struct.pack("<BBH6I", op, nin, 0, out_n, ins[0], ins[1], ins[2], ins[3], ins[4]))
    for (d, q, rn, rv) in ffs:
        fb.write(struct.pack("<3IB3x", d, q, rn, rv))

with open(os.path.join(OUT_DIR, "se06_meta.bin"), "wb") as fm:
    fm.write(struct.pack("<4I", len(trng_ffs), len(ca_target_ffs), len(ctrl_target_ffs), len(obs_s0)))
    fm.write(struct.pack("<6I6I4I4I6I6I11I",
        *(sig_st + sig_st_inv + sig_ph + sig_ph_inv + hud_st + hud_st_inv + tokens)))
    fm.write(struct.pack("<256I256I256I256I", *(sk_s0 + sk_s1 + sk_s2 + sk_s3)))
    fm.write(struct.pack("<256I256I256I256I", *(esk_s0 + esk_s1 + esk_s2 + esk_s3)))
    fm.write(struct.pack(f"<{len(trng_ffs)}I", *trng_ffs))
    fm.write(struct.pack(f"<{len(ca_target_ffs)}I", *ca_target_ffs))
    fm.write(struct.pack(f"<{len(ctrl_target_ffs)}I", *ctrl_target_ffs))
    fm.write(struct.pack(f"<{len(obs_s0)}I", *obs_s0))
    fm.write(struct.pack(f"<{len(obs_s1)}I", *obs_s1))
    fm.write(struct.pack(f"<{len(obs_s2)}I", *obs_s2))
    fm.write(struct.pack(f"<{len(obs_s3)}I", *obs_s3))

with open(os.path.join(OUT_DIR, "se06_ffxy.bin"), "wb") as fxy:
    fxy.write(struct.pack("<I", len(ffs)))
    fxy.write(struct.pack(f"<{len(ffs)}f", *fx))
    fxy.write(struct.pack(f"<{len(ffs)}f", *fy))

with open(os.path.join(OUT_DIR, "se06_ff_names.txt"), "w") as fn:
    for inst, q in ff_meta: fn.write(f"{inst} {q}\n")
inv_net = {v: k for k, v in net_map.items()}
with open(os.path.join(OUT_DIR, "se06_gate_names.txt"), "w") as fg:
    for (op, nin, out_n, ins) in sorted_gates:
        fg.write(f"op={op} out={inv_net.get(out_n, str(out_n))}\n")

sk_m = sum(1 for x in (sk_s0+sk_s1+sk_s2+sk_s3) if x != 0xFFFFFFFF)
esk_m = sum(1 for x in (esk_s0+esk_s1+esk_s2+esk_s3) if x != 0xFFFFFFFF)
tok_m = sum(1 for x in tokens if x != 0xFFFFFFFF)
print(f"[SE06 EXPORT OK] Die={die_w:.0f}x{die_h:.0f} um | Nets={n_nets} | Gates={len(sorted_gates)}/{len(raw_gates)} | FFs={len(ffs)} ({matched_xy} DEF xy)")
print(f"[SE06 EXPORT OK] trng={len(trng_ffs)} | ca_ffs={len(ca_target_ffs)} | ctrl_ffs={len(ctrl_target_ffs)} | obs={len(obs_s0)} | sk={sk_m}/1024 | ext_sk={esk_m}/1024 | tok={tok_m}/11")
assert sk_m == 1024 and esk_m == 1024 and tok_m == 11, f"Missing stim FFs: sk={sk_m} esk={esk_m} tok={tok_m}"
