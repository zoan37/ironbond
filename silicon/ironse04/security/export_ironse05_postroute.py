#!/usr/bin/env python3
"""
Parses the EXACT taped-out post-route `sky130B` Verilog netlist and placed DEF
of `IronSE-05` (`run_ironse05_serial_v2/final/nl/ironse05_serial_chip.nl.v` &
`final/def/ironse05_serial_chip.def`) directly into GPU-ready binary tables:
  - ironse05_postroute.bin : topologically sorted gates + all 3,335 routed FFs
  - ironse05_po.bin        : [0]=tamper_alarm, [1]=done, [2]=busy, [3..22]=out_cell_s0..s3
  - ironse05_ffxy.bin      : exact placed (x, y) um coords for ALL 3,335 FFs
  - ironse05_trng_ffs.bin  : FF indices of the 256 u_trng PRNG state FFs
  - ironse05_ff_names.txt  : "<cell_inst> <q_net>" for exact GPU X-ray pinpointing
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
    "dlygate4sd3": (2, ["A"]), "dlymetal": (2, ["A"]),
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

SKIP_FAM = {"decap", "fill", "tapvpwrvgnd", "diode"}

def norm_net(s):
    s = s.strip()
    if s in ("1'b0", "0"): return "0"
    if s in ("1'b1", "1"): return "1"
    if s.startswith("\\"): s = s[1:].strip()
    return s

net_map = {"0": 0, "1": 1}
def get_net(name):
    n = norm_net(name)
    if n not in net_map:
        net_map[n] = len(net_map)
    return net_map[n]

# Exact ordered PI vector (27 bits, excluding clk):
# [0]=rst_n, [1]=shift_io, [2]=start, [3..6]=num_rounds[0..3],
# [7..11]=in_cell_s0[0..4], [12..16]=in_cell_s1[0..4],
# [17..21]=in_cell_s2[0..4], [22..26]=in_cell_s3[0..4]
pi_names = ["rst_n", "shift_io", "start"]
for i in range(4): pi_names.append(f"num_rounds[{i}]")
for sh in range(4):
    for i in range(5): pi_names.append(f"in_cell_s{sh}[{i}]")
pi_nets = [get_net(p) for p in pi_names]

# Exact ordered PO vector (23 bits):
# [0]=tamper_alarm, [1]=done, [2]=busy, [3..22]=out_cell_s0..s3[0..4]
po_names = ["tamper_alarm", "done", "busy"]
for sh in range(4):
    for i in range(5): po_names.append(f"out_cell_s{sh}[{i}]")
po_nets = [get_net(p) for p in po_names]

# Parse flat post-route gate-level Verilog
text = open(NL_PATH).read()
inst_re = re.compile(r"(sky130_fd_sc_hd__[a-z0-9_]+)\s+(\S+)\s*\((.*?)\);", re.S)
pin_re  = re.compile(r"\.([A-Za-z0-9_]+)\s*\(([^()]*)\)")

raw_gates = []
ffs = []
ff_meta = []  # (inst_name_norm, q_net_norm)
unknown = set()

for m in inst_re.finditer(text):
    ctype, cname_raw, body = m.group(1), m.group(2), m.group(3)
    short = ctype.replace("sky130_fd_sc_hd__", "")
    fam = short.rsplit("_", 1)[0]
    if fam in SKIP_FAM:
        continue
    cname = norm_net(cname_raw)
    conns = {pm.group(1): norm_net(pm.group(2)) for pm in pin_re.finditer(body)}
    # Skip clock tree buffers/inverters feeding CLK pins ONLY (we simulate ideal sync clock)
    if fam in ("dfxtp", "dfrtp", "dfstp"):
        d = get_net(conns["D"])
        q = get_net(conns["Q"])
        if fam == "dfrtp":
            rn, rv = get_net(conns["RESET_B"]), 0
        elif fam == "dfstp":
            rn, rv = get_net(conns["SET_B"]), 1
        else:
            rn, rv = 0xFFFFFFFF, 0
        ffs.append((d, q, rn, rv))
        ff_meta.append((cname, conns["Q"]))
    elif fam == "conb":
        if "HI" in conns: raw_gates.append((1, 0, get_net(conns["HI"]), [0, 0, 0, 0, 0]))
        if "LO" in conns: raw_gates.append((0, 0, get_net(conns["LO"]), [0, 0, 0, 0, 0]))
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
    elif fam == "a311oi":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((6, 2, t0, [get_net(conns["B1"]), get_net(conns["C1"]), 0, 0, 0]))
        raw_gates.append((43, 4, get_net(conns["Y"]), [get_net(conns["A1"]), get_net(conns["A2"]), get_net(conns["A3"]), t0, 0]))
    elif fam == "o311ai":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((4, 2, t0, [get_net(conns["B1"]), get_net(conns["C1"]), 0, 0, 0]))
        raw_gates.append((44, 4, get_net(conns["Y"]), [get_net(conns["A1"]), get_net(conns["A2"]), get_net(conns["A3"]), t0, 0]))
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
    elif fam in CELL_MAP:
        op, in_pins = CELL_MAP[fam]
        if "Y" in conns:
            out_pin = "Y"
        elif "X" in conns:
            out_pin = "X"
        else:
            continue
        out_net_name = conns[out_pin]
        # Skip pure clock-tree buffers whose output is clknet_*
        if out_net_name.startswith("clknet_") or (in_pins and conns[in_pins[0]] == "clk"):
            continue
        ins = [get_net(conns[p]) for p in in_pins]
        while len(ins) < 5: ins.append(0)
        raw_gates.append((op, len(in_pins), get_net(out_net_name), ins))
    else:
        unknown.add(fam)

if unknown:
    print("FATAL: unknown cell families:", sorted(unknown), file=sys.stderr)
    sys.exit(1)

# Topological sort of all combinational gates
n_nets = len(net_map)
ready = [False] * n_nets
ready[0] = True; ready[1] = True
for n in pi_nets: ready[n] = True
for (_, q, _, _) in ffs: ready[q] = True

# Also mark clk net ready in case anything touched it
if "clk" in net_map: ready[net_map["clk"]] = True

indeg = [0] * len(raw_gates)
fanout = [[] for _ in range(n_nets)]
q_topo = deque()
for gi, (op, nin, out_n, ins) in enumerate(raw_gates):
    cnt = 0
    for k in range(nin):
        if not ready[ins[k]]:
            cnt += 1
            fanout[ins[k]].append(gi)
    indeg[gi] = cnt
    if cnt == 0:
        q_topo.append(gi)

sorted_gates = []
while q_topo:
    gi = q_topo.popleft()
    sorted_gates.append(raw_gates[gi])
    out_n = raw_gates[gi][2]
    if not ready[out_n]:
        ready[out_n] = True
        for nxt in fanout[out_n]:
            indeg[nxt] -= 1
            if indeg[nxt] == 0:
                q_topo.append(nxt)

if len(sorted_gates) != len(raw_gates):
    print(f"WARNING: {len(raw_gates) - len(sorted_gates)} gates not in DAG (e.g. RO loops?)", file=sys.stderr)

# Parse exact placed FF coordinates from DEF!
dbu = 1000.0
ff_inst_set = {inst for inst, _ in ff_meta}
inst_xy = {}
in_comp = False
comp_re = re.compile(r"^\s*-\s+(\S+)\s+\S+.*?\+\s+(?:PLACED|FIXED)\s+\(\s*(-?\d+)\s+(-?\d+)\s*\)")
with open(DEF_PATH) as fd:
    for line in fd:
        if line.startswith("UNITS DISTANCE MICRONS"):
            dbu = float(line.split()[3])
        elif line.startswith("COMPONENTS"):
            in_comp = True
        elif line.startswith("END COMPONENTS"):
            break
        elif in_comp:
            cm = comp_re.match(line)
            if cm:
                nm = cm.group(1).replace("\\", "")
                if nm in ff_inst_set:
                    inst_xy[nm] = (float(cm.group(2)) / dbu, float(cm.group(3)) / dbu)

fx = []; fy = []
matched_xy = 0
trng_ffs = []
for idx, (inst, qname) in enumerate(ff_meta):
    if inst in inst_xy:
        x, y = inst_xy[inst]
        fx.append(x); fy.append(y)
        matched_xy += 1
    else:
        fx.append(-1.0); fy.append(-1.0)
    if qname.startswith("u_trng."):
        trng_ffs.append(idx)

# Write binary netlist
with open(os.path.join(OUT_DIR, "ironse05_postroute.bin"), "wb") as fb:
    fb.write(struct.pack("<4I", n_nets, len(sorted_gates), len(ffs), len(pi_nets)))
    fb.write(struct.pack(f"<{len(pi_nets)}I", *pi_nets))
    for (op, nin, out_n, ins) in sorted_gates:
        fb.write(struct.pack("<BBH6I", op, nin, 0, out_n, ins[0], ins[1], ins[2], ins[3], ins[4]))
    for (d, q, rn, rv) in ffs:
        fb.write(struct.pack("<3IB3x", d, q, rn, rv))

with open(os.path.join(OUT_DIR, "ironse05_po.bin"), "wb") as fpo:
    fpo.write(struct.pack(f"<{len(po_nets)}I", *po_nets))

with open(os.path.join(OUT_DIR, "ironse05_ffxy.bin"), "wb") as fxy:
    fxy.write(struct.pack("<I", len(ffs)))
    fxy.write(struct.pack(f"<{len(ffs)}f", *fx))
    fxy.write(struct.pack(f"<{len(ffs)}f", *fy))

with open(os.path.join(OUT_DIR, "ironse05_trng_ffs.bin"), "wb") as ft:
    ft.write(struct.pack("<I", len(trng_ffs)))
    if trng_ffs:
        ft.write(struct.pack(f"<{len(trng_ffs)}I", *trng_ffs))

with open(os.path.join(OUT_DIR, "ironse05_ff_names.txt"), "w") as fn:
    for inst, qname in ff_meta:
        fn.write(f"{inst} {qname}\n")

print(f"[EXPORT OK] nets={n_nets} gates={len(sorted_gates)} ffs={len(ffs)} pis={len(pi_nets)} pos={len(po_nets)}")
print(f"[EXPORT OK] DEF placed FFs matched: {matched_xy}/{len(ffs)} ({100.0*matched_xy/len(ffs):.2f}%) | u_trng FFs={len(trng_ffs)}")
