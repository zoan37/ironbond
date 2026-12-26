#!/usr/bin/env python3
"""
Synthesizes `ironse04_ironsign256_hw` (Full 5-Share d=4 + ED4 PQ Hardware Signer)
to real `sky130_fd_sc_hd` standard-cell gates via Yosys and compiles the flat
topological gate binary + PO map + FF name map for R9700 GPU exhaustive laser-fault
X-ray (`irongpu_fault_ironsign256_ed4.hip`).
"""
import json
import os
import struct
import subprocess
import sys
from collections import deque

RTL_DIR = sys.argv[1] if len(sys.argv) > 1 else "/tmp/is256_rtl"
OUT_DIR = sys.argv[2] if len(sys.argv) > 2 else "/tmp/is256_fault"
SKY_LIB = (
    sys.argv[3]
    if len(sys.argv) > 3
    else "/home/zoan/sky130-pdk/ciel/sky130/versions/354ca965b3ea7bc881dc849e27f00d1e1d7a2376/sky130B/libs.ref/sky130_fd_sc_hd/lib/sky130_fd_sc_hd__tt_025C_1v80.lib"
)
os.makedirs(OUT_DIR, exist_ok=True)

CELL_MAP = {
    "conb": (0, []),
    "buf": (2, ["A"]), "clkbuf": (2, ["A"]), "dlygate": (2, ["A"]), "dlymetal": (2, ["A"]),
    "inv": (3, ["A"]), "clkinv": (3, ["A"]),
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

json_path = os.path.join(OUT_DIR, "ironsign256_ed4_flat.json")
ys = f"""
read_verilog {RTL_DIR}/ironse04_dom_and_d4.v {RTL_DIR}/ironse04_ironperm640_ed4.v {RTL_DIR}/ironse04_ironsign256_hw.v
hierarchy -check -top ironse04_ironsign256_hw
synth -top ironse04_ironsign256_hw -flatten
dfflibmap -liberty {SKY_LIB}
abc -liberty {SKY_LIB}
opt_clean
write_json {json_path}
"""
subprocess.run(["yosys", "-q", "-p", ys], check=True)

mod = json.load(open(json_path))["modules"]["ironse04_ironsign256_hw"]

net_map = {"0": 0, "1": 1, "x": 0, "z": 0}
def get_net(b):
    if b not in net_map:
        net_map[b] = len(net_map)
    return net_map[b]

ports = mod["ports"]
# Exact ordered PI bit vector:
# [0]=rst_n, [1]=cmd_salt, [2]=cmd_sign, [3]=reram_burned_ok,
# [4..19]=leaf_idx_in (16), [20..51]=ctr_in (32),
# [52..89]=rnd_38b (38), [90..127]=rnd_tag_38b (38), [128..131]=alpha_key (4),
# [132..387]=msg_h_in (256), [388..643]=pub_seed_in (256),
# [644..899]=sk_s0 (256), [900..1155]=sk_s1 (256), [1156..1411]=sk_s2 (256),
# [1412..1667]=sk_s3 (256), [1668..1923]=sk_s4 (256)
PI_ORDER = [
    "rst_n", "cmd_salt", "cmd_sign", "reram_burned_ok",
    "leaf_idx_in", "ctr_in", "rnd_38b", "rnd_tag_38b", "alpha_key",
    "msg_h_in", "pub_seed_in", "sk_s0", "sk_s1", "sk_s2", "sk_s3", "sk_s4",
]
pi_nets = []
for pname in PI_ORDER:
    for b in ports[pname]["bits"]:
        pi_nets.append(get_net(b))

raw_gates = []
ffs = []
ff_q_bits = []
unknown = set()

for cname, cell in mod["cells"].items():
    ctype = cell["type"]
    if ctype.startswith("$"):
        continue
    short = ctype.replace("sky130_fd_sc_hd__", "")
    fam = short.rsplit("_", 1)[0]
    conns = cell["connections"]
    if fam in ("dfxtp", "dfrtp", "dfstp"):
        d = get_net(conns["D"][0])
        q = get_net(conns["Q"][0])
        if fam == "dfrtp":
            rn, rv = get_net(conns["RESET_B"][0]), 0
        elif fam == "dfstp":
            rn, rv = get_net(conns["SET_B"][0]), 1
        else:
            rn, rv = 0xFFFFFFFF, 0
        ffs.append((d, q, rn, rv))
        ff_q_bits.append((conns["Q"][0], cname))
    elif fam == "conb":
        if "HI" in conns:
            raw_gates.append((1, 0, get_net(conns["HI"][0]), [0, 0, 0, 0, 0]))
        if "LO" in conns:
            raw_gates.append((0, 0, get_net(conns["LO"][0]), [0, 0, 0, 0, 0]))
    elif fam == "mux2i":
        tmp = len(net_map); net_map[f"__tmp_{cname}"] = tmp
        raw_gates.append((10, 3, tmp, [get_net(conns["A0"][0]), get_net(conns["A1"][0]), get_net(conns["S"][0]), 0, 0]))
        raw_gates.append((3, 1, get_net(conns["Y"][0]), [tmp, 0, 0, 0, 0]))
    elif fam == "mux4":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        t1 = len(net_map); net_map[f"__t1_{cname}"] = t1
        s0, s1 = get_net(conns["S0"][0]), get_net(conns["S1"][0])
        raw_gates.append((10, 3, t0, [get_net(conns["A0"][0]), get_net(conns["A1"][0]), s0, 0, 0]))
        raw_gates.append((10, 3, t1, [get_net(conns["A2"][0]), get_net(conns["A3"][0]), s0, 0, 0]))
        raw_gates.append((10, 3, get_net(conns["X"][0]), [t0, t1, s1, 0, 0]))
    elif fam == "a2bb2oi":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((7, 2, t0, [get_net(conns["A1_N"][0]), get_net(conns["A2_N"][0]), 0, 0, 0]))
        raw_gates.append((19, 3, get_net(conns["Y"][0]), [get_net(conns["B1"][0]), get_net(conns["B2"][0]), t0, 0, 0]))
    elif fam == "a2bb2o":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((7, 2, t0, [get_net(conns["A1_N"][0]), get_net(conns["A2_N"][0]), 0, 0, 0]))
        raw_gates.append((23, 3, get_net(conns["X"][0]), [get_net(conns["B1"][0]), get_net(conns["B2"][0]), t0, 0, 0]))
    elif fam == "o2bb2ai":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((5, 2, t0, [get_net(conns["A1_N"][0]), get_net(conns["A2_N"][0]), 0, 0, 0]))
        raw_gates.append((20, 3, get_net(conns["Y"][0]), [get_net(conns["B1"][0]), get_net(conns["B2"][0]), t0, 0, 0]))
    elif fam == "o2bb2a":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((5, 2, t0, [get_net(conns["A1_N"][0]), get_net(conns["A2_N"][0]), 0, 0, 0]))
        raw_gates.append((24, 3, get_net(conns["X"][0]), [get_net(conns["B1"][0]), get_net(conns["B2"][0]), t0, 0, 0]))
    elif fam == "a222oi":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((4, 2, t0, [get_net(conns["C1"][0]), get_net(conns["C2"][0]), 0, 0, 0]))
        raw_gates.append((35, 5, get_net(conns["Y"][0]), [get_net(conns["A1"][0]), get_net(conns["A2"][0]), get_net(conns["B1"][0]), get_net(conns["B2"][0]), t0]))
    elif fam == "o222ai":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((6, 2, t0, [get_net(conns["C1"][0]), get_net(conns["C2"][0]), 0, 0, 0]))
        raw_gates.append((36, 5, get_net(conns["Y"][0]), [get_net(conns["A1"][0]), get_net(conns["A2"][0]), get_net(conns["B1"][0]), get_net(conns["B2"][0]), t0]))
    elif fam == "a2111oi":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((6, 2, t0, [get_net(conns["C1"][0]), get_net(conns["D1"][0]), 0, 0, 0]))
        raw_gates.append((31, 4, get_net(conns["Y"][0]), [get_net(conns["A1"][0]), get_net(conns["A2"][0]), get_net(conns["B1"][0]), t0, 0]))
    elif fam == "a2111o":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((6, 2, t0, [get_net(conns["C1"][0]), get_net(conns["D1"][0]), 0, 0, 0]))
        raw_gates.append((33, 4, get_net(conns["X"][0]), [get_net(conns["A1"][0]), get_net(conns["A2"][0]), get_net(conns["B1"][0]), t0, 0]))
    elif fam == "a32oi":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((4, 2, t0, [get_net(conns["B1"][0]), get_net(conns["B2"][0]), 0, 0, 0]))
        raw_gates.append((43, 4, get_net(conns["Y"][0]), [get_net(conns["A1"][0]), get_net(conns["A2"][0]), get_net(conns["A3"][0]), t0, 0]))
    elif fam == "a32o":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((4, 2, t0, [get_net(conns["B1"][0]), get_net(conns["B2"][0]), 0, 0, 0]))
        raw_gates.append((41, 4, get_net(conns["X"][0]), [get_net(conns["A1"][0]), get_net(conns["A2"][0]), get_net(conns["A3"][0]), t0, 0]))
    elif fam == "o32a":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((6, 2, t0, [get_net(conns["B1"][0]), get_net(conns["B2"][0]), 0, 0, 0]))
        raw_gates.append((42, 4, get_net(conns["X"][0]), [get_net(conns["A1"][0]), get_net(conns["A2"][0]), get_net(conns["A3"][0]), t0, 0]))
    elif fam == "o32ai":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((6, 2, t0, [get_net(conns["B1"][0]), get_net(conns["B2"][0]), 0, 0, 0]))
        raw_gates.append((44, 4, get_net(conns["Y"][0]), [get_net(conns["A1"][0]), get_net(conns["A2"][0]), get_net(conns["A3"][0]), t0, 0]))
    elif fam == "a41oi":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((15, 4, t0, [get_net(conns["A1"][0]), get_net(conns["A2"][0]), get_net(conns["A3"][0]), get_net(conns["A4"][0]), 0]))
        raw_gates.append((7, 2, get_net(conns["Y"][0]), [t0, get_net(conns["B1"][0]), 0, 0, 0]))
    elif fam == "o41ai":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((17, 4, t0, [get_net(conns["A1"][0]), get_net(conns["A2"][0]), get_net(conns["A3"][0]), get_net(conns["A4"][0]), 0]))
        raw_gates.append((5, 2, get_net(conns["Y"][0]), [t0, get_net(conns["B1"][0]), 0, 0, 0]))
    elif fam == "a41o":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((15, 4, t0, [get_net(conns["A1"][0]), get_net(conns["A2"][0]), get_net(conns["A3"][0]), get_net(conns["A4"][0]), 0]))
        raw_gates.append((6, 2, get_net(conns["X"][0]), [t0, get_net(conns["B1"][0]), 0, 0, 0]))
    elif fam == "o41a":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((17, 4, t0, [get_net(conns["A1"][0]), get_net(conns["A2"][0]), get_net(conns["A3"][0]), get_net(conns["A4"][0]), 0]))
        raw_gates.append((4, 2, get_net(conns["X"][0]), [t0, get_net(conns["B1"][0]), 0, 0, 0]))
    elif fam == "a311oi":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((6, 2, t0, [get_net(conns["B1"][0]), get_net(conns["C1"][0]), 0, 0, 0]))
        raw_gates.append((43, 4, get_net(conns["Y"][0]), [get_net(conns["A1"][0]), get_net(conns["A2"][0]), get_net(conns["A3"][0]), t0, 0]))
    elif fam == "a311o":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((6, 2, t0, [get_net(conns["B1"][0]), get_net(conns["C1"][0]), 0, 0, 0]))
        raw_gates.append((41, 4, get_net(conns["X"][0]), [get_net(conns["A1"][0]), get_net(conns["A2"][0]), get_net(conns["A3"][0]), t0, 0]))
    elif fam == "o2111a":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((4, 2, t0, [get_net(conns["C1"][0]), get_net(conns["D1"][0]), 0, 0, 0]))
        raw_gates.append((34, 4, get_net(conns["X"][0]), [get_net(conns["A1"][0]), get_net(conns["A2"][0]), get_net(conns["B1"][0]), t0, 0]))
    elif fam == "o2111ai":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((4, 2, t0, [get_net(conns["C1"][0]), get_net(conns["D1"][0]), 0, 0, 0]))
        raw_gates.append((32, 4, get_net(conns["Y"][0]), [get_net(conns["A1"][0]), get_net(conns["A2"][0]), get_net(conns["B1"][0]), t0, 0]))
    elif fam == "o311a":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((4, 2, t0, [get_net(conns["B1"][0]), get_net(conns["C1"][0]), 0, 0, 0]))
        raw_gates.append((42, 4, get_net(conns["X"][0]), [get_net(conns["A1"][0]), get_net(conns["A2"][0]), get_net(conns["A3"][0]), t0, 0]))
    elif fam == "o311ai":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((4, 2, t0, [get_net(conns["B1"][0]), get_net(conns["C1"][0]), 0, 0, 0]))
        raw_gates.append((44, 4, get_net(conns["Y"][0]), [get_net(conns["A1"][0]), get_net(conns["A2"][0]), get_net(conns["A3"][0]), t0, 0]))
    elif fam == "nor4bb":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        t1 = len(net_map); net_map[f"__t1_{cname}"] = t1
        raw_gates.append((7, 2, t0, [get_net(conns["A"][0]), get_net(conns["B"][0]), 0, 0, 0]))
        raw_gates.append((4, 2, t1, [get_net(conns["C_N"][0]), get_net(conns["D_N"][0]), 0, 0, 0]))
        raw_gates.append((4, 2, get_net(conns["Y"][0]), [t0, t1, 0, 0, 0]))
    elif fam == "nand4bb":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        t1 = len(net_map); net_map[f"__t1_{cname}"] = t1
        raw_gates.append((4, 2, t0, [get_net(conns["C"][0]), get_net(conns["D"][0]), 0, 0, 0]))
        raw_gates.append((7, 2, t1, [get_net(conns["A_N"][0]), get_net(conns["B_N"][0]), 0, 0, 0]))
        raw_gates.append((5, 2, get_net(conns["Y"][0]), [t0, t1, 0, 0, 0]))
    elif fam == "and4bb":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        t1 = len(net_map); net_map[f"__t1_{cname}"] = t1
        raw_gates.append((4, 2, t0, [get_net(conns["C"][0]), get_net(conns["D"][0]), 0, 0, 0]))
        raw_gates.append((7, 2, t1, [get_net(conns["A_N"][0]), get_net(conns["B_N"][0]), 0, 0, 0]))
        raw_gates.append((4, 2, get_net(conns["X"][0]), [t0, t1, 0, 0, 0]))
    elif fam == "or4bb":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        t1 = len(net_map); net_map[f"__t1_{cname}"] = t1
        raw_gates.append((6, 2, t0, [get_net(conns["A"][0]), get_net(conns["B"][0]), 0, 0, 0]))
        raw_gates.append((5, 2, t1, [get_net(conns["C_N"][0]), get_net(conns["D_N"][0]), 0, 0, 0]))
        raw_gates.append((6, 2, get_net(conns["X"][0]), [t0, t1, 0, 0, 0]))
    elif fam == "xnor3":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((8, 2, t0, [get_net(conns["A"][0]), get_net(conns["B"][0]), 0, 0, 0]))
        raw_gates.append((9, 2, get_net(conns["X"][0]), [t0, get_net(conns["C"][0]), 0, 0, 0]))
    elif fam == "xor3":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((8, 2, t0, [get_net(conns["A"][0]), get_net(conns["B"][0]), 0, 0, 0]))
        raw_gates.append((8, 2, get_net(conns["X"][0]), [t0, get_net(conns["C"][0]), 0, 0, 0]))
    elif fam == "lpflow_inputiso1p":
        raw_gates.append((6, 2, get_net(conns["X"][0]), [get_net(conns["A"][0]), get_net(conns["SLEEP"][0]), 0, 0, 0]))
    elif fam == "lpflow_isobufsrc":
        raw_gates.append((28, 2, get_net(conns["X"][0]), [get_net(conns["A"][0]), get_net(conns["SLEEP"][0]), 0, 0, 0]))
    elif fam == "fa":
        # Full adder: SUM = A^B^CIN, COUT = maj3(A, B, CIN)
        a, b, ci = get_net(conns["A"][0]), get_net(conns["B"][0]), get_net(conns["CIN"][0])
        if "SUM" in conns:
            t0 = len(net_map); net_map[f"__fas_{cname}"] = t0
            raw_gates.append((8, 2, t0, [a, b, 0, 0, 0]))
            raw_gates.append((8, 2, get_net(conns["SUM"][0]), [t0, ci, 0, 0, 0]))
        if "COUT" in conns:
            raw_gates.append((55, 3, get_net(conns["COUT"][0]), [a, b, ci, 0, 0]))
    elif fam == "ha":
        a, b = get_net(conns["A"][0]), get_net(conns["B"][0])
        if "SUM" in conns:
            raw_gates.append((8, 2, get_net(conns["SUM"][0]), [a, b, 0, 0, 0]))
        if "COUT" in conns:
            raw_gates.append((4, 2, get_net(conns["COUT"][0]), [a, b, 0, 0, 0]))
    elif fam in CELL_MAP:
        op, pins = CELL_MAP[fam]
        out_pin = "Y" if "Y" in conns else "X"
        out_n = get_net(conns[out_pin][0])
        ins = [get_net(conns[p][0]) for p in pins] + [0] * (5 - len(pins))
        raw_gates.append((op, len(pins), out_n, ins))
    else:
        unknown.add(fam)

if unknown:
    print("UNMAPPED sky130 cells:", sorted(unknown))
    sys.exit(1)

driver = {g[2]: idx for idx, g in enumerate(raw_gates)}
indeg = [0] * len(raw_gates)
adj = [[] for _ in range(len(raw_gates))]
for idx, (op, nin, out_n, ins) in enumerate(raw_gates):
    for k in range(nin):
        if ins[k] in driver:
            d = driver[ins[k]]
            adj[d].append(idx)
            indeg[idx] += 1

q = deque([i for i in range(len(raw_gates)) if indeg[i] == 0])
order = []
while q:
    u = q.popleft()
    order.append(raw_gates[u])
    for v in adj[u]:
        indeg[v] -= 1
        if indeg[v] == 0:
            q.append(v)

assert len(order) == len(raw_gates), f"Comb loop! {len(order)} != {len(raw_gates)}"
final_gates = [(0, 0, 0, [0, 0, 0, 0, 0]), (1, 0, 1, [0, 0, 0, 0, 0])] + order

bin_path = os.path.join(OUT_DIR, "is256_ed4_sky130.bin")
with open(bin_path, "wb") as f:
    f.write(struct.pack("<4I", len(net_map), len(final_gates), len(ffs), len(pi_nets)))
    for p in pi_nets:
        f.write(struct.pack("<I", p))
    for op, nin, out_n, ins in final_gates:
        f.write(struct.pack("<BBHI5I", op, nin, 0, out_n, *ins))
    for d, qn, rn, rv in ffs:
        f.write(struct.pack("<3IB3B", d, qn, rn, rv, 0, 0, 0))

bit2name = {}
for wname, winfo in mod["netnames"].items():
    bits = winfo["bits"]
    for ii, b in enumerate(bits):
        if b not in bit2name or (bit2name[b].startswith("$") and not wname.startswith("$")):
            bit2name[b] = f"{wname}[{ii}]" if len(bits) > 1 else wname
ff_names = [bit2name.get(qb, cn) for qb, cn in ff_q_bits]

# PO order: [0]=tamper_alarm, [1]=salt_done, [2]=err_bad_sum, [3]=err_not_armed, [4]=busy, [5..260]=salt_out(256)
po_nets = []
for pname in ["tamper_alarm", "salt_done", "err_bad_sum", "err_not_armed", "busy", "salt_out"]:
    for b in ports[pname]["bits"]:
        po_nets.append(get_net(b))

with open(os.path.join(OUT_DIR, "is256_ed4_po.bin"), "wb") as f:
    for p in po_nets:
        f.write(struct.pack("<I", p))
with open(os.path.join(OUT_DIR, "is256_ed4_ff_names.txt"), "w") as f:
    for n in ff_names:
        f.write(n + "\n")

print(f"Exported IronSign-256-HW-ED4 sky130B netlist: {len(net_map)} nets, {len(final_gates)} gates, {len(ffs)} FFs, {len(pi_nets)} PIs, {len(po_nets)} POs!")
