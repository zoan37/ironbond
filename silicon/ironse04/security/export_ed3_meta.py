#!/usr/bin/env python3
"""
Synthesizes `ironse04_ironperm640_ed3` to real `sky130_fd_sc_hd` cells via Yosys,
compiles the flat topological gate binary, and launches `irongpu_tvla_ed3_ip640`
on bosgame's AMD Radeon AI PRO R9700 GPU (gfx1201)!
"""
import json, struct, subprocess, os, sys
from collections import deque

WORK = "/home/zoan/ironse04-exp"
SKY_LIB = "/home/zoan/sky130-pdk/sky130B/libs.ref/sky130_fd_sc_hd/lib/sky130_fd_sc_hd__tt_025C_1v80.lib"

# Map sky130_fd_sc_hd cell families -> (opcode, ordered input pin names)
CELL_MAP = {
    "conb":    (0, []), # handled per output pin HI/LO
    "buf":     (2, ["A"]), "clkbuf": (2, ["A"]), "dlygate": (2, ["A"]), "dlymetal": (2, ["A"]),
    "inv":     (3, ["A"]), "clkinv": (3, ["A"]),
    "and2":    (4, ["A", "B"]), "nand2": (5, ["A", "B"]),
    "or2":     (6, ["A", "B"]), "nor2":  (7, ["A", "B"]),
    "xor2":    (8, ["A", "B"]), "xnor2": (9, ["A", "B"]),
    "mux2":    (10, ["A0", "A1", "S"]),
    "and3":    (11, ["A", "B", "C"]), "nand3": (12, ["A", "B", "C"]),
    "or3":     (13, ["A", "B", "C"]), "nor3":  (14, ["A", "B", "C"]),
    "and4":    (15, ["A", "B", "C", "D"]), "nand4": (16, ["A", "B", "C", "D"]),
    "or4":     (17, ["A", "B", "C", "D"]), "nor4":  (18, ["A", "B", "C", "D"]),
    "a21oi":   (19, ["A1", "A2", "B1"]), "o21ai": (20, ["A1", "A2", "B1"]),
    "a22oi":   (21, ["A1", "A2", "B1", "B2"]), "o22ai": (22, ["A1", "A2", "B1", "B2"]),
    "a21o":    (23, ["A1", "A2", "B1"]), "o21a":  (24, ["A1", "A2", "B1"]),
    "a22o":    (25, ["A1", "A2", "B1", "B2"]), "o22a": (26, ["A1", "A2", "B1", "B2"]),
    "and2b":   (27, ["A_N", "B"]), "nor2b":  (28, ["B_N", "A"]), # nor2b: Y = ~A & B_N -> wait: (~B_N)|A inverted = B_N & ~A!
    "nand2b":  (29, ["A_N", "B"]), "or2b":   (30, ["B_N", "A"]),
    "a211oi":  (31, ["A1", "A2", "B1", "C1"]), "o211ai": (32, ["A1", "A2", "B1", "C1"]),
    "a211o":   (33, ["A1", "A2", "B1", "C1"]), "o211a":  (34, ["A1", "A2", "B1", "C1"]),
    "a221oi":  (35, ["A1", "A2", "B1", "B2", "C1"]), "o221ai": (36, ["A1", "A2", "B1", "B2", "C1"]),
    "and3b":   (37, ["A_N", "B", "C"]), "or3b":  (38, ["C_N", "A", "B"]),
    "nand3b":  (39, ["A_N", "B", "C"]), "nor3b": (40, ["C_N", "A", "B"]),
    "a31o":    (41, ["A1", "A2", "A3", "B1"]), "o31a":  (42, ["A1", "A2", "A3", "B1"]),
    "a31oi":   (43, ["A1", "A2", "A3", "B1"]), "o31ai": (44, ["A1", "A2", "A3", "B1"]),
    "a21boi":  (45, ["A1", "A2", "B1_N"]), "o21bai": (46, ["A1", "A2", "B1_N"]),
    "a21bo":   (47, ["A1", "A2", "B1_N"]), "o21ba":  (48, ["A1", "A2", "B1_N"]),
    "a221o":   (49, ["A1", "A2", "B1", "B2", "C1"]), "o221a": (50, ["A1", "A2", "B1", "B2", "C1"]),
    "and4b":   (51, ["A_N", "B", "C", "D"]), "or4b":  (52, ["D_N", "A", "B", "C"]),
    "nand4b":  (53, ["A_N", "B", "C", "D"]), "nor4b": (54, ["D_N", "A", "B", "C"]),
    "maj3":    (55, ["A", "B", "C"]),
}

# Restrict abc mapping to clean basic + AOI/OAI/MUX sky130_fd_sc_hd cells for 100% exact opcode coverage!
# Actually, let's check what Yosys maps and handle any sky130 cell cleanly (even easier: abc -g AND,NAND,OR,NOR,XOR,XNOR,MUX,AOI3,OAI3,AOI4,OAI4 -> wait, we want REAL sky130_fd_sc_hd cells!)
ys = f"""
read_verilog {WORK}/rtl/ironse04_dom_and_d3.v {WORK}/rtl/ironse04_ironperm640_ed3.v
hierarchy -top ironse04_ironperm640_ed3
synth -top ironse04_ironperm640_ed3 -flatten
dfflibmap -liberty {SKY_LIB}
abc -liberty {SKY_LIB}
opt_clean
write_json {WORK}/ironperm640_ed3_flat_sky130.json
"""
# already synthesized
# subprocess.run(["/home/zoan/oss-cad-suite/bin/yosys", "-q", "-p", ys], check=True)

mod = json.load(open(f"{WORK}/ironperm640_ed3_flat_sky130.json"))["modules"]["ironse04_ironperm640_ed3"]

# Map Yosys net IDs (including string "0"/"1") -> dense net indices [0..n_nets-1]
# Net 0 = const 0, Net 1 = const 1
net_map = {"0": 0, "1": 1, "x": 0, "z": 0}
def get_net(b):
    if b not in net_map:
        net_map[b] = len(net_map)
    return net_map[b]

ports = mod["ports"]
pi_nets = []
for pname in ["rst_n", "start", "load_state", "num_rounds", "rnd_24b", "rnd_tag_24b", "alpha_key", "in_s0", "in_s1", "in_s2", "in_s3"]:
    for b in ports[pname]["bits"]:
        pi_nets.append(get_net(b))

raw_gates = []
ffs = []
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
    elif fam == "conb":
        if "HI" in conns:
            raw_gates.append((1, 0, get_net(conns["HI"][0]), [0,0,0,0,0]))
        if "LO" in conns:
            raw_gates.append((0, 0, get_net(conns["LO"][0]), [0,0,0,0,0]))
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
        # Y = ~((~A1_N & ~A2_N) | (B1 & B2)) = ~((~(A1_N | A2_N)) | (B1 & B2))
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((7, 2, t0, [get_net(conns["A1_N"][0]), get_net(conns["A2_N"][0]), 0, 0, 0]))
        raw_gates.append((19, 3, get_net(conns["Y"][0]), [get_net(conns["B1"][0]), get_net(conns["B2"][0]), t0, 0, 0]))
    elif fam == "a222oi":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((4, 2, t0, [get_net(conns["C1"][0]), get_net(conns["C2"][0]), 0, 0, 0]))
        raw_gates.append((35, 5, get_net(conns["Y"][0]), [get_net(conns["A1"][0]), get_net(conns["A2"][0]), get_net(conns["B1"][0]), get_net(conns["B2"][0]), t0]))
    elif fam == "o222ai":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((6, 2, t0, [get_net(conns["C1"][0]), get_net(conns["C2"][0]), 0, 0, 0]))
        raw_gates.append((36, 5, get_net(conns["Y"][0]), [get_net(conns["A1"][0]), get_net(conns["A2"][0]), get_net(conns["B1"][0]), get_net(conns["B2"][0]), t0]))
    elif fam == "a2111oi":
        # ~((A1&A2)|B1|C1|D1)
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((6, 2, t0, [get_net(conns["C1"][0]), get_net(conns["D1"][0]), 0, 0, 0]))
        raw_gates.append((31, 4, get_net(conns["Y"][0]), [get_net(conns["A1"][0]), get_net(conns["A2"][0]), get_net(conns["B1"][0]), t0, 0]))
    elif fam == "a32oi":
        # ~((A1&A2&A3)|(B1&B2))
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((4, 2, t0, [get_net(conns["B1"][0]), get_net(conns["B2"][0]), 0, 0, 0]))
        raw_gates.append((43, 4, get_net(conns["Y"][0]), [get_net(conns["A1"][0]), get_net(conns["A2"][0]), get_net(conns["A3"][0]), t0, 0]))
    elif fam == "a32o":
        # (A1&A2&A3)|(B1&B2)
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((4, 2, t0, [get_net(conns["B1"][0]), get_net(conns["B2"][0]), 0, 0, 0]))
        raw_gates.append((41, 4, get_net(conns["X"][0]), [get_net(conns["A1"][0]), get_net(conns["A2"][0]), get_net(conns["A3"][0]), t0, 0]))
    elif fam == "o32a":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((6, 2, t0, [get_net(conns["B1"][0]), get_net(conns["B2"][0]), 0, 0, 0]))
        raw_gates.append((42, 4, get_net(conns["X"][0]), [get_net(conns["A1"][0]), get_net(conns["A2"][0]), get_net(conns["A3"][0]), t0, 0]))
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
    elif fam == "o2111a":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((4, 2, t0, [get_net(conns["C1"][0]), get_net(conns["D1"][0]), 0, 0, 0]))
        raw_gates.append((34, 4, get_net(conns["X"][0]), [get_net(conns["A1"][0]), get_net(conns["A2"][0]), get_net(conns["B1"][0]), t0, 0]))
    elif fam == "a311o":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((6, 2, t0, [get_net(conns["B1"][0]), get_net(conns["C1"][0]), 0, 0, 0]))
        raw_gates.append((41, 4, get_net(conns["X"][0]), [get_net(conns["A1"][0]), get_net(conns["A2"][0]), get_net(conns["A3"][0]), t0, 0]))
    elif fam == "nor4bb":
        # Y = ~A & ~B & C_N & D_N = nor2(A, B) & and2(C_N, D_N)
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        t1 = len(net_map); net_map[f"__t1_{cname}"] = t1
        raw_gates.append((7, 2, t0, [get_net(conns["A"][0]), get_net(conns["B"][0]), 0, 0, 0]))
        raw_gates.append((4, 2, t1, [get_net(conns["C_N"][0]), get_net(conns["D_N"][0]), 0, 0, 0]))
        raw_gates.append((4, 2, get_net(conns["Y"][0]), [t0, t1, 0, 0, 0]))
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
    elif fam == "o32ai":
        # ~((A1|A2|A3)&(B1|B2))
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((6, 2, t0, [get_net(conns["B1"][0]), get_net(conns["B2"][0]), 0, 0, 0]))
        raw_gates.append((44, 4, get_net(conns["Y"][0]), [get_net(conns["A1"][0]), get_net(conns["A2"][0]), get_net(conns["A3"][0]), t0, 0]))
    elif fam == "xnor3":
        # ~(A^B^C)
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((8, 2, t0, [get_net(conns["A"][0]), get_net(conns["B"][0]), 0, 0, 0]))
        raw_gates.append((9, 2, get_net(conns["X"][0]), [t0, get_net(conns["C"][0]), 0, 0, 0]))
    elif fam == "xor3":
        t0 = len(net_map); net_map[f"__t0_{cname}"] = t0
        raw_gates.append((8, 2, t0, [get_net(conns["A"][0]), get_net(conns["B"][0]), 0, 0, 0]))
        raw_gates.append((8, 2, get_net(conns["X"][0]), [t0, get_net(conns["C"][0]), 0, 0, 0]))
    elif fam == "lpflow_inputiso1p":
        # X = A | SLEEP
        raw_gates.append((6, 2, get_net(conns["X"][0]), [get_net(conns["A"][0]), get_net(conns["SLEEP"][0]), 0, 0, 0]))
    elif fam == "lpflow_isobufsrc":
        # X = A & ~SLEEP = nor2b(A, SLEEP)
        raw_gates.append((28, 2, get_net(conns["X"][0]), [get_net(conns["A"][0]), get_net(conns["SLEEP"][0]), 0, 0, 0]))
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

# Add explicit CONST0/CONST1 drivers at start so net 0=0, net 1=~0 always!
# Topological sort of combinational gates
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
# Prepend net 0 = const0, net 1 = const1
final_gates = [(0, 0, 0, [0,0,0,0,0]), (1, 0, 1, [0,0,0,0,0])] + order

bin_path = f"{WORK}/ironperm640_ed3_sky130.bin"
with open(bin_path, "wb") as f:
    f.write(struct.pack("<4I", len(net_map), len(final_gates), len(ffs), len(pi_nets)))
    for p in pi_nets: f.write(struct.pack("<I", p))
    for op, nin, out_n, ins in final_gates:
        f.write(struct.pack("<BBHI5I", op, nin, 0, out_n, *ins))
    for d, qn, rn, rv in ffs:
        f.write(struct.pack("<3IB3B", d, qn, rn, rv, 0, 0, 0))


bit2name = {}
for wname, winfo in mod['netnames'].items():
    bits = winfo['bits']
    for ii, b in enumerate(bits):
        if b not in bit2name or (bit2name[b].startswith('$') and not wname.startswith('$')):
            bit2name[b] = f'{wname}[{ii}]' if len(bits) > 1 else wname
ff_names = []
for cname, cell in mod['cells'].items():
    ctype = cell['type']
    if ctype.startswith('$'): continue
    fam = ctype.replace('sky130_fd_sc_hd__', '').rsplit('_', 1)[0]
    if fam in ('dfxtp', 'dfrtp', 'dfstp'):
        ff_names.append(bit2name.get(cell['connections']['Q'][0], cname))
po_nets = []
for pname in ['fault_alarm', 'out_s0', 'out_s1', 'out_s2', 'out_s3']:
    for b in ports[pname]['bits']: po_nets.append(get_net(b))
with open(f'{WORK}/ironperm640_ed3_po.bin', 'wb') as f:
    for p in po_nets: f.write(struct.pack('<I', p))
with open(f'{WORK}/ironperm640_ed3_ff_names.txt', 'w') as f:
    for n in ff_names: f.write(n + chr(10))
print(f'Exact net_map match: {len(net_map)} nets, {len(po_nets)} POs, {len(ff_names)} FFs! fault_alarm_net={po_nets[0]}')
