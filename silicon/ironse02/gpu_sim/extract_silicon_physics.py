#!/usr/bin/env python3
"""
Extract real placed-and-routed silicon physics from final/def, final/nl, and final/sdf
for IronGPU-MC (100,000-die Monte Carlo PUF uniqueness, thermal stability & Fmax yield).
"""
import json
import math
import os
import re
import sys

def main(final_dir, out_json):
    nl_path  = os.path.join(final_dir, "nl", "chip_top.nl.v")
    def_path = os.path.join(final_dir, "def", "chip_top.def")
    sdf_path = os.path.join(final_dir, "sdf", "nom_tt_025C_3v30", "chip_top__nom_tt_025C_3v30.sdf")

    # 1. Exact physical separation of all 30 dual-rail lockstep FF pairs
    nl = open(nl_path).read()
    dff_re = re.compile(r"gf180mcu_fd_sc_mcu7t5v0__dff\w+\s+(\S+)\s*\([^;]*?\.Q\(\s*(\\?[^)\s]+)\s*\)", re.S)
    net_to_inst = {}
    for inst, qnet in dff_re.findall(nl):
        qn = qnet.lstrip("\\").strip()
        if "u_vault." in qn:
            net_to_inst[qn] = inst.lstrip("\\").strip()

    coords = {}
    dbu = 2000.0
    comp_re = re.compile(r"^\s*-\s+(\S+)\s+\S+.*\+\s*(?:PLACED|FIXED)\s*\(\s*(\d+)\s+(\d+)\s*\)")
    for line in open(def_path):
        if line.startswith("UNITS DISTANCE MICRONS"):
            mu = re.search(r"UNITS DISTANCE MICRONS\s+(\d+)", line)
            if mu: dbu = float(mu.group(1))
            continue
        m = comp_re.match(line)
        if m:
            nm = m.group(1).replace("\\[", "[").replace("\\]", "]")
            coords[nm] = (int(m.group(2)) / dbu, int(m.group(3)) / dbu)

    pairs = (
        [(f"state_m[{i}]", f"state_s[{i}]") for i in range(6)] +
        [(f"att_m[{i}]", f"att_s[{i}]") for i in range(4)] +
        [(f"cur_inner_op[{i}]", f"cur_op_s[{i}]") for i in range(8)] +
        [(f"slot_idx[{i}]", f"slot_idx_s[{i}]") for i in range(4)] +
        [(f"target_slots[{i}]", f"target_slots_s[{i}]") for i in range(4)] +
        [("prov_m", "prov_s"), ("unlk_m", "unlk_s"), ("sess_m", "sess_s"), ("prov_restore_mode", "prov_restore_s")]
    )
    print("=== PHYSICAL DUAL-RAIL LOCKSTEP SEPARATION ON FINAL GF180MCU DIE ===")
    dists = []
    for a, b in pairs:
        ia = net_to_inst.get(f"i_chip_core.u_vault.{a}")
        ib = net_to_inst.get(f"i_chip_core.u_vault.{b}")
        if ia in coords and ib in coords:
            xa, ya = coords[ia]
            xb, yb = coords[ib]
            d = math.hypot(xb - xa, yb - ya)
            dists.append((d, a, b, xa, ya, xb, yb))
    dists.sort()
    for d, a, b, xa, ya, xb, yb in dists[:10]:
        print(f"  {a:18s} <-> {b:16s} : {d:6.1f} um  ({xa:.0f},{ya:.0f}) <-> ({xb:.0f},{yb:.0f})")
    unlk_pair = [x for x in dists if x[1] == "unlk_m"]
    if unlk_pair:
        d, a, b, xa, ya, xb, yb = unlk_pair[0]
        print(f"  [CRITICAL] unlk_m <-> unlk_s : {d:.1f} um  ({xa:.0f},{ya:.0f}) <-> ({xb:.0f},{yb:.0f})")
    print(f"  All {len(dists)}/30 pairs: min={dists[0][0]:.1f} um, median={dists[len(dists)//2][0]:.1f} um, max={dists[-1][0]:.1f} um")

    # 2. Extract REAL SDF delays of all 32 physical PUF ring oscillators (16 pairs x 25 stages)
    print("\n=== REAL EXTRACTED SDF DELAYS OF ALL 32 PUF RING OSCILLATORS (3.3V / 25C) ===")
    sdf = open(sdf_path).read()
    cell_re = re.compile(r"\(CELL\s*\(CELLTYPE\s+\"([^\"]+)\"\)\s*\(INSTANCE\s+([^)]+)\)(.*?)\n\s*\)\s*\n", re.S)
    puf_cell_ns = {}
    for m in cell_re.finditer(sdf):
        inst = m.group(2).strip().replace("\\", "")
        if "gen_puf_pair" not in inst:
            continue
        mp = re.search(r"gen_puf_pair\[(\d+)\]\.u_([ab])\.", inst)
        if not mp:
            continue
        key = (int(mp.group(1)), mp.group(2))
        nums = [float(x) for x in re.findall(r"\(([0-9.]+):[0-9.]+:[0-9.]+\)", m.group(3))]
        if nums:
            avg_d = sum(nums[:2]) / min(2, len(nums))
            puf_cell_ns.setdefault(key, []).append(avg_d)

    puf_wire_ns = {}
    for m in re.finditer(r"\(INTERCONNECT\s+(\S+)\s+(\S+)\s+\(([0-9.]+):[0-9.]+:[0-9.]+\)\s+\(([0-9.]+):[0-9.]+:[0-9.]+\)\)", sdf):
        dst = m.group(2).replace("\\", "")
        if "gen_puf_pair" not in dst:
            continue
        mp = re.search(r"gen_puf_pair\[(\d+)\]\.u_([ab])\.", dst)
        if not mp:
            continue
        key = (int(mp.group(1)), mp.group(2))
        puf_wire_ns[key] = puf_wire_ns.get(key, 0.0) + 0.5 * (float(m.group(3)) + float(m.group(4)))

    puf_export = []
    for p in range(16):
        sa = puf_cell_ns.get((p, "a"), [])
        sb = puf_cell_ns.get((p, "b"), [])
        wa = puf_wire_ns.get((p, "a"), 0.0)
        wb = puf_wire_ns.get((p, "b"), 0.0)
        ta, tb = sum(sa) + wa, sum(sb) + wb
        fa = 500.0 / ta if ta > 0 else 0.0
        fb = 500.0 / tb if tb > 0 else 0.0
        print(f"  Pair {p:2d}: u_a={ta:6.3f}ns ({len(sa)} stg, wire={wa:.3f}ns, {fa:5.1f}MHz) | "
              f"u_b={tb:6.3f}ns ({len(sb)} stg, wire={wb:.3f}ns, {fb:5.1f}MHz) | dT={ta-tb:+.3f}ns ({100*(ta-tb)/max(ta,1e-9):+.2f}%)")
        puf_export.append({"pair": p, "stages_a": sa, "stages_b": sb, "wire_a": wa, "wire_b": wb})

    with open(out_json, "w") as f:
        json.dump({
            "dual_rail_dists_um": [{"a": a, "b": b, "dist_um": d, "xa": xa, "ya": ya, "xb": xb, "yb": yb}
                                   for d, a, b, xa, ya, xb, yb in dists],
            "puf_sdf": puf_export,
        }, f, indent=2)
    print(f"\nWrote {out_json}!")

if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
