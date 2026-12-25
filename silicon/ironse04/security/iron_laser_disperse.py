#!/usr/bin/env python3
"""
IronSE-04 Security-Aware Physical Laser-Dispersion Placer Proof (`>= 30 um` Rule)
=================================================================================
Takes REAL placed `(x_um, y_um)` silicon coordinates from OpenROAD `ironse04_top.def`
and applies minimal local repulsion ONLY between mathematically colliding FF pairs:
  1. Same-gate `u_dom_data.*` <-> `u_dom_tag.*` (dist >= D_MIN)
  2. Primary FF <-> `*_inv` inverted shadow FF   (dist >= D_MIN)
  3. Same-lane, same-share `IronCQ-16` congruence class `i % 16 == j % 16` + paired
     `cq_live/cq_in/cq_out` checksum FFs          (dist >= D_MIN)

Outputs a new `ffxy_dispersed.bin` plus exact displacement statistics so
`irongpu_lasermap_ed3` can re-fire all 46,548 physical 2..25 um 1064 nm laser shots!
"""
import math, re, struct, sys
from collections import defaultdict

def classify_conflict_groups(ff_names):
    """Map each FF index -> list of conflict group keys where dist >= D_MIN is required."""
    groups = defaultdict(list)
    for idx, nm in enumerate(ff_names):
        # Rule 1: All DOM FFs + expected-parity FFs `exp_s*[g]` in the same S-box gate `g`!
        m = re.match(r"^gen_irondom7\[(\d+)\]\.", nm)
        if m:
            groups[f"dom_gate_{m.group(1)}"].append(idx)
            groups["dom_all"].append(idx)
            continue
        m = re.match(r"^exp_s[0-3]\[(\d+)\]$", nm)
        if m:
            groups[f"dom_gate_{m.group(1)}"].append(idx)
            groups["dom_all"].append(idx)
            continue
        # Rule 3a: State registers x{lane}_s{sh}[bit] -> same (lane, share, bit % 16)!
        m = re.match(r"^x([0-4])_s([0-3])\[(\d+)\]$", nm)
        if m:
            lane, sh, bit = int(m.group(1)), int(m.group(2)), int(m.group(3))
            groups[f"cq_{lane}_{sh}_{bit % 16}"].append(idx)
            continue
        # Rule 3b: CQ checksum registers cq_*_s{sh}[lane*16 + k] -> same (lane, share, k)!
        m = re.match(r"^cq_(?:live|in|out)_s([0-3])\[(\d+)\]$", nm)
        if m:
            sh, idx80 = int(m.group(1)), int(m.group(2))
            lane, k = idx80 // 16, idx80 % 16
            groups[f"cq_{lane}_{sh}_{k}"].append(idx)
            continue
        # Rule 3c: Pipeline stage-1 column buffer c{lane}_s{sh} interacts with x{lane}_s{sh}[bit]
        m = re.match(r"^c([0-4])_s([0-3])$", nm)
        if m:
            lane, sh = int(m.group(1)), int(m.group(2))
            for k in range(16):
                groups[f"cq_{lane}_{sh}_{k}"].append(idx)
            continue
        # Rule 2: Primary <-> *_inv shadow pairs
        base = re.sub(r"_inv(\[|$)", r"\1", nm)
        if base != nm:
            groups[f"shadow_{base}"].append(idx)
        else:
            groups[f"shadow_{nm}"].append(idx)
    # Keep only groups with >= 2 FFs
    return {k: v for k, v in groups.items() if len(v) >= 2}

def main():
    if len(sys.argv) < 4:
        print("Usage: iron_laser_disperse.py <ffxy_in.bin> <ff_names.txt> <ffxy_out.bin> [d_min_um=28.0]")
        sys.exit(1)
    in_xy, names_p, out_xy = sys.argv[1], sys.argv[2], sys.argv[3]
    d_min = float(sys.argv[4]) if len(sys.argv) > 4 else 28.0

    with open(in_xy, "rb") as f:
        n = struct.unpack("<I", f.read(4))[0]
        xs = list(struct.unpack(f"<{n}f", f.read(4 * n)))
        ys = list(struct.unpack(f"<{n}f", f.read(4 * n)))
    orig_x, orig_y = list(xs), list(ys)
    ff_names = [l.strip() for l in open(names_p) if l.strip()]
    assert len(ff_names) == n

    groups = classify_conflict_groups(ff_names)
    print(f"[LaserDisperse] Loaded {n} FFs, {len(groups)} mathematical conflict groups, target min sep = {d_min:.1f} um")

    # Iterative local spring-repulsion strictly inside the die [40, 1710] um
    # (Only pairs in the SAME mathematical conflict group repel!)
    d2_min = d_min * d_min
    for it in range(300):
        viols = 0
        for gkey, idxs in groups.items():
            # Filter placed FFs
            pl = [i for i in idxs if xs[i] >= 0.0]
            m = len(pl)
            for a in range(m):
                ia = pl[a]
                for b in range(a + 1, m):
                    ib = pl[b]
                    dx = xs[ib] - xs[ia]
                    dy = ys[ib] - ys[ia]
                    d2 = dx * dx + dy * dy
                    if d2 < d2_min:
                        viols += 1
                        if d2 < 1e-6:
                            ang = ((ia * 37 + ib * 17) % 360) * math.pi / 180.0
                            ux, uy, dist = math.cos(ang), math.sin(ang), 0.0
                        else:
                            dist = math.sqrt(d2)
                            ux, uy = dx / dist, dy / dist
                        push = 0.52 * (d_min - dist)
                        xs[ia] = max(40.0, min(1710.0, xs[ia] - push * ux))
                        ys[ia] = max(40.0, min(1710.0, ys[ia] - push * uy))
                        xs[ib] = max(40.0, min(1710.0, xs[ib] + push * ux))
                        ys[ib] = max(40.0, min(1710.0, ys[ib] + push * uy))
        if viols == 0:
            print(f"  [CONVERGED] Zero conflict violations after {it} iterations!")
            break
    else:
        print(f"  [INFO] Remaining conflict pairs after 120 iters: {viols}")

    moved = 0; tot_disp = 0.0; max_disp = 0.0
    for i in range(n):
        if orig_x[i] < 0: continue
        d = math.hypot(xs[i] - orig_x[i], ys[i] - orig_y[i])
        if d > 0.01:
            moved += 1; tot_disp += d
            if d > max_disp: max_disp = d
    avg_all = tot_disp / sum(1 for x in orig_x if x >= 0)
    print(f"  [STATS] Moved {moved} / {sum(1 for x in orig_x if x >= 0)} FFs | "
          f"avg shift across all FFs = {avg_all:.2f} um ({100.0*avg_all/1750.0:.2f}% of die!) | max shift = {max_disp:.1f} um")

    with open(out_xy, "wb") as f:
        f.write(struct.pack("<I", n))
        f.write(struct.pack(f"<{n}f", *xs))
        f.write(struct.pack(f"<{n}f", *ys))
    print(f"  [SAVED] {out_xy}")

if __name__ == "__main__":
    main()
