#!/usr/bin/env python3
"""
IronSE-03 Physical Dual-Rail Lockstep Spatial Separation Auditor
================================================================
Reads any placed/routed OpenROAD `.odb` and measures exact physical (x, y)
Euclidean separation (in um) between every complementary (m, s) dual-rail
security flip-flop pair in `ironse03_vault_lockstep`.

Verifies that physical layout satisfies the spatial-separation assumption
underpinning the 840-pair simultaneous 2-beam laser formal proof (`ironse03_fi2`):
no single NIR laser spot (20-50 um) or EMFI probe tip can upset both rails of
the same dual-rail security register simultaneously.

Usage:
    openroad -python -exit tapeout_gf180/verify_lockstep_separation.py \
        <chip_top.odb> [--min-um 500.0]
"""

import argparse
import math
import re
import sys
import odb


LOCKSTEP_PAIRS = [
    ("fsm_m", "fsm_s"),
    ("prov_m", "prov_s"),
    ("unlk_m", "unlk_s"),
    ("lock_m", "lock_s"),
    ("sess_m", "sess_s"),
    ("puf_ok_m", "puf_ok_s"),
    ("pin_ok_m", "pin_ok_s"),
    ("pin_cmp_en_q", "pin_cmp_en_s"),
    ("pub_unmask_en_q", "pub_unmask_en_s"),
    ("enroll_m", "enroll_s"),
    ("stage_owner_m", "stage_owner_s"),
    ("b_m", "b_s"),
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("odb_path")
    ap.add_argument("--min-um", type=float, default=500.0, help="Required minimum m<->s separation in um")
    args = ap.parse_args()

    db = odb.dbDatabase.create()
    odb.read_db(db, args.odb_path)
    tech = db.getTech()
    dbu = float(tech.getDbUnitsPerMicron())
    block = db.getChip().getBlock()

    locs = {}
    for inst in block.getInsts():
        if "dff" not in inst.getMaster().getName().lower():
            continue
        for it in inst.getITerms():
            if it.getMTerm().getName() in ("Q", "QN") and it.getNet():
                q_net = it.getNet().getName().replace("\\[", "[").replace("\\]", "]")
                matched = False
                for a, b in LOCKSTEP_PAIRS:
                    for pat in (a, b):
                        m = re.search(rf"(^|\.|_){pat}(\[\d+\])?$", q_net)
                        if m:
                            bb = inst.getBBox()
                            cx = (bb.xMin() + bb.xMax()) / (2.0 * dbu)
                            cy = (bb.yMin() + bb.yMax()) / (2.0 * dbu)
                            bit = m.group(2) or ""
                            locs[(pat, bit)] = (cx, cy, q_net)
                            matched = True
                            break
                    if matched:
                        break
                if matched:
                    break

    print(f"=== IronSE-03 Physical Lockstep Separation Audit ({args.odb_path}) ===")
    print(f"{'Pair':26s} {'Rail M (um)':>18s} {'Rail S (um)':>18s} {'Dist (um)':>10s}  Status")
    print("-" * 82)
    worst = 1e9
    checked = 0
    failed = 0
    for a, b in LOCKSTEP_PAIRS:
        bits = sorted({bit for (p, bit) in locs if p in (a, b)})
        for bit in bits:
            if (a, bit) in locs and (b, bit) in locs:
                ax, ay, _ = locs[(a, bit)]
                bx, by, _ = locs[(b, bit)]
                d = math.hypot(ax - bx, ay - by)
                worst = min(worst, d)
                checked += 1
                ok = d >= args.min_um
                if not ok:
                    failed += 1
                label = f"{a}{bit} <-> {b}{bit}"
                print(
                    f"{label:26s} ({ax:7.1f}, {ay:7.1f}) ({bx:7.1f}, {by:7.1f}) {d:10.1f}  "
                    f"{'PASS' if ok else 'WARN (< ' + str(args.min_um) + ' um)'}"
                )

    print("-" * 82)
    if checked == 0:
        print("ERROR: No lockstep pairs found!")
        sys.exit(2)
    print(f"Checked {checked} dual-rail pairs | Min separation = {worst:.1f} um | Target >= {args.min_um:.1f} um | Warnings = {failed}")
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
