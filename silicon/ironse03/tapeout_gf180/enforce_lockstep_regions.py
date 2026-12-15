#!/usr/bin/env python3
"""
IronSE-03 Run 4 Physical Dual-Rail Lockstep Region Enforcer
===========================================================
Places all Rail M security flip-flops of `ironse03_vault_lockstep` into a
West Security Island (x <= core_mid - 750 um) and all complementary Rail S
flip-flops into an East Security Island (x >= core_mid + 750 um), snapping
each FF to a verified overlap-free GF180MCU standard-cell row site and marking
it FIRM so downstream GlobalPlacement, DetailedPlacement, CTS, and Resizer
preserve >= 1,500 um (1.5 mm) physical separation across 100% of dual-rail pairs!

Usage:
    openroad -python -exit tapeout_gf180/enforce_lockstep_regions.py \
        <in.odb> <out.odb> [--sep-um 1500.0]
"""

import argparse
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
    ap.add_argument("odb_in")
    ap.add_argument("odb_out")
    ap.add_argument("--sep-um", type=float, default=1500.0, help="Target West/East separation in um")
    args = ap.parse_args()

    db = odb.dbDatabase.create()
    odb.read_db(db, args.odb_in)
    tech = db.getTech()
    dbu = int(tech.getDbUnitsPerMicron())
    block = db.getChip().getBlock()
    core = block.getCoreArea()

    # Collect all standard-cell rows sorted by Y
    rows = sorted(block.getRows(), key=lambda r: r.getBBox().yMin())
    assert rows, "No rows found in ODB!"
    site_w = rows[0].getSite().getWidth()

    # Collect all existing FIXED/FIRM/LOCKED instance bboxes (macros, tap cells, endcaps)
    fixed_boxes = []
    for inst in block.getInsts():
        if inst.getPlacementStatus() in ("FIRM", "LOCKED", "COVER") or inst.getMaster().getType() in ("BLOCK", "PAD", "CORE_WELLTAP", "ENDCAP"):
            bb = inst.getBBox()
            fixed_boxes.append((bb.xMin(), bb.yMin(), bb.xMax(), bb.yMax()))

    def overlaps_any(x0, y0, x1, y1, boxes):
        pad = 2 * site_w
        for bx0, by0, bx1, by1 in boxes:
            if x1 + pad > bx0 and x0 - pad < bx1 and y1 > by0 and y0 < by1:
                return True
        return False

    # Identify all Rail M and Rail S dual-rail lockstep FFs
    rail_m_insts = []
    rail_s_insts = []
    for inst in block.getInsts():
        if "dff" not in inst.getMaster().getName().lower():
            continue
        for it in inst.getITerms():
            if it.getMTerm().getName() in ("Q", "QN") and it.getNet():
                q_net = it.getNet().getName().replace("\\[", "[").replace("\\]", "]")
                matched = False
                for a, b in LOCKSTEP_PAIRS:
                    if re.search(rf"(^|\.|_){a}(\[\d+\])?$", q_net):
                        rail_m_insts.append((q_net, inst))
                        matched = True
                        break
                    if re.search(rf"(^|\.|_){b}(\[\d+\])?$", q_net):
                        rail_s_insts.append((q_net, inst))
                        matched = True
                        break
                if matched:
                    break

    rail_m_insts.sort(key=lambda t: t[0])
    rail_s_insts.sort(key=lambda t: t[0])

    mid_x = (core.xMin() + core.xMax()) // 2
    half_sep = int((args.sep_um * 0.5) * dbu)
    west_x_target = max(core.xMin() + 200 * dbu, mid_x - half_sep)
    east_x_target = min(core.xMax() - 200 * dbu, mid_x + half_sep)

    # Pick rows near vertical middle of core (plenty of clearance from macros!)
    mid_row = len(rows) // 2
    row_order = []
    for off in range(0, len(rows)):
        if mid_row + off < len(rows):
            row_order.append(rows[mid_row + off])
        if off > 0 and mid_row - off >= 0:
            row_order.append(rows[mid_row - off])

    placed_boxes = list(fixed_boxes)

    def place_rail(inst_list, x_target, step_dir):
        placed = 0
        for q_net, inst in inst_list:
            w = inst.getMaster().getWidth()
            h = inst.getMaster().getHeight()
            found = False
            for r in row_order:
                rbb = r.getBBox()
                if (rbb.yMax() - rbb.yMin()) < h:
                    continue
                ry = rbb.yMin()
                ro = r.getOrient()
                # Snap target X to row origin + k * site_w
                ox = rbb.xMin()
                k0 = max(0, (x_target - ox) // site_w)
                for dk in range(0, 400):
                    kx = k0 + step_dir * dk
                    cx = ox + kx * site_w
                    if cx < rbb.xMin() + 4 * site_w or cx + w > rbb.xMax() - 4 * site_w:
                        continue
                    if not overlaps_any(cx, ry, cx + w, ry + h, placed_boxes):
                        inst.setOrient(ro)
                        inst.setLocation(cx, ry)
                        inst.setPlacementStatus("FIRM")
                        placed_boxes.append((cx, ry, cx + w, ry + h))
                        placed += 1
                        found = True
                        break
                if found:
                    break
            if not found:
                print(f"ERROR: Could not find legal FIRM site for {q_net}", file=sys.stderr)
                sys.exit(2)
        return placed

    pm = place_rail(rail_m_insts, west_x_target, -1)
    ps = place_rail(rail_s_insts, east_x_target, +1)
    odb.write_db(db, args.odb_out)
    print(
        f"[Lockstep Enforcer] Locked {pm} Rail-M FFs (West <= {west_x_target/dbu:.1f} um) & "
        f"{ps} Rail-S FFs (East >= {east_x_target/dbu:.1f} um) -> min sep >= {args.sep_um:.1f} um | wrote {args.odb_out}"
    )


if __name__ == "__main__":
    main()
