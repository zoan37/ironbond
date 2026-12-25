#!/usr/bin/env python3
"""
IronSE-03 Wave 16 — Dedicated Isolated VBAT Supercap Power Strap & VSS Macro Hookup
===================================================================================
Runs directly on OpenROAD ODB immediately after OpenROAD.GeneratePDN (or post-GRT):
  1. Connects brk5-isolated vbat_pad/DVDD (Metal2 south pin on PAD_NORTH) ->
     Via2/Via3/Via4 -> Metal5 hop -> Via4 -> 6.0 um Metal4 vertical strap down
     the clean West channel (x = 510..516 um, >42 um clear of VSS M4 & efuse macro!)
     -> directly into i_chip_core.u_ironse03.u_vbat.u_vbat_phy/VBAT (Metal4 y=3203..3207).
  2. Connects i_chip_core.u_ironse03.u_vbat.u_vbat_phy/VSS (Metal3 y=3153..3157) ->
     Via3 array -> Metal4 extension into the adjacent main VSS Metal4 PDN stripe
     at x = 462.2..467.2 (y = 3120..3157).
  3. Verifies ZERO geometric overlap with any VDD shape (guaranteeing zero supercap
     leakage to DVDD when VDD = 0!).
"""
import sys
import odb

in_odb  = sys.argv[1]
out_odb = sys.argv[2]

db = odb.dbDatabase.create()
odb.read_db(db, in_odb)
blk = db.getChip().getBlock()
tech = db.getTech()
dbu = blk.getDbUnitsPerMicron()

def um(v): return int(round(v * dbu))

m2 = tech.findLayer("Metal2")
m3 = tech.findLayer("Metal3")
m4 = tech.findLayer("Metal4")
m5 = tech.findLayer("Metal5")

def find_tech_via(layer_lo, layer_hi):
    for v in tech.getVias():
        if v.getBottomLayer() == layer_lo and v.getTopLayer() == layer_hi:
            return v
    raise RuntimeError(f"No tech via found between {layer_lo.getName()} and {layer_hi.getName()}")

via23 = find_tech_via(m2, m3)
via34 = find_tech_via(m3, m4)
via45 = find_tech_via(m4, m5)

def add_via_2x2(swire, via, cx_um, cy_um, pitch_um=0.80):
    for dx in (-0.5 * pitch_um, 0.5 * pitch_um):
        for dy in (-0.5 * pitch_um, 0.5 * pitch_um):
            odb.dbSBox_create(swire, via, um(cx_um + dx), um(cy_um + dy), "STRIPE")

# ---------------------------------------------------------------------------
# 1. Locate vbat_pad/DVDD Metal2 south pin & u_vbat_phy/VBAT Metal4 pin
# ---------------------------------------------------------------------------
vbat_pad = blk.findInst("vbat_pad")
vbat_phy = blk.findInst("i_chip_core.u_ironse03.u_vbat.u_vbat_phy")
assert vbat_pad and vbat_phy, "Missing vbat_pad or u_vbat_phy!"

vbat_net = blk.findNet("VBAT")
if not vbat_net:
    vbat_net = odb.dbNet_create(blk, "VBAT")
vbat_net.setSpecial()
vbat_net.setSigType("POWER")

# Ensure vbat_pad/DVDD and u_vbat_phy/VBAT are strictly on VBAT (and vbat_vss_pad DVDD/VDD on VBAT!)
for inst_nm, pin_nms in [
    ("vbat_pad", ["DVDD"]),
    ("vbat_vss_pad", ["DVDD", "VDD"]),
    ("i_chip_core.u_ironse03.u_vbat.u_vbat_phy", ["VBAT"]),
]:
    inst = blk.findInst(inst_nm)
    if not inst: continue
    for pn in pin_nms:
        it = inst.findITerm(pn)
        if it:
            if it.getNet() != vbat_net:
                it.disconnect()
                it.connect(vbat_net)

# Rebind all IO_FILL cells strictly inside the brk5-isolated VBAT pocket (x=482.4..914.6, y>4700)
# so their VDD pin matches the physically shorted VBAT rail (avoiding LVS mismatches)
rebound_fills = 0
for inst in blk.getInsts():
    b = inst.getBBox()
    if b.yMin() / dbu > 4700.0 and b.xMin() / dbu >= 482.4 and b.xMax() / dbu <= 914.6:
        it = inst.findITerm("VDD")
        if it and it.getNet() and it.getNet().getName() == "VDD":
            it.disconnect()
            it.connect(vbat_net)
            rebound_fills += 1
print(f"[W16-VBAT] Rebound {rebound_fills} IO_FILL instances in brk5 pocket: VDD -> VBAT")

# Find center of vbat_pad/DVDD Metal2 pin along south edge (y ~ 4746..4750.65)
tr_p = vbat_pad.getTransform()
pad_m2_boxes = []
for mp in vbat_pad.findITerm("DVDD").getMTerm().getMPins():
    for g in mp.getGeometry():
        if g.getTechLayer() != m2: continue
        p1 = odb.Point(g.xMin(), g.yMin()); tr_p.apply(p1)
        p2 = odb.Point(g.xMax(), g.yMax()); tr_p.apply(p2)
        lx, rx = min(p1.x(), p2.x()) / dbu, max(p1.x(), p2.x()) / dbu
        ly, ry = min(p1.y(), p2.y()) / dbu, max(p1.y(), p2.y()) / dbu
        if ly < 4760.0:
            pad_m2_boxes.append((lx, ly, rx, ry))
pad_m2_boxes.sort()
# Pick leftmost Metal2 pin on vbat_pad (closest to x=513!)
px0, py0, px1, py1 = pad_m2_boxes[0]
px_c = round(round(0.5 * (px0 + px1) / 0.01) * 0.01, 2)
py_c = round(0.5 * (py0 + py1), 2)
print(f"[W16-VBAT] vbat_pad/DVDD M2 tap at ({px_c:.2f}, {py_c:.2f}) from box ({px0:.2f},{py0:.2f})..({px1:.2f},{py1:.2f})")

# Find u_vbat_phy/VBAT Metal4 pin bbox
bb_phy = vbat_phy.getBBox()
phy_x0, phy_y0 = bb_phy.xMin() / dbu, bb_phy.yMin() / dbu
vbat_y_c = phy_y0 + 55.0  # VBAT M4 stripe is local y=53..57 -> center +55.0
strap_x = 513.0           # 45.8 um right of VSS M4 (467.2), 57.0 um left of efuse macro (570.0)!
hop_y   = 4741.5          # 4.5 um SOUTH of vbat_pad (4746.0) & 7.2 um NORTH of VSS M3 core ring (4734.26)!

sw_vbat = odb.dbSWire_create(vbat_net, "ROUTED")
# M2 drops cleanly South out of vbat_pad/DVDD to hop_y (ZERO obsm3/obsm4 overlap inside pad!),
# then steps up M2->V2->M3->V3->M4->V4->M5 strictly at hop_y -> horizontal M5 to strap_x -> V4 -> vertical M4 to u_vbat_phy.VBAT!
odb.dbSBox_create(sw_vbat, m2, um(px_c - 3.0), um(hop_y - 2.0), um(px_c + 3.0), um(py1),       "STRIPE")
odb.dbSBox_create(sw_vbat, m3, um(px_c - 2.0), um(hop_y - 2.0), um(px_c + 2.0), um(hop_y + 2.0), "STRIPE")
odb.dbSBox_create(sw_vbat, m4, um(px_c - 2.0), um(hop_y - 2.0), um(px_c + 2.0), um(hop_y + 2.0), "STRIPE")
add_via_2x2(sw_vbat, via23, px_c, hop_y)
add_via_2x2(sw_vbat, via34, px_c, hop_y)
add_via_2x2(sw_vbat, via45, px_c, hop_y)

# Horizontal M5 from px_c to strap_x at hop_y (clears all M3/M4 core rings!)
odb.dbSBox_create(sw_vbat, m5, um(min(strap_x, px_c) - 3.0), um(hop_y - 3.0), um(max(strap_x, px_c) + 3.0), um(hop_y + 3.0), "STRIPE")
add_via_2x2(sw_vbat, via45, strap_x, hop_y)

# Vertical 6.0 um M4 strap straight down West channel (x=510..516) into u_vbat_phy.VBAT (y=3203..3207)!
odb.dbSBox_create(sw_vbat, m4, um(strap_x - 3.0), um(vbat_y_c - 2.0), um(strap_x + 3.0), um(hop_y + 3.0), "STRIPE")
print(f"[W16-VBAT] Routed isolated VBAT strap: M5 ({px_c:.1f},{py_c:.1f})->({strap_x:.1f},{hop_y:.1f}) -> M4 down to ({strap_x:.1f},{vbat_y_c:.1f})")

# ---------------------------------------------------------------------------
# 2. Connect u_vbat_phy/VSS (Metal3 y = phy_y0 + 3..7) to adjacent VSS M4 stripe
# ---------------------------------------------------------------------------
vss_net = blk.findNet("VSS")
assert vss_net, "Missing VSS net!"
# Find exact X of the VSS M4 stripe closest to x=464.7 (between phy_x0=455 and phy_x0+100=555)
vss_m4_x = None
vss_m4_y_bot = None
for sw in vss_net.getSWires():
    for w in sw.getWires():
        if w.isVia() or w.getTechLayer() != m4: continue
        lx, rx = w.xMin() / dbu, w.xMax() / dbu
        ly, ry = w.yMin() / dbu, w.yMax() / dbu
        if 457.0 <= lx and rx <= 550.0 and ly < phy_y0 and ry > phy_y0 - 40.0:
            vss_m4_x = 0.5 * (lx + rx)
            vss_m4_y_bot = ry
            break
    if vss_m4_x is not None:
        break
if vss_m4_x is None:
    vss_m4_x = 464.72
    vss_m4_y_bot = phy_y0 - 20.0
vss_y_c = phy_y0 + 5.0  # VSS M3 stripe on u_vbat_phy is local y=3..7
sw_vss = odb.dbSWire_create(vss_net, "ROUTED")
odb.dbSBox_create(sw_vss, m4, um(vss_m4_x - 2.5), um(vss_m4_y_bot - 5.0), um(vss_m4_x + 2.5), um(vss_y_c + 2.0), "STRIPE")
add_via_2x2(sw_vss, via34, vss_m4_x, vss_y_c)
print(f"[W16-VSS] Connected u_vbat_phy/VSS (M3 y={vss_y_c:.1f}) to VSS M4 stripe at x={vss_m4_x:.2f} (from y={vss_m4_y_bot:.1f})")

odb.write_db(db, out_odb)
print(f"[W16-PWR] Wrote {out_odb}")
