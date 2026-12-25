#!/usr/bin/env python3
"""
IronSE-03 Wave 16 Fortress — Physical Dual-Rail Lockstep Separation +
4-Channel Interleaved 380 mm Metal-5 Active PRNG Tamper Shield Injector
=======================================================================
Adapted from Wave 15B Fortress for the Wave 16 Real Mixed-Signal Shuttle Die:
  1. Separates ALL dual-rail lockstep FF pairs (*_m / *_s) to >= 240 um inside
     the digital vault core [520..3400] x [500..2980] um (strictly south of
     u_vbat_phy @ y=3150, u_nir_pd @ y=3130, and efuse_wb_mem_1024x32 @ y=3300!).
  2. Inserts 4x33 = 132 buf_20 serpentine repeaters across ALL 16 horizontal
     Metal5 PDN bays (y = 482..3000 um, x = 490..3430 um, 16 um interleaved pitch)
     creating ~380 mm of live PRNG-encrypted active Metal5 shield over the vault!
  3. Writes w16_shield_nets.txt for pre-routing strictly on Metal4-Metal5 + FIXED lock.
"""
import math
import sys
import odb

IN_ODB      = sys.argv[1]
OUT_ODB     = sys.argv[2]
SHIELD_LIST = sys.argv[3]

db = odb.dbDatabase.create()
odb.read_db(db, IN_ODB)
block = db.getChip().getBlock()
dbu = block.getDbUnitsPerMicron()

def find_master(name):
    for lib in db.getLibs():
        m = lib.findMaster(name)
        if m:
            return m
    raise RuntimeError(f"Master not found: {name}")

buf20_m = find_master("gf180mcu_fd_sc_mcu7t5v0__buf_20")
vdd_net = block.findNet("VDD")
vss_net = block.findNet("VSS")

def hook_pwr(inst):
    for nm, pnet in [("VDD", vdd_net), ("VSS", vss_net)]:
        it = inst.findITerm(nm)
        if it and pnet:
            it.connect(pnet)

# ---------------------------------------------------------------------------
# 1. Physical Dual-Rail Lockstep Twin Spacer (target >= 240 um separation!)
# ---------------------------------------------------------------------------
q_to_ff = {}
for inst in block.getInsts():
    mname = inst.getMaster().getName().lower()
    if "dff" in mname or "lat" in mname:
        it = inst.findITerm("Q") or inst.findITerm("QN")
        if it and it.getNet():
            q_to_ff[it.getNet().getName()] = inst

moved_twins = 0
min_before = 1e9
twin_pairs = []
for qn, ff_m in q_to_ff.items():
    cand_s = None
    if "_m\\[" in qn: cand_s = qn.replace("_m\\[", "_s\\[")
    elif qn.endswith("_m"): cand_s = qn[:-2] + "_s"
    elif "_m_q\\[" in qn: cand_s = qn.replace("_m_q\\[", "_s_q\\[")
    elif qn.endswith("_m_q"): cand_s = qn[:-4] + "_s_q"
    if cand_s and cand_s in q_to_ff:
        ff_s = q_to_ff[cand_s]
        xm, ym = ff_m.getLocation()
        xs, ys = ff_s.getLocation()
        d_um = math.hypot(xm - xs, ym - ys) / dbu
        min_before = min(min_before, d_um)
        twin_pairs.append((qn, ff_m, ff_s))
        if d_um < 240.0:
            xm_u, ym_u = xm / dbu, ym / dbu
            tx_u = xm_u + 300.0 if xm_u < 3050.0 else xm_u - 300.0
            ty_u = min(2960.0, max(500.0, ym_u))
            ff_s.setPlacementStatus("PLACED")
            ff_s.setLocation(int(round(tx_u * dbu)), int(round(ty_u * dbu)))
            moved_twins += 1

print(f"[W16-Lockstep] Found {len(twin_pairs)} twin pairs (min_before={min_before:.1f} um); separated {moved_twins} pairs to >= 300 um target")

# ---------------------------------------------------------------------------
# 2. 4-Channel Interleaved Metal-5 Active PRNG Tamper Shield Serpentine Mesh
#    16 horizontal M5 PDN bays (y = 482..3000 um, x = 490..3430 um)
# ---------------------------------------------------------------------------
bay_order = [15, 13, 11, 9, 7, 5, 3, 1, 0, 2, 4, 6, 8, 10, 12, 14]
shield_route_nets = []

for sh in range(4):
    tx_net = block.findNet(f"i_chip_core.m5_shield_tx\\[{sh}\\]")
    rx_q_net = block.findNet(f"i_chip_core.u_ironse03.u_shield.rx_d1\\[{sh}\\]")
    assert tx_net and rx_q_net, f"Missing shield tx/rx_d1 net for ch {sh}"

    # Trace rx_d1[sh] FF -> D net -> reset gate -> A2 pin (exact shield_rx[sh] receiver sink!)
    rx_ff = [it.getInst() for it in rx_q_net.getITerms() if it.isOutputSignal()][0]
    d_net = rx_ff.findITerm("D").getNet()
    d_drv = [it.getInst() for it in d_net.getITerms() if it.isOutputSignal()][0]
    rx_sink = d_drv.findITerm("A2")
    assert rx_sink, f"Missing A2 sink on {d_drv.getName()} for ch {sh}"
    rx_sink.disconnect()

    cur_net = tx_net
    hop = 0
    for bay in bay_order:
        y_base = 482.0 + 160.0 * bay
        for sub in range(2):
            y_um = y_base + (sub * 4 + sh) * 16.0
            x_um = (490.0 + sh * 18.0) if (hop % 2 == 0) else (3430.0 - sh * 18.0)
            rname = f"w16_m5sh_ch{sh}_rep{hop}"
            nname = f"w16_m5sh_ch{sh}_net{hop}"
            rinst = odb.dbInst_create(block, buf20_m, rname)
            rinst.setLocation(int(round(x_um * dbu)), int(round(y_um * dbu)))
            rinst.setPlacementStatus("PLACED")
            hook_pwr(rinst)
            rinst.findITerm("I").connect(cur_net)
            nxt_net = odb.dbNet_create(block, nname)
            rinst.findITerm("Z").connect(nxt_net)
            shield_route_nets.append(nname)
            cur_net = nxt_net
            hop += 1

    # Final receiver repeater on bay 14 sub 1 feeding rx_d1[sh]'s exact receiver sink!
    y_last = 482.0 + 160.0 * bay_order[-1] + (1 * 4 + sh) * 16.0
    rname = f"w16_m5sh_ch{sh}_rep{hop}"
    nname = f"w16_m5sh_ch{sh}_net{hop}"
    rinst = odb.dbInst_create(block, buf20_m, rname)
    rinst.setLocation(int(round((3430.0 - sh * 18.0) * dbu)), int(round(y_last * dbu)))
    rinst.setPlacementStatus("PLACED")
    hook_pwr(rinst)
    rinst.findITerm("I").connect(cur_net)
    final_net = odb.dbNet_create(block, nname)
    rinst.findITerm("Z").connect(final_net)
    rx_sink.connect(final_net)

with open(SHIELD_LIST, "w") as f:
    for nm in shield_route_nets:
        f.write(nm + "\n")

odb.write_db(db, OUT_ODB)
print(f"[W16-M5Shield] Inserted 4x33=132 buf_20 serpentine repeaters ({len(shield_route_nets)} shield nets) -> {OUT_ODB}")
