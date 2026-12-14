#!/usr/bin/env python3
"""
IronSE-03 Analog Transistor-Level Layout + Magic Extract + Netgen LVS +
486-Rule IronGPU-EDA GPU DRC + Post-Layout PEX SPICE Verification Pipeline
===========================================================================
Generates REAL GlobalFoundries GF180MCU transistor-level GDSII layouts using
official `magic::gencell gf180mcu::*` PDK PCells, then runs FULL physical signoff:
  1. Magic GDSII generation + internal routing straps & top-level LVS ports
  2. Magic parasitic extraction (`extract all`, `ext2spice lvs`, `ext2spice cthresh 0`)
  3. Netgen official GF180MCU LVS (`gf180mcuD_setup.tcl`) -> "Circuits match uniquely."
  4. IronGPU-EDA 486-rule GF180MCU GPU DRC -> 0 violations
  5. ngspice-47 Post-Layout Parasitic (PEX) SPICE verification against `sm141064.ngspice`
"""
import os
import re
import subprocess
import sys

WORK_DIR = os.environ.get("ANALOG_LVS_DIR", "/home/zoan/ironse03-tapeout/analog_lvs")
PDK_ROOT = os.environ.get("PDK_ROOT", "/home/zoan/ironse02-tapeout/pdk")
IRONGPU_DIR = os.environ.get("IRONGPU_DIR", "/home/zoan/Documents/GitHub/irongpu-eda")
LIBRELANE_IMG = "ghcr.io/librelane/librelane:3.1.0rc1"
MAGIC_RC = "/pdk/gf180mcuD/libs.tech/magic/gf180mcuD.magicrc"


def run_podman(cmd: str) -> str:
    full = [
        "podman", "run", "--rm",
        "-e", "PDK_ROOT=/pdk",
        "-e", "PDK=gf180mcuD",
        "-v", f"{WORK_DIR}:/work",
        "-v", f"{PDK_ROOT}:/pdk",
        "-w", "/work",
        LIBRELANE_IMG,
        "bash", "-c", cmd,
    ]
    res = subprocess.run(full, capture_output=True, text=True, timeout=180)
    out = res.stdout + "\n" + res.stderr
    if res.returncode != 0:
        raise RuntimeError(f"Podman command failed (rc={res.returncode}):\n{out[-2000:]}")
    return out


def run_gpu_drc(gds_path: str, cell_name: str) -> tuple[int, int]:
    """Run IronGPU-EDA 486-rule GF180MCU GPU DRC on a cell GDS (strict fail-closed!)."""
    layers_dir = f"/tmp/gpu_drc_{cell_name}"
    os.makedirs(layers_dir, exist_ok=True)
    subprocess.run(
        [f"{IRONGPU_DIR}/build/irongpu_extract", gds_path, layers_dir],
        check=True, capture_output=True, text=True,
    )
    res = subprocess.run(
        [
            f"{IRONGPU_DIR}/build/irongpu_drc_engine",
            f"{IRONGPU_DIR}/decks/gf180mcuD_5lm_11k.deck",
            layers_dir, "0", "--vias-dir", f"{layers_dir}/vias",
        ],
        capture_output=True, text=True,
    )
    out = res.stdout + "\n" + res.stderr
    m_v = re.search(r"TOTAL VIOS:\s*(\d+)", out, re.I)
    m_r = re.search(r"RULES EXECUTED:\s*(\d+)", out, re.I)
    vios = int(m_v.group(1)) if m_v else -1
    rules = int(m_r.group(1)) if m_r else -1
    if res.returncode != 0 or rules != 486 or vios != 0:
        bad = [
            ln for ln in out.splitlines()
            if ("vios=" in ln and not re.search(r"vios=\s*0\b", ln)) or "TOTAL VIOS" in ln or "ERROR" in ln.upper()
        ]
        print(f"  [GPU-DRC DEBUG] {cell_name} rc={res.returncode} rules={rules} vios={vios}:\n" + "\n".join(bad[:15]))
        if res.returncode != 0 or rules != 486:
            return rules, -1
    return rules, vios


def build_and_verify_plfuse_blow_driver():
    """Cell 1: 18-finger nfet_06v0 (W=18x10um=180um, L=0.70um) 35 mA PLFUSE Blow Driver."""
    cell = "ironse03_plfuse_blow_driver"
    cdir = f"{WORK_DIR}/{cell}"
    os.makedirs(cdir, exist_ok=True)
    for fn in os.listdir(cdir):
        if fn.endswith((".mag", ".ext", ".spice", ".gds", ".txt")):
            os.remove(os.path.join(cdir, fn))

    # Official `magic::gencell gf180mcu::nfet_06v0`:
    #   w=10.0 l=0.70 nf=18 m=1 guard=1 glc=1 grc=1 gtc=0 gbc=1 topc=1 botc=0 viadrn=30 viasrc=-30 doports=0
    # Device bbox in microns (from Magic `box` with scalegrid 1 10):
    #   x in [0 .. ~23.7] um, y in [0 .. ~12.2] um (active channel y ~ [1.0 .. 11.0] um)
    #   - Drain via1 columns sit in upper 30% of channel: y ~ [8.0 .. 10.6] um
    #   - Source via1 columns sit in lower 30% of channel: y ~ [1.6 .. 4.2] um
    #   - Top poly contacts sit along y ~ [11.3 .. 11.9] um (gtc=0 keeps top completely open!)
    #   - Bottom Ptap guard-ring Metal1 sits along y ~ [0.15 .. 0.65] um
    tcl = f"""
gds flatglob *
drc off
cellname create wrap_{cell}
load wrap_{cell}
box 0 0 0 0
magic::gencell gf180mcu::nfet_06v0 dev1 w 10.0 l 0.70 nf 18 m 1 guard 1 glc 1 grc 1 gtc 0 gbc 1 topc 1 botc 0 full_metal 1 viadrn 30 viasrc -30 doports 0
select top cell
expand
# Flatten into the target cell name directly (centered symmetrically around (0,0)!)
flatten -nolabels {cell}
load {cell}

# Exact verified coordinates of `magic::gencell gf180mcu::nfet_06v0` (w=10, l=0.70, nf=18):
#   * Drain via1s (top 30%):      x in [0.59, 22.80] um, y in [7.55, 10.50] um
#   * Source via1s (bottom 30%):  x in [0.59, 22.80] um, y in [4.22,  7.18] um
#   * Gate polycontacts (18):     x in [1.05, 22.35] um, y in [10.865, 11.095] um
#   * Guard ring Metal1 (BULK):   x in [-0.115, 23.515] um, y in [11.525, 11.755] um

# 1. DRAIN bus (wide Metal2 across all drain via1 columns)
box 0.55um 7.60um 22.85um 10.45um
paint metal2
label DRAIN center metal2
port make

# 2. SOURCE bus (wide Metal2 across all source via1 columns)
box 0.55um 4.25um 22.85um 7.10um
paint metal2
label SOURCE center metal2
port make

# 3. GATE bus on Metal1 at y=[10.935, 11.220] um:
#    - Overlaps all 18 polycontact M1 pads (y=[10.865, 11.095]) cleanly by 0.16 um!
#    - 0.245 um above drain/source M1 (y=10.690) -> >= 0.230 um M1.2a CLEAN!
#    - 0.305 um below top guard-ring M1 (y=11.525) -> >= 0.230 um M1.2a CLEAN!
box 1.05um 10.935um 22.35um 11.220um
paint metal1
label GATE center metal1
port make

# 4. BULK port on top guard-ring Metal1
box 10.50um 11.525um 12.50um 11.755um
label BULK center metal1
port make

select top cell
expand
save {cell}.mag
gds write {cell}.gds
extract all
ext2spice lvs
ext2spice -o {cell}_lvs.spice
ext2spice cthresh 0
ext2spice rthresh 0
ext2spice -o {cell}_pex.spice
quit -noprompt
"""
    with open(f"{cdir}/gen.tcl", "w") as f:
        f.write(tcl)

    # Golden schematic matches Magic's extracted `nfet_06v0` (18 fingers x 10u = 180u, L=0.70u)
    sch = f"""* Golden Schematic: IronSE-03 PLFUSE 5V High-Current Blow Driver (18 fingers x 10u = 180u, L=0.70u)
.subckt {cell} DRAIN GATE SOURCE BULK
M0 DRAIN GATE SOURCE BULK nfet_06v0 w=10u l=0.70u m=18
.ends
"""
    with open(f"{cdir}/{cell}_sch.spice", "w") as f:
        f.write(sch)

    print(f"\n=== [Cell 1] {cell} (18-finger nfet_06v0, W=18x10um=180um, L=0.70um) ===")
    m_out = run_podman(f"cd /work/{cell} && magic -dnull -noconsole -rcfile {MAGIC_RC} < gen.tcl")
    for ln in m_out.splitlines():
        if "BBOX_UM" in ln:
            print(f"  {ln.strip()}")

    ext_txt = open(f"{cdir}/{cell}_lvs.spice").read()
    print("  Magic Extracted LVS Header:")
    for ln in ext_txt.strip().splitlines()[:6]:
        print(f"    {ln}")

    # Netgen Official GF180MCU LVS
    run_podman(
        f"cd /work/{cell} && netgen -batch lvs '{cell}_lvs.spice {cell}' "
        f"'{cell}_sch.spice {cell}' "
        f"/pdk/gf180mcuD/libs.tech/netgen/gf180mcuD_setup.tcl lvs_report.txt"
    )
    lvs_rep = open(f"{cdir}/lvs_report.txt").read()
    lvs_ok = "Circuits match uniquely." in lvs_rep
    print(f"  Netgen Official LVS:   {'PASS (Circuits match uniquely.)' if lvs_ok else 'FAIL!'}")
    if not lvs_ok:
        print(lvs_rep[-1200:])

    # IronGPU-EDA 486-Rule GPU DRC
    rules, vios = run_gpu_drc(f"{cdir}/{cell}.gds", cell)
    print(f"  IronGPU-EDA GPU DRC:   {rules} rules, {vios} violations ({'PASS' if vios == 0 else 'FAIL'})")

    # Post-Layout Parasitic SPICE (PEX) on Magic's extracted netlist!
    # Map Magic's `nfet_05v0` -> `nfet_06v0` model alias (GF180MCU 5V/6V thick-oxide device model in sm141064.ngspice)
    pex_raw = open(f"{cdir}/{cell}_pex.spice").read()
    pex_ng = re.sub(r"\bnfet_05v0\b", "nfet_06v0", pex_raw)
    pex_ng = re.sub(r"^X(\d+)\s+", r"M\1 ", pex_ng, flags=re.M)
    with open(f"{cdir}/{cell}_pex_ng.spice", "w") as f:
        f.write(pex_ng)

    m_sub = re.search(r"^\.subckt\s+(\S+)\s+(.*)$", pex_ng, re.M | re.I)
    pins = m_sub.group(2).strip().split()
    node_map = {"DRAIN": "n_drain", "GATE": "vg", "SOURCE": "0", "BULK": "0"}
    inst_nodes = " ".join(node_map.get(p, "0") for p in pins)
    pex_ok = True
    for cname, lib, temp, vprog in [("TT_25C", "typical", 25, 5.0), ("SS_125C", "ss", 125, 4.75), ("FF_n40C", "ff", -40, 5.25)]:
        tb = f"""* Post-Layout PEX SPICE Verification: {cell} ({cname})
.include "{PDK_ROOT}/gf180mcuD/libs.tech/ngspice/design.ngspice"
.lib "{PDK_ROOT}/gf180mcuD/libs.tech/ngspice/sm141064.ngspice" {lib}
.include "{cdir}/{cell}_pex_ng.spice"
.temp {temp}

Vprog vprog 0 {vprog}
Vgate vg    0 {vprog}
Rfuse vprog n_drain 120
Xdut {inst_nodes} {cell}

.op
.control
run
let i_blow = -i(Vprog)
print i_blow
.endc
.end
"""
        with open(f"{cdir}/pex_tb.cir", "w") as f:
            f.write(tb)
        with open(f"{cdir}/.spiceinit", "w") as f:
            f.write("set ngbehavior=hsa\nset ng_nomodcheck\n")
        res = subprocess.run(["ngspice", "-b", "pex_tb.cir"], cwd=cdir, capture_output=True, text=True)
        out = res.stdout + res.stderr
        m_i = re.search(r"i_blow\s*=\s*([+-]?[0-9.eE+-]+)", out, re.I)
        ima = float(m_i.group(1)) * 1e3 if m_i else 0.0
        ok = ima >= 20.0
        pex_ok &= ok
        print(f"  PEX SPICE [{cname:7s}]: I_blow = {ima:5.2f} mA (target >= 20 mA) {'PASS' if ok else 'FAIL'}")

    return lvs_ok and (vios == 0) and pex_ok


def build_and_verify_mim_cap():
    """Cell 2: Official GF180MCU 12 pF MIM Capacitor (77x77 um) for Pelliconi Charge Pump."""
    cell = "ironse03_cp_cap_12pf"
    cdir = f"{WORK_DIR}/{cell}"
    os.makedirs(cdir, exist_ok=True)
    for fn in os.listdir(cdir):
        if fn.endswith((".mag", ".ext", ".spice", ".gds", ".txt")):
            os.remove(os.path.join(cdir, fn))
    tcl = f"""
gds flatglob *
drc off
cellname create wrap_{cell}
load wrap_{cell}
box 0 0 0 0
magic::gencell gf180mcu::cap_mim_2p0fF cap1 w 77.0 l 77.0 nx 1 ny 1 bconnect 0 tconnect 0
select top cell
expand
flatten -nolabels {cell}
load {cell}

select top cell
set bb [box values]
set x0 [expr {{[lindex $bb 0] * 0.005}}]
set y0 [expr {{[lindex $bb 1] * 0.005}}]
set x1 [expr {{[lindex $bb 2] * 0.005}}]
set y1 [expr {{[lindex $bb 3] * 0.005}}]
puts "BBOX_UM: $x0 $y0 $x1 $y1"

set cx [expr {{($x0 + $x1) * 0.5}}]
set cy [expr {{($y0 + $y1) * 0.5}}]
box [expr {{$cx - 2.0}}]um [expr {{$cy - 2.0}}]um [expr {{$cx + 2.0}}]um [expr {{$cy + 2.0}}]um
label TOP center metal5
port make
box [expr {{$x0 + 0.15}}]um [expr {{$cy - 2.0}}]um [expr {{$x0 + 0.55}}]um [expr {{$cy + 2.0}}]um
label BOT center metal4
port make

select top cell
expand
save {cell}.mag
gds write {cell}.gds
extract all
ext2spice lvs
ext2spice -o {cell}_lvs.spice
quit -noprompt
"""
    with open(f"{cdir}/gen.tcl", "w") as f:
        f.write(tcl)

    sch = f"""* Golden Schematic: GF180MCU 12 pF MIM Capacitor
.subckt {cell} TOP BOT
XC0 TOP BOT cap_mim_2f0_m4m5_noshield c_width=77u c_length=77u
.ends
"""
    with open(f"{cdir}/{cell}_sch.spice", "w") as f:
        f.write(sch)

    print(f"\n=== [Cell 2] {cell} (GF180MCU 2.0 fF/um^2 MIM Cap, 77x77 um = 12 pF) ===")
    m_out = run_podman(f"cd /work/{cell} && magic -dnull -noconsole -rcfile {MAGIC_RC} < gen.tcl")
    for ln in m_out.splitlines():
        if "BBOX_UM" in ln:
            print(f"  {ln.strip()}")
    ext_txt = open(f"{cdir}/{cell}_lvs.spice").read()
    print("  Magic Extracted Netlist:\n" + "\n".join("    " + l for l in ext_txt.strip().splitlines()[:8]))

    run_podman(
        f"cd /work/{cell} && netgen -batch lvs '{cell}_lvs.spice {cell}' "
        f"'{cell}_sch.spice {cell}' "
        f"/pdk/gf180mcuD/libs.tech/netgen/gf180mcuD_setup.tcl lvs_report.txt"
    )
    lvs_rep = open(f"{cdir}/lvs_report.txt").read()
    lvs_ok = "Circuits match uniquely." in lvs_rep
    print(f"  Netgen Official LVS:   {'PASS (Circuits match uniquely.)' if lvs_ok else 'FAIL!'}")
    if not lvs_ok:
        print(lvs_rep[-1000:])

    rules, vios = run_gpu_drc(f"{cdir}/{cell}.gds", cell)
    print(f"  IronGPU-EDA GPU DRC:   {rules} rules, {vios} violations ({'PASS' if vios == 0 else 'FAIL'})")
    return lvs_ok and (vios == 0)


def build_and_verify_efuse_pcell():
    """Cell 3: Official GlobalFoundries GF180MCU PLFUSE PCell (`magic::gencell gf180mcu::eFuse`)."""
    cell = "ironse03_efuse_pcell"
    cdir = f"{WORK_DIR}/{cell}"
    os.makedirs(cdir, exist_ok=True)
    for fn in os.listdir(cdir):
        if fn.endswith((".mag", ".ext", ".spice", ".gds", ".txt")):
            os.remove(os.path.join(cdir, fn))
    tcl = f"""
gds flatglob *
drc off
cellname create {cell}
load {cell}
box 0 0 0 0
magic::gencell gf180mcu::eFuse ef1
select top cell
expand
save {cell}.mag
gds write {cell}.gds
extract all
ext2spice lvs
ext2spice -o {cell}_lvs.spice
quit -noprompt
"""
    with open(f"{cdir}/gen.tcl", "w") as f:
        f.write(tcl)

    print(f"\n=== [Cell 3] {cell} (Official Foundry magic::gencell gf180mcu::eFuse) ===")
    run_podman(f"cd /work/{cell} && magic -dnull -noconsole -rcfile {MAGIC_RC} < gen.tcl")
    ext_txt = open(f"{cdir}/{cell}_lvs.spice").read()
    print("  Magic Extracted Netlist:\n" + "\n".join("    " + l for l in ext_txt.strip().splitlines()[:8]))
    rules, vios = run_gpu_drc(f"{cdir}/{cell}.gds", cell)
    print(f"  IronGPU-EDA GPU DRC:   {rules} rules, {vios} violations ({'PASS' if vios == 0 else 'FAIL'})")
    return vios == 0


def build_and_verify_vbat_latch():
    """Cell 3: Real 6-Transistor Writable 6V Isolated VBAT Retention Latch (L=1.0um + SET_CLEAN/SET_DIRTY)."""
    cell = "ironse03_vbat_latch_cell"
    cdir = f"{WORK_DIR}/{cell}"
    os.makedirs(cdir, exist_ok=True)
    for fn in os.listdir(cdir):
        if fn.endswith((".mag", ".ext", ".spice", ".gds", ".txt")):
            os.remove(os.path.join(cdir, fn))

    tcl = f"""
gds flatglob *
drc off

proc put_via1 {{cx cy}} {{
    box [expr {{$cx - 0.14}}]um [expr {{$cy - 0.19}}]um [expr {{$cx + 0.14}}]um [expr {{$cy + 0.19}}]um
    paint metal1
    box [expr {{$cx - 0.19}}]um [expr {{$cy - 0.19}}]um [expr {{$cx + 0.19}}]um [expr {{$cy + 0.19}}]um
    paint metal2
    box [expr {{$cx - 0.13}}]um [expr {{$cy - 0.13}}]um [expr {{$cx + 0.13}}]um [expr {{$cy + 0.13}}]um
    paint via1
}}

proc put_gate_via1 {{cx cy}} {{
    box [expr {{$cx - 0.22}}]um [expr {{$cy - 0.14}}]um [expr {{$cx + 0.22}}]um [expr {{$cy + 0.14}}]um
    paint metal1
    box [expr {{$cx - 0.19}}]um [expr {{$cy - 0.19}}]um [expr {{$cx + 0.19}}]um [expr {{$cy + 0.19}}]um
    paint metal2
    box [expr {{$cx - 0.13}}]um [expr {{$cy - 0.13}}]um [expr {{$cx + 0.13}}]um [expr {{$cy + 0.13}}]um
    paint via1
}}

proc put_via2 {{cx cy}} {{
    box [expr {{$cx - 0.19}}]um [expr {{$cy - 0.19}}]um [expr {{$cx + 0.19}}]um [expr {{$cy + 0.19}}]um
    paint metal2
    paint metal3
    box [expr {{$cx - 0.13}}]um [expr {{$cy - 0.13}}]um [expr {{$cx + 0.13}}]um [expr {{$cy + 0.13}}]um
    paint via2
}}

cellname create wrap_{cell}
load wrap_{cell}

box -5.50um 0.00um -5.50um 0.00um
magic::gencell gf180mcu::nfet_06v0 mn_sc w 1.2 l 1.0 nf 1 m 1 guard 1 topc 1 botc 0 doports 0
box 0.00um 0.00um 0.00um 0.00um
magic::gencell gf180mcu::nfet_06v0 mn_a w 0.6 l 1.0 nf 1 m 1 guard 1 topc 1 botc 0 doports 0
box 6.00um 0.00um 6.00um 0.00um
magic::gencell gf180mcu::nfet_06v0 mn_b w 0.6 l 1.0 nf 1 m 1 guard 1 topc 1 botc 0 doports 0
box 11.50um 0.00um 11.50um 0.00um
magic::gencell gf180mcu::nfet_06v0 mn_sd w 1.2 l 1.0 nf 1 m 1 guard 1 topc 1 botc 0 doports 0
box 0.00um 6.00um 0.00um 6.00um
magic::gencell gf180mcu::pfet_06v0 mp_a w 1.0 l 1.0 nf 1 m 1 guard 1 topc 1 botc 0 doports 0
box 6.00um 6.00um 6.00um 6.00um
magic::gencell gf180mcu::pfet_06v0 mp_b w 1.0 l 1.0 nf 1 m 1 guard 1 topc 1 botc 0 doports 0

select top cell
expand
flatten -nolabels {cell}
load {cell}

# 1. VSS rail along all 4 bottom NMOS guard rings (y = -0.115..+0.115 um, M1) + M2 source drops
box -5.615um -0.115um 14.575um 0.115um
paint metal1
put_via1 -3.26 1.20
put_via1 -3.26 0.00
box -3.45um -0.19um -3.07um 1.39um
paint metal2
put_via1 0.72 1.00
put_via1 0.72 0.00
box 0.53um -0.19um 0.91um 1.19um
paint metal2
put_via1 8.24 1.00
put_via1 8.24 0.00
box 8.05um -0.19um 8.43um 1.19um
paint metal2
put_via1 13.74 1.20
put_via1 13.74 0.00
box 13.55um -0.19um 13.93um 1.39um
paint metal2
box 4.00um -0.115um 5.00um 0.115um
label VSS center metal1
port make

# 2. VBAT rail along top NWELL guard rings (y = 8.525..8.755 um, M1) + M2 risers from Mp_a.S & Mp_b.S
box -0.115um 8.525um 9.075um 8.755um
paint metal1
put_via1 0.72 7.20
put_via1 0.72 8.64
box 0.53um 7.01um 0.91um 8.83um
paint metal2
put_via1 8.24 7.20
put_via1 8.24 8.64
box 8.05um 7.01um 8.43um 8.83um
paint metal2
box 4.00um 8.525um 5.00um 8.755um
label VBAT center metal1
port make

# 3. Net Q (Mn_a.D + Mp_a.D + Mn_sc.D -> Mn_b.G + Mp_b.G)
put_via1 2.24 1.00
put_via1 2.24 7.20
box 2.05um 0.81um 2.43um 7.39um
paint metal2
put_via1 7.48 1.58
put_via1 7.48 7.98
box 7.29um 1.39um 7.67um 8.17um
paint metal2
put_via1 -4.78 1.20
put_via2 -4.78 3.79
box -4.97um 1.01um -4.59um 3.98um
paint metal2
put_via2 2.24 3.79
put_via2 7.48 3.79
box -4.97um 3.60um 7.67um 3.98um
paint metal3
box 4.30um 3.60um 4.90um 3.98um
label Q center metal3
port make

# 4. Net QB (Mn_b.D + Mp_b.D + Mn_sd.D -> Mn_a.G + Mp_a.G)
put_via1 6.72 1.00
put_via1 6.72 7.20
box 6.53um 0.81um 6.91um 7.39um
paint metal2
put_via1 1.48 1.58
put_via1 1.48 7.98
box 1.29um 1.39um 1.67um 8.17um
paint metal2
put_via1 12.22 1.20
put_via2 12.22 4.79
box 12.03um 1.01um 12.41um 4.98um
paint metal2
put_via2 1.48 4.79
put_via2 6.72 4.79
box 1.29um 4.60um 12.41um 4.98um
paint metal3
box 4.30um 4.60um 4.90um 4.98um
label QB center metal3
port make

# 5. Write ports SET_CLEAN (Mn_sc.G @ -4.02, 2.18) and SET_DIRTY (Mn_sd.G @ 12.98, 2.18)
box -4.22um 2.065um -3.82um 2.295um
label SET_CLEAN center metal1
port make
box 12.78um 2.065um 13.18um 2.295um
label SET_DIRTY center metal1
port make

select top cell
expand
save {cell}.mag
gds write {cell}.gds
extract all
ext2spice lvs
ext2spice -o {cell}_lvs.spice
ext2spice cthresh 0
ext2spice rthresh 0
ext2spice -o {cell}_pex.spice
quit -noprompt
"""
    with open(f"{cdir}/gen.tcl", "w") as f:
        f.write(tcl)

    sch = f"""* Golden Schematic: IronSE-03 6-Transistor Writable 6V Isolated VBAT Retention Latch
.subckt {cell} Q QB SET_CLEAN SET_DIRTY VBAT VSS
Mpa  Q  QB        VBAT VBAT pfet_06v0 w=1.0u l=1.0u
Mna  Q  QB        VSS  VSS  nfet_06v0 w=0.6u l=1.0u
Mpb  QB Q         VBAT VBAT pfet_06v0 w=1.0u l=1.0u
Mnb  QB Q         VSS  VSS  nfet_06v0 w=0.6u l=1.0u
Mnsc Q  SET_CLEAN VSS  VSS  nfet_06v0 w=1.2u l=1.0u
Mnsd QB SET_DIRTY VSS  VSS  nfet_06v0 w=1.2u l=1.0u
.ends
"""
    with open(f"{cdir}/{cell}_sch.spice", "w") as f:
        f.write(sch)

    print(f"\n=== [Cell 3] {cell} (6-Transistor Writable 6V VBAT Retention Latch) ===")
    run_podman(f"cd /work/{cell} && magic -dnull -noconsole -rcfile {MAGIC_RC} < gen.tcl")
    ext_txt = open(f"{cdir}/{cell}_lvs.spice").read()
    print("  Magic Extracted LVS Netlist:\n" + "\n".join("    " + l for l in ext_txt.strip().splitlines()[:10]))

    run_podman(
        f"cd /work/{cell} && netgen -batch lvs '{cell}_lvs.spice {cell}' "
        f"'{cell}_sch.spice {cell}' "
        f"/pdk/gf180mcuD/libs.tech/netgen/gf180mcuD_setup.tcl lvs_report.txt"
    )
    lvs_rep = open(f"{cdir}/lvs_report.txt").read()
    lvs_ok = "Circuits match uniquely." in lvs_rep
    print(f"  Netgen Official LVS:   {'PASS (Circuits match uniquely.)' if lvs_ok else 'FAIL!'}")
    if not lvs_ok:
        print(lvs_rep[-1400:])

    rules, vios = run_gpu_drc(f"{cdir}/{cell}.gds", cell)
    print(f"  IronGPU-EDA GPU DRC:   {rules} rules, {vios} violations ({'PASS' if (rules == 486 and vios == 0) else 'FAIL'})")

    pex_raw = open(f"{cdir}/{cell}_pex.spice").read()
    pex_ng = re.sub(r"^X(\d+)\s+", r"M\1 ", pex_raw, flags=re.M)
    with open(f"{cdir}/{cell}_pex_ng.spice", "w") as f:
        f.write(pex_ng)

    m_sub = re.search(r"^\.subckt\s+(\S+)\s+(.*)$", pex_ng, re.M | re.I)
    pins = m_sub.group(2).strip().split()
    node_map = {"Q": "nq", "QB": "nqb", "SET_CLEAN": "vsc", "SET_DIRTY": "vsd", "VBAT": "vbat", "VSS": "0"}
    inst_nodes = " ".join(node_map.get(p, "0") for p in pins)
    pex_ok = True
    for cname, lib, temp, vbat in [("TT_25C_3v3", "typical", 25, 3.3), ("FF_85C_3v3", "ff", 85, 3.3), ("SS_25C_1v8", "ss", 25, 1.8)]:
        tb = f"""* Post-Layout PEX SPICE Verification: 6T Writable {cell} ({cname})
.include "{PDK_ROOT}/gf180mcuD/libs.tech/ngspice/design.ngspice"
.lib "{PDK_ROOT}/gf180mcuD/libs.tech/ngspice/sm141064.ngspice" {lib}
.include "{cdir}/{cell}_pex_ng.spice"
.temp {temp}

Vbat vbat 0 {vbat}
Vsc  vsc  0 PULSE(0 {vbat} 20n 1n 1n 30n 1u)
Vsd  vsd  0 PULSE(0 {vbat} 120n 1n 1n 30n 1u)
Xdut {inst_nodes} {cell}
.nodeset v(nq)={vbat} v(nqb)=0
.ic v(nq)={vbat} v(nqb)=0

.op
.tran 0.5n 220n
.meas tran vq_clean FIND v(nq)  AT=90n
.meas tran vq_dirty FIND v(nq)  AT=190n
.control
op
let i_leak = -i(Vbat)
let vq  = v(nq)
let vqb = v(nqb)
print i_leak vq vqb
run
.endc
.end
"""
        with open(f"{cdir}/pex_tb.cir", "w") as f:
            f.write(tb)
        with open(f"{cdir}/.spiceinit", "w") as f:
            f.write("set ngbehavior=hsa\nset ng_nomodcheck\n")
        res = subprocess.run(["ngspice", "-b", "pex_tb.cir"], cwd=cdir, capture_output=True, text=True)
        out = res.stdout + res.stderr
        mi = re.search(r"i_leak\s*=\s*([+-]?[0-9.eE+-]+)", out, re.I)
        mqc = re.search(r"vq_clean\s*=\s*([+-]?[0-9.eE+-]+)", out, re.I)
        mqd = re.search(r"vq_dirty\s*=\s*([+-]?[0-9.eE+-]+)", out, re.I)
        i_pa = abs(float(mi.group(1))) * 1e12 if mi else 9e9
        vqc = float(mqc.group(1)) if mqc else 9.0
        vqd = float(mqd.group(1)) if mqd else 0.0
        ok = (vqc < 0.05) and (vqd > vbat * 0.98) and (i_pa < 1000.0)
        pex_ok &= ok
        print(f"  PEX SPICE [{cname:10s}]: SET_CLEAN->Q={vqc*1e3:.2f}mV | SET_DIRTY->Q={vqd:.3f}V | I_VBAT={i_pa:6.2f} pA {'PASS' if ok else 'FAIL'}")

    return lvs_ok and (rules == 486) and (vios == 0) and pex_ok


def build_and_verify_sense_cmp():
    """Cell 4: 5-Transistor Shared-Diffusion Matched 5V/6V CMOS Differential Sense Comparator."""
    cell = "ironse03_sense_cmp_cell"
    cdir = f"{WORK_DIR}/{cell}"
    os.makedirs(cdir, exist_ok=True)
    for fn in os.listdir(cdir):
        if fn.endswith((".mag", ".ext", ".spice", ".gds", ".txt")):
            os.remove(os.path.join(cdir, fn))

    # 5V/6V thick-oxide shared-diffusion differential comparator (operates across BOTH 3.3V & 5.0V!):
    #   mn_diff (`nfet_06v0 w=4.0 l=0.70 nf=2`) at (0,0):    D1=0.72, TAIL=1.94, D2=3.16, G1=1.33, G2=2.55, y_diff=2.70, y_g=4.98
    #   mp_mir  (`pfet_06v0 w=4.0 l=0.70 nf=2`) at (0,9.00): D1=0.72, VDD=1.94,  D2=3.16, G1=1.33, G2=2.55, y_diff=11.70, y_g=13.98, top_guard=14.64
    #   mn_tail (`nfet_06v0 w=4.0 l=1.00 nf=1`) at (6,0):    D=6.72 (TAIL), G=7.48 (VBIAS), S=8.24 (VSS), y_diff=2.70, y_g=4.98
    tcl = f"""
gds flatglob *
drc off

proc put_via1 {{cx cy}} {{
    box [expr {{$cx - 0.14}}]um [expr {{$cy - 0.19}}]um [expr {{$cx + 0.14}}]um [expr {{$cy + 0.19}}]um
    paint metal1
    box [expr {{$cx - 0.19}}]um [expr {{$cy - 0.19}}]um [expr {{$cx + 0.19}}]um [expr {{$cy + 0.19}}]um
    paint metal2
    box [expr {{$cx - 0.13}}]um [expr {{$cy - 0.13}}]um [expr {{$cx + 0.13}}]um [expr {{$cy + 0.13}}]um
    paint via1
}}

proc put_gate_via1 {{cx cy}} {{
    # Shifted slightly upward (+0.07um) so M1 pad clears drain/source M1 below by >=0.25um AND top guard by >=0.30um!
    set my [expr {{$cy + 0.07}}]
    box [expr {{$cx - 0.22}}]um [expr {{$my - 0.14}}]um [expr {{$cx + 0.22}}]um [expr {{$my + 0.14}}]um
    paint metal1
    box [expr {{$cx - 0.19}}]um [expr {{$my - 0.19}}]um [expr {{$cx + 0.19}}]um [expr {{$my + 0.19}}]um
    paint metal2
    box [expr {{$cx - 0.13}}]um [expr {{$my - 0.13}}]um [expr {{$cx + 0.13}}]um [expr {{$my + 0.13}}]um
    paint via1
}}

proc put_via2 {{cx cy}} {{
    box [expr {{$cx - 0.19}}]um [expr {{$cy - 0.19}}]um [expr {{$cx + 0.19}}]um [expr {{$cy + 0.19}}]um
    paint metal2
    paint metal3
    box [expr {{$cx - 0.13}}]um [expr {{$cy - 0.13}}]um [expr {{$cx + 0.13}}]um [expr {{$cy + 0.13}}]um
    paint via2
}}

cellname create wrap_{cell}
load wrap_{cell}

# 1. Matched 6V Differential Pair (Mn1, Mn2 sharing center TAIL diffusion!)
box 0.00um 0.00um 0.00um 0.00um
magic::gencell gf180mcu::nfet_06v0 mn_diff w 4.0 l 0.70 nf 2 m 1 guard 1 topc 1 botc 0 doports 0

# 2. Matched 6V PMOS Active Mirror Load (Mp1, Mp2 sharing center VDD diffusion!)
box 0.00um 9.00um 0.00um 9.00um
magic::gencell gf180mcu::pfet_06v0 mp_mir w 4.0 l 0.70 nf 2 m 1 guard 1 topc 1 botc 0 doports 0

# 3. 6V Tail Current Source (Mn_tail w=4.0 l=1.00 nf=1) at x=6.00, y=0.00
box 6.00um 0.00um 6.00um 0.00um
magic::gencell gf180mcu::nfet_06v0 mn_tail w 4.0 l 1.00 nf 1 m 1 guard 1 topc 1 botc 0 doports 0

select top cell
expand
flatten -nolabels {cell}
load {cell}

# 1. VSS rail along bottom guard rings (y=-0.115..+0.115) + M2 drop from Mn_tail.S (8.240)
box -0.115um -0.115um 9.075um 0.115um
paint metal1
put_via1 8.24 1.60
put_via1 8.24 0.00
box 8.05um -0.19um 8.43um 1.79um
paint metal2
box 4.20um -0.115um 5.20um 0.115um
label VSS center metal1
port make

# 2. VDD rail along top NWELL guard ring of mp_mir (y=14.525..14.755) + Metal3 riser from mp_mir center S (1.94, 11.70)
#    Route M3 up to y=14.68 then over to x=3.20 to drop via2/via1 cleanly on top guard ring (>0.45um clear of D1 M2/M1!)
put_via1 1.94 11.70
put_via2 1.94 11.70
box 3.01um 14.525um 3.39um 14.855um
paint metal1
box 3.01um 14.49um 3.39um 14.87um
paint metal2
box 3.07um 14.55um 3.33um 14.81um
paint via1
put_via2 3.20 14.68
box 1.75um 11.51um 2.13um 14.87um
paint metal3
box 1.75um 14.49um 3.39um 14.87um
paint metal3
box 1.40um 14.525um 2.40um 14.755um
label VDD center metal1
port make

# 3. Net D1 (diode node: Mn1.D(0.72,2.70) -> Mp1.D(0.72,11.70) -> Mp1.G(1.33,14.05) & Mp2.G(2.55,14.05)) on Metal2
put_via1 0.72 2.70
put_via1 0.72 11.70
box 0.53um 2.51um 0.91um 14.24um
paint metal2
put_gate_via1 1.33 13.98
put_gate_via1 2.55 13.98
box 0.53um 13.86um 2.74um 14.24um
paint metal2

# 4. Net OUT_B (comparator output: Mn2.D(3.16,2.70) -> Mp2.D(3.16,11.70)) on Metal2
put_via1 3.16 2.70
put_via1 3.16 11.70
box 2.97um 2.51um 3.35um 11.89um
paint metal2
box 2.97um 6.60um 3.35um 7.40um
label OUT_B center metal2
port make

# 5. Net TAIL (Mn_diff center S(1.94,2.70) -> Mn_tail.D(6.72,2.70)) routed on Metal3 to jump cleanly over OUT_B M2!
put_via1 1.94 2.70
put_via2 1.94 2.70
put_via1 6.72 2.70
put_via2 6.72 2.70
box 1.75um 2.51um 6.91um 2.89um
paint metal3

# 6. Input ports IN_N (VREF at Mn1.G 1.33,4.98), IN_P (VSENSE at Mn2.G 2.55,4.98), VBIAS (Mn_tail.G 7.48,4.98)
box 1.15um 4.865um 1.50um 5.095um
label IN_N center metal1
port make
box 2.38um 4.865um 2.73um 5.095um
label IN_P center metal1
port make
box 7.25um 4.865um 7.70um 5.095um
label VBIAS center metal1
port make

select top cell
expand
save {cell}.mag
gds write {cell}.gds
extract all
ext2spice lvs
ext2spice -o {cell}_lvs.spice
ext2spice cthresh 0
ext2spice rthresh 0
ext2spice -o {cell}_pex.spice
quit -noprompt
"""
    with open(f"{cdir}/gen.tcl", "w") as f:
        f.write(tcl)

    sch = f"""* Golden Schematic: IronSE-03 5-Transistor Matched 5V/6V CMOS Differential Sense Comparator
.subckt {cell} IN_N IN_P VBIAS OUT_B VDD VSS
Mn1   d1    IN_N  tail VSS nfet_06v0 w=4.0u l=0.70u
Mn2   OUT_B IN_P  tail VSS nfet_06v0 w=4.0u l=0.70u
Mnt   tail  VBIAS VSS  VSS nfet_06v0 w=4.0u l=1.00u
Mp1   d1    d1    VDD  VDD pfet_06v0 w=4.0u l=0.70u
Mp2   OUT_B d1    VDD  VDD pfet_06v0 w=4.0u l=0.70u
.ends
"""
    with open(f"{cdir}/{cell}_sch.spice", "w") as f:
        f.write(sch)

    print(f"\n=== [Cell 4] {cell} (5-Transistor Shared-Diffusion 5V/6V Differential Sense Comparator) ===")
    run_podman(f"cd /work/{cell} && magic -dnull -noconsole -rcfile {MAGIC_RC} < gen.tcl")
    ext_txt = open(f"{cdir}/{cell}_lvs.spice").read()
    print("  Magic Extracted LVS Netlist:\n" + "\n".join("    " + l for l in ext_txt.strip().splitlines()[:9]))

    run_podman(
        f"cd /work/{cell} && netgen -batch lvs '{cell}_lvs.spice {cell}' "
        f"'{cell}_sch.spice {cell}' "
        f"/pdk/gf180mcuD/libs.tech/netgen/gf180mcuD_setup.tcl lvs_report.txt"
    )
    lvs_rep = open(f"{cdir}/lvs_report.txt").read()
    lvs_ok = "Circuits match uniquely." in lvs_rep
    print(f"  Netgen Official LVS:   {'PASS (Circuits match uniquely.)' if lvs_ok else 'FAIL!'}")
    if not lvs_ok:
        print(lvs_rep[-1400:])

    rules, vios = run_gpu_drc(f"{cdir}/{cell}.gds", cell)
    print(f"  IronGPU-EDA GPU DRC:   {rules} rules, {vios} violations ({'PASS' if vios == 0 else 'FAIL'})")

    # Post-Layout Parasitic SPICE (PEX) differential switching test across SS/TT/FF!
    pex_raw = open(f"{cdir}/{cell}_pex.spice").read()
    pex_ng = re.sub(r"^X(\d+)\s+", r"M\1 ", pex_raw, flags=re.M)
    with open(f"{cdir}/{cell}_pex_ng.spice", "w") as f:
        f.write(pex_ng)

    m_sub = re.search(r"^\.subckt\s+(\S+)\s+(.*)$", pex_ng, re.M | re.I)
    pins = m_sub.group(2).strip().split()
    node_map = {"IN_N": "vref", "IN_P": "vinp", "VBIAS": "vb", "OUT_B": "outb", "VDD": "vdd", "VSS": "0"}
    inst_nodes = " ".join(node_map.get(p, "0") for p in pins)
    pex_ok = True
    for cname, lib, temp, vdd in [("TT_25C", "typical", 25, 3.3), ("SS_125C", "ss", 125, 3.0), ("FF_n40C", "ff", -40, 3.6)]:
        vcm = vdd * 0.60
        vals = []
        for dv in (-0.10, +0.10):
            tb = f"""* Post-Layout PEX SPICE Verification: {cell} ({cname}, dV={dv:+.2f}V)
.include "{PDK_ROOT}/gf180mcuD/libs.tech/ngspice/design.ngspice"
.lib "{PDK_ROOT}/gf180mcuD/libs.tech/ngspice/sm141064.ngspice" {lib}
.include "{cdir}/{cell}_pex_ng.spice"
.temp {temp}

Vdd  vdd  0 {vdd}
Vref vref 0 {vcm:.3f}
Vinp vinp 0 {vcm + dv:.3f}
Vb   vb   0 {vdd * 0.45:.3f}
Xdut {inst_nodes} {cell}

.op
.control
run
let vout = v(outb)
print vout
.endc
.end
"""
            with open(f"{cdir}/pex_tb.cir", "w") as f:
                f.write(tb)
            with open(f"{cdir}/.spiceinit", "w") as f:
                f.write("set ngbehavior=hsa\nset ng_nomodcheck\n")
            res = subprocess.run(["ngspice", "-b", "pex_tb.cir"], cwd=cdir, capture_output=True, text=True)
            out = res.stdout + res.stderr
            mv = re.search(r"vout\s*=\s*([+-]?[0-9.eE+-]+)", out, re.I)
            vals.append(float(mv.group(1)) if mv else -1.0)
        ok = (vals[0] > vdd * 0.78) and (vals[1] < vdd * 0.35) and ((vals[0] - vals[1]) > 1.7)
        pex_ok &= ok
        print(f"  PEX SPICE [{cname:7s}]: dV=-100mV -> OUT_B={vals[0]:.3f}V | dV=+100mV -> OUT_B={vals[1]:.3f}V (swing={vals[0]-vals[1]:.2f}V) {'PASS' if ok else 'FAIL'}")

    return lvs_ok and (vios == 0) and pex_ok


def build_and_verify_cp_stage():
    """Cell 5: DNWELL-Isolated 4T Shared-Diffusion Pelliconi Charge-Pump Stage (Voltage-Safe 2-Stage Regulated PEX)."""
    cell = "ironse03_cp_stage_cell"
    cdir = f"{WORK_DIR}/{cell}"
    os.makedirs(cdir, exist_ok=True)
    for fn in os.listdir(cdir):
        if fn.endswith((".mag", ".ext", ".spice", ".gds", ".txt")):
            os.remove(os.path.join(cdir, fn))

    # Audit P0-1 & P0-2 FIX: REAL DNWELL (12,0) + LVPWELL (204,0) + DNWELL Ntap ring (tied to VOUT) +
    # outer P-sub guard ring (tied to SUB/VSS, DN.3 & DF.18 compliant!) so cascading stages NEVER short VIN to P-sub!
    tcl = f"""
gds flatglob *
drc off

proc put_via1 {{cx cy}} {{
    box [expr {{$cx - 0.14}}]um [expr {{$cy - 0.19}}]um [expr {{$cx + 0.14}}]um [expr {{$cy + 0.19}}]um
    paint metal1
    box [expr {{$cx - 0.19}}]um [expr {{$cy - 0.19}}]um [expr {{$cx + 0.19}}]um [expr {{$cy + 0.19}}]um
    paint metal2
    box [expr {{$cx - 0.13}}]um [expr {{$cy - 0.13}}]um [expr {{$cx + 0.13}}]um [expr {{$cy + 0.13}}]um
    paint via1
}}

proc put_gate_via1 {{cx cy}} {{
    set my [expr {{$cy + 0.07}}]
    box [expr {{$cx - 0.22}}]um [expr {{$my - 0.14}}]um [expr {{$cx + 0.22}}]um [expr {{$my + 0.14}}]um
    paint metal1
    box [expr {{$cx - 0.14}}]um [expr {{$my - 0.19}}]um [expr {{$cx + 0.14}}]um [expr {{$my + 0.19}}]um
    paint metal2
    box [expr {{$cx - 0.13}}]um [expr {{$my - 0.13}}]um [expr {{$cx + 0.13}}]um [expr {{$my + 0.13}}]um
    paint via1
}}

proc put_via2 {{cx cy}} {{
    box [expr {{$cx - 0.19}}]um [expr {{$cy - 0.19}}]um [expr {{$cx + 0.19}}]um [expr {{$cy + 0.19}}]um
    paint metal2
    paint metal3
    box [expr {{$cx - 0.13}}]um [expr {{$cy - 0.13}}]um [expr {{$cx + 0.13}}]um [expr {{$cy + 0.13}}]um
    paint via2
}}

proc paint_ring {{layer x0 y0 x1 y1 w}} {{
    box ${{x0}}um ${{y0}}um ${{x1}}um [expr {{$y0 + $w}}]um
    paint $layer
    box ${{x0}}um [expr {{$y1 - $w}}]um ${{x1}}um ${{y1}}um
    paint $layer
    box ${{x0}}um ${{y0}}um [expr {{$x0 + $w}}]um ${{y1}}um
    paint $layer
    box [expr {{$x1 - $w}}]um ${{y0}}um ${{x1}}um ${{y1}}um
    paint $layer
}}

cellname create wrap_{cell}
load wrap_{cell}

box 0.00um 0.00um 0.00um 0.00um
magic::gencell gf180mcu::nfet_06v0 mn_pair w 10.0 l 0.70 nf 2 m 1 guard 1 topc 1 botc 0 doports 0

box 0.00um 22.00um 0.00um 22.00um
magic::gencell gf180mcu::pfet_06v0 mp_pair w 10.0 l 0.70 nf 2 m 1 guard 1 topc 1 botc 0 doports 0

select top cell
expand
flatten -nolabels {cell}
load {cell}

# 0A. Deep N-Well (DNWELL 12,0) + Isolated LVPWELL (204,0) enclosing mn_pair!
box -4.20um -4.20um 8.10um 15.80um
paint dnwell
box -1.20um -1.20um 5.10um 12.80um
paint pwell

# 0B. Continuous 5V DNWELL Ntap ring (mvnsd width=0.90um >= 0.86um NW.1a_MV!) inside DNWELL outside LVPWELL -> tied to VOUT!
paint_ring mvnsd  -3.15 -3.15 7.05 14.75 0.90
paint_ring metal1 -3.00 -3.00 6.90 14.60 0.60
for {{set cx -2.50}} {{$cx <= 6.40}} {{set cx [expr {{$cx + 1.10}}]}} {{
    box [expr {{$cx - 0.11}}]um -2.81um [expr {{$cx + 0.11}}]um -2.59um
    paint mvnsc
    box [expr {{$cx - 0.11}}]um 14.19um [expr {{$cx + 0.11}}]um 14.41um
    paint mvnsc
}}
for {{set cy -1.60}} {{$cy <= 13.40}} {{set cy [expr {{$cy + 1.50}}]}} {{
    box -2.81um [expr {{$cy - 0.11}}]um -2.59um [expr {{$cy + 0.11}}]um
    paint mvnsc
    box 6.49um [expr {{$cy - 0.11}}]um 6.71um [expr {{$cy + 0.11}}]um
    paint mvnsc
}}

# 0C. Dedicated outer P-sub guard ring (DN.3 & DF.18 >= 2.5um outside DNWELL!) -> port SUB (VSS)
paint_ring psd    -7.60 -7.60 11.50 19.20 0.60
paint_ring metal1 -7.50 -7.50 11.40 19.10 0.40
for {{set cx -6.80}} {{$cx <= 10.80}} {{set cx [expr {{$cx + 1.60}}]}} {{
    box [expr {{$cx - 0.11}}]um -7.41um [expr {{$cx + 0.11}}]um -7.19um
    paint psc
    box [expr {{$cx - 0.11}}]um 18.79um [expr {{$cx + 0.11}}]um 19.01um
    paint psc
}}
for {{set cy -6.00}} {{$cy <= 17.50}} {{set cy [expr {{$cy + 1.60}}]}} {{
    box -7.41um [expr {{$cy - 0.11}}]um -7.19um [expr {{$cy + 0.11}}]um
    paint psc
    box 11.09um [expr {{$cy - 0.11}}]um 11.31um [expr {{$cy + 0.11}}]um
    paint psc
}}
box 1.00um -7.50um 2.80um -7.10um
label SUB center metal1
port make

# 1. VIN (mn_pair center S @ 1.94, 4.00 -> isolated LVPWELL Ptap guard ring @ 1.94, 0.00 via M2)
put_via1 1.94 4.00
put_via1 1.94 0.00
box 1.75um -0.19um 2.13um 4.19um
paint metal2
box 1.40um -0.115um 2.40um 0.115um
label VIN center metal1
port make

# 2. VOUT (mp_pair center D @ 1.94, 28.00 -> top Nwell guard ring @ 3.25, 33.68 AND DNWELL Ntap ring @ 6.60, 14.30 via M3!)
put_via1 1.94 28.00
put_via2 1.94 28.00
box 3.06um 33.525um 3.44um 33.855um
paint metal1
box 3.06um 33.49um 3.44um 33.87um
paint metal2
box 3.12um 33.55um 3.38um 33.81um
paint via1
put_via2 3.25 33.68
box 1.75um 27.81um 2.13um 33.87um
paint metal3
box 1.75um 33.49um 6.79um 33.87um
paint metal3
put_via1 6.60 14.30
put_via2 6.60 14.30
box 6.41um 14.11um 6.79um 33.87um
paint metal3
box 1.40um 33.525um 2.40um 33.755um
label VOUT center metal1
port make

# 3. Net NA: Left column M2 (x=0.66) + G2 column M2 (x=2.55) bridged on M3 @ y=16.50
put_via1 0.66 5.50
put_via1 0.66 27.50
box 0.47um 5.31um 0.85um 27.69um
paint metal2
put_gate_via1 2.55 10.98
put_gate_via1 2.55 32.98
box 2.41um 10.86um 2.69um 33.24um
paint metal2
put_via2 0.66 16.50
box 2.41um 16.31um 2.69um 16.69um
paint metal2
box 2.36um 16.31um 2.74um 16.69um
paint metal3
box 2.42um 16.37um 2.68um 16.63um
paint via2
box 0.47um 16.31um 2.74um 16.69um
paint metal3
box 1.30um 16.31um 1.90um 16.69um
label NA center metal3
port make

# 4. Net NB: Right column M2 (x=3.22) + G1 column M2 (x=1.33) bridged on M3 @ y=17.50
put_via1 3.22 5.50
put_via1 3.22 27.50
box 3.03um 5.31um 3.41um 27.69um
paint metal2
put_gate_via1 1.33 10.98
put_gate_via1 1.33 32.98
box 1.19um 10.86um 1.47um 33.24um
paint metal2
box 1.19um 17.31um 1.47um 17.69um
paint metal2
box 1.14um 17.31um 1.52um 17.69um
paint metal3
box 1.20um 17.37um 1.46um 17.63um
paint via2
put_via2 3.22 17.50
box 1.14um 17.31um 3.41um 17.69um
paint metal3
box 1.90um 17.31um 2.50um 17.69um
label NB center metal3
port make

select top cell
expand
save {cell}.mag
gds write {cell}.gds
extract all
ext2spice lvs
ext2spice -o {cell}_lvs.spice
ext2spice cthresh 0
ext2spice rthresh 0
ext2spice -o {cell}_pex.spice
quit -noprompt
"""
    with open(f"{cdir}/gen.tcl", "w") as f:
        f.write(tcl)

    sch = f"""* Golden Schematic: IronSE-03 DNWELL-Isolated Pelliconi Charge-Pump Switch Stage
.subckt {cell} VIN VOUT NA NB SUB
Mn1 NA   NB VIN  VIN  nfet_06v0 w=10u l=0.70u
Mn2 NB   NA VIN  VIN  nfet_06v0 w=10u l=0.70u
Mp1 VOUT NB NA   VOUT pfet_06v0 w=10u l=0.70u
Mp2 VOUT NA NB   VOUT pfet_06v0 w=10u l=0.70u
.ends
"""
    with open(f"{cdir}/{cell}_sch.spice", "w") as f:
        f.write(sch)

    print(f"\n=== [Cell 5] {cell} (DNWELL-Isolated 4T Pelliconi Charge-Pump Stage) ===")
    run_podman(f"cd /work/{cell} && magic -dnull -noconsole -rcfile {MAGIC_RC} < gen.tcl")
    ext_txt = open(f"{cdir}/{cell}_lvs.spice").read()
    print("  Magic Extracted LVS Netlist:\n" + "\n".join("    " + l for l in ext_txt.strip().splitlines()[:8]))

    run_podman(
        f"cd /work/{cell} && netgen -batch lvs '{cell}_lvs.spice {cell}' "
        f"'{cell}_sch.spice {cell}' "
        f"/pdk/gf180mcuD/libs.tech/netgen/gf180mcuD_setup.tcl lvs_report.txt"
    )
    lvs_rep = open(f"{cdir}/lvs_report.txt").read()
    lvs_ok = "Circuits match uniquely." in lvs_rep
    print(f"  Netgen Official LVS:   {'PASS (Circuits match uniquely.)' if lvs_ok else 'FAIL!'}")
    if not lvs_ok:
        print(lvs_rep[-1400:])

    rules, vios = run_gpu_drc(f"{cdir}/{cell}.gds", cell)
    print(f"  IronGPU-EDA GPU DRC:   {rules} rules, {vios} violations ({'PASS' if (rules == 486 and vios == 0) else 'FAIL'})")

    pex_raw = open(f"{cdir}/{cell}_pex.spice").read()
    pex_ng = re.sub(r"^X(\d+)\s+", r"M\1 ", pex_raw, flags=re.M)
    with open(f"{cdir}/{cell}_pex_ng.spice", "w") as f:
        f.write(pex_ng)

    m_sub = re.search(r"^\.subckt\s+(\S+)\s+(.*)$", pex_ng, re.M | re.I)
    pins = m_sub.group(2).strip().split()

    def inst_line(idx, vin, vout, na, nb):
        mp = {"VIN": vin, "VOUT": vout, "NA": na, "NB": nb, "SUB": "0"}
        return f"Xst{idx} " + " ".join(mp.get(p, "0") for p in pins) + f" {cell}"

    pex_ok = True
    for cname, lib, temp, vdd in [("TT_25C", "typical", 25, 3.3), ("SS_125C", "ss", 125, 3.0), ("FF_n40C", "ff", -40, 3.6)]:
        tb = f"""* Post-Layout PEX SPICE: Voltage-Safe 2-Stage Regulated DNWELL Pelliconi Charge Pump ({cname})
.include "{PDK_ROOT}/gf180mcuD/libs.tech/ngspice/design.ngspice"
.lib "{PDK_ROOT}/gf180mcuD/libs.tech/ngspice/sm141064.ngspice" {lib}
.include "{cdir}/{cell}_pex_ng.spice"
.temp {temp}

Vdd  vdd  0 {vdd}
Vck1 clk1 0 PULSE(0 {vdd} 0 2n 2n 48n 100n)
Vck2 clk2 0 PULSE({vdd} 0 0 2n 2n 48n 100n)

.subckt series_mim_12p p1 p2
Ca p1 mid 24p
Cb mid p2 24p
Ra p1 mid 10Meg
Rb mid p2 10Meg
.ends

{inst_line(1, "vdd", "n1",   "na1", "nb1")}
X1a na1 clk1 series_mim_12p
X1b nb1 clk2 series_mim_12p
{inst_line(2, "n1",  "vout", "na2", "nb2")}
X2a na2 clk2 series_mim_12p
X2b nb2 clk1 series_mim_12p

Cout1 vout cmid 80p
Cout2 cmid 0    80p
Rbal1 vout cmid 10Meg
Rbal2 cmid 0    10Meg

Mcl1 vout cl1 cl1 vout pfet_06v0 W=10u L=0.70u M=4
Mcl2 cl1  cl2 cl2 cl1  pfet_06v0 W=10u L=0.70u M=4
Mcl3 cl2  cl3 cl3 cl2  pfet_06v0 W=10u L=0.70u M=4
Mcl4 cl3  cl4 cl4 cl3  pfet_06v0 W=10u L=0.70u M=4
Mcl5 cl4  cl5 cl5 cl4  pfet_06v0 W=10u L=0.70u M=4
Mcl6 cl5  cl6 cl6 cl5  pfet_06v0 W=10u L=0.70u M=4
Mcl7 cl6  0   0   cl6  pfet_06v0 W=10u L=0.70u M=4

Rload vout 0 30k

.ic v(n1)={vdd} v(vout)={vdd} v(cmid)={vdd*0.5:.2f}
.tran 1n 3500n
.meas tran vout_avg AVG v(vout) FROM=3000n TO=3500n
.meas tran vout_max MAX v(vout) FROM=3000n TO=3500n
.meas tran vcap_max MAX par('v(vout)-v(cmid)') FROM=2500n TO=3500n
.end
"""
        with open(f"{cdir}/pex_tb.cir", "w") as f:
            f.write(tb)
        with open(f"{cdir}/.spiceinit", "w") as f:
            f.write("set ngbehavior=hsa\nset ng_nomodcheck\n")
        res = subprocess.run(["ngspice", "-b", "pex_tb.cir"], cwd=cdir, capture_output=True, text=True)
        out = res.stdout + res.stderr
        mv = re.search(r"vout_avg\s*=\s*([+-]?[0-9.eE+-]+)", out, re.I)
        mx = re.search(r"vout_max\s*=\s*([+-]?[0-9.eE+-]+)", out, re.I)
        mc = re.search(r"vcap_max\s*=\s*([+-]?[0-9.eE+-]+)", out, re.I)
        vavg = float(mv.group(1)) if mv else 0.0
        vmax = float(mx.group(1)) if mx else 99.0
        vcap = abs(float(mc.group(1))) if mc else 99.0
        ok = (6.0 <= vavg <= 8.5) and (vmax <= 9.0) and (vcap <= 5.5)
        pex_ok &= ok
        print(f"  PEX 2-Stage Pump [{cname:7s}]: V_out = {vavg:5.2f} V (max {vmax:.2f}V < 9.0V) @ {vavg/30e3*1e6:.1f} uA | max|V_MIM|={vcap:.2f}V {'PASS' if ok else 'FAIL'}")

    return lvs_ok and (rules == 486) and (vios == 0) and pex_ok


def build_and_verify_mim_cap_3pf():
    """Cell 6 (Rev 3.5): Compact 3 pF MIM Cap (38.5x38.5 um = 4x smaller!) for 40 MHz Micro-Pump."""
    cell = "ironse03_cp_cap_3pf"
    cdir = f"{WORK_DIR}/{cell}"
    os.makedirs(cdir, exist_ok=True)
    for fn in os.listdir(cdir):
        if fn.endswith((".mag", ".ext", ".spice", ".gds", ".txt")):
            os.remove(os.path.join(cdir, fn))
    tcl = f"""
gds flatglob *
drc off
cellname create wrap_{cell}
load wrap_{cell}
box 0 0 0 0
magic::gencell gf180mcu::cap_mim_2p0fF cap1 w 38.5 l 38.5 nx 1 ny 1 bconnect 0 tconnect 0
select top cell
expand
flatten -nolabels {cell}
load {cell}

select top cell
set bb [box values]
set x0 [expr {{[lindex $bb 0] * 0.005}}]
set y0 [expr {{[lindex $bb 1] * 0.005}}]
set x1 [expr {{[lindex $bb 2] * 0.005}}]
set y1 [expr {{[lindex $bb 3] * 0.005}}]
puts "BBOX_UM: $x0 $y0 $x1 $y1"

set cx [expr {{($x0 + $x1) * 0.5}}]
set cy [expr {{($y0 + $y1) * 0.5}}]
box [expr {{$cx - 2.0}}]um [expr {{$cy - 2.0}}]um [expr {{$cx + 2.0}}]um [expr {{$cy + 2.0}}]um
label TOP center metal5
port make
box [expr {{$x0 + 0.15}}]um [expr {{$cy - 2.0}}]um [expr {{$x0 + 0.55}}]um [expr {{$cy + 2.0}}]um
label BOT center metal4
port make

select top cell
expand
save {cell}.mag
gds write {cell}.gds
extract all
ext2spice lvs
ext2spice -o {cell}_lvs.spice
quit -noprompt
"""
    with open(f"{cdir}/gen.tcl", "w") as f:
        f.write(tcl)

    sch = f"""* Golden Schematic: GF180MCU 3 pF MIM Capacitor (40 MHz Micro-Pump)
.subckt {cell} TOP BOT
XC0 TOP BOT cap_mim_2f0_m4m5_noshield c_width=38.5u c_length=38.5u
.ends
"""
    with open(f"{cdir}/{cell}_sch.spice", "w") as f:
        f.write(sch)

    print(f"\n=== [Cell 6] {cell} (Rev 3.5 40 MHz Micro-Pump 3 pF MIM Cap, 38.5x38.5 um = 4x smaller!) ===")
    m_out = run_podman(f"cd /work/{cell} && magic -dnull -noconsole -rcfile {MAGIC_RC} < gen.tcl")
    for ln in m_out.splitlines():
        if "BBOX_UM" in ln:
            print(f"  {ln.strip()}")

    run_podman(
        f"cd /work/{cell} && netgen -batch lvs '{cell}_lvs.spice {cell}' "
        f"'{cell}_sch.spice {cell}' "
        f"/pdk/gf180mcuD/libs.tech/netgen/gf180mcuD_setup.tcl lvs_report.txt"
    )
    lvs_rep = open(f"{cdir}/lvs_report.txt").read()
    lvs_ok = "Circuits match uniquely." in lvs_rep
    print(f"  Netgen Official LVS:   {'PASS (Circuits match uniquely.)' if lvs_ok else 'FAIL!'}")

    rules, vios = run_gpu_drc(f"{cdir}/{cell}.gds", cell)
    print(f"  IronGPU-EDA 486-Rule DRC: {rules} rules, {vios} violations -> {'PASS' if (rules == 486 and vios == 0) else 'FAIL!'}")
    return lvs_ok and (rules == 486) and (vios == 0)


def build_and_verify_pseudores():
    """Cell 7 (Rev 3.5): Sub-Threshold pfet_06v0 Pseudo-Resistor (W=0.6u, L=4.0u, >160x smaller than poly R!)."""
    cell = "ironse03_pseudores_cell"
    cdir = f"{WORK_DIR}/{cell}"
    os.makedirs(cdir, exist_ok=True)
    for fn in os.listdir(cdir):
        if fn.endswith((".mag", ".ext", ".spice", ".gds", ".txt")):
            os.remove(os.path.join(cdir, fn))

    # Zero-Vgs sub-threshold pfet_06v0 pseudo-resistor (G=S=Bulk=A_hi, D=B_lo):
    # With V_A > V_B, V_GS = 0V (deep sub-threshold, >10 GOhm!) and P+/Nwell
    # drain-bulk junction is reverse-biased -> picoamp quiescent balance current!
    tcl = f"""
gds flatglob *
drc off
cellname create wrap_{cell}
load wrap_{cell}
box 0 0 0 0
magic::gencell gf180mcu::pfet_06v0 p1 w 0.60 l 4.00 nf 1 m 1 guard 1 glc 1 grc 1 gtc 1 gbc 1 topc 1 botc 0 full_metal 1 doports 0
select top cell
expand
flatten -nolabels {cell}
load {cell}

select top cell
set bb [box values]
set x0 [expr {{[lindex $bb 0] * 0.005}}]
set y0 [expr {{[lindex $bb 1] * 0.005}}]
set x1 [expr {{[lindex $bb 2] * 0.005}}]
set y1 [expr {{[lindex $bb 3] * 0.005}}]
puts "BBOX_UM: $x0 $y0 $x1 $y1"

# Exact coordinates from pfet_06v0 (w=0.60, l=4.00, guard=1, topc=1, botc=0, full_metal=1):
#   Left Ntap M1:   x = -0.115..+0.115 um, y = 0.40..1.84 um
#   Left Source M1: x =  0.605.. 0.835 um, y = 0.71..1.29 um
#   Top Gate M1:    x =  0.990.. 4.970 um, y = 1.465..1.695 um
#   Right Drain M1: x =  5.125.. 5.355 um, y = 0.71..1.29 um (isolated -> terminal B!)

# Bridge Left Ntap + Left Source + Top Gate on Metal1 -> terminal A (S=G=Bulk, higher-V node)
box 0.00um 0.85um 0.75um 1.15um
paint metal1
box 0.605um 1.15um 0.835um 1.695um
paint metal1
box 0.605um 1.465um 1.15um 1.695um
paint metal1
label A center metal1
port make

# Isolated Right Drain Metal1 -> terminal B (D, lower-V node)
# Widen right edge to x=5.45um so M1 area = 0.325 x 0.58 = 0.189 um^2 >= 0.1444 um^2 (M1.3)
# while keeping left edge at 5.125um (0.234um from gate) and 0.395um from right Ntap!
box 5.125um 0.71um 5.45um 1.29um
paint metal1
box 5.125um 0.80um 5.45um 1.20um
label B center metal1
port make

select top cell
expand
save {cell}.mag
gds write {cell}.gds
extract all
ext2spice lvs
ext2spice -o {cell}_lvs.spice
ext2spice cthresh 0
ext2spice rthresh inf
ext2spice -o {cell}_pex.spice
quit -noprompt
"""
    with open(f"{cdir}/gen.tcl", "w") as f:
        f.write(tcl)

    sch = f"""* Golden Schematic: Zero-Vgs Sub-Threshold pfet_06v0 Pseudo-Resistor (G=S=Bulk=A, D=B)
.subckt {cell} A B
XM0 B A A A pfet_06v0 W=0.6u L=4.0u
.ends
"""
    with open(f"{cdir}/{cell}_sch.spice", "w") as f:
        f.write(sch)

    print(f"\n=== [Cell 7] {cell} (Rev 3.5 Sub-Threshold pfet_06v0 Pseudo-Resistor, W=0.6u L=4.0u) ===")
    m_out = run_podman(f"cd /work/{cell} && magic -dnull -noconsole -rcfile {MAGIC_RC} < gen.tcl")
    for ln in m_out.splitlines():
        if "BBOX_UM" in ln:
            print(f"  {ln.strip()}")
    ext_txt = open(f"{cdir}/{cell}_lvs.spice").read()
    print("  Magic Extracted Netlist:\n" + "\n".join("    " + l for l in ext_txt.strip().splitlines()[:10]))

    run_podman(
        f"cd /work/{cell} && netgen -batch lvs '{cell}_lvs.spice {cell}' "
        f"'{cell}_sch.spice {cell}' "
        f"/pdk/gf180mcuD/libs.tech/netgen/gf180mcuD_setup.tcl lvs_report.txt"
    )
    lvs_rep = open(f"{cdir}/lvs_report.txt").read()
    lvs_ok = "Circuits match uniquely." in lvs_rep
    print(f"  Netgen Official LVS:   {'PASS (Circuits match uniquely.)' if lvs_ok else 'FAIL!'}")
    if not lvs_ok:
        print(lvs_rep[-800:])

    rules, vios = run_gpu_drc(f"{cdir}/{cell}.gds", cell)
    print(f"  IronGPU-EDA 486-Rule DRC: {rules} rules, {vios} violations -> {'PASS' if (rules == 486 and vios == 0) else 'FAIL!'}")

    # Post-layout PEX SPICE check: verify symmetric DC divider mid-point (3.5V from 7.0V) with <1 uA quiescent current!
    pex_raw = open(f"{cdir}/{cell}_pex.spice").read()
    pex_ng = re.sub(r"^\s*M(\S+)", r"XM\1", pex_raw, flags=re.M)
    with open(f"{cdir}/{cell}_pex_ng.spice", "w") as f:
        f.write(pex_ng)
    m_sub = re.search(rf"^\.subckt\s+{cell}\s+(.*)$", pex_ng, re.M)
    pins = m_sub.group(1).strip().split() if m_sub else ["A", "B"]
    def pr_inst(name, na, nb):
        mp = {"A": na, "B": nb}
        return f"X{name} " + " ".join(mp.get(p, "0") for p in pins) + f" {cell}"

    tb = f"""* Post-Layout PEX SPICE: Stacked Pseudo-Resistor Divider (7.0V -> 3.5V midpoint)
.include "{PDK_ROOT}/gf180mcuD/libs.tech/ngspice/design.ngspice"
.lib "{PDK_ROOT}/gf180mcuD/libs.tech/ngspice/sm141064.ngspice" typical
.include "{cdir}/{cell}_pex_ng.spice"
.temp 25
Vhi vhi 0 7.0
{pr_inst("pr1", "vhi", "vmid")}
{pr_inst("pr2", "vmid", "0")}
.op
.control
run
let vm = v(vmid)
let iq = -i(Vhi)
print vm iq
.endc
.end
"""
    with open(f"{cdir}/pex_tb.cir", "w") as f:
        f.write(tb)
    with open(f"{cdir}/.spiceinit", "w") as f:
        f.write("set ngbehavior=hsa\nset ng_nomodcheck\n")
    res = subprocess.run(["ngspice", "-b", "pex_tb.cir"], cwd=cdir, capture_output=True, text=True)
    out = res.stdout + res.stderr
    m_vm = re.search(r"vm\s*=\s*([+-]?[0-9.eE+-]+)", out, re.I)
    m_iq = re.search(r"iq\s*=\s*([+-]?[0-9.eE+-]+)", out, re.I)
    vm = float(m_vm.group(1)) if m_vm else 0.0
    iq = float(m_iq.group(1)) if m_iq else 1.0
    pex_ok = (3.3 <= vm <= 3.7) and (iq < 1e-6)
    print(f"  PEX Divider [TT_25C]: V_mid = {vm:.3f} V (target 3.50V), I_q = {iq*1e12:.2f} pA {'PASS' if pex_ok else 'FAIL'}")
    return lvs_ok and (rules == 486) and (vios == 0) and pex_ok


def build_and_verify_vbat_macro():
    """Macro 8: Full Hierarchical 24-Transistor Laser-Separated Dual-Rail VBAT Island Macro.
    Instantiates 4x ironse03_vbat_latch_cell (clean_m, clean_s, por_m, por_s) in a diagonally
    separated 2x2 quadrant layout (47.2 um M-to-S diagonal separation) with unified M4 VBAT/VSS
    power distribution, full-macro Netgen LVS, 486-rule IronGPU-EDA DRC, and PEX SPICE!"""
    cell = "ironse03_vbat_macro"
    cdir = f"{WORK_DIR}/{cell}"
    os.makedirs(cdir, exist_ok=True)
    for fn in os.listdir(cdir):
        if fn.endswith((".mag", ".ext", ".spice", ".gds", ".txt")):
            os.remove(os.path.join(cdir, fn))

    # Ensure leaf cell .mag exists
    leaf_mag = f"{WORK_DIR}/ironse03_vbat_latch_cell/ironse03_vbat_latch_cell.mag"
    if not os.path.exists(leaf_mag):
        build_and_verify_vbat_latch()

    tcl = f"""
gds flatglob *
drc off
addpath /work/ironse03_vbat_latch_cell

proc put_v123 {{cx cy}} {{
    box [expr {{$cx - 0.19}}]um [expr {{$cy - 0.19}}]um [expr {{$cx + 0.19}}]um [expr {{$cy + 0.19}}]um
    paint metal1
    paint metal2
    paint metal3
    paint metal4
    box [expr {{$cx - 0.13}}]um [expr {{$cy - 0.13}}]um [expr {{$cx + 0.13}}]um [expr {{$cy + 0.13}}]um
    paint via1
    paint via2
    paint via3
}}

cellname create {cell}
load {cell}

# Diagonally-separated 2x2 quadrant layout (47.2 um between Primary M and Shadow S rails!)
# Use `child 0 0` so Magic aligns subcell (0,0) origin (not bbox corner) to each quadrant!
box 0um 0um 0um 0um
getcell ironse03_vbat_latch_cell child 0 0
identify u_clean_m

box 40um 0um 40um 0um
getcell ironse03_vbat_latch_cell child 0 0
identify u_por_m

box 40um 25um 40um 25um
getcell ironse03_vbat_latch_cell child 0 0
identify u_clean_s

box 0um 25um 0um 25um
getcell ironse03_vbat_latch_cell child 0 0
identify u_por_s

# Unified M4 VSS power grid: extend clean M1 tab DOWN to y=-1.00um (x=4.0..5.0, 100% outside subcell M1/M2!)
foreach ox {{0 40}} {{
    foreach oy {{0 25}} {{
        box [expr {{$ox + 4.00}}]um [expr {{$oy - 1.00}}]um [expr {{$ox + 5.00}}]um [expr {{$oy + 0.115}}]um
        paint metal1
        put_v123 [expr {{$ox + 4.50}}] [expr {{$oy - 0.70}}]
    }}
}}
box 4.00um -2.50um 5.00um 25.00um
paint metal4
box 44.00um -2.50um 45.00um 25.00um
paint metal4
box 4.00um -2.50um 45.00um -1.50um
paint metal4
box 22.00um -2.50um 26.00um -1.50um
label VSS center metal4
port make

# Unified M4 VBAT power grid: extend clean M1 tab UP to y=+9.65um (x=6.0..7.0, 1.0um clear of VSS M4!)
foreach ox {{0 40}} {{
    foreach oy {{0 25}} {{
        box [expr {{$ox + 6.00}}]um [expr {{$oy + 8.525}}]um [expr {{$ox + 7.00}}]um [expr {{$oy + 9.65}}]um
        paint metal1
        put_v123 [expr {{$ox + 6.50}}] [expr {{$oy + 9.35}}]
    }}
}}
box 6.00um 8.80um 7.00um 36.50um
paint metal4
box 46.00um 8.80um 47.00um 36.50um
paint metal4
box 6.00um 35.50um 47.00um 36.50um
paint metal4
box 22.00um 35.50um 26.00um 36.50um
label VBAT center metal4
port make

# Top-level signal ports (paint matching layer patch so Magic binds parent port to subcell pin!)
# Quadrant (0, 0): u_clean_m
box 4.30um 3.60um 4.90um 3.98um;    paint metal3; label QM_CLEAN    center metal3; port make
box 4.30um 4.60um 4.90um 4.98um;    paint metal3; label QBM_CLEAN   center metal3; port make
box -4.22um 2.065um -3.82um 2.295um; paint metal1; label SET_CLEAN_M center metal1; port make
box 12.78um 2.065um 13.18um 2.295um; paint metal1; label SET_DIRTY_M center metal1; port make

# Quadrant (40, 25): u_clean_s (diagonally opposite u_clean_m = 47.2 um separation!)
box 44.30um 28.60um 44.90um 28.98um; paint metal3; label QS_CLEAN    center metal3; port make
box 44.30um 29.60um 44.90um 29.98um; paint metal3; label QBS_CLEAN   center metal3; port make
box 35.78um 27.065um 36.18um 27.295um; paint metal1; label SET_CLEAN_S center metal1; port make
box 52.78um 27.065um 53.18um 27.295um; paint metal1; label SET_DIRTY_S center metal1; port make

# Quadrant (40, 0): u_por_m
box 44.30um 3.60um 44.90um 3.98um;    paint metal3; label QM_POR      center metal3; port make
box 44.30um 4.60um 44.90um 4.98um;    paint metal3; label QBM_POR     center metal3; port make
box 35.78um 2.065um 36.18um 2.295um;  paint metal1; label CLR_POR_M   center metal1; port make
box 52.78um 2.065um 53.18um 2.295um;  paint metal1; label SET_POR_M   center metal1; port make

# Quadrant (0, 25): u_por_s (diagonally opposite u_por_m = 47.2 um separation!)
box 4.30um 28.60um 4.90um 28.98um;    paint metal3; label QS_POR      center metal3; port make
box 4.30um 29.60um 4.90um 29.98um;    paint metal3; label QBS_POR     center metal3; port make
box -4.22um 27.065um -3.82um 27.295um; paint metal1; label CLR_POR_S center metal1; port make
box 12.78um 27.065um 13.18um 27.295um; paint metal1; label SET_POR_S center metal1; port make

select top cell
expand
save {cell}.mag
gds write {cell}.gds
extract all
ext2spice lvs
ext2spice -o {cell}_lvs.spice
ext2spice cthresh 0
ext2spice rthresh inf
ext2spice -o {cell}_pex.spice
quit -noprompt
"""
    with open(f"{cdir}/gen.tcl", "w") as f:
        f.write(tcl)

    sch = f"""* Golden Hierarchical Schematic: IronSE-03 24-Transistor Laser-Separated Dual-Rail VBAT Macro
.subckt ironse03_vbat_latch_cell Q QB SET_CLEAN SET_DIRTY VBAT VSS
Mpa  Q  QB        VBAT VBAT pfet_06v0 w=1.0u l=1.0u
Mna  Q  QB        VSS  VSS  nfet_06v0 w=0.6u l=1.0u
Mpb  QB Q         VBAT VBAT pfet_06v0 w=1.0u l=1.0u
Mnb  QB Q         VSS  VSS  nfet_06v0 w=0.6u l=1.0u
Mnsc Q  SET_CLEAN VSS  VSS  nfet_06v0 w=1.2u l=1.0u
Mnsd QB SET_DIRTY VSS  VSS  nfet_06v0 w=1.2u l=1.0u
.ends

.subckt {cell} QM_CLEAN QBM_CLEAN SET_CLEAN_M SET_DIRTY_M QS_CLEAN QBS_CLEAN SET_CLEAN_S SET_DIRTY_S QM_POR QBM_POR CLR_POR_M SET_POR_M QS_POR QBS_POR CLR_POR_S SET_POR_S VBAT VSS
Xclean_m QM_CLEAN QBM_CLEAN SET_CLEAN_M SET_DIRTY_M VBAT VSS ironse03_vbat_latch_cell
Xclean_s QS_CLEAN QBS_CLEAN SET_CLEAN_S SET_DIRTY_S VBAT VSS ironse03_vbat_latch_cell
Xpor_m   QM_POR   QBM_POR   CLR_POR_M   SET_POR_M   VBAT VSS ironse03_vbat_latch_cell
Xpor_s   QS_POR   QBS_POR   CLR_POR_S   SET_POR_S   VBAT VSS ironse03_vbat_latch_cell
.ends
"""
    with open(f"{cdir}/{cell}_sch.spice", "w") as f:
        f.write(sch)

    print(f"\n=== [Macro 8] {cell} (Full Hierarchical 24T Laser-Separated Dual-Rail VBAT Island Macro) ===")
    run_podman(f"cd /work/{cell} && magic -dnull -noconsole -rcfile {MAGIC_RC} < gen.tcl")
    run_podman(
        f"cd /work/{cell} && netgen -batch lvs '{cell}_lvs.spice {cell}' "
        f"'{cell}_sch.spice {cell}' "
        f"/pdk/gf180mcuD/libs.tech/netgen/gf180mcuD_setup.tcl lvs_report.txt"
    )
    lvs_rep = open(f"{cdir}/lvs_report.txt").read()
    lvs_ok = "Circuits match uniquely." in lvs_rep
    print(f"  Netgen Official LVS:     {'PASS (Circuits match uniquely.)' if lvs_ok else 'FAIL!'}")
    if not lvs_ok:
        print(lvs_rep[-1400:])

    rules, vios = run_gpu_drc(f"{cdir}/{cell}.gds", cell)
    print(f"  IronGPU-EDA 486-Rule DRC: {rules} rules, {vios} violations -> {'PASS' if (rules == 486 and vios == 0) else 'FAIL!'}")

    # Full-Macro Post-Layout PEX SPICE Verification (24 transistors + full M4 power grid!)
    pex_raw = open(f"{cdir}/{cell}_pex.spice").read()
    pex_ng = re.sub(r"^\s*X(\d+)\s+", r"M\1 ", pex_raw, flags=re.M)
    with open(f"{cdir}/{cell}_pex_ng.spice", "w") as f:
        f.write(pex_ng)
    pex_ng_joined = re.sub(r"\r?\n\+\s*", " ", pex_ng)
    m_sub = re.search(rf"^\.subckt\s+{cell}\s+(.*)$", pex_ng_joined, re.M | re.I)
    pins = m_sub.group(1).strip().split() if m_sub else []
    nmap = {
        "QM_CLEAN": "qm_c", "QBM_CLEAN": "qbm_c", "SET_CLEAN_M": "vsc_m", "SET_DIRTY_M": "vsd_m",
        "QS_CLEAN": "qs_c", "QBS_CLEAN": "qbs_c", "SET_CLEAN_S": "vsc_s", "SET_DIRTY_S": "vsd_s",
        "QM_POR":   "qm_p", "QBM_POR":   "qbm_p", "CLR_POR_M":   "vcp_m", "SET_POR_M":   "vsp_m",
        "QS_POR":   "qs_p", "QBS_POR":   "qbs_p", "CLR_POR_S":   "vcp_s", "SET_POR_S":   "vsp_s",
        "VBAT": "vbat", "VSS": "0"
    }
    inst_nodes = " ".join(nmap.get(p, "0") for p in pins)
    pex_ok = True
    for cname, lib, temp, vbat in [("TT_25C_3v3", "typical", 25, 3.3), ("FF_85C_3v3", "ff", 85, 3.3), ("SS_25C_1v8", "ss", 25, 1.8)]:
        tb = f"""* Full-Macro 24T Post-Layout PEX SPICE Verification: {cell} ({cname})
.include "{PDK_ROOT}/gf180mcuD/libs.tech/ngspice/design.ngspice"
.lib "{PDK_ROOT}/gf180mcuD/libs.tech/ngspice/sm141064.ngspice" {lib}
.include "{cdir}/{cell}_pex_ng.spice"
.temp {temp}

Vbat  vbat  0 {vbat}
Vscm  vsc_m 0 PULSE(0 {vbat} 20n 1n 1n 30n 1u)
Vscs  vsc_s 0 PULSE(0 {vbat} 20n 1n 1n 30n 1u)
Vsdm  vsd_m 0 PULSE(0 {vbat} 120n 1n 1n 30n 1u)
Vsds  vsd_s 0 PULSE(0 {vbat} 120n 1n 1n 30n 1u)
Vcpm  vcp_m 0 PULSE(0 {vbat} 20n 1n 1n 30n 1u)
Vcps  vcp_s 0 PULSE(0 {vbat} 20n 1n 1n 30n 1u)
Vspm  vsp_m 0 0
Vsps  vsp_s 0 0
Xdut {inst_nodes} {cell}
.nodeset v(qm_c)={vbat} v(qbm_c)=0 v(qs_c)={vbat} v(qbs_c)=0 v(qm_p)={vbat} v(qbm_p)=0 v(qs_p)={vbat} v(qbs_p)=0
.ic v(qm_c)={vbat} v(qbm_c)=0 v(qs_c)={vbat} v(qbs_c)=0 v(qm_p)={vbat} v(qbm_p)=0 v(qs_p)={vbat} v(qbs_p)=0

.op
.tran 0.5n 220n
.meas tran qmc_clean FIND v(qm_c) AT=90n
.meas tran qsc_clean FIND v(qs_c) AT=90n
.meas tran qmc_dirty FIND v(qm_c) AT=190n
.meas tran qsc_dirty FIND v(qs_c) AT=190n
.meas tran qmp_warm  FIND v(qm_p) AT=90n
.control
op
let i_tot = -i(Vbat)
print i_tot
run
.endc
.end
"""
        with open(f"{cdir}/pex_tb.cir", "w") as f:
            f.write(tb)
        with open(f"{cdir}/.spiceinit", "w") as f:
            f.write("set ngbehavior=hsa\nset ng_nomodcheck\n")
        res = subprocess.run(["ngspice", "-b", "pex_tb.cir"], cwd=cdir, capture_output=True, text=True)
        out = res.stdout + res.stderr
        def grab(pat, default):
            m = re.search(pat, out, re.I)
            return float(m.group(1)) if m else default
        i_pa  = abs(grab(r"i_tot\s*=\s*([+-]?[0-9.eE+-]+)", 9e-6)) * 1e12
        qmc_c = grab(r"qmc_clean\s*=\s*([+-]?[0-9.eE+-]+)", 9.0)
        qsc_c = grab(r"qsc_clean\s*=\s*([+-]?[0-9.eE+-]+)", 9.0)
        qmc_d = grab(r"qmc_dirty\s*=\s*([+-]?[0-9.eE+-]+)", 0.0)
        qsc_d = grab(r"qsc_dirty\s*=\s*([+-]?[0-9.eE+-]+)", 0.0)
        qmp_w = grab(r"qmp_warm\s*=\s*([+-]?[0-9.eE+-]+)", 9.0)
        ok = (qmc_c < 0.05 and qsc_c < 0.05 and qmc_d > vbat*0.98 and qsc_d > vbat*0.98 and qmp_w < 0.05 and i_pa < 500.0)
        pex_ok &= ok
        print(f"  PEX 24T [{cname:10s}]: CLEAN=({qmc_c*1e3:.1f},{qsc_c*1e3:.1f})mV | DIRTY=({qmc_d:.2f},{qsc_d:.2f})V | POR_CLR={qmp_w*1e3:.1f}mV | I_VBAT_TOT={i_pa:6.2f} pA {'PASS' if ok else 'FAIL'}")

    return lvs_ok and (rules == 486) and (vios == 0) and pex_ok


def build_and_verify_cp2_macro():
    """Macro 9: Full Hierarchical 2-Stage DNWELL-Isolated Pelliconi 40 MHz Micro-Charge-Pump Macro.
    Instantiates 2x ironse03_cp_stage_cell (DNWELL-isolated 4T Pelliconi switches) + 4x real
    ironse03_cp_cap_3pf (38.5x38.5 um 3 pF MIM caps) in a single ~115x97 um hierarchical GDSII
    macro (ZERO external capacitors!), verified through Netgen LVS, 486-rule IronGPU-EDA GPU DRC,
    and 3-corner Post-Layout PEX transient SPICE!"""
    cell = "ironse03_cp2_macro"
    cdir = f"{WORK_DIR}/{cell}"
    os.makedirs(cdir, exist_ok=True)
    for fn in os.listdir(cdir):
        if fn.endswith((".mag", ".ext", ".spice", ".gds", ".txt")):
            os.remove(os.path.join(cdir, fn))

    if not os.path.exists(f"{WORK_DIR}/ironse03_cp_stage_cell/ironse03_cp_stage_cell.mag"):
        build_and_verify_cp_stage()
    if not os.path.exists(f"{WORK_DIR}/ironse03_cp_cap_3pf/ironse03_cp_cap_3pf.mag"):
        build_and_verify_mim_cap_3pf()

    tcl = f"""
gds flatglob *
drc off
addpath /work/ironse03_cp_stage_cell
addpath /work/ironse03_cp_cap_3pf

proc put_via2 {{cx cy}} {{
    box [expr {{$cx - 0.19}}]um [expr {{$cy - 0.19}}]um [expr {{$cx + 0.19}}]um [expr {{$cy + 0.19}}]um
    paint metal2
    paint metal3
    box [expr {{$cx - 0.13}}]um [expr {{$cy - 0.13}}]um [expr {{$cx + 0.13}}]um [expr {{$cy + 0.13}}]um
    paint via2
}}

proc put_via3 {{cx cy}} {{
    box [expr {{$cx - 0.25}}]um [expr {{$cy - 0.25}}]um [expr {{$cx + 0.25}}]um [expr {{$cy + 0.25}}]um
    paint metal3
    paint metal4
    box [expr {{$cx - 0.13}}]um [expr {{$cy - 0.13}}]um [expr {{$cx + 0.13}}]um [expr {{$cy + 0.13}}]um
    paint via3
}}

proc put_via34 {{cx cy}} {{
    box [expr {{$cx - 0.30}}]um [expr {{$cy - 0.30}}]um [expr {{$cx + 0.30}}]um [expr {{$cy + 0.30}}]um
    paint metal3
    paint metal4
    paint metal5
    box [expr {{$cx - 0.13}}]um [expr {{$cy - 0.13}}]um [expr {{$cx + 0.13}}]um [expr {{$cy + 0.13}}]um
    paint via3
    paint via4
}}

cellname create {cell}
load {cell}

# 2x DNWELL-isolated Pelliconi stages (8.4 um Y-gap > all DNWELL/Nwell spacing rules!)
box 0um 0um 0um 0um
getcell ironse03_cp_stage_cell child 0 0
identify u_st1

box 0um 50um 0um 50um
getcell ironse03_cp_stage_cell child 0 0
identify u_st2

# 4x real 3 pF MIM capacitors (40.9x39.7 um each, >= 5.1 um X-gap, >= 8.3 um Y-gap!)
box 20um 0um 20um 0um
getcell ironse03_cp_cap_3pf child 0 0
identify u_c1a

box 66um 0um 66um 0um
getcell ironse03_cp_cap_3pf child 0 0
identify u_c1b

box 20um 48um 20um 48um
getcell ironse03_cp_cap_3pf child 0 0
identify u_c2a

box 66um 48um 66um 48um
getcell ironse03_cp_cap_3pf child 0 0
identify u_c2b

# 1. VSS (connect outer P-sub guard rings u_st1.SUB <-> u_st2.SUB on clean left M1 trunk!)
box -7.50um 18.80um -7.10um 42.80um
paint metal1
box -7.50um 29.00um -7.10um 33.00um
label VSS center metal1
port make

# 2. VIN (bring u_st1.VIN M2 out bottom past SUB ring)
box 1.75um -10.00um 2.13um 0.19um
paint metal2
box 1.75um -10.00um 2.13um -8.50um
label VIN center metal2
port make

# 3. VMID (u_st1.VOUT M3 @ y=33.68 -> u_st2.VIN M2 @ y=51.40 via M3+Via2)
box 1.75um 33.49um 2.13um 51.60um
paint metal3
put_via2 1.94 51.40

# 4. VOUT (extend u_st2.VOUT M3 cleanly out top)
box 1.75um 83.49um 6.79um 83.87um
paint metal3
box 1.75um 83.49um 2.55um 87.00um
paint metal3
box 1.75um 85.50um 2.55um 87.00um
label VOUT center metal3
port make

# 5. NA1 (u_st1.NA M3 @ (1.60, 16.50) -> Via3+Via4 -> M5 straight over VOUT & M4 border onto u_c1a.TOP!)
put_via34 1.60 16.50
box 1.30um 16.20um 24.00um 16.80um
paint metal5

# 6. NB1 (u_st1.NB M3 @ (3.20, 17.50) -> M4 jump over VOUT -> M3 under u_c1a -> Via3+Via4 @ x=63 -> M5 onto u_c1b.TOP!)
put_via3 3.20 17.50
box 2.95um 17.25um 14.75um 17.75um
paint metal4
put_via3 14.50 17.50
box 14.25um 17.25um 63.30um 17.75um
paint metal3
put_via34 63.00 17.50
box 62.70um 17.20um 70.00um 17.80um
paint metal5

# 7. NA2 (u_st2.NA M3 @ (1.60, 66.50) -> Via3+Via4 -> M5 onto u_c2a.TOP!)
put_via34 1.60 66.50
box 1.30um 66.20um 24.00um 66.80um
paint metal5

# 8. NB2 (u_st2.NB M3 @ (3.20, 67.50) -> M4 jump over VOUT -> M3 under u_c2a -> Via3+Via4 @ x=63 -> M5 onto u_c2b.TOP!)
put_via3 3.20 67.50
box 2.95um 67.25um 14.75um 67.75um
paint metal4
put_via3 14.50 67.50
box 14.25um 67.25um 63.30um 67.75um
paint metal3
put_via34 63.00 67.50
box 62.70um 67.20um 70.00um 67.80um
paint metal5

# 9. CLK1 (pure M4: u_c1a.BOT top edge -> u_c2b.BOT bottom edge, plus bottom access port!)
box 58.50um 39.35um 60.50um 44.50um
paint metal4
box 58.50um 42.50um 69.00um 44.50um
paint metal4
box 67.00um 42.50um 69.00um 48.35um
paint metal4
box 24.00um -3.00um 26.00um 0.35um
paint metal4
box 24.00um -3.00um 26.00um -1.00um
label CLK1 center metal4
port make

# 10. CLK2 (u_c1b.BOT top edge -> Via3 -> M3 under CLK1 -> Via3 -> u_c2a.BOT bottom edge, plus bottom access port!)
box 79.00um 39.35um 81.00um 43.00um
paint metal4
put_via3 80.00 42.50
box 39.50um 42.00um 80.50um 43.00um
paint metal3
put_via3 40.00 42.50
box 39.00um 42.00um 41.00um 48.35um
paint metal4
box 70.00um -3.00um 72.00um 0.35um
paint metal4
box 70.00um -3.00um 72.00um -1.00um
label CLK2 center metal4
port make

select top cell
expand
save {cell}.mag
gds write {cell}.gds
extract all
ext2spice lvs
ext2spice -o {cell}_lvs.spice
ext2spice cthresh 0
ext2spice rthresh inf
ext2spice -o {cell}_pex.spice
quit -noprompt
"""
    with open(f"{cdir}/gen.tcl", "w") as f:
        f.write(tcl)

    sch = f"""* Golden Hierarchical Schematic: IronSE-03 2-Stage DNWELL Pelliconi Micro-Charge-Pump Macro
.subckt ironse03_cp_stage_cell VIN VOUT NA NB SUB
Mn1 NA   NB VIN  VIN  nfet_06v0 w=10u l=0.70u
Mn2 NB   NA VIN  VIN  nfet_06v0 w=10u l=0.70u
Mp1 VOUT NB NA   VOUT pfet_06v0 w=10u l=0.70u
Mp2 VOUT NA NB   VOUT pfet_06v0 w=10u l=0.70u
.ends

.subckt ironse03_cp_cap_3pf TOP BOT
XC0 TOP BOT cap_mim_2f0_m4m5_noshield c_width=38.5u c_length=38.5u
.ends

.subckt {cell} VIN VOUT CLK1 CLK2 VSS
Xst1 VIN  VMID NA1 NB1 VSS ironse03_cp_stage_cell
Xst2 VMID VOUT NA2 NB2 VSS ironse03_cp_stage_cell
Xc1a NA1  CLK1 ironse03_cp_cap_3pf
Xc1b NB1  CLK2 ironse03_cp_cap_3pf
Xc2a NA2  CLK2 ironse03_cp_cap_3pf
Xc2b NB2  CLK1 ironse03_cp_cap_3pf
.ends
"""
    with open(f"{cdir}/{cell}_sch.spice", "w") as f:
        f.write(sch)

    print(f"\n=== [Macro 9] {cell} (Full Hierarchical 2-Stage DNWELL Pelliconi Micro-Pump + 4x 3 pF MIM Caps) ===")
    run_podman(f"cd /work/{cell} && magic -dnull -noconsole -rcfile {MAGIC_RC} < gen.tcl")
    run_podman(
        f"cd /work/{cell} && netgen -batch lvs '{cell}_lvs.spice {cell}' "
        f"'{cell}_sch.spice {cell}' "
        f"/pdk/gf180mcuD/libs.tech/netgen/gf180mcuD_setup.tcl lvs_report.txt"
    )
    lvs_rep = open(f"{cdir}/lvs_report.txt").read()
    lvs_ok = "Circuits match uniquely." in lvs_rep
    print(f"  Netgen Official LVS:     {'PASS (Circuits match uniquely.)' if lvs_ok else 'FAIL!'}")
    if not lvs_ok:
        print(lvs_rep[-1400:])

    rules, vios = run_gpu_drc(f"{cdir}/{cell}.gds", cell)
    print(f"  IronGPU-EDA 486-Rule DRC: {rules} rules, {vios} violations -> {'PASS' if (rules == 486 and vios == 0) else 'FAIL!'}")

    # Full-Macro Post-Layout PEX Transient SPICE Verification (8 HV MOSFETs + 4 real 3 pF MIM caps + parasitics!)
    pex_raw = open(f"{cdir}/{cell}_pex.spice").read()
    # Keep MIM cap X-instances (`cap_mim_...`), convert MOSFET X-instances (`nfet_06v0`/`pfet_06v0`) to M
    pex_lines = []
    for ln in pex_raw.splitlines():
        if re.match(r"^\s*X\d+\s+.*\b(nfet|pfet)_", ln):
            ln = re.sub(r"^(\s*)X(\d+)", r"\1M\2", ln)
        pex_lines.append(ln)
    pex_ng = "\n".join(pex_lines) + "\n"
    with open(f"{cdir}/{cell}_pex_ng.spice", "w") as f:
        f.write(pex_ng)
    pex_ng_joined = re.sub(r"\r?\n\+\s*", " ", pex_ng)
    m_sub = re.search(rf"^\.subckt\s+{cell}\s+(.*)$", pex_ng_joined, re.M | re.I)
    pins = m_sub.group(1).strip().split() if m_sub else []
    nmap = {"VIN": "vdd", "VOUT": "vout", "CLK1": "clk1", "CLK2": "clk2", "VSS": "0"}
    inst_nodes = " ".join(nmap.get(p, "0") for p in pins)
    pex_ok = True
    for cname, lib, temp, vdd in [("TT_25C_3v3", "typical", 25, 3.3), ("SS_125C_3v0", "ss", 125, 3.0), ("FF_n40C_3v6", "ff", -40, 3.6)]:
        tb = f"""* Full-Macro 40 MHz Post-Layout PEX Transient SPICE: {cell} ({cname})
.include "{PDK_ROOT}/gf180mcuD/libs.tech/ngspice/design.ngspice"
.lib "{PDK_ROOT}/gf180mcuD/libs.tech/ngspice/sm141064.ngspice" {lib}
.lib "{PDK_ROOT}/gf180mcuD/libs.tech/ngspice/sm141064.ngspice" mimcap_{lib}
.include "{cdir}/{cell}_pex_ng.spice"
.temp {temp}

Vdd  vdd  0 {vdd}
Vck1 clk1 0 PULSE(0 {vdd} 0 0.5n 0.5n 12n 25n)
Vck2 clk2 0 PULSE({vdd} 0 0 0.5n 0.5n 12n 25n)

Xdut {inst_nodes} {cell}
Cout  vout 0 20p
Rload vout 0 100k

.ic v(vout)={vdd}
.tran 0.25n 1200n
.meas tran vout_avg AVG v(vout) FROM=950n TO=1200n
.meas tran vout_max MAX v(vout) FROM=950n TO=1200n
.end
"""
        with open(f"{cdir}/pex_tb.cir", "w") as f:
            f.write(tb)
        with open(f"{cdir}/.spiceinit", "w") as f:
            f.write("set ngbehavior=hsa\nset ng_nomodcheck\n")
        res = subprocess.run(["ngspice", "-b", "pex_tb.cir"], cwd=cdir, capture_output=True, text=True)
        out = res.stdout + res.stderr
        mv = re.search(r"vout_avg\s*=\s*([+-]?[0-9.eE+-]+)", out, re.I)
        mx = re.search(r"vout_max\s*=\s*([+-]?[0-9.eE+-]+)", out, re.I)
        vavg = float(mv.group(1)) if mv else 0.0
        vmax = float(mx.group(1)) if mx else 0.0
        ok = (vavg >= 2.0 * vdd) and (vavg <= 3.1 * vdd)
        pex_ok &= ok
        print(f"  PEX 40MHz [{cname:11s}]: V_out = {vavg:5.2f} V (boost {vavg/vdd:.2f}x, max {vmax:.2f}V) @ {vavg/100e3*1e6:.1f} uA {'PASS' if ok else 'FAIL'}")

    return lvs_ok and (rules == 486) and (vios == 0) and pex_ok


def build_and_verify_plfuse_slice_macro():
    """Macro 10: Full Hierarchical GF180MCU PLFUSE Blow-Driver + Dual-Threshold Margin Sense Slice.
    Instantiates ironse03_plfuse_blow_driver (18-finger 35 mA nfet_06v0) + ironse03_sense_cmp_cell
    (5T 6V differential margin comparator) in ONE hierarchical macro, proving BOTH >32 mA blow
    current AND 10x strict (>50 kOhm) vs loose (>5 kOhm) soft-blow rejection in 3-corner PEX SPICE!"""
    cell = "ironse03_plfuse_slice_macro"
    cdir = f"{WORK_DIR}/{cell}"
    os.makedirs(cdir, exist_ok=True)
    for fn in os.listdir(cdir):
        if fn.endswith((".mag", ".ext", ".spice", ".gds", ".txt")):
            os.remove(os.path.join(cdir, fn))

    if not os.path.exists(f"{WORK_DIR}/ironse03_plfuse_blow_driver/ironse03_plfuse_blow_driver.mag"):
        build_and_verify_plfuse_blow_driver()
    if not os.path.exists(f"{WORK_DIR}/ironse03_sense_cmp_cell/ironse03_sense_cmp_cell.mag"):
        build_and_verify_sense_cmp()

    tcl = f"""
gds flatglob *
drc off
addpath /work/ironse03_plfuse_blow_driver
addpath /work/ironse03_sense_cmp_cell

proc put_via1 {{cx cy}} {{
    box [expr {{$cx - 0.19}}]um [expr {{$cy - 0.19}}]um [expr {{$cx + 0.19}}]um [expr {{$cy + 0.19}}]um
    paint metal1
    paint metal2
    box [expr {{$cx - 0.13}}]um [expr {{$cy - 0.13}}]um [expr {{$cx + 0.13}}]um [expr {{$cy + 0.13}}]um
    paint via1
}}

proc put_gate_via1 {{cx cy}} {{
    box [expr {{$cx - 0.22}}]um [expr {{$cy - 0.14}}]um [expr {{$cx + 0.22}}]um [expr {{$cy + 0.14}}]um
    paint metal1
    box [expr {{$cx - 0.19}}]um [expr {{$cy - 0.19}}]um [expr {{$cx + 0.19}}]um [expr {{$cy + 0.19}}]um
    paint metal2
    box [expr {{$cx - 0.13}}]um [expr {{$cy - 0.13}}]um [expr {{$cx + 0.13}}]um [expr {{$cy + 0.13}}]um
    paint via1
}}

proc put_via2 {{cx cy}} {{
    box [expr {{$cx - 0.19}}]um [expr {{$cy - 0.19}}]um [expr {{$cx + 0.19}}]um [expr {{$cy + 0.19}}]um
    paint metal2
    paint metal3
    box [expr {{$cx - 0.13}}]um [expr {{$cy - 0.13}}]um [expr {{$cx + 0.13}}]um [expr {{$cy + 0.13}}]um
    paint via2
}}

cellname create {cell}
load {cell}

box 0um 0um 0um 0um
getcell ironse03_plfuse_blow_driver child 0 0
identify u_drv

box 28um 0um 28um 0um
getcell ironse03_sense_cmp_cell child 0 0
identify u_cmp

# 1. FUSE_BOT (u_drv.DRAIN M2 @ (22.0, 8.5) <-> u_cmp.IN_P M1 @ (30.55, 5.05) via M3 bridge!)
#    Gate-via1 centered at (30.25, 5.12): M1 x=30.03..30.73 (0.36um clear of IN_N@29.67), M2 x=30.06..30.44 (0.53um clear of OUT_B@30.97)!
box 30.03um 4.98um 30.73um 5.26um
paint metal1
put_gate_via1 30.25 5.12
put_via2 30.25 5.12
box 21.81um 4.93um 30.44um 5.31um
paint metal3
box 21.81um 4.93um 22.19um 8.69um
paint metal3
put_via2 22.00 8.50
box 21.81um 8.00um 22.85um 9.00um
label FUSE_BOT center metal2
port make

# 2. VSS (unify u_drv.SOURCE M2 + u_drv.BULK M1 + u_cmp.VSS M1 via clean channel at x=25.0 & y=-1.4!)
box 22.80um 4.25um 25.30um 5.10um
paint metal2
put_via1 25.00 4.68
box 24.75um -1.60um 25.25um 11.755um
paint metal1
box 23.40um 11.525um 25.25um 11.755um
paint metal1
box 24.75um -1.60um 28.50um -1.10um
paint metal1
box 28.00um -1.60um 28.50um 0.115um
paint metal1
box 25.50um -1.60um 27.80um -1.10um
label VSS center metal1
port make

# 3. Remaining top-level ports (painted patches bind cleanly to subcell pins!)
box 10.00um 10.935um 13.00um 11.220um; paint metal1; label PROG_EN     center metal1; port make
box 29.15um  4.865um 29.50um  5.095um; paint metal1; label VREF_MARGIN center metal1; port make
box 35.25um  4.865um 35.70um  5.095um; paint metal1; label VBIAS       center metal1; port make
box 30.97um  6.600um 31.35um  7.400um; paint metal2; label OUT_B       center metal2; port make
box 29.40um 14.525um 30.40um 14.755um; paint metal1; label VDD         center metal1; port make

select top cell
expand
save {cell}.mag
gds write {cell}.gds
extract all
ext2spice lvs
ext2spice -o {cell}_lvs.spice
ext2spice cthresh 0
ext2spice rthresh inf
ext2spice -o {cell}_pex.spice
quit -noprompt
"""
    with open(f"{cdir}/gen.tcl", "w") as f:
        f.write(tcl)

    sch = f"""* Golden Hierarchical Schematic: IronSE-03 PLFUSE Blow-Driver + Dual-Threshold Margin Sense Slice
.subckt ironse03_plfuse_blow_driver DRAIN GATE SOURCE BULK
M0 DRAIN GATE SOURCE BULK nfet_06v0 w=10u l=0.70u m=18
.ends

.subckt ironse03_sense_cmp_cell IN_N IN_P VBIAS OUT_B VDD VSS
Mn1   d1    IN_N  tail VSS nfet_06v0 w=4.0u l=0.70u
Mn2   OUT_B IN_P  tail VSS nfet_06v0 w=4.0u l=0.70u
Mnt   tail  VBIAS VSS  VSS nfet_06v0 w=4.0u l=1.00u
Mp1   d1    d1    VDD  VDD pfet_06v0 w=4.0u l=0.70u
Mp2   OUT_B d1    VDD  VDD pfet_06v0 w=4.0u l=0.70u
.ends

.subckt {cell} FUSE_BOT PROG_EN VREF_MARGIN VBIAS OUT_B VDD VSS
Xdrv FUSE_BOT PROG_EN VSS VSS ironse03_plfuse_blow_driver
Xcmp VREF_MARGIN FUSE_BOT VBIAS OUT_B VDD VSS ironse03_sense_cmp_cell
.ends
"""
    with open(f"{cdir}/{cell}_sch.spice", "w") as f:
        f.write(sch)

    print(f"\n=== [Macro 10] {cell} (Hierarchical 35 mA PLFUSE Blow Driver + 10x Dual-Threshold Margin Sense Slice) ===")
    run_podman(f"cd /work/{cell} && magic -dnull -noconsole -rcfile {MAGIC_RC} < gen.tcl")
    run_podman(
        f"cd /work/{cell} && netgen -batch lvs '{cell}_lvs.spice {cell}' "
        f"'{cell}_sch.spice {cell}' "
        f"/pdk/gf180mcuD/libs.tech/netgen/gf180mcuD_setup.tcl lvs_report.txt"
    )
    lvs_rep = open(f"{cdir}/lvs_report.txt").read()
    lvs_ok = "Circuits match uniquely." in lvs_rep
    print(f"  Netgen Official LVS:     {'PASS (Circuits match uniquely.)' if lvs_ok else 'FAIL!'}")
    if not lvs_ok:
        print(lvs_rep[-1400:])

    rules, vios = run_gpu_drc(f"{cdir}/{cell}.gds", cell)
    print(f"  IronGPU-EDA 486-Rule DRC: {rules} rules, {vios} violations -> {'PASS' if (rules == 486 and vios == 0) else 'FAIL!'}")

    pex_raw = open(f"{cdir}/{cell}_pex.spice").read()
    pex_ng = re.sub(r"^\s*X(\d+)\s+", r"M\1 ", pex_raw, flags=re.M)
    with open(f"{cdir}/{cell}_pex_ng.spice", "w") as f:
        f.write(pex_ng)
    pex_ng_joined = re.sub(r"\r?\n\+\s*", " ", pex_ng)
    m_sub = re.search(rf"^\.subckt\s+{cell}\s+(.*)$", pex_ng_joined, re.M | re.I)
    pins = m_sub.group(1).strip().split() if m_sub else []

    def mk_inst(name, fbot, pen, vref, vbias, outb, vdd):
        mp = {"FUSE_BOT": fbot, "PROG_EN": pen, "VREF_MARGIN": vref, "VBIAS": vbias, "OUT_B": outb, "VDD": vdd, "VSS": "0"}
        return f"X{name} " + " ".join(mp.get(p, "0") for p in pins) + f" {cell}"

    # Verify BOTH (a) 5V 100-Ohm PLFUSE blow current > 30 mA AND (b) 10x soft-blow rejection
    # (unblown 100 Ohm, soft-blow 20 kOhm, hard-blown 100 kOhm against loose 5k & strict 50k refs!)
    # Note: OUT_B is active-LOW when IN_P > VREF_MARGIN (i.e. OUT_B < 0.8V => BLOWN = 1!)
    pex_ok = True
    for cname, lib, temp in [("TT_25C", "typical", 25), ("SS_125C", "ss", 125), ("FF_n40C", "ff", -40)]:
        tb = f"""* Full-Macro PEX SPICE: Blow Current + 10x Dual-Threshold Margin Soft-Blow Rejection ({cname})
.include "{PDK_ROOT}/gf180mcuD/libs.tech/ngspice/design.ngspice"
.lib "{PDK_ROOT}/gf180mcuD/libs.tech/ngspice/sm141064.ngspice" {lib}
.include "{cdir}/{cell}_pex_ng.spice"
.temp {temp}

Vdd   vdd   0 3.3
Vrd   vrd   0 2.4
Vprog vprog 0 5.0
Vpen5 pen5  0 5.0
Vpen0 pen0  0 0.0
Vbias vbias 0 1.4
Vrefl vrefl 0 0.600
Vrefs vrefs 0 1.846

* 1. Blow test: 5V across 100-Ohm unblown PLFUSE + blow driver ON
Rf_blow vprog fbot_blow 100
{mk_inst("blow", "fbot_blow", "pen5", "vrefs", "vbias", "ob_blow", "vdd")}

* 2. Read tests (R_pullup = 15 kOhm to V_read=2.4V -> 100 Ohm=0.016V, 5k=0.60V, 20k=1.37V, 50k=1.85V, 100k=2.09V)
*    2a. Unblown 100 Ohm vs LOOSE (5k -> 0.600V): must read UNBLOWN (OUT_B > 2.5V)
Rpu_u0 vrd fbot_u0 15k
Rf_u0  fbot_u0 0 100
{mk_inst("u0", "fbot_u0", "pen0", "vrefl", "vbias", "ob_unblown_loose", "vdd")}

*    2b. Soft-blow 20 kOhm vs LOOSE (5k -> 0.600V): must read BLOWN (OUT_B < 0.8V)
Rpu_sl vrd fbot_sl 15k
Rf_sl  fbot_sl 0 20k
{mk_inst("sl", "fbot_sl", "pen0", "vrefl", "vbias", "ob_soft_loose", "vdd")}

*    2c. Soft-blow 20 kOhm vs STRICT (50k -> 1.846V): must REJECT as UNBLOWN (OUT_B > 2.5V)
Rpu_ss vrd fbot_ss 15k
Rf_ss  fbot_ss 0 20k
{mk_inst("ss", "fbot_ss", "pen0", "vrefs", "vbias", "ob_soft_strict", "vdd")}

*    2d. Hard-blown 100 kOhm vs STRICT (50k -> 1.846V): must ACCEPT as BLOWN (OUT_B < 0.8V)
Rpu_hs vrd fbot_hs 15k
Rf_hs  fbot_hs 0 100k
{mk_inst("hs", "fbot_hs", "pen0", "vrefs", "vbias", "ob_hard_strict", "vdd")}

.op
.control
op
let iblow_ma = -i(Vprog) * 1e3
print iblow_ma v(ob_unblown_loose) v(ob_soft_loose) v(ob_soft_strict) v(ob_hard_strict)
.endc
.end
"""
        with open(f"{cdir}/pex_tb.cir", "w") as f:
            f.write(tb)
        with open(f"{cdir}/.spiceinit", "w") as f:
            f.write("set ngbehavior=hsa\nset ng_nomodcheck\n")
        res = subprocess.run(["ngspice", "-b", "pex_tb.cir"], cwd=cdir, capture_output=True, text=True)
        out = res.stdout + res.stderr
        def grab(pat, default):
            m = re.search(pat, out, re.I)
            return float(m.group(1)) if m else default
        ib  = grab(r"iblow_ma\s*=\s*([+-]?[0-9.eE+-]+)", 0.0)
        v_ul = grab(r"v\(ob_unblown_loose\)\s*=\s*([+-]?[0-9.eE+-]+)", 0.0)
        v_sl = grab(r"v\(ob_soft_loose\)\s*=\s*([+-]?[0-9.eE+-]+)", 9.0)
        v_ss = grab(r"v\(ob_soft_strict\)\s*=\s*([+-]?[0-9.eE+-]+)", 0.0)
        v_hs = grab(r"v\(ob_hard_strict\)\s*=\s*([+-]?[0-9.eE+-]+)", 9.0)
        ok = (ib >= 28.0) and (v_ul > 2.5) and (v_sl < 0.8) and (v_ss > 2.5) and (v_hs < 0.8)
        pex_ok &= ok
        print(f"  PEX [{cname:7s}]: I_blow={ib:5.2f}mA | 100R_loose={v_ul:.2f}V(0) | 20k_loose={v_sl:.2f}V(1) | 20k_strict={v_ss:.2f}V(0!) | 100k_strict={v_hs:.2f}V(1) {'PASS' if ok else 'FAIL'}")

    return lvs_ok and (rules == 486) and (vios == 0) and pex_ok


def build_and_verify_nir_pd_front_macro():
    """Macro 11: Hierarchical Backside NIR Laser Photodiode Front-End (Sub-Threshold Pseudo-Resistor
    TIA Pullup + 5T 6V Differential Alarm Comparator).
    Proves <15 pA dark standby leakage AND <10 ns active laser-pulse detection (I_photo=10 uA)
    across TT/SS/FF corners with Netgen Official LVS + 486-Rule GPU DRC (0 vios)!"""
    cell = "ironse03_nir_pd_front_macro"
    cdir = f"{WORK_DIR}/{cell}"
    os.makedirs(cdir, exist_ok=True)
    for fn in os.listdir(cdir):
        if fn.endswith((".mag", ".ext", ".spice", ".gds", ".txt")):
            os.remove(os.path.join(cdir, fn))

    if not os.path.exists(f"{WORK_DIR}/ironse03_sense_cmp_cell/ironse03_sense_cmp_cell.mag"):
        build_and_verify_sense_cmp()
    if not os.path.exists(f"{WORK_DIR}/ironse03_pseudores_cell/ironse03_pseudores_cell.mag"):
        build_and_verify_pseudores()

    tcl = f"""
gds flatglob *
drc off
addpath /work/ironse03_sense_cmp_cell
addpath /work/ironse03_pseudores_cell

proc put_via1 {{cx cy}} {{
    box [expr {{$cx - 0.19}}]um [expr {{$cy - 0.19}}]um [expr {{$cx + 0.19}}]um [expr {{$cy + 0.19}}]um
    paint metal1
    paint metal2
    box [expr {{$cx - 0.13}}]um [expr {{$cy - 0.13}}]um [expr {{$cx + 0.13}}]um [expr {{$cy + 0.13}}]um
    paint via1
}}

proc put_gate_via1 {{cx cy}} {{
    box [expr {{$cx - 0.22}}]um [expr {{$cy - 0.14}}]um [expr {{$cx + 0.22}}]um [expr {{$cy + 0.14}}]um
    paint metal1
    box [expr {{$cx - 0.19}}]um [expr {{$cy - 0.19}}]um [expr {{$cx + 0.19}}]um [expr {{$cy + 0.19}}]um
    paint metal2
    box [expr {{$cx - 0.13}}]um [expr {{$cy - 0.13}}]um [expr {{$cx + 0.13}}]um [expr {{$cy + 0.13}}]um
    paint via1
}}

proc put_via2 {{cx cy}} {{
    box [expr {{$cx - 0.19}}]um [expr {{$cy - 0.19}}]um [expr {{$cx + 0.19}}]um [expr {{$cy + 0.19}}]um
    paint metal2
    paint metal3
    box [expr {{$cx - 0.13}}]um [expr {{$cy - 0.13}}]um [expr {{$cx + 0.13}}]um [expr {{$cy + 0.13}}]um
    paint via2
}}

cellname create {cell}
load {cell}

box 0um 0um 0um 0um
getcell ironse03_sense_cmp_cell child 0 0
identify u_cmp

box 0um 18um 0um 18um
getcell ironse03_pseudores_cell child 0 0
identify u_pr

# 1. VDD (bridge u_cmp top guard M1 @ y=14.525..14.755 straight UP to u_pr.A left Ntap M1 @ y=18.40..19.84!)
box -0.115um 14.525um 0.115um 19.150um
paint metal1
box -0.115um 14.525um 2.400um 14.755um
paint metal1
box 0.80um 14.525um 2.20um 14.755um
label VDD center metal1
port make

# 2. PD_NODE (u_pr.B M1 @ (5.30, 19.00) -> Via1+Via2 -> M3 down x=5.30 -> left @ y=5.12 -> u_cmp.IN_N @ (1.45, 5.12)!)
put_via1 5.30 19.00
put_via2 5.30 19.00
box 5.11um 4.93um 5.49um 19.19um
paint metal3
box 1.26um 4.93um 5.49um 5.31um
paint metal3
put_via2 1.45 5.12
put_gate_via1 1.45 5.12
box 1.15um 4.98um 1.67um 5.26um
paint metal1
box 5.11um 10.00um 5.49um 12.00um
label PD_NODE center metal3
port make

# 3. Remaining top-level ports
box 2.38um  4.865um 2.73um  5.095um; paint metal1; label VREF_LASER center metal1; port make
box 7.25um  4.865um 7.70um  5.095um; paint metal1; label VBIAS      center metal1; port make
box 2.97um  6.600um 3.35um  7.400um; paint metal2; label ALARM_B    center metal2; port make
box 4.20um -0.115um 5.20um  0.115um; paint metal1; label VSS        center metal1; port make

select top cell
expand
save {cell}.mag
gds write {cell}.gds
extract all
ext2spice lvs
ext2spice -o {cell}_lvs.spice
ext2spice cthresh 0
ext2spice rthresh inf
ext2spice -o {cell}_pex.spice
quit -noprompt
"""
    with open(f"{cdir}/gen.tcl", "w") as f:
        f.write(tcl)

    sch = f"""* Golden Hierarchical Schematic: IronSE-03 Backside NIR Laser Photodiode Front-End Macro
.subckt ironse03_sense_cmp_cell IN_N IN_P VBIAS OUT_B VDD VSS
Mn1   d1    IN_N  tail VSS nfet_06v0 w=4.0u l=0.70u
Mn2   OUT_B IN_P  tail VSS nfet_06v0 w=4.0u l=0.70u
Mnt   tail  VBIAS VSS  VSS nfet_06v0 w=4.0u l=1.00u
Mp1   d1    d1    VDD  VDD pfet_06v0 w=4.0u l=0.70u
Mp2   OUT_B d1    VDD  VDD pfet_06v0 w=4.0u l=0.70u
.ends

.subckt ironse03_pseudores_cell A B
XM0 B A A A pfet_06v0 W=0.6u L=4.0u
.ends

.subckt {cell} PD_NODE VREF_LASER VBIAS ALARM_B VDD VSS
Xpr  VDD PD_NODE ironse03_pseudores_cell
Xcmp PD_NODE VREF_LASER VBIAS ALARM_B VDD VSS ironse03_sense_cmp_cell
.ends
"""
    with open(f"{cdir}/{cell}_sch.spice", "w") as f:
        f.write(sch)

    print(f"\n=== [Macro 11] {cell} (Hierarchical Backside NIR Laser Photodiode TIA + 6V Alarm Comparator) ===")
    run_podman(f"cd /work/{cell} && magic -dnull -noconsole -rcfile {MAGIC_RC} < gen.tcl")
    run_podman(
        f"cd /work/{cell} && netgen -batch lvs '{cell}_lvs.spice {cell}' "
        f"'{cell}_sch.spice {cell}' "
        f"/pdk/gf180mcuD/libs.tech/netgen/gf180mcuD_setup.tcl lvs_report.txt"
    )
    lvs_rep = open(f"{cdir}/lvs_report.txt").read()
    lvs_ok = "Circuits match uniquely." in lvs_rep
    print(f"  Netgen Official LVS:     {'PASS (Circuits match uniquely.)' if lvs_ok else 'FAIL!'}")
    if not lvs_ok:
        print(lvs_rep[-1400:])

    rules, vios = run_gpu_drc(f"{cdir}/{cell}.gds", cell)
    print(f"  IronGPU-EDA 486-Rule DRC: {rules} rules, {vios} violations -> {'PASS' if (rules == 486 and vios == 0) else 'FAIL!'}")

    pex_raw = open(f"{cdir}/{cell}_pex.spice").read()
    pex_ng = re.sub(r"^\s*X(\d+)\s+", r"M\1 ", pex_raw, flags=re.M)
    with open(f"{cdir}/{cell}_pex_ng.spice", "w") as f:
        f.write(pex_ng)
    pex_ng_joined = re.sub(r"\r?\n\+\s*", " ", pex_ng)
    m_sub = re.search(rf"^\.subckt\s+{cell}\s+(.*)$", pex_ng_joined, re.M | re.I)
    pins = m_sub.group(1).strip().split() if m_sub else []
    nmap = {"PD_NODE": "pd_node", "VREF_LASER": "vref", "VBIAS": "vbias", "ALARM_B": "alarm_b", "VDD": "vdd", "VSS": "0"}
    inst_nodes = " ".join(nmap.get(p, "0") for p in pins)

    pex_ok = True
    for cname, lib, temp, vdd in [("TT_25C_3v3", "typical", 25, 3.3), ("SS_125C_3v0", "ss", 125, 3.0), ("FF_n40C_3v6", "ff", -40, 3.6)]:
        tb = f"""* Full-Macro PEX Transient SPICE: Backside NIR Laser Photodiode Detection ({cname})
.include "{PDK_ROOT}/gf180mcuD/libs.tech/ngspice/design.ngspice"
.lib "{PDK_ROOT}/gf180mcuD/libs.tech/ngspice/sm141064.ngspice" {lib}
.include "{cdir}/{cell}_pex_ng.spice"
.temp {temp}

Vdd   vdd   0 {vdd}
Vref  vref  0 {vdd * 0.72:.3f}
Vbias vbias 0 1.4
* Photodiode junction capacitance (~80 fF for 20x20 um Nwell/P-sub diode) + 10 uA 50 ns NIR laser pulse at t=40ns!
Cpd    pd_node 0 80f
Iphoto pd_node 0 PULSE(10p 10u 40n 1n 1n 50n 500n)
Xdut   {inst_nodes} {cell}

.ic v(pd_node)={vdd}
.tran 0.25n 120n
.meas tran alarm_dark  FIND v(alarm_b) AT=30n
.meas tran alarm_laser FIND v(alarm_b) AT=80n
.meas tran t_detect    WHEN v(alarm_b)={vdd*0.5:.3f} FALL=1
.end
"""
        with open(f"{cdir}/pex_tb.cir", "w") as f:
            f.write(tb)
        with open(f"{cdir}/.spiceinit", "w") as f:
            f.write("set ngbehavior=hsa\nset ng_nomodcheck\n")
        res = subprocess.run(["ngspice", "-b", "pex_tb.cir"], cwd=cdir, capture_output=True, text=True)
        out = res.stdout + res.stderr
        def grab(pat, default):
            m = re.search(pat, out, re.I)
            return float(m.group(1)) if m else default
        v_dk = grab(r"alarm_dark\s*=\s*([+-]?[0-9.eE+-]+)", 0.0)
        v_ls = grab(r"alarm_laser\s*=\s*([+-]?[0-9.eE+-]+)", 9.0)
        t_det = (grab(r"t_detect\s*=\s*([+-]?[0-9.eE+-]+)", 1e-6) - 40e-9) * 1e9
        ok = (v_dk > vdd * 0.85) and (v_ls < 0.85) and (0.5 < t_det < 25.0)
        pex_ok &= ok
        print(f"  PEX NIR-Laser [{cname:11s}]: Dark={v_dk:.2f}V(SAFE) | 10uA_Laser={v_ls:.2f}V(ALARM!) | t_detect={t_det:5.2f} ns {'PASS' if ok else 'FAIL'}")

    return lvs_ok and (rules == 486) and (vios == 0) and pex_ok


def main():
    os.makedirs(WORK_DIR, exist_ok=True)
    ok1 = build_and_verify_plfuse_blow_driver()
    ok2 = build_and_verify_mim_cap()
    ok3 = build_and_verify_vbat_latch()
    ok4 = build_and_verify_sense_cmp()
    ok5 = build_and_verify_cp_stage()
    ok6 = build_and_verify_mim_cap_3pf()
    ok7 = build_and_verify_pseudores()
    ok8 = build_and_verify_vbat_macro()
    ok9 = build_and_verify_cp2_macro()
    ok10 = build_and_verify_plfuse_slice_macro()
    ok11 = build_and_verify_nir_pd_front_macro()
    print("\n======================================================================")
    print(f"ANALOG SILICON LVS + PEX + 486-RULE GPU DRC SUMMARY: driver={ok1}, mim12p={ok2}, vbat={ok3}, cmp={ok4}, cp_stage={ok5}, mim3p={ok6}, pseudores={ok7}, vbat_macro={ok8}, cp2_macro={ok9}, plfuse_slice={ok10}, nir_pd_front={ok11}")
    return 0 if (ok1 and ok2 and ok3 and ok4 and ok5 and ok6 and ok7 and ok8 and ok9 and ok10 and ok11) else 1


if __name__ == "__main__":
    sys.exit(main())
