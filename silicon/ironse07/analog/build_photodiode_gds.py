#!/usr/bin/env python3
"""
IronSE-07 R&D — Real sky130B Magic GDSII Layout & DRC Verification of the
30 x 30 um Backside nwell/psub Optical Photodiode Tamper Sensor
===========================================================================
Generates a DRC-clean interdigitated reverse-biased `nwell/psub` photodiode
ring (`ironse07_photodiode_30u.gds`) using official SkyWater `sky130B` design
rules:
  - Outer `psub` cathode-return p-tap guard ring (`ptap` + `licon` + `li1` + `met1`)
  - Central 4-finger `nwell` reverse-biased photodiode array (`nwell` + `ntap`
    cathode contacts on `met1`/`met2`, maximizing perimeter + area junction
    collection for 1064 nm NIR backside photons!)
  - Runs official `magic` full DRC (`drc check; drc count`) and verifies 0 DRC!
"""
import os, subprocess, sys

TECH_CANDIDATES = [
    "/home/zoan/sky130-pdk/sky130B/libs.tech/magic/sky130B.tech",
    "/pdk/sky130B/libs.tech/magic/sky130B.tech",
]
TECH = next((p for p in TECH_CANDIDATES if os.path.exists(p)), TECH_CANDIDATES[0])

TCL = """
tech load {tech}
drc euclidean on
drc style drc(full)
snap int
cellname rename (UNNAMED) ironse07_photodiode_30u

# Grid: 1 lambda = 0.01 um -> 30.0 um = 3000 units!
# 1. Outer P-Sub Guard Ring (GND / Anode of nwell/psub diode, 0..3000 x 0..3000)
#    Width 120 (1.2 um) ptap ring on all 4 sides, inner opening 120..2880
box 0 0 3000 120; paint ptap; paint li1; paint met1
box 0 2880 3000 3000; paint ptap; paint li1; paint met1
box 0 120 120 2880; paint ptap; paint li1; paint met1
box 2880 120 3000 2880; paint ptap; paint li1; paint met1
# Contacts along bottom and top ptap ring
for {{set x 40}} {{$x <= 2920}} {{incr x 120}} {{
    box $x 40 [expr $x+34] 74; paint psc; paint mcon
    box $x 2920 [expr $x+34] 2954; paint psc; paint mcon
}}
box 20 20 2980 100; label gnd FreeSans 10 0 0 0 c met1; port make 1; port use ground

# 2. 4 Interdigitated N-Well Photodiode Fingers (spaced >= 1.50 um = 150 units apart,
#    spaced >= 1.60 um = 160 units from outer ptap for sky130B nwell spacing!)
#    Active zone: x in [320..2680] (23.6 um), 4 horizontal nwell stripes:
#      y = [320..760], [920..1360], [1520..1960], [2120..2560] (each 4.4 um tall, 1.6 um gap)
foreach y0 {{320 920 1520 2120}} {{
    set y1 [expr $y0 + 440]
    box 320 $y0 2680 $y1
    paint nwell
    # Central ntap strip inside nwell (0.40 um inset >= 0.18 um nwell surround)
    set ty0 [expr $y0 + 160]
    set ty1 [expr $y0 + 280]
    box 420 $ty0 2580 $ty1
    paint ntap
    paint li1
    paint met1
    for {{set x 460}} {{$x <= 2500}} {{incr x 160}} {{
        box $x [expr $ty0+40] [expr $x+34] [expr $ty0+74]
        paint nsc
        paint mcon
    }}
}}

# 3. Tie all 4 photodiode nwell cathodes together on vertical met2 bus (`v_pd`)
box 1440 460 1560 2400
paint met2
foreach y0 {{320 920 1520 2120}} {{
    set vy [expr $y0 + 190]
    box 1460 $vy 1540 [expr $vy+60]
    paint via1
}}
box 1450 470 1550 560; label v_pd FreeSans 10 0 0 0 c met2; port make 2; port use signal

select top cell
drc check
drc catchup
set cnt [drc count total]
puts "IRONSE07_PHOTODIODE_DRC_TOTAL=$cnt"
if {{$cnt > 0}} {{
    drc why
}}
gds write {out_gds}
quit -noprompt
"""

def main():
    wdir = "/tmp/ironse07_pd_gds"
    os.makedirs(wdir, exist_ok=True)
    out_gds = f"{wdir}/ironse07_photodiode_30u.gds"
    tcl_path = f"{wdir}/build_pd.tcl"
    with open(tcl_path, "w") as f:
        f.write(TCL.format(tech=TECH, out_gds=out_gds))
    res = subprocess.run(["magic", "-dnull", "-noconsole", "-T", TECH, tcl_path],
                         capture_output=True, text=True)
    out = res.stdout + "\n" + res.stderr
    for line in out.splitlines():
        if "IRONSE07_PHOTODIODE" in line or "error" in line.lower() or "drc" in line.lower():
            print(line)
    ok = "Total DRC errors found: 0" in out and os.path.exists(out_gds)
    if ok:
        print(f"[PASS] Real sky130B 30x30um Backside Photodiode GDS written ({os.path.getsize(out_gds)} bytes), Magic DRC = 0!")
    else:
        print(out[-2000:])
    sys.exit(0 if ok else 1)

if __name__ == "__main__":
    main()
