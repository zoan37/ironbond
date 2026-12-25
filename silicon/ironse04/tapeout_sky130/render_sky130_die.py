#!/usr/bin/env python3
"""Render high-resolution sky130B GDSII die shot of IronSE-04 using KLayout."""
import subprocess, sys, os

GDS_IN  = sys.argv[1] if len(sys.argv) > 1 else "/work/tapeout_sky130/runs/run_v1/final/gds/ironse04_top.gds"
PNG_OUT = sys.argv[2] if len(sys.argv) > 2 else "/work/tapeout_sky130/ironse04_sky130_die_shot.png"

klayout_py = f"""
import pya
lv = pya.LayoutView()
lv.load_layout("{GDS_IN}", 0)
lyp = "/pdk/sky130B/libs.tech/klayout/tech/sky130B.lyp"
import os
if os.path.exists(lyp):
    lv.load_layer_props(lyp)
lv.max_hier()
lv.zoom_fit()
lv.set_config("background-color", "#0b0e14")
lv.set_config("grid-visible", "false")
lv.save_image("{PNG_OUT}", 2400, 2400)
print("Rendered -> {PNG_OUT}")
"""

with open("/tmp/render_is04.py", "w") as f:
    f.write(klayout_py)

cmd = ["klayout", "-z", "-r", "/tmp/render_is04.py"]
subprocess.run(cmd, check=True)
