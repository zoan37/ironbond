
gds flatglob *
drc off
addpath /work/ironse03_plfuse_blow_driver
addpath /work/ironse03_sense_cmp_cell

proc put_via1 {cx cy} {
    box [expr {$cx - 0.19}]um [expr {$cy - 0.19}]um [expr {$cx + 0.19}]um [expr {$cy + 0.19}]um
    paint metal1
    paint metal2
    box [expr {$cx - 0.13}]um [expr {$cy - 0.13}]um [expr {$cx + 0.13}]um [expr {$cy + 0.13}]um
    paint via1
}

proc put_gate_via1 {cx cy} {
    box [expr {$cx - 0.22}]um [expr {$cy - 0.14}]um [expr {$cx + 0.22}]um [expr {$cy + 0.14}]um
    paint metal1
    box [expr {$cx - 0.19}]um [expr {$cy - 0.19}]um [expr {$cx + 0.19}]um [expr {$cy + 0.19}]um
    paint metal2
    box [expr {$cx - 0.13}]um [expr {$cy - 0.13}]um [expr {$cx + 0.13}]um [expr {$cy + 0.13}]um
    paint via1
}

proc put_via2 {cx cy} {
    box [expr {$cx - 0.19}]um [expr {$cy - 0.19}]um [expr {$cx + 0.19}]um [expr {$cy + 0.19}]um
    paint metal2
    paint metal3
    box [expr {$cx - 0.13}]um [expr {$cy - 0.13}]um [expr {$cx + 0.13}]um [expr {$cy + 0.13}]um
    paint via2
}

cellname create ironse03_plfuse_slice_macro
load ironse03_plfuse_slice_macro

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
save ironse03_plfuse_slice_macro.mag
gds write ironse03_plfuse_slice_macro.gds
extract all
ext2spice lvs
ext2spice -o ironse03_plfuse_slice_macro_lvs.spice
ext2spice cthresh 0
ext2spice rthresh inf
ext2spice -o ironse03_plfuse_slice_macro_pex.spice
quit -noprompt
