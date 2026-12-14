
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
    box [expr {$cx - 0.20}]um [expr {$cy - 0.20}]um [expr {$cx + 0.20}]um [expr {$cy + 0.20}]um
    paint metal2
    paint metal3
    box [expr {$cx - 0.14}]um [expr {$cy - 0.14}]um [expr {$cx + 0.14}]um [expr {$cy + 0.14}]um
    paint via2
}

cellname create ironse03_plfuse_slice_macro
load ironse03_plfuse_slice_macro

box 0um 0um 0um 0um
getcell ironse03_plfuse_blow_driver child 0 0
identify u_drv

box 30um 0um 30um 0um
getcell ironse03_sense_cmp_cell child 0 0
identify u_cmp

# 1. FUSE_BOT (u_drv.DRAIN M2 @ (22.0, 8.5) <-> u_cmp.IN_P M1 @ (32.55, 5.12) via M3 bridge!)
box 32.03um 4.98um 32.73um 5.26um
paint metal1
put_gate_via1 32.25 5.12
put_via2 32.25 5.12
box 21.80um 4.92um 32.45um 5.32um
paint metal3
box 21.80um 4.92um 22.20um 8.70um
paint metal3
put_via2 22.00 8.50
box 21.80um 8.00um 22.85um 9.00um
label FUSE_BOT center metal2
port make

# 2. Audit P0-4 FIX: High-current 20-Via1 (2x10 array) + 3.6 um wide M2/M1 HV VSS_PROG bus!
#    u_drv.SOURCE M2 spans y=4.25..7.10 -> widen onto 20-Via1 trunk at x=24.4..27.4, y=0.5..7.1!
box 22.80um 4.25um 27.60um 7.10um
paint metal2
box 24.40um -2.60um 27.60um 7.10um
paint metal2
box 24.40um -2.60um 27.60um 11.755um
paint metal1
# 2 cols x 10 rows = 20 parallel Via1s (0.60 um pitch >> 0.26 um V1.2a -> 20x EM margin!)
foreach vx {25.10 26.70} {
    foreach vy {0.40 1.05 1.70 2.35 3.00 3.65 4.30 4.95 5.60 6.25} {
        put_via1 $vx $vy
    }
}
# Tie u_drv top bulk ring to wide VSS trunk + Kelvin star-tap to u_cmp.VSS at bottom y=-2.60..-1.10!
box 23.40um 11.525um 27.60um 11.755um
paint metal1
box 24.40um -2.60um 30.60um -1.10um
paint metal1
box 30.00um -2.60um 30.60um 0.115um
paint metal1
box 25.00um -2.60um 27.60um -1.10um
label VSS center metal1
port make

# 3. Remaining top-level ports (u_cmp shifted to x=30 um!)
box 10.00um 10.935um 13.00um 11.220um; paint metal1; label PROG_EN     center metal1; port make
box 31.15um  4.865um 31.50um  5.095um; paint metal1; label VREF_MARGIN center metal1; port make
box 37.25um  4.865um 37.70um  5.095um; paint metal1; label VBIAS       center metal1; port make
box 32.97um  6.600um 33.35um  7.400um; paint metal2; label OUT_B       center metal2; port make
box 31.40um 14.525um 32.40um 14.755um; paint metal1; label VDD         center metal1; port make

select top cell
expand
save ironse03_plfuse_slice_macro.mag
gds write ironse03_plfuse_slice_macro.gds
extract all
ext2spice lvs
ext2spice -o ironse03_plfuse_slice_macro_lvs.spice
ext2spice cthresh 0
ext2spice rthresh 0.1
ext2spice -o ironse03_plfuse_slice_macro_pex.spice
quit -noprompt
