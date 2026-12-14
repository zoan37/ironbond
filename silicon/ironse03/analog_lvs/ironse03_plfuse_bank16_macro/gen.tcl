
gds flatglob *
drc off
addpath /work/ironse03_plfuse_sel_cell
addpath /work/ironse03_plfuse_slice_macro
addpath /work/ironse03_plfuse_blow_driver
addpath /work/ironse03_sense_cmp_cell

proc put_via2 {cx cy} {
    box [expr {$cx - 0.19}]um [expr {$cy - 0.19}]um [expr {$cx + 0.19}]um [expr {$cy + 0.19}]um
    paint metal2
    paint metal3
    # Audit P0-1 FIX: gf180mcuD-cifout.tech requires squares-grid 10 260 260 -> >= 0.28x0.28 um (±0.14 um)!
    box [expr {$cx - 0.14}]um [expr {$cy - 0.14}]um [expr {$cx + 0.14}]um [expr {$cy + 0.14}]um
    paint via2
}

cellname create ironse03_plfuse_bank16_macro
load ironse03_plfuse_bank16_macro

box 0.00um 0um 0.00um 0um
getcell ironse03_plfuse_sel_cell child 0 0
identify u_sel_0
box 4.50um -1.60um 6.50um 0.115um; paint metal1
box 4.00um 0.450um 7.20um 0.680um; paint metal1; label SEL_0 center metal1; port make
box 4.50um 9.45um 6.70um 10.55um; paint metal2; label F_ANODE_0 center metal2; port make
box 13.00um 0um 13.00um 0um
getcell ironse03_plfuse_sel_cell child 0 0
identify u_sel_1
box 17.50um -1.60um 19.50um 0.115um; paint metal1
box 17.00um 0.450um 20.20um 0.680um; paint metal1; label SEL_1 center metal1; port make
box 17.50um 9.45um 19.70um 10.55um; paint metal2; label F_ANODE_1 center metal2; port make
box 26.00um 0um 26.00um 0um
getcell ironse03_plfuse_sel_cell child 0 0
identify u_sel_2
box 30.50um -1.60um 32.50um 0.115um; paint metal1
box 30.00um 0.450um 33.20um 0.680um; paint metal1; label SEL_2 center metal1; port make
box 30.50um 9.45um 32.70um 10.55um; paint metal2; label F_ANODE_2 center metal2; port make
box 39.00um 0um 39.00um 0um
getcell ironse03_plfuse_sel_cell child 0 0
identify u_sel_3
box 43.50um -1.60um 45.50um 0.115um; paint metal1
box 43.00um 0.450um 46.20um 0.680um; paint metal1; label SEL_3 center metal1; port make
box 43.50um 9.45um 45.70um 10.55um; paint metal2; label F_ANODE_3 center metal2; port make
box 52.00um 0um 52.00um 0um
getcell ironse03_plfuse_sel_cell child 0 0
identify u_sel_4
box 56.50um -1.60um 58.50um 0.115um; paint metal1
box 56.00um 0.450um 59.20um 0.680um; paint metal1; label SEL_4 center metal1; port make
box 56.50um 9.45um 58.70um 10.55um; paint metal2; label F_ANODE_4 center metal2; port make
box 65.00um 0um 65.00um 0um
getcell ironse03_plfuse_sel_cell child 0 0
identify u_sel_5
box 69.50um -1.60um 71.50um 0.115um; paint metal1
box 69.00um 0.450um 72.20um 0.680um; paint metal1; label SEL_5 center metal1; port make
box 69.50um 9.45um 71.70um 10.55um; paint metal2; label F_ANODE_5 center metal2; port make
box 78.00um 0um 78.00um 0um
getcell ironse03_plfuse_sel_cell child 0 0
identify u_sel_6
box 82.50um -1.60um 84.50um 0.115um; paint metal1
box 82.00um 0.450um 85.20um 0.680um; paint metal1; label SEL_6 center metal1; port make
box 82.50um 9.45um 84.70um 10.55um; paint metal2; label F_ANODE_6 center metal2; port make
box 91.00um 0um 91.00um 0um
getcell ironse03_plfuse_sel_cell child 0 0
identify u_sel_7
box 95.50um -1.60um 97.50um 0.115um; paint metal1
box 95.00um 0.450um 98.20um 0.680um; paint metal1; label SEL_7 center metal1; port make
box 95.50um 9.45um 97.70um 10.55um; paint metal2; label F_ANODE_7 center metal2; port make
box 104.00um 0um 104.00um 0um
getcell ironse03_plfuse_sel_cell child 0 0
identify u_sel_8
box 108.50um -1.60um 110.50um 0.115um; paint metal1
box 108.00um 0.450um 111.20um 0.680um; paint metal1; label SEL_8 center metal1; port make
box 108.50um 9.45um 110.70um 10.55um; paint metal2; label F_ANODE_8 center metal2; port make
box 117.00um 0um 117.00um 0um
getcell ironse03_plfuse_sel_cell child 0 0
identify u_sel_9
box 121.50um -1.60um 123.50um 0.115um; paint metal1
box 121.00um 0.450um 124.20um 0.680um; paint metal1; label SEL_9 center metal1; port make
box 121.50um 9.45um 123.70um 10.55um; paint metal2; label F_ANODE_9 center metal2; port make
box 130.00um 0um 130.00um 0um
getcell ironse03_plfuse_sel_cell child 0 0
identify u_sel_10
box 134.50um -1.60um 136.50um 0.115um; paint metal1
box 134.00um 0.450um 137.20um 0.680um; paint metal1; label SEL_10 center metal1; port make
box 134.50um 9.45um 136.70um 10.55um; paint metal2; label F_ANODE_10 center metal2; port make
box 143.00um 0um 143.00um 0um
getcell ironse03_plfuse_sel_cell child 0 0
identify u_sel_11
box 147.50um -1.60um 149.50um 0.115um; paint metal1
box 147.00um 0.450um 150.20um 0.680um; paint metal1; label SEL_11 center metal1; port make
box 147.50um 9.45um 149.70um 10.55um; paint metal2; label F_ANODE_11 center metal2; port make
box 156.00um 0um 156.00um 0um
getcell ironse03_plfuse_sel_cell child 0 0
identify u_sel_12
box 160.50um -1.60um 162.50um 0.115um; paint metal1
box 160.00um 0.450um 163.20um 0.680um; paint metal1; label SEL_12 center metal1; port make
box 160.50um 9.45um 162.70um 10.55um; paint metal2; label F_ANODE_12 center metal2; port make
box 169.00um 0um 169.00um 0um
getcell ironse03_plfuse_sel_cell child 0 0
identify u_sel_13
box 173.50um -1.60um 175.50um 0.115um; paint metal1
box 173.00um 0.450um 176.20um 0.680um; paint metal1; label SEL_13 center metal1; port make
box 173.50um 9.45um 175.70um 10.55um; paint metal2; label F_ANODE_13 center metal2; port make
box 182.00um 0um 182.00um 0um
getcell ironse03_plfuse_sel_cell child 0 0
identify u_sel_14
box 186.50um -1.60um 188.50um 0.115um; paint metal1
box 186.00um 0.450um 189.20um 0.680um; paint metal1; label SEL_14 center metal1; port make
box 186.50um 9.45um 188.70um 10.55um; paint metal2; label F_ANODE_14 center metal2; port make
box 195.00um 0um 195.00um 0um
getcell ironse03_plfuse_sel_cell child 0 0
identify u_sel_15
box 199.50um -1.60um 201.50um 0.115um; paint metal1
box 199.00um 0.450um 202.20um 0.680um; paint metal1; label SEL_15 center metal1; port make
box 199.50um 9.45um 201.70um 10.55um; paint metal2; label F_ANODE_15 center metal2; port make

# Audit P0-6 FIX: Ultra-wide 4.0 um stacked M2+M3 HV Bitline bus + parallel Via2 stitches (<4 Ohm worst-case IR drop!)
box 0.50um 2.45um 210.50um 6.45um
paint metal2
box 0.50um 2.45um 234.30um 6.45um
paint metal3
for {set vx 4.0} {$vx <= 209.0} {set vx [expr {$vx + 13.0}]} {
    put_via2 $vx 3.00
    put_via2 $vx 4.20
    put_via2 $vx 5.40
}

box 212.00um 0um 212.00um 0um
getcell ironse03_plfuse_slice_macro child 0 0
identify u_slice

# Wide 4.2 um M3 riser + 8x Via2 (4x2 array @ x=17.5..20.8, y=7.95 & 8.85, 1.2 um clear of u_slice Via2 @ x=22.0 & VSS M2 @ x=22.8!)
box 229.00um 2.45um 233.40um 9.20um
paint metal3
box 229.00um 7.60um 234.30um 9.20um
paint metal2
foreach vx {229.50 230.60 231.70 232.80} {
    put_via2 $vx 7.95
    put_via2 $vx 8.85
}

# Audit P0-3 FIX: Expose BL port so single read pullup R_pu connects on BL side (VPROG=0V during read -> ZERO NMOS body-effect choke!)
box 100.00um 2.45um 106.00um 6.45um
label BL center metal3
port make

# Shared bottom VSS M1 trunk across all 16 switches + u_slice.VSS!
box 4.50um -2.60um 238.00um -1.10um
paint metal1
box 100.00um -2.60um 106.00um -1.10um
label VSS center metal1
port make

# Remaining top-level ports bound to u_slice pins (u_cmp shifted +2 um -> x=30 inside u_slice!)
box 222.00um 10.935um 225.00um 11.220um; paint metal1; label PROG_EN     center metal1; port make
box 243.15um  4.865um 243.50um  5.095um; paint metal1; label VREF_MARGIN center metal1; port make
box 249.25um  4.865um 249.70um  5.095um; paint metal1; label VBIAS       center metal1; port make
box 244.97um  6.600um 245.35um  7.400um; paint metal2; label OUT_B       center metal2; port make
box 243.40um 14.525um 244.40um 14.755um; paint metal1; label VDD         center metal1; port make

select top cell
expand
save ironse03_plfuse_bank16_macro.mag
gds write ironse03_plfuse_bank16_macro_mos.gds
extract all
ext2spice lvs
ext2spice -o ironse03_plfuse_bank16_macro_lvs.spice
ext2spice cthresh 0
ext2spice rthresh inf
ext2spice -o ironse03_plfuse_bank16_macro_pex.spice
quit -noprompt
