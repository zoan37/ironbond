
gds flatglob *
drc off
addpath /work/ironse03_sense_cmp_cell
addpath /work/ironse03_pseudores_cell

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

cellname create ironse03_nir_pd_front_macro
load ironse03_nir_pd_front_macro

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
save ironse03_nir_pd_front_macro.mag
gds write ironse03_nir_pd_front_macro.gds
extract all
ext2spice lvs
ext2spice -o ironse03_nir_pd_front_macro_lvs.spice
ext2spice cthresh 0
ext2spice rthresh inf
ext2spice -o ironse03_nir_pd_front_macro_pex.spice
quit -noprompt
