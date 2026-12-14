
gds flatglob *
drc off
addpath /work/ironse03_vbat_latch_cell

proc put_v123 {cx cy} {
    box [expr {$cx - 0.20}]um [expr {$cy - 0.20}]um [expr {$cx + 0.20}]um [expr {$cy + 0.20}]um
    paint metal1
    paint metal2
    paint metal3
    paint metal4
    box [expr {$cx - 0.13}]um [expr {$cy - 0.13}]um [expr {$cx + 0.13}]um [expr {$cy + 0.13}]um
    paint via1
    box [expr {$cx - 0.14}]um [expr {$cy - 0.14}]um [expr {$cx + 0.14}]um [expr {$cy + 0.14}]um
    paint via2
    paint via3
}

cellname create ironse03_vbat_macro
load ironse03_vbat_macro

box 0um 0um 0um 0um;     getcell ironse03_vbat_latch_cell child 0 0; identify u_clean_m
box 45um 0um 45um 0um;   getcell ironse03_vbat_latch_cell child 0 0; identify u_por_m
box 45um 25um 45um 25um; getcell ironse03_vbat_latch_cell child 0 0; identify u_clean_s
box 0um 25um 0um 25um;   getcell ironse03_vbat_latch_cell child 0 0; identify u_por_s

foreach ox {0 45} {
    foreach oy {0 25} {
        box [expr {$ox + 4.00}]um [expr {$oy - 1.00}]um [expr {$ox + 5.00}]um [expr {$oy + 0.115}]um
        paint metal1
        put_v123 [expr {$ox + 4.50}] [expr {$oy - 0.70}]
    }
}
box 4.00um -2.50um 5.00um 25.00um; paint metal4
box 49.00um -2.50um 50.00um 25.00um; paint metal4
box 4.00um -2.50um 50.00um -1.50um; paint metal4
box 24.00um -2.50um 28.00um -1.50um; label VSS center metal4; port make

foreach ox {0 45} {
    foreach oy {0 25} {
        box [expr {$ox + 6.00}]um [expr {$oy + 8.525}]um [expr {$ox + 7.00}]um [expr {$oy + 9.65}]um
        paint metal1
        put_v123 [expr {$ox + 6.50}] [expr {$oy + 9.35}]
    }
}
box 6.00um 8.80um 7.00um 36.50um; paint metal4
box 51.00um 8.80um 52.00um 36.50um; paint metal4
box 6.00um 35.50um 52.00um 36.50um; paint metal4
box 24.00um 35.50um 28.00um 36.50um; label VBAT center metal4; port make

foreach ox {0 45} {
    foreach oy {0 25} {
        # Bring VDD_OK (Mn_iso.G @ ox-9.17, oy+2.98) LEFT on M2 to ox-11.80 (100% outside Mn_iso guard ring!) -> V2/V3 -> M4!
        box [expr {$ox - 9.39}]um [expr {$oy + 2.84}]um [expr {$ox - 8.95}]um [expr {$oy + 3.12}]um; paint metal1
        box [expr {$ox - 11.99}]um [expr {$oy + 2.79}]um [expr {$ox - 8.98}]um [expr {$oy + 3.17}]um; paint metal2
        box [expr {$ox - 9.30}]um [expr {$oy + 2.85}]um [expr {$ox - 9.04}]um [expr {$oy + 3.11}]um; paint via1
        box [expr {$ox - 12.00}]um [expr {$oy + 2.78}]um [expr {$ox - 11.60}]um [expr {$oy + 3.18}]um; paint metal2; paint metal3; paint metal4
        box [expr {$ox - 11.94}]um [expr {$oy + 2.84}]um [expr {$ox - 11.66}]um [expr {$oy + 3.12}]um; paint via2; paint via3
    }
}
# Stop VDD_OK M4 vertical trunks at y=31.0 (4.5um clear of VBAT M4 @ y=35.5..36.5!) and bridge horizontally on Metal5!
box -12.15um 2.60um -11.45um 31.00um; paint metal4
box 32.85um 2.60um 33.55um 31.00um; paint metal4
box -11.94um 30.36um -11.66um 30.64um; paint via4
box 33.06um 30.36um 33.34um 30.64um; paint via4
box -12.15um 30.10um 33.55um 30.90um; paint metal5
box 10.00um 30.10um 14.00um 30.90um; label VDD_OK center metal5; port make

box 4.30um 3.59um 4.90um 3.99um;     paint metal3; label QM_CLEAN    center metal3; port make
box 4.30um 4.59um 4.90um 4.99um;     paint metal3; label QBM_CLEAN   center metal3; port make
box -4.22um 2.065um -3.82um 2.295um; paint metal1; label SET_CLEAN_M center metal1; port make
box 12.78um 2.065um 13.18um 2.295um; paint metal1; label SET_DIRTY_M center metal1; port make

box 49.30um 28.59um 49.90um 28.99um; paint metal3; label QS_CLEAN    center metal3; port make
box 49.30um 29.59um 49.90um 29.99um; paint metal3; label QBS_CLEAN   center metal3; port make
box 40.78um 27.065um 41.18um 27.295um; paint metal1; label SET_CLEAN_S center metal1; port make
box 57.78um 27.065um 58.18um 27.295um; paint metal1; label SET_DIRTY_S center metal1; port make

box 49.30um 3.59um 49.90um 3.99um;     paint metal3; label QM_POR    center metal3; port make
box 49.30um 4.59um 49.90um 4.99um;     paint metal3; label QBM_POR   center metal3; port make
box 40.78um 2.065um 41.18um 2.295um;   paint metal1; label CLR_POR_M center metal1; port make
box 57.78um 2.065um 58.18um 2.295um;   paint metal1; label SET_POR_M center metal1; port make

box 4.30um 28.59um 4.90um 28.99um;     paint metal3; label QS_POR    center metal3; port make
box 4.30um 29.59um 4.90um 29.99um;     paint metal3; label QBS_POR   center metal3; port make
box -4.22um 27.065um -3.82um 27.295um; paint metal1; label CLR_POR_S center metal1; port make
box 12.78um 27.065um 13.18um 27.295um; paint metal1; label SET_POR_S center metal1; port make

select top cell
expand
save ironse03_vbat_macro.mag
gds write ironse03_vbat_macro.gds
extract all
ext2spice lvs
ext2spice -o ironse03_vbat_macro_lvs.spice
ext2spice cthresh 0
ext2spice rthresh inf
ext2spice -o ironse03_vbat_macro_pex.spice
quit -noprompt
