
gds flatglob *
drc off

proc put_via1 {cx cy} {
    box [expr {$cx - 0.20}]um [expr {$cy - 0.20}]um [expr {$cx + 0.20}]um [expr {$cy + 0.20}]um
    paint metal1
    box [expr {$cx - 0.19}]um [expr {$cy - 0.19}]um [expr {$cx + 0.19}]um [expr {$cy + 0.19}]um
    paint metal2
    box [expr {$cx - 0.13}]um [expr {$cy - 0.13}]um [expr {$cx + 0.13}]um [expr {$cy + 0.13}]um
    paint via1
}

proc put_gate_via1 {cx cy} {
    box [expr {$cx - 0.22}]um [expr {$cy - 0.19}]um [expr {$cx + 0.22}]um [expr {$cy + 0.19}]um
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
    box [expr {$cx - 0.14}]um [expr {$cy - 0.14}]um [expr {$cx + 0.14}]um [expr {$cy + 0.14}]um
    paint via2
}

cellname create wrap_ironse03_hv_level_shifter_cell
load wrap_ironse03_hv_level_shifter_cell

# Bottom NMOS row (y=0.00, L=1.0um -> 0.76um S/G/D pitch for >=0.38um M2.2a clearance + ultra-low leakage!)
box -7.00um  0.00um -7.00um  0.00um; magic::gencell gf180mcu::nfet_06v0 mn_inv w 2.0 l 1.0 nf 1 m 1 guard 1 topc 1 botc 0 doports 0
box  0.00um  0.00um  0.00um  0.00um; magic::gencell gf180mcu::nfet_06v0 mn_l   w 6.0 l 1.0 nf 1 m 1 guard 1 topc 1 botc 0 doports 0
box  6.00um  0.00um  6.00um  0.00um; magic::gencell gf180mcu::nfet_06v0 mn_r   w 6.0 l 1.0 nf 1 m 1 guard 1 topc 1 botc 0 doports 0

# Top PMOS row (y=11.00): 3.3V inverter PMOS (separate Nwell @ x=-7 -> >3.8um NW.2b clear!) + 2x W=2u L=1u VPROG PMOS latch
box -7.00um 11.00um -7.00um 11.00um; magic::gencell gf180mcu::pfet_06v0 mp_inv w 4.0 l 1.0 nf 1 m 1 guard 1 topc 1 botc 0 doports 0
box  0.00um 11.00um  0.00um 11.00um; magic::gencell gf180mcu::pfet_06v0 mp_l   w 2.0 l 1.0 nf 1 m 1 guard 1 topc 1 botc 0 doports 0
box  6.00um 11.00um  6.00um 11.00um; magic::gencell gf180mcu::pfet_06v0 mp_r   w 2.0 l 1.0 nf 1 m 1 guard 1 topc 1 botc 0 doports 0

select top cell
expand
flatten -nolabels ironse03_hv_level_shifter_cell
load ironse03_hv_level_shifter_cell

# 1. Unified VSS rail along bottom NMOS guard rings (y=-0.115..0.115) + M2 source ties
box -7.115um -0.115um 9.10um 0.115um; paint metal1
put_via1 -6.28 1.20; put_via1 -6.28 0.00; box -6.47um -0.19um -6.09um 1.39um; paint metal2
put_via1  0.72 1.20; put_via1  0.72 0.00; box  0.53um -0.19um  0.91um 1.39um; paint metal2
put_via1  6.72 1.20; put_via1  6.72 0.00; box  6.53um -0.19um  6.91um 1.39um; paint metal2
box 2.50um -0.115um 4.50um 0.115um; label VSS center metal1; port make

# 2. Separate VDD_3V3 (mp_inv top guard ring @ y=16.64) & VPROG_5V (mp_l/mp_r top guard rings @ y=14.64)
put_via1 -6.28 12.20; put_via1 -6.28 16.64; box -6.47um 12.01um -6.09um 16.83um; paint metal2
box -6.80um 16.525um -4.40um 16.755um; label VDD_3V3 center metal1; port make

box -0.115um 14.525um 9.10um 14.755um; paint metal1
put_via1 0.72 12.20; put_via1 0.72 14.64; box 0.53um 12.01um 0.91um 14.83um; paint metal2
put_via1 6.72 12.20; put_via1 6.72 14.64; box 6.53um 12.01um 6.91um 14.83um; paint metal2
box 2.50um 14.525um 4.50um 14.755um; label VPROG_5V center metal1; port make

# 3. Four planar parallel M3 signal tracks (y=8.20, 9.00, 9.80, 10.60 — ZERO crossings!)
# For L=1.0: S=x+0.72, G=x+1.48, D=x+2.24!
# Net IN: mn_inv.G (-5.52, 2.98) <-> mp_inv.G (-5.52, 15.98) -> M3 @ y=8.20 -> mn_l.G (1.48, 6.98)
put_gate_via1 -5.52  2.98
put_gate_via1 -5.52 15.98
box -5.71um 2.79um -5.33um 16.17um; paint metal2
put_via2 -5.52 8.20
put_gate_via1 1.48 6.98
box 1.29um 6.79um 1.67um 8.39um; paint metal2
put_via2 1.48 8.20
box -5.71um 8.01um 1.67um 8.39um; paint metal3
box -3.20um 8.01um -1.80um 8.39um; label IN center metal3; port make

# Net IN_B: mn_inv.D (-4.76, 1.20) <-> mp_inv.D (-4.76, 12.20) -> M3 @ y=9.00 -> mn_r.G (7.48, 6.98)
put_via1 -4.76  1.20
put_via1 -4.76 12.20
box -4.95um 1.01um -4.57um 12.39um; paint metal2
put_via2 -4.76 9.00
put_gate_via1 7.48 6.98
box 7.29um 6.79um 7.67um 9.19um; paint metal2
put_via2 7.48 9.00
box -4.95um 8.81um 7.67um 9.19um; paint metal3

# Net OUT_B: mn_l.D (2.24, 1.20) <-> mp_l.D (2.24, 12.20) -> M3 @ y=9.80 -> mp_r.G (7.48, 13.98)
put_via1 2.24  1.20
put_via1 2.24 12.20
box 2.05um 1.01um 2.43um 12.39um; paint metal2
put_via2 2.24 9.80
put_gate_via1 7.48 13.98
box 7.29um 9.61um 7.67um 14.17um; paint metal2
put_via2 7.48 9.80
box 2.05um 9.61um 7.67um 9.99um; paint metal3
box 4.00um 9.61um 5.20um 9.99um; label OUT_B center metal3; port make

# Net OUT: mn_r.D (8.24, 1.20) <-> mp_r.D (8.24, 12.20) -> M3 @ y=10.60 -> mp_l.G (1.48, 13.98)
put_via1 8.24  1.20
put_via1 8.24 12.20
box 8.05um 1.01um 8.43um 12.39um; paint metal2
put_via2 8.24 10.60
put_gate_via1 1.48 13.98
box 1.29um 10.41um 1.67um 14.17um; paint metal2
put_via2 1.48 10.60
box 1.29um 10.41um 8.43um 10.79um; paint metal3
box 4.00um 10.41um 5.20um 10.79um; label OUT center metal3; port make

select top cell
expand
save ironse03_hv_level_shifter_cell.mag
gds write ironse03_hv_level_shifter_cell.gds
extract all
ext2spice lvs
ext2spice -o ironse03_hv_level_shifter_cell_lvs.spice
ext2spice cthresh 0
ext2spice rthresh inf
ext2spice -o ironse03_hv_level_shifter_cell_pex.spice
quit -noprompt
