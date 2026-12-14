
gds flatglob *
drc off

proc put_via1 {cx cy} {
    box [expr {$cx - 0.14}]um [expr {$cy - 0.19}]um [expr {$cx + 0.14}]um [expr {$cy + 0.19}]um
    paint metal1
    box [expr {$cx - 0.19}]um [expr {$cy - 0.19}]um [expr {$cx + 0.19}]um [expr {$cy + 0.19}]um
    paint metal2
    box [expr {$cx - 0.13}]um [expr {$cy - 0.13}]um [expr {$cx + 0.13}]um [expr {$cy + 0.13}]um
    paint via1
}

proc put_gate_via1 {cx cy} {
    set my [expr {$cy + 0.07}]
    box [expr {$cx - 0.22}]um [expr {$my - 0.14}]um [expr {$cx + 0.22}]um [expr {$my + 0.14}]um
    paint metal1
    box [expr {$cx - 0.14}]um [expr {$my - 0.19}]um [expr {$cx + 0.14}]um [expr {$my + 0.19}]um
    paint metal2
    box [expr {$cx - 0.13}]um [expr {$my - 0.13}]um [expr {$cx + 0.13}]um [expr {$my + 0.13}]um
    paint via1
}

proc put_via2 {cx cy} {
    box [expr {$cx - 0.19}]um [expr {$cy - 0.19}]um [expr {$cx + 0.19}]um [expr {$cy + 0.19}]um
    paint metal2
    paint metal3
    # Audit P0-1 FIX: gf180mcuD-cifout.tech requires squares-grid 10 260 260 -> >= 0.28x0.28 um (±0.14 um)!
    box [expr {$cx - 0.14}]um [expr {$cy - 0.14}]um [expr {$cx + 0.14}]um [expr {$cy + 0.14}]um
    paint via2
}

proc paint_ring {layer x0 y0 x1 y1 w} {
    box ${x0}um ${y0}um ${x1}um [expr {$y0 + $w}]um
    paint $layer
    box ${x0}um [expr {$y1 - $w}]um ${x1}um ${y1}um
    paint $layer
    box ${x0}um ${y0}um [expr {$x0 + $w}]um ${y1}um
    paint $layer
    box [expr {$x1 - $w}]um ${y0}um ${x1}um ${y1}um
    paint $layer
}

cellname create wrap_ironse03_cp_stage_cell
load wrap_ironse03_cp_stage_cell

box 0.00um 0.00um 0.00um 0.00um
magic::gencell gf180mcu::nfet_06v0 mn_pair w 10.0 l 0.70 nf 2 m 1 guard 1 topc 1 botc 0 doports 0

box 0.00um 22.00um 0.00um 22.00um
magic::gencell gf180mcu::pfet_06v0 mp_pair w 10.0 l 0.70 nf 2 m 1 guard 1 topc 1 botc 0 doports 0

select top cell
expand
flatten -nolabels ironse03_cp_stage_cell
load ironse03_cp_stage_cell

# 0A. Deep N-Well (DNWELL 12,0) + Isolated LVPWELL (204,0) enclosing mn_pair!
box -4.20um -4.20um 8.10um 15.80um
paint dnwell
box -1.20um -1.20um 5.10um 12.80um
paint pwell

# 0B. Continuous 5V DNWELL Ntap ring (mvnsd width=0.90um >= 0.86um NW.1a_MV!) inside DNWELL outside LVPWELL -> tied to VOUT!
# Audit P0-2 FIX: Paint nwell ring over mvnsd + >= +-0.14um mvnsc/psc boxes so hierarchical gds read ties DNWELL cleanly (0 floating nodes!)
paint_ring nwell  -3.35 -3.35 7.25 14.95 1.30
paint_ring mvnsd  -3.15 -3.15 7.05 14.75 0.90
paint_ring metal1 -3.00 -3.00 6.90 14.60 0.60
for {set cx -2.50} {$cx <= 6.40} {set cx [expr {$cx + 1.10}]} {
    box [expr {$cx - 0.14}]um -2.84um [expr {$cx + 0.14}]um -2.56um
    paint mvnsc
    box [expr {$cx - 0.14}]um 14.16um [expr {$cx + 0.14}]um 14.44um
    paint mvnsc
}
for {set cy -1.60} {$cy <= 13.40} {set cy [expr {$cy + 1.50}]} {
    box -2.84um [expr {$cy - 0.14}]um -2.56um [expr {$cy + 0.14}]um
    paint mvnsc
    box 6.46um [expr {$cy - 0.14}]um 6.74um [expr {$cy + 0.14}]um
    paint mvnsc
}

# 0C. Dedicated outer P-sub guard ring (DN.3 & DF.18 >= 2.5um outside DNWELL!) -> port SUB (VSS)
paint_ring psd    -7.60 -7.60 11.50 19.20 0.60
paint_ring metal1 -7.50 -7.50 11.40 19.10 0.40
for {set cx -6.80} {$cx <= 10.80} {set cx [expr {$cx + 1.60}]} {
    box [expr {$cx - 0.14}]um -7.44um [expr {$cx + 0.14}]um -7.16um
    paint psc
    box [expr {$cx - 0.14}]um 18.76um [expr {$cx + 0.14}]um 19.04um
    paint psc
}
for {set cy -6.00} {$cy <= 17.50} {set cy [expr {$cy + 1.60}]} {
    box -7.44um [expr {$cy - 0.14}]um -7.16um [expr {$cy + 0.14}]um
    paint psc
    box 11.06um [expr {$cy - 0.14}]um 11.34um [expr {$cy + 0.14}]um
    paint psc
}
box 1.00um -7.50um 2.80um -7.10um
label SUB center metal1
port make

# 1. VIN (mn_pair center S @ 1.94, 4.00 -> isolated LVPWELL Ptap guard ring @ 1.94, 0.00 via M2)
put_via1 1.94 4.00
put_via1 1.94 0.00
box 1.75um -0.19um 2.13um 4.19um
paint metal2
box 1.75um 1.50um 2.13um 2.50um
label VIN center metal2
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
box 2.41um 16.36um 2.69um 16.64um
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
box 1.19um 17.36um 1.47um 17.64um
paint via2
put_via2 3.22 17.50
box 1.14um 17.31um 3.41um 17.69um
paint metal3
box 1.90um 17.31um 2.50um 17.69um
label NB center metal3
port make

select top cell
expand
save ironse03_cp_stage_cell.mag
gds write ironse03_cp_stage_cell.gds
extract all
ext2spice lvs
ext2spice -o ironse03_cp_stage_cell_lvs.spice
ext2spice cthresh 0
ext2spice rthresh 0
ext2spice -o ironse03_cp_stage_cell_pex.spice
quit -noprompt
