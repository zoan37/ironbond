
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
    # Shifted slightly upward (+0.07um) so M1 pad clears drain/source M1 below by >=0.25um AND top guard by >=0.30um!
    set my [expr {$cy + 0.07}]
    box [expr {$cx - 0.22}]um [expr {$my - 0.14}]um [expr {$cx + 0.22}]um [expr {$my + 0.14}]um
    paint metal1
    box [expr {$cx - 0.19}]um [expr {$my - 0.19}]um [expr {$cx + 0.19}]um [expr {$my + 0.19}]um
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

cellname create wrap_ironse03_sense_cmp_cell
load wrap_ironse03_sense_cmp_cell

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
flatten -nolabels ironse03_sense_cmp_cell
load ironse03_sense_cmp_cell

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
save ironse03_sense_cmp_cell.mag
gds write ironse03_sense_cmp_cell.gds
extract all
ext2spice lvs
ext2spice -o ironse03_sense_cmp_cell_lvs.spice
ext2spice cthresh 0
ext2spice rthresh 0
ext2spice -o ironse03_sense_cmp_cell_pex.spice
quit -noprompt
