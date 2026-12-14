
gds flatglob *
drc off

proc put_via1 {cx cy} {
    box [expr {$cx - 0.14}]um [expr {$cy - 0.20}]um [expr {$cx + 0.14}]um [expr {$cy + 0.20}]um
    paint metal1
    box [expr {$cx - 0.19}]um [expr {$cy - 0.19}]um [expr {$cx + 0.19}]um [expr {$cy + 0.19}]um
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

cellname create wrap_ironse03_vbat_latch_cell
load wrap_ironse03_vbat_latch_cell

box -10.50um 0.00um -10.50um 0.00um
magic::gencell gf180mcu::nfet_06v0 mn_iso w 2.0 l 0.7 nf 1 m 1 guard 1 topc 1 botc 0 doports 0
box -5.50um 0.00um -5.50um 0.00um
magic::gencell gf180mcu::nfet_06v0 mn_sc w 1.2 l 1.0 nf 1 m 1 guard 1 topc 1 botc 0 doports 0
box 0.00um 0.00um 0.00um 0.00um
magic::gencell gf180mcu::nfet_06v0 mn_a w 0.6 l 1.0 nf 1 m 1 guard 1 topc 1 botc 0 doports 0
box 6.00um 0.00um 6.00um 0.00um
magic::gencell gf180mcu::nfet_06v0 mn_b w 0.6 l 1.0 nf 1 m 1 guard 1 topc 1 botc 0 doports 0
box 11.50um 0.00um 11.50um 0.00um
magic::gencell gf180mcu::nfet_06v0 mn_sd w 1.2 l 1.0 nf 1 m 1 guard 1 topc 1 botc 0 doports 0
box 16.50um 0.00um 16.50um 0.00um
magic::gencell gf180mcu::nfet_06v0 mn_por w 2.0 l 2.0 nf 1 m 1 guard 1 topc 1 botc 0 doports 0
box 0.00um 6.00um 0.00um 6.00um
magic::gencell gf180mcu::pfet_06v0 mp_a w 1.0 l 1.0 nf 1 m 1 guard 1 topc 1 botc 0 doports 0
box 6.00um 6.00um 6.00um 6.00um
magic::gencell gf180mcu::pfet_06v0 mp_b w 1.0 l 1.0 nf 1 m 1 guard 1 topc 1 botc 0 doports 0

select top cell
expand
flatten -nolabels ironse03_vbat_latch_cell
load ironse03_vbat_latch_cell

# 1. VSS rail along all 6 bottom NMOS guard rings (y = -0.115..+0.115 um, M1)
box -10.615um -0.115um 20.575um 0.115um
paint metal1
put_via1 -9.78 1.20; put_via1 -9.78 0.00; box -9.97um -0.19um -9.59um 1.39um; paint metal2
put_via1  0.72 1.00; put_via1  0.72 0.00; box  0.53um -0.19um  0.91um 1.19um; paint metal2
put_via1  8.24 1.00; put_via1  8.24 0.00; box  8.05um -0.19um  8.43um 1.19um; paint metal2
put_via1 17.22 1.20; put_via1 17.22 0.00; box 17.03um -0.19um 17.41um 1.39um; paint metal2
put_via1 19.74 1.20; put_via1 19.74 0.00; box 19.55um -0.19um 19.93um 1.39um; paint metal2
box 4.00um -0.115um 5.00um 0.115um
label VSS center metal1
port make

# 1b. Isolated Write Return VSS_WR (Miso.D @ -8.56 <-> Mn_sc.S @ -3.26 <-> Mn_sd.S @ 13.74 via M3 @ y=1.20!)
put_via1 -8.56 1.20; put_via2 -8.56 1.20
put_via1 -3.26 1.20; put_via2 -3.26 1.20
put_via1 13.74 1.20; put_via2 13.74 1.20
box -8.76um 1.00um 13.94um 1.40um
paint metal3

# 2. VBAT rail along top NWELL guard rings (y = 8.525..8.755 um, M1) + M2 risers from Mp_a.S & Mp_b.S
box -0.115um 8.525um 9.075um 8.755um
paint metal1
put_via1 0.72 7.20; put_via1 0.72 8.64; box 0.53um 7.01um 0.91um 8.83um; paint metal2
put_via1 8.24 7.20; put_via1 8.24 8.64; box 8.05um 7.01um 8.43um 8.83um; paint metal2
box 4.00um 8.525um 5.00um 8.755um
label VBAT center metal1
port make

# 3. Net Q (Mn_a.D + Mp_a.D + Mn_sc.D -> Mn_b.G + Mp_b.G)
put_via1 2.24 1.00; put_via1 2.24 7.20; box 2.05um 0.81um 2.43um 7.39um; paint metal2
put_gate_via1 7.48 1.58; put_gate_via1 7.48 7.98; box 7.29um 1.39um 7.67um 8.17um; paint metal2
put_via1 -4.78 1.20; put_via2 -4.78 3.79; box -4.97um 1.01um -4.59um 3.98um; paint metal2
put_via2 2.24 3.79
put_via2 7.48 3.79
box -4.98um 3.59um 7.68um 3.99um
paint metal3
box 4.30um 3.59um 4.90um 3.99um
label Q center metal3
port make

# 4. Net QB (Mn_b.D + Mp_b.D + Mn_sd.D -> Mn_a.G + Mp_a.G + Mpor_cap.G @ 18.48, 2.98!)
put_via1 6.72 1.00; put_via1 6.72 7.20; box 6.53um 0.81um 6.91um 7.39um; paint metal2
put_gate_via1 1.48 1.58; put_gate_via1 1.48 7.98; box 1.29um 1.39um 1.67um 8.17um; paint metal2
put_via1 12.22 1.20; put_via2 12.22 4.79; box 12.03um 1.01um 12.41um 4.98um; paint metal2
put_gate_via1 18.48 2.98; put_via2 18.48 4.79; box 18.29um 2.79um 18.67um 4.98um; paint metal2
put_via2 1.48 4.79
put_via2 6.72 4.79
box 1.28um 4.59um 18.68um 4.99um
paint metal3
box 4.30um 4.59um 4.90um 4.99um
label QB center metal3
port make

# 5. Write & Isolation ports: SET_CLEAN, SET_DIRTY, VDD_OK (Mn_iso.G @ -9.17, 2.98)
box -4.22um 2.065um -3.82um 2.295um; label SET_CLEAN center metal1; port make
box 12.78um 2.065um 13.18um 2.295um; label SET_DIRTY center metal1; port make
box -9.51um 2.865um -8.83um 3.095um; label VDD_OK    center metal1; port make

select top cell
expand
save ironse03_vbat_latch_cell.mag
gds write ironse03_vbat_latch_cell.gds
extract all
ext2spice lvs
ext2spice -o ironse03_vbat_latch_cell_lvs.spice
ext2spice cthresh 0
ext2spice rthresh 0
ext2spice -o ironse03_vbat_latch_cell_pex.spice
quit -noprompt
