
gds flatglob *
drc off
addpath /work/ironse03_cp_stage_cell
addpath /work/ironse03_cp_cap_3pf
addpath /work/ironse03_pseudores_cell
addpath /work/ironse03_pfet_diode_cell

proc put_via1 {cx cy} {
    box [expr {$cx - 0.19}]um [expr {$cy - 0.19}]um [expr {$cx + 0.19}]um [expr {$cy + 0.19}]um
    paint metal1; paint metal2
    box [expr {$cx - 0.13}]um [expr {$cy - 0.13}]um [expr {$cx + 0.13}]um [expr {$cy + 0.13}]um
    paint via1
}

proc put_via2 {cx cy} {
    box [expr {$cx - 0.20}]um [expr {$cy - 0.20}]um [expr {$cx + 0.20}]um [expr {$cy + 0.20}]um
    paint metal2; paint metal3
    box [expr {$cx - 0.14}]um [expr {$cy - 0.14}]um [expr {$cx + 0.14}]um [expr {$cy + 0.14}]um
    paint via2
}

proc put_via3 {cx cy} {
    box [expr {$cx - 0.25}]um [expr {$cy - 0.25}]um [expr {$cx + 0.25}]um [expr {$cy + 0.25}]um
    paint metal3; paint metal4
    box [expr {$cx - 0.14}]um [expr {$cy - 0.14}]um [expr {$cx + 0.14}]um [expr {$cy + 0.14}]um
    paint via3
}

proc put_via4 {cx cy} {
    box [expr {$cx - 0.30}]um [expr {$cy - 0.30}]um [expr {$cx + 0.30}]um [expr {$cy + 0.30}]um
    paint metal4; paint metal5
    box [expr {$cx - 0.14}]um [expr {$cy - 0.14}]um [expr {$cx + 0.14}]um [expr {$cy + 0.14}]um
    paint via4
}

proc put_via34 {cx cy} {
    put_via3 $cx $cy
    put_via4 $cx $cy
}

proc put_v123 {cx cy} {
    put_via1 $cx $cy; put_via2 $cx $cy; put_via3 $cx $cy
}

proc put_v1234 {cx cy} {
    put_via1 $cx $cy; put_via2 $cx $cy; put_via3 $cx $cy; put_via4 $cx $cy
}

cellname create ironse03_cp2_reg_macro
load ironse03_cp2_reg_macro

# 1. 2x DNWELL Pelliconi stages
box 0um 0um 0um 0um;   getcell ironse03_cp_stage_cell child 0 0; identify u_st1
box 0um 50um 0um 50um; getcell ironse03_cp_stage_cell child 0 0; identify u_st2

# 2. 6x real 3 pF MIM capacitors: Stage 1 (c1a, c1b) + Stage 2 2-in-series HV stacks (c2a_hi/lo, c2b_hi/lo)!
box 20um  0um 20um  0um; getcell ironse03_cp_cap_3pf child 0 0; identify u_c1a
box 66um  0um 66um  0um; getcell ironse03_cp_cap_3pf child 0 0; identify u_c1b
box 20um 48um 20um 48um; getcell ironse03_cp_cap_3pf child 0 0; identify u_c2a_hi
box 66um 48um 66um 48um; getcell ironse03_cp_cap_3pf child 0 0; identify u_c2b_hi
box 20um 96um 20um 96um; getcell ironse03_cp_cap_3pf child 0 0; identify u_c2a_lo
box 66um 96um 66um 96um; getcell ironse03_cp_cap_3pf child 0 0; identify u_c2b_lo

# 3. 4x sub-threshold pseudo-resistors balancing Stage-2 series MIM midpoints VMID_2A & VMID_2B!
box 38um 90.0um 38um 90.0um; getcell ironse03_pseudores_cell child 0 0; identify u_pr2a_hi
box 48um 90.0um 48um 90.0um; getcell ironse03_pseudores_cell child 0 0; identify u_pr2a_lo
box 84um 90.0um 84um 90.0um; getcell ironse03_pseudores_cell child 0 0; identify u_pr2b_hi
box 94um 90.0um 94um 90.0um; getcell ironse03_pseudores_cell child 0 0; identify u_pr2b_lo

# 4. 10-Diode pfet_06v0 HV shunt clamp stack (regulated 7.9-9.1 V; Pelliconi PMOS body diodes self-precharge cleanly from VOUT(0)=0V!)
box -16.0um 115.00um -16.0um 115.00um
getcell ironse03_pfet_diode_cell child 0 0
identify u_d0
box -16.0um 105.00um -16.0um 105.00um
getcell ironse03_pfet_diode_cell child 0 0
identify u_d1
box -12.80um 111.31um -12.42um 117.69um; paint metal2
box -16.19um 111.31um -12.42um 111.69um; paint metal2
box -16.19um 107.31um -15.81um 111.69um; paint metal2
box -16.0um 95.00um -16.0um 95.00um
getcell ironse03_pfet_diode_cell child 0 0
identify u_d2
box -12.80um 101.31um -12.42um 107.69um; paint metal2
box -16.19um 101.31um -12.42um 101.69um; paint metal2
box -16.19um 97.31um -15.81um 101.69um; paint metal2
box -16.0um 85.00um -16.0um 85.00um
getcell ironse03_pfet_diode_cell child 0 0
identify u_d3
box -12.80um 91.31um -12.42um 97.69um; paint metal2
box -16.19um 91.31um -12.42um 91.69um; paint metal2
box -16.19um 87.31um -15.81um 91.69um; paint metal2
box -16.0um 75.00um -16.0um 75.00um
getcell ironse03_pfet_diode_cell child 0 0
identify u_d4
box -12.80um 81.31um -12.42um 87.69um; paint metal2
box -16.19um 81.31um -12.42um 81.69um; paint metal2
box -16.19um 77.31um -15.81um 81.69um; paint metal2
box -16.0um 65.00um -16.0um 65.00um
getcell ironse03_pfet_diode_cell child 0 0
identify u_d5
box -12.80um 71.31um -12.42um 77.69um; paint metal2
box -16.19um 71.31um -12.42um 71.69um; paint metal2
box -16.19um 67.31um -15.81um 71.69um; paint metal2
box -16.0um 55.00um -16.0um 55.00um
getcell ironse03_pfet_diode_cell child 0 0
identify u_d6
box -12.80um 61.31um -12.42um 67.69um; paint metal2
box -16.19um 61.31um -12.42um 61.69um; paint metal2
box -16.19um 57.31um -15.81um 61.69um; paint metal2
box -16.0um 45.00um -16.0um 45.00um
getcell ironse03_pfet_diode_cell child 0 0
identify u_d7
box -12.80um 51.31um -12.42um 57.69um; paint metal2
box -16.19um 51.31um -12.42um 51.69um; paint metal2
box -16.19um 47.31um -15.81um 51.69um; paint metal2
box -16.0um 35.00um -16.0um 35.00um
getcell ironse03_pfet_diode_cell child 0 0
identify u_d8
box -12.80um 41.31um -12.42um 47.69um; paint metal2
box -16.19um 41.31um -12.42um 41.69um; paint metal2
box -16.19um 37.31um -15.81um 41.69um; paint metal2
box -16.0um 25.00um -16.0um 25.00um
getcell ironse03_pfet_diode_cell child 0 0
identify u_d9
box -12.80um 31.31um -12.42um 37.69um; paint metal2
box -16.19um 31.31um -12.42um 31.69um; paint metal2
box -16.19um 27.31um -15.81um 31.69um; paint metal2

# 5. Core stage wiring (VSS, VIN, VMID, VOUT, NA1, NB1, NA2, NB2)
box -7.50um 18.80um -7.10um 42.80um; paint metal1
box -7.50um 29.00um -7.10um 33.00um; label VSS center metal1; port make

box 1.75um -10.00um 2.13um 0.19um; paint metal2
box 1.75um -10.00um 2.13um -8.50um; label VIN center metal2; port make

box 1.75um 33.49um 2.13um 51.60um; paint metal3
put_via2 1.94 51.40

box 1.75um 83.49um 6.79um 83.87um; paint metal3
box 1.75um 83.49um 2.55um 87.00um; paint metal3
box 1.75um 85.50um 2.55um 87.00um; label VOUT center metal3; port make

# Connect VOUT -> top diode u_d0.A & bottom diode u_d9.K -> VSS
put_via2 -16.00 117.50
box -16.19um 85.31um -15.81um 117.69um; paint metal3
box -16.19um 85.31um 2.55um 85.70um; paint metal3
box -12.80um 27.31um -7.11um 27.69um; paint metal2
put_via1 -7.30 27.50

# NA1 -> u_c1a.TOP
put_via34 1.60 16.50
box 1.30um 16.20um 24.00um 16.80um; paint metal5

# NB1 -> u_c1b.TOP
put_via3 3.20 17.50
box 2.95um 17.25um 14.75um 17.75um; paint metal4
put_via3 14.50 17.50
box 14.25um 17.25um 63.30um 17.75um; paint metal3
put_via34 63.00 17.50
box 62.70um 17.20um 70.00um 17.80um; paint metal5

# NA2 -> u_c2a_hi.TOP
put_via34 1.60 66.50
box 1.30um 66.20um 24.00um 66.80um; paint metal5

# NB2 -> u_c2b_hi.TOP (M4 bridges cleanly OVER CLK2 M3 @ x=14.55..15.45 to Via3 @ x=17.50, 1.80um clear of CLK2!)
put_via3 3.20 67.50
box 2.95um 67.25um 17.75um 67.75um; paint metal4
put_via3 17.50 67.50
box 17.25um 67.25um 63.30um 67.75um; paint metal3
put_via34 63.00 67.50
box 62.70um 67.20um 70.00um 67.80um; paint metal5

# 6. Series HV MIM Midpoints VMID_2A & VMID_2B + Pseudo-Resistor Balancers (100% MIMTM.10 clean — ZERO Via3 on MIM_bplate!)
#    VMID_2A: u_c2a_hi.BOT (M4 @ y=87.7) -> Via4 @ (30.0, 91.5) -> M5 up into u_c2a_lo.TOP (y=98.0)!
box 29.00um 87.30um 31.00um 92.20um; paint metal4
put_via4 30.00 91.50
box 29.00um 91.00um 31.00um 99.00um; paint metal5
#    u_pr2a_hi.A (38.0, 91.0) -> M5 down to u_c2a_hi.TOP (NA2 @ y=85.5)
put_v1234 38.00 91.00
box 37.50um 85.00um 38.50um 91.50um; paint metal5
#    u_pr2a_hi.B (43.3, 91.0) <-> u_pr2a_lo.A (48.0, 91.0) jumped on M2 over u_pr2a_hi right guard ring!
put_via1 43.30 91.00
put_via1 48.00 91.00
box 43.11um 90.81um 48.19um 91.19um; paint metal2
put_v1234 46.00 91.00
box 45.70um 88.20um 46.30um 91.30um; paint metal5
box 45.00um 87.30um 47.00um 89.20um; paint metal4
box 45.86um 88.36um 46.14um 88.64um; paint via4
#    u_pr2a_lo.B (53.3, 91.0) -> isolated M4 pad -> M5 hop -> Via4 onto u_c2a_lo.BOT tab (y=94.5)!
put_v1234 53.30 91.00
box 53.00um 90.70um 53.60um 94.80um; paint metal5
box 52.30um 93.80um 54.30um 96.40um; paint metal4
box 53.16um 94.36um 53.44um 94.64um; paint via4

#    VMID_2B: u_c2b_hi.BOT (M4 @ y=87.7) -> Via4 @ (76.0, 91.5) -> M5 up into u_c2b_lo.TOP (y=98.0)!
box 75.00um 87.30um 77.00um 92.20um; paint metal4
put_via4 76.00 91.50
box 75.00um 91.00um 77.00um 99.00um; paint metal5
#    u_pr2b_hi.A (84.0, 91.0) -> M5 down to u_c2b_hi.TOP (NB2 @ y=85.5)
put_v1234 84.00 91.00
box 83.50um 85.00um 84.50um 91.50um; paint metal5
#    u_pr2b_hi.B (89.3, 91.0) <-> u_pr2b_lo.A (94.0, 91.0) jumped on M2 over u_pr2b_hi right guard ring!
put_via1 89.30 91.00
put_via1 94.00 91.00
box 89.11um 90.81um 94.19um 91.19um; paint metal2
put_v1234 92.00 91.00
box 91.70um 88.20um 92.30um 91.30um; paint metal5
box 91.00um 87.30um 93.00um 89.20um; paint metal4
box 91.86um 88.36um 92.14um 88.64um; paint via4
#    u_pr2b_lo.B (99.3, 91.0) -> isolated M4 pad -> M5 hop -> Via4 onto u_c2b_lo.BOT tab (y=94.5)!
put_v1234 99.30 91.00
box 99.00um 90.70um 99.60um 94.80um; paint metal5
box 98.30um 93.80um 100.30um 96.40um; paint metal4
box 99.16um 94.36um 99.44um 94.64um; paint via4

# 7. CLK1 (100% pure Metal4 outside all caps — ZERO Via3, ZERO MIMTM.10!)
box 24.00um -6.00um 26.00um 0.35um; paint metal4
box 24.00um -3.00um 26.00um -1.00um; label CLK1 center metal4; port make
box 24.00um -6.00um 112.00um -4.00um; paint metal4
box 110.00um -6.00um 112.00um 102.00um; paint metal4
box 106.50um 100.00um 112.00um 102.00um; paint metal4

# 8. CLK2 (MIMTM.10 clean!: u_c1b.BOT -> Via4 -> M5 hop -> isolated M4 -> Via3 -> M3 left+up -> isolated M4 -> Via4 -> M5 hop -> Via4 -> u_c2a_lo.BOT!)
box 70.00um -2.50um 72.00um 0.35um; paint metal4
box 70.00um -2.50um 72.00um -0.50um; label CLK2 center metal4; port make
box 79.00um 39.35um 81.00um 41.20um; paint metal4
box 79.70um 40.20um 80.30um 43.30um; paint metal5
box 79.86um 40.36um 80.14um 40.64um; paint via4
box 79.55um 42.55um 80.45um 43.45um; paint metal4; paint metal3
box 79.86um 42.86um 80.14um 43.14um; paint via4; paint via3
box 14.55um 42.55um 80.45um 43.45um; paint metal3
box 14.55um 42.55um 15.45um 101.45um; paint metal3
box 14.55um 100.55um 15.45um 101.45um; paint metal4
box 14.70um 100.70um 18.60um 101.30um; paint metal5
box 14.86um 100.86um 15.14um 101.14um; paint via3; paint via4
box 17.50um 100.00um 20.40um 102.00um; paint metal4
box 18.06um 100.86um 18.34um 101.14um; paint via4

select top cell
expand
save ironse03_cp2_reg_macro.mag
gds write ironse03_cp2_reg_macro.gds
extract all
ext2spice lvs
ext2spice -o ironse03_cp2_reg_macro_lvs.spice
ext2spice cthresh 0
ext2spice rthresh inf
ext2spice -o ironse03_cp2_reg_macro_pex.spice
quit -noprompt
