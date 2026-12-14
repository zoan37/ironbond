
gds flatglob *
drc off
addpath /work/ironse03_cp_stage_cell
addpath /work/ironse03_cp_cap_3pf

proc put_via2 {cx cy} {
    box [expr {$cx - 0.19}]um [expr {$cy - 0.19}]um [expr {$cx + 0.19}]um [expr {$cy + 0.19}]um
    paint metal2
    paint metal3
    # Audit P0-1 FIX: gf180mcuD-cifout.tech requires squares-grid 10 260 260 -> >= 0.28x0.28 um (±0.14 um)!
    box [expr {$cx - 0.14}]um [expr {$cy - 0.14}]um [expr {$cx + 0.14}]um [expr {$cy + 0.14}]um
    paint via2
}

proc put_via3 {cx cy} {
    box [expr {$cx - 0.25}]um [expr {$cy - 0.25}]um [expr {$cx + 0.25}]um [expr {$cy + 0.25}]um
    paint metal3
    paint metal4
    # Audit P0-1 FIX: Via3 squares-grid 10 260 260 requires >= 0.28x0.28 um (±0.14 um)!
    box [expr {$cx - 0.14}]um [expr {$cy - 0.14}]um [expr {$cx + 0.14}]um [expr {$cy + 0.14}]um
    paint via3
}

proc put_via34 {cx cy} {
    box [expr {$cx - 0.30}]um [expr {$cy - 0.30}]um [expr {$cx + 0.30}]um [expr {$cy + 0.30}]um
    paint metal3
    paint metal4
    paint metal5
    # Audit P0-1 FIX: Via3/Via4 squares-grid 10 260 260 requires >= 0.28x0.28 um (±0.14 um)!
    box [expr {$cx - 0.14}]um [expr {$cy - 0.14}]um [expr {$cx + 0.14}]um [expr {$cy + 0.14}]um
    paint via3
    paint via4
}

cellname create ironse03_cp2_macro
load ironse03_cp2_macro

# 2x DNWELL-isolated Pelliconi stages (8.4 um Y-gap > all DNWELL/Nwell spacing rules!)
box 0um 0um 0um 0um
getcell ironse03_cp_stage_cell child 0 0
identify u_st1

box 0um 50um 0um 50um
getcell ironse03_cp_stage_cell child 0 0
identify u_st2

# 4x real 3 pF MIM capacitors (40.9x39.7 um each, >= 5.1 um X-gap, >= 8.3 um Y-gap!)
box 20um 0um 20um 0um
getcell ironse03_cp_cap_3pf child 0 0
identify u_c1a

box 66um 0um 66um 0um
getcell ironse03_cp_cap_3pf child 0 0
identify u_c1b

box 20um 48um 20um 48um
getcell ironse03_cp_cap_3pf child 0 0
identify u_c2a

box 66um 48um 66um 48um
getcell ironse03_cp_cap_3pf child 0 0
identify u_c2b

# 1. VSS (connect outer P-sub guard rings u_st1.SUB <-> u_st2.SUB on clean left M1 trunk!)
box -7.50um 18.80um -7.10um 42.80um
paint metal1
box -7.50um 29.00um -7.10um 33.00um
label VSS center metal1
port make

# 2. VIN (bring u_st1.VIN M2 out bottom past SUB ring)
box 1.75um -10.00um 2.13um 0.19um
paint metal2
box 1.75um -10.00um 2.13um -8.50um
label VIN center metal2
port make

# 3. VMID (u_st1.VOUT M3 @ y=33.68 -> u_st2.VIN M2 @ y=51.40 via M3+Via2)
box 1.75um 33.49um 2.13um 51.60um
paint metal3
put_via2 1.94 51.40

# 4. VOUT (extend u_st2.VOUT M3 cleanly out top)
box 1.75um 83.49um 6.79um 83.87um
paint metal3
box 1.75um 83.49um 2.55um 87.00um
paint metal3
box 1.75um 85.50um 2.55um 87.00um
label VOUT center metal3
port make

# 5. NA1 (u_st1.NA M3 @ (1.60, 16.50) -> Via3+Via4 -> M5 straight over VOUT & M4 border onto u_c1a.TOP!)
put_via34 1.60 16.50
box 1.30um 16.20um 24.00um 16.80um
paint metal5

# 6. NB1 (u_st1.NB M3 @ (3.20, 17.50) -> M4 jump over VOUT -> M3 under u_c1a -> Via3+Via4 @ x=63 -> M5 onto u_c1b.TOP!)
put_via3 3.20 17.50
box 2.95um 17.25um 14.75um 17.75um
paint metal4
put_via3 14.50 17.50
box 14.25um 17.25um 63.30um 17.75um
paint metal3
put_via34 63.00 17.50
box 62.70um 17.20um 70.00um 17.80um
paint metal5

# 7. NA2 (u_st2.NA M3 @ (1.60, 66.50) -> Via3+Via4 -> M5 onto u_c2a.TOP!)
put_via34 1.60 66.50
box 1.30um 66.20um 24.00um 66.80um
paint metal5

# 8. NB2 (u_st2.NB M3 @ (3.20, 67.50) -> M4 jump over VOUT -> M3 under u_c2a -> Via3+Via4 @ x=63 -> M5 onto u_c2b.TOP!)
put_via3 3.20 67.50
box 2.95um 67.25um 14.75um 67.75um
paint metal4
put_via3 14.50 67.50
box 14.25um 67.25um 63.30um 67.75um
paint metal3
put_via34 63.00 67.50
box 62.70um 67.20um 70.00um 67.80um
paint metal5

# 9. CLK1 (pure M4: u_c1a.BOT top edge -> u_c2b.BOT bottom edge, plus bottom access port!)
box 58.50um 39.35um 60.50um 44.50um
paint metal4
box 58.50um 42.50um 69.00um 44.50um
paint metal4
box 67.00um 42.50um 69.00um 48.35um
paint metal4
box 24.00um -3.00um 26.00um 0.35um
paint metal4
box 24.00um -3.00um 26.00um -1.00um
label CLK1 center metal4
port make

# 10. CLK2 (MIMTM.10 clean!: M4(u_c1b.BOT) -> Via4 -> M5 hop -> Via4 -> isolated M4 island -> Via3 -> M3 -> isolated M4 -> Via4 -> M5 hop -> Via4 -> u_c2a.BOT!)
box 79.00um 39.35um 81.00um 41.20um; paint metal4
box 79.70um 40.20um 80.30um 40.80um; paint metal5
box 79.86um 40.36um 80.14um 40.64um; paint via4
box 79.70um 40.20um 80.30um 43.30um; paint metal5
box 79.55um 42.55um 80.45um 43.45um; paint metal4; paint metal3
box 79.86um 42.86um 80.14um 43.14um; paint via4; paint via3

box 39.50um 42.55um 80.45um 43.45um; paint metal3

box 39.55um 42.55um 40.45um 43.45um; paint metal4
box 39.70um 42.70um 40.30um 47.00um; paint metal5
box 39.86um 42.86um 40.14um 43.14um; paint via3; paint via4
box 39.00um 46.00um 41.00um 48.35um; paint metal4
box 39.86um 46.56um 40.14um 46.84um; paint via4

box 70.00um -3.00um 72.00um 0.35um; paint metal4
box 70.00um -3.00um 72.00um -1.00um; label CLK2 center metal4; port make

select top cell
expand
save ironse03_cp2_macro.mag
gds write ironse03_cp2_macro.gds
extract all
ext2spice lvs
ext2spice -o ironse03_cp2_macro_lvs.spice
ext2spice cthresh 0
ext2spice rthresh inf
ext2spice -o ironse03_cp2_macro_pex.spice
quit -noprompt
