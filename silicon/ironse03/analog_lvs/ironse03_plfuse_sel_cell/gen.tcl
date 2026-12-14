
gds flatglob *
drc off
cellname create wrap_ironse03_plfuse_sel_cell
load wrap_ironse03_plfuse_sel_cell
box 0 0 0 0
magic::gencell gf180mcu::nfet_06v0 n1 w 12.00 l 0.70 nf 8 m 1 guard 1 glc 1 grc 1 gtc 1 gbc 1 topc 1 botc 1 full_metal 1 doports 0
select top cell
expand
flatten -nolabels ironse03_plfuse_sel_cell
load ironse03_plfuse_sel_cell

proc put_sd_via1 {cx cy} {
    # Vertical EOL M1 pad (width 0.28 um, height 0.40 um) keeps >= 0.90 um clear of adjacent S/D stripes!
    box [expr {$cx - 0.14}]um [expr {$cy - 0.20}]um [expr {$cx + 0.14}]um [expr {$cy + 0.20}]um
    paint metal1
    box [expr {$cx - 0.19}]um [expr {$cy - 0.19}]um [expr {$cx + 0.19}]um [expr {$cy + 0.19}]um
    paint metal2
    box [expr {$cx - 0.13}]um [expr {$cy - 0.13}]um [expr {$cx + 0.13}]um [expr {$cy + 0.13}]um
    paint via1
}

# Exact nfet_06v0 (w=12, l=0.70, nf=8, guard=1) M1 coordinates:
#   Guard M1:  (-0.115..11.315, -0.115..13.995)
#   S0..S4:    x=0.72, 3.16, 5.60, 8.04, 10.48 (y=0.95..12.93) -> BL
#   D0..D3:    x=1.94, 4.38, 6.82, 9.26        (y=0.95..12.93) -> F_ANODE
#   Bot Gates: x=0.99..10.21                   (y=0.545..0.775) -> SEL

# 1. SEL: tie all 8 bottom gates on M1 at y=0.45..0.68 (0.27 um below S/D@0.95 & 0.335 um above guard@0.115 -> 0 M1.2a!)
box 0.99um 0.450um 10.21um 0.680um
paint metal1
box 4.00um 0.450um 7.20um 0.680um
label SEL center metal1
port make

# 2. BL (Source comb on M2 @ y=2.45..3.55, 2x Via1 @ y=2.65 & 3.35 -> 0.44 um Via1 spacing >= 0.26 um V1.2a!)
foreach sx {0.72 3.16 5.60 8.04 10.48} {
    put_sd_via1 $sx 2.65
    put_sd_via1 $sx 3.35
}
box 0.50um 2.45um 10.70um 3.55um
paint metal2
box 4.00um 2.45um 7.20um 3.55um
label BL center metal2
port make

# 3. F_ANODE (Drain comb on M2 @ y=9.45..10.55, 2x Via1 @ y=9.65 & 10.35 -> 0.44 um Via1 spacing!)
foreach dx {1.94 4.38 6.82 9.26} {
    put_sd_via1 $dx 9.65
    put_sd_via1 $dx 10.35
}
box 1.72um 9.45um 9.48um 10.55um
paint metal2
box 4.50um 9.45um 6.70um 10.55um
label F_ANODE center metal2
port make

# 4. VSS (P-sub guard ring M1)
box 4.00um -0.115um 7.20um 0.115um
label VSS center metal1
port make

select top cell
expand
save ironse03_plfuse_sel_cell.mag
gds write ironse03_plfuse_sel_cell.gds
extract all
ext2spice lvs
ext2spice -o ironse03_plfuse_sel_cell_lvs.spice
quit -noprompt
