
gds flatglob *
drc off
cellname create wrap_ironse03_pseudores_cell
load wrap_ironse03_pseudores_cell
box 0 0 0 0
magic::gencell gf180mcu::pfet_06v0 p1 w 0.60 l 4.00 nf 1 m 1 guard 1 glc 1 grc 1 gtc 1 gbc 1 topc 1 botc 0 full_metal 1 doports 0
select top cell
expand
flatten -nolabels ironse03_pseudores_cell
load ironse03_pseudores_cell

select top cell
set bb [box values]
set x0 [expr {[lindex $bb 0] * 0.005}]
set y0 [expr {[lindex $bb 1] * 0.005}]
set x1 [expr {[lindex $bb 2] * 0.005}]
set y1 [expr {[lindex $bb 3] * 0.005}]
puts "BBOX_UM: $x0 $y0 $x1 $y1"

# Exact coordinates from pfet_06v0 (w=0.60, l=4.00, guard=1, topc=1, botc=0, full_metal=1):
#   Left Ntap M1:   x = -0.115..+0.115 um, y = 0.40..1.84 um
#   Left Source M1: x =  0.605.. 0.835 um, y = 0.71..1.29 um
#   Top Gate M1:    x =  0.990.. 4.970 um, y = 1.465..1.695 um
#   Right Drain M1: x =  5.125.. 5.355 um, y = 0.71..1.29 um (isolated -> terminal B!)

# Bridge Left Ntap + Left Source + Top Gate on Metal1 -> terminal A (S=G=Bulk, higher-V node)
box 0.00um 0.85um 0.75um 1.15um
paint metal1
box 0.605um 1.15um 0.835um 1.695um
paint metal1
box 0.605um 1.465um 1.15um 1.695um
paint metal1
label A center metal1
port make

# Isolated Right Drain Metal1 -> terminal B (D, lower-V node)
# Widen right edge to x=5.45um so M1 area = 0.325 x 0.58 = 0.189 um^2 >= 0.1444 um^2 (M1.3)
# while keeping left edge at 5.125um (0.234um from gate) and 0.395um from right Ntap!
box 5.125um 0.71um 5.45um 1.29um
paint metal1
box 5.125um 0.80um 5.45um 1.20um
label B center metal1
port make

select top cell
expand
save ironse03_pseudores_cell.mag
gds write ironse03_pseudores_cell.gds
extract all
ext2spice lvs
ext2spice -o ironse03_pseudores_cell_lvs.spice
ext2spice cthresh 0
ext2spice rthresh inf
ext2spice -o ironse03_pseudores_cell_pex.spice
quit -noprompt
