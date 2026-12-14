
gds flatglob *
drc off
cellname create wrap_ironse03_pfet_diode_cell
load wrap_ironse03_pfet_diode_cell
box 0 0 0 0
magic::gencell gf180mcu::pfet_06v0 d1 w 4.00 l 0.70 nf 1 m 1 guard 1 glc 1 grc 1 gtc 1 gbc 1 topc 1 botc 0 full_metal 1 doports 0
select top cell
expand
flatten -nolabels ironse03_pfet_diode_cell
load ironse03_pfet_diode_cell

# Exact pfet_06v0 (w=4.00, l=0.70, nf=1, guard=1) M1 coordinates:
#   Nwell:       (-0.34, -0.34) .. (3.00, 5.98)
#   Guard M1:    (-0.115..2.775, -0.115..5.755)
#   Source M1:   (0.605..0.835, 0.71..4.69)
#   Gate M1:     (0.990..1.670, 4.865..5.095)
#   Drain M1:    (1.825..2.055, 0.71..4.69)

# 1. Anode A: tie Left Nwell Guard M1 to Left Source M1 (S = B = Nwell -> zero body effect!)
box 0.00um 2.20um 0.75um 2.80um
paint metal1
box -0.19um 2.31um 0.19um 2.69um
paint metal1
paint metal2
box -0.13um 2.37um 0.13um 2.63um
paint via1
box -0.19um 2.31um 0.19um 2.69um
label A center metal2
port make

# 2. Cathode K: tie Top Gate M1 to Right Drain M1 + Via1 -> M2 exit right!
box 1.50um 4.865um 2.055um 5.095um
paint metal1
box 1.825um 4.500um 2.055um 5.095um
paint metal1
box 1.75um 2.31um 2.13um 2.69um
paint metal1
paint metal2
box 1.81um 2.37um 2.07um 2.63um
paint via1
box 1.75um 2.31um 3.40um 2.69um
paint metal2
box 2.80um 2.31um 3.40um 2.69um
label K center metal2
port make

select top cell
expand
save ironse03_pfet_diode_cell.mag
gds write ironse03_pfet_diode_cell.gds
extract all
ext2spice lvs
ext2spice -o ironse03_pfet_diode_cell_lvs.spice
quit -noprompt
