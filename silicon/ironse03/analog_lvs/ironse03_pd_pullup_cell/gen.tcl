
gds flatglob *
drc off
cellname create wrap_ironse03_pd_pullup_cell
load wrap_ironse03_pd_pullup_cell
box 0 0 0 0
magic::gencell gf180mcu::pfet_06v0 p1 w 0.60 l 4.00 nf 1 m 1 guard 1 glc 1 grc 1 gtc 1 gbc 1 topc 1 botc 0 full_metal 1 doports 0
select top cell
expand
flatten -nolabels ironse03_pd_pullup_cell
load ironse03_pd_pullup_cell

# Tie Left Ntap + Left Source -> VDD (S = B = Nwell); leave Top Gate isolated as VBIAS_PD!
box 0.00um 0.85um 0.75um 1.15um
paint metal1
box -0.115um 0.60um 0.115um 1.40um
label VDD center metal1
port make

box 1.50um 1.465um 4.50um 1.695um
label VBIAS_PD center metal1
port make

box 5.125um 0.71um 5.45um 1.29um
paint metal1
box 5.125um 0.80um 5.45um 1.20um
label PD_NODE center metal1
port make

select top cell
expand
save ironse03_pd_pullup_cell.mag
gds write ironse03_pd_pullup_cell.gds
extract all
ext2spice lvs
ext2spice -o ironse03_pd_pullup_cell_lvs.spice
quit -noprompt
