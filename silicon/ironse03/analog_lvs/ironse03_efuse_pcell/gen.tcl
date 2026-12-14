
gds flatglob *
drc off
cellname create ironse03_efuse_pcell
load ironse03_efuse_pcell
box 0 0 0 0
magic::gencell gf180mcu::eFuse ef1
select top cell
expand
save ironse03_efuse_pcell.mag
gds write ironse03_efuse_pcell.gds
extract all
ext2spice lvs
ext2spice -o ironse03_efuse_pcell_lvs.spice
quit -noprompt
