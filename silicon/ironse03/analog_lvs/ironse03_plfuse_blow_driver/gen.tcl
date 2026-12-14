
gds flatglob *
drc off
cellname create wrap_ironse03_plfuse_blow_driver
load wrap_ironse03_plfuse_blow_driver
box 0 0 0 0
magic::gencell gf180mcu::nfet_06v0 dev1 w 10.0 l 0.70 nf 18 m 1 guard 1 glc 1 grc 1 gtc 0 gbc 1 topc 1 botc 0 full_metal 1 viadrn 30 viasrc -30 doports 0
select top cell
expand
# Flatten into the target cell name directly (centered symmetrically around (0,0)!)
flatten -nolabels ironse03_plfuse_blow_driver
load ironse03_plfuse_blow_driver

# Exact verified coordinates of `magic::gencell gf180mcu::nfet_06v0` (w=10, l=0.70, nf=18):
#   * Drain via1s (top 30%):      x in [0.59, 22.80] um, y in [7.55, 10.50] um
#   * Source via1s (bottom 30%):  x in [0.59, 22.80] um, y in [4.22,  7.18] um
#   * Gate polycontacts (18):     x in [1.05, 22.35] um, y in [10.865, 11.095] um
#   * Guard ring Metal1 (BULK):   x in [-0.115, 23.515] um, y in [11.525, 11.755] um

# 1. DRAIN bus (wide Metal2 across all drain via1 columns)
box 0.55um 7.60um 22.85um 10.45um
paint metal2
label DRAIN center metal2
port make

# 2. SOURCE bus (wide Metal2 across all source via1 columns)
box 0.55um 4.25um 22.85um 7.10um
paint metal2
label SOURCE center metal2
port make

# 3. GATE bus on Metal1 at y=[10.935, 11.220] um:
#    - Overlaps all 18 polycontact M1 pads (y=[10.865, 11.095]) cleanly by 0.16 um!
#    - 0.245 um above drain/source M1 (y=10.690) -> >= 0.230 um M1.2a CLEAN!
#    - 0.305 um below top guard-ring M1 (y=11.525) -> >= 0.230 um M1.2a CLEAN!
box 1.05um 10.935um 22.35um 11.220um
paint metal1
label GATE center metal1
port make

# 4. BULK port on top guard-ring Metal1
box 10.50um 11.525um 12.50um 11.755um
label BULK center metal1
port make

select top cell
expand
save ironse03_plfuse_blow_driver.mag
gds write ironse03_plfuse_blow_driver.gds
extract all
ext2spice lvs
ext2spice -o ironse03_plfuse_blow_driver_lvs.spice
ext2spice cthresh 0
ext2spice rthresh 0
ext2spice -o ironse03_plfuse_blow_driver_pex.spice
quit -noprompt
