
gds flatglob *
drc off
addpath /work/ironse03_pfet_diode_cell

cellname create ironse03_esd_vbat_clamp_cell
load ironse03_esd_vbat_clamp_cell

box 0.0um 60.00um 0.0um 60.00um
getcell ironse03_pfet_diode_cell child 0 0
identify u_esd0
box 0.0um 50.00um 0.0um 50.00um
getcell ironse03_pfet_diode_cell child 0 0
identify u_esd1
box 3.20um 56.31um 3.58um 62.69um; paint metal2
box -0.19um 56.31um 3.58um 56.69um; paint metal2
box -0.19um 52.31um 0.19um 56.69um; paint metal2
box 0.0um 40.00um 0.0um 40.00um
getcell ironse03_pfet_diode_cell child 0 0
identify u_esd2
box 3.20um 46.31um 3.58um 52.69um; paint metal2
box -0.19um 46.31um 3.58um 46.69um; paint metal2
box -0.19um 42.31um 0.19um 46.69um; paint metal2
box 0.0um 30.00um 0.0um 30.00um
getcell ironse03_pfet_diode_cell child 0 0
identify u_esd3
box 3.20um 36.31um 3.58um 42.69um; paint metal2
box -0.19um 36.31um 3.58um 36.69um; paint metal2
box -0.19um 32.31um 0.19um 36.69um; paint metal2
box 0.0um 20.00um 0.0um 20.00um
getcell ironse03_pfet_diode_cell child 0 0
identify u_esd4
box 3.20um 26.31um 3.58um 32.69um; paint metal2
box -0.19um 26.31um 3.58um 26.69um; paint metal2
box -0.19um 22.31um 0.19um 26.69um; paint metal2
box 0.0um 10.00um 0.0um 10.00um
getcell ironse03_pfet_diode_cell child 0 0
identify u_esd5
box 3.20um 16.31um 3.58um 22.69um; paint metal2
box -0.19um 16.31um 3.58um 16.69um; paint metal2
box -0.19um 12.31um 0.19um 16.69um; paint metal2
box 0.0um 0.00um 0.0um 0.00um
getcell ironse03_pfet_diode_cell child 0 0
identify u_esd6
box 3.20um 6.31um 3.58um 12.69um; paint metal2
box -0.19um 6.31um 3.58um 6.69um; paint metal2
box -0.19um 2.31um 0.19um 6.69um; paint metal2

# Top anode -> VBAT (M2), Bottom cathode -> VSS (M2) — ZERO connection to DVDD!
box -0.50um 62.00um 0.50um 64.00um; paint metal2
box -0.50um 62.50um 0.50um 63.50um; label VBAT center metal2; port make
box 2.90um 0.00um 3.90um 2.80um; paint metal2
box 2.90um 0.20um 3.90um 1.20um; label VSS center metal2; port make

select top cell
expand
save ironse03_esd_vbat_clamp_cell.mag
gds write ironse03_esd_vbat_clamp_cell.gds
extract all
ext2spice lvs
ext2spice -o ironse03_esd_vbat_clamp_cell_lvs.spice
ext2spice cthresh 0
ext2spice rthresh inf
ext2spice -o ironse03_esd_vbat_clamp_cell_pex.spice
quit -noprompt
