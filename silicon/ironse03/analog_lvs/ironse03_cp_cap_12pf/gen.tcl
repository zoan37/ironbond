
gds flatglob *
drc off
cellname create wrap_ironse03_cp_cap_12pf
load wrap_ironse03_cp_cap_12pf
box 0 0 0 0
magic::gencell gf180mcu::cap_mim_2p0fF cap1 w 77.0 l 77.0 nx 1 ny 1 bconnect 0 tconnect 0
select top cell
expand
flatten -nolabels ironse03_cp_cap_12pf
load ironse03_cp_cap_12pf

select top cell
set bb [box values]
set x0 [expr {[lindex $bb 0] * 0.005}]
set y0 [expr {[lindex $bb 1] * 0.005}]
set x1 [expr {[lindex $bb 2] * 0.005}]
set y1 [expr {[lindex $bb 3] * 0.005}]
puts "BBOX_UM: $x0 $y0 $x1 $y1"

set cx [expr {($x0 + $x1) * 0.5}]
set cy [expr {($y0 + $y1) * 0.5}]
box [expr {$cx - 2.0}]um [expr {$cy - 2.0}]um [expr {$cx + 2.0}]um [expr {$cy + 2.0}]um
label TOP center metal5
port make
box [expr {$x0 + 0.15}]um [expr {$cy - 2.0}]um [expr {$x0 + 0.55}]um [expr {$cy + 2.0}]um
label BOT center metal4
port make

select top cell
expand
save ironse03_cp_cap_12pf.mag
gds write ironse03_cp_cap_12pf.gds
extract all
ext2spice lvs
ext2spice -o ironse03_cp_cap_12pf_lvs.spice
quit -noprompt
