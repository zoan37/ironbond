# ============================================================================
# IronSE-05 (`2450 x 2450 um`) Caravel `user_project_wrapper` PDN Config
# ============================================================================
# Connects `u_ironse05` (`ironse05_top` @ [230.0, 340.0]) via 5 symmetric
# North-edge vertical `met4` + `M4M5_PR` bridges (`m in {0, 1, 2, 11, 14}`).
# Verified directly from `run_ironse05_vault_v4/final/lef/ironse05_top.lef`:
#   - `VPWR` 15 met4 stripes: x = 41.62 + 160*m, y = 26.96..2423.76 um (+340 -> 2763.76 um)
#   - `VGND` 15 met4 stripes: x = 44.92 + 160*m, y = 26.96..2423.76 um (+340 -> 2763.76 um)
#   - `OBS met4` max_y = 2415.185 um (+340 -> 2755.185 um) -> 0 OBS overlap!
#   - Selected `m in {0, 1, 2, 11, 14}` are >= 15 um clear of every Caravel
#     met4 stripe and completely outside `u_reram_periph` (`x = 966..1950 um`)!
# ============================================================================
source $::env(SCRIPTS_DIR)/openroad/common/pdn_cfg.tcl

set db    [ord::get_db]
set tech  [$db getTech]
set block [[$db getChip] getBlock]
set m4    [$tech findLayer met4]
set v4    [$tech findVia M4M5_PR]

proc _ironse05_add_m4_north_bridge {block m4 v4 net_name xc_um y0_um y1_um vy_um} {
    set net [$block findNet $net_name]
    if { $net == "NULL" } { return }
    set sws [$net getSWires]
    if { [llength $sws] == 0 } {
        set sw [odb::dbSWire_create $net ROUTED]
    } else {
        set sw [lindex $sws 0]
    }
    set x0 [expr {int(round(($xc_um - 0.80) * 1000.0))}]
    set x1 [expr {int(round(($xc_um + 0.80) * 1000.0))}]
    set y0 [expr {int(round($y0_um * 1000.0))}]
    set y1 [expr {int(round($y1_um * 1000.0))}]
    set vx [expr {int(round($xc_um * 1000.0))}]
    set vy [expr {int(round($vy_um * 1000.0))}]
    odb::dbSBox_create $sw $m4 $x0 $y0 $x1 $y1 STRIPE
    odb::dbSBox_create $sw $v4 $vx $vy STRIPE
}

# u_ironse05 @ (230.0, 340.0): met4 VPWR/VGND pin centers x = 230 + 41.62/44.92 + 160*m
foreach m {0 1 2 11 14} {
    set x_vdd [expr {230.0 + 41.62 + 160.0 * $m}]
    set x_gnd [expr {230.0 + 44.92 + 160.0 * $m}]
    _ironse05_add_m4_north_bridge $block $m4 $v4 vccd1 $x_vdd 2760.50 2897.43 2895.88
    _ironse05_add_m4_north_bridge $block $m4 $v4 vssd1 $x_gnd 2760.50 2916.03 2914.48
}
