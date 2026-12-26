# ============================================================================
# IronSE-04 v4 (`2450 x 2450 um`) Caravel `user_project_wrapper` PDN Config
# ============================================================================
# Connects `u_ironse04` (`ironse04_top_v4` @ [230.0, 340.0]) via 5 symmetric
# North-edge vertical `met4` + `M4M5_PR` bridges (`m in {0, 1, 2, 11, 14}`).
# `ironse04_top_v4`'s `met4` OBS ends at y = 340 + 2419.69 = 2759.69 um while
# its 15 vertical `met4` VPWR/VGND pins extend to y = 2763.76 um — so extending
# straight North from y = 2760.50 um to Caravel's horizontal `met5` stripes
# (`vccd1` @ 2895.88 um, `vssd1` @ 2914.48 um) achieves 0 OBS overlap, >= 15 um
# clearance to every Caravel `met4` stripe, and 0 overlap with `u_reram_periph`
# (`x = 966..1950 um`)!
# ============================================================================
source $::env(SCRIPTS_DIR)/openroad/common/pdn_cfg.tcl

set db    [ord::get_db]
set tech  [$db getTech]
set block [[$db getChip] getBlock]
set m4    [$tech findLayer met4]
set v4    [$tech findVia M4M5_PR]

proc _ironse04_add_m4_north_bridge {block m4 v4 net_name xc_um y0_um y1_um vy_um} {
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

# u_ironse04 @ (230.0, 340.0): met4 VPWR/VGND pin centers x = 230 + 41.62/44.92 + 160*m
# Selected m values are >= 15 um clear of every Caravel met4 stripe and outside u_reram_periph [966..1950]!
foreach m {0 1 2 11 14} {
    set x_vdd [expr {230.0 + 41.62 + 160.0 * $m}]
    set x_gnd [expr {230.0 + 44.92 + 160.0 * $m}]
    _ironse04_add_m4_north_bridge $block $m4 $v4 vccd1 $x_vdd 2760.50 2897.43 2895.88
    _ironse04_add_m4_north_bridge $block $m4 $v4 vssd1 $x_gnd 2760.50 2916.03 2914.48
}
