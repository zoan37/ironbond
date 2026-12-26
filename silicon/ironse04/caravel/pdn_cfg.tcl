# ============================================================================
# IronSE-04 Caravel `user_project_wrapper` PDN Config (`sky130B`)
# ============================================================================
# Loads LibreLane's standard Caravel PDN config and adds 7 redundant East-side
# `met5` + `M4M5_PR` power bridges (`vccd1` & `vssd1`) connecting `u_ironse04`'s
# internal `met5` `VPWR`/`VGND` stripes (`x = 2460..2532/2550 um`) directly to
# Caravel's East `met4` vertical power straps (`x = 2530.52 / 2549.12 um`),
# cleanly avoiding all 180um-pitch Caravel `met5` stripes (>= 29 um clearance!)
# and all `ironse04_top` East-edge `met5` obstructions.
# ============================================================================
source $::env(SCRIPTS_DIR)/openroad/common/pdn_cfg.tcl

set db    [ord::get_db]
set tech  [$db getTech]
set block [[$db getChip] getBlock]
set m5    [$tech findLayer met5]
set v4    [$tech findVia M4M5_PR]

proc _ironse04_add_m5_bridge {block m5 v4 net_name x0_um x1_um yc_um vx_um} {
    set net [$block findNet $net_name]
    if { $net == "NULL" } { return }
    set sws [$net getSWires]
    if { [llength $sws] == 0 } {
        set sw [odb::dbSWire_create $net ROUTED]
    } else {
        set sw [lindex $sws 0]
    }
    set x0 [expr {int(round($x0_um * 1000.0))}]
    set x1 [expr {int(round($x1_um * 1000.0))}]
    set y0 [expr {int(round(($yc_um - 0.80) * 1000.0))}]
    set y1 [expr {int(round(($yc_um + 0.80) * 1000.0))}]
    set vx [expr {int(round($vx_um * 1000.0))}]
    set vy [expr {int(round($yc_um * 1000.0))}]
    odb::dbSBox_create $sw $m5 $x0 $y0 $x1 $y1 STRIPE
    odb::dbSBox_create $sw $v4 $vx $vy STRIPE
}

# u_ironse04 @ (437.0, 340.0): met5 VPWR/VGND stripes at y = 340 + 43.85/47.15 + 100*k
# Selected k values are >= 29 um clear of every 180 um-pitch Caravel met5 stripe!
foreach k {1 3 5 13 15 17 19} {
    set y_vdd [expr {340.0 + 43.85 + 100.0 * $k}]
    set y_gnd [expr {340.0 + 47.15 + 100.0 * $k}]
    _ironse04_add_m5_bridge $block $m5 $v4 vccd1 2460.00 2532.07 $y_vdd 2530.52
    _ironse04_add_m5_bridge $block $m5 $v4 vssd1 2460.00 2550.67 $y_gnd 2549.12
}
