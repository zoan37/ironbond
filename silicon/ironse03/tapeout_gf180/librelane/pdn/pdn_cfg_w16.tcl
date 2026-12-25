# IronSE-03 Wave 16 Real Mixed-Signal PDN Configuration
# - Main 5.0V VDD/VSS core ring + M4/M3 grid feeding stdcells, efuse_wb_mem_1024x32 (M5/M4),
#   ironse03_nir_photodiode_array (M4->M3), and ironse03_vbat_macro_top VSS (M4->M3).
# - Isolated VBAT supercap power domain: vbat_pad (brk5-isolated on PAD_NORTH) connected
#   STRICTLY to i_chip_core.u_ironse03.u_vbat.u_vbat_phy.VBAT via dedicated M4 strap (ZERO VDD contact!).

source $::env(SCRIPTS_DIR)/openroad/common/io.tcl
source $::env(SCRIPTS_DIR)/openroad/common/set_global_connections.tcl
set_global_connections

# Ensure VBAT net exists as a SPECIAL POWER net and is wired ONLY to vbat_pad + u_vbat_phy!
set block [ord::get_db_block]
set vbat_net [$block findNet "VBAT"]
if { $vbat_net == "NULL" } {
    set vbat_net [odb::dbNet_create $block "VBAT"]
}
$vbat_net setSpecial
$vbat_net setSigType "POWER"

# Explicitly bind vbat_pad/DVDD, vbat_vss_pad/DVDD, and u_vbat_phy/VBAT to VBAT (never VDD!)
add_global_connection -net VBAT -inst_pattern {^vbat_pad$} -pin_pattern {^DVDD$} -power
add_global_connection -net VBAT -inst_pattern {^vbat_vss_pad$} -pin_pattern {^(DVDD|VDD)$} -power
add_global_connection -net VBAT -inst_pattern {^i_chip_core\.u_ironse03\.u_vbat\.u_vbat_phy$} -pin_pattern {^VBAT$} -power
add_global_connection -net VSS  -inst_pattern {^vbat_pad$} -pin_pattern {^(DVSS|VSS)$} -ground
add_global_connection -net VSS  -inst_pattern {^vbat_vss_pad$} -pin_pattern {^(DVSS|VSS)$} -ground
add_global_connection -net VSS  -inst_pattern {^vbat_brk_[lr]$} -pin_pattern {^VSS$} -ground
add_global_connection -net VSS  -inst_pattern {^i_chip_core\.u_ironse03\.u_vbat\.u_vbat_phy$} -pin_pattern {^VSS$} -ground
global_connect -force

set_voltage_domain -name CORE -power $::env(VDD_NET) -ground $::env(GND_NET)

define_pdn_grid \
    -name stdcell_grid \
    -starts_with POWER \
    -voltage_domain CORE

add_pdn_stripe \
    -grid stdcell_grid \
    -layer $::env(PDN_VERTICAL_LAYER) \
    -width $::env(PDN_VWIDTH) \
    -pitch $::env(PDN_VPITCH) \
    -offset $::env(PDN_VOFFSET) \
    -spacing $::env(PDN_VSPACING) \
    -starts_with POWER \
    -extend_to_core_ring

add_pdn_stripe \
    -grid stdcell_grid \
    -layer $::env(PDN_HORIZONTAL_LAYER) \
    -width $::env(PDN_HWIDTH) \
    -pitch $::env(PDN_HPITCH) \
    -offset $::env(PDN_HOFFSET) \
    -spacing $::env(PDN_HSPACING) \
    -starts_with POWER \
    -extend_to_core_ring

add_pdn_connect \
    -grid stdcell_grid \
    -layers "$::env(PDN_VERTICAL_LAYER) $::env(PDN_HORIZONTAL_LAYER)"

if { $::env(PDN_ENABLE_RAILS) == 1 } {
    add_pdn_stripe \
        -grid stdcell_grid \
        -layer $::env(PDN_RAIL_LAYER) \
        -width $::env(PDN_RAIL_WIDTH) \
        -followpins

    add_pdn_connect \
        -grid stdcell_grid \
        -layers "$::env(PDN_RAIL_LAYER) $::env(PDN_VERTICAL_LAYER)"
}

if { $::env(PDN_CORE_RING) == 1 } {
    set pdn_core_vertical_layer $::env(PDN_CORE_VERTICAL_LAYER)
    set pdn_core_horizontal_layer $::env(PDN_CORE_HORIZONTAL_LAYER)

    add_pdn_ring \
        -grid stdcell_grid \
        -layers "$pdn_core_vertical_layer $pdn_core_horizontal_layer" \
        -widths "$::env(PDN_CORE_RING_VWIDTH) $::env(PDN_CORE_RING_HWIDTH)" \
        -spacings "$::env(PDN_CORE_RING_VSPACING) $::env(PDN_CORE_RING_HSPACING)" \
        -core_offset "$::env(PDN_CORE_RING_VOFFSET) $::env(PDN_CORE_RING_HOFFSET)" \
        -connect_to_pads \
        -connect_to_pad_layers $::env(PDN_CORE_RING_CONNECT_TO_PAD_LAYERS)

    add_pdn_connect -grid stdcell_grid -layers "$pdn_core_vertical_layer $pdn_core_horizontal_layer"
    add_pdn_connect -grid stdcell_grid -layers "$pdn_core_vertical_layer Metal2"
    add_pdn_connect -grid stdcell_grid -layers "$pdn_core_horizontal_layer Metal2"
}

# 1. Real 32,768-bit PDK eFuse Macro (efuse_wb_mem_1024x32: M4 vertical + M5 horizontal VDD/VSS rings!)
define_pdn_grid \
    -macro \
    -instances {i_chip_core.u_ironse03.u_plfuse_wb.u_re_efuse} \
    -name efuse_wb_grid \
    -starts_with POWER \
    -halo "10 10"

add_pdn_connect -grid efuse_wb_grid -layers "Metal4 Metal3"
add_pdn_connect -grid efuse_wb_grid -layers "Metal5 Metal4"

# 2. Real 8-Channel Backside NIR Photodiode Macro (M3 horizontal VDD/VSS stripes -> M4 PDN!)
define_pdn_grid \
    -macro \
    -instances {i_chip_core.u_ironse03.u_nir_pd} \
    -name nir_pd_grid \
    -starts_with POWER \
    -halo "10 10"

add_pdn_connect -grid nir_pd_grid -layers "Metal4 Metal3"

# 3. Real 32T Isolated VBAT Supercap Macro (ironse03_vbat_macro_top):
#    VSS (M3) & isolated VBAT (M4 -> M5 -> brk5-isolated vbat_pad) are wired cleanly
#    via route_vbat_power.py immediately post-PDN to guarantee ZERO VDD/VBAT shorts!
