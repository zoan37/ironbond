current_design $::env(DESIGN_NAME)
set_units -time ns

set clock_port __VIRTUAL_CLK__
if { [info exists ::env(CLOCK_PORT)] } {
    if { [llength $::env(CLOCK_PORT)] > 0 } {
        set ::clock_port [lindex $::env(CLOCK_PORT) 0]
    }
}
if { $::env(CLOCK_PORT) == $::env(CLOCK_NET) } {
    set port_args [get_ports $clock_port]
} else {
    set port_args [get_pins [lindex $::env(CLOCK_NET) 0]]
}

puts "\[INFO] IronSE-03 Rev 3.4 clock $clock_port (period=$::env(CLOCK_PERIOD) ns)"
create_clock {*}$port_args -name $clock_port -period $::env(CLOCK_PERIOD)

# 1. Verify & cut ALL 10 TRNG/Canary/Monitor RO NAND2 heads (*u_ro_head*)
set ro_heads [get_cells -hierarchical *u_ro_head*]
set ro_count [llength $ro_heads]
puts "\[INFO] Found $ro_count TRNG/Canary/Monitor RO heads (expected 10)"
if { $ro_count != 10 } {
    error "FATAL: Expected 10 u_ro_head cells, found $ro_count!"
}
foreach c $ro_heads {
    set_disable_timing -from A1 -to ZN $c
    set_disable_timing -from A2 -to ZN $c
}

# 2. Verify & cut ALL 2,048 PUF 11-stage differential RO NAND2 heads (*u_puf*u_nand*)
# Cutting both A1->ZN (en) and A2->ZN (loop) breaks all 2,048 async RO loops in O(1)
# graph time without creating a 2,048-pin set_false_path -through O(N^2) bottleneck!
set puf_heads [get_cells -hierarchical *u_puf*u_nand*]
set puf_count [llength $puf_heads]
puts "\[INFO] Found $puf_count 1024-pair PUF RO heads (expected 2048)"
if { $puf_count != 2048 } {
    error "FATAL: Expected 2048 PUF u_nand cells, found $puf_count!"
}
foreach c $puf_heads {
    set_disable_timing -from A1 -to ZN $c
    set_disable_timing -from A2 -to ZN $c
}

# 3. Async external inputs (SPI, VBAT POR, tamper, fault, EEPROM probe)
# Audit P1-5 FIX: Scope CS_N false path strictly to internal u_spi flops so the 20 ns
# combinational CS_N -> MISO Hi-Z turnaround set_max_delay below is NEVER shadowed!
set_false_path -from [get_ports { rst_n_PAD input_PAD[1] input_PAD[2] input_PAD[3] input_PAD[4] input_PAD[5] input_PAD[6] input_PAD[7] input_PAD[8] input_PAD[9] input_PAD[10] input_PAD[11] }]
set spi_cells [get_cells -quiet -hierarchical *u_spi*]
if { [llength $spi_cells] > 0 } {
    set_false_path -from [get_ports { input_PAD[0] }] -to $spi_cells
}

set input_delay_value  [expr {double($::env(CLOCK_PERIOD)) * double($::env(IO_DELAY_CONSTRAINT)) / 100.0}]
set output_delay_value [expr {double($::env(CLOCK_PERIOD)) * double($::env(IO_DELAY_CONSTRAINT)) / 100.0}]

# Constrain combinational SPI CS_N -> MISO Hi-Z turnaround (< 20 ns pad-to-pad)
set_max_delay [expr {$input_delay_value + $output_delay_value + 20.0}] -from [get_ports { input_PAD[0] }] -to [get_ports { bidir_PAD[0] }]

# Settled PUF & RO-monitor async ripple counters
set puf_cnt_pins [get_pins -quiet -hierarchical *u_puf*u_c*/Q]
if { [llength $puf_cnt_pins] > 0 } {
    set_false_path -from $puf_cnt_pins
}
set rmon_pins [get_pins -quiet -hierarchical {*u_rm0/Q *gen_rmon*u_rm*/Q}]
if { [llength $rmon_pins] > 0 } {
    set_false_path -from $rmon_pins
}

set_max_fanout $::env(MAX_FANOUT_CONSTRAINT) [current_design]
if { [info exists ::env(MAX_TRANSITION_CONSTRAINT)] } {
    set_max_transition $::env(MAX_TRANSITION_CONSTRAINT) [current_design]
}
if { [info exists ::env(MAX_CAPACITANCE_CONSTRAINT)] } {
    set_max_capacitance $::env(MAX_CAPACITANCE_CONSTRAINT) [current_design]
}

set clocks [get_clocks $clock_port]
set clk_core_inout_ports [get_ports { bidir_PAD[*] }]
set_input_delay -min 0 -clock $clocks $clk_core_inout_ports
set_input_delay -max $input_delay_value -clock $clocks $clk_core_inout_ports
set_output_delay $output_delay_value -clock $clocks $clk_core_inout_ports

set clk_core_input_ports [get_ports { rst_n_PAD input_PAD[*] }]
set_input_delay -min 0 -clock $clocks $clk_core_input_ports
set_input_delay -max $input_delay_value -clock $clocks $clk_core_input_ports

set cap_load [expr $::env(OUTPUT_CAP_LOAD) / 1000.0]
set_load $cap_load [all_outputs]

set_clock_uncertainty $::env(CLOCK_UNCERTAINTY_CONSTRAINT) $clocks
set_clock_transition $::env(CLOCK_TRANSITION_CONSTRAINT) $clocks
set _derate [expr {double($::env(TIME_DERATING_CONSTRAINT)) / 100.0}]
set_timing_derate -early [expr {1.0 - $_derate}]
set_timing_derate -late  [expr {1.0 + $_derate}]

if { [info exists ::env(OPENLANE_SDC_IDEAL_CLOCKS)] && $::env(OPENLANE_SDC_IDEAL_CLOCKS) } {
    unset_propagated_clock [all_clocks]
} else {
    set_propagated_clock [all_clocks]
}
