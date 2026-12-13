current_design $::env(DESIGN_NAME)
set_units -time ns

set clock_port __VIRTUAL_CLK__
if { [info exists ::env(CLOCK_PORT)] } {
    set port_count [llength $::env(CLOCK_PORT)]
    if { $port_count > "0" } {
        set ::clock_port [lindex $::env(CLOCK_PORT) 0]
    }
}

if { $::env(CLOCK_PORT) == $::env(CLOCK_NET) } {
    set port_args [get_ports $clock_port]
} else {
    set port_args [get_pins [lindex $::env(CLOCK_NET) 0]]
}

puts "\[INFO] Using clock $clock_port (period=$::env(CLOCK_PERIOD) ns)…"
create_clock {*}$port_args -name $clock_port -period $::env(CLOCK_PERIOD)

# Strictly verify ALL 42 ring-oscillator NAND2 heads survived synthesis/P&R, and cut feedback arc A2->ZN
set ro_heads [get_cells -hierarchical *u_ro_head*]
set ro_count [llength $ro_heads]
puts "\[INFO] Found $ro_count ring-oscillator NAND2 heads (expected 42)"
if { $ro_count != 42 } {
    error "FATAL: Expected 42 ring-oscillator NAND2 heads in netlist, found $ro_count!"
}
foreach c $ro_heads {
    set_disable_timing -from A2 -to ZN $c
}
set_false_path -through [get_pins -hierarchical *u_ro_head*/ZN]

# Async external inputs all enter dedicated 2-FF synchronizers (rst_sync, sck_s/cs_s/mosi_s, debouncers)
set_false_path -from [get_ports { rst_n_PAD input_PAD[1] input_PAD[2] input_PAD[3] }]
set_false_path -from [get_ports { input_PAD[0] }] -to [all_registers]
for {set i 18} {$i <= 35} {incr i} {
    catch { set_false_path -from [get_ports "bidir_PAD\[$i\]"] }
}
set input_delay_value [expr {double($::env(CLOCK_PERIOD)) * double($::env(IO_DELAY_CONSTRAINT)) / 100.0}]
set output_delay_value [expr {double($::env(CLOCK_PERIOD)) * double($::env(IO_DELAY_CONSTRAINT)) / 100.0}]

# Constrain combinational SPI CS_N -> MISO output-enable turnaround (< 20 ns real pad-to-pad delay).
# OpenSTA includes input_delay + output_delay inside set_max_delay, so we derive the bound dynamically.
set_max_delay [expr {$input_delay_value + $output_delay_value + 20.0}] -from [get_ports { input_PAD[0] }] -to [get_ports { bidir_PAD[0] }]

# Asynchronous static-settle PUF ripple counters read only after 8 stopped-ring cycles
set puf_cnt_pins [get_pins -quiet -hierarchical *u_puf*u_c*/Q]
if { [llength $puf_cnt_pins] > 0 } {
    puts "\[INFO] Setting false path on [llength $puf_cnt_pins] static-settled PUF ripple counter Q pins"
    set_false_path -from $puf_cnt_pins
}

# (input_delay_value / output_delay_value defined above with floating-point / 100.0)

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
# Rev 2.5: Explicit floating-point division (prevents Tcl integer 5/100==0 bug!)
set _derate [expr {double($::env(TIME_DERATING_CONSTRAINT)) / 100.0}]
puts "\[INFO] Applying timing derating: early=[expr {1.0 - $_derate}] late=[expr {1.0 + $_derate}]"
set_timing_derate -early [expr {1.0 - $_derate}]
set_timing_derate -late  [expr {1.0 + $_derate}]

if { [info exists ::env(OPENLANE_SDC_IDEAL_CLOCKS)] && $::env(OPENLANE_SDC_IDEAL_CLOCKS) } {
    unset_propagated_clock [all_clocks]
} else {
    set_propagated_clock [all_clocks]
}
