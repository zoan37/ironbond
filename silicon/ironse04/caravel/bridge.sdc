# ============================================================================
# Caravel-Matched Timing Constraints for `ironse04_caravel_bridge`
# ============================================================================
# Mirrors ChipFoundry Caravel `user_project_wrapper/signoff.sdc` clock source
# latency (4.65..5.57 ns) and Wishbone input delays so `u_bridge` closes 0
# hold violations across all 9/9 wrapper corners natively (no wrapper buffers!).
# ============================================================================
create_clock [get_ports wb_clk_i] -name clk -period 40.0
set_propagated_clock [all_clocks]
set_clock_uncertainty 0.25 [get_clocks clk]
set_clock_transition 0.15 [get_clocks clk]
set_clock_latency -source -max 5.57 [get_clocks clk]
set_clock_latency -source -min 4.65 [get_clocks clk]
set_input_transition 0.61 [get_ports wb_clk_i]

set_max_transition 1.0 [current_design]
set_max_fanout 10 [current_design]

set_input_delay 20.0 -clock [get_clocks clk] [get_ports wb_rst_i]

set_input_delay -max 3.89 -clock [get_clocks clk] [get_ports {wbs_adr_i[*]}]
set_input_delay -min 0.79 -clock [get_clocks clk] [get_ports {wbs_adr_i[*]}]
set_input_delay -max 4.61 -clock [get_clocks clk] [get_ports {wbs_dat_i[*]}]
set_input_delay -min 1.04 -clock [get_clocks clk] [get_ports {wbs_dat_i[*]}]
set_input_delay -max 3.17 -clock [get_clocks clk] [get_ports {wbs_sel_i[*]}]
set_input_delay -min 1.19 -clock [get_clocks clk] [get_ports {wbs_sel_i[*]}]
set_input_delay -max 3.74 -clock [get_clocks clk] [get_ports wbs_we_i]
set_input_delay -min 1.65 -clock [get_clocks clk] [get_ports wbs_we_i]
set_input_delay -max 4.74 -clock [get_clocks clk] [get_ports wbs_cyc_i]
set_input_delay -min 1.69 -clock [get_clocks clk] [get_ports wbs_cyc_i]
set_input_delay -max 4.13 -clock [get_clocks clk] [get_ports wbs_stb_i]
set_input_delay -min 1.86 -clock [get_clocks clk] [get_ports wbs_stb_i]

set_output_delay -max 3.62 -clock [get_clocks clk] [get_ports {wbs_dat_o[*]}]
set_output_delay -min 1.13 -clock [get_clocks clk] [get_ports {wbs_dat_o[*]}]
set_output_delay -max 8.41 -clock [get_clocks clk] [get_ports wbs_ack_o]
set_output_delay -min 1.37 -clock [get_clocks clk] [get_ports wbs_ack_o]
set_output_delay -max 0.70 -clock [get_clocks clk] [get_ports {user_irq[*]}]
set_output_delay -min 0.00 -clock [get_clocks clk] [get_ports {user_irq[*]}]

set_load 0.19 [all_outputs]
