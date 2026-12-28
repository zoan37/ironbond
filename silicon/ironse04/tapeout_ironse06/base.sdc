# IronSE-06 Production WYSIWYS PQ Chip (sky130B 130nm) Timing Constraints (25 MHz)
create_clock -name clk -period 40.0 [get_ports clk]
set_clock_uncertainty 0.25 [get_clocks clk]
set_clock_transition  0.15 [get_clocks clk]

set non_clk_inputs [get_ports {rst_n host_we host_addr* host_wdata* factory_birth_en btn_confirm_n btn_cancel_n shield_rx* tamper_in}]
set_input_delay  -clock clk 4.0 $non_clk_inputs
set_output_delay -clock clk 4.0 [all_outputs]
set_driving_cell -lib_cell sky130_fd_sc_hd__inv_2 -pin Y $non_clk_inputs
set_load 0.05 [all_outputs]

# Break intentional asynchronous ring-oscillator feedback loops in 8-RO TRNG
catch { set_disable_timing -from B -to Y [get_cells -hier *u_head*] }
catch { set_disable_timing -from C -to Y [get_cells -hier *u_nand*] }
