create_clock [get_ports clk] -name clk -period 25.0
set_clock_uncertainty 0.25 [get_clocks clk]
set_input_delay  2.5 -clock [get_clocks clk] [all_inputs]
set_output_delay 2.5 -clock [get_clocks clk] [all_outputs]
set_load 0.03 [all_outputs]
