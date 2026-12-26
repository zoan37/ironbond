create_clock -name clk -period 20.0 [get_ports clk]
set_input_delay  2.0 -clock clk [get_ports {rst_n wr_en word_addr* wr_data* start}]
set_output_delay 2.0 -clock clk [get_ports {busy done rd_data*}]
set_load 0.05 [all_outputs]
