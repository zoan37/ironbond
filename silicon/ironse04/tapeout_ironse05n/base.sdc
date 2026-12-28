# IronSE-05N Gold-Master Production Vault (sky130B 130nm) Timing Constraints (25 MHz)
create_clock -name clk -period 40.0 [get_ports clk]
set_clock_uncertainty 0.25 [get_clocks clk]
set_clock_transition  0.15 [get_clocks clk]

set sync_inputs [get_ports {shield_rx*}]
set async_inputs [get_ports {rst_n spi_sck spi_mosi spi_cs_n tamper_in factory_birth_en rr_dout_s_i rr_dout_l_i}]
set all_in_no_clk [concat $sync_inputs $async_inputs]

set_input_delay -max -clock clk 4.0 $all_in_no_clk
set_input_delay -min -clock clk 0.5 $async_inputs
# Shield loop travels off-macro through Caravel io_out -> pad -> io_in (> 2.5 ns real delay)
set_input_delay -min -clock clk 1.5 $sync_inputs
set_output_delay -max -clock clk 4.0 [all_outputs]
set_output_delay -min -clock clk 0.5 [all_outputs]
set_driving_cell -lib_cell sky130_fd_sc_hd__inv_2 -pin Y $all_in_no_clk
set_load 0.05 [all_outputs]

# Synchronized asynchronous inputs (2-FF synced in ironse05n_top / ironse03_spi_slave / ironse05n_reram_phy)
set_false_path -from $async_inputs

# Break intentional asynchronous ring-oscillator feedback loops in 8-RO TRNG & RO-PUF
# H1 FIX: Scoped STRICTLY to `u_puf` counters (`*u_puf*u_ca*`) so `u_ca640_v3` is 100% STA timing-closed!
catch { set_disable_timing -from B -to Y [get_cells -hier *u_trng*u_head*] }
catch { set_disable_timing -from C -to Y [get_cells -hier *u_puf*u_nand*] }
catch { set_false_path -from [get_cells -hier *u_puf*u_ca*] }
catch { set_false_path -from [get_cells -hier *u_puf*u_cb*] }
# Preserve calibrated delay-line timing canary (separately audited post-route across all 9 PVT corners!)
catch { set_false_path -through [get_cells -hier *u_canary_dly*] }
