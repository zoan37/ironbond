`default_nettype none
(* blackbox *)
module ironse03_nir_photodiode_array (
`ifdef USE_POWER_PINS
    inout wire VDD,
    inout wire VSS,
`endif
    input wire clk,
    input wire rst_n,
    output wire [7:0] pd_alarm_out
);
endmodule
`default_nettype wire
