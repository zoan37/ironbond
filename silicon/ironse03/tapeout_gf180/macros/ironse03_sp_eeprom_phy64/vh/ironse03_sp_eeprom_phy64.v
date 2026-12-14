`default_nettype none
(* blackbox *)
module ironse03_sp_eeprom_phy64 (
`ifdef USE_POWER_PINS
    inout wire VDD,
    inout wire VSS,
`endif
    input wire clk,
    input wire discharge_en,
    input wire [3:0] discharge_bit,
    input wire recharge_all_en,
    output wire [9:0] cells_out
);
endmodule
`default_nettype wire
