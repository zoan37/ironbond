`default_nettype none
(* blackbox *)
module ironse03_plfuse_macro #(
    parameter integer FUSE_BITS = 32768
) (
`ifdef USE_POWER_PINS
    inout wire VDD,
    inout wire VSS,
`endif
    input wire clk,
    input wire [15:0] addr,
    input wire prog_en,
    input wire read_en,
    input wire margin_strict,
    output wire sense_out
);
endmodule
`default_nettype wire
