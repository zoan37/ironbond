// LibreLane blackbox stub for `ironse04_reram_periph` (59-FET 5V HV ReRAM Periphery)
(* blackbox *)
module ironse04_reram_periph (
`ifdef USE_POWER_PINS
    inout  wire vdd,
    inout  wire gnd,
`endif
    input  wire en_rd,
    input  wire en_set,
    input  wire en_rst,
    output wire dout_s,
    output wire dout_l,
    inout  wire vpp,
    inout  wire vset,
    inout  wire vrst,
    inout  wire vwl_set,
    inout  wire g_cl,
    inout  wire wl,
    inout  wire bl,
    inout  wire sl,
    inout  wire bl_sa,
    inout  wire ns_cmp,
    inout  wire nl_cmp
);
endmodule
