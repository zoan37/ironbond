`default_nettype none
(* blackbox *)
module ironse03_vbat_macro_top (
`ifdef USE_POWER_PINS
    inout wire VBAT,
    inout wire VSS,
`endif
    input wire CLR_POR_S,
    input wire SET_CLEAN_M,
    output wire QS_POR,
    output wire QM_CLEAN,
    output wire QBM_CLEAN,
    output wire QBS_POR,
    input wire VDD_OK,
    input wire SET_DIRTY_M,
    input wire SET_POR_S,
    input wire SET_CLEAN_S,
    input wire CLR_POR_M,
    output wire QS_CLEAN,
    output wire QM_POR,
    output wire QBM_POR,
    output wire QBS_CLEAN,
    input wire SET_POR_M,
    input wire SET_DIRTY_S
);
endmodule
`default_nettype wire
