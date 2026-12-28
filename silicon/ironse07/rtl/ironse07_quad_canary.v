// =============================================================================
// IronSE-07 R&D — 4-Corner Spatial Quad-Canary (NW / NE / SW / SE)
// =============================================================================
// Defends against localized EMFI coils, backside BBI voltage-droop probes, and
// localized heating/laser attacks that depress timing in ONE quadrant of a
// 2.45 x 2.45 mm die without reaching a lone central glitch canary.
//
// Each corner runs an independent `ironse05n_glitch_canary` calibrated delay
// line (sky130_fd_sc_hd__dlygate4sd3_1) plus an independent spatial alarm latch.
// Any single corner tripping asserts `quad_alarm_o` in 1 cycle and exposes
// `corner_flags_o[3:0]` = {SE, SW, NE, NW} for post-mortem / lab telemetry.
// =============================================================================
`timescale 1ns/1ps

module ironse07_quad_canary #(
    parameter integer N_STAGES = 24
)(
    input  wire       clk,
    input  wire       rst_n,
    input  wire       arm_i,
    input  wire [3:0] test_inject_i,   // Per-corner self-test / sim fault inject
    output wire       quad_alarm_o,
    output wire [3:0] corner_flags_o   // [0]=NW, [1]=NE, [2]=SW, [3]=SE
);

    wire [3:0] raw_alarm;

    (* keep_hierarchy = "yes" *)
    ironse05n_glitch_canary #(.DELAY_STAGES(N_STAGES)) u_canary_nw (
        .clk               (clk),
        .rst_n             (rst_n),
        .glitch_alarm      (raw_alarm[0])
`ifdef SIMULATION
        ,.sim_inject_glitch (test_inject_i[0])
`endif
    );

    (* keep_hierarchy = "yes" *)
    ironse05n_glitch_canary #(.DELAY_STAGES(N_STAGES)) u_canary_ne (
        .clk               (clk),
        .rst_n             (rst_n),
        .glitch_alarm      (raw_alarm[1])
`ifdef SIMULATION
        ,.sim_inject_glitch (test_inject_i[1])
`endif
    );

    (* keep_hierarchy = "yes" *)
    ironse05n_glitch_canary #(.DELAY_STAGES(N_STAGES)) u_canary_sw (
        .clk               (clk),
        .rst_n             (rst_n),
        .glitch_alarm      (raw_alarm[2])
`ifdef SIMULATION
        ,.sim_inject_glitch (test_inject_i[2])
`endif
    );

    (* keep_hierarchy = "yes" *)
    ironse05n_glitch_canary #(.DELAY_STAGES(N_STAGES)) u_canary_se (
        .clk               (clk),
        .rst_n             (rst_n),
        .glitch_alarm      (raw_alarm[3])
`ifdef SIMULATION
        ,.sim_inject_glitch (test_inject_i[3])
`endif
    );

    reg [3:0] flags_q;
    reg [3:0] flags_inv_q;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            flags_q     <= 4'b0000;
            flags_inv_q <= 4'b1111;
        end else begin
            flags_q     <= flags_q | raw_alarm | test_inject_i;
            flags_inv_q <= flags_inv_q & (~(raw_alarm | test_inject_i));
        end
    end

    // Dual-rail lockstep on the 4-corner sticky latches so a single-FF laser
    // trying to suppress one corner flag ALSO trips quad_alarm_o!
    wire dual_rail_err = |(flags_q ^ (~flags_inv_q));

    assign corner_flags_o = flags_q;
    assign quad_alarm_o   = (|flags_q) | (|raw_alarm) | (|test_inject_i) | dual_rail_err;

endmodule
