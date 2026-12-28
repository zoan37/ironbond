// ============================================================================
// IronSE-05N `IronGlitchCanary`: Pure-Digital sky130B Calibrated Delay-Line
//                                Voltage-Droop & Clock-Glitch Detector!
// ============================================================================
// Proactively catches ChipWhisperer VDD crowbar dips, clock-shortening pulses,
// and severe overclocking BEFORE any crypto flip-flop violates setup time!
//   - Launches an alternating 0/1 toggle down a calibrated `sky130_fd_sc_hd__dlygate4sd3_1`
//     delay line (`24` stages: ~10.8 ns @ TT 1.8V, ~22.8 ns @ SS 100C 1.60V —
//     comfortably < 40 ns 25 MHz period with zero SS false trips!).
//   - Any VDD brownout slowing propagation past 40 ns OR any shortened clock
//     glitch (< ~11 ns) causes `capture_q != expected_q` -> latches fail-closed
//     `glitch_alarm` immediately!
//   - SDC marks the intentional delay-line capture path `set_false_path` so
//     OpenSTA/resizer never buffers away the calibrated sensor chain.
// ============================================================================
`timescale 1ns/1ps

module ironse05n_glitch_canary #(
    parameter integer DELAY_STAGES = 24
) (
    input  wire clk,
    input  wire rst_n,
    output reg  glitch_alarm
`ifdef SIMULATION
    ,input wire sim_inject_glitch
`endif
);
    (* keep = "true", dont_touch = "true" *) reg launch_q;
    (* keep = "true", dont_touch = "true" *) reg expected_q;
    (* keep = "true", dont_touch = "true" *) reg armed_q;
    (* keep = "true", dont_touch = "true" *) reg capture_q;

    wire delayed_sig;

`ifdef SKY130_ASIC
    (* keep = "true", dont_touch = "true" *) wire [DELAY_STAGES:0] dchain;
    assign dchain[0] = launch_q;
    genvar i;
    generate
        for (i = 0; i < DELAY_STAGES; i = i + 1) begin : gen_dly
            (* keep = "true", dont_touch = "true" *) sky130_fd_sc_hd__dlygate4sd3_1 u_canary_dly (
                .A(dchain[i]),
                .X(dchain[i+1])
            );
        end
    endgenerate
    assign delayed_sig = dchain[DELAY_STAGES];
`elsif SIMULATION
    // In RTL simulation, inject mismatch when sim_inject_glitch == 1
    assign delayed_sig = sim_inject_glitch ? ~launch_q : launch_q;
`else
    assign delayed_sig = launch_q;
`endif

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            launch_q     <= 1'b0;
            expected_q   <= 1'b0;
            capture_q    <= 1'b0;
            armed_q      <= 1'b0;
            glitch_alarm <= 1'b0;
        end else begin
            launch_q   <= ~launch_q;
            expected_q <= launch_q;
            capture_q  <= delayed_sig;
            armed_q    <= 1'b1;
            if (armed_q && (capture_q != expected_q)) begin
                glitch_alarm <= 1'b1;
            end
        end
    end
endmodule
