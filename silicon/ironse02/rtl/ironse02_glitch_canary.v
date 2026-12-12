// IronSE-02: All-Digital Ring-Oscillator Glitch Canary + Tier-2 Analog Tamper Aggregator
// Counts edges of a dedicated free-running RO inside fixed reference clock windows.
// Voltage brownout glitches slow the RO below MIN_EDGES; clock-overclock glitches
// compress the window so edges drop out of range — tripping canary_alarm in pure CMOS!
// Also aggregates an 8-bit external tamper_analog[7:0] bus (for Tier-2 foundry active
// mesh, laser/optical, voltage, and temperature detectors) plus live fault_inject demo.
`timescale 1ns/1ps

module ironse02_glitch_canary #(
    parameter integer WINDOW_CLKS = 1024,
    parameter integer MIN_EDGES   = 8,
    parameter integer MAX_EDGES   = 960
) (
    input  wire       clk,
    input  wire       rst_n,
    input  wire       fault_inject,   // Live glitch demo trigger (Button S2)
    input  wire [7:0] tamper_analog,  // Tier-2 foundry analog sensor bus (active-high)
    input  wire       canary_sim_bad, // Simulation hook to emulate brownout / clock glitch
    output reg        canary_alarm,   // Latched digital RO timing-canary trip
    output wire       tamper_any      // Combinational OR of all fault & sensor triggers
);
`ifdef FORMAL
    (* anyseq *) wire sym_canary;
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) canary_alarm <= 1'b0;
        else if (sym_canary || fault_inject || (|tamper_analog)) canary_alarm <= 1'b1;
    end
    assign tamper_any = canary_alarm | fault_inject | (|tamper_analog);
`else
    wire ro_sig;
    ironse02_ro_ring #(.STAGES(11)) u_canary_ro (
        .en      (rst_n & ~canary_sim_bad),
        .osc_out (ro_sig)
    );

    localparam [11:0] WIN_LIMIT = WINDOW_CLKS - 1;
    localparam [11:0] MIN_LIM   = MIN_EDGES;
    localparam [11:0] MAX_LIM   = MAX_EDGES;

    reg sync1, sync2, prev;
    reg [11:0] win_cnt;
    reg [11:0] edge_cnt;
    reg        warmed;

    always @(posedge clk) begin
        if (!rst_n) begin
            sync1        <= 1'b0;
            sync2        <= 1'b0;
            prev         <= 1'b0;
            win_cnt      <= 12'd0;
            edge_cnt     <= 12'd0;
            warmed       <= 1'b0;
            canary_alarm <= 1'b0;
        end else begin
            sync1 <= ro_sig;
            sync2 <= sync1;
            prev  <= sync2;

            if (win_cnt >= WIN_LIMIT) begin
                if (warmed) begin
                    if (edge_cnt < MIN_LIM || edge_cnt > MAX_LIM)
                        canary_alarm <= 1'b1;
                end else begin
                    warmed <= 1'b1;
                end
                win_cnt  <= 12'd0;
                edge_cnt <= 12'd0;
            end else begin
                win_cnt <= win_cnt + 12'd1;
                if (sync2 != prev)
                    edge_cnt <= edge_cnt + 12'd1;
            end
        end
    end

    assign tamper_any = canary_alarm | fault_inject | (|tamper_analog);
`endif
endmodule
