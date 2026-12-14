// ============================================================================
// IronSE-03 (Rev 3.1 Hardened): Active Metal5 PRNG Tamper Shield + NIR Monitor
// ============================================================================
// Audit Fixes (P0-6, P2-2):
//   1. Combinational Metal5 serpentine loop timing: samples `rx_d1 <= shield_rx`
//      on the same clock edge that `exp_d1 <= shield_tx` latches -> exact match
//      on real silicon (0-cycle combinational M5 wire) with 1-cycle FIB/probe
//      detection and clean timing closure!
//   2. Four independent primitive LFSR channels (16, 17, 19, 23 bits) seeded
//      by live TRNG -> loops are completely uncorrelated (no delayed copies!).
// ============================================================================
`timescale 1ns/1ps

module ironse03_shield_prng (
    input  wire        clk,
    input  wire        rst_n,
    input  wire [31:0] trng_seed,
    input  wire [3:0]  shield_rx,     // Combinational return taps from Metal5 serpentine loops
    input  wire [7:0]  nir_pd_alarm,  // Distributed N-well/P-sub backside NIR photodiodes
    output reg  [3:0]  shield_tx,     // Driven into Metal5 serpentine loops
    output wire        shield_alarm   // Immediate tamper alarm (0-cycle NIR + 1-cycle M5 FIB)
);

    reg alarm_q;
    assign shield_alarm = alarm_q | (|nir_pd_alarm);

    // 4 independent mutually-coprime-period LFSRs (no cross-loop delay correlation!)
    reg [15:0] lfsr0;
    reg [16:0] lfsr1;
    reg [18:0] lfsr2;
    reg [22:0] lfsr3;

    reg [3:0]  exp_d1;
    reg [3:0]  rx_d1;
    reg [2:0]  warm_cnt;

    wire [15:0] n0 = {lfsr0[14:0], lfsr0[15]^lfsr0[13]^lfsr0[12]^lfsr0[10]^trng_seed[0]};
    wire [16:0] n1 = {lfsr1[15:0], lfsr1[16]^lfsr1[13]^trng_seed[8]};
    wire [18:0] n2 = {lfsr2[17:0], lfsr2[18]^lfsr2[17]^lfsr2[16]^lfsr2[13]^trng_seed[16]};
    wire [22:0] n3 = {lfsr3[21:0], lfsr3[22]^lfsr3[17]^trng_seed[24]};

    always @(posedge clk) begin
        if (!rst_n) begin
            lfsr0        <= 16'hACE1;
            lfsr1        <= 17'h1B5A3;
            lfsr2        <= 19'h5C39A;
            lfsr3        <= 23'h6A93C5;
            shield_tx    <= 4'b1010;
            exp_d1       <= 4'b1010;
            rx_d1        <= 4'b1010;
            warm_cnt     <= 3'd0;
            alarm_q      <= 1'b0;
        end else begin
            lfsr0     <= (n0 == 16'd0) ? 16'hACE1   : n0;
            lfsr1     <= (n1 == 17'd0) ? 17'h1B5A3  : n1;
            lfsr2     <= (n2 == 19'd0) ? 19'h5C39A  : n2;
            lfsr3     <= (n3 == 23'd0) ? 23'h6A93C5 : n3;
            shield_tx <= {n3[0], n2[0], n1[0], n0[0]};
            exp_d1    <= shield_tx;
            rx_d1     <= shield_rx;

            if (|nir_pd_alarm) begin
                alarm_q <= 1'b1;
            end else if (warm_cnt < 3'd4) begin
                warm_cnt <= warm_cnt + 3'd1;
            end else if (rx_d1 != exp_d1) begin
                alarm_q <= 1'b1;
            end
        end
    end
endmodule
