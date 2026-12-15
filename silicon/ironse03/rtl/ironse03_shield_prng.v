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

`ifdef FORMAL
    reg f_past_valid = 1'b0;
    reg f_any_tamper = 1'b0;
    always @(posedge clk) begin
        f_past_valid <= 1'b1;
        if (!rst_n)
            f_any_tamper <= 1'b0;
        else if ((|nir_pd_alarm) || (warm_cnt >= 3'd4 && (rx_d1 != exp_d1)))
            f_any_tamper <= 1'b1;
    end
    always @(*) if (!f_past_valid) assume (!rst_n);

    always @(posedge clk) begin
        if (f_past_valid && rst_n) begin
            // P1: Zero-Lockup Proof — ALL 4 independent LFSRs NEVER enter all-zero dead state!
            assert (lfsr0 != 16'd0);
            assert (lfsr1 != 17'd0);
            assert (lfsr2 != 19'd0);
            assert (lfsr3 != 23'd0);
            // P2: 0-Cycle Immediate Backside NIR Photodiode Alarm
            if (|nir_pd_alarm)
                assert (shield_alarm == 1'b1);
            // P3: Sticky Permanent Latch — once alarm_q asserts, NEVER clears without !rst_n
            if ($past(rst_n) && $past(alarm_q))
                assert (alarm_q == 1'b1 && shield_alarm == 1'b1);
            // P4: 1-Cycle NIR Latch Proof
            if ($past(rst_n) && (|$past(nir_pd_alarm)))
                assert (alarm_q == 1'b1 && shield_alarm == 1'b1);
            // P5: 1-Cycle Metal5 FIB/Probe Mismatch Latch after 4-cycle warmup
            if ($past(rst_n) && ($past(warm_cnt) >= 3'd4) && ($past(rx_d1) != $past(exp_d1)))
                assert (alarm_q == 1'b1 && shield_alarm == 1'b1);
            // P6: Zero Spurious False Alarm when no NIR and no M5 mismatch occurred
            if (!f_any_tamper)
                assert (alarm_q == 1'b0);
            // P7: Warmup counter saturates cleanly at 4 (zero wraparound)
            assert (warm_cnt <= 3'd4);
        end
    end

`ifdef FORMAL_COVER
    always @(posedge clk) begin
        if (f_past_valid && rst_n) begin
            cover (warm_cnt == 3'd4 && shield_alarm == 1'b0);
            cover (warm_cnt == 3'd4 && alarm_q == 1'b1 && (nir_pd_alarm == 8'd0));
            cover (|nir_pd_alarm && shield_alarm);
        end
    end
`endif
`endif
endmodule
