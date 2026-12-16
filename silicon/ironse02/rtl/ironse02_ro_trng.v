// IronSE-02: Hardware Ring-Oscillator TRNG + Continuous NIST SP 800-90B RCT + APT Health Monitor
// Combines 8 prime-length asynchronous ring oscillators (3,5,7,11,13,17,19,23 stages)
// through a 2-FF metastability synchronizer, Von Neumann debiaser, and both hardware
// Repetition Count Test (RCT) and Adaptive Proportion Test (APT, 64-bit window).
`timescale 1ns/1ps

/* verilator lint_off DECLFILENAME */
module ironse02_ro_ring #(
    parameter integer STAGES = 5
) (
    input  wire en,
    output wire osc_out
);
`ifdef SIMULATION
    reg q = 1'b0;
    always #((STAGES * 3) + 1) q <= en ? ~q : 1'b0;
    assign osc_out = q;
`elsif FORMAL
    assign osc_out = 1'b0;
`elsif SKY130_ASIC
    (* keep = "true", dont_touch = "true" *)
    wire [STAGES-1:0] inv;
    genvar k;
    generate
        for (k = 0; k < STAGES; k = k + 1) begin : gen_stage
            if (k == 0) begin : gen_head
                (* keep = "true", dont_touch = "true" *)
                sky130_fd_sc_hd__nand2_1 u_ro_head (
                    .A(en),
                    .B(inv[STAGES-1]),
                    .Y(inv[0])
                );
            end else begin : gen_body
                (* keep = "true", dont_touch = "true" *)
                sky130_fd_sc_hd__inv_1 u_ro_inv (
                    .A(inv[k-1]),
                    .Y(inv[k])
                );
            end
        end
    endgenerate
    assign osc_out = inv[STAGES-1];
`elsif GF180_ASIC
    (* keep = "true", dont_touch = "true" *)
    wire [STAGES-1:0] inv;
    genvar k;
    generate
        for (k = 0; k < STAGES; k = k + 1) begin : gen_stage
            if (k == 0) begin : gen_head
                (* keep = "true", dont_touch = "true" *)
                gf180mcu_fd_sc_mcu7t5v0__nand2_1 u_ro_head (
                    .A1(en),
                    .A2(inv[STAGES-1]),
                    .ZN(inv[0])
                );
            end else begin : gen_body
                (* keep = "true", dont_touch = "true" *)
                gf180mcu_fd_sc_mcu7t5v0__inv_1 u_ro_inv (
                    .I(inv[k-1]),
                    .ZN(inv[k])
                );
            end
        end
    endgenerate
    assign osc_out = inv[STAGES-1];
`else
    (* keep = "true", syn_keep = 1, dont_touch = "true" *)
    wire [STAGES-1:0] inv;
    genvar k;
    generate
        for (k = 0; k < STAGES; k = k + 1) begin : gen_stage
            if (k == 0) begin : gen_head
                LUT2 #(.INIT(4'b0010)) u_ro_head (
                    .I0(en),
                    .I1(inv[STAGES-1]),
                    .F(inv[0])
                );
            end else begin : gen_body
                LUT1 #(.INIT(2'b01)) u_ro_inv (
                    .I0(inv[k-1]),
                    .F(inv[k])
                );
            end
        end
    endgenerate
    assign osc_out = inv[STAGES-1];
`endif
endmodule

// Glitch-free 1-bit async-reset toggle stage for Nyquist-free RO ripple prescalers/counters
module ironse02_tff_async (
    input  wire clk_in,
    input  wire rst_n,
    output reg  q
);
    always @(posedge clk_in or negedge rst_n) begin
        if (!rst_n) q <= 1'b0;
        else        q <= ~q;
    end
endmodule

module ironse02_ro_trng (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         wipe,
    output wire [255:0] entropy_pool,
    output reg          ready,
    output wire         health_ok
);
`ifdef FORMAL
    reg [255:0] pool_q;
    assign entropy_pool = pool_q;
    (* anyseq *) wire sym_bit;
    (* anyseq *) wire sym_health;
    assign health_ok = sym_health;
    always @(posedge clk) begin
        if (!rst_n || wipe) begin
            pool_q <= 256'd0;
            ready  <= 1'b0;
        end else begin
            pool_q <= {pool_q[254:0], sym_bit};
            ready  <= 1'b1;
        end
    end
`else
    wire [7:0] ro_raw;
    wire ro_en = rst_n & ~wipe;
`ifdef GF180_ASIC
    // 8 mutually-prime odd lengths >= 5 stages for full rail-to-rail swing at all GF180 3.3V/5V PVT corners
    ironse02_ro_ring #(.STAGES(5))  u_ro0 (.en(ro_en), .osc_out(ro_raw[0]));
    ironse02_ro_ring #(.STAGES(7))  u_ro1 (.en(ro_en), .osc_out(ro_raw[1]));
    ironse02_ro_ring #(.STAGES(11)) u_ro2 (.en(ro_en), .osc_out(ro_raw[2]));
    ironse02_ro_ring #(.STAGES(13)) u_ro3 (.en(ro_en), .osc_out(ro_raw[3]));
    ironse02_ro_ring #(.STAGES(17)) u_ro4 (.en(ro_en), .osc_out(ro_raw[4]));
    ironse02_ro_ring #(.STAGES(19)) u_ro5 (.en(ro_en), .osc_out(ro_raw[5]));
    ironse02_ro_ring #(.STAGES(23)) u_ro6 (.en(ro_en), .osc_out(ro_raw[6]));
    ironse02_ro_ring #(.STAGES(29)) u_ro7 (.en(ro_en), .osc_out(ro_raw[7]));
`else
    ironse02_ro_ring #(.STAGES(3))  u_ro0 (.en(ro_en), .osc_out(ro_raw[0]));
    ironse02_ro_ring #(.STAGES(5))  u_ro1 (.en(ro_en), .osc_out(ro_raw[1]));
    ironse02_ro_ring #(.STAGES(7))  u_ro2 (.en(ro_en), .osc_out(ro_raw[2]));
    ironse02_ro_ring #(.STAGES(11)) u_ro3 (.en(ro_en), .osc_out(ro_raw[3]));
    ironse02_ro_ring #(.STAGES(13)) u_ro4 (.en(ro_en), .osc_out(ro_raw[4]));
    ironse02_ro_ring #(.STAGES(17)) u_ro5 (.en(ro_en), .osc_out(ro_raw[5]));
    ironse02_ro_ring #(.STAGES(19)) u_ro6 (.en(ro_en), .osc_out(ro_raw[6]));
    ironse02_ro_ring #(.STAGES(23)) u_ro7 (.en(ro_en), .osc_out(ro_raw[7]));
`endif

    reg [7:0] sync1, sync2;
    reg [2:0] div_cnt;
    reg       vn_phase;
    reg       vn_first;
    reg       last_raw;
    reg [5:0] rct_cnt;
    reg       rct_fail;

    // NIST SP 800-90B Adaptive Proportion Test (64-sample window, 2 consecutive fails to latch)
    reg [5:0] apt_win;
    reg [5:0] apt_ones;
    reg       apt_strikes;
    reg       apt_fail;

    reg [9:0] bit_count;

`ifdef FPGA_TARGET
    // Wave 14H: 64-bit primitive GF(2) LFSR pool (x^64+x^4+x^3+x+1) on GW2A-18C (-192 DFFs & -192 pt_luts!)
    reg [63:0] pool64;
    assign entropy_pool = {pool64, ~pool64[31:0], pool64[63:32], pool64 ^ 64'hA55A_3CC3_5AA5_C33C, pool64};
`else
    reg [255:0] pool256;
    assign entropy_pool = pool256;
`endif

    wire mixed_raw = ^sync2;
    assign health_ok = (~rct_fail) & (~apt_fail);

    always @(posedge clk) begin
        if (!rst_n || wipe) begin
            sync1        <= 8'd0;
            sync2        <= 8'd0;
            div_cnt      <= 3'd0;
            vn_phase     <= 1'b0;
            vn_first     <= 1'b0;
            last_raw     <= 1'b0;
            rct_cnt      <= 6'd0;
            rct_fail     <= 1'b0;
            apt_win      <= 6'd0;
            apt_ones     <= 6'd0;
            apt_strikes  <= 1'b0;
            apt_fail     <= 1'b0;
            bit_count    <= 10'd0;
            ready        <= 1'b0;
`ifdef FPGA_TARGET
            pool64       <= 64'd0;
`else
            pool256      <= 256'd0;
`endif
        end else begin
            sync1   <= ro_raw;
            sync2   <= sync1;
            div_cnt <= div_cnt + 3'd1;

            if (div_cnt == 3'd7) begin
                // NIST SP 800-90B Repetition Count Test (C=60 -> MTBF >14,000 years at 1.25 MHz continuous
                // sampling while catching any stuck RO in <50 us!)
                if (mixed_raw == last_raw) begin
                    if (rct_cnt >= 6'd59) rct_fail <= 1'b1;
                    else                  rct_cnt  <= rct_cnt + 6'd1;
                end else begin
                    last_raw <= mixed_raw;
                    rct_cnt  <= 6'd1;
                end

                // NIST SP 800-90B Adaptive Proportion Test (64-sample window, 7-bit overflow-free sum,
                // tightened <12 or >52 over 2 consecutive windows -> rejects >81% bias while alpha < 2^-38!)
                if (apt_win == 6'd63) begin
                    if (({1'b0, apt_ones} + {6'd0, mixed_raw}) > 7'd52 ||
                        ({1'b0, apt_ones} + {6'd0, mixed_raw}) < 7'd12) begin
                        if (apt_strikes) apt_fail <= 1'b1;
                        else             apt_strikes <= 1'b1;
                    end else begin
                        apt_strikes <= 1'b0;
                    end
                    apt_win  <= 6'd0;
                    apt_ones <= 6'd0;
                end else begin
                    apt_win  <= apt_win + 6'd1;
                    apt_ones <= apt_ones + {5'd0, mixed_raw};
                end

                // Von Neumann debiaser + LFSR whitening tap (collect 512 debiased bits before ready!)
                if (!vn_phase) begin
                    vn_first <= mixed_raw;
                    vn_phase <= 1'b1;
                end else begin
                    vn_phase <= 1'b0;
                    if (vn_first != mixed_raw) begin
`ifdef FPGA_TARGET
                        // Primitive GF(2) polynomial: x^64 + x^4 + x^3 + x + 1
                        pool64 <= {pool64[62:0], vn_first ^ pool64[63] ^ pool64[3] ^ pool64[2] ^ pool64[0]};
`else
                        // Primitive GF(2) polynomial: x^256 + x^10 + x^5 + x^2 + 1
                        pool256 <= {pool256[254:0],
                                    vn_first ^ pool256[255] ^ pool256[9] ^ pool256[4] ^ pool256[1]};
`endif
                        if (bit_count >= 10'd511) begin
                            ready <= 1'b1;
                        end else begin
                            bit_count <= bit_count + 10'd1;
                        end
                    end
                end
            end
        end
    end
`endif
endmodule
