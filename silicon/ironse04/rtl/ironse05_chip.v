// ============================================================================
// IronSE-05 Bondable Chip Top (`ironse05_chip`, 77 Pins, 32-Bit MMIO + TRNG!)
// ============================================================================
// Wraps our Gen-2 Zero-Global-Wire, 2-Cycle Even/Odd Split, 4-Share (d=3,
// 3-SNI) + Dual-Rail S-Box + Lean-4-Proved Algebraic Column-Parity Homomorphism
// + HD>=3 Shadow FSM `ironse04_ironca640_v2_d3_ed` core together with an
// on-chip `ironse04_trng_prng` (24b/cycle fresh randomness, wiped on tamper!)
// behind a clean 32-bit word-addressed MMIO interface (77 bondable pins!).
//
// Word Address Map (`word_addr[6:0]`, 0..79 = 4 shares x 20 x 32b):
//   0x00..0x13 : Share 0 (640 bits, 20 x 32b)
//   0x14..0x27 : Share 1 (640 bits, 20 x 32b)
//   0x28..0x3B : Share 2 (640 bits, 20 x 32b)
//   0x3C..0x4F : Share 3 (640 bits, 20 x 32b)
// ============================================================================
`timescale 1ns / 1ps

module ironse05_chip (
    input  wire        clk,
    input  wire        rst_n,
    input  wire        wr_en,
    input  wire [6:0]  word_addr,   // 0..79 (4 shares x 20 words)
    input  wire [31:0] wr_data,
    input  wire        load_state,
    input  wire        start,
    output wire        busy,
    output wire        done,
    output wire        tamper_alarm,
    output wire [31:0] rd_data
);
    reg [31:0] s0_w [0:19];
    reg [31:0] s1_w [0:19];
    reg [31:0] s2_w [0:19];
    reg [31:0] s3_w [0:19];

    wire [639:0] in_s0, in_s1, in_s2, in_s3;
    wire [639:0] out_s0, out_s1, out_s2, out_s3;

    genvar gw;
    generate
        for (gw = 0; gw < 20; gw = gw + 1) begin : g_pack
            assign in_s0[gw*32 +: 32] = s0_w[gw];
            assign in_s1[gw*32 +: 32] = s1_w[gw];
            assign in_s2[gw*32 +: 32] = s2_w[gw];
            assign in_s3[gw*32 +: 32] = s3_w[gw];
        end
    endgenerate

    integer iw;
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            for (iw = 0; iw < 20; iw = iw + 1) begin
                s0_w[iw] <= 32'd0; s1_w[iw] <= 32'd0;
                s2_w[iw] <= 32'd0; s3_w[iw] <= 32'd0;
            end
        end else if (tamper_alarm) begin
            // Fail-closed zeroization of all MMIO share buffers on laser tamper!
            for (iw = 0; iw < 20; iw = iw + 1) begin
                s0_w[iw] <= 32'd0; s1_w[iw] <= 32'd0;
                s2_w[iw] <= 32'd0; s3_w[iw] <= 32'd0;
            end
        end else if (wr_en) begin
            if      (word_addr < 7'd20) s0_w[word_addr]         <= wr_data;
            else if (word_addr < 7'd40) s1_w[word_addr - 7'd20] <= wr_data;
            else if (word_addr < 7'd60) s2_w[word_addr - 7'd40] <= wr_data;
            else if (word_addr < 7'd80) s3_w[word_addr - 7'd60] <= wr_data;
        end
    end

    // On-chip TRNG/PRNG supplying 24 fresh random bits/cycle for 3D-Cube d=3 DOM
    wire [31:0] trng_a, trng_b;
    ironse04_trng_prng u_trng (
        .clk        (clk),
        .rst_n      (rst_n),
        .wipe       (tamper_alarm),
        .rand_o     (trng_a),
        .rand_tag_o (trng_b)
    );
    wire [23:0] rnd_24b = trng_a[23:0] ^ trng_b[31:8];

    ironse04_ironca640_v2_d3_ed u_core (
        .clk          (clk),
        .rst_n        (rst_n),
        .start        (start),
        .num_rounds   (4'd12),
        .load_state   (load_state),
        .in_s0        (in_s0),
        .in_s1        (in_s1),
        .in_s2        (in_s2),
        .in_s3        (in_s3),
        .rnd_24b      (rnd_24b),
        .busy         (busy),
        .done         (done),
        .tamper_alarm (tamper_alarm),
        .out_s0       (out_s0),
        .out_s1       (out_s1),
        .out_s2       (out_s2),
        .out_s3       (out_s3)
    );

    reg [31:0] rd_mux;
    always @(*) begin
        if (tamper_alarm)           rd_mux = 32'd0;
        else if (word_addr < 7'd20) rd_mux = out_s0[(word_addr) * 32 +: 32];
        else if (word_addr < 7'd40) rd_mux = out_s1[(word_addr - 7'd20) * 32 +: 32];
        else if (word_addr < 7'd60) rd_mux = out_s2[(word_addr - 7'd40) * 32 +: 32];
        else if (word_addr < 7'd80) rd_mux = out_s3[(word_addr - 7'd60) * 32 +: 32];
        else                        rd_mux = 32'd0;
    end
    assign rd_data = rd_mux;

endmodule
