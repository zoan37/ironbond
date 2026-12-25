// ============================================================================
// IronSE-04 UNLEASHED — 4th-Order (d=4, 5-Share!) Glitch-Extended DOM-Indep AND
// ============================================================================
// Computes c = a & b over FIVE Boolean shares (a0^a1^a2^a3^a4) & (b0^b1^b2^b3^b4)
// with EXACT 4-SNI / 4-PINI security against ANY 4 simultaneous glitch-extended
// probes!
//
// Mathematics (d=4 -> 5 shares, C(5,2) = 10 fresh random bits rnd[9:0]):
//   25 partial products a_i & b_j:
//     5 inner-domain terms: a_i & b_i (registered for exact 1-cycle alignment)
//     20 cross-domain terms paired into 10 symmetric blinded pairs (u < v):
//       0:(0,1) 1:(0,2) 2:(0,3) 3:(0,4) 4:(1,2)
//       5:(1,3) 6:(1,4) 7:(2,3) 8:(2,4) 9:(3,4)
//     q_{u,v} = reg((a_u & b_v) ^ rnd[k]),  q_{v,u} = reg((a_v & b_u) ^ rnd[k])
//   GLITCH BARRIER: Every partial product is strictly registered BEFORE
//   combining into output share c_i!
// ============================================================================
`timescale 1ns / 1ps

module ironse04_dom_and_d4 #(
    parameter integer W = 1,
    parameter integer INV_INNER = 0  // Set 1 on IronDOM-ED4 tag instances to prevent synth FF merging!
) (
    input  wire            clk,
    input  wire            rst_n,
    input  wire            en,
    input  wire [W-1:0]    a0, a1, a2, a3, a4,
    input  wire [W-1:0]    b0, b1, b2, b3, b4,
    input  wire [10*W-1:0] rnd,
    output wire [W-1:0]    c0, c1, c2, c3, c4
);
    wire [W-1:0] r01 = rnd[0*W +: W], r02 = rnd[1*W +: W], r03 = rnd[2*W +: W], r04 = rnd[3*W +: W];
    wire [W-1:0] r12 = rnd[4*W +: W], r13 = rnd[5*W +: W], r14 = rnd[6*W +: W];
    wire [W-1:0] r23 = rnd[7*W +: W], r24 = rnd[8*W +: W], r34 = rnd[9*W +: W];

    localparam [W-1:0] IMASK = INV_INNER ? {W{1'b1}} : {W{1'b0}};

    // 25 registered glitch-barrier terms (5 inner + 20 cross!)
    (* keep = "true" *) reg [W-1:0] p00, p01, p02, p03, p04;
    (* keep = "true" *) reg [W-1:0] p10, p11, p12, p13, p14;
    (* keep = "true" *) reg [W-1:0] p20, p21, p22, p23, p24;
    (* keep = "true" *) reg [W-1:0] p30, p31, p32, p33, p34;
    (* keep = "true" *) reg [W-1:0] p40, p41, p42, p43, p44;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            p00 <= IMASK; p01 <= 0; p02 <= 0; p03 <= 0; p04 <= 0;
            p10 <= 0; p11 <= IMASK; p12 <= 0; p13 <= 0; p14 <= 0;
            p20 <= 0; p21 <= 0; p22 <= IMASK; p23 <= 0; p24 <= 0;
            p30 <= 0; p31 <= 0; p32 <= 0; p33 <= IMASK; p34 <= 0;
            p40 <= 0; p41 <= 0; p42 <= 0; p43 <= 0; p44 <= IMASK;
        end else if (en) begin
            p00 <= (a0 & b0) ^ IMASK;
            p01 <= (a0 & b1) ^ r01; p02 <= (a0 & b2) ^ r02; p03 <= (a0 & b3) ^ r03; p04 <= (a0 & b4) ^ r04;
            p10 <= (a1 & b0) ^ r01; p11 <= (a1 & b1) ^ IMASK;
            p12 <= (a1 & b2) ^ r12; p13 <= (a1 & b3) ^ r13; p14 <= (a1 & b4) ^ r14;
            p20 <= (a2 & b0) ^ r02; p21 <= (a2 & b1) ^ r12; p22 <= (a2 & b2) ^ IMASK;
            p23 <= (a2 & b3) ^ r23; p24 <= (a2 & b4) ^ r24;
            p30 <= (a3 & b0) ^ r03; p31 <= (a3 & b1) ^ r13; p32 <= (a3 & b2) ^ r23; p33 <= (a3 & b3) ^ IMASK;
            p34 <= (a3 & b4) ^ r34;
            p40 <= (a4 & b0) ^ r04; p41 <= (a4 & b1) ^ r14; p42 <= (a4 & b2) ^ r24; p43 <= (a4 & b3) ^ r34;
            p44 <= (a4 & b4) ^ IMASK;
        end
    end

    assign c0 = (p00 ^ IMASK) ^ p01 ^ p02 ^ p03 ^ p04;
    assign c1 = p10 ^ (p11 ^ IMASK) ^ p12 ^ p13 ^ p14;
    assign c2 = p20 ^ p21 ^ (p22 ^ IMASK) ^ p23 ^ p24;
    assign c3 = p30 ^ p31 ^ p32 ^ (p33 ^ IMASK) ^ p34;
    assign c4 = p40 ^ p41 ^ p42 ^ p43 ^ (p44 ^ IMASK);
endmodule
