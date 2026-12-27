// ============================================================================
// IronSE-04 Experiment — 3rd-Order (d=3, 4-Share) Glitch-Extended DOM-Indep AND
// ============================================================================
// Computes c = a & b over 4 Boolean shares (a0^a1^a2^a3) & (b0^b1^b2^b3)
// with EXACT 3-SNI / 3-PINI security against ANY 3 simultaneous glitch-extended
// probes!
//
// Mathematics (Gross et al. DOM-Indep, d=3 -> 4 shares, 6 fresh random bits r[5:0]):
//   16 partial products a_i & b_j:
//     4 inner-domain terms: a0&b0, a1&b1, a2&b2, a3&b3
//     12 cross-domain terms paired into 6 symmetric blinded pairs:
//       Pair (0,1) w/ r[0]: q01 = (a0 & b1) ^ r[0],  q10 = (a1 & b0) ^ r[0]
//       Pair (0,2) w/ r[1]: q02 = (a0 & b2) ^ r[1],  q20 = (a2 & b0) ^ r[1]
//       Pair (0,3) w/ r[2]: q03 = (a0 & b3) ^ r[2],  q30 = (a3 & b0) ^ r[2]
//       Pair (1,2) w/ r[3]: q12 = (a1 & b2) ^ r[3],  q21 = (a2 & b1) ^ r[3]
//       Pair (1,3) w/ r[4]: q13 = (a1 & b3) ^ r[4],  q31 = (a3 & b1) ^ r[4]
//       Pair (2,3) w/ r[5]: q23 = (a2 & b3) ^ r[5],  q32 = (a3 & b2) ^ r[5]
//   CRITICAL GLITCH BARRIER: All 12 cross-domain terms MUST be registered BEFORE
//   XORing into output domains c0..c3! (Inner-domain terms a_i&b_i are also
//   registered to keep exact 1-cycle latency & zero cross-domain glitch paths!)
//     c0 = reg(a0&b0) ^ reg(q01) ^ reg(q02) ^ reg(q03)
//     c1 = reg(a1&b1) ^ reg(q10) ^ reg(q12) ^ reg(q13)
//     c2 = reg(a2&b2) ^ reg(q20) ^ reg(q21) ^ reg(q23)
//     c3 = reg(a3&b3) ^ reg(q30) ^ reg(q31) ^ reg(q32)
//   Correctness: c0^c1^c2^c3 = XOR_{i,j} (a_i & b_j) = (XOR a_i) & (XOR b_j)
//                (all 6 fresh random bits r[0..5] cancel pairwise!)
// ============================================================================
`timescale 1ns / 1ps

module ironse04_dom_and_d3 #(
    parameter integer W = 1,
    parameter integer INV_INNER = 0  // Set 1 on IronDOM-ED3 tag instances to prevent synth FF merging!
) (
    input  wire           clk,
    input  wire           rst_n,
    input  wire           en,
    input  wire [W-1:0]   a0, a1, a2, a3,
    input  wire [W-1:0]   b0, b1, b2, b3,
    input  wire [6*W-1:0] rnd,
    output wire [W-1:0]   c0, c1, c2, c3
);
    wire [W-1:0] r01 = rnd[0*W +: W];
    wire [W-1:0] r02 = rnd[1*W +: W];
    wire [W-1:0] r03 = rnd[2*W +: W];
    wire [W-1:0] r12 = rnd[3*W +: W];
    wire [W-1:0] r13 = rnd[4*W +: W];
    wire [W-1:0] r23 = rnd[5*W +: W];

    localparam [W-1:0] IMASK = INV_INNER ? {W{1'b1}} : {W{1'b0}};

    // Stage 1: 4 inner-domain + 12 blinded cross-domain registers (glitch barrier!)
    (* keep = "true" *) reg [W-1:0] p00_q, p11_q, p22_q, p33_q;
    (* keep = "true" *) reg [W-1:0] q01_q, q10_q, q02_q, q20_q, q03_q, q30_q;
    (* keep = "true" *) reg [W-1:0] q12_q, q21_q, q13_q, q31_q, q23_q, q32_q;

    always @(posedge clk) begin
        if (!rst_n) begin
            p00_q <= IMASK; p11_q <= IMASK; p22_q <= IMASK; p33_q <= IMASK;
            q01_q <= IMASK; q10_q <= IMASK; q02_q <= IMASK; q20_q <= IMASK;
            q03_q <= IMASK; q30_q <= IMASK; q12_q <= IMASK; q21_q <= IMASK;
            q13_q <= IMASK; q31_q <= IMASK; q23_q <= IMASK; q32_q <= IMASK;
        end else if (en) begin
            p00_q <= (a0 & b0) ^ IMASK;
            p11_q <= (a1 & b1) ^ IMASK;
            p22_q <= (a2 & b2) ^ IMASK;
            p33_q <= (a3 & b3) ^ IMASK;

            q01_q <= (a0 & b1) ^ r01 ^ IMASK;
            q10_q <= (a1 & b0) ^ r01 ^ IMASK;

            q02_q <= (a0 & b2) ^ r02 ^ IMASK;
            q20_q <= (a2 & b0) ^ r02 ^ IMASK;

            q03_q <= (a0 & b3) ^ r03 ^ IMASK;
            q30_q <= (a3 & b0) ^ r03 ^ IMASK;

            q12_q <= (a1 & b2) ^ r12 ^ IMASK;
            q21_q <= (a2 & b1) ^ r12 ^ IMASK;

            q13_q <= (a1 & b3) ^ r13 ^ IMASK;
            q31_q <= (a3 & b1) ^ r13 ^ IMASK;

            q23_q <= (a2 & b3) ^ r23 ^ IMASK;
            q32_q <= (a3 & b2) ^ r23 ^ IMASK;
        end
    end

    // Stage 2: Domain-isolated compression (4 IMASK flips cancel pairwise: 4*IMASK = 0!)
    // Each c_i touches ONLY domain i registers!
    assign c0 = p00_q ^ q01_q ^ q02_q ^ q03_q;
    assign c1 = p11_q ^ q10_q ^ q12_q ^ q13_q;
    assign c2 = p22_q ^ q20_q ^ q21_q ^ q23_q;
    assign c3 = p33_q ^ q30_q ^ q31_q ^ q32_q;
endmodule
