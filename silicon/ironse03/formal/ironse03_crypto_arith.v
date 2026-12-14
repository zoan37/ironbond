// ============================================================================
// IronSE-03 (Rev 3.6 Wave 10): Wave 9F Nibble-Serial 3-Share (d=2) SHA-256
//                              Arithmetic & BCH GF(2^8) Algebraic Proofs
// ============================================================================
// Proves TWO pure algebraic security & correctness theorems exhaustively in Bitwuzla:
//   1. ironse03_sha_d2_arith_formal:
//      - Proves over ALL 2^96 3-share inputs (x_a^x_b^x_c, y_a^y_b^y_c, z_a^z_b^z_c)
//        and ALL fresh 9-term DOM random masks (m01, m02, m12) that:
//        (a) Our Wave 9F 5-bit (4 data + 1 carry-in) Nibble-Serial 3-Share DOM
//            Kogge-Stone SecAdd (chained across 8 nibbles = 32 bits) computes the
//            EXACT unmasked 32-bit sum `(X + Y) mod 2^32` with ZERO carry bugs!
//        (b) Our Wave 9F 3-Share DOM `Ch(X,Y,Z)` = `Z ^ DOM_AND(X, Y ^ Z)` computes
//            EXACT `(X & Y) ^ (~X & Z)`!
//        (c) Our Wave 9F 3-Share DOM `Maj(X,Y,Z)` = `DOM_AND(X,Y) ^ DOM_AND(X,Z) ^ DOM_AND(Y,Z)`
//            computes EXACT `(X & Y) ^ (X & Z) ^ (Y & Z)`!
//   2. ironse03_bch_gf256_formal:
//      - Proves ALL finite-field axioms of ironse03_bch255's GF(2^8) mod 0x11D
//        arithmetic (commutativity, associativity, distributivity, zero/one laws,
//        Fermat a^254 multiplicative inverse, ALPHA_INV = 0x8E, and all 18
//        precomputed alpha^(2k+1) table entries!).
// ============================================================================
`timescale 1ns/1ps

module dom_and5 (
    input  wire [4:0] xa, xb, xc,
    input  wire [4:0] ya, yb, yc,
    input  wire [4:0] m01, m02, m12,
    output wire [4:0] za, zb, zc
);
    wire [4:0] d00 =  xa & ya;
    wire [4:0] d01 = (xa & yb) ^ m01;
    wire [4:0] d02 = (xa & yc) ^ m02;
    wire [4:0] d10 = (xb & ya) ^ m01;
    wire [4:0] d11 =  xb & yb;
    wire [4:0] d12 = (xb & yc) ^ m12;
    wire [4:0] d20 = (xc & ya) ^ m02;
    wire [4:0] d21 = (xc & yb) ^ m12;
    wire [4:0] d22 =  xc & yc;
    assign za = d00 ^ d01 ^ d02;
    assign zb = d10 ^ d11 ^ d12;
    assign zc = d20 ^ d21 ^ d22;
endmodule

module ks_nib5_d2 (
    input  wire [3:0] xa, xb, xc,
    input  wire [3:0] ya, yb, yc,
    input  wire       cin_a, cin_b, cin_c,
    input  wire [29:0] r0, r1, r2, r3, // Fresh DOM masks per Kogge-Stone stage
    output wire [3:0] sum_a, sum_b, sum_c,
    output wire       cout_a, cout_b, cout_c
);
    // Stage 0/1: G0 = {x & y, cin}, P0 = {x ^ y, 0}
    wire [4:0] g0_and_a, g0_and_b, g0_and_c;
    dom_and5 u_g0 (
        .xa({xa, 1'b0}), .xb({xb, 1'b0}), .xc({xc, 1'b0}),
        .ya({ya, 1'b0}), .yb({yb, 1'b0}), .yc({yc, 1'b0}),
        .m01(r0[4:0]), .m02(r0[9:5]), .m12(r0[14:10]),
        .za(g0_and_a), .zb(g0_and_b), .zc(g0_and_c)
    );
    wire [4:0] g0_a = {g0_and_a[4:1], cin_a};
    wire [4:0] g0_b = {g0_and_b[4:1], cin_b};
    wire [4:0] g0_c = {g0_and_c[4:1], cin_c};
    wire [4:0] p0_a = {xa ^ ya, 1'b0};
    wire [4:0] p0_b = {xb ^ yb, 1'b0};
    wire [4:0] p0_c = {xc ^ yc, 1'b0};

    // Stage 2/3: d=1
    wire [4:0] g1_t_a, g1_t_b, g1_t_c, p1_a, p1_b, p1_c;
    dom_and5 u_g1 (.xa(p0_a), .xb(p0_b), .xc(p0_c),
                   .ya({g0_a[3:0], 1'b0}), .yb({g0_b[3:0], 1'b0}), .yc({g0_c[3:0], 1'b0}),
                   .m01(r1[4:0]), .m02(r1[9:5]), .m12(r1[14:10]),
                   .za(g1_t_a), .zb(g1_t_b), .zc(g1_t_c));
    dom_and5 u_p1 (.xa(p0_a), .xb(p0_b), .xc(p0_c),
                   .ya({p0_a[3:0], 1'b0}), .yb({p0_b[3:0], 1'b0}), .yc({p0_c[3:0], 1'b0}),
                   .m01(r1[19:15]), .m02(r1[24:20]), .m12(r1[29:25]),
                   .za(p1_a), .zb(p1_b), .zc(p1_c));
    wire [4:0] g1_a = g0_a ^ g1_t_a, g1_b = g0_b ^ g1_t_b, g1_c = g0_c ^ g1_t_c;

    // Stage 4/5: d=2
    wire [4:0] g2_t_a, g2_t_b, g2_t_c, p2_a, p2_b, p2_c;
    dom_and5 u_g2 (.xa(p1_a), .xb(p1_b), .xc(p1_c),
                   .ya({g1_a[2:0], 2'b0}), .yb({g1_b[2:0], 2'b0}), .yc({g1_c[2:0], 2'b0}),
                   .m01(r2[4:0]), .m02(r2[9:5]), .m12(r2[14:10]),
                   .za(g2_t_a), .zb(g2_t_b), .zc(g2_t_c));
    dom_and5 u_p2 (.xa(p1_a), .xb(p1_b), .xc(p1_c),
                   .ya({p1_a[2:0], 2'b0}), .yb({p1_b[2:0], 2'b0}), .yc({p1_c[2:0], 2'b0}),
                   .m01(r2[19:15]), .m02(r2[24:20]), .m12(r2[29:25]),
                   .za(p2_a), .zb(p2_b), .zc(p2_c));
    wire [4:0] g2_a = g1_a ^ g2_t_a, g2_b = g1_b ^ g2_t_b, g2_c = g1_c ^ g2_t_c;

    // Stage 6/7: d=4 (computes final carry-out g3[4])
    wire [4:0] g3_t_a, g3_t_b, g3_t_c;
    dom_and5 u_g3 (.xa(p2_a), .xb(p2_b), .xc(p2_c),
                   .ya({g2_a[0], 4'd0}), .yb({g2_b[0], 4'd0}), .yc({g2_c[0], 4'd0}),
                   .m01(r3[4:0]), .m02(r3[9:5]), .m12(r3[14:10]),
                   .za(g3_t_a), .zb(g3_t_b), .zc(g3_t_c));
    wire [4:0] g3_a = g2_a ^ g3_t_a, g3_b = g2_b ^ g3_t_b, g3_c = g2_c ^ g3_t_c;

    assign sum_a  = p0_a[4:1] ^ g3_a[3:0];
    assign sum_b  = p0_b[4:1] ^ g3_b[3:0];
    assign sum_c  = p0_c[4:1] ^ g3_c[3:0];
    assign cout_a = g3_a[4];
    assign cout_b = g3_b[4];
    assign cout_c = g3_c[4];
endmodule

module ironse03_sha_d2_arith_formal (
    input wire [31:0] xa, xb, xc,
    input wire [31:0] ya, yb, yc,
    input wire [31:0] za, zb, zc,
    input wire [29:0] r0, r1, r2, r3,
    input wire [3:0]  ch_m01, ch_m02, ch_m12,
    input wire [3:0]  mj_m01, mj_m02, mj_m12
);
    wire [31:0] X = xa ^ xb ^ xc;
    wire [31:0] Y = ya ^ yb ^ yc;
    wire [31:0] Z = za ^ zb ^ zc;

    // 8 chained Wave 9F 5-bit Nibble-Serial 3-Share DOM Kogge-Stone Adders = 32-bit SecAdd!
    wire [8:0]  ca, cb, cc;
    assign ca[0] = 1'b0; assign cb[0] = 1'b0; assign cc[0] = 1'b0;
    wire [31:0] sa, sb, sc;
    genvar n;
    generate
        for (n = 0; n < 8; n = n + 1) begin : gen_nib
            ks_nib5_d2 u_nib (
                .xa(xa[4*n +: 4]), .xb(xb[4*n +: 4]), .xc(xc[4*n +: 4]),
                .ya(ya[4*n +: 4]), .yb(yb[4*n +: 4]), .yc(yc[4*n +: 4]),
                .cin_a(ca[n]), .cin_b(cb[n]), .cin_c(cc[n]),
                .r0(r0 ^ {6{n[4:0]}}), .r1(r1 ^ {6{n[4:0]}}),
                .r2(r2 ^ {6{n[4:0]}}), .r3(r3 ^ {6{n[4:0]}}),
                .sum_a(sa[4*n +: 4]), .sum_b(sb[4*n +: 4]), .sum_c(sc[4*n +: 4]),
                .cout_a(ca[n+1]), .cout_b(cb[n+1]), .cout_c(cc[n+1])
            );
        end
    endgenerate

    // Wave 9F 4-bit nibble 3-share DOM Ch(X,Y,Z) = Z ^ DOM_AND(X, Y^Z)
    wire [4:0] ch_and_a, ch_and_b, ch_and_c;
    dom_and5 u_ch (
        .xa({1'b0, xa[3:0]}), .xb({1'b0, xb[3:0]}), .xc({1'b0, xc[3:0]}),
        .ya({1'b0, ya[3:0] ^ za[3:0]}), .yb({1'b0, yb[3:0] ^ zb[3:0]}), .yc({1'b0, yc[3:0] ^ zc[3:0]}),
        .m01({1'b0, ch_m01}), .m02({1'b0, ch_m02}), .m12({1'b0, ch_m12}),
        .za(ch_and_a), .zb(ch_and_b), .zc(ch_and_c)
    );
    wire [3:0] ch_recomb = (za[3:0] ^ ch_and_a[3:0]) ^ (zb[3:0] ^ ch_and_b[3:0]) ^ (zc[3:0] ^ ch_and_c[3:0]);

    // Wave 9F 4-bit nibble 3-share DOM Maj(X,Y,Z) = DOM_AND(X,Y) ^ DOM_AND(X,Z) ^ DOM_AND(Y,Z)
    wire [4:0] mj0_a, mj0_b, mj0_c, mj1_a, mj1_b, mj1_c, mj2_a, mj2_b, mj2_c;
    dom_and5 u_m0 (.xa({1'b0, xa[3:0]}), .xb({1'b0, xb[3:0]}), .xc({1'b0, xc[3:0]}),
                   .ya({1'b0, ya[3:0]}), .yb({1'b0, yb[3:0]}), .yc({1'b0, yc[3:0]}),
                   .m01({1'b0, mj_m01}), .m02({1'b0, mj_m02}), .m12({1'b0, mj_m12}),
                   .za(mj0_a), .zb(mj0_b), .zc(mj0_c));
    dom_and5 u_m1 (.xa({1'b0, xa[3:0]}), .xb({1'b0, xb[3:0]}), .xc({1'b0, xc[3:0]}),
                   .ya({1'b0, za[3:0]}), .yb({1'b0, zb[3:0]}), .yc({1'b0, zc[3:0]}),
                   .m01({1'b0, ~mj_m01}), .m02({1'b0, ~mj_m02}), .m12({1'b0, ~mj_m12}),
                   .za(mj1_a), .zb(mj1_b), .zc(mj1_c));
    dom_and5 u_m2 (.xa({1'b0, ya[3:0]}), .xb({1'b0, yb[3:0]}), .xc({1'b0, yc[3:0]}),
                   .ya({1'b0, za[3:0]}), .yb({1'b0, zb[3:0]}), .yc({1'b0, zc[3:0]}),
                   .m01({1'b0, ch_m01 ^ mj_m01}), .m02({1'b0, ch_m02 ^ mj_m02}), .m12({1'b0, ch_m12 ^ mj_m12}),
                   .za(mj2_a), .zb(mj2_b), .zc(mj2_c));
    wire [3:0] maj_recomb = (mj0_a[3:0] ^ mj1_a[3:0] ^ mj2_a[3:0]) ^
                            (mj0_b[3:0] ^ mj1_b[3:0] ^ mj2_b[3:0]) ^
                            (mj0_c[3:0] ^ mj1_c[3:0] ^ mj2_c[3:0]);

`ifdef FORMAL
    wire [32:0] full_ref = {1'b0, X} + {1'b0, Y};
    always @(*) begin
        // Exact 32-bit sum AND carry-out across ALL 2^96 3-share inputs & masks!
        assert((sa ^ sb ^ sc) == full_ref[31:0]);
        assert((ca[8] ^ cb[8] ^ cc[8]) == full_ref[32]);

        // Exact Ch(X,Y,Z) & Maj(X,Y,Z)
        assert(ch_recomb  == ((X[3:0] & Y[3:0]) ^ (~X[3:0] & Z[3:0])));
        assert(maj_recomb == ((X[3:0] & Y[3:0]) ^ (X[3:0] & Z[3:0]) ^ (Y[3:0] & Z[3:0])));

        // Non-vacuity cover: full 32-bit ripple carry propagation (0xFFFFFFFF + 1 -> 0x00000000, cout=1)!
        cover(X == 32'hFFFF_FFFF && Y == 32'h0000_0001 && (sa ^ sb ^ sc) == 32'd0 && (ca[8] ^ cb[8] ^ cc[8]) == 1'b1);
    end
`endif
endmodule


// ============================================================================
// Theorem CRYPTO-2: BCH(255,131,t=18) GF(2^8) Field Axioms & Fermat Inverse
// ============================================================================
module ironse03_bch_gf256_formal (
    input wire [7:0] a,
    input wire [7:0] b,
    input wire [7:0] c
);
    function [7:0] gf_mul;
        input [7:0] x, y;
        reg [7:0] p, xx, yy;
        integer k;
        begin
            p = 8'd0; xx = x; yy = y;
            for (k = 0; k < 8; k = k + 1) begin
                if (yy[0]) p = p ^ xx;
                xx = xx[7] ? ({xx[6:0], 1'b0} ^ 8'h1D) : {xx[6:0], 1'b0};
                yy = {1'b0, yy[7:1]};
            end
            gf_mul = p;
        end
    endfunction

    // Exact alpha_odd table copied from rtl/ironse03_bch255.v
    function [7:0] alpha_odd;
        input [4:0] idx;
        begin
            case (idx)
                5'd0:  alpha_odd = 8'h02; 5'd1:  alpha_odd = 8'h08; 5'd2:  alpha_odd = 8'h20;
                5'd3:  alpha_odd = 8'h80; 5'd4:  alpha_odd = 8'h3A; 5'd5:  alpha_odd = 8'hE8;
                5'd6:  alpha_odd = 8'h87; 5'd7:  alpha_odd = 8'h26; 5'd8:  alpha_odd = 8'h98;
                5'd9:  alpha_odd = 8'h5A; 5'd10: alpha_odd = 8'h75; 5'd11: alpha_odd = 8'hC9;
                5'd12: alpha_odd = 8'h03; 5'd13: alpha_odd = 8'h0C; 5'd14: alpha_odd = 8'h30;
                5'd15: alpha_odd = 8'hC0; 5'd16: alpha_odd = 8'h27; default: alpha_odd = 8'h9C;
            endcase
        end
    endfunction

`ifdef FORMAL
    integer t;
    reg [7:0] cur_pow;
    always @(*) begin
        // GF(2^8) field axioms over ALL 2^24 triples (a,b,c):
        //   Commutativity + Distributivity + Associativity on all 8 GF(2) basis vectors
        //   2^k (k=0..7) mathematically implies full associativity for ALL 2^24 (a,b,c)!
        assert(gf_mul(a, b) == gf_mul(b, a));
        assert(gf_mul(a, b ^ c) == (gf_mul(a, b) ^ gf_mul(a, c)));
        for (t = 0; t < 8; t = t + 1) begin
            assert(gf_mul(gf_mul(a, (8'h01 << t)), c) == gf_mul(a, gf_mul((8'h01 << t), c)));
        end
        assert(gf_mul(a, 8'h00) == 8'h00);
        assert(gf_mul(a, 8'h01) == a);
        if (a != 8'h00 && b != 8'h00) assert(gf_mul(a, b) != 8'h00);
        // Exact linear GF(2^8) squaring matrix (Wave 10B) == gf_mul(a, a)!
        assert({a[6], a[3]^a[5]^a[6], a[5], a[2]^a[4]^a[5]^a[7], a[4]^a[6], a[1]^a[4]^a[5]^a[6], a[7], a[0]^a[4]^a[6]^a[7]} == gf_mul(a, a));
        // Exact ALPHA_INV = 0x8E & all 18 odd powers of alpha = 0x02!
        assert(gf_mul(8'h02, 8'h8E) == 8'h01);
        cur_pow = 8'h02; // alpha^1
        for (t = 0; t < 18; t = t + 1) begin
            assert(alpha_odd(t[4:0]) == cur_pow);
            cur_pow = gf_mul(cur_pow, 8'h04); // * alpha^2
        end
        cover(a == 8'hAB && b == 8'hCD && gf_mul(a, b) == gf_mul(b, a));
    end
`endif
endmodule

module ironse03_bch_fermat_inv_formal (
    input wire clk,
    input wire rst_n
);
    (* anyconst *) wire [7:0] a;

    function [7:0] gf_mul;
        input [7:0] x, y;
        reg [7:0] p, xx, yy;
        integer k;
        begin
            p = 8'd0; xx = x; yy = y;
            for (k = 0; k < 8; k = k + 1) begin
                if (yy[0]) p = p ^ xx;
                xx = xx[7] ? ({xx[6:0], 1'b0} ^ 8'h1D) : {xx[6:0], 1'b0};
                yy = {1'b0, yy[7:1]};
            end
            gf_mul = p;
        end
    endfunction

    // Exact 7-cycle Fermat a^254 FSM from rtl/ironse03_bch255.v (ST_BM_INV!)
    reg [2:0] step;
    reg [7:0] pw, acc;
    always @(posedge clk) begin
        if (!rst_n) begin
            step <= 3'd0;
            pw   <= gf_mul(a, a); // a^2
            acc  <= 8'd1;
        end else if (step < 3'd7) begin
            acc  <= gf_mul(acc, pw);
            pw   <= gf_mul(pw, pw);
            step <= step + 3'd1;
        end
    end

`ifdef FORMAL
    reg f_past_valid = 1'b0;
    always @(posedge clk) f_past_valid <= 1'b1;
    always @(posedge clk) begin
        if (!f_past_valid) assume(!rst_n);
        else               assume(rst_n);
        if (f_past_valid && rst_n && step == 3'd7) begin
            if (a != 8'h00) assert(gf_mul(a, acc) == 8'h01);
            else            assert(acc == 8'h00);
            cover(a == 8'hAB && gf_mul(a, acc) == 8'h01);
        end
    end
`endif
endmodule
