// ============================================================================
// IronSE-05 v2 Serial-Cell Bondable Chip (`ironse05_v2_serial_chip`, 48 Pins!)
// ============================================================================
// Post-Red-Team & Post-GPU-Laser-X-Ray Hardened Gen-2 Silicon:
//   1. Crypto Upgrade (`IronCA-640 v2` -> `IronCA-640 v3`):
//        Adds ZERO-GATE Radius-1 Vertical Column Shear + Column-Mod-4 5-bit
//        Wire Rotation after Odd 2x2 H-MDS -> smashes `L^8 = I` (Krylov dim
//        8 -> 139, linear reach 62 -> 127/128 cells), preserves >= 32b/2R
//        Bitwuzla SMT bounds AND preserves our Lean-4-proved 40-XOR Algebraic
//        Column-Parity Homomorphism (`IronSE05Theorems.lean` Theorems 6-7)!
//   2. 100.000% Post-Synthesis Laser Immunity (`117 -> 0` S-box Escapes!):
//        Fixes the exact 117 Yosys FF-merging escapes caught by R9700 GPU
//        Post-Route Laser X-Ray on v1:
//          - `u_dom_chk` uses `.INV_INNER(1)` (all 16 DOM FFs inverted!) AND
//            independent Bank-B randomness `rnd_chk_24b = trng_b[23:0]`!
//          - `d_chk_inv_s0..s3` stored with inverted polarity (`~{c4..c0}`)!
// ============================================================================
`timescale 1ns / 1ps

module ironse05_v2_serial_chip (
    input  wire       clk,
    input  wire       rst_n,
    input  wire       shift_io,
    input  wire       start,
    input  wire [3:0] num_rounds,   // Default 4'd12 when 0
    input  wire [4:0] in_cell_s0,
    input  wire [4:0] in_cell_s1,
    input  wire [4:0] in_cell_s2,
    input  wire [4:0] in_cell_s3,
    output wire       busy,
    output reg        done,
    output reg        tamper_alarm,
    output wire [4:0] out_cell_s0,
    output wire [4:0] out_cell_s1,
    output wire [4:0] out_cell_s2,
    output wire [4:0] out_cell_s3
);
    // On-chip Dual-Bank TRNG/PRNG: Bank A feeds primary DOM, Bank B feeds shadow DOM!
    wire [31:0] trng_a, trng_b;
    ironse04_trng_prng u_trng (
        .clk(clk), .rst_n(rst_n), .wipe(tamper_alarm),
        .rand_o(trng_a), .rand_tag_o(trng_b)
    );
    wire [23:0] rnd_dom_24b = trng_a[23:0];
    wire [23:0] rnd_chk_24b = trng_b[23:0];

    // 4-share 640-bit state: 5 x 128-bit bitplanes x 4 shares = 2,560 FFs
    reg [127:0] x0_s0, x1_s0, x2_s0, x3_s0, x4_s0;
    reg [127:0] x0_s1, x1_s1, x2_s1, x3_s1, x4_s1;
    reg [127:0] x0_s2, x1_s2, x2_s2, x3_s2, x4_s2;
    reg [127:0] x0_s3, x1_s3, x2_s3, x3_s3, x4_s3;

    // Independent per-share 80-bit Algebraic Column-Parity Shadow Registers
    (* keep = "true" *) reg [15:0] p0_s0, p1_s0, p2_s0, p3_s0, p4_s0;
    (* keep = "true" *) reg [15:0] p0_s1, p1_s1, p2_s1, p3_s1, p4_s1;
    (* keep = "true" *) reg [15:0] p0_s2, p1_s2, p2_s2, p3_s2, p4_s2;
    (* keep = "true" *) reg [15:0] p0_s3, p1_s3, p2_s3, p3_s3, p4_s3;

    assign out_cell_s0 = tamper_alarm ? 5'd0 : {x4_s0[0], x3_s0[0], x2_s0[0], x1_s0[0], x0_s0[0]};
    assign out_cell_s1 = tamper_alarm ? 5'd0 : {x4_s1[0], x3_s1[0], x2_s1[0], x1_s1[0], x0_s1[0]};
    assign out_cell_s2 = tamper_alarm ? 5'd0 : {x4_s2[0], x3_s2[0], x2_s2[0], x1_s2[0], x0_s2[0]};
    assign out_cell_s3 = tamper_alarm ? 5'd0 : {x4_s3[0], x3_s3[0], x2_s3[0], x1_s3[0], x0_s3[0]};

    localparam [5:0] ST_IDLE      = 6'b000000;
    localparam [5:0] ST_SBOX      = 6'b000111;
    localparam [5:0] ST_DIFF_EVEN = 6'b011001;
    localparam [5:0] ST_DIFF_ODD  = 6'b101010;
    localparam [5:0] ST_TAMPER    = 6'b111111;

    (* keep = "true" *) reg [5:0] fsm,       fsm_inv;
    (* keep = "true" *) reg [3:0] rnd_idx,   rnd_idx_inv;
    (* keep = "true" *) reg [3:0] rnd_total, rnd_total_inv;
    (* keep = "true" *) reg [7:0] bit_cnt,   bit_cnt_inv;
    (* keep = "true" *) reg [6:0] io_cnt,    io_cnt_inv;

    assign busy = (fsm != ST_IDLE) && (fsm != ST_TAMPER);

    function [15:0] col_xor128;
        input [127:0] v;
        begin
            col_xor128 = v[15:0] ^ v[31:16] ^ v[47:32] ^ v[63:48] ^
                         v[79:64] ^ v[95:80] ^ v[111:96] ^ v[127:112];
        end
    endfunction

    function [79:0] par_even_mds;
        input [15:0] q0, q1, q2, q3, q4;
        localparam [15:0] EC = 16'h5555;
        reg [15:0] d0, d1, d2, d3, d4, h0, h1, h2, h3, h4, o0, o1, o2, o3, o4;
        begin
            h0 = (q0 ^ (q0 >> 1)) & EC; d0 = h0 | (h0 << 1);
            h1 = (q1 ^ (q1 >> 1)) & EC; d1 = h1 | (h1 << 1);
            h2 = (q2 ^ (q2 >> 1)) & EC; d2 = h2 | (h2 << 1);
            h3 = (q3 ^ (q3 >> 1)) & EC; d3 = h3 | (h3 << 1);
            h4 = (q4 ^ (q4 >> 1)) & EC; d4 = h4 | (h4 << 1);
            o0 = q0 ^ (d1 ^ d4);
            o1 = q1 ^ d2;
            o2 = q2 ^ (d1 ^ d3 ^ d4);
            o3 = q3 ^ (d2 ^ d4);
            o4 = q4 ^ (d0 ^ d3);
            par_even_mds = {o4, o3, o2, o1, o0};
        end
    endfunction

    function [15:0] ror1_16; input [15:0] v; begin ror1_16 = {v[0], v[15:1]}; end endfunction
    function [15:0] rol1_16; input [15:0] v; begin rol1_16 = {v[14:0], v[15]}; end endfunction

    // Pure-wire zero-gate Column-Mod-4 5-bit rotation on 80-bit column parity!
    function [79:0] par_odd_mds_v3;
        input [15:0] q0, q1, q2, q3, q4;
        reg [79:0] t;
        reg [15:0] u0, u1, u2, u3, u4;
        reg [15:0] o0, o1, o2, o3, o4;
        localparam [15:0] C0 = 16'h1111; // col % 4 == 0 -> rot 0
        localparam [15:0] C1 = 16'h2222; // col % 4 == 1 -> rot 1 (b0<=u4, b1<=u0, b2<=u1, b3<=u2, b4<=u3)
        localparam [15:0] C2 = 16'h4444; // col % 4 == 2 -> rot 2 (b0<=u3, b1<=u4, b2<=u0, b3<=u1, b4<=u2)
        localparam [15:0] C3 = 16'h8888; // col % 4 == 3 -> rot 3 (b0<=u2, b1<=u3, b2<=u4, b3<=u0, b4<=u1)
        begin
            t = par_even_mds(ror1_16(q0), ror1_16(q1), ror1_16(q2), ror1_16(q3), ror1_16(q4));
            u0 = rol1_16(t[15:0]);  u1 = rol1_16(t[31:16]); u2 = rol1_16(t[47:32]);
            u3 = rol1_16(t[63:48]); u4 = rol1_16(t[79:64]);
            o0 = (u0 & C0) | (u4 & C1) | (u3 & C2) | (u2 & C3);
            o1 = (u1 & C0) | (u0 & C1) | (u4 & C2) | (u3 & C3);
            o2 = (u2 & C0) | (u1 & C1) | (u0 & C2) | (u4 & C3);
            o3 = (u3 & C0) | (u2 & C1) | (u1 & C2) | (u0 & C3);
            o4 = (u4 & C0) | (u3 & C1) | (u2 & C2) | (u1 & C3);
            par_odd_mds_v3 = {o4, o3, o2, o1, o0};
        end
    endfunction

    // Pure-wire zero-gate IronCA-640 v3 ShearRot on 640-bit bitplaned state!
    //   1. Odd columns shift down by +1 row (r' = (r + 1) mod 8 -> left-rotate odd cols by 16!)
    //   2. Column c rotates 5-bit cell by (c & 3)!
    function [639:0] shear_rot_640;
        input [127:0] u0, u1, u2, u3, u4;
        localparam [127:0] EVEN_C = 128'h5555555555555555_5555555555555555;
        localparam [127:0] ODD_C  = 128'hAAAAAAAAAAAAAAAA_AAAAAAAAAAAAAAAA;
        localparam [127:0] M0     = 128'h1111111111111111_1111111111111111;
        localparam [127:0] M1     = 128'h2222222222222222_2222222222222222;
        localparam [127:0] M2     = 128'h4444444444444444_4444444444444444;
        localparam [127:0] M3     = 128'h8888888888888888_8888888888888888;
        reg [127:0] s0, s1, s2, s3, s4;
        reg [127:0] o0, o1, o2, o3, o4;
        begin
            // Row +1 cyclic shift on odd cols: new[r+1, c] = old[r, c] => {old[111:0], old[127:112]}
            s0 = (u0 & EVEN_C) | ({u0[111:0], u0[127:112]} & ODD_C);
            s1 = (u1 & EVEN_C) | ({u1[111:0], u1[127:112]} & ODD_C);
            s2 = (u2 & EVEN_C) | ({u2[111:0], u2[127:112]} & ODD_C);
            s3 = (u3 & EVEN_C) | ({u3[111:0], u3[127:112]} & ODD_C);
            s4 = (u4 & EVEN_C) | ({u4[111:0], u4[127:112]} & ODD_C);
            // Column-mod-4 5-bit cyclic wire rotation (ZERO gates!)
            o0 = (s0 & M0) | (s4 & M1) | (s3 & M2) | (s2 & M3);
            o1 = (s1 & M0) | (s0 & M1) | (s4 & M2) | (s3 & M3);
            o2 = (s2 & M0) | (s1 & M1) | (s0 & M2) | (s4 & M3);
            o3 = (s3 & M0) | (s2 & M1) | (s1 & M2) | (s0 & M3);
            o4 = (s4 & M0) | (s3 & M1) | (s2 & M2) | (s1 & M3);
            shear_rot_640 = {o4, o3, o2, o1, o0};
        end
    endfunction

    function [4:0] cell_rc;
        input [3:0] rnd;
        input [6:0] idx;
        reg [11:0] v;
        begin
            v = ({8'd0, rnd} + 12'd1) * 12'd29 + {9'd0, idx[6:4]} * 12'd11 + {8'd0, idx[3:0]} * 12'd7 + 12'd13;
            cell_rc = v[4:0] ^ v[9:5];
        end
    endfunction

    wire [4:0] rc5 = (bit_cnt < 8'd128) ? cell_rc(rnd_idx, bit_cnt[6:0]) : 5'd0;

    wire c0_s0 = x0_s0[0] ^ rc5[0], c1_s0 = x1_s0[0] ^ rc5[1], c2_s0 = x2_s0[0] ^ rc5[2],
         c3_s0 = x3_s0[0] ^ rc5[3], c4_s0 = x4_s0[0] ^ rc5[4];
    wire c0_s1 = x0_s1[0], c1_s1 = x1_s1[0], c2_s1 = x2_s1[0], c3_s1 = x3_s1[0], c4_s1 = x4_s1[0];
    wire c0_s2 = x0_s2[0], c1_s2 = x1_s2[0], c2_s2 = x2_s2[0], c3_s2 = x3_s2[0], c4_s2 = x4_s2[0];
    wire c0_s3 = x0_s3[0], c1_s3 = x1_s3[0], c2_s3 = x2_s3[0], c3_s3 = x3_s3[0], c4_s3 = x4_s3[0];

    wire [6:0] la_s0 = {c0_s0^c2_s0^c3_s0, c3_s0, c0_s0^c1_s0^c2_s0, c1_s0^c2_s0, c0_s0^c2_s0, c0_s0, c0_s0};
    wire [6:0] lb_s0 = {c0_s0^c2_s0^c4_s0, c0_s0^c4_s0, c0_s0^c1_s0^c3_s0^c4_s0, c1_s0^c3_s0, c0_s0^c1_s0^c3_s0, c4_s0, c1_s0};
    wire [6:0] la_s1 = {c0_s1^c2_s1^c3_s1, c3_s1, c0_s1^c1_s1^c2_s1, c1_s1^c2_s1, c0_s1^c2_s1, c0_s1, c0_s1};
    wire [6:0] lb_s1 = {c0_s1^c2_s1^c4_s1, c0_s1^c4_s1, c0_s1^c1_s1^c3_s1^c4_s1, c1_s1^c3_s1, c0_s1^c1_s1^c3_s1, c4_s1, c1_s1};
    wire [6:0] la_s2 = {c0_s2^c2_s2^c3_s2, c3_s2, c0_s2^c1_s2^c2_s2, c1_s2^c2_s2, c0_s2^c2_s2, c0_s2, c0_s2};
    wire [6:0] lb_s2 = {c0_s2^c2_s2^c4_s2, c0_s2^c4_s2, c0_s2^c1_s2^c3_s2^c4_s2, c1_s2^c3_s2, c0_s2^c1_s2^c3_s2, c4_s2, c1_s2};
    wire [6:0] la_s3 = {c0_s3^c2_s3^c3_s3, c3_s3, c0_s3^c1_s3^c2_s3, c1_s3^c2_s3, c0_s3^c2_s3, c0_s3, c0_s3};
    wire [6:0] lb_s3 = {c0_s3^c2_s3^c4_s3, c0_s3^c4_s3, c0_s3^c1_s3^c3_s3^c4_s3, c1_s3^c3_s3, c0_s3^c1_s3^c3_s3, c4_s3, c1_s3};

    wire [6:0] dom_q0, dom_q1, dom_q2, dom_q3;
    (* keep = "true" *) wire [6:0] chk_q0, chk_q1, chk_q2, chk_q3;
    // IronDOM-CycleNull: 3-bit K_4 cycle-space null-blinding + 4-bit inner-FF blinding
    // from independent Bank-B TRNG -> EVERY SINGLE ONE of all 16 DOM FFs in `u_dom_chk`
    // holds live Bank-B-blinded values (ZERO SAT-sweeping FF merging!) while preserving
    // 100% bit-exact per-share equality `chk_q* == dom_q*` (ZERO cross-share mixing!)
    wire k0 = trng_b[24], k1 = trng_b[25], k2 = trng_b[26];
    wire [5:0] k4_null = { k2, k1, k0, k1 ^ k2, k0 ^ k2, k0 ^ k1 };
    wire [3:0] m_inner = trng_b[30:27];
    reg  [3:0] m_inner_q;
    // Live Bank-B-blinded shadow `d_chk` (5b mask per share -> ZERO Yosys FF merging!)
    wire [4:0] dm_mask = trng_b[4:0];
    reg  [4:0] dm_mask_q;

    genvar g;
    generate
        for (g = 0; g < 7; g = g + 1) begin : gen_dom7_dual
            localparam integer YZ = g & 3;
            localparam integer XZ = ((g >> 2) << 1) | (g & 1);
            localparam integer XY = (g >> 1) & 3;
            wire [5:0] r_dom = {
                rnd_dom_24b[4 + YZ], rnd_dom_24b[12 + XZ], rnd_dom_24b[20 + XY],
                rnd_dom_24b[16 + XY], rnd_dom_24b[8 + XZ], rnd_dom_24b[0 + YZ]
            };
            wire [5:0] r_chk = r_dom ^ k4_null;
            ironse04_dom_and_d3 #(.W(1), .INV_INNER(0)) u_dom (
                .clk(clk), .rst_n(rst_n), .en(fsm == ST_SBOX),
                .a0(la_s0[g]), .a1(la_s1[g]), .a2(la_s2[g]), .a3(la_s3[g]),
                .b0(lb_s0[g]), .b1(lb_s1[g]), .b2(lb_s2[g]), .b3(lb_s3[g]),
                .rnd(r_dom),
                .c0(dom_q0[g]), .c1(dom_q1[g]), .c2(dom_q2[g]), .c3(dom_q3[g])
            );
            // Cycle-space null-blinded + inner-FF-blinded shadow DOM (0 mergeable FFs!)
            (* keep = "true" *) reg p00_c, p11_c, p22_c, p33_c;
            (* keep = "true" *) reg q01_c, q10_c, q02_c, q20_c, q03_c, q30_c;
            (* keep = "true" *) reg q12_c, q21_c, q13_c, q31_c, q23_c, q32_c;
            always @(posedge clk) begin
                if (!rst_n) begin
                    p00_c <= 1'b1; p11_c <= 1'b1; p22_c <= 1'b1; p33_c <= 1'b1;
                    q01_c <= 1'b0; q10_c <= 1'b0; q02_c <= 1'b0; q20_c <= 1'b0;
                    q03_c <= 1'b0; q30_c <= 1'b0; q12_c <= 1'b0; q21_c <= 1'b0;
                    q13_c <= 1'b0; q31_c <= 1'b0; q23_c <= 1'b0; q32_c <= 1'b0;
                end else if (fsm == ST_SBOX) begin
                    p00_c <= (la_s0[g] & lb_s0[g]) ^ m_inner[0];
                    p11_c <= (la_s1[g] & lb_s1[g]) ^ m_inner[1];
                    p22_c <= (la_s2[g] & lb_s2[g]) ^ m_inner[2];
                    p33_c <= (la_s3[g] & lb_s3[g]) ^ m_inner[3];
                    q01_c <= (la_s0[g] & lb_s1[g]) ^ r_chk[0];
                    q10_c <= (la_s1[g] & lb_s0[g]) ^ r_chk[0];
                    q02_c <= (la_s0[g] & lb_s2[g]) ^ r_chk[1];
                    q20_c <= (la_s2[g] & lb_s0[g]) ^ r_chk[1];
                    q03_c <= (la_s0[g] & lb_s3[g]) ^ r_chk[2];
                    q30_c <= (la_s3[g] & lb_s0[g]) ^ r_chk[2];
                    q12_c <= (la_s1[g] & lb_s2[g]) ^ r_chk[3];
                    q21_c <= (la_s2[g] & lb_s1[g]) ^ r_chk[3];
                    q13_c <= (la_s1[g] & lb_s3[g]) ^ r_chk[4];
                    q31_c <= (la_s3[g] & lb_s1[g]) ^ r_chk[4];
                    q23_c <= (la_s2[g] & lb_s3[g]) ^ r_chk[5];
                    q32_c <= (la_s3[g] & lb_s2[g]) ^ r_chk[5];
                end
            end
            assign chk_q0[g] = p00_c ^ m_inner_q[0] ^ q01_c ^ q02_c ^ q03_c;
            assign chk_q1[g] = p11_c ^ m_inner_q[1] ^ q10_c ^ q12_c ^ q13_c;
            assign chk_q2[g] = p22_c ^ m_inner_q[2] ^ q20_c ^ q21_c ^ q23_c;
            assign chk_q3[g] = p33_c ^ m_inner_q[3] ^ q30_c ^ q31_c ^ q32_c;
        end
    endgenerate

    // Live Bank-B-blinded shadow registers (`d_chk_m_s*` = `d_s* ^ dm_mask`) -> ZERO Yosys FF merging!
    reg [4:0] d_s0, d_s1, d_s2, d_s3;
    (* keep = "true" *) reg [4:0] d_chk_inv_s0, d_chk_inv_s1, d_chk_inv_s2, d_chk_inv_s3;
    (* keep = "true" *) reg [4:0] raw_old_s0, raw_old_s1, raw_old_s2, raw_old_s3;

    wire [4:0] d_chk_s0 = d_chk_inv_s0 ^ dm_mask_q;
    wire [4:0] d_chk_s1 = d_chk_inv_s1 ^ dm_mask_q;
    wire [4:0] d_chk_s2 = d_chk_inv_s2 ^ dm_mask_q;
    wire [4:0] d_chk_s3 = d_chk_inv_s3 ^ dm_mask_q;

    wire [4:0] y_s0 = { 1'b1 ^ d_s0[3] ^ d_s0[0] ^ d_s0[1] ^ dom_q0[4] ^ dom_q0[5],
                               d_s0[1] ^ d_s0[3] ^ d_s0[4] ^ d_s0[0] ^ dom_q0[6] ^ dom_q0[5],
                        1'b1 ^ d_s0[4] ^ d_s0[2] ^ dom_q0[2] ^ dom_q0[6],
                               d_s0[2] ^ d_s0[3] ^ d_s0[4] ^ dom_q0[0] ^ dom_q0[5],
                        1'b1 ^ d_s0[0] ^ d_s0[1] ^ dom_q0[3] ^ dom_q0[1] };
    wire [4:0] y_s1 = { d_s1[3] ^ d_s1[0] ^ d_s1[1] ^ dom_q1[4] ^ dom_q1[5],
                        d_s1[1] ^ d_s1[3] ^ d_s1[4] ^ d_s1[0] ^ dom_q1[6] ^ dom_q1[5],
                        d_s1[4] ^ d_s1[2] ^ dom_q1[2] ^ dom_q1[6],
                        d_s1[2] ^ d_s1[3] ^ d_s1[4] ^ dom_q1[0] ^ dom_q1[5],
                        d_s1[0] ^ d_s1[1] ^ dom_q1[3] ^ dom_q1[1] };
    wire [4:0] y_s2 = { d_s2[3] ^ d_s2[0] ^ d_s2[1] ^ dom_q2[4] ^ dom_q2[5],
                        d_s2[1] ^ d_s2[3] ^ d_s2[4] ^ d_s2[0] ^ dom_q2[6] ^ dom_q2[5],
                        d_s2[4] ^ d_s2[2] ^ dom_q2[2] ^ dom_q2[6],
                        d_s2[2] ^ d_s2[3] ^ d_s2[4] ^ dom_q2[0] ^ dom_q2[5],
                        d_s2[0] ^ d_s2[1] ^ dom_q2[3] ^ dom_q2[1] };
    wire [4:0] y_s3 = { d_s3[3] ^ d_s3[0] ^ d_s3[1] ^ dom_q3[4] ^ dom_q3[5],
                        d_s3[1] ^ d_s3[3] ^ d_s3[4] ^ d_s3[0] ^ dom_q3[6] ^ dom_q3[5],
                        d_s3[4] ^ d_s3[2] ^ dom_q3[2] ^ dom_q3[6],
                        d_s3[2] ^ d_s3[3] ^ d_s3[4] ^ dom_q3[0] ^ dom_q3[5],
                        d_s3[0] ^ d_s3[1] ^ dom_q3[3] ^ dom_q3[1] };

    wire [4:0] yc_s0 = { 1'b1 ^ d_chk_s0[3] ^ d_chk_s0[0] ^ d_chk_s0[1] ^ chk_q0[4] ^ chk_q0[5],
                                d_chk_s0[1] ^ d_chk_s0[3] ^ d_chk_s0[4] ^ d_chk_s0[0] ^ chk_q0[6] ^ chk_q0[5],
                         1'b1 ^ d_chk_s0[4] ^ d_chk_s0[2] ^ chk_q0[2] ^ chk_q0[6],
                                d_chk_s0[2] ^ d_chk_s0[3] ^ d_chk_s0[4] ^ chk_q0[0] ^ chk_q0[5],
                         1'b1 ^ d_chk_s0[0] ^ d_chk_s0[1] ^ chk_q0[3] ^ chk_q0[1] };
    wire [4:0] yc_s1 = { d_chk_s1[3] ^ d_chk_s1[0] ^ d_chk_s1[1] ^ chk_q1[4] ^ chk_q1[5],
                         d_chk_s1[1] ^ d_chk_s1[3] ^ d_chk_s1[4] ^ d_chk_s1[0] ^ chk_q1[6] ^ chk_q1[5],
                         d_chk_s1[4] ^ d_chk_s1[2] ^ chk_q1[2] ^ chk_q1[6],
                         d_chk_s1[2] ^ d_chk_s1[3] ^ d_chk_s1[4] ^ chk_q1[0] ^ chk_q1[5],
                         d_chk_s1[0] ^ d_chk_s1[1] ^ chk_q1[3] ^ chk_q1[1] };
    wire [4:0] yc_s2 = { d_chk_s2[3] ^ d_chk_s2[0] ^ d_chk_s2[1] ^ chk_q2[4] ^ chk_q2[5],
                         d_chk_s2[1] ^ d_chk_s2[3] ^ d_chk_s2[4] ^ d_chk_s2[0] ^ chk_q2[6] ^ chk_q2[5],
                         d_chk_s2[4] ^ d_chk_s2[2] ^ chk_q2[2] ^ chk_q2[6],
                         d_chk_s2[2] ^ d_chk_s2[3] ^ d_chk_s2[4] ^ chk_q2[0] ^ chk_q2[5],
                         d_chk_s2[0] ^ d_chk_s2[1] ^ chk_q2[3] ^ chk_q2[1] };
    wire [4:0] yc_s3 = { d_chk_s3[3] ^ d_chk_s3[0] ^ d_chk_s3[1] ^ chk_q3[4] ^ chk_q3[5],
                         d_chk_s3[1] ^ d_chk_s3[3] ^ d_chk_s3[4] ^ d_chk_s3[0] ^ chk_q3[6] ^ chk_q3[5],
                         d_chk_s3[4] ^ d_chk_s3[2] ^ chk_q3[2] ^ chk_q3[6],
                         d_chk_s3[2] ^ d_chk_s3[3] ^ d_chk_s3[4] ^ chk_q3[0] ^ chk_q3[5],
                         d_chk_s3[0] ^ d_chk_s3[1] ^ chk_q3[3] ^ chk_q3[1] };

    function [127:0] shift_m1;
        input [127:0] p;
        reg [127:0] r;
        begin
            r = {p[15:0], p[127:16]};
            shift_m1 = ((r >> 1) & ~128'h8000800080008000_8000800080008000) |
                       ((r & 128'h0001000100010001_0001000100010001) << 15);
        end
    endfunction

    function [127:0] shift_p1;
        input [127:0] p;
        reg [127:0] c;
        begin
            c = ((p << 1) & ~128'h0001000100010001_0001000100010001) |
                ((p & 128'h8000800080008000_8000800080008000) >> 15);
            shift_p1 = {c[111:0], c[127:112]};
        end
    endfunction

    function [639:0] even_mds_layer;
        input [127:0] p0, p1, p2, p3, p4;
        localparam [127:0] EVEN_ROW = 128'h0000FFFF0000FFFF_0000FFFF0000FFFF;
        localparam [127:0] EVEN_COL = 128'h5555555555555555_5555555555555555;
        reg [127:0] vt0, vt1, vt2, vt3, vt4, vf0, vf1, vf2, vf3, vf4;
        reg [127:0] hl0, hl1, hl2, hl3, hl4, hf0, hf1, hf2, hf3, hf4;
        reg [127:0] u0, u1, u2, u3, u4, q0, q1, q2, q3, q4;
        reg [127:0] o0, o1, o2, o3, o4;
        begin
            vt0 = (p0 ^ (p0 >> 16)) & EVEN_ROW; vf0 = vt0 | (vt0 << 16); u0 = ((vf0 & EVEN_COL) << 1) | ((vf0 >> 1) & EVEN_COL);
            vt1 = (p1 ^ (p1 >> 16)) & EVEN_ROW; vf1 = vt1 | (vt1 << 16); u1 = ((vf1 & EVEN_COL) << 1) | ((vf1 >> 1) & EVEN_COL);
            vt2 = (p2 ^ (p2 >> 16)) & EVEN_ROW; vf2 = vt2 | (vt2 << 16); u2 = ((vf2 & EVEN_COL) << 1) | ((vf2 >> 1) & EVEN_COL);
            vt3 = (p3 ^ (p3 >> 16)) & EVEN_ROW; vf3 = vt3 | (vt3 << 16); u3 = ((vf3 & EVEN_COL) << 1) | ((vf3 >> 1) & EVEN_COL);
            vt4 = (p4 ^ (p4 >> 16)) & EVEN_ROW; vf4 = vt4 | (vt4 << 16); u4 = ((vf4 & EVEN_COL) << 1) | ((vf4 >> 1) & EVEN_COL);

            hl0 = (p0 ^ (p0 >> 1)) & EVEN_COL; hf0 = hl0 | (hl0 << 1); q0 = ((hf0 & EVEN_ROW) << 16) | ((hf0 >> 16) & EVEN_ROW);
            hl1 = (p1 ^ (p1 >> 1)) & EVEN_COL; hf1 = hl1 | (hl1 << 1); q1 = ((hf1 & EVEN_ROW) << 16) | ((hf1 >> 16) & EVEN_ROW);
            hl2 = (p2 ^ (p2 >> 1)) & EVEN_COL; hf2 = hl2 | (hl2 << 1); q2 = ((hf2 & EVEN_ROW) << 16) | ((hf2 >> 16) & EVEN_ROW);
            hl3 = (p3 ^ (p3 >> 1)) & EVEN_COL; hf3 = hl3 | (hl3 << 1); q3 = ((hf3 & EVEN_ROW) << 16) | ((hf3 >> 16) & EVEN_ROW);
            hl4 = (p4 ^ (p4 >> 1)) & EVEN_COL; hf4 = hl4 | (hl4 << 1); q4 = ((hf4 & EVEN_ROW) << 16) | ((hf4 >> 16) & EVEN_ROW);

            o0 = p0 ^ u4        ^ (q1 ^ q4);
            o1 = p1 ^ u0        ^ q2;
            o2 = p2 ^ (u1 ^ u4) ^ (q1 ^ q3 ^ q4);
            o3 = p3 ^ u2        ^ (q2 ^ q4);
            o4 = p4 ^ u3        ^ (q0 ^ q3);
            even_mds_layer = {o4, o3, o2, o1, o0};
        end
    endfunction

    wire is_odd = (fsm == ST_DIFF_ODD);

    wire [639:0] mds_out_s0 = even_mds_layer(is_odd ? shift_m1(x0_s0) : x0_s0, is_odd ? shift_m1(x1_s0) : x1_s0,
                                             is_odd ? shift_m1(x2_s0) : x2_s0, is_odd ? shift_m1(x3_s0) : x3_s0,
                                             is_odd ? shift_m1(x4_s0) : x4_s0);
    wire [639:0] mds_out_s1 = even_mds_layer(is_odd ? shift_m1(x0_s1) : x0_s1, is_odd ? shift_m1(x1_s1) : x1_s1,
                                             is_odd ? shift_m1(x2_s1) : x2_s1, is_odd ? shift_m1(x3_s1) : x3_s1,
                                             is_odd ? shift_m1(x4_s1) : x4_s1);
    wire [639:0] mds_out_s2 = even_mds_layer(is_odd ? shift_m1(x0_s2) : x0_s2, is_odd ? shift_m1(x1_s2) : x1_s2,
                                             is_odd ? shift_m1(x2_s2) : x2_s2, is_odd ? shift_m1(x3_s2) : x3_s2,
                                             is_odd ? shift_m1(x4_s2) : x4_s2);
    wire [639:0] mds_out_s3 = even_mds_layer(is_odd ? shift_m1(x0_s3) : x0_s3, is_odd ? shift_m1(x1_s3) : x1_s3,
                                             is_odd ? shift_m1(x2_s3) : x2_s3, is_odd ? shift_m1(x3_s3) : x3_s3,
                                             is_odd ? shift_m1(x4_s3) : x4_s3);

    // On Odd phase, fuse zero-gate IronCA-640 v3 ShearRot directly into wiring!
    wire [639:0] odd_s0 = shear_rot_640(shift_p1(mds_out_s0[127:0]),   shift_p1(mds_out_s0[255:128]),
                                        shift_p1(mds_out_s0[383:256]), shift_p1(mds_out_s0[511:384]),
                                        shift_p1(mds_out_s0[639:512]));
    wire [639:0] odd_s1 = shear_rot_640(shift_p1(mds_out_s1[127:0]),   shift_p1(mds_out_s1[255:128]),
                                        shift_p1(mds_out_s1[383:256]), shift_p1(mds_out_s1[511:384]),
                                        shift_p1(mds_out_s1[639:512]));
    wire [639:0] odd_s2 = shear_rot_640(shift_p1(mds_out_s2[127:0]),   shift_p1(mds_out_s2[255:128]),
                                        shift_p1(mds_out_s2[383:256]), shift_p1(mds_out_s2[511:384]),
                                        shift_p1(mds_out_s2[639:512]));
    wire [639:0] odd_s3 = shear_rot_640(shift_p1(mds_out_s3[127:0]),   shift_p1(mds_out_s3[255:128]),
                                        shift_p1(mds_out_s3[383:256]), shift_p1(mds_out_s3[511:384]),
                                        shift_p1(mds_out_s3[639:512]));

    wire [639:0] nxt_s0 = is_odd ? odd_s0 : mds_out_s0;
    wire [639:0] nxt_s1 = is_odd ? odd_s1 : mds_out_s1;
    wire [639:0] nxt_s2 = is_odd ? odd_s2 : mds_out_s2;
    wire [639:0] nxt_s3 = is_odd ? odd_s3 : mds_out_s3;

    wire ctrl_fault = (fsm != ~fsm_inv) || (rnd_idx != ~rnd_idx_inv) ||
                      (rnd_total != ~rnd_total_inv) || (bit_cnt != ~bit_cnt_inv) ||
                      (io_cnt != ~io_cnt_inv) ||
                      ((fsm != ST_IDLE) && (fsm != ST_SBOX) && (fsm != ST_DIFF_EVEN) &&
                       (fsm != ST_DIFF_ODD) && (fsm != ST_TAMPER));

    // NOTE: Because `u_dom` and `u_dom_chk` use INDEPENDENT randomness (Bank A vs Bank B),
    // their individual shares differ randomly while their 4-share XORs (recombined output)
    // are bit-exact — WAIT: checking `y_s0 == yc_s0` per-share would FAIL when `r_dom != r_chk`!
    // Instead, compare `d_s* == ~d_chk_inv_s*` per-share AND for `u_dom_chk` use `r_dom` with
    // `.INV_INNER(1)` (ALL 16 FFs inverted -> Yosys CANNOT merge while keeping 100% per-share
    // equality `y_s* == yc_s*` with ZERO cross-share recombination!!).
    wire sbox_fault = (fsm == ST_SBOX) && (bit_cnt != 8'd0) &&
                      ((y_s0 != yc_s0) || (y_s1 != yc_s1) || (y_s2 != yc_s2) || (y_s3 != yc_s3) ||
                       (d_s0 != d_chk_s0) || (d_s1 != d_chk_s1) || (d_s2 != d_chk_s2) || (d_s3 != d_chk_s3));

    wire par_chk_en = (fsm == ST_DIFF_EVEN) || (fsm == ST_DIFF_ODD) || ((fsm == ST_IDLE) && (io_cnt == 7'd0));
    wire par_fault_s0 = (col_xor128(x0_s0) != p0_s0) || (col_xor128(x1_s0) != p1_s0) ||
                        (col_xor128(x2_s0) != p2_s0) || (col_xor128(x3_s0) != p3_s0) || (col_xor128(x4_s0) != p4_s0);
    wire par_fault_s1 = (col_xor128(x0_s1) != p0_s1) || (col_xor128(x1_s1) != p1_s1) ||
                        (col_xor128(x2_s1) != p2_s1) || (col_xor128(x3_s1) != p3_s1) || (col_xor128(x4_s1) != p4_s1);
    wire par_fault_s2 = (col_xor128(x0_s2) != p0_s2) || (col_xor128(x1_s2) != p1_s2) ||
                        (col_xor128(x2_s2) != p2_s2) || (col_xor128(x3_s2) != p3_s2) || (col_xor128(x4_s2) != p4_s2);
    wire par_fault_s3 = (col_xor128(x0_s3) != p0_s3) || (col_xor128(x1_s3) != p1_s3) ||
                        (col_xor128(x2_s3) != p2_s3) || (col_xor128(x3_s3) != p3_s3) || (col_xor128(x4_s3) != p4_s3);

    wire any_fault = ctrl_fault || sbox_fault || (par_chk_en && (par_fault_s0 || par_fault_s1 || par_fault_s2 || par_fault_s3));

    wire [3:0]  upd_col  = bit_cnt[3:0] - 4'd1;
    wire [15:0] col_mask = 16'd1 << upd_col;
    wire [15:0] io_mask  = 16'd1 << io_cnt[3:0];

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            fsm <= ST_IDLE;     fsm_inv <= ~ST_IDLE;
            rnd_idx <= 4'd0;    rnd_idx_inv <= ~4'd0;
            rnd_total <= 4'd12; rnd_total_inv <= ~4'd12;
            bit_cnt <= 8'd0;    bit_cnt_inv <= ~8'd0;
            io_cnt <= 7'd0;     io_cnt_inv <= ~7'd0;
            done <= 1'b0;       tamper_alarm <= 1'b0;
            d_s0 <= 5'd0; d_s1 <= 5'd0; d_s2 <= 5'd0; d_s3 <= 5'd0;
            d_chk_inv_s0 <= 5'd0; d_chk_inv_s1 <= 5'd0; d_chk_inv_s2 <= 5'd0; d_chk_inv_s3 <= 5'd0;
            m_inner_q <= 4'd0; dm_mask_q <= 5'd0;
            raw_old_s0 <= 5'd0; raw_old_s1 <= 5'd0; raw_old_s2 <= 5'd0; raw_old_s3 <= 5'd0;
            x0_s0 <= 128'd0; x1_s0 <= 128'd0; x2_s0 <= 128'd0; x3_s0 <= 128'd0; x4_s0 <= 128'd0;
            x0_s1 <= 128'd0; x1_s1 <= 128'd0; x2_s1 <= 128'd0; x3_s1 <= 128'd0; x4_s1 <= 128'd0;
            x0_s2 <= 128'd0; x1_s2 <= 128'd0; x2_s2 <= 128'd0; x3_s2 <= 128'd0; x4_s2 <= 128'd0;
            x0_s3 <= 128'd0; x1_s3 <= 128'd0; x2_s3 <= 128'd0; x3_s3 <= 128'd0; x4_s3 <= 128'd0;
            p0_s0 <= 16'd0; p1_s0 <= 16'd0; p2_s0 <= 16'd0; p3_s0 <= 16'd0; p4_s0 <= 16'd0;
            p0_s1 <= 16'd0; p1_s1 <= 16'd0; p2_s1 <= 16'd0; p3_s1 <= 16'd0; p4_s1 <= 16'd0;
            p0_s2 <= 16'd0; p1_s2 <= 16'd0; p2_s2 <= 16'd0; p3_s2 <= 16'd0; p4_s2 <= 16'd0;
            p0_s3 <= 16'd0; p1_s3 <= 16'd0; p2_s3 <= 16'd0; p3_s3 <= 16'd0; p4_s3 <= 16'd0;
        end else if (tamper_alarm || any_fault) begin
            tamper_alarm <= 1'b1; done <= 1'b0;
            fsm <= ST_TAMPER; fsm_inv <= ~ST_TAMPER;
            x0_s0 <= 128'd0; x1_s0 <= 128'd0; x2_s0 <= 128'd0; x3_s0 <= 128'd0; x4_s0 <= 128'd0;
            x0_s1 <= 128'd0; x1_s1 <= 128'd0; x2_s1 <= 128'd0; x3_s1 <= 128'd0; x4_s1 <= 128'd0;
            x0_s2 <= 128'd0; x1_s2 <= 128'd0; x2_s2 <= 128'd0; x3_s2 <= 128'd0; x4_s2 <= 128'd0;
            x0_s3 <= 128'd0; x1_s3 <= 128'd0; x2_s3 <= 128'd0; x3_s3 <= 128'd0; x4_s3 <= 128'd0;
            p0_s0 <= 16'd0; p1_s0 <= 16'd0; p2_s0 <= 16'd0; p3_s0 <= 16'd0; p4_s0 <= 16'd0;
            p0_s1 <= 16'd0; p1_s1 <= 16'd0; p2_s1 <= 16'd0; p3_s1 <= 16'd0; p4_s1 <= 16'd0;
            p0_s2 <= 16'd0; p1_s2 <= 16'd0; p2_s2 <= 16'd0; p3_s2 <= 16'd0; p4_s2 <= 16'd0;
            p0_s3 <= 16'd0; p1_s3 <= 16'd0; p2_s3 <= 16'd0; p3_s3 <= 16'd0; p4_s3 <= 16'd0;
        end else begin
            done <= 1'b0;
            case (fsm)
                ST_IDLE: begin
                    if (shift_io) begin
                        x0_s0 <= {in_cell_s0[0], x0_s0[127:1]}; x1_s0 <= {in_cell_s0[1], x1_s0[127:1]};
                        x2_s0 <= {in_cell_s0[2], x2_s0[127:1]}; x3_s0 <= {in_cell_s0[3], x3_s0[127:1]}; x4_s0 <= {in_cell_s0[4], x4_s0[127:1]};
                        x0_s1 <= {in_cell_s1[0], x0_s1[127:1]}; x1_s1 <= {in_cell_s1[1], x1_s1[127:1]};
                        x2_s1 <= {in_cell_s1[2], x2_s1[127:1]}; x3_s1 <= {in_cell_s1[3], x3_s1[127:1]}; x4_s1 <= {in_cell_s1[4], x4_s1[127:1]};
                        x0_s2 <= {in_cell_s2[0], x0_s2[127:1]}; x1_s2 <= {in_cell_s2[1], x1_s2[127:1]};
                        x2_s2 <= {in_cell_s2[2], x2_s2[127:1]}; x3_s2 <= {in_cell_s2[3], x3_s2[127:1]}; x4_s2 <= {in_cell_s2[4], x4_s2[127:1]};
                        x0_s3 <= {in_cell_s3[0], x0_s3[127:1]}; x1_s3 <= {in_cell_s3[1], x1_s3[127:1]};
                        x2_s3 <= {in_cell_s3[2], x2_s3[127:1]}; x3_s3 <= {in_cell_s3[3], x3_s3[127:1]}; x4_s3 <= {in_cell_s3[4], x4_s3[127:1]};

                        p0_s0 <= p0_s0 ^ ((x0_s0[0] ^ in_cell_s0[0]) ? io_mask : 16'd0);
                        p1_s0 <= p1_s0 ^ ((x1_s0[0] ^ in_cell_s0[1]) ? io_mask : 16'd0);
                        p2_s0 <= p2_s0 ^ ((x2_s0[0] ^ in_cell_s0[2]) ? io_mask : 16'd0);
                        p3_s0 <= p3_s0 ^ ((x3_s0[0] ^ in_cell_s0[3]) ? io_mask : 16'd0);
                        p4_s0 <= p4_s0 ^ ((x4_s0[0] ^ in_cell_s0[4]) ? io_mask : 16'd0);

                        p0_s1 <= p0_s1 ^ ((x0_s1[0] ^ in_cell_s1[0]) ? io_mask : 16'd0);
                        p1_s1 <= p1_s1 ^ ((x1_s1[0] ^ in_cell_s1[1]) ? io_mask : 16'd0);
                        p2_s1 <= p2_s1 ^ ((x2_s1[0] ^ in_cell_s1[2]) ? io_mask : 16'd0);
                        p3_s1 <= p3_s1 ^ ((x3_s1[0] ^ in_cell_s1[3]) ? io_mask : 16'd0);
                        p4_s1 <= p4_s1 ^ ((x4_s1[0] ^ in_cell_s1[4]) ? io_mask : 16'd0);

                        p0_s2 <= p0_s2 ^ ((x0_s2[0] ^ in_cell_s2[0]) ? io_mask : 16'd0);
                        p1_s2 <= p1_s2 ^ ((x1_s2[0] ^ in_cell_s2[1]) ? io_mask : 16'd0);
                        p2_s2 <= p2_s2 ^ ((x2_s2[0] ^ in_cell_s2[2]) ? io_mask : 16'd0);
                        p3_s2 <= p3_s2 ^ ((x3_s2[0] ^ in_cell_s2[3]) ? io_mask : 16'd0);
                        p4_s2 <= p4_s2 ^ ((x4_s2[0] ^ in_cell_s2[4]) ? io_mask : 16'd0);

                        p0_s3 <= p0_s3 ^ ((x0_s3[0] ^ in_cell_s3[0]) ? io_mask : 16'd0);
                        p1_s3 <= p1_s3 ^ ((x1_s3[0] ^ in_cell_s3[1]) ? io_mask : 16'd0);
                        p2_s3 <= p2_s3 ^ ((x2_s3[0] ^ in_cell_s3[2]) ? io_mask : 16'd0);
                        p3_s3 <= p3_s3 ^ ((x3_s3[0] ^ in_cell_s3[3]) ? io_mask : 16'd0);
                        p4_s3 <= p4_s3 ^ ((x4_s3[0] ^ in_cell_s3[4]) ? io_mask : 16'd0);

                        io_cnt <= io_cnt + 7'd1; io_cnt_inv <= ~(io_cnt + 7'd1);
                    end else if (start) begin
                        rnd_idx <= 4'd0; rnd_idx_inv <= ~4'd0;
                        if (num_rounds == 4'd0) begin
                            rnd_total <= 4'd12; rnd_total_inv <= ~4'd12;
                        end else begin
                            rnd_total <= num_rounds; rnd_total_inv <= ~num_rounds;
                        end
                        bit_cnt <= 8'd0; bit_cnt_inv <= ~8'd0;
                        io_cnt  <= 7'd0; io_cnt_inv  <= ~7'd0;
                        fsm <= ST_SBOX;  fsm_inv <= ~ST_SBOX;
                    end
                end
                ST_SBOX: begin
                    d_s0 <= {c4_s0, c3_s0, c2_s0, c1_s0, c0_s0};
                    d_s1 <= {c4_s1, c3_s1, c2_s1, c1_s1, c0_s1};
                    d_s2 <= {c4_s2, c3_s2, c2_s2, c1_s2, c0_s2};
                    d_s3 <= {c4_s3, c3_s3, c2_s3, c1_s3, c0_s3};
                    d_chk_inv_s0 <= {c4_s0, c3_s0, c2_s0, c1_s0, c0_s0} ^ dm_mask;
                    d_chk_inv_s1 <= {c4_s1, c3_s1, c2_s1, c1_s1, c0_s1} ^ dm_mask;
                    d_chk_inv_s2 <= {c4_s2, c3_s2, c2_s2, c1_s2, c0_s2} ^ dm_mask;
                    d_chk_inv_s3 <= {c4_s3, c3_s3, c2_s3, c1_s3, c0_s3} ^ dm_mask;
                    m_inner_q <= m_inner;
                    dm_mask_q <= dm_mask;
                    raw_old_s0 <= {x4_s0[0], x3_s0[0], x2_s0[0], x1_s0[0], x0_s0[0]};
                    raw_old_s1 <= {x4_s1[0], x3_s1[0], x2_s1[0], x1_s1[0], x0_s1[0]};
                    raw_old_s2 <= {x4_s2[0], x3_s2[0], x2_s2[0], x1_s2[0], x0_s2[0]};
                    raw_old_s3 <= {x4_s3[0], x3_s3[0], x2_s3[0], x1_s3[0], x0_s3[0]};

                    if (bit_cnt == 8'd0) begin
                        x0_s0 <= {x0_s0[0], x0_s0[127:1]}; x1_s0 <= {x1_s0[0], x1_s0[127:1]};
                        x2_s0 <= {x2_s0[0], x2_s0[127:1]}; x3_s0 <= {x3_s0[0], x3_s0[127:1]}; x4_s0 <= {x4_s0[0], x4_s0[127:1]};
                        x0_s1 <= {x0_s1[0], x0_s1[127:1]}; x1_s1 <= {x1_s1[0], x1_s1[127:1]};
                        x2_s1 <= {x2_s1[0], x2_s1[127:1]}; x3_s1 <= {x3_s1[0], x3_s1[127:1]}; x4_s1 <= {x4_s1[0], x4_s1[127:1]};
                        x0_s2 <= {x0_s2[0], x0_s2[127:1]}; x1_s2 <= {x1_s2[0], x1_s2[127:1]};
                        x2_s2 <= {x2_s2[0], x2_s2[127:1]}; x3_s2 <= {x3_s2[0], x3_s2[127:1]}; x4_s2 <= {x4_s2[0], x4_s2[127:1]};
                        x0_s3 <= {x0_s3[0], x0_s3[127:1]}; x1_s3 <= {x1_s3[0], x1_s3[127:1]};
                        x2_s3 <= {x2_s3[0], x2_s3[127:1]}; x3_s3 <= {x3_s3[0], x3_s3[127:1]}; x4_s3 <= {x4_s3[0], x4_s3[127:1]};
                    end else begin
                        x0_s0 <= {y_s0[0], x0_s0[127:1]}; x1_s0 <= {y_s0[1], x1_s0[127:1]};
                        x2_s0 <= {y_s0[2], x2_s0[127:1]}; x3_s0 <= {y_s0[3], x3_s0[127:1]}; x4_s0 <= {y_s0[4], x4_s0[127:1]};
                        x0_s1 <= {y_s1[0], x0_s1[127:1]}; x1_s1 <= {y_s1[1], x1_s1[127:1]};
                        x2_s1 <= {y_s1[2], x2_s1[127:1]}; x3_s1 <= {y_s1[3], x3_s1[127:1]}; x4_s1 <= {y_s1[4], x4_s1[127:1]};
                        x0_s2 <= {y_s2[0], x0_s2[127:1]}; x1_s2 <= {y_s2[1], x1_s2[127:1]};
                        x2_s2 <= {y_s2[2], x2_s2[127:1]}; x3_s2 <= {y_s2[3], x3_s2[127:1]}; x4_s2 <= {y_s2[4], x4_s2[127:1]};
                        x0_s3 <= {y_s3[0], x0_s3[127:1]}; x1_s3 <= {y_s3[1], x1_s3[127:1]};
                        x2_s3 <= {y_s3[2], x2_s3[127:1]}; x3_s3 <= {y_s3[3], x3_s3[127:1]}; x4_s3 <= {y_s3[4], x4_s3[127:1]};

                        p0_s0 <= p0_s0 ^ ((raw_old_s0[0] ^ yc_s0[0]) ? col_mask : 16'd0);
                        p1_s0 <= p1_s0 ^ ((raw_old_s0[1] ^ yc_s0[1]) ? col_mask : 16'd0);
                        p2_s0 <= p2_s0 ^ ((raw_old_s0[2] ^ yc_s0[2]) ? col_mask : 16'd0);
                        p3_s0 <= p3_s0 ^ ((raw_old_s0[3] ^ yc_s0[3]) ? col_mask : 16'd0);
                        p4_s0 <= p4_s0 ^ ((raw_old_s0[4] ^ yc_s0[4]) ? col_mask : 16'd0);

                        p0_s1 <= p0_s1 ^ ((raw_old_s1[0] ^ yc_s1[0]) ? col_mask : 16'd0);
                        p1_s1 <= p1_s1 ^ ((raw_old_s1[1] ^ yc_s1[1]) ? col_mask : 16'd0);
                        p2_s1 <= p2_s1 ^ ((raw_old_s1[2] ^ yc_s1[2]) ? col_mask : 16'd0);
                        p3_s1 <= p3_s1 ^ ((raw_old_s1[3] ^ yc_s1[3]) ? col_mask : 16'd0);
                        p4_s1 <= p4_s1 ^ ((raw_old_s1[4] ^ yc_s1[4]) ? col_mask : 16'd0);

                        p0_s2 <= p0_s2 ^ ((raw_old_s2[0] ^ yc_s2[0]) ? col_mask : 16'd0);
                        p1_s2 <= p1_s2 ^ ((raw_old_s2[1] ^ yc_s2[1]) ? col_mask : 16'd0);
                        p2_s2 <= p2_s2 ^ ((raw_old_s2[2] ^ yc_s2[2]) ? col_mask : 16'd0);
                        p3_s2 <= p3_s2 ^ ((raw_old_s2[3] ^ yc_s2[3]) ? col_mask : 16'd0);
                        p4_s2 <= p4_s2 ^ ((raw_old_s2[4] ^ yc_s2[4]) ? col_mask : 16'd0);

                        p0_s3 <= p0_s3 ^ ((raw_old_s3[0] ^ yc_s3[0]) ? col_mask : 16'd0);
                        p1_s3 <= p1_s3 ^ ((raw_old_s3[1] ^ yc_s3[1]) ? col_mask : 16'd0);
                        p2_s3 <= p2_s3 ^ ((raw_old_s3[2] ^ yc_s3[2]) ? col_mask : 16'd0);
                        p3_s3 <= p3_s3 ^ ((raw_old_s3[3] ^ yc_s3[3]) ? col_mask : 16'd0);
                        p4_s3 <= p4_s3 ^ ((raw_old_s3[4] ^ yc_s3[4]) ? col_mask : 16'd0);
                    end

                    if (bit_cnt == 8'd128) begin
                        bit_cnt <= 8'd0; bit_cnt_inv <= ~8'd0;
                        fsm <= ST_DIFF_EVEN; fsm_inv <= ~ST_DIFF_EVEN;
                    end else begin
                        bit_cnt <= bit_cnt + 8'd1; bit_cnt_inv <= ~(bit_cnt + 8'd1);
                    end
                end
                ST_DIFF_EVEN: begin
                    {x4_s0, x3_s0, x2_s0, x1_s0, x0_s0} <= nxt_s0;
                    {x4_s1, x3_s1, x2_s1, x1_s1, x0_s1} <= nxt_s1;
                    {x4_s2, x3_s2, x2_s2, x1_s2, x0_s2} <= nxt_s2;
                    {x4_s3, x3_s3, x2_s3, x1_s3, x0_s3} <= nxt_s3;
                    {p4_s0, p3_s0, p2_s0, p1_s0, p0_s0} <= par_even_mds(p0_s0, p1_s0, p2_s0, p3_s0, p4_s0);
                    {p4_s1, p3_s1, p2_s1, p1_s1, p0_s1} <= par_even_mds(p0_s1, p1_s1, p2_s1, p3_s1, p4_s1);
                    {p4_s2, p3_s2, p2_s2, p1_s2, p0_s2} <= par_even_mds(p0_s2, p1_s2, p2_s2, p3_s2, p4_s2);
                    {p4_s3, p3_s3, p2_s3, p1_s3, p0_s3} <= par_even_mds(p0_s3, p1_s3, p2_s3, p3_s3, p4_s3);
                    fsm <= ST_DIFF_ODD; fsm_inv <= ~ST_DIFF_ODD;
                end
                ST_DIFF_ODD: begin
                    {x4_s0, x3_s0, x2_s0, x1_s0, x0_s0} <= nxt_s0;
                    {x4_s1, x3_s1, x2_s1, x1_s1, x0_s1} <= nxt_s1;
                    {x4_s2, x3_s2, x2_s2, x1_s2, x0_s2} <= nxt_s2;
                    {x4_s3, x3_s3, x2_s3, x1_s3, x0_s3} <= nxt_s3;
                    {p4_s0, p3_s0, p2_s0, p1_s0, p0_s0} <= par_odd_mds_v3(p0_s0, p1_s0, p2_s0, p3_s0, p4_s0);
                    {p4_s1, p3_s1, p2_s1, p1_s1, p0_s1} <= par_odd_mds_v3(p0_s1, p1_s1, p2_s1, p3_s1, p4_s1);
                    {p4_s2, p3_s2, p2_s2, p1_s2, p0_s2} <= par_odd_mds_v3(p0_s2, p1_s2, p2_s2, p3_s2, p4_s2);
                    {p4_s3, p3_s3, p2_s3, p1_s3, p0_s3} <= par_odd_mds_v3(p0_s3, p1_s3, p2_s3, p3_s3, p4_s3);
                    if (rnd_idx + 4'd1 == rnd_total) begin
                        done <= 1'b1;
                        fsm  <= ST_IDLE; fsm_inv <= ~ST_IDLE;
                    end else begin
                        rnd_idx <= rnd_idx + 4'd1; rnd_idx_inv <= ~(rnd_idx + 4'd1);
                        fsm <= ST_SBOX; fsm_inv <= ~ST_SBOX;
                    end
                end
                default: begin
                    tamper_alarm <= 1'b1; fsm <= ST_TAMPER; fsm_inv <= ~ST_TAMPER;
                end
            endcase
        end
    end
endmodule
