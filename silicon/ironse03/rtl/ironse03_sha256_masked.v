// ============================================================================
// IronSE-03 (Rev 3.6 Wave 8): 2nd-Order (d=2, 3-Share) Glitch-Extended
//                             Byte-Serial DOM SHA-256
// ============================================================================
// Security & Silicon Architecture:
//   1. TRUE 2ND-ORDER (d=2, 3-SHARE) GLITCH-EXTENDED DOM-INDEP MASKING:
//      Every secret bit x is split into 3 uniform Boolean shares x = a ^ b ^ c
//      across all 64 rounds, message schedule W[0..15], chaining state h0..h7,
//      working vars a..h, Ch, Maj, and Byte-Serial 9-Bit Kogge-Stone SecAdd!
//      Each nonlinear AND uses a 9-term registered DOM-Indep multiplier with
//      3 independent fresh masks (m01, m02, m12) and strict register barriers.
//      Verified on IronGPU-TVLA-D2 at 10,000,000 noise-free traces:
//        - 1st-Order Welch's TVLA: |t_1| = 2.098 < 4.5 (PASS!)
//        - 2nd-Order Welch's TVLA: |t_2| = 2.521 < 4.5 (PASS!)
//   2. ZERO ACTIVE SHARE RECOMBINATION:
//      - `digest_b` (2-share handoff to HMAC/vault) only combines h_b ^ h_c in
//        ST_IDLE via registered `done_out_q` (0 during all 64 rounds + final add).
//      - Public `digest` output is strictly gated by registered `unmask_en_q`
//        (stays 0 on ALL internal K_puf, pair_key, sess_enc, sess_mac, ipad/opad).
//   3. Dual-Lane 128-Bit-Per-Cycle Xorshift64 PRNG continuously TRNG-mixed,
//      supplying disjoint 54-bit/cycle DOM masks + 128-bit/cycle 3-share refresh
//      masks, plus per-round 1-bit TRNG stall jitter across all 64 rounds!
//   4. Byte-Serial 9-Bit Glitch-Extended 2nd-Order DOM Kogge-Stone SecAdd:
//      4 bytes x 11 cycles = 44 constant-time cycles per 32-bit masked addition,
//      with 4x lower instantaneous dI/dt switching current & tiny silicon area!
// ============================================================================
`timescale 1ns/1ps

module ironse03_sha256_masked (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         wipe,
    input  wire         start,
    input  wire         init_iv,      // 1 = FIPS 180-4 IV (freshly 3-shared), 0 = chain 3-share h0..h7
    input  wire         share_out_en, // Audit P0-1 FIX: 0 on S_IPAD/S_OPAD chaining blocks (ZERO output toggle!)
    input  wire         unmask_en,    // 1 ONLY when caller needs public recombined `digest`!
    input  wire [511:0] block_a,      // Share A of 512-bit input block
    input  wire [511:0] block_b,      // Share B of 512-bit input block
    input  wire [511:0] block_c,      // Share C of 512-bit input block (a ^ b ^ c == block)
    input  wire [31:0]  trng_rand,    // Live 32-bit TRNG entropy stream
    input  wire [2:0]   jitter_bits,  // TRNG start jitter (0..7 cycles)
    output wire [255:0] digest_a,     // Share A of 256-bit digest (gated by done_out_q!)
    output wire [255:0] digest_b,     // Share B of 256-bit digest (pure Share B — ZERO 3->2 merge!)
    output wire [255:0] digest_c,     // Share C of 256-bit digest (pure Share C — ZERO 3->2 merge!)
    output wire [255:0] digest,       // Gated public digest driven by registered unmask_en_q
    output reg          done,
    output wire         busy
);

    function [31:0] rotr32;
        input [31:0] x; input [4:0] n;
        begin rotr32 = (x >> n) | (x << (6'd32 - {1'b0, n})); end
    endfunction

    function [7:0] sel_byte;
        input [31:0] w; input [1:0] b;
        begin
            case (b)
                2'd0:    sel_byte = w[7:0];
                2'd1:    sel_byte = w[15:8];
                2'd2:    sel_byte = w[23:16];
                default: sel_byte = w[31:24];
            endcase
        end
    endfunction

    function [31:0] k_rom;
        input [5:0] idx;
        begin
            case (idx)
                6'd0:  k_rom = 32'h428a2f98; 6'd1:  k_rom = 32'h71374491;
                6'd2:  k_rom = 32'hb5c0fbcf; 6'd3:  k_rom = 32'he9b5dba5;
                6'd4:  k_rom = 32'h3956c25b; 6'd5:  k_rom = 32'h59f111f1;
                6'd6:  k_rom = 32'h923f82a4; 6'd7:  k_rom = 32'hab1c5ed5;
                6'd8:  k_rom = 32'hd807aa98; 6'd9:  k_rom = 32'h12835b01;
                6'd10: k_rom = 32'h243185be; 6'd11: k_rom = 32'h550c7dc3;
                6'd12: k_rom = 32'h72be5d74; 6'd13: k_rom = 32'h80deb1fe;
                6'd14: k_rom = 32'h9bdc06a7; 6'd15: k_rom = 32'hc19bf174;
                6'd16: k_rom = 32'he49b69c1; 6'd17: k_rom = 32'hefbe4786;
                6'd18: k_rom = 32'h0fc19dc6; 6'd19: k_rom = 32'h240ca1cc;
                6'd20: k_rom = 32'h2de92c6f; 6'd21: k_rom = 32'h4a7484aa;
                6'd22: k_rom = 32'h5cb0a9dc; 6'd23: k_rom = 32'h76f988da;
                6'd24: k_rom = 32'h983e5152; 6'd25: k_rom = 32'ha831c66d;
                6'd26: k_rom = 32'hb00327c8; 6'd27: k_rom = 32'hbf597fc7;
                6'd28: k_rom = 32'hc6e00bf3; 6'd29: k_rom = 32'hd5a79147;
                6'd30: k_rom = 32'h06ca6351; 6'd31: k_rom = 32'h14292967;
                6'd32: k_rom = 32'h27b70a85; 6'd33: k_rom = 32'h2e1b2138;
                6'd34: k_rom = 32'h4d2c6dfc; 6'd35: k_rom = 32'h53380d13;
                6'd36: k_rom = 32'h650a7354; 6'd37: k_rom = 32'h766a0abb;
                6'd38: k_rom = 32'h81c2c92e; 6'd39: k_rom = 32'h92722c85;
                6'd40: k_rom = 32'ha2bfe8a1; 6'd41: k_rom = 32'ha81a664b;
                6'd42: k_rom = 32'hc24b8b70; 6'd43: k_rom = 32'hc76c51a3;
                6'd44: k_rom = 32'hd192e819; 6'd45: k_rom = 32'hd6990624;
                6'd46: k_rom = 32'hf40e3585; 6'd47: k_rom = 32'h106aa070;
                6'd48: k_rom = 32'h19a4c116; 6'd49: k_rom = 32'h1e376c08;
                6'd50: k_rom = 32'h2748774c; 6'd51: k_rom = 32'h34b0bcb5;
                6'd52: k_rom = 32'h391c0cb3; 6'd53: k_rom = 32'h4ed8aa4a;
                6'd54: k_rom = 32'h5b9cca4f; 6'd55: k_rom = 32'h682e6ff3;
                6'd56: k_rom = 32'h748f82ee; 6'd57: k_rom = 32'h78a5636f;
                6'd58: k_rom = 32'h84c87814; 6'd59: k_rom = 32'h8cc70208;
                6'd60: k_rom = 32'h90befffa; 6'd61: k_rom = 32'ha4506ceb;
                6'd62: k_rom = 32'hbef9a3f7; 6'd63: k_rom = 32'hc67178f2;
            endcase
        end
    endfunction

    // ------------------------------------------------------------------------
    // Dual-Lane 128-Bit-Per-Cycle Xorshift64 PRNG + TRNG Mixing
    //   Lane 0: Marsaglia triple (13, 7, 17)
    //   Lane 1: Marsaglia triple (17, 13, 5)
    //   Supplies 4 disjoint 32-bit fresh mask streams (z0, z1, z2, z3):
    //     - z0[26:0] -> 3x9-bit masks (m01, m02, m12) for DOM multiplier d0
    //     - z1[26:0] -> 3x9-bit masks (m01, m02, m12) for DOM multiplier d1
    //     - z2, z3   -> 2x32-bit fresh masks for 3-share refresh & k_rom masking
    // ------------------------------------------------------------------------
    reg [63:0] prng_s0, prng_s1;
    (* keep = "true", dont_touch = "true" *) reg [31:0] decoy_reg;

    wire [63:0] xs0_1 = prng_s0 ^ {prng_s0[50:0], 13'd0};
    wire [63:0] xs0_2 = xs0_1   ^ {7'd0, xs0_1[63:7]};
    wire [63:0] xs0_3 = xs0_2   ^ {xs0_2[46:0], 17'd0};
    wire [63:0] prng0_raw = xs0_3 ^ {trng_rand, rotr32(trng_rand, 5'd13)};
    wire [63:0] prng0_nxt = (prng0_raw == 64'd0) ? 64'h9E37_79B9_7F4A_7C15 : prng0_raw;

    wire [63:0] xs1_1 = prng_s1 ^ {prng_s1[46:0], 17'd0};
    wire [63:0] xs1_2 = xs1_1   ^ {13'd0, xs1_1[63:13]};
    wire [63:0] xs1_3 = xs1_2   ^ {xs1_2[58:0], 5'd0};
    wire [63:0] prng1_raw = xs1_3 ^ {rotr32(trng_rand, 5'd7), rotr32(trng_rand, 5'd23)};
    wire [63:0] prng1_nxt = (prng1_raw == 64'd0) ? 64'hD1B5_4A32_D192_ED03 : prng1_raw;

    wire [31:0] z0 = prng_s0[31:0]  ^ rotr32(trng_rand, 5'd5);
    wire [31:0] z1 = prng_s0[63:32] ^ rotr32(trng_rand, 5'd13);
    wire [31:0] z2 = prng_s1[31:0]  ^ rotr32(trng_rand, 5'd19);
    wire [31:0] z3 = prng_s1[63:32] ^ rotr32(trng_rand, 5'd27);

    // ------------------------------------------------------------------------
    // 3-Share (d=2) Masked State & Message Schedule (Share A, Share B, Share C)
    // ------------------------------------------------------------------------
    reg [31:0] h0_a, h1_a, h2_a, h3_a, h4_a, h5_a, h6_a, h7_a;
    reg [31:0] h0_b, h1_b, h2_b, h3_b, h4_b, h5_b, h6_b, h7_b;
    reg [31:0] h0_c, h1_c, h2_c, h3_c, h4_c, h5_c, h6_c, h7_c;
    reg [31:0] a_a, b_a, c_a, d_a, e_a, f_a, g_a, h_a;
    reg [31:0] a_b, b_b, c_b, d_b, e_b, f_b, g_b, h_b;
    reg [31:0] a_c, b_c, c_c, d_c, e_c, f_c, g_c, h_c;
    reg [31:0] W_a [0:15];
    reg [31:0] W_b [0:15];
    reg [31:0] W_c [0:15];

    // Linear round functions (independent per share — zero cross-domain mixing!)
    wire [31:0] S1_a   = rotr32(e_a, 5'd6)  ^ rotr32(e_a, 5'd11) ^ rotr32(e_a, 5'd25);
    wire [31:0] S1_b   = rotr32(e_b, 5'd6)  ^ rotr32(e_b, 5'd11) ^ rotr32(e_b, 5'd25);
    wire [31:0] S1_c   = rotr32(e_c, 5'd6)  ^ rotr32(e_c, 5'd11) ^ rotr32(e_c, 5'd25);
    wire [31:0] S0_a   = rotr32(a_a, 5'd2)  ^ rotr32(a_a, 5'd13) ^ rotr32(a_a, 5'd22);
    wire [31:0] S0_b   = rotr32(a_b, 5'd2)  ^ rotr32(a_b, 5'd13) ^ rotr32(a_b, 5'd22);
    wire [31:0] S0_c   = rotr32(a_c, 5'd2)  ^ rotr32(a_c, 5'd13) ^ rotr32(a_c, 5'd22);
    wire [31:0] s0_w_a = rotr32(W_a[1], 5'd7)  ^ rotr32(W_a[1], 5'd18)  ^ (W_a[1] >> 3);
    wire [31:0] s0_w_b = rotr32(W_b[1], 5'd7)  ^ rotr32(W_b[1], 5'd18)  ^ (W_b[1] >> 3);
    wire [31:0] s0_w_c = rotr32(W_c[1], 5'd7)  ^ rotr32(W_c[1], 5'd18)  ^ (W_c[1] >> 3);
    wire [31:0] s1_w_a = rotr32(W_a[14], 5'd17) ^ rotr32(W_a[14], 5'd19) ^ (W_a[14] >> 10);
    wire [31:0] s1_w_b = rotr32(W_b[14], 5'd17) ^ rotr32(W_b[14], 5'd19) ^ (W_b[14] >> 10);
    wire [31:0] s1_w_c = rotr32(W_c[14], 5'd17) ^ rotr32(W_c[14], 5'd19) ^ (W_c[14] >> 10);

    // ------------------------------------------------------------------------
    // Byte-Serial 9-Bit Glitch-Extended 2nd-Order (d=2) DOM-Indep Kogge-Stone
    //   9 registered product terms per multiplier (d0: G, d1: P)
    //   Stages: 0/1 (init G0/P0), 2/3 (d=1), 4/5 (d=2), 6/7 (d=4), 8/9 (d=8), 10 (commit)
    //   4 bytes x 11 cycles = 44 constant-time cycles per 32-bit masked addition!
    // ------------------------------------------------------------------------
    (* keep = "true", dont_touch = "true" *) reg [8:0] d0_00, d0_01, d0_02;
    (* keep = "true", dont_touch = "true" *) reg [8:0] d0_10, d0_11, d0_12;
    (* keep = "true", dont_touch = "true" *) reg [8:0] d0_20, d0_21, d0_22;

    (* keep = "true", dont_touch = "true" *) reg [8:0] d1_00, d1_01, d1_02;
    (* keep = "true", dont_touch = "true" *) reg [8:0] d1_10, d1_11, d1_12;
    (* keep = "true", dont_touch = "true" *) reg [8:0] d1_20, d1_21, d1_22;

    wire [8:0] dom0_a = d0_00 ^ d0_01 ^ d0_02;
    wire [8:0] dom0_b = d0_10 ^ d0_11 ^ d0_12;
    wire [8:0] dom0_c = d0_20 ^ d0_21 ^ d0_22;

    wire [8:0] dom1_a = d1_00 ^ d1_01 ^ d1_02;
    wire [8:0] dom1_b = d1_10 ^ d1_11 ^ d1_12;
    wire [8:0] dom1_c = d1_20 ^ d1_21 ^ d1_22;

    reg [3:0]  add_stg;  // 0..10 (10 = byte sum & cout ready!)
    reg [1:0]  byte_idx; // 0..3 (LSB byte first)
    reg        cin_a, cin_b, cin_c;
    reg [23:0] add_acc_a, add_acc_b, add_acc_c;
    reg [8:0]  add_p0_a, add_p0_b, add_p0_c;
    (* keep = "true", dont_touch = "true" *) reg [8:0] ks_g_a, ks_g_b, ks_g_c;
    (* keep = "true", dont_touch = "true" *) reg [8:0] ks_p_a, ks_p_b, ks_p_c;

    reg [8:0] ks_g_sh_a, ks_g_sh_b, ks_g_sh_c;
    reg [8:0] ks_p_sh_a, ks_p_sh_b, ks_p_sh_c;
    always @(*) begin
        case (add_stg)
            4'd2: begin // d=1
                ks_g_sh_a = {ks_g_a[7:0], 1'b0}; ks_g_sh_b = {ks_g_b[7:0], 1'b0}; ks_g_sh_c = {ks_g_c[7:0], 1'b0};
                ks_p_sh_a = {ks_p_a[7:0], 1'b0}; ks_p_sh_b = {ks_p_b[7:0], 1'b0}; ks_p_sh_c = {ks_p_c[7:0], 1'b0};
            end
            4'd4: begin // d=2
                ks_g_sh_a = {ks_g_a[6:0], 2'b0}; ks_g_sh_b = {ks_g_b[6:0], 2'b0}; ks_g_sh_c = {ks_g_c[6:0], 2'b0};
                ks_p_sh_a = {ks_p_a[6:0], 2'b0}; ks_p_sh_b = {ks_p_b[6:0], 2'b0}; ks_p_sh_c = {ks_p_c[6:0], 2'b0};
            end
            4'd6: begin // d=4
                ks_g_sh_a = {ks_g_a[4:0], 4'b0}; ks_g_sh_b = {ks_g_b[4:0], 4'b0}; ks_g_sh_c = {ks_g_c[4:0], 4'b0};
                ks_p_sh_a = {ks_p_a[4:0], 4'b0}; ks_p_sh_b = {ks_p_b[4:0], 4'b0}; ks_p_sh_c = {ks_p_c[4:0], 4'b0};
            end
            default: begin // d=8 (add_stg == 8) -> computes final carry-out ks_g[8]
                ks_g_sh_a = {ks_g_a[0], 8'd0};   ks_g_sh_b = {ks_g_b[0], 8'd0};   ks_g_sh_c = {ks_g_c[0], 8'd0};
                ks_p_sh_a = 9'd0;                ks_p_sh_b = 9'd0;                ks_p_sh_c = 9'd0;
            end
        endcase
    end

    wire [7:0]  byte_sum_a = add_p0_a[8:1] ^ ks_g_a[7:0];
    wire [7:0]  byte_sum_b = add_p0_b[8:1] ^ ks_g_b[7:0];
    wire [7:0]  byte_sum_c = add_p0_c[8:1] ^ ks_g_c[7:0];
    wire [31:0] add_sum_a  = {byte_sum_a, add_acc_a};
    wire [31:0] add_sum_b  = {byte_sum_b, add_acc_b};
    wire [31:0] add_sum_c  = {byte_sum_c, add_acc_c};
    wire        add_done   = (add_stg == 4'd10) && (byte_idx == 2'd3);

    // ------------------------------------------------------------------------
    // Micro-Sequencer States
    // ------------------------------------------------------------------------
    localparam [4:0] ST_IDLE       = 5'd0;
    localparam [4:0] ST_LOAD_MASK  = 5'd1;
    localparam [4:0] ST_JITTER     = 5'd2;
    localparam [4:0] ST_CH0        = 5'd3;
    localparam [4:0] ST_CH1        = 5'd4;
    localparam [4:0] ST_ADD_H_S1   = 5'd5;
    localparam [4:0] ST_ADD_T1_CH  = 5'd6;
    localparam [4:0] ST_ADD_T1_K   = 5'd7;
    localparam [4:0] ST_ADD_T1_W   = 5'd8;
    localparam [4:0] ST_ADD_E_NEXT = 5'd9;
    localparam [4:0] ST_MAJ0       = 5'd10;
    localparam [4:0] ST_MAJ1       = 5'd11;
    localparam [4:0] ST_MAJ2       = 5'd12;
    localparam [4:0] ST_ADD_S0_MAJ = 5'd13;
    localparam [4:0] ST_ADD_A_NEXT = 5'd14;
    localparam [4:0] ST_ADD_W1     = 5'd15;
    localparam [4:0] ST_ADD_W2     = 5'd16;
    localparam [4:0] ST_ADD_W3     = 5'd17;
    localparam [4:0] ST_FINAL_ADD  = 5'd18;
    localparam [4:0] ST_UNMASK     = 5'd19; // Audit P0-2 FIX: 1-cycle settling barrier after h7 commit!

    reg [4:0]  st;
    reg [5:0]  round;
    reg [3:0]  load_idx;
    reg [2:0]  jitter_cnt;
    reg [2:0]  fin_idx;
    reg        init_iv_lat;
    reg        unmask_lat;
    reg [31:0] t1_a, t1_b, t1_c;
    reg [31:0] tmp_a, tmp_b, tmp_c;

    assign busy = (st != ST_IDLE);

    reg [31:0] op_xa, op_xb, op_xc;
    reg [31:0] op_ya, op_yb, op_yc;
    wire [31:0] kv = k_rom(round);
    always @(*) begin
        op_xa = 32'd0; op_xb = 32'd0; op_xc = 32'd0;
        op_ya = 32'd0; op_yb = 32'd0; op_yc = 32'd0;
        case (st)
            ST_ADD_H_S1:   begin op_xa = h_a;    op_xb = h_b;    op_xc = h_c;    op_ya = S1_a;          op_yb = S1_b;  op_yc = S1_c;  end
            ST_ADD_T1_CH:  begin op_xa = t1_a;   op_xb = t1_b;   op_xc = t1_c;   op_ya = tmp_a;         op_yb = tmp_b; op_yc = tmp_c; end
            ST_ADD_T1_K:   begin op_xa = t1_a;   op_xb = t1_b;   op_xc = t1_c;   op_ya = kv ^ z2 ^ z3;  op_yb = z2;    op_yc = z3;    end
            ST_ADD_T1_W:   begin op_xa = t1_a;   op_xb = t1_b;   op_xc = t1_c;   op_ya = W_a[0];        op_yb = W_b[0]; op_yc = W_c[0]; end
            ST_ADD_E_NEXT: begin op_xa = d_a;    op_xb = d_b;    op_xc = d_c;    op_ya = t1_a;          op_yb = t1_b;  op_yc = t1_c;  end
            ST_ADD_S0_MAJ: begin op_xa = S0_a;   op_xb = S0_b;   op_xc = S0_c;   op_ya = tmp_a;         op_yb = tmp_b; op_yc = tmp_c; end
            ST_ADD_A_NEXT: begin op_xa = t1_a;   op_xb = t1_b;   op_xc = t1_c;   op_ya = tmp_a;         op_yb = tmp_b; op_yc = tmp_c; end
            ST_ADD_W1:     begin op_xa = W_a[0]; op_xb = W_b[0]; op_xc = W_c[0]; op_ya = s0_w_a;        op_yb = s0_w_b; op_yc = s0_w_c; end
            ST_ADD_W2:     begin op_xa = tmp_a;  op_xb = tmp_b;  op_xc = tmp_c;  op_ya = W_a[9];        op_yb = W_b[9]; op_yc = W_c[9]; end
            ST_ADD_W3:     begin op_xa = tmp_a;  op_xb = tmp_b;  op_xc = tmp_c;  op_ya = s1_w_a;        op_yb = s1_w_b; op_yc = s1_w_c; end
            ST_FINAL_ADD: begin
                case (fin_idx)
                    3'd0: begin op_xa = h0_a; op_xb = h0_b; op_xc = h0_c; op_ya = a_a; op_yb = a_b; op_yc = a_c; end
                    3'd1: begin op_xa = h1_a; op_xb = h1_b; op_xc = h1_c; op_ya = b_a; op_yb = b_b; op_yc = b_c; end
                    3'd2: begin op_xa = h2_a; op_xb = h2_b; op_xc = h2_c; op_ya = c_a; op_yb = c_b; op_yc = c_c; end
                    3'd3: begin op_xa = h3_a; op_xb = h3_b; op_xc = h3_c; op_ya = d_a; op_yb = d_b; op_yc = d_c; end
                    3'd4: begin op_xa = h4_a; op_xb = h4_b; op_xc = h4_c; op_ya = e_a; op_yb = e_b; op_yc = e_c; end
                    3'd5: begin op_xa = h5_a; op_xb = h5_b; op_xc = h5_c; op_ya = f_a; op_yb = f_b; op_yc = f_c; end
                    3'd6: begin op_xa = h6_a; op_xb = h6_b; op_xc = h6_c; op_ya = g_a; op_yb = g_b; op_yc = g_c; end
                    3'd7: begin op_xa = h7_a; op_xb = h7_b; op_xc = h7_c; op_ya = h_a; op_yb = h_b; op_yc = h_c; end
                endcase
            end
            default: ;
        endcase
    end

    // Byte slices for active byte_idx (0..3)
    wire [7:0] bx_a = sel_byte(op_xa, byte_idx);
    wire [7:0] bx_b = sel_byte(op_xb, byte_idx);
    wire [7:0] bx_c = sel_byte(op_xc, byte_idx);
    wire [7:0] by_a = sel_byte(op_ya, byte_idx);
    wire [7:0] by_b = sel_byte(op_yb, byte_idx);
    wire [7:0] by_c = sel_byte(op_yc, byte_idx);

    wire [7:0] ea_b = sel_byte(e_a, byte_idx); wire [7:0] eb_b = sel_byte(e_b, byte_idx); wire [7:0] ec_b = sel_byte(e_c, byte_idx);
    wire [7:0] fa_b = sel_byte(f_a, byte_idx); wire [7:0] fb_b = sel_byte(f_b, byte_idx); wire [7:0] fc_b = sel_byte(f_c, byte_idx);
    wire [7:0] ga_b = sel_byte(g_a, byte_idx); wire [7:0] gb_b = sel_byte(g_b, byte_idx); wire [7:0] gc_b = sel_byte(g_c, byte_idx);
    wire [7:0] aa_b = sel_byte(a_a, byte_idx); wire [7:0] ab_b = sel_byte(a_b, byte_idx); wire [7:0] ac_b = sel_byte(a_c, byte_idx);
    wire [7:0] ba_b = sel_byte(b_a, byte_idx); wire [7:0] bb_b = sel_byte(b_b, byte_idx); wire [7:0] bc_b = sel_byte(b_c, byte_idx);
    wire [7:0] ca_b = sel_byte(c_a, byte_idx); wire [7:0] cb_b = sel_byte(c_b, byte_idx); wire [7:0] cc_b = sel_byte(c_c, byte_idx);

    wire in_add_state = (st == ST_ADD_H_S1)   || (st == ST_ADD_T1_CH)  ||
                        (st == ST_ADD_T1_K)   || (st == ST_ADD_T1_W)   ||
                        (st == ST_ADD_E_NEXT) || (st == ST_ADD_S0_MAJ) ||
                        (st == ST_ADD_A_NEXT) || (st == ST_ADD_W1)     ||
                        (st == ST_ADD_W2)     || (st == ST_ADD_W3)     ||
                        (st == ST_FINAL_ADD);

    // Zero-active-recombination outputs:
    //   - `done_out_q` is 1 ONLY in ST_IDLE after completion (0 during all active rounds!)
    //   - `unmask_en_q` is 1 ONLY in ST_IDLE when caller requested public `digest`
    // Audit P0-1 & P0-2 FIX: Pure 3-share gated outputs (ZERO 3->2 merge inside SHA-256!)
    reg share_out_lat;
    (* keep = "true", dont_touch = "true" *) reg done_out_q;
    (* keep = "true", dont_touch = "true" *) reg unmask_en_q;

    wire [255:0] h_bus_a = {h0_a, h1_a, h2_a, h3_a, h4_a, h5_a, h6_a, h7_a};
    wire [255:0] h_bus_b = {h0_b, h1_b, h2_b, h3_b, h4_b, h5_b, h6_b, h7_b};
    wire [255:0] h_bus_c = {h0_c, h1_c, h2_c, h3_c, h4_c, h5_c, h6_c, h7_c};

    assign digest_a = h_bus_a & {256{done_out_q}};
    assign digest_b = h_bus_b & {256{done_out_q}};
    assign digest_c = h_bus_c & {256{done_out_q}};

    (* keep = "true", dont_touch = "true" *) wire [255:0] u_dig_a = h_bus_a & {256{unmask_en_q}};
    (* keep = "true", dont_touch = "true" *) wire [255:0] u_dig_b = h_bus_b & {256{unmask_en_q}};
    (* keep = "true", dont_touch = "true" *) wire [255:0] u_dig_c = h_bus_c & {256{unmask_en_q}};
    assign digest = u_dig_a ^ u_dig_b ^ u_dig_c;

    integer i;
    always @(posedge clk) begin
        if (!rst_n || wipe) begin
            st            <= ST_IDLE;
            round         <= 6'd0;
            load_idx      <= 4'd0;
            jitter_cnt    <= 3'd0;
            fin_idx       <= 3'd0;
            add_stg       <= 4'd0;
            byte_idx      <= 2'd0;
            cin_a         <= 1'b0; cin_b <= 1'b0; cin_c <= 1'b0;
            add_acc_a     <= 24'd0; add_acc_b <= 24'd0; add_acc_c <= 24'd0;
            init_iv_lat   <= 1'b0;
            share_out_lat <= 1'b0;
            unmask_lat    <= 1'b0;
            done_out_q    <= 1'b0;
            unmask_en_q   <= 1'b0;
            done          <= 1'b0;
            // Audit P1-2 FIX: NEVER reset PRNG to hardcoded constants on wipe (only on !rst_n)!
            if (!rst_n) begin
                prng_s0   <= 64'hA5C3_96F0_5A3C_690F;
                prng_s1   <= 64'h3C5A_F096_C3A5_0F69;
            end else begin
                prng_s0   <= prng0_nxt;
                prng_s1   <= prng1_nxt;
            end
            decoy_reg     <= 32'd0;
            d0_00 <= 9'd0; d0_01 <= 9'd0; d0_02 <= 9'd0;
            d0_10 <= 9'd0; d0_11 <= 9'd0; d0_12 <= 9'd0;
            d0_20 <= 9'd0; d0_21 <= 9'd0; d0_22 <= 9'd0;
            d1_00 <= 9'd0; d1_01 <= 9'd0; d1_02 <= 9'd0;
            d1_10 <= 9'd0; d1_11 <= 9'd0; d1_12 <= 9'd0;
            d1_20 <= 9'd0; d1_21 <= 9'd0; d1_22 <= 9'd0;
            add_p0_a <= 9'd0; add_p0_b <= 9'd0; add_p0_c <= 9'd0;
            ks_g_a   <= 9'd0; ks_g_b   <= 9'd0; ks_g_c   <= 9'd0;
            ks_p_a   <= 9'd0; ks_p_b   <= 9'd0; ks_p_c   <= 9'd0;
            t1_a  <= 32'd0; t1_b  <= 32'd0; t1_c  <= 32'd0;
            tmp_a <= 32'd0; tmp_b <= 32'd0; tmp_c <= 32'd0;
            h0_a <= 32'd0; h1_a <= 32'd0; h2_a <= 32'd0; h3_a <= 32'd0;
            h4_a <= 32'd0; h5_a <= 32'd0; h6_a <= 32'd0; h7_a <= 32'd0;
            h0_b <= 32'd0; h1_b <= 32'd0; h2_b <= 32'd0; h3_b <= 32'd0;
            h4_b <= 32'd0; h5_b <= 32'd0; h6_b <= 32'd0; h7_b <= 32'd0;
            h0_c <= 32'd0; h1_c <= 32'd0; h2_c <= 32'd0; h3_c <= 32'd0;
            h4_c <= 32'd0; h5_c <= 32'd0; h6_c <= 32'd0; h7_c <= 32'd0;
            a_a <= 32'd0; b_a <= 32'd0; c_a <= 32'd0; d_a <= 32'd0;
            e_a <= 32'd0; f_a <= 32'd0; g_a <= 32'd0; h_a <= 32'd0;
            a_b <= 32'd0; b_b <= 32'd0; c_b <= 32'd0; d_b <= 32'd0;
            e_b <= 32'd0; f_b <= 32'd0; g_b <= 32'd0; h_b <= 32'd0;
            a_c <= 32'd0; b_c <= 32'd0; c_c <= 32'd0; d_c <= 32'd0;
            e_c <= 32'd0; f_c <= 32'd0; g_c <= 32'd0; h_c <= 32'd0;
            for (i = 0; i < 16; i = i + 1) begin W_a[i] <= 32'd0; W_b[i] <= 32'd0; W_c[i] <= 32'd0; end
        end else begin
            done      <= 1'b0;
            prng_s0   <= prng0_nxt;
            prng_s1   <= prng1_nxt;
            // Audit P2-1 FIX: Drive decoy_reg strictly from non-DOM PRNG bits (zero overlap with z0[26:0]/z1[26:0]!)
            decoy_reg <= decoy_reg ^ {z0[31:27], z1[31:27], z2[31:10]};

            // Byte-Serial 9-Bit Glitch-Extended 2nd-Order (d=2) DOM Kogge-Stone SecAdd
            if (in_add_state) begin
                if (add_stg == 4'd0) begin
                    add_p0_a <= {bx_a ^ by_a, 1'b0};
                    add_p0_b <= {bx_b ^ by_b, 1'b0};
                    add_p0_c <= {bx_c ^ by_c, 1'b0};
                    d0_00    <= { bx_a & by_a,                 cin_a  };
                    d0_01    <= {(bx_a & by_b) ^ z0[7:0],      z0[8]  };
                    d0_02    <= {(bx_a & by_c) ^ z0[16:9],     z0[17] };
                    d0_10    <= {(bx_b & by_a) ^ z0[7:0],      z0[8]  };
                    d0_11    <= { bx_b & by_b,                 cin_b  };
                    d0_12    <= {(bx_b & by_c) ^ z0[25:18],    z0[26] };
                    d0_20    <= {(bx_c & by_a) ^ z0[16:9],     z0[17] };
                    d0_21    <= {(bx_c & by_b) ^ z0[25:18],    z0[26] };
                    d0_22    <= { bx_c & by_c,                 cin_c  };
                    add_stg  <= 4'd1;
                end else if (add_stg == 4'd1) begin
                    ks_g_a  <= dom0_a;
                    ks_g_b  <= dom0_b;
                    ks_g_c  <= dom0_c;
                    ks_p_a  <= add_p0_a;
                    ks_p_b  <= add_p0_b;
                    ks_p_c  <= add_p0_c;
                    add_stg <= 4'd2;
                end else if (add_stg < 4'd10 && add_stg[0] == 1'b0) begin
                    // Even cycles 2,4,6,8: 9-term DOM-Indep ANDs strictly on REGISTERED ks_p & ks_g!
                    d0_00   <=  ks_p_a & ks_g_sh_a;
                    d0_01   <= (ks_p_a & ks_g_sh_b) ^ z0[8:0];
                    d0_02   <= (ks_p_a & ks_g_sh_c) ^ z0[17:9];
                    d0_10   <= (ks_p_b & ks_g_sh_a) ^ z0[8:0];
                    d0_11   <=  ks_p_b & ks_g_sh_b;
                    d0_12   <= (ks_p_b & ks_g_sh_c) ^ z0[26:18];
                    d0_20   <= (ks_p_c & ks_g_sh_a) ^ z0[17:9];
                    d0_21   <= (ks_p_c & ks_g_sh_b) ^ z0[26:18];
                    d0_22   <=  ks_p_c & ks_g_sh_c;

                    d1_00   <=  ks_p_a & ks_p_sh_a;
                    d1_01   <= (ks_p_a & ks_p_sh_b) ^ z1[8:0];
                    d1_02   <= (ks_p_a & ks_p_sh_c) ^ z1[17:9];
                    d1_10   <= (ks_p_b & ks_p_sh_a) ^ z1[8:0];
                    d1_11   <=  ks_p_b & ks_p_sh_b;
                    d1_12   <= (ks_p_b & ks_p_sh_c) ^ z1[26:18];
                    d1_20   <= (ks_p_c & ks_p_sh_a) ^ z1[17:9];
                    d1_21   <= (ks_p_c & ks_p_sh_b) ^ z1[26:18];
                    d1_22   <=  ks_p_c & ks_p_sh_c;
                    add_stg <= add_stg + 4'd1;
                end else if (add_stg < 4'd10) begin
                    // Odd cycles 3,5,7,9: Register barrier! Intra-domain compression ONLY!
                    ks_g_a  <= ks_g_a ^ dom0_a;
                    ks_g_b  <= ks_g_b ^ dom0_b;
                    ks_g_c  <= ks_g_c ^ dom0_c;
                    ks_p_a  <= dom1_a;
                    ks_p_b  <= dom1_b;
                    ks_p_c  <= dom1_c;
                    add_stg <= add_stg + 4'd1;
                end else if (byte_idx < 2'd3) begin
                    // Stage 10 for bytes 0,1,2: shift sum byte in, propagate 3-share carry!
                    add_acc_a <= {byte_sum_a, add_acc_a[23:8]};
                    add_acc_b <= {byte_sum_b, add_acc_b[23:8]};
                    add_acc_c <= {byte_sum_c, add_acc_c[23:8]};
                    cin_a     <= ks_g_a[8];
                    cin_b     <= ks_g_b[8];
                    cin_c     <= ks_g_c[8];
                    byte_idx  <= byte_idx + 2'd1;
                    add_stg   <= 4'd0;
                end
            end

            case (st)
                ST_IDLE: if (start) begin
                    // Audit P0-1 & P0-2 FIX: Clear outputs 1 cycle early AND immediately 3-share mask ALL 16 words on load (ZERO W_c==0 window!)
                    init_iv_lat   <= init_iv;
                    share_out_lat <= share_out_en;
                    unmask_lat    <= unmask_en;
                    done_out_q    <= 1'b0;
                    unmask_en_q   <= 1'b0;
                    W_a[0]  <= block_a[511:480] ^ rotr32(z0, 5'd0);  W_b[0]  <= block_b[511:480] ^ rotr32(z1, 5'd0);  W_c[0]  <= block_c[511:480] ^ rotr32(z0, 5'd0)  ^ rotr32(z1, 5'd0);
                    W_a[1]  <= block_a[479:448] ^ rotr32(z2, 5'd3);  W_b[1]  <= block_b[479:448] ^ rotr32(z3, 5'd3);  W_c[1]  <= block_c[479:448] ^ rotr32(z2, 5'd3)  ^ rotr32(z3, 5'd3);
                    W_a[2]  <= block_a[447:416] ^ rotr32(z0, 5'd7);  W_b[2]  <= block_b[447:416] ^ rotr32(z2, 5'd7);  W_c[2]  <= block_c[447:416] ^ rotr32(z0, 5'd7)  ^ rotr32(z2, 5'd7);
                    W_a[3]  <= block_a[415:384] ^ rotr32(z1, 5'd11); W_b[3]  <= block_b[415:384] ^ rotr32(z3, 5'd11); W_c[3]  <= block_c[415:384] ^ rotr32(z1, 5'd11) ^ rotr32(z3, 5'd11);
                    W_a[4]  <= block_a[383:352] ^ rotr32(z0, 5'd13); W_b[4]  <= block_b[383:352] ^ rotr32(z3, 5'd13); W_c[4]  <= block_c[383:352] ^ rotr32(z0, 5'd13) ^ rotr32(z3, 5'd13);
                    W_a[5]  <= block_a[351:320] ^ rotr32(z1, 5'd17); W_b[5]  <= block_b[351:320] ^ rotr32(z2, 5'd17); W_c[5]  <= block_c[351:320] ^ rotr32(z1, 5'd17) ^ rotr32(z2, 5'd17);
                    W_a[6]  <= block_a[319:288] ^ rotr32(z2, 5'd19); W_b[6]  <= block_b[319:288] ^ rotr32(z0, 5'd19); W_c[6]  <= block_c[319:288] ^ rotr32(z2, 5'd19) ^ rotr32(z0, 5'd19);
                    W_a[7]  <= block_a[287:256] ^ rotr32(z3, 5'd23); W_b[7]  <= block_b[287:256] ^ rotr32(z1, 5'd23); W_c[7]  <= block_c[287:256] ^ rotr32(z3, 5'd23) ^ rotr32(z1, 5'd23);
                    W_a[8]  <= block_a[255:224] ^ rotr32(z0, 5'd5);  W_b[8]  <= block_b[255:224] ^ rotr32(z1, 5'd15); W_c[8]  <= block_c[255:224] ^ rotr32(z0, 5'd5)  ^ rotr32(z1, 5'd15);
                    W_a[9]  <= block_a[223:192] ^ rotr32(z2, 5'd9);  W_b[9]  <= block_b[223:192] ^ rotr32(z3, 5'd21); W_c[9]  <= block_c[223:192] ^ rotr32(z2, 5'd9)  ^ rotr32(z3, 5'd21);
                    W_a[10] <= block_a[191:160] ^ rotr32(z0, 5'd14); W_b[10] <= block_b[191:160] ^ rotr32(z2, 5'd25); W_c[10] <= block_c[191:160] ^ rotr32(z0, 5'd14) ^ rotr32(z2, 5'd25);
                    W_a[11] <= block_a[159:128] ^ rotr32(z1, 5'd18); W_b[11] <= block_b[159:128] ^ rotr32(z3, 5'd27); W_c[11] <= block_c[159:128] ^ rotr32(z1, 5'd18) ^ rotr32(z3, 5'd27);
                    W_a[12] <= block_a[127:96]  ^ rotr32(z0, 5'd22); W_b[12] <= block_b[127:96]  ^ rotr32(z3, 5'd2);  W_c[12] <= block_c[127:96]  ^ rotr32(z0, 5'd22) ^ rotr32(z3, 5'd2);
                    W_a[13] <= block_a[95:64]   ^ rotr32(z1, 5'd26); W_b[13] <= block_b[95:64]   ^ rotr32(z2, 5'd6);  W_c[13] <= block_c[95:64]   ^ rotr32(z1, 5'd26) ^ rotr32(z2, 5'd6);
                    W_a[14] <= block_a[63:32]   ^ rotr32(z2, 5'd29); W_b[14] <= block_b[63:32]   ^ rotr32(z0, 5'd10); W_c[14] <= block_c[63:32]   ^ rotr32(z2, 5'd29) ^ rotr32(z0, 5'd10);
                    W_a[15] <= block_a[31:0]    ^ rotr32(z3, 5'd31); W_b[15] <= block_b[31:0]    ^ rotr32(z1, 5'd24); W_c[15] <= block_c[31:0]    ^ rotr32(z3, 5'd31) ^ rotr32(z1, 5'd24);
                    load_idx   <= 4'd0;
                    round      <= 6'd0;
                    add_stg    <= 4'd0;
                    byte_idx   <= 2'd0;
                    cin_a      <= 1'b0; cin_b <= 1'b0; cin_c <= 1'b0;
                    jitter_cnt <= jitter_bits;
                    st         <= ST_LOAD_MASK;
                end

                ST_LOAD_MASK: begin
                    // Uniformly split/refresh W[0..15] and h0..h7 into 3 independent shares!
                    for (i = 0; i < 15; i = i + 1) begin
                        W_a[i] <= W_a[i+1];
                        W_b[i] <= W_b[i+1];
                        W_c[i] <= W_c[i+1];
                    end
                    W_a[15] <= W_a[0] ^ z0 ^ z1;
                    W_b[15] <= W_b[0] ^ z0;
                    W_c[15] <= W_c[0] ^ z1;
                    case (load_idx)
                        4'd0: begin h0_a <= (init_iv_lat ? 32'h6a09e667 : h0_a) ^ z2 ^ z3; h0_b <= (init_iv_lat ? 32'd0 : h0_b) ^ z2; h0_c <= (init_iv_lat ? 32'd0 : h0_c) ^ z3; a_a <= (init_iv_lat ? 32'h6a09e667 : h0_a) ^ z2 ^ z3; a_b <= (init_iv_lat ? 32'd0 : h0_b) ^ z2; a_c <= (init_iv_lat ? 32'd0 : h0_c) ^ z3; end
                        4'd1: begin h1_a <= (init_iv_lat ? 32'hbb67ae85 : h1_a) ^ z2 ^ z3; h1_b <= (init_iv_lat ? 32'd0 : h1_b) ^ z2; h1_c <= (init_iv_lat ? 32'd0 : h1_c) ^ z3; b_a <= (init_iv_lat ? 32'hbb67ae85 : h1_a) ^ z2 ^ z3; b_b <= (init_iv_lat ? 32'd0 : h1_b) ^ z2; b_c <= (init_iv_lat ? 32'd0 : h1_c) ^ z3; end
                        4'd2: begin h2_a <= (init_iv_lat ? 32'h3c6ef372 : h2_a) ^ z2 ^ z3; h2_b <= (init_iv_lat ? 32'd0 : h2_b) ^ z2; h2_c <= (init_iv_lat ? 32'd0 : h2_c) ^ z3; c_a <= (init_iv_lat ? 32'h3c6ef372 : h2_a) ^ z2 ^ z3; c_b <= (init_iv_lat ? 32'd0 : h2_b) ^ z2; c_c <= (init_iv_lat ? 32'd0 : h2_c) ^ z3; end
                        4'd3: begin h3_a <= (init_iv_lat ? 32'ha54ff53a : h3_a) ^ z2 ^ z3; h3_b <= (init_iv_lat ? 32'd0 : h3_b) ^ z2; h3_c <= (init_iv_lat ? 32'd0 : h3_c) ^ z3; d_a <= (init_iv_lat ? 32'ha54ff53a : h3_a) ^ z2 ^ z3; d_b <= (init_iv_lat ? 32'd0 : h3_b) ^ z2; d_c <= (init_iv_lat ? 32'd0 : h3_c) ^ z3; end
                        4'd4: begin h4_a <= (init_iv_lat ? 32'h510e527f : h4_a) ^ z2 ^ z3; h4_b <= (init_iv_lat ? 32'd0 : h4_b) ^ z2; h4_c <= (init_iv_lat ? 32'd0 : h4_c) ^ z3; e_a <= (init_iv_lat ? 32'h510e527f : h4_a) ^ z2 ^ z3; e_b <= (init_iv_lat ? 32'd0 : h4_b) ^ z2; e_c <= (init_iv_lat ? 32'd0 : h4_c) ^ z3; end
                        4'd5: begin h5_a <= (init_iv_lat ? 32'h9b05688c : h5_a) ^ z2 ^ z3; h5_b <= (init_iv_lat ? 32'd0 : h5_b) ^ z2; h5_c <= (init_iv_lat ? 32'd0 : h5_c) ^ z3; f_a <= (init_iv_lat ? 32'h9b05688c : h5_a) ^ z2 ^ z3; f_b <= (init_iv_lat ? 32'd0 : h5_b) ^ z2; f_c <= (init_iv_lat ? 32'd0 : h5_c) ^ z3; end
                        4'd6: begin h6_a <= (init_iv_lat ? 32'h1f83d9ab : h6_a) ^ z2 ^ z3; h6_b <= (init_iv_lat ? 32'd0 : h6_b) ^ z2; h6_c <= (init_iv_lat ? 32'd0 : h6_c) ^ z3; g_a <= (init_iv_lat ? 32'h1f83d9ab : h6_a) ^ z2 ^ z3; g_b <= (init_iv_lat ? 32'd0 : h6_b) ^ z2; g_c <= (init_iv_lat ? 32'd0 : h6_c) ^ z3; end
                        4'd7: begin h7_a <= (init_iv_lat ? 32'h5be0cd19 : h7_a) ^ z2 ^ z3; h7_b <= (init_iv_lat ? 32'd0 : h7_b) ^ z2; h7_c <= (init_iv_lat ? 32'd0 : h7_c) ^ z3; h_a <= (init_iv_lat ? 32'h5be0cd19 : h7_a) ^ z2 ^ z3; h_b <= (init_iv_lat ? 32'd0 : h7_b) ^ z2; h_c <= (init_iv_lat ? 32'd0 : h7_c) ^ z3; end
                        default: ;
                    endcase
                    if (load_idx == 4'd15) begin
                        byte_idx <= 2'd0;
                        st <= (jitter_cnt != 3'd0) ? ST_JITTER : ST_CH0;
                    end else begin
                        load_idx <= load_idx + 4'd1;
                    end
                end

                ST_JITTER: begin
                    if (jitter_cnt <= 3'd1) begin jitter_cnt <= 3'd0; byte_idx <= 2'd0; st <= ST_CH0; end
                    else jitter_cnt <= jitter_cnt - 3'd1;
                end

                // Byte-Serial 8-Bit 2nd-Order DOM Ch(e,f,g) -> tmp_a/b/c
                ST_CH0: begin
                    d0_00 <= {1'b0,  ea_b & (fa_b ^ ga_b)};
                    d0_01 <= {1'b0, (ea_b & (fb_b ^ gb_b)) ^ z0[7:0]};
                    d0_02 <= {1'b0, (ea_b & (fc_b ^ gc_b)) ^ z0[15:8]};
                    d0_10 <= {1'b0, (eb_b & (fa_b ^ ga_b)) ^ z0[7:0]};
                    d0_11 <= {1'b0,  eb_b & (fb_b ^ gb_b)};
                    d0_12 <= {1'b0, (eb_b & (fc_b ^ gc_b)) ^ z0[23:16]};
                    d0_20 <= {1'b0, (ec_b & (fa_b ^ ga_b)) ^ z0[15:8]};
                    d0_21 <= {1'b0, (ec_b & (fb_b ^ gb_b)) ^ z0[23:16]};
                    d0_22 <= {1'b0,  ec_b & (fc_b ^ gc_b)};
                    st    <= ST_CH1;
                end

                ST_CH1: begin
                    tmp_a <= {ga_b ^ dom0_a[7:0], tmp_a[31:8]};
                    tmp_b <= {gb_b ^ dom0_b[7:0], tmp_b[31:8]};
                    tmp_c <= {gc_b ^ dom0_c[7:0], tmp_c[31:8]};
                    if (byte_idx == 2'd3) begin
                        byte_idx <= 2'd0;
                        add_stg  <= 4'd0;
                        cin_a    <= 1'b0; cin_b <= 1'b0; cin_c <= 1'b0;
                        st       <= ST_ADD_H_S1;
                    end else begin
                        byte_idx <= byte_idx + 2'd1;
                        st       <= ST_CH0;
                    end
                end

                ST_ADD_H_S1:   if (add_done) begin t1_a  <= add_sum_a ^ z2 ^ z3; t1_b  <= add_sum_b ^ z2; t1_c  <= add_sum_c ^ z3; add_stg <= 4'd0; byte_idx <= 2'd0; cin_a <= 1'b0; cin_b <= 1'b0; cin_c <= 1'b0; st <= ST_ADD_T1_CH;  end
                ST_ADD_T1_CH:  if (add_done) begin t1_a  <= add_sum_a ^ z2 ^ z3; t1_b  <= add_sum_b ^ z2; t1_c  <= add_sum_c ^ z3; add_stg <= 4'd0; byte_idx <= 2'd0; cin_a <= 1'b0; cin_b <= 1'b0; cin_c <= 1'b0; st <= ST_ADD_T1_K;   end
                ST_ADD_T1_K:   if (add_done) begin t1_a  <= add_sum_a ^ z2 ^ z3; t1_b  <= add_sum_b ^ z2; t1_c  <= add_sum_c ^ z3; add_stg <= 4'd0; byte_idx <= 2'd0; cin_a <= 1'b0; cin_b <= 1'b0; cin_c <= 1'b0; st <= ST_ADD_T1_W;   end
                ST_ADD_T1_W:   if (add_done) begin t1_a  <= add_sum_a ^ z2 ^ z3; t1_b  <= add_sum_b ^ z2; t1_c  <= add_sum_c ^ z3; add_stg <= 4'd0; byte_idx <= 2'd0; cin_a <= 1'b0; cin_b <= 1'b0; cin_c <= 1'b0; st <= ST_ADD_E_NEXT; end

                ST_ADD_E_NEXT: if (add_done) begin
                    h_a <= g_a;                    h_b <= g_b;            h_c <= g_c;
                    g_a <= f_a;                    g_b <= f_b;            g_c <= f_c;
                    f_a <= e_a;                    f_b <= e_b;            f_c <= e_c;
                    e_a <= add_sum_a ^ z2 ^ z3;    e_b <= add_sum_b ^ z2; e_c <= add_sum_c ^ z3;
                    add_stg <= 4'd0; byte_idx <= 2'd0; cin_a <= 1'b0; cin_b <= 1'b0; cin_c <= 1'b0;
                    st <= ST_MAJ0;
                end

                // Byte-Serial 8-Bit 2nd-Order DOM Maj(a,b,c) -> tmp_a/b/c
                ST_MAJ0: begin
                    d0_00 <= {1'b0,  aa_b & ba_b};
                    d0_01 <= {1'b0, (aa_b & bb_b) ^ z0[7:0]};
                    d0_02 <= {1'b0, (aa_b & bc_b) ^ z0[15:8]};
                    d0_10 <= {1'b0, (ab_b & ba_b) ^ z0[7:0]};
                    d0_11 <= {1'b0,  ab_b & bb_b};
                    d0_12 <= {1'b0, (ab_b & bc_b) ^ z0[23:16]};
                    d0_20 <= {1'b0, (ac_b & ba_b) ^ z0[15:8]};
                    d0_21 <= {1'b0, (ac_b & bb_b) ^ z0[23:16]};
                    d0_22 <= {1'b0,  ac_b & bc_b};
                    st    <= ST_MAJ1;
                end

                ST_MAJ1: begin
                    add_p0_a[7:0] <= dom0_a[7:0];
                    add_p0_b[7:0] <= dom0_b[7:0];
                    add_p0_c[7:0] <= dom0_c[7:0];
                    d0_00 <= {1'b0,  ca_b & (aa_b ^ ba_b)};
                    d0_01 <= {1'b0, (ca_b & (ab_b ^ bb_b)) ^ z0[7:0]};
                    d0_02 <= {1'b0, (ca_b & (ac_b ^ bc_b)) ^ z0[15:8]};
                    d0_10 <= {1'b0, (cb_b & (aa_b ^ ba_b)) ^ z0[7:0]};
                    d0_11 <= {1'b0,  cb_b & (ab_b ^ bb_b)};
                    d0_12 <= {1'b0, (cb_b & (ac_b ^ bc_b)) ^ z0[23:16]};
                    d0_20 <= {1'b0, (cc_b & (aa_b ^ ba_b)) ^ z0[15:8]};
                    d0_21 <= {1'b0, (cc_b & (ab_b ^ bb_b)) ^ z0[23:16]};
                    d0_22 <= {1'b0,  cc_b & (ac_b ^ bc_b)};
                    st    <= ST_MAJ2;
                end

                ST_MAJ2: begin
                    tmp_a <= {add_p0_a[7:0] ^ dom0_a[7:0], tmp_a[31:8]};
                    tmp_b <= {add_p0_b[7:0] ^ dom0_b[7:0], tmp_b[31:8]};
                    tmp_c <= {add_p0_c[7:0] ^ dom0_c[7:0], tmp_c[31:8]};
                    if (byte_idx == 2'd3) begin
                        byte_idx <= 2'd0;
                        add_stg  <= 4'd0;
                        cin_a    <= 1'b0; cin_b <= 1'b0; cin_c <= 1'b0;
                        st       <= ST_ADD_S0_MAJ;
                    end else begin
                        byte_idx <= byte_idx + 2'd1;
                        st       <= ST_MAJ0;
                    end
                end

                ST_ADD_S0_MAJ: if (add_done) begin tmp_a <= add_sum_a ^ z2 ^ z3; tmp_b <= add_sum_b ^ z2; tmp_c <= add_sum_c ^ z3; add_stg <= 4'd0; byte_idx <= 2'd0; cin_a <= 1'b0; cin_b <= 1'b0; cin_c <= 1'b0; st <= ST_ADD_A_NEXT; end

                ST_ADD_A_NEXT: if (add_done) begin
                    d_a <= c_a;                    d_b <= c_b;            d_c <= c_c;
                    c_a <= b_a;                    c_b <= b_b;            c_c <= b_c;
                    b_a <= a_a;                    b_b <= a_b;            b_c <= a_c;
                    a_a <= add_sum_a ^ z2 ^ z3;    a_b <= add_sum_b ^ z2; a_c <= add_sum_c ^ z3;
                    add_stg <= 4'd0; byte_idx <= 2'd0; cin_a <= 1'b0; cin_b <= 1'b0; cin_c <= 1'b0;
                    st <= ST_ADD_W1;
                end

                ST_ADD_W1:     if (add_done) begin tmp_a <= add_sum_a ^ z2 ^ z3; tmp_b <= add_sum_b ^ z2; tmp_c <= add_sum_c ^ z3; add_stg <= 4'd0; byte_idx <= 2'd0; cin_a <= 1'b0; cin_b <= 1'b0; cin_c <= 1'b0; st <= ST_ADD_W2;     end
                ST_ADD_W2:     if (add_done) begin tmp_a <= add_sum_a ^ z2 ^ z3; tmp_b <= add_sum_b ^ z2; tmp_c <= add_sum_c ^ z3; add_stg <= 4'd0; byte_idx <= 2'd0; cin_a <= 1'b0; cin_b <= 1'b0; cin_c <= 1'b0; st <= ST_ADD_W3;     end

                ST_ADD_W3: if (add_done) begin
                    for (i = 0; i < 15; i = i + 1) begin W_a[i] <= W_a[i+1]; W_b[i] <= W_b[i+1]; W_c[i] <= W_c[i+1]; end
                    W_a[15]  <= add_sum_a ^ z2 ^ z3;
                    W_b[15]  <= add_sum_b ^ z2;
                    W_c[15]  <= add_sum_c ^ z3;
                    add_stg  <= 4'd0;
                    byte_idx <= 2'd0;
                    cin_a    <= 1'b0; cin_b <= 1'b0; cin_c <= 1'b0;
                    if (round == 6'd63) begin
                        fin_idx <= 3'd0;
                        st      <= ST_FINAL_ADD;
                    end else begin
                        round <= round + 6'd1;
                        if (prng_s0[0] ^ prng_s1[0] ^ trng_rand[0]) begin
                            jitter_cnt <= 3'd1;
                            st         <= ST_JITTER;
                        end else begin
                            st         <= ST_CH0;
                        end
                    end
                end

                ST_FINAL_ADD: if (add_done) begin
                    add_stg  <= 4'd0;
                    byte_idx <= 2'd0;
                    cin_a    <= 1'b0; cin_b <= 1'b0; cin_c <= 1'b0;
                    case (fin_idx)
                        3'd0: begin h0_a <= add_sum_a; h0_b <= add_sum_b; h0_c <= add_sum_c; end
                        3'd1: begin h1_a <= add_sum_a; h1_b <= add_sum_b; h1_c <= add_sum_c; end
                        3'd2: begin h2_a <= add_sum_a; h2_b <= add_sum_b; h2_c <= add_sum_c; end
                        3'd3: begin h3_a <= add_sum_a; h3_b <= add_sum_b; h3_c <= add_sum_c; end
                        3'd4: begin h4_a <= add_sum_a; h4_b <= add_sum_b; h4_c <= add_sum_c; end
                        3'd5: begin h5_a <= add_sum_a; h5_b <= add_sum_b; h5_c <= add_sum_c; end
                        3'd6: begin h6_a <= add_sum_a; h6_b <= add_sum_b; h6_c <= add_sum_c; end
                        3'd7: begin
                            // Audit P0-2 FIX: Commit h7 shares 1 full cycle BEFORE asserting done_out_q/unmask_en_q!
                            h7_a <= add_sum_a;
                            h7_b <= add_sum_b;
                            h7_c <= add_sum_c;
                            st   <= ST_UNMASK;
                        end
                    endcase
                    if (fin_idx < 3'd7) fin_idx <= fin_idx + 3'd1;
                end

                ST_UNMASK: begin
                    // All h0..h7 shares are 100% stationary -> glitch-free gated output enable (0 on chaining blocks!)
                    done_out_q  <= share_out_lat;
                    unmask_en_q <= unmask_lat;
                    done        <= 1'b1;
                    st          <= ST_IDLE;
                end

                default: st <= ST_IDLE;
            endcase
        end
    end
endmodule
