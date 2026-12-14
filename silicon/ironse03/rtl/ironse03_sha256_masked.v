// ============================================================================
// IronSE-03 (Rev 3.6 Wave 9): 2nd-Order (d=2, 3-Share) Glitch-Extended
//                             Nibble-Serial 5-Bit Word-Streaming DOM SHA-256
// ============================================================================
// Security & Silicon Architecture:
//   1. TRUE 2ND-ORDER (d=2, 3-SHARE) GLITCH-EXTENDED DOM-INDEP MASKING:
//      Every secret bit x is split into 3 uniform Boolean shares x = a ^ b ^ c
//      across all 64 rounds, message schedule W[0..15], chaining state h0..h7,
//      working vars a..h, Ch, Maj, and Nibble-Serial 5-Bit Kogge-Stone SecAdd!
//      Each nonlinear AND uses a 9-term registered DOM-Indep multiplier with
//      3 independent fresh masks (m01, m02, m12) and strict register barriers
//      (formally proved 2-SNI / I=0 bits in formal/ironse03_ift.v!).
//   2. WAVE 9A WORD-SERIAL 32-BIT STREAMING LOAD (`blk_word_idx[3:0]`):
//      - W_a/b/c[0..14] are PURE 1-input shift registers (zero parallel-load
//        muxes on 1,440 FFs, zero 1,536-bit XOR wall, zero W_c==0 window!).
//      - Each word enters W[15] freshly 3-share masked with independent per-
//        cycle (z0, z1) entropy during the existing 16-cycle ST_LOAD_MASK!
//   3. WAVE 9B NIBBLE-SERIAL 5-BIT GLITCH-EXTENDED DOM KOGGE-STONE SECADD:
//      - 8 nibbles x 9 cycles (d=1, 2, 4) = 72 constant-time cycles per 32-bit
//        masked addition -> 44% smaller DOM multipliers & 8x lower peak dI/dt!
//   4. WAVE 9C SHARED 3-SHARE IV/STATE REFRESH:
//      - Single shared 32-bit refresh mux/XOR for h0..h7 & a..h during load!
//   5. ZERO ACTIVE SHARE RECOMBINATION:
//      - `digest_a/b/c` strictly gated by registered `done_out_q` (0 on
//        intermediate HMAC IPAD/OPAD chaining passes!).
//      - Public `digest` strictly gated by registered `unmask_en_q` after
//        1-cycle stationary ST_UNMASK barrier.
// ============================================================================
`timescale 1ns/1ps

module ironse03_sha256_masked (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         wipe,
    input  wire         start,
    input  wire         init_iv,      // 1 = FIPS 180-4 IV (freshly 3-shared), 0 = chain 3-share h0..h7
    input  wire         share_out_en, // 0 on S_IPAD/S_OPAD chaining blocks (ZERO output toggle!)
    input  wire         unmask_en,    // 1 ONLY when caller needs public recombined `digest`!
    output wire [3:0]   blk_word_idx, // Word index 0..15 (MSB word 0 first) during ST_LOAD_MASK
    input  wire [31:0]  blk_word_a,   // Share A of 32-bit input word blk_word_idx
    input  wire [31:0]  blk_word_b,   // Share B of 32-bit input word blk_word_idx
    input  wire [31:0]  blk_word_c,   // Share C of 32-bit input word blk_word_idx (a^b^c == word)
    input  wire [31:0]  trng_rand,    // Live 32-bit TRNG entropy stream
    input  wire [2:0]   jitter_bits,  // TRNG start jitter (0..7 cycles)
    output wire [255:0] digest_a,     // Share A of 256-bit digest (gated by done_out_q!)
    output wire [255:0] digest_b,     // Share B of 256-bit digest (pure Share B!)
    output wire [255:0] digest_c,     // Share C of 256-bit digest (pure Share C!)
    output wire [255:0] digest,       // Gated public digest driven by registered unmask_en_q
    output reg          done,
    output wire         busy
);

    function [31:0] rotr32;
        input [31:0] x; input [4:0] n;
        begin rotr32 = (x >> n) | (x << (6'd32 - {1'b0, n})); end
    endfunction

    function [3:0] sel_nib;
        input [31:0] w; input [2:0] n;
        begin
            case (n)
                3'd0:    sel_nib = w[3:0];
                3'd1:    sel_nib = w[7:4];
                3'd2:    sel_nib = w[11:8];
                3'd3:    sel_nib = w[15:12];
                3'd4:    sel_nib = w[19:16];
                3'd5:    sel_nib = w[23:20];
                3'd6:    sel_nib = w[27:24];
                default: sel_nib = w[31:28];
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
    //   Supplies 4 disjoint 32-bit fresh mask streams (z0, z1, z2, z3):
    //     - z0[14:0] -> 3x5-bit masks (m01, m02, m12) for DOM multiplier d0
    //     - z1[14:0] -> 3x5-bit masks (m01, m02, m12) for DOM multiplier d1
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
    // 3-Share (d=2) Masked State & Pure-Shift Message Schedule (W[0..15])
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
    // Wave 9B: Nibble-Serial 5-Bit Glitch-Extended 2nd-Order (d=2) DOM-Indep
    //          Kogge-Stone SecAdd (44% smaller DOM multipliers, 8x lower dI/dt!)
    //   Stages: 0/1 (init G0/P0), 2/3 (d=1), 4/5 (d=2), 6/7 (d=4), 8 (commit)
    //   8 nibbles x 9 cycles = 72 constant-time cycles per 32-bit masked add!
    // ------------------------------------------------------------------------
    (* keep = "true", dont_touch = "true" *) reg [4:0] d0_00, d0_01, d0_02;
    (* keep = "true", dont_touch = "true" *) reg [4:0] d0_10, d0_11, d0_12;
    (* keep = "true", dont_touch = "true" *) reg [4:0] d0_20, d0_21, d0_22;

    (* keep = "true", dont_touch = "true" *) reg [4:0] d1_00, d1_01, d1_02;
    (* keep = "true", dont_touch = "true" *) reg [4:0] d1_10, d1_11, d1_12;
    (* keep = "true", dont_touch = "true" *) reg [4:0] d1_20, d1_21, d1_22;

    wire [4:0] dom0_a = d0_00 ^ d0_01 ^ d0_02;
    wire [4:0] dom0_b = d0_10 ^ d0_11 ^ d0_12;
    wire [4:0] dom0_c = d0_20 ^ d0_21 ^ d0_22;

    wire [4:0] dom1_a = d1_00 ^ d1_01 ^ d1_02;
    wire [4:0] dom1_b = d1_10 ^ d1_11 ^ d1_12;
    wire [4:0] dom1_c = d1_20 ^ d1_21 ^ d1_22;

    reg [3:0]  add_stg;  // 0..8 (8 = nibble sum & cout ready!)
    reg [2:0]  nib_idx;  // 0..7 (LSB nibble first)
    reg        cin_a, cin_b, cin_c;
    reg [27:0] add_acc_a, add_acc_b, add_acc_c;
    reg [4:0]  add_p0_a, add_p0_b, add_p0_c;
    (* keep = "true", dont_touch = "true" *) reg [4:0] ks_g_a, ks_g_b, ks_g_c;
    (* keep = "true", dont_touch = "true" *) reg [4:0] ks_p_a, ks_p_b, ks_p_c;

    reg [4:0] ks_g_sh_a, ks_g_sh_b, ks_g_sh_c;
    reg [4:0] ks_p_sh_a, ks_p_sh_b, ks_p_sh_c;
    always @(*) begin
        case (add_stg)
            4'd2: begin // d=1
                ks_g_sh_a = {ks_g_a[3:0], 1'b0}; ks_g_sh_b = {ks_g_b[3:0], 1'b0}; ks_g_sh_c = {ks_g_c[3:0], 1'b0};
                ks_p_sh_a = {ks_p_a[3:0], 1'b0}; ks_p_sh_b = {ks_p_b[3:0], 1'b0}; ks_p_sh_c = {ks_p_c[3:0], 1'b0};
            end
            4'd4: begin // d=2
                ks_g_sh_a = {ks_g_a[2:0], 2'b0}; ks_g_sh_b = {ks_g_b[2:0], 2'b0}; ks_g_sh_c = {ks_g_c[2:0], 2'b0};
                ks_p_sh_a = {ks_p_a[2:0], 2'b0}; ks_p_sh_b = {ks_p_b[2:0], 2'b0}; ks_p_sh_c = {ks_p_c[2:0], 2'b0};
            end
            default: begin // d=4 (add_stg == 6) -> computes final carry-out ks_g[4]
                ks_g_sh_a = {ks_g_a[0], 4'd0};   ks_g_sh_b = {ks_g_b[0], 4'd0};   ks_g_sh_c = {ks_g_c[0], 4'd0};
                ks_p_sh_a = 5'd0;                ks_p_sh_b = 5'd0;                ks_p_sh_c = 5'd0;
            end
        endcase
    end

    wire [3:0]  nib_sum_a = add_p0_a[4:1] ^ ks_g_a[3:0];
    wire [3:0]  nib_sum_b = add_p0_b[4:1] ^ ks_g_b[3:0];
    wire [3:0]  nib_sum_c = add_p0_c[4:1] ^ ks_g_c[3:0];
    wire [31:0] add_sum_a = {nib_sum_a, add_acc_a};
    wire [31:0] add_sum_b = {nib_sum_b, add_acc_b};
    wire [31:0] add_sum_c = {nib_sum_c, add_acc_c};
    wire        add_done  = (add_stg == 4'd8) && (nib_idx == 3'd7);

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
    localparam [4:0] ST_UNMASK     = 5'd19;

    reg [4:0]  st;
    reg [5:0]  round;
    reg [3:0]  load_idx;
    reg [2:0]  jitter_cnt;
    reg [2:0]  fin_idx;
    reg        init_iv_lat;
    reg        share_out_lat;
    reg        unmask_lat;
    reg [31:0] t1_a, t1_b, t1_c;
    reg [31:0] tmp_a, tmp_b, tmp_c;

    assign busy         = (st != ST_IDLE);
    assign blk_word_idx = load_idx;

    // Wave 9C+9E: Single shared 8-way 96-bit h0..h7 mux for BOTH ST_LOAD_MASK and ST_FINAL_ADD!
    wire [2:0] h_sel = (st == ST_LOAD_MASK) ? load_idx[2:0] : fin_idx;
    reg [31:0] cur_ha, cur_hb, cur_hc, iv_const;
    always @(*) begin
        case (h_sel)
            3'd0: begin cur_ha = h0_a; cur_hb = h0_b; cur_hc = h0_c; iv_const = 32'h6a09e667; end
            3'd1: begin cur_ha = h1_a; cur_hb = h1_b; cur_hc = h1_c; iv_const = 32'hbb67ae85; end
            3'd2: begin cur_ha = h2_a; cur_hb = h2_b; cur_hc = h2_c; iv_const = 32'h3c6ef372; end
            3'd3: begin cur_ha = h3_a; cur_hb = h3_b; cur_hc = h3_c; iv_const = 32'ha54ff53a; end
            3'd4: begin cur_ha = h4_a; cur_hb = h4_b; cur_hc = h4_c; iv_const = 32'h510e527f; end
            3'd5: begin cur_ha = h5_a; cur_hb = h5_b; cur_hc = h5_c; iv_const = 32'h9b05688c; end
            3'd6: begin cur_ha = h6_a; cur_hb = h6_b; cur_hc = h6_c; iv_const = 32'h1f83d9ab; end
            default: begin cur_ha = h7_a; cur_hb = h7_b; cur_hc = h7_c; iv_const = 32'h5be0cd19; end
        endcase
    end
    wire [31:0] ref_ha = (init_iv_lat ? iv_const : cur_ha) ^ z2 ^ z3;
    wire [31:0] ref_hb = (init_iv_lat ? 32'd0    : cur_hb) ^ z2;
    wire [31:0] ref_hc = (init_iv_lat ? 32'd0    : cur_hc) ^ z3;

    // Wave 9E: Shared 3-share post-addition refresh (1 XOR tree instead of 10!)
    wire [31:0] add_ref_a = add_sum_a ^ z2 ^ z3;
    wire [31:0] add_ref_b = add_sum_b ^ z2;
    wire [31:0] add_ref_c = add_sum_c ^ z3;

    // Wave 9E: Unified op_x/op_y feeding SecAdd, Ch, AND Maj (eliminates ALL 18 extra sel_nib muxes!)
    reg [31:0] op_xa, op_xb, op_xc;
    reg [31:0] op_ya, op_yb, op_yc;
    wire [31:0] kv = k_rom(round);
    always @(*) begin
        op_xa = 32'd0; op_xb = 32'd0; op_xc = 32'd0;
        op_ya = 32'd0; op_yb = 32'd0; op_yc = 32'd0;
        case (st)
            ST_CH0:        begin op_xa = e_a;    op_xb = e_b;    op_xc = e_c;    op_ya = f_a ^ g_a;       op_yb = f_b ^ g_b; op_yc = f_c ^ g_c; end
            ST_CH1:        begin op_xa = g_a;    op_xb = g_b;    op_xc = g_c;    end
            ST_MAJ0:       begin op_xa = a_a;    op_xb = a_b;    op_xc = a_c;    op_ya = b_a;             op_yb = b_b;       op_yc = b_c;       end
            ST_MAJ1:       begin op_xa = c_a;    op_xb = c_b;    op_xc = c_c;    op_ya = a_a ^ b_a;       op_yb = a_b ^ b_b; op_yc = a_c ^ b_c; end
            ST_ADD_H_S1:   begin op_xa = h_a;    op_xb = h_b;    op_xc = h_c;    op_ya = S1_a;            op_yb = S1_b;      op_yc = S1_c;      end
            ST_ADD_T1_CH:  begin op_xa = t1_a;   op_xb = t1_b;   op_xc = t1_c;   op_ya = tmp_a;           op_yb = tmp_b;     op_yc = tmp_c;     end
            ST_ADD_T1_K:   begin op_xa = t1_a;   op_xb = t1_b;   op_xc = t1_c;   op_ya = kv ^ z2 ^ z3;    op_yb = z2;        op_yc = z3;        end
            ST_ADD_T1_W:   begin op_xa = t1_a;   op_xb = t1_b;   op_xc = t1_c;   op_ya = W_a[0];          op_yb = W_b[0];    op_yc = W_c[0];    end
            ST_ADD_E_NEXT: begin op_xa = d_a;    op_xb = d_b;    op_xc = d_c;    op_ya = t1_a;            op_yb = t1_b;      op_yc = t1_c;      end
            ST_ADD_S0_MAJ: begin op_xa = S0_a;   op_xb = S0_b;   op_xc = S0_c;   op_ya = tmp_a;           op_yb = tmp_b;     op_yc = tmp_c;     end
            ST_ADD_A_NEXT: begin op_xa = t1_a;   op_xb = t1_b;   op_xc = t1_c;   op_ya = tmp_a;           op_yb = tmp_b;     op_yc = tmp_c;     end
            ST_ADD_W1:     begin op_xa = W_a[0]; op_xb = W_b[0]; op_xc = W_c[0]; op_ya = s0_w_a;          op_yb = s0_w_b;    op_yc = s0_w_c;    end
            ST_ADD_W2:     begin op_xa = tmp_a;  op_xb = tmp_b;  op_xc = tmp_c;  op_ya = W_a[9];          op_yb = W_b[9];    op_yc = W_c[9];    end
            ST_ADD_W3:     begin op_xa = tmp_a;  op_xb = tmp_b;  op_xc = tmp_c;  op_ya = s1_w_a;          op_yb = s1_w_b;    op_yc = s1_w_c;    end
            ST_FINAL_ADD: begin
                op_xa = cur_ha; op_xb = cur_hb; op_xc = cur_hc;
                case (fin_idx)
                    3'd0: begin op_ya = a_a; op_yb = a_b; op_yc = a_c; end
                    3'd1: begin op_ya = b_a; op_yb = b_b; op_yc = b_c; end
                    3'd2: begin op_ya = c_a; op_yb = c_b; op_yc = c_c; end
                    3'd3: begin op_ya = d_a; op_yb = d_b; op_yc = d_c; end
                    3'd4: begin op_ya = e_a; op_yb = e_b; op_yc = e_c; end
                    3'd5: begin op_ya = f_a; op_yb = f_b; op_yc = f_c; end
                    3'd6: begin op_ya = g_a; op_yb = g_b; op_yc = g_c; end
                    3'd7: begin op_ya = h_a; op_yb = h_b; op_yc = h_c; end
                endcase
            end
            default: ;
        endcase
    end

    // Single set of 6 nibble slices (shared across SecAdd, Ch, and Maj!)
    wire [3:0] nx_a = sel_nib(op_xa, nib_idx);
    wire [3:0] nx_b = sel_nib(op_xb, nib_idx);
    wire [3:0] nx_c = sel_nib(op_xc, nib_idx);
    wire [3:0] ny_a = sel_nib(op_ya, nib_idx);
    wire [3:0] ny_b = sel_nib(op_yb, nib_idx);
    wire [3:0] ny_c = sel_nib(op_yc, nib_idx);

    wire in_add_state = (st == ST_ADD_H_S1)   || (st == ST_ADD_T1_CH)  ||
                        (st == ST_ADD_T1_K)   || (st == ST_ADD_T1_W)   ||
                        (st == ST_ADD_E_NEXT) || (st == ST_ADD_S0_MAJ) ||
                        (st == ST_ADD_A_NEXT) || (st == ST_ADD_W1)     ||
                        (st == ST_ADD_W2)     || (st == ST_ADD_W3)     ||
                        (st == ST_FINAL_ADD);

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
            nib_idx       <= 3'd0;
            cin_a         <= 1'b0; cin_b <= 1'b0; cin_c <= 1'b0;
            add_acc_a     <= 28'd0; add_acc_b <= 28'd0; add_acc_c <= 28'd0;
            init_iv_lat   <= 1'b0;
            share_out_lat <= 1'b0;
            unmask_lat    <= 1'b0;
            done_out_q    <= 1'b0;
            unmask_en_q   <= 1'b0;
            done          <= 1'b0;
            if (!rst_n) begin
                prng_s0   <= 64'hA5C3_96F0_5A3C_690F;
                prng_s1   <= 64'h3C5A_F096_C3A5_0F69;
            end else begin
                prng_s0   <= prng0_nxt;
                prng_s1   <= prng1_nxt;
            end
            decoy_reg     <= 32'd0;
            d0_00 <= 5'd0; d0_01 <= 5'd0; d0_02 <= 5'd0;
            d0_10 <= 5'd0; d0_11 <= 5'd0; d0_12 <= 5'd0;
            d0_20 <= 5'd0; d0_21 <= 5'd0; d0_22 <= 5'd0;
            d1_00 <= 5'd0; d1_01 <= 5'd0; d1_02 <= 5'd0;
            d1_10 <= 5'd0; d1_11 <= 5'd0; d1_12 <= 5'd0;
            d1_20 <= 5'd0; d1_21 <= 5'd0; d1_22 <= 5'd0;
            add_p0_a <= 5'd0; add_p0_b <= 5'd0; add_p0_c <= 5'd0;
            ks_g_a   <= 5'd0; ks_g_b   <= 5'd0; ks_g_c   <= 5'd0;
            ks_p_a   <= 5'd0; ks_p_b   <= 5'd0; ks_p_c   <= 5'd0;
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
            // Strictly non-DOM PRNG bits (zero overlap with z0[14:0]/z1[14:0]!)
            decoy_reg <= decoy_reg ^ {z0[31:16], z1[31:16]};

            // Nibble-Serial 5-Bit Glitch-Extended 2nd-Order (d=2) DOM Kogge-Stone SecAdd
            if (in_add_state) begin
                if (add_stg == 4'd0) begin
                    add_p0_a <= {nx_a ^ ny_a, 1'b0};
                    add_p0_b <= {nx_b ^ ny_b, 1'b0};
                    add_p0_c <= {nx_c ^ ny_c, 1'b0};
                    d0_00    <= { nx_a & ny_a,               cin_a  };
                    d0_01    <= {(nx_a & ny_b) ^ z0[3:0],    z0[4]  };
                    d0_02    <= {(nx_a & ny_c) ^ z0[8:5],    z0[9]  };
                    d0_10    <= {(nx_b & ny_a) ^ z0[3:0],    z0[4]  };
                    d0_11    <= { nx_b & ny_b,               cin_b  };
                    d0_12    <= {(nx_b & ny_c) ^ z0[13:10],  z0[14] };
                    d0_20    <= {(nx_c & ny_a) ^ z0[8:5],    z0[9]  };
                    d0_21    <= {(nx_c & ny_b) ^ z0[13:10],  z0[14] };
                    d0_22    <= { nx_c & ny_c,               cin_c  };
                    add_stg  <= 4'd1;
                end else if (add_stg == 4'd1) begin
                    ks_g_a  <= dom0_a;
                    ks_g_b  <= dom0_b;
                    ks_g_c  <= dom0_c;
                    ks_p_a  <= add_p0_a;
                    ks_p_b  <= add_p0_b;
                    ks_p_c  <= add_p0_c;
                    add_stg <= 4'd2;
                end else if (add_stg < 4'd8 && add_stg[0] == 1'b0) begin
                    // Even cycles 2,4,6: 9-term DOM-Indep ANDs strictly on REGISTERED ks_p & ks_g!
                    d0_00   <=  ks_p_a & ks_g_sh_a;
                    d0_01   <= (ks_p_a & ks_g_sh_b) ^ z0[4:0];
                    d0_02   <= (ks_p_a & ks_g_sh_c) ^ z0[9:5];
                    d0_10   <= (ks_p_b & ks_g_sh_a) ^ z0[4:0];
                    d0_11   <=  ks_p_b & ks_g_sh_b;
                    d0_12   <= (ks_p_b & ks_g_sh_c) ^ z0[14:10];
                    d0_20   <= (ks_p_c & ks_g_sh_a) ^ z0[9:5];
                    d0_21   <= (ks_p_c & ks_g_sh_b) ^ z0[14:10];
                    d0_22   <=  ks_p_c & ks_g_sh_c;

                    d1_00   <=  ks_p_a & ks_p_sh_a;
                    d1_01   <= (ks_p_a & ks_p_sh_b) ^ z1[4:0];
                    d1_02   <= (ks_p_a & ks_p_sh_c) ^ z1[9:5];
                    d1_10   <= (ks_p_b & ks_p_sh_a) ^ z1[4:0];
                    d1_11   <=  ks_p_b & ks_p_sh_b;
                    d1_12   <= (ks_p_b & ks_p_sh_c) ^ z1[14:10];
                    d1_20   <= (ks_p_c & ks_p_sh_a) ^ z1[9:5];
                    d1_21   <= (ks_p_c & ks_p_sh_b) ^ z1[14:10];
                    d1_22   <=  ks_p_c & ks_p_sh_c;
                    add_stg <= add_stg + 4'd1;
                end else if (add_stg < 4'd8) begin
                    // Odd cycles 3,5,7: Register barrier! Intra-domain compression ONLY!
                    ks_g_a  <= ks_g_a ^ dom0_a;
                    ks_g_b  <= ks_g_b ^ dom0_b;
                    ks_g_c  <= ks_g_c ^ dom0_c;
                    ks_p_a  <= dom1_a;
                    ks_p_b  <= dom1_b;
                    ks_p_c  <= dom1_c;
                    add_stg <= add_stg + 4'd1;
                end else if (nib_idx < 3'd7) begin
                    // Stage 8 for nibbles 0..6: shift sum nibble in, propagate 3-share carry!
                    add_acc_a <= {nib_sum_a, add_acc_a[27:4]};
                    add_acc_b <= {nib_sum_b, add_acc_b[27:4]};
                    add_acc_c <= {nib_sum_c, add_acc_c[27:4]};
                    cin_a     <= ks_g_a[4];
                    cin_b     <= ks_g_b[4];
                    cin_c     <= ks_g_c[4];
                    nib_idx   <= nib_idx + 3'd1;
                    add_stg   <= 4'd0;
                end
            end

            case (st)
                ST_IDLE: if (start) begin
                    init_iv_lat   <= init_iv;
                    share_out_lat <= share_out_en;
                    unmask_lat    <= unmask_en;
                    done_out_q    <= 1'b0;
                    unmask_en_q   <= 1'b0;
                    load_idx      <= 4'd0;
                    round         <= 6'd0;
                    add_stg       <= 4'd0;
                    nib_idx       <= 3'd0;
                    cin_a         <= 1'b0; cin_b <= 1'b0; cin_c <= 1'b0;
                    jitter_cnt    <= jitter_bits;
                    st            <= ST_LOAD_MASK;
                end

                ST_LOAD_MASK: begin
                    // Wave 9A: Pure 1-word/cycle shift load into W[15] (ZERO W[0..14] parallel muxes!)
                    for (i = 0; i < 15; i = i + 1) begin
                        W_a[i] <= W_a[i+1];
                        W_b[i] <= W_b[i+1];
                        W_c[i] <= W_c[i+1];
                    end
                    W_a[15] <= blk_word_a ^ z0 ^ z1;
                    W_b[15] <= blk_word_b ^ z0;
                    W_c[15] <= blk_word_c ^ z1;
                    // Wave 9C: Shared 3-share IV/state refresh across load_idx 0..7!
                    if (!load_idx[3]) begin
                        case (load_idx[2:0])
                            3'd0: begin h0_a <= ref_ha; h0_b <= ref_hb; h0_c <= ref_hc; a_a <= ref_ha; a_b <= ref_hb; a_c <= ref_hc; end
                            3'd1: begin h1_a <= ref_ha; h1_b <= ref_hb; h1_c <= ref_hc; b_a <= ref_ha; b_b <= ref_hb; b_c <= ref_hc; end
                            3'd2: begin h2_a <= ref_ha; h2_b <= ref_hb; h2_c <= ref_hc; c_a <= ref_ha; c_b <= ref_hb; c_c <= ref_hc; end
                            3'd3: begin h3_a <= ref_ha; h3_b <= ref_hb; h3_c <= ref_hc; d_a <= ref_ha; d_b <= ref_hb; d_c <= ref_hc; end
                            3'd4: begin h4_a <= ref_ha; h4_b <= ref_hb; h4_c <= ref_hc; e_a <= ref_ha; e_b <= ref_hb; e_c <= ref_hc; end
                            3'd5: begin h5_a <= ref_ha; h5_b <= ref_hb; h5_c <= ref_hc; f_a <= ref_ha; f_b <= ref_hb; f_c <= ref_hc; end
                            3'd6: begin h6_a <= ref_ha; h6_b <= ref_hb; h6_c <= ref_hc; g_a <= ref_ha; g_b <= ref_hb; g_c <= ref_hc; end
                            3'd7: begin h7_a <= ref_ha; h7_b <= ref_hb; h7_c <= ref_hc; h_a <= ref_ha; h_b <= ref_hb; h_c <= ref_hc; end
                        endcase
                    end
                    if (load_idx == 4'd15) begin
                        nib_idx <= 3'd0;
                        st <= (jitter_cnt != 3'd0) ? ST_JITTER : ST_CH0;
                    end else begin
                        load_idx <= load_idx + 4'd1;
                    end
                end

                ST_JITTER: begin
                    if (jitter_cnt <= 3'd1) begin jitter_cnt <= 3'd0; nib_idx <= 3'd0; st <= ST_CH0; end
                    else jitter_cnt <= jitter_cnt - 3'd1;
                end

                // Nibble-Serial 4-Bit 2nd-Order DOM Ch(e,f,g) -> tmp_a/b/c (reuses shared nx/ny!)
                ST_CH0: begin
                    d0_00 <= {1'b0,  nx_a & ny_a};
                    d0_01 <= {1'b0, (nx_a & ny_b) ^ z0[3:0]};
                    d0_02 <= {1'b0, (nx_a & ny_c) ^ z0[7:4]};
                    d0_10 <= {1'b0, (nx_b & ny_a) ^ z0[3:0]};
                    d0_11 <= {1'b0,  nx_b & ny_b};
                    d0_12 <= {1'b0, (nx_b & ny_c) ^ z0[11:8]};
                    d0_20 <= {1'b0, (nx_c & ny_a) ^ z0[7:4]};
                    d0_21 <= {1'b0, (nx_c & ny_b) ^ z0[11:8]};
                    d0_22 <= {1'b0,  nx_c & ny_c};
                    st    <= ST_CH1;
                end

                ST_CH1: begin
                    tmp_a <= {nx_a ^ dom0_a[3:0], tmp_a[31:4]};
                    tmp_b <= {nx_b ^ dom0_b[3:0], tmp_b[31:4]};
                    tmp_c <= {nx_c ^ dom0_c[3:0], tmp_c[31:4]};
                    if (nib_idx == 3'd7) begin
                        nib_idx <= 3'd0;
                        add_stg <= 4'd0;
                        cin_a   <= 1'b0; cin_b <= 1'b0; cin_c <= 1'b0;
                        st      <= ST_ADD_H_S1;
                    end else begin
                        nib_idx <= nib_idx + 3'd1;
                        st      <= ST_CH0;
                    end
                end

                ST_ADD_H_S1:   if (add_done) begin t1_a <= add_ref_a; t1_b <= add_ref_b; t1_c <= add_ref_c; add_stg <= 4'd0; nib_idx <= 3'd0; cin_a <= 1'b0; cin_b <= 1'b0; cin_c <= 1'b0; st <= ST_ADD_T1_CH;  end
                ST_ADD_T1_CH:  if (add_done) begin t1_a <= add_ref_a; t1_b <= add_ref_b; t1_c <= add_ref_c; add_stg <= 4'd0; nib_idx <= 3'd0; cin_a <= 1'b0; cin_b <= 1'b0; cin_c <= 1'b0; st <= ST_ADD_T1_K;   end
                ST_ADD_T1_K:   if (add_done) begin t1_a <= add_ref_a; t1_b <= add_ref_b; t1_c <= add_ref_c; add_stg <= 4'd0; nib_idx <= 3'd0; cin_a <= 1'b0; cin_b <= 1'b0; cin_c <= 1'b0; st <= ST_ADD_T1_W;   end
                ST_ADD_T1_W:   if (add_done) begin t1_a <= add_ref_a; t1_b <= add_ref_b; t1_c <= add_ref_c; add_stg <= 4'd0; nib_idx <= 3'd0; cin_a <= 1'b0; cin_b <= 1'b0; cin_c <= 1'b0; st <= ST_ADD_E_NEXT; end

                ST_ADD_E_NEXT: if (add_done) begin
                    h_a <= g_a;       h_b <= g_b;       h_c <= g_c;
                    g_a <= f_a;       g_b <= f_b;       g_c <= f_c;
                    f_a <= e_a;       f_b <= e_b;       f_c <= e_c;
                    e_a <= add_ref_a; e_b <= add_ref_b; e_c <= add_ref_c;
                    add_stg <= 4'd0; nib_idx <= 3'd0; cin_a <= 1'b0; cin_b <= 1'b0; cin_c <= 1'b0;
                    st <= ST_MAJ0;
                end

                // Nibble-Serial 4-Bit 2nd-Order DOM Maj(a,b,c) -> tmp_a/b/c (reuses shared nx/ny!)
                ST_MAJ0: begin
                    d0_00 <= {1'b0,  nx_a & ny_a};
                    d0_01 <= {1'b0, (nx_a & ny_b) ^ z0[3:0]};
                    d0_02 <= {1'b0, (nx_a & ny_c) ^ z0[7:4]};
                    d0_10 <= {1'b0, (nx_b & ny_a) ^ z0[3:0]};
                    d0_11 <= {1'b0,  nx_b & ny_b};
                    d0_12 <= {1'b0, (nx_b & ny_c) ^ z0[11:8]};
                    d0_20 <= {1'b0, (nx_c & ny_a) ^ z0[7:4]};
                    d0_21 <= {1'b0, (nx_c & ny_b) ^ z0[11:8]};
                    d0_22 <= {1'b0,  nx_c & ny_c};
                    st    <= ST_MAJ1;
                end

                ST_MAJ1: begin
                    add_p0_a[3:0] <= dom0_a[3:0];
                    add_p0_b[3:0] <= dom0_b[3:0];
                    add_p0_c[3:0] <= dom0_c[3:0];
                    d0_00 <= {1'b0,  nx_a & ny_a};
                    d0_01 <= {1'b0, (nx_a & ny_b) ^ z0[3:0]};
                    d0_02 <= {1'b0, (nx_a & ny_c) ^ z0[7:4]};
                    d0_10 <= {1'b0, (nx_b & ny_a) ^ z0[3:0]};
                    d0_11 <= {1'b0,  nx_b & ny_b};
                    d0_12 <= {1'b0, (nx_b & ny_c) ^ z0[11:8]};
                    d0_20 <= {1'b0, (nx_c & ny_a) ^ z0[7:4]};
                    d0_21 <= {1'b0, (nx_c & ny_b) ^ z0[11:8]};
                    d0_22 <= {1'b0,  nx_c & ny_c};
                    st    <= ST_MAJ2;
                end

                ST_MAJ2: begin
                    tmp_a <= {add_p0_a[3:0] ^ dom0_a[3:0], tmp_a[31:4]};
                    tmp_b <= {add_p0_b[3:0] ^ dom0_b[3:0], tmp_b[31:4]};
                    tmp_c <= {add_p0_c[3:0] ^ dom0_c[3:0], tmp_c[31:4]};
                    if (nib_idx == 3'd7) begin
                        nib_idx <= 3'd0;
                        add_stg <= 4'd0;
                        cin_a   <= 1'b0; cin_b <= 1'b0; cin_c <= 1'b0;
                        st      <= ST_ADD_S0_MAJ;
                    end else begin
                        nib_idx <= nib_idx + 3'd1;
                        st      <= ST_MAJ0;
                    end
                end

                ST_ADD_S0_MAJ: if (add_done) begin tmp_a <= add_ref_a; tmp_b <= add_ref_b; tmp_c <= add_ref_c; add_stg <= 4'd0; nib_idx <= 3'd0; cin_a <= 1'b0; cin_b <= 1'b0; cin_c <= 1'b0; st <= ST_ADD_A_NEXT; end

                ST_ADD_A_NEXT: if (add_done) begin
                    d_a <= c_a;       d_b <= c_b;       d_c <= c_c;
                    c_a <= b_a;       c_b <= b_b;       c_c <= b_c;
                    b_a <= a_a;       b_b <= a_b;       b_c <= a_c;
                    a_a <= add_ref_a; a_b <= add_ref_b; a_c <= add_ref_c;
                    add_stg <= 4'd0; nib_idx <= 3'd0; cin_a <= 1'b0; cin_b <= 1'b0; cin_c <= 1'b0;
                    st <= ST_ADD_W1;
                end

                ST_ADD_W1:     if (add_done) begin tmp_a <= add_ref_a; tmp_b <= add_ref_b; tmp_c <= add_ref_c; add_stg <= 4'd0; nib_idx <= 3'd0; cin_a <= 1'b0; cin_b <= 1'b0; cin_c <= 1'b0; st <= ST_ADD_W2;     end
                ST_ADD_W2:     if (add_done) begin tmp_a <= add_ref_a; tmp_b <= add_ref_b; tmp_c <= add_ref_c; add_stg <= 4'd0; nib_idx <= 3'd0; cin_a <= 1'b0; cin_b <= 1'b0; cin_c <= 1'b0; st <= ST_ADD_W3;     end

                ST_ADD_W3: if (add_done) begin
                    for (i = 0; i < 15; i = i + 1) begin W_a[i] <= W_a[i+1]; W_b[i] <= W_b[i+1]; W_c[i] <= W_c[i+1]; end
                    W_a[15]  <= add_ref_a;
                    W_b[15]  <= add_ref_b;
                    W_c[15]  <= add_ref_c;
                    add_stg  <= 4'd0;
                    nib_idx  <= 3'd0;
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
                    nib_idx  <= 3'd0;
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
                            h7_a <= add_sum_a;
                            h7_b <= add_sum_b;
                            h7_c <= add_sum_c;
                            st   <= ST_UNMASK;
                        end
                    endcase
                    if (fin_idx < 3'd7) fin_idx <= fin_idx + 3'd1;
                end

                ST_UNMASK: begin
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
