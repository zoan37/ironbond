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

module ironse03_sha256_masked #(
    parameter integer UNMASK_256 = 1 // 1 = full 256-bit public digest; 0 = word-serial unmask in u_hmac
)(
    input  wire         clk,
    input  wire         rst_n,
    input  wire         wipe,
    input  wire         start,
    input  wire         init_iv,      // 1 = FIPS 180-4 IV (freshly 3-shared), 0 = chain 3-share h0..h7
    input  wire         share_out_en, // 0 on S_IPAD/S_OPAD chaining blocks (ZERO output toggle!)
    input  wire         unmask_en,    // 1 ONLY when caller needs public recombined `digest`!
    output wire [3:0]   blk_word_idx, // Word index 0..15 (MSB word 0 first) during ST_LOAD_MASK
    output wire         blk_cap,      // 1 during 16-cycle ST_LOAD_CAP/ST_LOAD_MASK capture window (Wave 14)
    input  wire [31:0]  blk_word_a,   // Share A of 32-bit input word blk_word_idx
    input  wire [31:0]  blk_word_b,   // Share B of 32-bit input word blk_word_idx
    input  wire [31:0]  blk_word_c,   // Share C of 32-bit input word blk_word_idx (a^b^c == word)
    input  wire [31:0]  trng_rand,    // Live 32-bit TRNG entropy stream
    input  wire [2:0]   jitter_bits,  // TRNG start jitter (0..7 cycles)
    output wire [255:0] digest_a,     // Share A of 256-bit digest (gated by done_out_q!)
    output wire [255:0] digest_b,     // Share B of 256-bit digest (pure Share B!)
    output wire [255:0] digest_c,     // Share C of 256-bit digest (pure Share C!)
    output wire [255:0] digest,       // Gated public digest driven by registered unmask_en_q
    output wire         fin_we,       // Wave 14H: 1 during ST_FINAL_ADD word commit when share_out_en=1
    output wire [2:0]   fin_idx_out,  // Wave 14H: word index 0..7 (H[7]..H[0]) during ST_FINAL_ADD
    output wire [31:0]  fin_w_a,      // Wave 14H: Share A final digest word
    output wire [31:0]  fin_w_b,      // Wave 14H: Share B final digest word
    output wire [31:0]  fin_w_c,      // Wave 14H: Share C final digest word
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
    wire [31:0] h7_a_w, h7_b_w, h7_c_w;
    wire [255:0] h_bus_a, h_bus_b, h_bus_c;
    reg [31:0] a_a, b_a, c_a, d_a, e_a, f_a, g_a, h_a;
    reg [31:0] a_b, b_b, c_b, d_b, e_b, f_b, g_b, h_b;
    reg [31:0] a_c, b_c, c_c, d_c, e_c, f_c, g_c, h_c;
`ifdef FPGA_TARGET
    // Wave 14H+14I: 12 Gowin SDPX9B BSRAMs for ALL of W_a/W_b/W_c[15..0] (-1,536 DFFs & -1,440 pt_luts!)
    wire [31:0] w14_a, w9_a, w1_a, w0_a;
    wire [31:0] w14_b, w9_b, w1_b, w0_b;
    wire [31:0] w14_c, w9_c, w1_c, w0_c;
`else
    reg [31:0] W_a [0:15];
    reg [31:0] W_b [0:15];
    reg [31:0] W_c [0:15];
    wire [31:0] w0_a = W_a[0], w1_a = W_a[1], w9_a = W_a[9], w14_a = W_a[14];
    wire [31:0] w0_b = W_b[0], w1_b = W_b[1], w9_b = W_b[9], w14_b = W_b[14];
    wire [31:0] w0_c = W_c[0], w1_c = W_c[1], w9_c = W_c[9], w14_c = W_c[14];
`endif

    // Linear round functions (independent per share — zero cross-domain mixing!)
    wire [31:0] S1_a   = rotr32(e_a, 5'd6)  ^ rotr32(e_a, 5'd11) ^ rotr32(e_a, 5'd25);
    wire [31:0] S1_b   = rotr32(e_b, 5'd6)  ^ rotr32(e_b, 5'd11) ^ rotr32(e_b, 5'd25);
    wire [31:0] S1_c   = rotr32(e_c, 5'd6)  ^ rotr32(e_c, 5'd11) ^ rotr32(e_c, 5'd25);
    wire [31:0] S0_a   = rotr32(a_a, 5'd2)  ^ rotr32(a_a, 5'd13) ^ rotr32(a_a, 5'd22);
    wire [31:0] S0_b   = rotr32(a_b, 5'd2)  ^ rotr32(a_b, 5'd13) ^ rotr32(a_b, 5'd22);
    wire [31:0] S0_c   = rotr32(a_c, 5'd2)  ^ rotr32(a_c, 5'd13) ^ rotr32(a_c, 5'd22);
    wire [31:0] s0_w_a = rotr32(w1_a, 5'd7)  ^ rotr32(w1_a, 5'd18)  ^ (w1_a >> 3);
    wire [31:0] s0_w_b = rotr32(w1_b, 5'd7)  ^ rotr32(w1_b, 5'd18)  ^ (w1_b >> 3);
    wire [31:0] s0_w_c = rotr32(w1_c, 5'd7)  ^ rotr32(w1_c, 5'd18)  ^ (w1_c >> 3);
    wire [31:0] s1_w_a = rotr32(w14_a, 5'd17) ^ rotr32(w14_a, 5'd19) ^ (w14_a >> 10);
    wire [31:0] s1_w_b = rotr32(w14_b, 5'd17) ^ rotr32(w14_b, 5'd19) ^ (w14_b >> 10);
    wire [31:0] s1_w_c = rotr32(w14_c, 5'd17) ^ rotr32(w14_c, 5'd19) ^ (w14_c >> 10);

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
    localparam [4:0] ST_LOAD_CAP   = 5'd20;
    localparam [4:0] ST_LOAD_FLUSH = 5'd21;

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
    assign blk_cap      = (st == ST_LOAD_CAP || st == ST_LOAD_MASK);

    // Wave 12B: Cyclic right-shift H[0..7] & a..h eliminates BOTH 8:1x96b muxes + all 16 write decoders!
    // During ST_LOAD_MASK (load_idx=0..7), shift IV7..IV0 (or h7) into h0 & a; after 8 shifts, exact order!
    reg [31:0] iv_const;
    always @(*) begin
        case (load_idx[2:0])
            3'd0: iv_const = 32'h5be0cd19; // IV7
            3'd1: iv_const = 32'h1f83d9ab; // IV6
            3'd2: iv_const = 32'h9b05688c; // IV5
            3'd3: iv_const = 32'h510e527f; // IV4
            3'd4: iv_const = 32'ha54ff53a; // IV3
            3'd5: iv_const = 32'h3c6ef372; // IV2
            3'd6: iv_const = 32'hbb67ae85; // IV1
            default: iv_const = 32'h6a09e667; // IV0
        endcase
    end
    // Wave 13B+13C: Unified 1-input shift enables across W[0..15], h0..h7, and a..h (-1,248 FF mux collapse!)
    wire        do_h_load = (st == ST_LOAD_CAP) || (st == ST_LOAD_MASK && !load_idx[3]);
    wire        do_h_fin  = (st == ST_FINAL_ADD && add_done);
    wire        do_h_sh   = do_h_load || do_h_fin;
    wire        do_e_upd  = (st == ST_ADD_E_NEXT && add_done);
    wire        do_a_upd  = (st == ST_ADD_A_NEXT && add_done);
    wire        do_bcd_sh = do_h_sh || do_a_upd;
    wire        do_fgh_sh = do_h_sh || do_e_upd;
    wire        do_w_load = (st == ST_LOAD_MASK) || (st == ST_LOAD_FLUSH);
    wire        do_w_sh   = do_w_load || (st == ST_ADD_W3 && add_done);
    wire [31:0] add_ref_a = (do_w_load ? t1_a : add_sum_a) ^ z0 ^ z1;
    wire [31:0] add_ref_b = (do_w_load ? t1_b : add_sum_b) ^ z0;
    wire [31:0] add_ref_c = (do_w_load ? t1_c : add_sum_c) ^ z1;
    wire [31:0] ref_ha    = (init_iv_lat ? iv_const : h7_a_w) ^ z2 ^ z3;
    wire [31:0] ref_hb    = (init_iv_lat ? 32'd0    : h7_b_w) ^ z2;
    wire [31:0] ref_hc    = (init_iv_lat ? 32'd0    : h7_c_w) ^ z3;

    // Wave 12B: Strictly disjoint op_x / op_y + post-nibble kv masking (-3,000+ MUX2s, zero shared operands!)
    reg [31:0] op_xa, op_xb, op_xc;
    reg [31:0] op_ya, op_yb, op_yc;
`ifdef FPGA_TARGET
    // FPGA BSRAM ROM for SHA-256 K[0..63] (round updates >100 cycles before ST_T1_A -> 1 SPX9 BSRAM, ~-450 LUT4s!)
    (* ram_style = "block" *) reg [31:0] k_mem [0:63];
    initial begin
        k_mem[ 0]=32'h428a2f98; k_mem[ 1]=32'h71374491; k_mem[ 2]=32'hb5c0fbcf; k_mem[ 3]=32'he9b5dba5;
        k_mem[ 4]=32'h3956c25b; k_mem[ 5]=32'h59f111f1; k_mem[ 6]=32'h923f82a4; k_mem[ 7]=32'hab1c5ed5;
        k_mem[ 8]=32'hd807aa98; k_mem[ 9]=32'h12835b01; k_mem[10]=32'h243185be; k_mem[11]=32'h550c7dc3;
        k_mem[12]=32'h72be5d74; k_mem[13]=32'h80deb1fe; k_mem[14]=32'h9bdc06a7; k_mem[15]=32'hc19bf174;
        k_mem[16]=32'he49b69c1; k_mem[17]=32'hefbe4786; k_mem[18]=32'h0fc19dc6; k_mem[19]=32'h240ca1cc;
        k_mem[20]=32'h2de92c6f; k_mem[21]=32'h4a7484aa; k_mem[22]=32'h5cb0a9dc; k_mem[23]=32'h76f988da;
        k_mem[24]=32'h983e5152; k_mem[25]=32'ha831c66d; k_mem[26]=32'hb00327c8; k_mem[27]=32'hbf597fc7;
        k_mem[28]=32'hc6e00bf3; k_mem[29]=32'hd5a79147; k_mem[30]=32'h06ca6351; k_mem[31]=32'h14292967;
        k_mem[32]=32'h27b70a85; k_mem[33]=32'h2e1b2138; k_mem[34]=32'h4d2c6dfc; k_mem[35]=32'h53380d13;
        k_mem[36]=32'h650a7354; k_mem[37]=32'h766a0abb; k_mem[38]=32'h81c2c92e; k_mem[39]=32'h92722c85;
        k_mem[40]=32'ha2bfe8a1; k_mem[41]=32'ha81a664b; k_mem[42]=32'hc24b8b70; k_mem[43]=32'hc76c51a3;
        k_mem[44]=32'hd192e819; k_mem[45]=32'hd6990624; k_mem[46]=32'hf40e3585; k_mem[47]=32'h106aa070;
        k_mem[48]=32'h19a4c116; k_mem[49]=32'h1e376c08; k_mem[50]=32'h2748774c; k_mem[51]=32'h34b0bcb5;
        k_mem[52]=32'h391c0cb3; k_mem[53]=32'h4ed8aa4a; k_mem[54]=32'h5b9cca4f; k_mem[55]=32'h682e6ff3;
        k_mem[56]=32'h748f82ee; k_mem[57]=32'h78a5636f; k_mem[58]=32'h84c87814; k_mem[59]=32'h8cc70208;
        k_mem[60]=32'h90befffa; k_mem[61]=32'ha4506ceb; k_mem[62]=32'hbef9a3f7; k_mem[63]=32'hc67178f2;
    end
    reg [31:0] kv_q;
    always @(posedge clk) kv_q <= k_mem[round];
    wire [31:0] kv = kv_q;
`else
    wire [31:0] kv = k_rom(round);
`endif
    always @(*) begin
        op_xa = 32'd0; op_xb = 32'd0; op_xc = 32'd0;
        op_ya = 32'd0; op_yb = 32'd0; op_yc = 32'd0;
        case (st)
            ST_CH0:        begin op_xa = e_a;    op_xb = e_b;    op_xc = e_c;    op_ya = f_a ^ g_a; op_yb = f_b ^ g_b; op_yc = f_c ^ g_c; end
            ST_CH1:        begin op_xa = g_a;    op_xb = g_b;    op_xc = g_c;    end
            ST_MAJ0:       begin op_xa = a_a;    op_xb = a_b;    op_xc = a_c;    op_ya = b_a;       op_yb = b_b;       op_yc = b_c;       end
            ST_MAJ1:       begin op_xa = c_a;    op_xb = c_b;    op_xc = c_c;    op_ya = a_a ^ b_a; op_yb = a_b ^ b_b; op_yc = a_c ^ b_c; end
            ST_ADD_H_S1:   begin op_xa = S1_a;   op_xb = S1_b;   op_xc = S1_c;   op_ya = h_a;       op_yb = h_b;       op_yc = h_c;       end
            ST_ADD_T1_CH:  begin op_xa = t1_a;   op_xb = t1_b;   op_xc = t1_c;   op_ya = tmp_a;     op_yb = tmp_b;     op_yc = tmp_c;     end
            ST_ADD_T1_K:   begin op_xa = t1_a;   op_xb = t1_b;   op_xc = t1_c;   op_ya = kv;        end
            ST_ADD_T1_W:   begin op_xa = t1_a;   op_xb = t1_b;   op_xc = t1_c;   op_ya = w0_a;      op_yb = w0_b;      op_yc = w0_c;      end
            ST_ADD_E_NEXT: begin op_xa = t1_a;   op_xb = t1_b;   op_xc = t1_c;   op_ya = d_a;       op_yb = d_b;       op_yc = d_c;       end
            ST_ADD_S0_MAJ: begin op_xa = S0_a;   op_xb = S0_b;   op_xc = S0_c;   op_ya = tmp_a;     op_yb = tmp_b;     op_yc = tmp_c;     end
            ST_ADD_A_NEXT: begin op_xa = t1_a;   op_xb = t1_b;   op_xc = t1_c;   op_ya = tmp_a;     op_yb = tmp_b;     op_yc = tmp_c;     end
            ST_ADD_W1:     begin op_xa = s0_w_a; op_xb = s0_w_b; op_xc = s0_w_c; op_ya = w0_a;      op_yb = w0_b;      op_yc = w0_c;      end
            ST_ADD_W2:     begin op_xa = w9_a;   op_xb = w9_b;   op_xc = w9_c;   op_ya = tmp_a;     op_yb = tmp_b;     op_yc = tmp_c;     end
            ST_ADD_W3:     begin op_xa = s1_w_a; op_xb = s1_w_b; op_xc = s1_w_c; op_ya = tmp_a;     op_yb = tmp_b;     op_yc = tmp_c;     end
            ST_FINAL_ADD:  begin op_xa = h7_a_w; op_xb = h7_b_w; op_xc = h7_c_w; op_ya = h_a;       op_yb = h_b;       op_yc = h_c;       end
            default: ;
        endcase
    end

    // Single set of 6 nibble slices + post-nibble d=2 masking for public round constant kv!
    wire [3:0] nx_a     = sel_nib(op_xa, nib_idx);
    wire [3:0] nx_b     = sel_nib(op_xb, nib_idx);
    wire [3:0] nx_c     = sel_nib(op_xc, nib_idx);
    wire [3:0] ny_a_raw = sel_nib(op_ya, nib_idx);
    wire [3:0] ny_a     = (st == ST_ADD_T1_K) ? (ny_a_raw ^ z2[3:0] ^ z3[3:0]) : ny_a_raw;
    wire [3:0] ny_b     = (st == ST_ADD_T1_K) ? z2[3:0]                        : sel_nib(op_yb, nib_idx);
    wire [3:0] ny_c     = (st == ST_ADD_T1_K) ? z3[3:0]                        : sel_nib(op_yc, nib_idx);

    wire in_add_state = (st == ST_ADD_H_S1)   || (st == ST_ADD_T1_CH)  ||
                        (st == ST_ADD_T1_K)   || (st == ST_ADD_T1_W)   ||
                        (st == ST_ADD_E_NEXT) || (st == ST_ADD_S0_MAJ) ||
                        (st == ST_ADD_A_NEXT) || (st == ST_ADD_W1)     ||
                        (st == ST_ADD_W2)     || (st == ST_ADD_W3)     ||
                        (st == ST_FINAL_ADD);

    (* keep = "true", dont_touch = "true" *) reg done_out_q;
    (* keep = "true", dont_touch = "true" *) reg unmask_en_q;

    assign fin_we      = (st == ST_FINAL_ADD) && add_done && share_out_lat;
    assign fin_idx_out = fin_idx;
    assign fin_w_a     = add_sum_a;
    assign fin_w_b     = add_sum_b;
    assign fin_w_c     = add_sum_c;

    wire [31:0] h_din_a = do_h_load ? ref_ha : add_sum_a;
    wire [31:0] h_din_b = do_h_load ? ref_hb : add_sum_b;
    wire [31:0] h_din_c = do_h_load ? ref_hc : add_sum_c;

    generate
`ifdef FPGA_TARGET
        if (UNMASK_256 == 0) begin : gen_h_bsram
            // Wave 14H: 3 Gowin SDPX9B BSRAMs for h0..h7 x 3 shares (-768 DFFs & -672 passthrough_lut$s!)
            fpga_srl32 #(.DEPTH(8), .AB(3), .USE_VALID(0)) u_h_a (.clk(clk), .rst_n(rst_n), .zero(wipe), .sh_en(do_h_sh), .din(h_din_a), .head_out(h7_a_w), .any_valid());
            fpga_srl32 #(.DEPTH(8), .AB(3), .USE_VALID(0)) u_h_b (.clk(clk), .rst_n(rst_n), .zero(wipe), .sh_en(do_h_sh), .din(h_din_b), .head_out(h7_b_w), .any_valid());
            fpga_srl32 #(.DEPTH(8), .AB(3), .USE_VALID(0)) u_h_c (.clk(clk), .rst_n(rst_n), .zero(wipe), .sh_en(do_h_sh), .din(h_din_c), .head_out(h7_c_w), .any_valid());
            assign h_bus_a = 256'd0;
            assign h_bus_b = 256'd0;
            assign h_bus_c = 256'd0;
        end else
`endif
        begin : gen_h_ff
            reg [31:0] h0_a, h1_a, h2_a, h3_a, h4_a, h5_a, h6_a, h7_a;
            reg [31:0] h0_b, h1_b, h2_b, h3_b, h4_b, h5_b, h6_b, h7_b;
            reg [31:0] h0_c, h1_c, h2_c, h3_c, h4_c, h5_c, h6_c, h7_c;
            always @(posedge clk) begin
                if (!rst_n || wipe) begin
                    h0_a <= 32'd0; h1_a <= 32'd0; h2_a <= 32'd0; h3_a <= 32'd0;
                    h4_a <= 32'd0; h5_a <= 32'd0; h6_a <= 32'd0; h7_a <= 32'd0;
                    h0_b <= 32'd0; h1_b <= 32'd0; h2_b <= 32'd0; h3_b <= 32'd0;
                    h4_b <= 32'd0; h5_b <= 32'd0; h6_b <= 32'd0; h7_b <= 32'd0;
                    h0_c <= 32'd0; h1_c <= 32'd0; h2_c <= 32'd0; h3_c <= 32'd0;
                    h4_c <= 32'd0; h5_c <= 32'd0; h6_c <= 32'd0; h7_c <= 32'd0;
                end else if (do_h_sh) begin
                    h0_a <= h_din_a;
                    h0_b <= h_din_b;
                    h0_c <= h_din_c;
                    h1_a <= h0_a; h2_a <= h1_a; h3_a <= h2_a; h4_a <= h3_a; h5_a <= h4_a; h6_a <= h5_a; h7_a <= h6_a;
                    h1_b <= h0_b; h2_b <= h1_b; h3_b <= h2_b; h4_b <= h3_b; h5_b <= h4_b; h6_b <= h5_b; h7_b <= h6_b;
                    h1_c <= h0_c; h2_c <= h1_c; h3_c <= h2_c; h4_c <= h3_c; h5_c <= h4_c; h6_c <= h5_c; h7_c <= h6_c;
                end
            end
            assign h7_a_w  = h7_a;
            assign h7_b_w  = h7_b;
            assign h7_c_w  = h7_c;
            assign h_bus_a = {h0_a, h1_a, h2_a, h3_a, h4_a, h5_a, h6_a, h7_a};
            assign h_bus_b = {h0_b, h1_b, h2_b, h3_b, h4_b, h5_b, h6_b, h7_b};
            assign h_bus_c = {h0_c, h1_c, h2_c, h3_c, h4_c, h5_c, h6_c, h7_c};
        end
    endgenerate

    assign digest_a = h_bus_a & {256{done_out_q}};
    assign digest_b = h_bus_b & {256{done_out_q}};
    assign digest_c = h_bus_c & {256{done_out_q}};

    generate
        if (UNMASK_256 != 0) begin : gen_unmask256
            (* keep = "true", dont_touch = "true" *) wire [255:0] u_dig_a = h_bus_a & {256{unmask_en_q}};
            (* keep = "true", dont_touch = "true" *) wire [255:0] u_dig_b = h_bus_b & {256{unmask_en_q}};
            (* keep = "true", dont_touch = "true" *) wire [255:0] u_dig_c = h_bus_c & {256{unmask_en_q}};
            assign digest = u_dig_a ^ u_dig_b ^ u_dig_c;
        end else begin : gen_no_unmask256
            assign digest = 256'd0;
        end
    endgenerate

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
            a_a <= 32'd0; b_a <= 32'd0; c_a <= 32'd0; d_a <= 32'd0;
            e_a <= 32'd0; f_a <= 32'd0; g_a <= 32'd0; h_a <= 32'd0;
            a_b <= 32'd0; b_b <= 32'd0; c_b <= 32'd0; d_b <= 32'd0;
            e_b <= 32'd0; f_b <= 32'd0; g_b <= 32'd0; h_b <= 32'd0;
            a_c <= 32'd0; b_c <= 32'd0; c_c <= 32'd0; d_c <= 32'd0;
            e_c <= 32'd0; f_c <= 32'd0; g_c <= 32'd0; h_c <= 32'd0;
`ifndef FPGA_TARGET
            for (i = 0; i < 16; i = i + 1) begin W_a[i] <= 32'd0; W_b[i] <= 32'd0; W_c[i] <= 32'd0; end
`endif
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

            // Wave 13C+14H+14I: Single-input shift registers (12 SDPX9B BSRAMs on FPGA_TARGET!)
`ifndef FPGA_TARGET
            if (do_w_sh) begin
                for (i = 0; i < 15; i = i + 1) begin
                    W_a[i] <= W_a[i+1];
                    W_b[i] <= W_b[i+1];
                    W_c[i] <= W_c[i+1];
                end
                W_a[15] <= add_ref_a;
                W_b[15] <= add_ref_b;
                W_c[15] <= add_ref_c;
            end
`endif
            if (do_h_load || do_a_upd) begin
                a_a <= do_h_load ? ref_ha : add_ref_a;
                a_b <= do_h_load ? ref_hb : add_ref_b;
                a_c <= do_h_load ? ref_hc : add_ref_c;
            end
            if (do_bcd_sh) begin
                b_a <= a_a; c_a <= b_a; d_a <= c_a;
                b_b <= a_b; c_b <= b_b; d_b <= c_b;
                b_c <= a_c; c_c <= b_c; d_c <= c_c;
            end
            if (do_h_sh || do_e_upd) begin
                e_a <= do_h_sh ? d_a : add_ref_a;
                e_b <= do_h_sh ? d_b : add_ref_b;
                e_c <= do_h_sh ? d_c : add_ref_c;
            end
            if (do_fgh_sh) begin
                f_a <= e_a; g_a <= f_a; h_a <= g_a;
                f_b <= e_b; g_b <= f_b; h_b <= g_b;
                f_c <= e_c; g_c <= f_c; h_c <= g_c;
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
                    st            <= ST_LOAD_CAP;
                end

                // Wave 13: 1-cycle registered input pipeline via idle t1_a/b/c (0 new FFs!)
                // Cuts u_vault.fsm_m -> u_hmac -> W_a[15] critical path in half for 6/6 STA @ 12.5 MHz!
                ST_LOAD_CAP: begin
                    t1_a     <= blk_word_a;
                    t1_b     <= blk_word_b;
                    t1_c     <= blk_word_c;
                    load_idx <= 4'd1;
                    st       <= ST_LOAD_MASK;
                end

                ST_LOAD_MASK: begin
                    t1_a <= blk_word_a;
                    t1_b <= blk_word_b;
                    t1_c <= blk_word_c;
                    if (load_idx == 4'd15) st <= ST_LOAD_FLUSH;
                    else                   load_idx <= load_idx + 4'd1;
                end

                ST_LOAD_FLUSH: begin
                    t1_a     <= 32'd0;
                    t1_b     <= 32'd0;
                    t1_c     <= 32'd0;
                    load_idx <= 4'd0;
                    nib_idx  <= 3'd0;
                    st       <= (jitter_cnt != 3'd0) ? ST_JITTER : ST_CH0;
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
                    add_stg <= 4'd0; nib_idx <= 3'd0; cin_a <= 1'b0; cin_b <= 1'b0; cin_c <= 1'b0;
                    st <= ST_ADD_W1;
                end

                ST_ADD_W1:     if (add_done) begin tmp_a <= add_ref_a; tmp_b <= add_ref_b; tmp_c <= add_ref_c; add_stg <= 4'd0; nib_idx <= 3'd0; cin_a <= 1'b0; cin_b <= 1'b0; cin_c <= 1'b0; st <= ST_ADD_W2;     end
                ST_ADD_W2:     if (add_done) begin tmp_a <= add_ref_a; tmp_b <= add_ref_b; tmp_c <= add_ref_c; add_stg <= 4'd0; nib_idx <= 3'd0; cin_a <= 1'b0; cin_b <= 1'b0; cin_c <= 1'b0; st <= ST_ADD_W3;     end

                ST_ADD_W3: if (add_done) begin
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
                    if (fin_idx == 3'd7) st <= ST_UNMASK;
                    else                 fin_idx <= fin_idx + 3'd1;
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

`ifdef FPGA_TARGET
    // Wave 14H+14I: 12 Gowin SDPX9B BSRAMs for ALL of W[15..0] (taps W14, W9, W1, W0) x 3 shares!
    fpga_srl32 #(.DEPTH(2), .AB(1), .USE_VALID(0)) u_w2_a (.clk(clk), .rst_n(rst_n), .zero(wipe), .sh_en(do_w_sh), .din(add_ref_a), .head_out(w14_a), .any_valid());
    fpga_srl32 #(.DEPTH(5), .AB(3), .USE_VALID(0)) u_w5_a (.clk(clk), .rst_n(rst_n), .zero(wipe), .sh_en(do_w_sh), .din(w14_a),     .head_out(w9_a),  .any_valid());
    fpga_srl32 #(.DEPTH(8), .AB(3), .USE_VALID(0)) u_w8_a (.clk(clk), .rst_n(rst_n), .zero(wipe), .sh_en(do_w_sh), .din(w9_a),      .head_out(w1_a),  .any_valid());
    fpga_srl32 #(.DEPTH(9), .AB(4), .USE_VALID(0)) u_w9_a (.clk(clk), .rst_n(rst_n), .zero(wipe), .sh_en(do_w_sh), .din(w9_a),      .head_out(w0_a),  .any_valid());

    fpga_srl32 #(.DEPTH(2), .AB(1), .USE_VALID(0)) u_w2_b (.clk(clk), .rst_n(rst_n), .zero(wipe), .sh_en(do_w_sh), .din(add_ref_b), .head_out(w14_b), .any_valid());
    fpga_srl32 #(.DEPTH(5), .AB(3), .USE_VALID(0)) u_w5_b (.clk(clk), .rst_n(rst_n), .zero(wipe), .sh_en(do_w_sh), .din(w14_b),     .head_out(w9_b),  .any_valid());
    fpga_srl32 #(.DEPTH(8), .AB(3), .USE_VALID(0)) u_w8_b (.clk(clk), .rst_n(rst_n), .zero(wipe), .sh_en(do_w_sh), .din(w9_b),      .head_out(w1_b),  .any_valid());
    fpga_srl32 #(.DEPTH(9), .AB(4), .USE_VALID(0)) u_w9_b (.clk(clk), .rst_n(rst_n), .zero(wipe), .sh_en(do_w_sh), .din(w9_b),      .head_out(w0_b),  .any_valid());

    fpga_srl32 #(.DEPTH(2), .AB(1), .USE_VALID(0)) u_w2_c (.clk(clk), .rst_n(rst_n), .zero(wipe), .sh_en(do_w_sh), .din(add_ref_c), .head_out(w14_c), .any_valid());
    fpga_srl32 #(.DEPTH(5), .AB(3), .USE_VALID(0)) u_w5_c (.clk(clk), .rst_n(rst_n), .zero(wipe), .sh_en(do_w_sh), .din(w14_c),     .head_out(w9_c),  .any_valid());
    fpga_srl32 #(.DEPTH(8), .AB(3), .USE_VALID(0)) u_w8_c (.clk(clk), .rst_n(rst_n), .zero(wipe), .sh_en(do_w_sh), .din(w9_c),      .head_out(w1_c),  .any_valid());
    fpga_srl32 #(.DEPTH(9), .AB(4), .USE_VALID(0)) u_w9_c (.clk(clk), .rst_n(rst_n), .zero(wipe), .sh_en(do_w_sh), .din(w9_c),      .head_out(w0_c),  .any_valid());
`endif
endmodule
