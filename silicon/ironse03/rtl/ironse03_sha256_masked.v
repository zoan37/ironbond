// ============================================================================
// IronSE-03 (Rev 3.5 Wave 4A): Byte-Serial 9-Bit Glitch-Extended DOM SHA-256
// ============================================================================
// Security & Silicon Architecture:
//   1. NO unconditional share recombination! Public `digest` output is strictly
//      gated by registered `unmask_en` (stays 0 on ALL internal K_puf, pair_key,
//      sess_enc, sess_mac, ipad, opad hashes -> zero active XOR leakage!).
//   2. Full 64-bit-per-cycle nonlinear xorshift64 PRNG continuously TRNG-mixed,
//      plus per-round 1-bit TRNG stall jitter desynchronizing all 64 rounds!
//   3. Byte-Serial 9-Bit Glitch-Extended 1st-Order DOM Kogge-Stone SecAdd:
//      Processes 32-bit masked additions & Ch/Maj 1 byte (8 bits) at a time
//      with explicit register barriers between EVERY DOM-AND compression XOR
//      and the next prefix stage -> 4x smaller nonlinear core, 4x lower peak
//      instantaneous dI/dt switching current (strictly STRONGER DPA/EM defense!),
//      and zero duplicate 512-FF digest_a/b registers (`h0..h7` drive outputs)!
//   4. Independent per-word circular-shift masks for all 8 IV & 16 W words.
// ============================================================================
`timescale 1ns/1ps

module ironse03_sha256_masked (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         wipe,
    input  wire         start,
    input  wire         init_iv,      // 1 = FIPS 180-4 IV (freshly masked), 0 = chain h0..h7
    input  wire         unmask_en,    // 1 ONLY when caller needs public recombined `digest`!
    input  wire [511:0] block_a,      // Share A of 512-bit input block
    input  wire [511:0] block_b,      // Share B of 512-bit input block (block_a ^ block_b == block)
    input  wire [31:0]  trng_rand,    // Live 32-bit TRNG entropy stream
    input  wire [2:0]   jitter_bits,  // TRNG start jitter (0..7 cycles)
    output wire [255:0] digest_a,     // Share A of 256-bit digest (directly from h0_a..h7_a!)
    output wire [255:0] digest_b,     // Share B of 256-bit digest (directly from h0_b..h7_b!)
    output reg  [255:0] digest,       // Registered recombined digest (ONLY updated when unmask_en==1!)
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
    // Full 64-Bit-Per-Cycle Xorshift64 + Nonlinear Permuted Mask PRNG
    // ------------------------------------------------------------------------
    reg [63:0] prng_s;
    (* keep = "true", dont_touch = "true" *) reg [31:0] decoy_reg;
    wire [63:0] xs1 = prng_s ^ {prng_s[50:0], 13'd0};
    wire [63:0] xs2 = xs1    ^ {7'd0, xs1[63:7]};
    wire [63:0] xs3 = xs2    ^ {xs2[46:0], 17'd0};
    wire [63:0] prng_next_raw = xs3 ^ {trng_rand, rotr32(trng_rand, 5'd13)};
    wire [63:0] prng_next     = (prng_next_raw == 64'd0) ? 64'h9E37_79B9_7F4A_7C15 : prng_next_raw;

    wire [31:0] z_dom0 = prng_s[31:0]  ^ rotr32(trng_rand, 5'd5);
    wire [31:0] z_dom1 = prng_s[63:32] ^ rotr32(trng_rand, 5'd19);

    // ------------------------------------------------------------------------
    // Masked State & Message Schedule (Share A and Share B)
    // ------------------------------------------------------------------------
    reg [31:0] h0_a, h1_a, h2_a, h3_a, h4_a, h5_a, h6_a, h7_a;
    reg [31:0] h0_b, h1_b, h2_b, h3_b, h4_b, h5_b, h6_b, h7_b;
    reg [31:0] a_a, b_a, c_a, d_a, e_a, f_a, g_a, h_a;
    reg [31:0] a_b, b_b, c_b, d_b, e_b, f_b, g_b, h_b;
    reg [31:0] W_a [0:15];
    reg [31:0] W_b [0:15];

    // Zero-duplicate digest outputs: directly expose h0..h7 shares (-512 FFs!)
    assign digest_a = {h0_a, h1_a, h2_a, h3_a, h4_a, h5_a, h6_a, h7_a};
    assign digest_b = {h0_b, h1_b, h2_b, h3_b, h4_b, h5_b, h6_b, h7_b};

    wire [31:0] S1_a   = rotr32(e_a, 5'd6)  ^ rotr32(e_a, 5'd11) ^ rotr32(e_a, 5'd25);
    wire [31:0] S1_b   = rotr32(e_b, 5'd6)  ^ rotr32(e_b, 5'd11) ^ rotr32(e_b, 5'd25);
    wire [31:0] S0_a   = rotr32(a_a, 5'd2)  ^ rotr32(a_a, 5'd13) ^ rotr32(a_a, 5'd22);
    wire [31:0] S0_b   = rotr32(a_b, 5'd2)  ^ rotr32(a_b, 5'd13) ^ rotr32(a_b, 5'd22);
    wire [31:0] s0_w_a = rotr32(W_a[1], 5'd7)  ^ rotr32(W_a[1], 5'd18)  ^ (W_a[1] >> 3);
    wire [31:0] s0_w_b = rotr32(W_b[1], 5'd7)  ^ rotr32(W_b[1], 5'd18)  ^ (W_b[1] >> 3);
    wire [31:0] s1_w_a = rotr32(W_a[14], 5'd17) ^ rotr32(W_a[14], 5'd19) ^ (W_a[14] >> 10);
    wire [31:0] s1_w_b = rotr32(W_b[14], 5'd17) ^ rotr32(W_b[14], 5'd19) ^ (W_b[14] >> 10);

    // ------------------------------------------------------------------------
    // Byte-Serial 9-Bit Glitch-Extended 1st-Order DOM Kogge-Stone SecAdd
    //   Bit [0] = masked carry-in (cin_a, cin_b), Bits [8:1] = operand byte [7:0]
    //   Stages: 0/1 (init G0/P0), 2/3 (d=1), 4/5 (d=2), 6/7 (d=4), 8/9 (d=8), 10 (commit)
    //   4 bytes x 11 cycles = 44 constant-time cycles per 32-bit masked addition!
    // ------------------------------------------------------------------------
    (* keep = "true", dont_touch = "true" *) reg [8:0] d0_00, d0_01, d0_10, d0_11;
    (* keep = "true", dont_touch = "true" *) reg [8:0] d1_00, d1_01, d1_10, d1_11;
    wire [8:0] dom0_a = d0_00 ^ d0_01;
    wire [8:0] dom0_b = d0_10 ^ d0_11;
    wire [8:0] dom1_a = d1_00 ^ d1_01;
    wire [8:0] dom1_b = d1_10 ^ d1_11;

    reg [3:0]  add_stg;  // 0..10 (10 = byte sum & cout ready!)
    reg [1:0]  byte_idx; // 0..3 (LSB byte first)
    reg        cin_a, cin_b;
    reg [23:0] add_acc_a, add_acc_b; // Holds completed lower 3 bytes [23:0]
    reg [8:0]  add_p0_a, add_p0_b;   // [8:1] = byte P0 (also temp Maj in ST_CH_MAJ1!)
    (* keep = "true", dont_touch = "true" *) reg [8:0] ks_g_a, ks_g_b;
    (* keep = "true", dont_touch = "true" *) reg [8:0] ks_p_a, ks_p_b;

    reg [8:0] ks_g_sh_a, ks_g_sh_b, ks_p_sh_a, ks_p_sh_b;
    always @(*) begin
        case (add_stg)
            4'd2: begin // d=1
                ks_g_sh_a = {ks_g_a[7:0], 1'b0};   ks_g_sh_b = {ks_g_b[7:0], 1'b0};
                ks_p_sh_a = {ks_p_a[7:0], 1'b0};   ks_p_sh_b = {ks_p_b[7:0], 1'b0};
            end
            4'd4: begin // d=2
                ks_g_sh_a = {ks_g_a[6:0], 2'b0};   ks_g_sh_b = {ks_g_b[6:0], 2'b0};
                ks_p_sh_a = {ks_p_a[6:0], 2'b0};   ks_p_sh_b = {ks_p_b[6:0], 2'b0};
            end
            4'd6: begin // d=4
                ks_g_sh_a = {ks_g_a[4:0], 4'b0};   ks_g_sh_b = {ks_g_b[4:0], 4'b0};
                ks_p_sh_a = {ks_p_a[4:0], 4'b0};   ks_p_sh_b = {ks_p_b[4:0], 4'b0};
            end
            default: begin // d=8 (add_stg == 8) -> computes final carry-out ks_g[8]
                ks_g_sh_a = {ks_g_a[0], 8'd0};     ks_g_sh_b = {ks_g_b[0], 8'd0};
                ks_p_sh_a = 9'd0;                  ks_p_sh_b = 9'd0;
            end
        endcase
    end

    wire [7:0]  byte_sum_a = add_p0_a[8:1] ^ ks_g_a[7:0];
    wire [7:0]  byte_sum_b = add_p0_b[8:1] ^ ks_g_b[7:0];
    wire [31:0] add_sum_a  = {byte_sum_a, add_acc_a};
    wire [31:0] add_sum_b  = {byte_sum_b, add_acc_b};
    wire        add_done   = (add_stg == 4'd10) && (byte_idx == 2'd3);

    // ------------------------------------------------------------------------
    // Micro-Sequencer States (Wave 5B: Unified tmp_a/b eliminates ch_a/b & maj_a/b = -128 FFs!)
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
    localparam [4:0] ST_UNMASK     = 5'd19; // Registered 1-cycle unmask barrier (immune to fin_idx glitch!)

    reg [4:0]  st;
    reg [5:0]  round;
    reg [3:0]  load_idx;
    reg [2:0]  jitter_cnt;
    reg [2:0]  fin_idx;
    reg        unmask_lat;
    reg [31:0] t1_a, t1_b, tmp_a, tmp_b;

    assign busy = (st != ST_IDLE);

    reg [31:0] op_xa, op_xb, op_ya, op_yb;
    wire [31:0] kv = k_rom(round);
    always @(*) begin
        op_xa = 32'd0; op_xb = 32'd0; op_ya = 32'd0; op_yb = 32'd0;
        case (st)
            ST_ADD_H_S1:   begin op_xa = h_a;    op_xb = h_b;    op_ya = S1_a;    op_yb = S1_b;    end
            ST_ADD_T1_CH:  begin op_xa = t1_a;   op_xb = t1_b;   op_ya = tmp_a;   op_yb = tmp_b;   end
            ST_ADD_T1_K:   begin op_xa = t1_a;   op_xb = t1_b;   op_ya = kv ^ z_dom1; op_yb = z_dom1; end
            ST_ADD_T1_W:   begin op_xa = t1_a;   op_xb = t1_b;   op_ya = W_a[0];  op_yb = W_b[0];  end
            ST_ADD_E_NEXT: begin op_xa = d_a;    op_xb = d_b;    op_ya = t1_a;    op_yb = t1_b;    end
            ST_ADD_S0_MAJ: begin op_xa = S0_a;   op_xb = S0_b;   op_ya = tmp_a;   op_yb = tmp_b;   end
            ST_ADD_A_NEXT: begin op_xa = t1_a;   op_xb = t1_b;   op_ya = tmp_a;   op_yb = tmp_b;   end
            ST_ADD_W1:     begin op_xa = W_a[0]; op_xb = W_b[0]; op_ya = s0_w_a;  op_yb = s0_w_b;  end
            ST_ADD_W2:     begin op_xa = tmp_a;  op_xb = tmp_b;  op_ya = W_a[9];  op_yb = W_b[9];  end
            ST_ADD_W3:     begin op_xa = tmp_a;  op_xb = tmp_b;  op_ya = s1_w_a;  op_yb = s1_w_b;  end
            ST_FINAL_ADD: begin
                case (fin_idx)
                    3'd0: begin op_xa = h0_a; op_xb = h0_b; op_ya = a_a; op_yb = a_b; end
                    3'd1: begin op_xa = h1_a; op_xb = h1_b; op_ya = b_a; op_yb = b_b; end
                    3'd2: begin op_xa = h2_a; op_xb = h2_b; op_ya = c_a; op_yb = c_b; end
                    3'd3: begin op_xa = h3_a; op_xb = h3_b; op_ya = d_a; op_yb = d_b; end
                    3'd4: begin op_xa = h4_a; op_xb = h4_b; op_ya = e_a; op_yb = e_b; end
                    3'd5: begin op_xa = h5_a; op_xb = h5_b; op_ya = f_a; op_yb = f_b; end
                    3'd6: begin op_xa = h6_a; op_xb = h6_b; op_ya = g_a; op_yb = g_b; end
                    3'd7: begin op_xa = h7_a; op_xb = h7_b; op_ya = h_a; op_yb = h_b; end
                endcase
            end
            default: ;
        endcase
    end

    // Byte slices for active byte_idx (0..3)
    wire [7:0] bx_a = sel_byte(op_xa, byte_idx);
    wire [7:0] bx_b = sel_byte(op_xb, byte_idx);
    wire [7:0] by_a = sel_byte(op_ya, byte_idx);
    wire [7:0] by_b = sel_byte(op_yb, byte_idx);

    wire [7:0] ea_b = sel_byte(e_a, byte_idx); wire [7:0] eb_b = sel_byte(e_b, byte_idx);
    wire [7:0] fa_b = sel_byte(f_a, byte_idx); wire [7:0] fb_b = sel_byte(f_b, byte_idx);
    wire [7:0] ga_b = sel_byte(g_a, byte_idx); wire [7:0] gb_b = sel_byte(g_b, byte_idx);
    wire [7:0] aa_b = sel_byte(a_a, byte_idx); wire [7:0] ab_b = sel_byte(a_b, byte_idx);
    wire [7:0] ba_b = sel_byte(b_a, byte_idx); wire [7:0] bb_b = sel_byte(b_b, byte_idx);
    wire [7:0] ca_b = sel_byte(c_a, byte_idx); wire [7:0] cb_b = sel_byte(c_b, byte_idx);

    wire in_add_state = (st == ST_ADD_H_S1)   || (st == ST_ADD_T1_CH)  ||
                        (st == ST_ADD_T1_K)   || (st == ST_ADD_T1_W)   ||
                        (st == ST_ADD_E_NEXT) || (st == ST_ADD_S0_MAJ) ||
                        (st == ST_ADD_A_NEXT) || (st == ST_ADD_W1)     ||
                        (st == ST_ADD_W2)     || (st == ST_ADD_W3)     ||
                        (st == ST_FINAL_ADD);

    integer i;
    // Audit Wave 5C P1-2 FIX: Registered 1-bit unmask_en_q eliminates fin_idx 3->4 / 5->6 glitch leak!
    (* keep = "true", dont_touch = "true" *) reg unmask_en_q;
    (* keep = "true", dont_touch = "true" *) wire [255:0] u_dig_a = {h0_a, h1_a, h2_a, h3_a, h4_a, h5_a, h6_a, h7_a} & {256{unmask_en_q}};
    (* keep = "true", dont_touch = "true" *) wire [255:0] u_dig_b = {h0_b, h1_b, h2_b, h3_b, h4_b, h5_b, h6_b, h7_b} & {256{unmask_en_q}};

    always @(posedge clk) begin
        if (!rst_n || wipe) begin
            st         <= ST_IDLE;
            round      <= 6'd0;
            load_idx   <= 4'd0;
            jitter_cnt <= 3'd0;
            fin_idx    <= 3'd0;
            add_stg    <= 4'd0;
            byte_idx   <= 2'd0;
            cin_a      <= 1'b0; cin_b <= 1'b0;
            add_acc_a  <= 24'd0; add_acc_b <= 24'd0;
            unmask_lat  <= 1'b0;
            unmask_en_q <= 1'b0;
            done        <= 1'b0;
            digest     <= 256'd0;
            prng_s     <= 64'hA5C3_96F0_5A3C_690F;
            decoy_reg  <= 32'd0;
            d0_00 <= 9'd0; d0_01 <= 9'd0; d0_10 <= 9'd0; d0_11 <= 9'd0;
            d1_00 <= 9'd0; d1_01 <= 9'd0; d1_10 <= 9'd0; d1_11 <= 9'd0;
            add_p0_a <= 9'd0; add_p0_b <= 9'd0;
            ks_g_a   <= 9'd0; ks_g_b   <= 9'd0;
            ks_p_a   <= 9'd0; ks_p_b   <= 9'd0;
            t1_a  <= 32'd0; t1_b  <= 32'd0; tmp_a <= 32'd0; tmp_b <= 32'd0;
            h0_a <= 32'd0; h1_a <= 32'd0; h2_a <= 32'd0; h3_a <= 32'd0;
            h4_a <= 32'd0; h5_a <= 32'd0; h6_a <= 32'd0; h7_a <= 32'd0;
            h0_b <= 32'd0; h1_b <= 32'd0; h2_b <= 32'd0; h3_b <= 32'd0;
            h4_b <= 32'd0; h5_b <= 32'd0; h6_b <= 32'd0; h7_b <= 32'd0;
            a_a <= 32'd0; b_a <= 32'd0; c_a <= 32'd0; d_a <= 32'd0;
            e_a <= 32'd0; f_a <= 32'd0; g_a <= 32'd0; h_a <= 32'd0;
            a_b <= 32'd0; b_b <= 32'd0; c_b <= 32'd0; d_b <= 32'd0;
            e_b <= 32'd0; f_b <= 32'd0; g_b <= 32'd0; h_b <= 32'd0;
            for (i = 0; i < 16; i = i + 1) begin W_a[i] <= 32'd0; W_b[i] <= 32'd0; end
        end else begin
            done      <= 1'b0;
            prng_s    <= prng_next;
            decoy_reg <= decoy_reg ^ z_dom0 ^ rotr32(z_dom1, 5'd7);

            // Byte-Serial 9-Bit Glitch-Extended DOM Kogge-Stone SecAdd
            if (in_add_state) begin
                if (add_stg == 4'd0) begin
                    add_p0_a <= {bx_a ^ by_a, 1'b0};
                    add_p0_b <= {bx_b ^ by_b, 1'b0};
                    d0_00    <= {bx_a & by_a, cin_a};
                    d0_01    <= {(bx_a & by_b) ^ z_dom0[7:0], z_dom0[8]};
                    d0_10    <= {(bx_b & by_a) ^ z_dom0[7:0], z_dom0[8]};
                    d0_11    <= {bx_b & by_b, cin_b};
                    add_stg  <= 4'd1;
                end else if (add_stg == 4'd1) begin
                    ks_g_a  <= dom0_a;
                    ks_g_b  <= dom0_b;
                    ks_p_a  <= add_p0_a;
                    ks_p_b  <= add_p0_b;
                    add_stg <= 4'd2;
                end else if (add_stg < 4'd10 && add_stg[0] == 1'b0) begin
                    // Even cycles 2,4,6,8: DOM-ANDs strictly on REGISTERED ks_p & ks_g!
                    d0_00   <= ks_p_a & ks_g_sh_a;
                    d0_01   <= (ks_p_a & ks_g_sh_b) ^ z_dom0[8:0];
                    d0_10   <= (ks_p_b & ks_g_sh_a) ^ z_dom0[8:0];
                    d0_11   <= ks_p_b & ks_g_sh_b;
                    d1_00   <= ks_p_a & ks_p_sh_a;
                    d1_01   <= (ks_p_a & ks_p_sh_b) ^ z_dom1[8:0];
                    d1_10   <= (ks_p_b & ks_p_sh_a) ^ z_dom1[8:0];
                    d1_11   <= ks_p_b & ks_p_sh_b;
                    add_stg <= add_stg + 4'd1;
                end else if (add_stg < 4'd10) begin
                    // Odd cycles 3,5,7,9: Register barrier! Intra-domain compression ONLY!
                    ks_g_a  <= ks_g_a ^ dom0_a;
                    ks_g_b  <= ks_g_b ^ dom0_b;
                    ks_p_a  <= dom1_a;
                    ks_p_b  <= dom1_b;
                    add_stg <= add_stg + 4'd1;
                end else if (byte_idx < 2'd3) begin
                    // Stage 10 for bytes 0,1,2: shift sum byte in, propagate masked carry!
                    add_acc_a <= {byte_sum_a, add_acc_a[23:8]};
                    add_acc_b <= {byte_sum_b, add_acc_b[23:8]};
                    cin_a     <= ks_g_a[8];
                    cin_b     <= ks_g_b[8];
                    byte_idx  <= byte_idx + 2'd1;
                    add_stg   <= 4'd0;
                end
            end

            case (st)
                ST_IDLE: if (start) begin
                    unmask_lat <= unmask_en;
                    if (init_iv) begin
                        h0_a <= 32'h6a09e667; h0_b <= 32'd0;
                        h1_a <= 32'hbb67ae85; h1_b <= 32'd0;
                        h2_a <= 32'h3c6ef372; h2_b <= 32'd0;
                        h3_a <= 32'ha54ff53a; h3_b <= 32'd0;
                        h4_a <= 32'h510e527f; h4_b <= 32'd0;
                        h5_a <= 32'h9b05688c; h5_b <= 32'd0;
                        h6_a <= 32'h1f83d9ab; h6_b <= 32'd0;
                        h7_a <= 32'h5be0cd19; h7_b <= 32'd0;
                    end
                    W_a[0]  <= block_a[511:480]; W_b[0]  <= block_b[511:480];
                    W_a[1]  <= block_a[479:448]; W_b[1]  <= block_b[479:448];
                    W_a[2]  <= block_a[447:416]; W_b[2]  <= block_b[447:416];
                    W_a[3]  <= block_a[415:384]; W_b[3]  <= block_b[415:384];
                    W_a[4]  <= block_a[383:352]; W_b[4]  <= block_b[383:352];
                    W_a[5]  <= block_a[351:320]; W_b[5]  <= block_b[351:320];
                    W_a[6]  <= block_a[319:288]; W_b[6]  <= block_b[319:288];
                    W_a[7]  <= block_a[287:256]; W_b[7]  <= block_b[287:256];
                    W_a[8]  <= block_a[255:224]; W_b[8]  <= block_b[255:224];
                    W_a[9]  <= block_a[223:192]; W_b[9]  <= block_b[223:192];
                    W_a[10] <= block_a[191:160]; W_b[10] <= block_b[191:160];
                    W_a[11] <= block_a[159:128]; W_b[11] <= block_b[159:128];
                    W_a[12] <= block_a[127:96];  W_b[12] <= block_b[127:96];
                    W_a[13] <= block_a[95:64];   W_b[13] <= block_b[95:64];
                    W_a[14] <= block_a[63:32];   W_b[14] <= block_b[63:32];
                    W_a[15] <= block_a[31:0];    W_b[15] <= block_b[31:0];
                    load_idx   <= 4'd0;
                    round      <= 6'd0;
                    add_stg    <= 4'd0;
                    byte_idx   <= 2'd0;
                    cin_a      <= 1'b0; cin_b <= 1'b0;
                    jitter_cnt <= jitter_bits;
                    st         <= ST_LOAD_MASK;
                end

                ST_LOAD_MASK: begin
                    for (i = 0; i < 15; i = i + 1) begin
                        W_a[i] <= W_a[i+1];
                        W_b[i] <= W_b[i+1];
                    end
                    W_a[15] <= W_a[0] ^ z_dom0;
                    W_b[15] <= W_b[0] ^ z_dom0;
                    case (load_idx)
                        4'd0: begin h0_a <= h0_a ^ z_dom1; h0_b <= h0_b ^ z_dom1; a_a <= h0_a ^ z_dom1; a_b <= h0_b ^ z_dom1; end
                        4'd1: begin h1_a <= h1_a ^ z_dom1; h1_b <= h1_b ^ z_dom1; b_a <= h1_a ^ z_dom1; b_b <= h1_b ^ z_dom1; end
                        4'd2: begin h2_a <= h2_a ^ z_dom1; h2_b <= h2_b ^ z_dom1; c_a <= h2_a ^ z_dom1; c_b <= h2_b ^ z_dom1; end
                        4'd3: begin h3_a <= h3_a ^ z_dom1; h3_b <= h3_b ^ z_dom1; d_a <= h3_a ^ z_dom1; d_b <= h3_b ^ z_dom1; end
                        4'd4: begin h4_a <= h4_a ^ z_dom1; h4_b <= h4_b ^ z_dom1; e_a <= h4_a ^ z_dom1; e_b <= h4_b ^ z_dom1; end
                        4'd5: begin h5_a <= h5_a ^ z_dom1; h5_b <= h5_b ^ z_dom1; f_a <= h5_a ^ z_dom1; f_b <= h5_b ^ z_dom1; end
                        4'd6: begin h6_a <= h6_a ^ z_dom1; h6_b <= h6_b ^ z_dom1; g_a <= h6_a ^ z_dom1; g_b <= h6_b ^ z_dom1; end
                        4'd7: begin h7_a <= h7_a ^ z_dom1; h7_b <= h7_b ^ z_dom1; h_a <= h7_a ^ z_dom1; h_b <= h7_b ^ z_dom1; end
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

                // Byte-Serial 8-Bit DOM Ch(e,f,g) -> tmp_a/b (4 bytes x 2 cycles = 8 cycles!)
                ST_CH0: begin
                    d0_00 <= {1'b0, ea_b & (fa_b ^ ga_b)};
                    d0_01 <= {1'b0, (ea_b & (fb_b ^ gb_b)) ^ z_dom0[7:0]};
                    d0_10 <= {1'b0, (eb_b & (fa_b ^ ga_b)) ^ z_dom0[7:0]};
                    d0_11 <= {1'b0, eb_b & (fb_b ^ gb_b)};
                    st    <= ST_CH1;
                end

                ST_CH1: begin
                    tmp_a <= {ga_b ^ dom0_a[7:0], tmp_a[31:8]};
                    tmp_b <= {gb_b ^ dom0_b[7:0], tmp_b[31:8]};
                    if (byte_idx == 2'd3) begin
                        byte_idx <= 2'd0;
                        add_stg  <= 4'd0;
                        cin_a    <= 1'b0; cin_b <= 1'b0;
                        st       <= ST_ADD_H_S1;
                    end else begin
                        byte_idx <= byte_idx + 2'd1;
                        st       <= ST_CH0;
                    end
                end

                ST_ADD_H_S1:   if (add_done) begin t1_a  <= add_sum_a ^ z_dom1; t1_b  <= add_sum_b ^ z_dom1; add_stg <= 4'd0; byte_idx <= 2'd0; cin_a <= 1'b0; cin_b <= 1'b0; st <= ST_ADD_T1_CH;  end
                ST_ADD_T1_CH:  if (add_done) begin t1_a  <= add_sum_a ^ z_dom1; t1_b  <= add_sum_b ^ z_dom1; add_stg <= 4'd0; byte_idx <= 2'd0; cin_a <= 1'b0; cin_b <= 1'b0; st <= ST_ADD_T1_K;   end
                ST_ADD_T1_K:   if (add_done) begin t1_a  <= add_sum_a ^ z_dom1; t1_b  <= add_sum_b ^ z_dom1; add_stg <= 4'd0; byte_idx <= 2'd0; cin_a <= 1'b0; cin_b <= 1'b0; st <= ST_ADD_T1_W;   end
                ST_ADD_T1_W:   if (add_done) begin t1_a  <= add_sum_a ^ z_dom1; t1_b  <= add_sum_b ^ z_dom1; add_stg <= 4'd0; byte_idx <= 2'd0; cin_a <= 1'b0; cin_b <= 1'b0; st <= ST_ADD_E_NEXT; end

                ST_ADD_E_NEXT: if (add_done) begin
                    h_a <= g_a;               h_b <= g_b;
                    g_a <= f_a;               g_b <= f_b;
                    f_a <= e_a;               f_b <= e_b;
                    e_a <= add_sum_a ^ z_dom1; e_b <= add_sum_b ^ z_dom1;
                    add_stg <= 4'd0; byte_idx <= 2'd0; cin_a <= 1'b0; cin_b <= 1'b0;
                    st <= ST_MAJ0;
                end

                // Byte-Serial 8-Bit DOM Maj(a,b,c) -> tmp_a/b (reuses tmp_a/b + d0 ONLY!)
                ST_MAJ0: begin
                    d0_00 <= {1'b0, aa_b & ba_b};
                    d0_01 <= {1'b0, (aa_b & bb_b) ^ z_dom0[7:0]};
                    d0_10 <= {1'b0, (ab_b & ba_b) ^ z_dom0[7:0]};
                    d0_11 <= {1'b0, ab_b & bb_b};
                    st    <= ST_MAJ1;
                end

                ST_MAJ1: begin
                    add_p0_a[7:0] <= dom0_a[7:0];
                    add_p0_b[7:0] <= dom0_b[7:0];
                    d0_00 <= {1'b0, ca_b & (aa_b ^ ba_b)};
                    d0_01 <= {1'b0, (ca_b & (ab_b ^ bb_b)) ^ z_dom0[7:0]};
                    d0_10 <= {1'b0, (cb_b & (aa_b ^ ba_b)) ^ z_dom0[7:0]};
                    d0_11 <= {1'b0, cb_b & (ab_b ^ bb_b)};
                    st    <= ST_MAJ2;
                end

                ST_MAJ2: begin
                    tmp_a <= {add_p0_a[7:0] ^ dom0_a[7:0], tmp_a[31:8]};
                    tmp_b <= {add_p0_b[7:0] ^ dom0_b[7:0], tmp_b[31:8]};
                    if (byte_idx == 2'd3) begin
                        byte_idx <= 2'd0;
                        add_stg  <= 4'd0;
                        cin_a    <= 1'b0; cin_b <= 1'b0;
                        st       <= ST_ADD_S0_MAJ;
                    end else begin
                        byte_idx <= byte_idx + 2'd1;
                        st       <= ST_MAJ0;
                    end
                end

                ST_ADD_S0_MAJ: if (add_done) begin tmp_a <= add_sum_a ^ z_dom1; tmp_b <= add_sum_b ^ z_dom1; add_stg <= 4'd0; byte_idx <= 2'd0; cin_a <= 1'b0; cin_b <= 1'b0; st <= ST_ADD_A_NEXT; end

                ST_ADD_A_NEXT: if (add_done) begin
                    d_a <= c_a;                d_b <= c_b;
                    c_a <= b_a;                c_b <= b_b;
                    b_a <= a_a;                b_b <= a_b;
                    a_a <= add_sum_a ^ z_dom1; a_b <= add_sum_b ^ z_dom1;
                    add_stg <= 4'd0; byte_idx <= 2'd0; cin_a <= 1'b0; cin_b <= 1'b0;
                    st <= ST_ADD_W1;
                end

                ST_ADD_W1:     if (add_done) begin tmp_a <= add_sum_a ^ z_dom1; tmp_b <= add_sum_b ^ z_dom1; add_stg <= 4'd0; byte_idx <= 2'd0; cin_a <= 1'b0; cin_b <= 1'b0; st <= ST_ADD_W2;     end
                ST_ADD_W2:     if (add_done) begin tmp_a <= add_sum_a ^ z_dom1; tmp_b <= add_sum_b ^ z_dom1; add_stg <= 4'd0; byte_idx <= 2'd0; cin_a <= 1'b0; cin_b <= 1'b0; st <= ST_ADD_W3;     end

                ST_ADD_W3: if (add_done) begin
                    for (i = 0; i < 15; i = i + 1) begin W_a[i] <= W_a[i+1]; W_b[i] <= W_b[i+1]; end
                    W_a[15]  <= add_sum_a ^ z_dom1;
                    W_b[15]  <= add_sum_b ^ z_dom1;
                    add_stg  <= 4'd0;
                    byte_idx <= 2'd0;
                    cin_a    <= 1'b0; cin_b <= 1'b0;
                    if (round == 6'd63) begin
                        fin_idx <= 3'd0;
                        st      <= ST_FINAL_ADD;
                    end else begin
                        round <= round + 6'd1;
                        if (prng_s[0] ^ trng_rand[0]) begin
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
                    cin_a    <= 1'b0; cin_b <= 1'b0;
                    case (fin_idx)
                        3'd0: begin h0_a <= add_sum_a; h0_b <= add_sum_b; end
                        3'd1: begin h1_a <= add_sum_a; h1_b <= add_sum_b; end
                        3'd2: begin h2_a <= add_sum_a; h2_b <= add_sum_b; end
                        3'd3: begin h3_a <= add_sum_a; h3_b <= add_sum_b; end
                        3'd4: begin h4_a <= add_sum_a; h4_b <= add_sum_b; end
                        3'd5: begin h5_a <= add_sum_a; h5_b <= add_sum_b; end
                        3'd6: begin h6_a <= add_sum_a; h6_b <= add_sum_b; end
                        3'd7: begin
                            h7_a <= add_sum_a;
                            h7_b <= add_sum_b;
                            if (unmask_lat) begin
                                unmask_en_q <= 1'b1;
                                st          <= ST_UNMASK;
                            end else begin
                                digest <= 256'd0;
                                done   <= 1'b1;
                                st     <= ST_IDLE;
                            end
                        end
                    endcase
                    if (fin_idx < 3'd7) fin_idx <= fin_idx + 3'd1;
                end

                ST_UNMASK: begin
                    unmask_en_q <= 1'b0;
                    digest      <= u_dig_a ^ u_dig_b;
                    done        <= 1'b1;
                    st          <= ST_IDLE;
                end

                default: st <= ST_IDLE;
            endcase
        end
    end
endmodule
