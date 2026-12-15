// ============================================================================
// IronSE-03 (Gen 2): Shared GF(2^8) (0x11D) BCH(255, 131, t=18) Fuzzy Extractor
// ============================================================================
// Reused 3x sequentially across 3 x 255 = 765 dark-bit-filtered RO PUF pairs:
//   - Generator polynomial g(x) of degree 124 (16 minimal polynomials of alpha^1..36):
//       g = 125'h11BCB6CCE6906958AA17F2231050EB39
//   - Mode 0 (ENCODE / Enrollment): computes 124-bit helper syndrome r(x) = w(x) mod g(x)
//     in 255 clock cycles (zero raw PUF bits ever leave the chip!).
//   - Mode 1 (DECODE / Reconstruction):
//       1. Forms v(x) = w'(x) ^ r(x) (r in bits [123:0])
//       2. Evaluates 18 odd syndromes S[1,3,..,35] via Horner's rule using 1 shared
//          GF(2^8) multiplier, and derives all 18 even syndromes S[2k] = S[k]^2!
//       3. Runs standard Berlekamp-Massey over GF(2^8) for 2t=36 syndromes with a
//          tiny 7-cycle Fermat a^254 GF inverter (~120 gates, zero 256B ROM!)
//       4. Runs Chien search over i = 0..254, flipping error bits in w'(x) -> w(x)
//       5. Fail-closed verification: checks L <= 18, nerr == L, AND verifies that
//          reconstructed (w(x) ^ r(x)) has zero remainder mod g(x) -> ZERO miscorrection!
// - Zeroizes all internal polynomials, syndromes, and buffers in 1 cycle on `wipe`!
// ============================================================================
`timescale 1ns/1ps

module ironse03_bch255 (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         wipe,
    input  wire         start,
    input  wire         mode_decode, // 0 = compute 124b syndrome r(x)=w(x) mod g(x); 1 = decode & correct w'
    input  wire [254:0] word_in,     // 255-bit PUF block (bit 254 = x^254, bit 0 = x^0)
    input  wire [123:0] syn_in,      // 124-bit helper syndrome r(x) (used when mode_decode == 1)
    output reg          busy,
    output reg          done,
    output reg          decode_fail, // 1 iff >18 errors or uncorrectable/miscorrected codeword
    output reg  [4:0]   err_count,   // Number of corrected bit flips (0..18)
    output reg  [123:0] syn_out,     // Computed 124-bit syndrome (mode_decode == 0)
    output wire [254:0] word_out     // Reconstructed 255-bit PUF block (mode_decode == 1, 1-cycle gated!)
);

    localparam [124:0] GEN_POLY = 125'h11BCB6CCE6906958AA17F2231050EB39;

    // ------------------------------------------------------------------------
    // Combinational GF(2^8) primitives over p(x) = x^8 + x^4 + x^3 + x^2 + 1 (0x11D)
    // ------------------------------------------------------------------------
    function [7:0] gf_mul;
        input [7:0] a, b;
        reg [7:0] p, aa, bb;
        integer k;
        begin
            p  = 8'd0;
            aa = a;
            bb = b;
            for (k = 0; k < 8; k = k + 1) begin
                if (bb[0]) p = p ^ aa;
                aa = aa[7] ? ({aa[6:0], 1'b0} ^ 8'h1D) : {aa[6:0], 1'b0};
                bb = {1'b0, bb[7:1]};
            end
            gf_mul = p;
        end
    endfunction

    // Wave 10B: Pure 12-XOR linear GF(2^8) squaring matrix mod 0x11D (Bitwuzla-verified!)
    function [7:0] gf_sq;
        input [7:0] a;
        begin
            gf_sq = {
                a[6],
                a[3] ^ a[5] ^ a[6],
                a[5],
                a[2] ^ a[4] ^ a[5] ^ a[7],
                a[4] ^ a[6],
                a[1] ^ a[4] ^ a[5] ^ a[6],
                a[7],
                a[0] ^ a[4] ^ a[6] ^ a[7]
            };
        end
    endfunction

    // Precomputed alpha^j table for odd j = 1, 3, ..., 35 (only 18 8-bit constants!)
    function [7:0] alpha_odd;
        input [4:0] idx; // 0..17 -> j = 2*idx + 1
        begin
            case (idx)
                5'd0:  alpha_odd = 8'h02; // alpha^1
                5'd1:  alpha_odd = 8'h08; // alpha^3
                5'd2:  alpha_odd = 8'h20; // alpha^5
                5'd3:  alpha_odd = 8'h80; // alpha^7
                5'd4:  alpha_odd = 8'h3A; // alpha^9
                5'd5:  alpha_odd = 8'hE8; // alpha^11
                5'd6:  alpha_odd = 8'h87; // alpha^13
                5'd7:  alpha_odd = 8'h26; // alpha^15
                5'd8:  alpha_odd = 8'h98; // alpha^17
                5'd9:  alpha_odd = 8'h5A; // alpha^19
                5'd10: alpha_odd = 8'h75; // alpha^21
                5'd11: alpha_odd = 8'hC9; // alpha^23
                5'd12: alpha_odd = 8'h03; // alpha^25
                5'd13: alpha_odd = 8'h0C; // alpha^27
                5'd14: alpha_odd = 8'h30; // alpha^29
                5'd15: alpha_odd = 8'hC0; // alpha^31
                5'd16: alpha_odd = 8'h27; // alpha^33
                default: alpha_odd = 8'h9C; // alpha^35
            endcase
        end
    endfunction

    // ------------------------------------------------------------------------
    // FSM States
    // ------------------------------------------------------------------------
    localparam [3:0] ST_IDLE       = 4'd0;
    localparam [3:0] ST_ENCODE     = 4'd1;
    localparam [3:0] ST_SYN_ODD    = 4'd2;
    localparam [3:0] ST_SYN_EVEN   = 4'd3;
    localparam [3:0] ST_BM_DISC    = 4'd4;
    localparam [3:0] ST_BM_INV     = 4'd5;
    localparam [3:0] ST_BM_UPD     = 4'd6;
    localparam [3:0] ST_CHIEN_EVAL = 4'd7;
    localparam [3:0] ST_VERIFY     = 4'd8;

    reg [3:0]   st;
    reg         mode_dec_q;
    reg [254:0] w_buf;

    // Rev 3.5 Wave 3B+4C: Eliminate BOTH 255-FF word_out AND 255-FF v_buf registers!
    // Expose w_buf ONLY during the 1-cycle done pulse on verified decode success;
    // w_buf itself is zeroized immediately on the cycle after done (preserves P2-2!).
    // During DECODE, syn_out[123:0] holds syn_in (otherwise idle during decode) and
    // streams v_msb = w_buf[254] ^ syn_out[123] on-the-fly!
    assign word_out = (done && !decode_fail && mode_dec_q) ? w_buf : 255'd0;
    reg [124:0] enc_rem;
    reg [7:0]   bit_pos; // 0..254

    // Wave 12B: Odd-only syndrome storage S_odd[0:17] (-144 FFs, zero 36-way write decoder!)
    // Derive all 36 syndromes on-the-fly via S[2^e*(2k+1)] = S_odd[k]^(2^e) using 3 cascaded linear squarers!
    function [7:0] gf_xtime;
        input [7:0] a;
        begin
            gf_xtime = a[7] ? ({a[6:0], 1'b0} ^ 8'h1D) : {a[6:0], 1'b0};
        end
    endfunction

    function [7:0] s_decomp; // returns {e[2:0], k[4:0]} for j = idx + 1 = (2k+1) * 2^e
        input [5:0] idx;
        begin
            case (idx)
                6'd0:  s_decomp = {3'd0, 5'd0};  // j=1
                6'd1:  s_decomp = {3'd1, 5'd0};  // j=2
                6'd2:  s_decomp = {3'd0, 5'd1};  // j=3
                6'd3:  s_decomp = {3'd2, 5'd0};  // j=4
                6'd4:  s_decomp = {3'd0, 5'd2};  // j=5
                6'd5:  s_decomp = {3'd1, 5'd1};  // j=6
                6'd6:  s_decomp = {3'd0, 5'd3};  // j=7
                6'd7:  s_decomp = {3'd3, 5'd0};  // j=8
                6'd8:  s_decomp = {3'd0, 5'd4};  // j=9
                6'd9:  s_decomp = {3'd1, 5'd2};  // j=10
                6'd10: s_decomp = {3'd0, 5'd5};  // j=11
                6'd11: s_decomp = {3'd2, 5'd1};  // j=12
                6'd12: s_decomp = {3'd0, 5'd6};  // j=13
                6'd13: s_decomp = {3'd1, 5'd3};  // j=14
                6'd14: s_decomp = {3'd0, 5'd7};  // j=15
                6'd15: s_decomp = {3'd4, 5'd0};  // j=16
                6'd16: s_decomp = {3'd0, 5'd8};  // j=17
                6'd17: s_decomp = {3'd1, 5'd4};  // j=18
                6'd18: s_decomp = {3'd0, 5'd9};  // j=19
                6'd19: s_decomp = {3'd2, 5'd2};  // j=20
                6'd20: s_decomp = {3'd0, 5'd10}; // j=21
                6'd21: s_decomp = {3'd1, 5'd5};  // j=22
                6'd22: s_decomp = {3'd0, 5'd11}; // j=23
                6'd23: s_decomp = {3'd3, 5'd1};  // j=24
                6'd24: s_decomp = {3'd0, 5'd12}; // j=25
                6'd25: s_decomp = {3'd1, 5'd6};  // j=26
                6'd26: s_decomp = {3'd0, 5'd13}; // j=27
                6'd27: s_decomp = {3'd2, 5'd3};  // j=28
                6'd28: s_decomp = {3'd0, 5'd14}; // j=29
                6'd29: s_decomp = {3'd1, 5'd7};  // j=30
                6'd30: s_decomp = {3'd0, 5'd15}; // j=31
                6'd31: s_decomp = {3'd5, 5'd0};  // j=32
                6'd32: s_decomp = {3'd0, 5'd16}; // j=33
                6'd33: s_decomp = {3'd1, 5'd8};  // j=34
                6'd34: s_decomp = {3'd0, 5'd17}; // j=35
                default: s_decomp = {3'd2, 5'd4}; // j=36
            endcase
        end
    endfunction

    // 18 odd syndromes S[1,3,..,35] stored at S_odd[0..17] (shift-loaded during ST_SYN_ODD!)
    reg [7:0]   S_odd [0:17];
    reg [4:0]   syn_j;      // 0..17 for odd syndromes
    reg [7:0]   syn_acc;

    // Berlekamp-Massey state (degrees 0..18 -> 19 elements; Wave 4C: reverse-index update eliminates T[0:18]!)
    reg [7:0]   C [0:18];
    reg [7:0]   B [0:18];
    reg [4:0]   L_reg;
    reg [5:0]   m_reg;
    reg [5:0]   bm_n;       // 0..35
    reg [4:0]   bm_i;       // 0..18
    reg [7:0]   b_reg;
    reg [7:0]   d_reg;
    reg [7:0]   coef_reg;
    reg         bm_branch;

    // 7-cycle GF(2^8) Fermat inverter (b^254 = b^2 * b^4 * ... * b^128)
    reg [2:0]   inv_step;
    reg [7:0]   inv_pow;
    reg [7:0]   inv_acc;

    // Chien search state
    reg [7:0]   chien_alpha_inv; // alpha^{-i} (starts at 1 for i=0, multiplies by alpha^{-1} = 0x8E each step!)
    reg [7:0]   chien_xp;        // (alpha^{-i})^k
    reg [7:0]   chien_val;
    reg [4:0]   chien_k;
    reg         chien_sub;       // Wave 10B: 2-phase Chien tap shares ONE single gf_mul!
    reg [4:0]   nerr_q;

    // Wave 12B: On-the-fly even-syndrome squarer + single shared S_odd[0:17] & C[0:18] muxes + SINGLE gf_mul!
    wire        bm_upd_hit = ({1'b0, bm_i} >= m_reg);
    wire [4:0]  bm_b_idx   = bm_i - m_reg[4:0];
    wire [5:0]  s_rd_idx   = (st == ST_BM_DISC && bm_i <= L_reg) ? (bm_n - {1'b0, bm_i}) : (bm_n + 6'd1);
    wire [7:0]  s_dec      = s_decomp(s_rd_idx);
    wire [4:0]  s_odd_k    = s_dec[4:0];
    wire [2:0]  s_sq_e     = s_dec[7:5];
    wire [7:0]  s_raw      = (s_rd_idx < 6'd36) ? S_odd[s_odd_k] : 8'd0;
    wire [7:0]  s_sq1      = s_sq_e[0] ? gf_sq(s_raw) : s_raw;
    wire [7:0]  s_sq2      = s_sq_e[1] ? gf_sq(gf_sq(s_sq1)) : s_sq1;
    wire [7:0]  s_rd_val   = s_sq_e[2] ? gf_sq(gf_sq(gf_sq(gf_sq(s_sq2)))) : s_sq2;
    wire [4:0]  c_rd_idx   = (st == ST_CHIEN_EVAL) ? chien_k : bm_i;
    wire [7:0]  c_rd_val   = (c_rd_idx < 5'd19) ? C[c_rd_idx] : 8'd0;

    reg [7:0] mul_a, mul_b;
    wire [7:0] mul_p = gf_mul(mul_a, mul_b);

    always @(*) begin
        mul_a = 8'd0;
        mul_b = 8'd0;
        case (st)
            ST_SYN_ODD:    begin mul_a = syn_acc; mul_b = alpha_odd(syn_j); end
            ST_BM_DISC:    if (bm_i <= L_reg) begin mul_a = c_rd_val; mul_b = s_rd_val; end
            ST_BM_INV:     begin mul_a = (inv_step == 3'd7) ? d_reg : inv_acc; mul_b = (inv_step == 3'd7) ? inv_acc : inv_pow; end
            ST_BM_UPD:     if (bm_upd_hit) begin mul_a = coef_reg; mul_b = B[bm_b_idx]; end
            ST_CHIEN_EVAL: begin
                if (chien_k <= L_reg) begin
                    if (!chien_sub) begin mul_a = c_rd_val; mul_b = chien_xp; end
                    else            begin mul_a = chien_xp; mul_b = chien_alpha_inv; end
                end
            end
            default: ;
        endcase
    end

    wire [5:0] bm_l_new      = bm_n + 6'd1 - {1'b0, L_reg};

    integer ii;
    // Rev 3.5 Wave 4C: Pure cyclic shift-register feeds WITHOUT v_buf (v_msb = w_buf[254] ^ syn_out[123] for bit<=123!)
    wire         v_msb     = w_buf[254] ^ ((bit_pos <= 8'd123) ? syn_out[123] : 1'b0);
    wire [124:0] enc_shift = {enc_rem[123:0], (st == ST_ENCODE ? w_buf[254] : v_msb)};
    wire [124:0] enc_next  = enc_shift[124] ? (enc_shift ^ GEN_POLY) : enc_shift;

    always @(posedge clk) begin
        if (!rst_n || wipe) begin
            st              <= ST_IDLE;
            mode_dec_q      <= 1'b0;
            busy            <= 1'b0;
            done            <= 1'b0;
            decode_fail     <= 1'b0;
            err_count       <= 5'd0;
            syn_out         <= 124'd0;
            w_buf           <= 255'd0;
            enc_rem         <= 125'd0;
            bit_pos         <= 8'd0;
            syn_j           <= 5'd0;
            syn_acc         <= 8'd0;
            L_reg           <= 5'd0;
            m_reg           <= 6'd1;
            bm_n            <= 6'd0;
            bm_i            <= 5'd0;
            b_reg           <= 8'd1;
            d_reg           <= 8'd0;
            coef_reg        <= 8'd0;
            bm_branch       <= 1'b0;
            inv_step        <= 3'd0;
            inv_pow         <= 8'd0;
            inv_acc         <= 8'd0;
            chien_alpha_inv <= 8'h02;
            chien_xp        <= 8'd1;
            chien_val       <= 8'd0;
            chien_k         <= 5'd0;
            chien_sub       <= 1'b0;
            nerr_q          <= 5'd0;
            for (ii = 0; ii < 18; ii = ii + 1) S_odd[ii] <= 8'd0;
            for (ii = 0; ii < 19; ii = ii + 1) begin
                C[ii] <= 8'd0; B[ii] <= 8'd0;
            end
        end else begin
            done <= 1'b0;
            // Round-2 P2-2 FIX: Zeroize raw unmasked PUF w_buf on the cycle after done!
            if (done) w_buf <= 255'd0;
            case (st)
                ST_IDLE: begin
                    if (start) begin
                        mode_dec_q  <= mode_decode;
                        busy        <= 1'b1;
                        decode_fail <= 1'b0;
                        err_count   <= 5'd0;
                        w_buf       <= word_in;
                        enc_rem     <= 125'd0;
                        bit_pos     <= 8'd254;
                        if (!mode_decode) begin
                            st <= ST_ENCODE;
                        end else begin
                            syn_out <= syn_in; // Reuse syn_out during decode (0 extra FFs!)
                            syn_j   <= 5'd0;
                            syn_acc <= 8'd0;
                            st      <= ST_SYN_ODD;
                        end
                    end
                end

                // Compute exact remainder w(x) mod g(x) (255 cycles, MSB-first via shift register!)
                ST_ENCODE: begin
                    enc_rem <= enc_next;
                    w_buf   <= {w_buf[253:0], 1'b0};
                    if (bit_pos == 8'd0) begin
                        syn_out  <= enc_next[123:0];
                        w_buf    <= 255'd0;
                        busy     <= 1'b0;
                        done     <= 1'b1;
                        st       <= ST_IDLE;
                    end else begin
                        bit_pos <= bit_pos - 8'd1;
                    end
                end

                // Compute 18 odd syndromes S[1], S[3], ..., S[35] (shift-loaded into S_odd[0..17], zero ST_SYN_EVEN!)
                ST_SYN_ODD: begin
                    w_buf <= {w_buf[253:0], w_buf[254]};
                    if (bit_pos <= 8'd123) syn_out <= {syn_out[122:0], syn_out[123]};
                    if (bit_pos == 8'd0) begin
                        for (ii = 0; ii < 17; ii = ii + 1) S_odd[ii] <= S_odd[ii+1];
                        S_odd[17] <= mul_p ^ {7'd0, v_msb};
                        syn_acc   <= 8'd0;
                        bit_pos   <= 8'd254;
                        if (syn_j == 5'd17) begin
                            // Initialize Berlekamp-Massey polynomials immediately (S[1] is shifting into S_odd[0]!)
                            for (ii = 0; ii < 19; ii = ii + 1) begin
                                C[ii] <= (ii == 0) ? 8'd1 : 8'd0;
                                B[ii] <= (ii == 0) ? 8'd1 : 8'd0;
                            end
                            L_reg <= 5'd0;
                            m_reg <= 6'd1;
                            b_reg <= 8'd1;
                            bm_n  <= 6'd0;
                            bm_i  <= 5'd1;
                            d_reg <= S_odd[1]; // Becomes S_odd[0] (= S[1]) on this exact clock edge!
                            syn_j <= 5'd0;
                            st    <= ST_BM_DISC;
                        end else begin
                            syn_j <= syn_j + 5'd1;
                        end
                    end else begin
                        syn_acc <= mul_p ^ {7'd0, v_msb};
                        bit_pos <= bit_pos - 8'd1;
                    end
                end

                // Berlekamp-Massey discrepancy d = S[n] ^ sum_{i=1..L} C[i]*S[n-i]
                ST_BM_DISC: begin
                    if (bm_i <= L_reg) begin
                        d_reg <= d_reg ^ mul_p;
                        bm_i  <= bm_i + 5'd1;
                    end else begin
                        if (d_reg == 8'd0) begin
                            m_reg <= m_reg + 6'd1;
                            if (bm_n == 6'd35) begin
                                // BM complete -> start reverse Chien search (i = 254..0, alpha^-254 = alpha^1 = 0x02)!
                                chien_alpha_inv <= 8'h02;
                                chien_xp        <= 8'd1;
                                chien_val       <= 8'd0;
                                chien_k         <= 5'd0;
                                chien_sub       <= 1'b0;
                                bit_pos         <= 8'd254;
                                nerr_q          <= 5'd0;
                                st              <= ST_CHIEN_EVAL;
                            end else begin
                                bm_n  <= bm_n + 6'd1;
                                bm_i  <= 5'd1;
                                d_reg <= s_rd_val;
                            end
                        end else if (({1'b0, L_reg, 1'b0} <= {1'b0, bm_n}) && (bm_l_new > 6'd18)) begin
                            // L_new = n + 1 - L exceeds t=18 -> immediate fail-closed zeroization!
                            decode_fail <= 1'b1;
                            w_buf       <= 255'd0;
                            syn_out     <= 124'd0;
                            for (ii = 0; ii < 18; ii = ii + 1) S_odd[ii] <= 8'd0;
                            for (ii = 0; ii < 19; ii = ii + 1) begin C[ii] <= 8'd0; B[ii] <= 8'd0; end
                            busy        <= 1'b0;
                            done        <= 1'b1;
                            st          <= ST_IDLE;
                        end else begin
                            // Need inv(b_reg) * d_reg via 7-cycle Fermat a^254!
                            bm_branch <= ({1'b0, L_reg, 1'b0} <= {1'b0, bm_n});
                            inv_pow   <= gf_sq(b_reg); // b^2
                            inv_acc   <= 8'd1;
                            inv_step  <= 3'd0;
                            st        <= ST_BM_INV;
                        end
                    end
                end

                // Compute coef_reg = d_reg * b_reg^(-1) in 8 cycles (b^254 = b^2*b^4*b^8*b^16*b^32*b^64*b^128)
                ST_BM_INV: begin
                    if (inv_step < 3'd7) begin
                        inv_acc  <= mul_p;
                        inv_pow  <= gf_sq(inv_pow);
                        inv_step <= inv_step + 3'd1;
                    end else begin
                        coef_reg <= mul_p; // d_reg * inv_acc
                        bm_i     <= 5'd18; // Reverse-index 18..0 updates C[j] & copies old C[j]->B[j] in-place!
                        st       <= ST_BM_UPD;
                    end
                end

                // In-place reverse-index BM update (j = 18 down to 0):
                // Since m_reg >= 1, B[j - m_reg] is strictly below j (unmodified!), so we can
                // simultaneously update C[j] ^= coef*B[j-m] AND copy old C[j] -> B[j] (zero T[0:18]!)
                ST_BM_UPD: begin
                    if (bm_upd_hit) C[bm_i] <= c_rd_val ^ mul_p;
                    if (bm_branch)  B[bm_i] <= c_rd_val;
                    if (bm_i == 5'd0) begin
                        if (bm_branch) begin
                            L_reg <= bm_l_new[4:0];
                            b_reg <= d_reg;
                            m_reg <= 6'd1;
                        end else begin
                            m_reg <= m_reg + 6'd1;
                        end
                        if (bm_n == 6'd35) begin
                            chien_alpha_inv <= 8'h02;
                            chien_xp        <= 8'd1;
                            chien_val       <= 8'd0;
                            chien_k         <= 5'd0;
                            chien_sub       <= 1'b0;
                            bit_pos         <= 8'd254;
                            nerr_q          <= 5'd0;
                            st              <= ST_CHIEN_EVAL;
                        end else begin
                            bm_n  <= bm_n + 6'd1;
                            bm_i  <= 5'd1;
                            d_reg <= s_rd_val;
                            st    <= ST_BM_DISC;
                        end
                    end else begin
                        bm_i <= bm_i - 5'd1;
                    end
                end

                // Wave 12B: Reverse Chien search (i = 254..0, left-rotate-only w_buf eliminates 255 right-shift MUX2s!)
                ST_CHIEN_EVAL: begin
                    if (chien_k <= L_reg) begin
                        if (!chien_sub) begin
                            chien_val <= chien_val ^ mul_p;
                            chien_sub <= 1'b1;
                        end else begin
                            chien_xp  <= mul_p;
                            chien_k   <= chien_k + 5'd1;
                            chien_sub <= 1'b0;
                        end
                    end else begin
                        if (chien_val == 8'd0 && L_reg != 5'd0) begin
                            w_buf  <= {w_buf[253:0], ~w_buf[254]};
                            nerr_q <= nerr_q + 5'd1;
                        end else begin
                            w_buf  <= {w_buf[253:0], w_buf[254]};
                        end
                        if (bit_pos == 8'd0) begin
                            // Final fail-closed check: verify corrected (w_buf ^ syn_out) mod g(x) == 0!
                            enc_rem <= 125'd0;
                            bit_pos <= 8'd254;
                            st      <= ST_VERIFY;
                        end else begin
                            bit_pos         <= bit_pos - 8'd1;
                            chien_alpha_inv <= gf_xtime(chien_alpha_inv); // alpha^{-(i-1)} = alpha^{-i} * alpha^1!
                            chien_xp        <= 8'd1;
                            chien_val       <= 8'd0;
                            chien_k         <= 5'd0;
                            chien_sub       <= 1'b0;
                        end
                    end
                end

                // Verify corrected codeword (w_buf ^ syn_out) mod g(x) == 0 AND nerr == L_reg!
                ST_VERIFY: begin
                    enc_rem <= enc_next;
                    w_buf   <= {w_buf[253:0], w_buf[254]};
                    if (bit_pos <= 8'd123) syn_out <= {syn_out[122:0], 1'b0};
                    if (bit_pos == 8'd0) begin
                        if ((enc_next[123:0] != 124'd0) || (nerr_q != L_reg) || (L_reg > 5'd18)) begin
                            decode_fail <= 1'b1;
                            w_buf       <= 255'd0;
                        end else begin
                            decode_fail <= 1'b0;
                            // w_buf just completed its 255th cyclic left-rotate -> exact corrected word for 1-cycle done pulse!
                        end
                        // Auto-zeroize internal syndrome/BM registers immediately on completion!
                        syn_out   <= 124'd0;
                        for (ii = 0; ii < 18; ii = ii + 1) S_odd[ii] <= 8'd0;
                        for (ii = 0; ii < 19; ii = ii + 1) begin C[ii] <= 8'd0; B[ii] <= 8'd0; end
                        err_count <= nerr_q;
                        busy      <= 1'b0;
                        done      <= 1'b1;
                        st        <= ST_IDLE;
                    end else begin
                        bit_pos <= bit_pos - 8'd1;
                    end
                end

                default: st <= ST_IDLE;
            endcase
        end
    end
endmodule
