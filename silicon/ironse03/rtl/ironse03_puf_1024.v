// ============================================================================
// IronSE-03 (Gen 2): 1,024-Pair Dark-Bit-Masked Differential Silicon RO PUF
// ============================================================================
// - 32x32 matrix-muxed array of 1,024 matched pairs of 11-stage ring oscillators
//   (only 64 row/col select FFs instead of 1,024 one-hot FFs!).
// - Shared 16-bit async ripple counters (zero Nyquist aliasing at any clk freq),
//   glitch-free CLEAR -> ARM -> RUN -> SETTLE phase sequencer, and 5-round
//   temporal majority voting + minimum frequency-delta margin measurement!
// - Streams (pair_idx[9:0], bit_val, stable_all5, margin_min[15:0], bit_valid)
//   sequentially so the chip never needs a 1,024-FF raw storage bank.
// - On `wipe`: immediately halts all oscillators and clears counters/outputs.
// ============================================================================
`timescale 1ns/1ps

module ironse03_puf_1024 #(
    parameter [9:0]  WIN_CYCLES = 10'd255, // Safe <26k ticks even at 1.1 GHz FF/5V (zero 16b wrap!)
    parameter [2:0]  VOTE_ROUNDS = 3'd5
)(
    input  wire        clk,
    input  wire        rst_n,
    input  wire        wipe,
    input  wire        start,          // Pulse high to run a full 1,024-pair scan
`ifdef FORMAL
`ifndef FORMAL_PUF_SILICON
`define PUF_USE_ABSTRACT_FORMAL
`endif
`endif

`ifdef SIMULATION
    input  wire [15:0] sim_noise_mask, // Optional testbench noise injection seed
    input  wire [5:0]  sim_flip_cnt,   // Optional deterministic flips per 255-bit block (0..20)
`endif
    output reg         busy,
    output reg         done,
    output reg         bit_valid,      // 1-cycle pulse per completed pair (0..1023)
    output reg  [9:0]  pair_idx,
    output reg         bit_val,        // 5-round majority-voted PUF bit
    output reg         bit_stable,     // 1 iff all 5 rounds agreed (zero flips)
    output reg  [15:0] bit_margin      // Min |cnt_a - cnt_b| across all 5 rounds
);

`ifdef FORMAL
`ifndef FORMAL_PUF_SILICON
`define PUF_USE_ABSTRACT_FORMAL
`endif
`endif

`ifdef SIMULATION
    // Deterministic 1,024-bit synthetic silicon PUF with controllable margin & noise injection
    // (Allows full end-to-end dark-bit masking + BCH(255,131,t=18) error-correction testing!)
    reg [9:0] idx_q;
    wire [31:0] hash_mix = ({22'd0, idx_q} * 32'h9E37_79B1) ^ 32'hA5C3_5A3C;
    wire        base_bit = hash_mix[15] ^ hash_mix[7] ^ hash_mix[3];
    // Mark 25% of pairs (every 4th pair, idx[1:0] == 2'b11) as low-margin "dark bits"
    wire        is_dark  = (idx_q[1:0] == 2'b11);
    wire [15:0] syn_marg = is_dark ? {12'd0, hash_mix[3:0]} : (16'd120 + {8'd0, hash_mix[11:4]});

    // Optional deterministic bit-flip injection into the 765 unmasked pairs for BCH stress testing:
    // Spread flips cleanly across each 255-bit block (stride 11) so testbench can inject 0..20 errors/block!
    reg  [9:0]  good_seen;
    wire [7:0]  pos_in_blk = (good_seen >= 10'd510) ? (good_seen - 10'd510) :
                             (good_seen >= 10'd255) ? (good_seen - 10'd255) : good_seen[7:0];
    wire        inject_flip = (!is_dark) && (sim_flip_cnt != 6'd0) &&
                              ((pos_in_blk % 8'd11) == 8'd0) &&
                              ((pos_in_blk / 8'd11) < {2'd0, sim_flip_cnt}) &&
                              (good_seen < 10'd765);

    reg done_pend;
    always @(posedge clk) begin
        if (!rst_n || wipe) begin
            busy       <= 1'b0;
            done       <= 1'b0;
            done_pend  <= 1'b0;
            bit_valid  <= 1'b0;
            pair_idx   <= 10'd0;
            idx_q      <= 10'd0;
            good_seen  <= 10'd0;
            bit_val    <= 1'b0;
            bit_stable <= 1'b0;
            bit_margin <= 16'd0;
        end else begin
            bit_valid <= 1'b0;
            done      <= 1'b0; // Clean 1-cycle completion pulse (1 cyc AFTER last bit_valid!)
            if (done_pend) begin
                done_pend <= 1'b0;
                done      <= 1'b1;
                busy      <= 1'b0;
            end else if (start && !busy) begin
                busy      <= 1'b1;
                idx_q     <= 10'd0;
                good_seen <= 10'd0;
            end else if (busy) begin
                pair_idx   <= idx_q;
                bit_val    <= base_bit ^ inject_flip ^ (is_dark & sim_noise_mask[idx_q[5:2]]);
                bit_stable <= !is_dark && !inject_flip;
                bit_margin <= syn_marg;
                bit_valid  <= 1'b1;
                if (!is_dark) good_seen <= good_seen + 10'd1;
                if (idx_q == 10'd1023) begin
                    done_pend <= 1'b1;
                end else begin
                    idx_q <= idx_q + 10'd1;
                end
            end
        end
    end

`elsif PUF_USE_ABSTRACT_FORMAL
    (* anyseq *) wire        sym_bit;
    (* anyseq *) wire        sym_stable;
    (* anyseq *) wire [15:0] sym_margin;
    reg [9:0] idx_q;
    reg       done_pend;
    always @(posedge clk) begin
        if (!rst_n || wipe) begin
            busy       <= 1'b0;
            done       <= 1'b0;
            done_pend  <= 1'b0;
            bit_valid  <= 1'b0;
            pair_idx   <= 10'd0;
            idx_q      <= 10'd0;
            bit_val    <= 1'b0;
            bit_stable <= 1'b0;
            bit_margin <= 16'd0;
        end else begin
            bit_valid <= 1'b0;
            done      <= 1'b0;
            if (done_pend) begin
                done_pend <= 1'b0;
                done      <= 1'b1;
                busy      <= 1'b0;
            end else if (start && !busy) begin
                busy  <= 1'b1;
                idx_q <= 10'd0;
            end else if (busy) begin
                pair_idx   <= idx_q;
                bit_val    <= sym_bit;
                bit_stable <= sym_stable;
                bit_margin <= sym_margin;
                bit_valid  <= 1'b1;
                if (idx_q == 10'd1023) begin
                    done_pend <= 1'b1;
                end else begin
                    idx_q <= idx_q + 10'd1;
                end
            end
        end
    end

`else
    // ========================================================================
    // Silicon GF180MCU / FPGA Implementation: 32x32 Matrix-Muxed 1,024-Pair RO
    // ========================================================================
    localparam [1:0] PH_CLEAR  = 2'd0;
    localparam [1:0] PH_ARM    = 2'd1;
    localparam [1:0] PH_RUN    = 2'd2;
    localparam [1:0] PH_SETTLE = 2'd3;

    reg [1:0]  phase;
    reg [9:0]  idx_q;
    reg [31:0] row_sel_q;   // Glitch-free registered 1-of-32 row select
    reg [31:0] col_sel_q;   // Glitch-free registered 1-of-32 col select
    reg        ro_run_q;
    reg        div_rst_n_q;
    reg [9:0]  win_cnt;
    reg [2:0]  vote_round;
    reg [2:0]  vote_ones;
    reg [15:0] min_margin_q;

`ifdef FORMAL_PUF_SILICON
    // Symbolic async RO ripple counter outputs for unbounded abc pdr proof of exact silicon FSM!
    (* anyseq *) wire [15:0] cnt_a_raw;
    (* anyseq *) wire [15:0] cnt_b_raw;
`else
    // 32 rows x 32 cols = 1,024 matched 7-stage RO pairs (Wave 10A: quiescent-0 inv_1 isolation
    // eliminates 2,112 redundant output-gating ANDs + 1,024 3-input enable legs + 4,096 iso transistors!)
    wire [31:0] row_out_a, row_out_b;
    genvar r, c;
    generate
        for (r = 0; r < 32; r = r + 1) begin : gen_row
            wire        row_en = ro_run_q & row_sel_q[r];
            wire [31:0] col_a, col_b;
            for (c = 0; c < 32; c = c + 1) begin : gen_col
                // Wave 12B: Fold matrix row/col AND directly into nand3_1 RO head (-1,024 and2_1 cells!)
                ironse03_ro_ring11 u_a (.en_r(row_en), .en_c(col_sel_q[c]), .osc_out(col_a[c]));
                ironse03_ro_ring11 u_b (.en_r(row_en), .en_c(col_sel_q[c]), .osc_out(col_b[c]));
            end
            assign row_out_a[r] = |col_a;
            assign row_out_b[r] = |col_b;
        end
    endgenerate

    wire cur_a = |row_out_a;
    wire cur_b = |row_out_b;

    // 16-bit raw RO async ripple counters (read strictly static after 6 settle clks!)
    wire [15:0] cnt_a_raw, cnt_b_raw;
    ironse03_tff_async u_ca0 (.clk_in(cur_a), .rst_n(div_rst_n_q), .q(cnt_a_raw[0]));
    ironse03_tff_async u_cb0 (.clk_in(cur_b), .rst_n(div_rst_n_q), .q(cnt_b_raw[0]));
    genvar d;
    generate
        for (d = 1; d < 16; d = d + 1) begin : gen_cnt
            ironse03_tff_async u_ca (.clk_in(~cnt_a_raw[d-1]), .rst_n(div_rst_n_q), .q(cnt_a_raw[d]));
            ironse03_tff_async u_cb (.clk_in(~cnt_b_raw[d-1]), .rst_n(div_rst_n_q), .q(cnt_b_raw[d]));
        end
    endgenerate
`endif

    // Exact 17-bit signed difference prevents wraparound when |cnt_a - cnt_b| >= 32768
    wire [16:0] cnt_diff   = {1'b0, cnt_a_raw} - {1'b0, cnt_b_raw};
    wire        round_bit  = ~cnt_diff[16];
    wire [16:0] round_abs17= cnt_diff[16] ? (~cnt_diff + 17'd1) : cnt_diff;
    wire [15:0] round_abs  = round_abs17[16] ? 16'hFFFF : round_abs17[15:0];
    wire [2:0]  next_ones  = vote_ones + {2'd0, round_bit};
    wire [15:0] next_marg  = (vote_round == 3'd0 || round_abs < min_margin_q) ? round_abs : min_margin_q;
    localparam [2:0] MAJ_THRESH = (VOTE_ROUNDS >> 1) + 3'd1;

    reg done_pend;
    always @(posedge clk) begin
        if (!rst_n || wipe) begin
            busy         <= 1'b0;
            done         <= 1'b0;
            done_pend    <= 1'b0;
            bit_valid    <= 1'b0;
            pair_idx     <= 10'd0;
            bit_val      <= 1'b0;
            bit_stable   <= 1'b0;
            bit_margin   <= 16'd0;
            phase        <= PH_CLEAR;
            idx_q        <= 10'd0;
            row_sel_q    <= 32'd0;
            col_sel_q    <= 32'd0;
            ro_run_q     <= 1'b0;
            div_rst_n_q  <= 1'b0;
            win_cnt      <= 10'd0;
            vote_round   <= 3'd0;
            vote_ones    <= 3'd0;
            min_margin_q <= 16'hFFFF;
        end else begin
            bit_valid <= 1'b0;
            done      <= 1'b0;
            if (done_pend) begin
                done_pend <= 1'b0;
                done      <= 1'b1;
                busy      <= 1'b0;
            end else if (start && !busy) begin
                busy         <= 1'b1;
                phase        <= PH_CLEAR;
                idx_q        <= 10'd0;
                win_cnt      <= 10'd0;
                vote_round   <= 3'd0;
                vote_ones    <= 3'd0;
                min_margin_q <= 16'hFFFF;
                ro_run_q     <= 1'b0;
                div_rst_n_q  <= 1'b0;
            end else if (busy) begin
                case (phase)
                    PH_CLEAR: begin
                        ro_run_q    <= 1'b0;
                        div_rst_n_q <= 1'b0;
                        row_sel_q   <= (32'h0000_0001 << idx_q[9:5]);
                        col_sel_q   <= (32'h0000_0001 << idx_q[4:0]);
                        if (win_cnt == 10'd3) begin
                            win_cnt     <= 10'd0;
                            div_rst_n_q <= 1'b1;
                            phase       <= PH_ARM;
                        end else begin
                            win_cnt <= win_cnt + 10'd1;
                        end
                    end
                    PH_ARM: begin
                        ro_run_q    <= 1'b0;
                        div_rst_n_q <= 1'b1;
                        if (win_cnt == 10'd3) begin
                            win_cnt  <= 10'd0;
                            ro_run_q <= 1'b1;
                            phase    <= PH_RUN;
                        end else begin
                            win_cnt <= win_cnt + 10'd1;
                        end
                    end
                    PH_RUN: begin
                        div_rst_n_q <= 1'b1;
                        if (win_cnt == WIN_CYCLES) begin
                            win_cnt  <= 10'd0;
                            ro_run_q <= 1'b0;
                            phase    <= PH_SETTLE;
                        end else begin
                            ro_run_q <= 1'b1;
                            win_cnt  <= win_cnt + 10'd1;
                        end
                    end
                    default: begin // PH_SETTLE: 8 full clk cycles stopped -> capture at cyc 6, clear at cyc 7
                        ro_run_q <= 1'b0;
                        if (win_cnt == 10'd6) begin
                            div_rst_n_q <= 1'b1;
                            win_cnt     <= 10'd7;
                            if (vote_round == (VOTE_ROUNDS - 3'd1)) begin
                                pair_idx     <= idx_q;
                                bit_val      <= (next_ones >= MAJ_THRESH);
                                bit_stable   <= (next_ones == 3'd0) || (next_ones == VOTE_ROUNDS);
                                bit_margin   <= next_marg;
                                bit_valid    <= 1'b1;
                                vote_round   <= 3'd0;
                                vote_ones    <= 3'd0;
                                min_margin_q <= 16'hFFFF;
                                if (idx_q == 10'd1023) begin
                                    done_pend <= 1'b1;
                                    row_sel_q <= 32'd0;
                                    col_sel_q <= 32'd0;
                                end else begin
                                    idx_q <= idx_q + 10'd1;
                                end
                            end else begin
                                vote_round   <= vote_round + 3'd1;
                                vote_ones    <= next_ones;
                                min_margin_q <= next_marg;
                            end
                        end else if (win_cnt == 10'd7) begin
                            win_cnt     <= 10'd0;
                            div_rst_n_q <= 1'b0;
                            phase       <= PH_CLEAR;
                        end else begin
                            div_rst_n_q <= 1'b1;
                            win_cnt     <= win_cnt + 10'd1;
                        end
                    end
                endcase
            end else begin
                ro_run_q    <= 1'b0;
                div_rst_n_q <= 1'b0;
                row_sel_q   <= 32'd0;
                col_sel_q   <= 32'd0;
            end
        end
    end

`ifdef FORMAL_PUF_SILICON
    reg       f_past_valid;
    reg [3:0] f_arm_cnt;
    reg [3:0] f_settle_cnt;
    initial begin
        f_past_valid = 1'b0;
        f_arm_cnt    = 4'd0;
        f_settle_cnt = 4'd0;
    end
    always @(posedge clk) begin
        f_past_valid <= 1'b1;
        if (!rst_n || wipe) begin
            f_arm_cnt    <= 4'd0;
            f_settle_cnt <= 4'd0;
        end else begin
            // Consecutive cycles with div_rst_n_q==1 && ro_run_q==0
            if (div_rst_n_q && !ro_run_q) begin
                f_arm_cnt    <= (f_arm_cnt    == 4'd15) ? 4'd15 : (f_arm_cnt    + 4'd1);
                f_settle_cnt <= (f_settle_cnt == 4'd15) ? 4'd15 : (f_settle_cnt + 4'd1);
            end else begin
                f_arm_cnt    <= 4'd0;
                f_settle_cnt <= 4'd0;
            end
        end
    end

    always @(posedge clk) begin
        if (!f_past_valid) begin
            assume(!rst_n);
        end else begin
            // P1: Zero simultaneous RO contention (<=1 row and <=1 col selected at ALL times t=0..inf!)
            assert((row_sel_q & (row_sel_q - 32'd1)) == 32'd0);
            assert((col_sel_q & (col_sel_q - 32'd1)) == 32'd0);

            // P2: Strict oscillator gating (ROs can ONLY oscillate during PH_RUN with div_rst_n_q==1!)
            if (ro_run_q) begin
                assert(busy);
                assert(phase == PH_RUN);
                assert(div_rst_n_q);
                assert(row_sel_q != 32'd0);
                assert(col_sel_q != 32'd0);
                assert(!done_pend);
            end

            // P3: Glitch-free counter release (div_rst_n_q high & RO off for 4 full PH_ARM cycles before RO starts!)
            if (ro_run_q && !$past(ro_run_q)) begin
                assert(f_arm_cnt >= 4'd4);
            end

            // P4: Glitch-free static counter capture (RO stopped >= 6 full PH_SETTLE cycles before sampling!)
            if (bit_valid) begin
                assert(f_settle_cnt >= 4'd6);
                assert(!ro_run_q);
            end

            // P5: Strict 1-cycle zeroize & oscillator halt on reset or tamper wipe!
            if ($past(!rst_n) || $past(wipe)) begin
                assert(!busy && !done && !bit_valid && !ro_run_q && !div_rst_n_q);
                assert(row_sel_q == 32'd0 && col_sel_q == 32'd0);
                assert(!bit_val && !bit_stable && bit_margin == 16'd0);
            end

            // P6: Zero idle oscillator activity and mutually exclusive done/bit_valid
            if (!busy) begin
                assert(!ro_run_q);
                assert(row_sel_q == 32'd0 && col_sel_q == 32'd0);
            end
            assert(!(done && bit_valid));

            // P7: Strict 1-cycle done pulse only after pair 1023 completes
            if (done) begin
                assert(!busy && !bit_valid && pair_idx == 10'd1023);
                assert($past(done_pend) && !$past(done));
            end

            // P8: Exact 5-round majority vote & stability semantics
            if (bit_valid) begin
                assert(bit_val    == ($past(next_ones) >= MAJ_THRESH));
                assert(bit_stable == ($past(next_ones) == 3'd0 || $past(next_ones) == VOTE_ROUNDS));
            end

            // Covers: reach stable 1, unstable noisy bit, and multi-pair progression
            cover(bit_valid && bit_stable && bit_val && pair_idx == 10'd0);
            cover(bit_valid && !bit_stable && pair_idx == 10'd0);
            cover(bit_valid && pair_idx == 10'd1);
        end
    end
`endif
`endif
endmodule

// 7-stage high-SNR NAND+INV ring oscillator cell with dedicated isolation output buffer
// (Rev 3.5: 1x NAND2 + 6x INV + 1x BUF saves 8,192 std cells across 2,048 rings,
//  increases relative sigma/mu PUF spread by +25%, and keeps f_osc ~450 MHz well
//  below GF180MCU async ripple-counter limit!)
module ironse03_ro_ring11 (
    input  wire en_r,
    input  wire en_c,
    output wire osc_out
);
`ifdef GF180_ASIC
    (* keep = "true", dont_touch = "true" *) wire [6:0] n;
    (* keep = "true", dont_touch = "true" *) gf180mcu_fd_sc_mcu7t5v0__nand3_1 u_nand (.A1(en_r), .A2(en_c), .A3(n[6]), .ZN(n[0]));
    genvar i;
    generate
        for (i = 0; i < 6; i = i + 1) begin : gen_inv
            (* keep = "true", dont_touch = "true" *) gf180mcu_fd_sc_mcu7t5v0__inv_1 u_inv (.I(n[i]), .ZN(n[i+1]));
        end
    endgenerate
    (* keep = "true", dont_touch = "true" *) gf180mcu_fd_sc_mcu7t5v0__inv_1 u_iso (.I(n[6]), .ZN(osc_out));
`else
    (* keep = "true", dont_touch = "true" *) wire [6:0] n;
    assign n[0] = ~(en_r & en_c & n[6]);
    genvar i;
    generate
        for (i = 0; i < 6; i = i + 1) begin : gen_inv
            assign n[i+1] = ~n[i];
        end
    endgenerate
    assign osc_out = ~n[6];
`endif
endmodule

// Async toggle flip-flop for raw RO ripple prescaling
module ironse03_tff_async (
    input  wire clk_in,
    input  wire rst_n,
    output reg  q
);
    always @(posedge clk_in or negedge rst_n) begin
        if (!rst_n) q <= 1'b0;
        else        q <= ~q;
    end
endmodule
