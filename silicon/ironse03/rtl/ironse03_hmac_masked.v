// ============================================================================
// IronSE-03 (Rev 3.6 Wave 9F): Full Word-Serial Pure 3-Share DOM RFC 2104 HMAC
// ============================================================================
// Wave 9A+9F Compaction:
//   - Streams ONE 32-bit word per cycle across ALL interfaces (`word_idx[3:0]`):
//       * `key_word_a/b[31:0]`  (words 0..7 of 256-bit key)
//       * `msg_word_a/b[31:0]`  (words 0..13 of 440-bit MSB-aligned msg)
//       * `raw_word_a/b[31:0]`  (words 0..15 of 512-bit raw SHA-256 block)
//   - Eliminates ALL 512b/440b/256b wide-bus muxes between vault_lockstep,
//     hmac_masked, and sha256_masked!
//   - Preserves ALL audit guarantees: full 3-share `inner_a/b/c`,
//     `share_out_en=0` on S_IPAD/S_OPAD chaining passes, `unmask_en` strictly
//     gated to final S_OUTER/S_RAW block only!
// ============================================================================
`timescale 1ns/1ps

module ironse03_hmac_masked #(
    parameter integer UNMASK_256 = 1 // 0 in vault_lockstep -> 32-bit word-serial unmask (-1,120 gates!)
)(
    input  wire         clk,
    input  wire         rst_n,
    input  wire         wipe,
    input  wire         start,
    input  wire         raw_mode,    // 1 = single raw 512b SHA-256 block compress
    input  wire         raw_init_iv, // Used when raw_mode == 1
    input  wire         unmask_en,   // 1 ONLY when caller needs public recombined `mac` / `mac_w`!
    input  wire         out_shift,   // 1 in S_IDLE to cyclic-rotate inner_a/b/c left by 32b (streams mac_w_a/b/w!)
    output wire         key_shift,   // 1 for exact 8 cycles (widx 0..7) during S_IPAD & S_OPAD (Wave 14 cyclic key rotate!)
    output wire         raw_shift,   // 1 for exact 16 cycles (widx 0..15) during S_RAW (Wave 14 cyclic raw rotate!)
    output wire [3:0]   word_idx,    // Active 32-bit word index 0..15 (MSB word 0 first)
    input  wire [31:0]  raw_word_a,  // Share A of 32-bit raw SHA-256 word (word_idx 0..15)
    input  wire [31:0]  raw_word_b,  // Share B of 32-bit raw SHA-256 word
    input  wire [31:0]  key_word_a,  // Share A of 32-bit key word (word_idx 0..7)
    input  wire [31:0]  key_word_b,  // Share B of 32-bit key word
    input  wire [31:0]  msg_word_a,  // Share A of 32-bit msg word (word_idx 0..13)
    input  wire [31:0]  msg_word_b,  // Share B of 32-bit msg word
    input  wire [5:0]   msg_len,     // 0..55 bytes (clamped to 55)
    input  wire [31:0]  trng_rand,
    input  wire [2:0]   jitter_bits,
    output wire [255:0] mac_a,
    output wire [255:0] mac_b,
    output wire [255:0] mac,         // Recombined output (valid ONLY when UNMASK_256==1 && unmask_en==1!)
    output wire [31:0]  mac_w_a,     // Word-serial Share A head (inner_a[255:224])
    output wire [31:0]  mac_w_b,     // Word-serial Share B^C head (inner_b ^ inner_c [255:224])
    output wire [31:0]  mac_w,       // Word-serial public recombined head (strictly gated by out_unmask_q!)
    output reg          done,
    output wire         busy
);

    localparam [2:0] S_IDLE     = 3'd0;
    localparam [2:0] S_IPAD     = 3'd1;
    localparam [2:0] S_MSG      = 3'd2;
    localparam [2:0] S_OPAD     = 3'd3;
    localparam [2:0] S_OUTER    = 3'd4;
    localparam [2:0] S_RAW      = 3'd5;
    localparam [2:0] S_DONE_BAR = 3'd6;

    reg [2:0]   state;
    reg         sha_start, sha_init, sha_share_out, sha_unmask;
    reg         unmask_req_q;
    (* keep = "true", dont_touch = "true" *) reg out_unmask_q;

    wire [3:0]   widx;
    wire         sha_blk_cap;
    wire         sha_fin_we;
    wire [2:0]   sha_fin_idx;
    wire [31:0]  sha_fin_wa, sha_fin_wb, sha_fin_wc;
    wire [31:0]  inner_head_a, inner_head_b, inner_head_c;
    wire [255:0] sha_dig_a, sha_dig_b, sha_dig_c, sha_dig;
    wire         sha_done, sha_busy;

    assign busy      = (state != S_IDLE);
    assign word_idx  = widx;
    assign key_shift = (state == S_IPAD || state == S_OPAD) && sha_blk_cap && !widx[3];
    assign raw_shift = (state == S_RAW) && sha_blk_cap;

    (* keep = "true", dont_touch = "true" *) wire [255:0] mac_b_comb = sha_dig_b ^ sha_dig_c;
    assign mac_a = sha_dig_a;
    assign mac_b = mac_b_comb;
    assign mac   = sha_dig;

    // Wave 13D+14H: 32-bit word-serial share & glitch-gated public output head (BSRAM on FPGA!)
    assign mac_w_a = inner_head_a;
    (* keep = "true", dont_touch = "true" *) wire [31:0] mac_wb_head = inner_head_b ^ inner_head_c;
    assign mac_w_b = mac_wb_head;
    (* keep = "true", dont_touch = "true" *) wire [31:0] u_mw_a = inner_head_a & {32{out_unmask_q}};
    (* keep = "true", dont_touch = "true" *) wire [31:0] u_mw_b = inner_head_b & {32{out_unmask_q}};
    (* keep = "true", dont_touch = "true" *) wire [31:0] u_mw_c = inner_head_c & {32{out_unmask_q}};
    assign mac_w = u_mw_a ^ u_mw_b ^ u_mw_c;

    wire [5:0] len_clamped = (msg_len > 6'd55) ? 6'd55 : msg_len;

    // Compact 4-byte word padder for S_MSG
    wire [5:0] b0 = {widx, 2'd0};
    wire [5:0] b1 = {widx, 2'd1};
    wire [5:0] b2 = {widx, 2'd2};
    wire [5:0] b3 = {widx, 2'd3};

    wire [7:0] m_b0_a = (b0 < len_clamped) ? msg_word_a[31:24] : (b0 == len_clamped ? 8'h80 : 8'h00);
    wire [7:0] m_b1_a = (b1 < len_clamped) ? msg_word_a[23:16] : (b1 == len_clamped ? 8'h80 : 8'h00);
    wire [7:0] m_b2_a = (b2 < len_clamped) ? msg_word_a[15:8]  : (b2 == len_clamped ? 8'h80 : 8'h00);
    wire [7:0] m_b3_a = (b3 < len_clamped) ? msg_word_a[7:0]   : (b3 == len_clamped ? 8'h80 : 8'h00);

    wire [7:0] m_b0_b = (b0 < len_clamped) ? msg_word_b[31:24] : 8'h00;
    wire [7:0] m_b1_b = (b1 < len_clamped) ? msg_word_b[23:16] : 8'h00;
    wire [7:0] m_b2_b = (b2 < len_clamped) ? msg_word_b[15:8]  : 8'h00;
    wire [7:0] m_b3_b = (b3 < len_clamped) ? msg_word_b[7:0]   : 8'h00;

    wire [31:0] msg_w_a = (widx == 4'd14) ? 32'd0 :
                          (widx == 4'd15) ? (32'd512 + {23'd0, len_clamped, 3'b000}) :
                                            {m_b0_a, m_b1_a, m_b2_a, m_b3_a};
    wire [31:0] msg_w_b = (widx >= 4'd14) ? 32'd0 : {m_b0_b, m_b1_b, m_b2_b, m_b3_b};

    wire [31:0] kw_a = widx[3] ? 32'd0 : key_word_a;
    wire [31:0] kw_b = widx[3] ? 32'd0 : key_word_b;

    // Wave 13+14H: Pure 32-bit left-shift of inner_a/b/c during S_OUTER (-672 MUX2s / -1,400 cells!)
    wire [31:0] out_w_a = !widx[3] ? inner_head_a :
                          (widx == 4'd8)  ? 32'h8000_0000 :
                          (widx == 4'd15) ? 32'd768 : 32'd0;
    wire [31:0] out_w_b = !widx[3] ? inner_head_b : 32'd0;
    wire [31:0] out_w_c = !widx[3] ? inner_head_c : 32'd0;

    reg [31:0] sha_w_a, sha_w_b, sha_w_c;
    always @(*) begin
        case (state)
            S_IPAD:  begin sha_w_a = kw_a ^ 32'h3636_3636; sha_w_b = kw_b;       sha_w_c = 32'd0;   end
            S_MSG:   begin sha_w_a = msg_w_a;              sha_w_b = msg_w_b;    sha_w_c = 32'd0;   end
            S_OPAD:  begin sha_w_a = kw_a ^ 32'h5c5c_5c5c; sha_w_b = kw_b;       sha_w_c = 32'd0;   end
            S_OUTER: begin sha_w_a = out_w_a;              sha_w_b = out_w_b;    sha_w_c = out_w_c; end
            S_RAW:   begin sha_w_a = raw_word_a;           sha_w_b = raw_word_b; sha_w_c = 32'd0;   end
            default: begin sha_w_a = kw_a ^ 32'h3636_3636; sha_w_b = kw_b;       sha_w_c = 32'd0;   end
        endcase
    end

    ironse03_sha256_masked #(
        .UNMASK_256   (UNMASK_256)
    ) u_sha (
        .clk          (clk),
        .rst_n        (rst_n),
        .wipe         (wipe),
        .start        (sha_start),
        .init_iv      (sha_init),
        .share_out_en (sha_share_out),
        .unmask_en    (sha_unmask),
        .blk_word_idx (widx),
        .blk_cap      (sha_blk_cap),
        .blk_word_a   (sha_w_a),
        .blk_word_b   (sha_w_b),
        .blk_word_c   (sha_w_c),
        .trng_rand    (trng_rand),
        .jitter_bits  (jitter_bits),
        .digest_a     (sha_dig_a),
        .digest_b     (sha_dig_b),
        .digest_c     (sha_dig_c),
        .digest       (sha_dig),
        .fin_we       (sha_fin_we),
        .fin_idx_out  (sha_fin_idx),
        .fin_w_a      (sha_fin_wa),
        .fin_w_b      (sha_fin_wb),
        .fin_w_c      (sha_fin_wc),
        .done         (sha_done),
        .busy         (sha_busy)
    );

    // Wave 13C+13D+14H: Factored 2-bit combinational op for inner_a/b/c (0=HOLD, 1=LOAD, 2=SHL32_0, 3=ROT32)
    wire [1:0] in_op =
        (state == S_IDLE && !start && out_shift)                ? 2'd3 :
        ((state == S_RAW || state == S_MSG || state == S_OUTER) && sha_done) ? 2'd1 :
        (state == S_OUTER && sha_blk_cap && !widx[3])           ? 2'd2 : 2'd0;

    generate
`ifdef FPGA_TARGET
        if (UNMASK_256 == 0) begin : gen_inner_bsram
            // Wave 14H: 3 Gowin SDPX9B BSRAMs for inner_a/b/c (-768 DFFs & -768 LUTs!)
            fpga_inner32 u_in_a (.clk(clk), .rst_n(rst_n), .zero(wipe), .fin_we(sha_fin_we), .fin_idx(sha_fin_idx), .fin_din(sha_fin_wa), .op(in_op), .head_out(inner_head_a));
            fpga_inner32 u_in_b (.clk(clk), .rst_n(rst_n), .zero(wipe), .fin_we(sha_fin_we), .fin_idx(sha_fin_idx), .fin_din(sha_fin_wb), .op(in_op), .head_out(inner_head_b));
            fpga_inner32 u_in_c (.clk(clk), .rst_n(rst_n), .zero(wipe), .fin_we(sha_fin_we), .fin_idx(sha_fin_idx), .fin_din(sha_fin_wc), .op(in_op), .head_out(inner_head_c));
        end else
`endif
        begin : gen_inner_ff
            reg [255:0] inner_a, inner_b, inner_c;
            always @(posedge clk) begin
                if (!rst_n || wipe) begin
                    inner_a <= 256'd0;
                    inner_b <= 256'd0;
                    inner_c <= 256'd0;
                end else if (in_op == 2'd1) begin
                    inner_a <= sha_dig_a;
                    inner_b <= sha_dig_b;
                    inner_c <= sha_dig_c;
                end else if (in_op == 2'd2 || in_op == 2'd3) begin
                    inner_a <= {inner_a[223:0], (in_op == 2'd3) ? inner_a[255:224] : 32'd0};
                    inner_b <= {inner_b[223:0], (in_op == 2'd3) ? inner_b[255:224] : 32'd0};
                    inner_c <= {inner_c[223:0], (in_op == 2'd3) ? inner_c[255:224] : 32'd0};
                end
            end
            assign inner_head_a = inner_a[255:224];
            assign inner_head_b = inner_b[255:224];
            assign inner_head_c = inner_c[255:224];
        end
    endgenerate

    always @(posedge clk) begin
        if (!rst_n || wipe) begin
            state         <= S_IDLE;
            sha_start     <= 1'b0;
            sha_init      <= 1'b1;
            sha_share_out <= 1'b0;
            sha_unmask    <= 1'b0;
            unmask_req_q  <= 1'b0;
            out_unmask_q  <= 1'b0;
            done          <= 1'b0;
        end else begin
            sha_start <= 1'b0;
            done      <= 1'b0;
            case (state)
                S_IDLE: begin
                    if (start) begin
                        out_unmask_q <= 1'b0;
                        unmask_req_q <= unmask_en;
                        if (raw_mode) begin
                            sha_init      <= raw_init_iv;
                            sha_share_out <= 1'b1;
                            sha_unmask    <= unmask_en;
                            sha_start     <= 1'b1;
                            state         <= S_RAW;
                        end else begin
                            sha_init      <= 1'b1;
                            sha_share_out <= 1'b0;
                            sha_unmask    <= 1'b0;
                            sha_start     <= 1'b1;
                            state         <= S_IPAD;
                        end
                    end
                end
                S_RAW: if (sha_done) begin
                    out_unmask_q <= 1'b0;
                    state        <= S_DONE_BAR;
                end
                S_IPAD: if (sha_done) begin
                    sha_init      <= 1'b0;
                    sha_share_out <= 1'b1;
                    sha_unmask    <= 1'b0;
                    sha_start     <= 1'b1;
                    state         <= S_MSG;
                end
                S_MSG: if (sha_done) begin
                    sha_init      <= 1'b1;
                    sha_share_out <= 1'b0;
                    sha_unmask    <= 1'b0;
                    sha_start     <= 1'b1;
                    state         <= S_OPAD;
                end
                S_OPAD: if (sha_done) begin
                    sha_init      <= 1'b0;
                    sha_share_out <= 1'b1;
                    sha_unmask    <= unmask_req_q;
                    sha_start     <= 1'b1;
                    state         <= S_OUTER;
                end
                S_OUTER: begin
                    if (sha_done) begin
                        out_unmask_q <= 1'b0;
                        state        <= S_DONE_BAR;
                    end
                end
                // 1-cycle stationary glitch barrier: inner_a/b/c settled BEFORE out_unmask_q rises!
                S_DONE_BAR: begin
                    out_unmask_q <= unmask_req_q;
                    done         <= 1'b1;
                    state        <= S_IDLE;
                end
                default: state <= S_IDLE;
            endcase
        end
    end
endmodule
