// ============================================================================
// IronSE-03 (Rev 3.2 Hardened): Fully 2-Share DOM-Masked RFC 2104 HMAC-SHA256
// ============================================================================
// Audit Fixes (P0-3, P1-8):
//   - Passes `unmask_en` strictly ONLY on final S_OUTER (or S_RAW) block when
//     caller explicitly requests a public wire digest; S_IPAD, S_MSG, and
//     S_OPAD ALWAYS keep `unmask_en = 0` -> zero intermediate share recombination!
//   - Clamps `msg_len` cleanly to [0..55] bytes (single-block inner message).
// ============================================================================
`timescale 1ns/1ps

module ironse03_hmac_masked (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         wipe,
    input  wire         start,
    input  wire         raw_mode,    // 1 = single raw 512b SHA-256 block compress
    input  wire         raw_init_iv, // Used when raw_mode == 1
    input  wire         unmask_en,   // 1 ONLY when caller needs public recombined `mac`!
    input  wire [511:0] raw_blk_a,
    input  wire [511:0] raw_blk_b,
    input  wire [255:0] key_a,       // Share A (held steady while busy)
    input  wire [255:0] key_b,       // Share B (held steady while busy)
    input  wire [439:0] msg_a,       // Share A of 0..55B message, MSB-aligned
    input  wire [439:0] msg_b,       // Share B of 0..55B message
    input  wire [5:0]   msg_len,     // 0..55 bytes (clamped to 55)
    input  wire [31:0]  trng_rand,
    input  wire [2:0]   jitter_bits,
    output wire [255:0] mac_a,
    output wire [255:0] mac_b,
    output wire [255:0] mac,         // Recombined output (valid ONLY when unmask_en==1!)
    output reg          done,
    output wire         busy
);

    localparam [2:0] S_IDLE  = 3'd0;
    localparam [2:0] S_IPAD  = 3'd1;
    localparam [2:0] S_MSG   = 3'd2;
    localparam [2:0] S_OPAD  = 3'd3;
    localparam [2:0] S_OUTER = 3'd4;
    localparam [2:0] S_RAW   = 3'd5;

    reg [2:0]   state;
    reg [255:0] inner_a, inner_b, inner_c;
    reg         sha_start, sha_init, sha_share_out, sha_unmask;
    reg         unmask_req_q;

    wire [255:0] sha_dig_a, sha_dig_b, sha_dig_c, sha_dig;
    wire         sha_done, sha_busy;

    assign busy  = (state != S_IDLE);
    // Final 2-share vault output (ONLY active when sha_share_out=1 on S_OUTER/S_RAW; 0 on S_IPAD/S_OPAD!)
    (* keep = "true", dont_touch = "true" *) wire [255:0] mac_b_comb = sha_dig_b ^ sha_dig_c;
    assign mac_a = sha_dig_a;
    assign mac_b = mac_b_comb;
    assign mac   = sha_dig;

    wire [5:0] len_clamped = (msg_len > 6'd55) ? 6'd55 : msg_len;

    wire [511:0] ipad_blk_a = {key_a ^ {32{8'h36}}, {32{8'h36}}};
    wire [511:0] ipad_blk_b = {key_b,               256'd0};
    wire [511:0] opad_blk_a = {key_a ^ {32{8'h5c}}, {32{8'h5c}}};
    wire [511:0] opad_blk_b = {key_b,               256'd0};

    wire [63:0] inner_bitlen = 64'd512 + {55'd0, len_clamped, 3'b000};
    reg  [511:0] msg_pad_a, msg_pad_b;
    integer bi;
    always @(*) begin
        msg_pad_a = 512'd0;
        msg_pad_b = 512'd0;
        for (bi = 0; bi < 55; bi = bi + 1) begin
            if (bi < len_clamped) begin
                msg_pad_a[511 - bi*8 -: 8] = msg_a[439 - bi*8 -: 8];
                msg_pad_b[511 - bi*8 -: 8] = msg_b[439 - bi*8 -: 8];
            end else if (bi == len_clamped) begin
                msg_pad_a[511 - bi*8 -: 8] = 8'h80;
                msg_pad_b[511 - bi*8 -: 8] = 8'h00;
            end
        end
        if (len_clamped == 6'd55) begin
            msg_pad_a[71:64] = 8'h80;
            msg_pad_b[71:64] = 8'h00;
        end
        msg_pad_a[63:0] = inner_bitlen;
        msg_pad_b[63:0] = 64'd0;
    end

    wire [511:0] outer_blk_a = {inner_a, 8'h80, 184'd0, 64'd768};
    wire [511:0] outer_blk_b = {inner_b, 8'h00, 184'd0, 64'd0};
    wire [511:0] outer_blk_c = {inner_c, 8'h00, 184'd0, 64'd0};

    reg [511:0] sha_blk_a, sha_blk_b, sha_blk_c;
    always @(*) begin
        case (state)
            S_IPAD:  begin sha_blk_a = ipad_blk_a;  sha_blk_b = ipad_blk_b;  sha_blk_c = 512'd0;      end
            S_MSG:   begin sha_blk_a = msg_pad_a;   sha_blk_b = msg_pad_b;   sha_blk_c = 512'd0;      end
            S_OPAD:  begin sha_blk_a = opad_blk_a;  sha_blk_b = opad_blk_b;  sha_blk_c = 512'd0;      end
            S_OUTER: begin sha_blk_a = outer_blk_a; sha_blk_b = outer_blk_b; sha_blk_c = outer_blk_c; end
            S_RAW:   begin sha_blk_a = raw_blk_a;   sha_blk_b = raw_blk_b;   sha_blk_c = 512'd0;      end
            default: begin sha_blk_a = ipad_blk_a;  sha_blk_b = ipad_blk_b;  sha_blk_c = 512'd0;      end
        endcase
    end

    ironse03_sha256_masked u_sha (
        .clk          (clk),
        .rst_n        (rst_n),
        .wipe         (wipe),
        .start        (sha_start),
        .init_iv      (sha_init),
        .share_out_en (sha_share_out),
        .unmask_en    (sha_unmask),
        .block_a      (sha_blk_a),
        .block_b      (sha_blk_b),
        .block_c      (sha_blk_c),
        .trng_rand    (trng_rand),
        .jitter_bits  (jitter_bits),
        .digest_a     (sha_dig_a),
        .digest_b     (sha_dig_b),
        .digest_c     (sha_dig_c),
        .digest       (sha_dig),
        .done         (sha_done),
        .busy         (sha_busy)
    );

    always @(posedge clk) begin
        if (!rst_n || wipe) begin
            state         <= S_IDLE;
            inner_a       <= 256'd0;
            inner_b       <= 256'd0;
            inner_c       <= 256'd0;
            sha_start     <= 1'b0;
            sha_init      <= 1'b1;
            sha_share_out <= 1'b0;
            sha_unmask    <= 1'b0;
            unmask_req_q  <= 1'b0;
            done          <= 1'b0;
        end else begin
            sha_start <= 1'b0;
            done      <= 1'b0;
            case (state)
                S_IDLE: if (start) begin
                    unmask_req_q <= unmask_en;
                    if (raw_mode) begin
                        sha_init      <= raw_init_iv;
                        sha_share_out <= 1'b1;
                        sha_unmask    <= unmask_en;
                        sha_start     <= 1'b1;
                        state         <= S_RAW;
                    end else begin
                        // Audit P0-1 FIX: Intermediate IPAD chaining pass keeps share_out_en=0 & unmask_en=0!
                        sha_init      <= 1'b1;
                        sha_share_out <= 1'b0;
                        sha_unmask    <= 1'b0;
                        sha_start     <= 1'b1;
                        state         <= S_IPAD;
                    end
                end
                S_RAW: if (sha_done) begin
                    done  <= 1'b1;
                    state <= S_IDLE;
                end
                S_IPAD: if (sha_done) begin
                    sha_init      <= 1'b0;
                    sha_share_out <= 1'b1; // Capture full 3-share inner_a/b/c after S_MSG!
                    sha_unmask    <= 1'b0;
                    sha_start     <= 1'b1;
                    state         <= S_MSG;
                end
                S_MSG: if (sha_done) begin
                    inner_a       <= sha_dig_a;
                    inner_b       <= sha_dig_b;
                    inner_c       <= sha_dig_c;
                    sha_init      <= 1'b1;
                    sha_share_out <= 1'b0; // Intermediate OPAD chaining pass keeps share_out_en=0!
                    sha_unmask    <= 1'b0;
                    sha_start     <= 1'b1;
                    state         <= S_OPAD;
                end
                S_OPAD: if (sha_done) begin
                    sha_init      <= 1'b0;
                    sha_share_out <= 1'b1;
                    sha_unmask    <= unmask_req_q; // Only unmask on final OUTER block if requested!
                    sha_start     <= 1'b1;
                    state         <= S_OUTER;
                end
                S_OUTER: if (sha_done) begin
                    inner_a <= 256'd0; inner_b <= 256'd0; inner_c <= 256'd0;
                    done    <= 1'b1;
                    state   <= S_IDLE;
                end
                default: state <= S_IDLE;
            endcase
        end
    end
endmodule
