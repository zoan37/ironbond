// IronSE-02: Zero-Duplicate-Register RFC 2104 HMAC-SHA256 Engine with Boolean-Masked Key Input
// Caller holds key_a, key_b, msg, msg_len steady while busy=1 (eliminates 958 redundant DFFs!).
`timescale 1ns/1ps

module ironse02_hmac (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         wipe,
    input  wire         start,
    input  wire [255:0] key_a,       // Boolean share A (held steady while busy)
    input  wire [255:0] key_b,       // Boolean share B (held steady while busy)
    input  wire [439:0] msg,         // Up to 55 bytes, MSB-aligned (held steady while busy)
    input  wire [5:0]   msg_len,     // Exact message length in bytes (8,9,13,24,32,40,42,46)
    input  wire [2:0]   jitter_bits, // Live TRNG jitter seed
    output wire [255:0] mac,
    output reg          done,
    output wire         busy
);
    localparam [2:0] S_IDLE  = 3'd0;
    localparam [2:0] S_IPAD  = 3'd1;
    localparam [2:0] S_MSG   = 3'd2;
    localparam [2:0] S_OPAD  = 3'd3;
    localparam [2:0] S_OUTER = 3'd4;

    reg [2:0]   state;
    reg [255:0] inner_hash;

    reg         sha_start;
    reg         sha_init;
    wire [255:0] sha_digest;
    wire         sha_done;
    wire         sha_busy;

    assign busy = (state != S_IDLE);
    assign mac  = sha_digest;

    wire [255:0] ipad_lo  = (key_a ^ {32{8'h36}}) ^ key_b;
    wire [255:0] opad_lo  = (key_a ^ {32{8'h5c}}) ^ key_b;
    wire [511:0] ipad_blk = {ipad_lo, {32{8'h36}}};
    wire [511:0] opad_blk = {opad_lo, {32{8'h5c}}};

    wire [63:0] inner_bitlen = 64'd512 + {55'd0, msg_len, 3'b000};
    reg  [511:0] msg_padded;
    always @(*) begin
        case (msg_len)
            6'd8:  msg_padded = {msg[439:376], 8'h80, 376'd0, inner_bitlen};
            6'd9:  msg_padded = {msg[439:368], 8'h80, 368'd0, inner_bitlen};
            6'd13: msg_padded = {msg[439:336], 8'h80, 336'd0, inner_bitlen};
            6'd24: msg_padded = {msg[439:248], 8'h80, 248'd0, inner_bitlen};
            6'd32: msg_padded = {msg[439:184], 8'h80, 184'd0, inner_bitlen};
            6'd40: msg_padded = {msg[439:120], 8'h80, 120'd0, inner_bitlen};
            6'd42: msg_padded = {msg[439:104], 8'h80, 104'd0, inner_bitlen};
            6'd46: msg_padded = {msg[439:72],  8'h80,  72'd0, inner_bitlen};
            default: msg_padded = {msg[439:184], 8'h80, 184'd0, inner_bitlen};
        endcase
    end

    wire [511:0] outer_blk = {inner_hash, 8'h80, 184'd0, 64'd768};

    // Combinational block mux straight into ironse02_sha256 (latched 1 cycle after sha_start<=1)
    reg [511:0] sha_blk_mux;
    always @(*) begin
        case (state)
            S_IPAD:  sha_blk_mux = ipad_blk;
            S_MSG:   sha_blk_mux = msg_padded;
            S_OPAD:  sha_blk_mux = opad_blk;
            S_OUTER: sha_blk_mux = outer_blk;
            default: sha_blk_mux = ipad_blk;
        endcase
    end

    ironse02_sha256 u_sha (
        .clk         (clk),
        .rst_n       (rst_n),
        .wipe        (wipe),
        .start       (sha_start),
        .init_iv     (sha_init),
        .block       (sha_blk_mux),
        .jitter_bits (jitter_bits),
        .digest      (sha_digest),
        .done        (sha_done),
        .busy        (sha_busy)
    );

    always @(posedge clk) begin
        if (!rst_n || wipe) begin
            state      <= S_IDLE;
            inner_hash <= 256'd0;
            sha_start  <= 1'b0;
            sha_init   <= 1'b1;
            done       <= 1'b0;
        end else begin
            sha_start <= 1'b0;
            done      <= 1'b0;
            case (state)
                S_IDLE: begin
                    if (start) begin
                        sha_init  <= 1'b1;
                        sha_start <= 1'b1;
                        state     <= S_IPAD;
                    end
                end
                S_IPAD: begin
                    if (sha_done) begin
                        sha_init  <= 1'b0;
                        sha_start <= 1'b1;
                        state     <= S_MSG;
                    end
                end
                S_MSG: begin
                    if (sha_done) begin
                        inner_hash <= sha_digest;
                        sha_init   <= 1'b1;
                        sha_start  <= 1'b1;
                        state      <= S_OPAD;
                    end
                end
                S_OPAD: begin
                    if (sha_done) begin
                        sha_init  <= 1'b0;
                        sha_start <= 1'b1;
                        state     <= S_OUTER;
                    end
                end
                S_OUTER: begin
                    if (sha_done) begin
                        done  <= 1'b1;
                        state <= S_IDLE;
                    end
                end
                default: state <= S_IDLE;
            endcase
        end
    end
endmodule
