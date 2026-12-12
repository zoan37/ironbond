// IronSE-01: Constant-Time Hardware HMAC-SHA256 Engine
// Computes exact RFC 2104 HMAC-SHA256(key[255:0], msg) for a fixed 32-byte or 64-byte message:
//   msg_is_64 = 0 -> 32-byte message in msg[511:256] (inner len = 64 + 32 = 96 bytes -> 2 blocks)
//   msg_is_64 = 1 -> 64-byte message in msg[511:0]   (inner len = 64 + 64 = 128 bytes -> 3 blocks)
// Outer hash is always 64 + 32 = 96 bytes -> 2 blocks.
// Constant time: ~265 cycles (32B) or ~331 cycles (64B) (~10 us at 27 MHz).
`timescale 1ns/1ps

module ironse_hmac (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         wipe,
    input  wire         start,
    input  wire         msg_is_64,
    input  wire [255:0] key,
    input  wire [511:0] msg,
    output wire         busy,
    output reg          done,
    output reg  [255:0] mac
);
    localparam [2:0]
        S_IDLE    = 3'd0,
        S_IN_KEY  = 3'd1,
        S_IN_M1   = 3'd2,
        S_IN_M2   = 3'd3,
        S_OUT_KEY = 3'd4,
        S_OUT_H   = 3'd5;

    reg [2:0]   st;
    reg         lat_is64;
    reg [255:0] lat_key;
    reg [511:0] lat_msg;
    reg [255:0] inner_hash;

    reg         sha_init;
    reg         sha_start;
    reg [511:0] sha_blk;
    wire        sha_busy;
    wire        sha_done;
    wire [255:0] sha_dig;

    ironse_sha256 u_sha (
        .clk    (clk),
        .rst_n  (rst_n),
        .wipe   (wipe),
        .init   (sha_init),
        .start  (sha_start),
        .block  (sha_blk),
        .busy   (sha_busy),
        .done   (sha_done),
        .digest (sha_dig)
    );

    // 512-bit zero-padded key XOR ipad (0x36) and opad (0x5c)
    wire [511:0] key512  = {lat_key, 256'd0};
    wire [511:0] ipad512 = key512 ^ {64{8'h36}};
    wire [511:0] opad512 = key512 ^ {64{8'h5c}};

    // Inner message blocks (FIPS 180-4 big-endian bit length: 96B = 768 bits, 128B = 1024 bits)
    wire [511:0] blk_in_32   = {lat_msg[511:256], 8'h80, 184'd0, 64'd768};
    wire [511:0] blk_in_64_1 = lat_msg;
    wire [511:0] blk_in_64_2 = {8'h80, 440'd0, 64'd1024};
    wire [511:0] blk_out_h   = {inner_hash, 8'h80, 184'd0, 64'd768};

    assign busy = (st != S_IDLE);

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            st         <= S_IDLE;
            lat_is64   <= 1'b0;
            lat_key    <= 256'd0;
            lat_msg    <= 512'd0;
            inner_hash <= 256'd0;
            sha_init   <= 1'b0;
            sha_start  <= 1'b0;
            sha_blk    <= 512'd0;
            done       <= 1'b0;
            mac        <= 256'd0;
        end else if (wipe) begin
            st         <= S_IDLE;
            lat_is64   <= 1'b0;
            lat_key    <= 256'd0;
            lat_msg    <= 512'd0;
            inner_hash <= 256'd0;
            sha_init   <= 1'b0;
            sha_start  <= 1'b0;
            sha_blk    <= 512'd0;
            done       <= 1'b0;
            mac        <= 256'd0;
        end else begin
            sha_start <= 1'b0;
            done      <= 1'b0;
            case (st)
                S_IDLE: begin
                    if (start) begin
                        lat_is64  <= msg_is_64;
                        lat_key   <= key;
                        lat_msg   <= msg;
                        sha_init  <= 1'b1;
                        sha_blk   <= {key, 256'd0} ^ {64{8'h36}};
                        sha_start <= 1'b1;
                        st        <= S_IN_KEY;
                    end
                end
                S_IN_KEY: begin
                    if (sha_done) begin
                        sha_init  <= 1'b0;
                        sha_blk   <= lat_is64 ? blk_in_64_1 : blk_in_32;
                        sha_start <= 1'b1;
                        st        <= S_IN_M1;
                    end
                end
                S_IN_M1: begin
                    if (sha_done) begin
                        if (lat_is64) begin
                            sha_init  <= 1'b0;
                            sha_blk   <= blk_in_64_2;
                            sha_start <= 1'b1;
                            st        <= S_IN_M2;
                        end else begin
                            inner_hash <= sha_dig;
                            sha_init   <= 1'b1;
                            sha_blk    <= opad512;
                            sha_start  <= 1'b1;
                            st         <= S_OUT_KEY;
                        end
                    end
                end
                S_IN_M2: begin
                    if (sha_done) begin
                        inner_hash <= sha_dig;
                        sha_init   <= 1'b1;
                        sha_blk    <= opad512;
                        sha_start  <= 1'b1;
                        st         <= S_OUT_KEY;
                    end
                end
                S_OUT_KEY: begin
                    if (sha_done) begin
                        sha_init  <= 1'b0;
                        sha_blk   <= blk_out_h;
                        sha_start <= 1'b1;
                        st        <= S_OUT_H;
                    end
                end
                S_OUT_H: begin
                    if (sha_done) begin
                        mac        <= sha_dig;
                        inner_hash <= 256'd0;
                        lat_key    <= 256'd0;
                        lat_msg    <= 512'd0;
                        done       <= 1'b1;
                        st         <= S_IDLE;
                    end
                end
                default: st <= S_IDLE;
            endcase
        end
    end
endmodule
