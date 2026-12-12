// IronSE-02: Constant-Time FIPS 180-4 SHA-256 Hardware Compression Core
// Supports chained multi-block hashing plus TRNG-driven random jitter cycles
// (0..7 idle cycles before compression) to decorrelate power-trace alignment.
`timescale 1ns/1ps

module ironse02_sha256 (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         wipe,
    input  wire         start,
    input  wire         init_iv,      // 1 = standard FIPS 180-4 IV, 0 = continue digest
    input  wire [511:0] block,
    input  wire [2:0]   jitter_bits,  // TRNG bits for random start delay (DPA countermeasure)
    output reg  [255:0] digest,
    output reg          done,
    output wire         busy
);
    localparam [1:0] S_IDLE   = 2'd0;
    localparam [1:0] S_JITTER = 2'd1;
    localparam [1:0] S_RUN    = 2'd2;
    localparam [1:0] S_FINAL  = 2'd3;

    reg [1:0]  state;
    reg [5:0]  round;
    reg [2:0]  jitter_cnt;
    reg [31:0] h0, h1, h2, h3, h4, h5, h6, h7;
    reg [31:0] a, b, c, d, e, f, g, h;
    reg [31:0] W [0:15];

    assign busy = (state != S_IDLE);

    function [31:0] rotr32;
        input [31:0] x;
        input [4:0]  n;
        begin
            rotr32 = (x >> n) | (x << (6'd32 - {1'b0, n}));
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

    wire [31:0] S1   = rotr32(e, 5'd6) ^ rotr32(e, 5'd11) ^ rotr32(e, 5'd25);
    wire [31:0] ch   = (e & f) ^ ((~e) & g);
    wire [31:0] S0   = rotr32(a, 5'd2) ^ rotr32(a, 5'd13) ^ rotr32(a, 5'd22);
    wire [31:0] maj  = (a & b) ^ (a & c) ^ (b & c);
    wire [31:0] s0_w = rotr32(W[1], 5'd7) ^ rotr32(W[1], 5'd18) ^ (W[1] >> 3);
    wire [31:0] s1_w = rotr32(W[14], 5'd17) ^ rotr32(W[14], 5'd19) ^ (W[14] >> 10);
    wire [31:0] w_next = W[0] + s0_w + W[9] + s1_w;
    wire [31:0] wt     = W[0];
    wire [31:0] temp1  = h + S1 + ch + k_rom(round) + wt;
    wire [31:0] temp2  = S0 + maj;

    integer i;
    always @(posedge clk) begin
        if (!rst_n || wipe) begin
            state      <= S_IDLE;
            round      <= 6'd0;
            jitter_cnt <= 3'd0;
            done       <= 1'b0;
            digest     <= 256'd0;
            h0 <= 32'd0; h1 <= 32'd0; h2 <= 32'd0; h3 <= 32'd0;
            h4 <= 32'd0; h5 <= 32'd0; h6 <= 32'd0; h7 <= 32'd0;
            a  <= 32'd0; b  <= 32'd0; c  <= 32'd0; d  <= 32'd0;
            e  <= 32'd0; f  <= 32'd0; g  <= 32'd0; h  <= 32'd0;
            for (i = 0; i < 16; i = i + 1) W[i] <= 32'd0;
        end else begin
            done <= 1'b0;
            case (state)
                S_IDLE: begin
                    if (start) begin
                        if (init_iv) begin
                            h0 <= 32'h6a09e667; h1 <= 32'hbb67ae85;
                            h2 <= 32'h3c6ef372; h3 <= 32'ha54ff53a;
                            h4 <= 32'h510e527f; h5 <= 32'h9b05688c;
                            h6 <= 32'h1f83d9ab; h7 <= 32'h5be0cd19;
                            a  <= 32'h6a09e667; b  <= 32'hbb67ae85;
                            c  <= 32'h3c6ef372; d  <= 32'ha54ff53a;
                            e  <= 32'h510e527f; f  <= 32'h9b05688c;
                            g  <= 32'h1f83d9ab; h  <= 32'h5be0cd19;
                        end else begin
                            a <= h0; b <= h1; c <= h2; d <= h3;
                            e <= h4; f <= h5; g <= h6; h <= h7;
                        end
                        W[0]  <= block[511:480]; W[1]  <= block[479:448];
                        W[2]  <= block[447:416]; W[3]  <= block[415:384];
                        W[4]  <= block[383:352]; W[5]  <= block[351:320];
                        W[6]  <= block[319:288]; W[7]  <= block[287:256];
                        W[8]  <= block[255:224]; W[9]  <= block[223:192];
                        W[10] <= block[191:160]; W[11] <= block[159:128];
                        W[12] <= block[127:96];  W[13] <= block[95:64];
                        W[14] <= block[63:32];   W[15] <= block[31:0];
                        round      <= 6'd0;
                        jitter_cnt <= jitter_bits;
                        state      <= (jitter_bits != 3'd0) ? S_JITTER : S_RUN;
                    end
                end

                S_JITTER: begin
                    if (jitter_cnt <= 3'd1) begin
                        jitter_cnt <= 3'd0;
                        state      <= S_RUN;
                    end else begin
                        jitter_cnt <= jitter_cnt - 3'd1;
                    end
                end

                S_RUN: begin
                    h <= g;
                    g <= f;
                    f <= e;
                    e <= d + temp1;
                    d <= c;
                    c <= b;
                    b <= a;
                    a <= temp1 + temp2;
                    for (i = 0; i < 15; i = i + 1) W[i] <= W[i+1];
                    W[15] <= w_next;
                    if (round == 6'd63) begin
                        state <= S_FINAL;
                    end else begin
                        round <= round + 6'd1;
                    end
                end

                S_FINAL: begin
                    h0 <= h0 + a; h1 <= h1 + b; h2 <= h2 + c; h3 <= h3 + d;
                    h4 <= h4 + e; h5 <= h5 + f; h6 <= h6 + g; h7 <= h7 + h;
                    digest <= {h0 + a, h1 + b, h2 + c, h3 + d,
                               h4 + e, h5 + f, h6 + g, h7 + h};
                    done  <= 1'b1;
                    state <= S_IDLE;
                end
            endcase
        end
    end
endmodule
