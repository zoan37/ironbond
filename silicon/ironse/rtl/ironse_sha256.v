// IronSE-01: Constant-Time FIPS 180-4 Hardware SHA-256 Core
// Vendor-agnostic Verilog-2001 (synthesizes on Tang Nano 20K GW2A-18C and OpenLane Sky130/IHP130).
// Computes one 512-bit message block in exactly 65 clock cycles (constant time, zero data-dependent branches).
`timescale 1ns/1ps

module ironse_sha256 (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         wipe,        // synchronous 1-cycle zeroization of all internal state
    input  wire         init,        // 1 = load FIPS 180-4 IV, 0 = chain from previous H
    input  wire         start,       // pulse to begin compressing block[511:0]
    input  wire [511:0] block,
    output wire         busy,
    output reg          done,
    output wire [255:0] digest
);
    localparam [31:0] IV0 = 32'h6a09e667;
    localparam [31:0] IV1 = 32'hbb67ae85;
    localparam [31:0] IV2 = 32'h3c6ef372;
    localparam [31:0] IV3 = 32'ha54ff53a;
    localparam [31:0] IV4 = 32'h510e527f;
    localparam [31:0] IV5 = 32'h9b05688c;
    localparam [31:0] IV6 = 32'h1f83d9ab;
    localparam [31:0] IV7 = 32'h5be0cd19;

    reg [31:0] H0, H1, H2, H3, H4, H5, H6, H7;
    reg [31:0] a, b, c, d, e, f, g, h;
    reg [31:0] W [0:15];
    reg [6:0]  round_cnt;
    reg        running;

    assign busy   = running;
    assign digest = {H0, H1, H2, H3, H4, H5, H6, H7};

    // FIPS 180-4 round constants K[0..63]
    function [31:0] K_rom;
        input [5:0] idx;
        begin
            case (idx)
                6'd0:  K_rom = 32'h428a2f98; 6'd1:  K_rom = 32'h71374491;
                6'd2:  K_rom = 32'hb5c0fbcf; 6'd3:  K_rom = 32'he9b5dba5;
                6'd4:  K_rom = 32'h3956c25b; 6'd5:  K_rom = 32'h59f111f1;
                6'd6:  K_rom = 32'h923f82a4; 6'd7:  K_rom = 32'hab1c5ed5;
                6'd8:  K_rom = 32'hd807aa98; 6'd9:  K_rom = 32'h12835b01;
                6'd10: K_rom = 32'h243185be; 6'd11: K_rom = 32'h550c7dc3;
                6'd12: K_rom = 32'h72be5d74; 6'd13: K_rom = 32'h80deb1fe;
                6'd14: K_rom = 32'h9bdc06a7; 6'd15: K_rom = 32'hc19bf174;
                6'd16: K_rom = 32'he49b69c1; 6'd17: K_rom = 32'hefbe4786;
                6'd18: K_rom = 32'h0fc19dc6; 6'd19: K_rom = 32'h240ca1cc;
                6'd20: K_rom = 32'h2de92c6f; 6'd21: K_rom = 32'h4a7484aa;
                6'd22: K_rom = 32'h5cb0a9dc; 6'd23: K_rom = 32'h76f988da;
                6'd24: K_rom = 32'h983e5152; 6'd25: K_rom = 32'ha831c66d;
                6'd26: K_rom = 32'hb00327c8; 6'd27: K_rom = 32'hbf597fc7;
                6'd28: K_rom = 32'hc6e00bf3; 6'd29: K_rom = 32'hd5a79147;
                6'd30: K_rom = 32'h06ca6351; 6'd31: K_rom = 32'h14292967;
                6'd32: K_rom = 32'h27b70a85; 6'd33: K_rom = 32'h2e1b2138;
                6'd34: K_rom = 32'h4d2c6dfc; 6'd35: K_rom = 32'h53380d13;
                6'd36: K_rom = 32'h650a7354; 6'd37: K_rom = 32'h766a0abb;
                6'd38: K_rom = 32'h81c2c92e; 6'd39: K_rom = 32'h92722c85;
                6'd40: K_rom = 32'ha2bfe8a1; 6'd41: K_rom = 32'ha81a664b;
                6'd42: K_rom = 32'hc24b8b70; 6'd43: K_rom = 32'hc76c51a3;
                6'd44: K_rom = 32'hd192e819; 6'd45: K_rom = 32'hd6990624;
                6'd46: K_rom = 32'hf40e3585; 6'd47: K_rom = 32'h106aa070;
                6'd48: K_rom = 32'h19a4c116; 6'd49: K_rom = 32'h1e376c08;
                6'd50: K_rom = 32'h2748774c; 6'd51: K_rom = 32'h34b0bcb5;
                6'd52: K_rom = 32'h391c0cb3; 6'd53: K_rom = 32'h4ed8aa4a;
                6'd54: K_rom = 32'h5b9cca4f; 6'd55: K_rom = 32'h682e6ff3;
                6'd56: K_rom = 32'h748f82ee; 6'd57: K_rom = 32'h78a5636f;
                6'd58: K_rom = 32'h84c87814; 6'd59: K_rom = 32'h8cc70208;
                6'd60: K_rom = 32'h90befffa; 6'd61: K_rom = 32'ha4506ceb;
                6'd62: K_rom = 32'hbef9a3f7; 6'd63: K_rom = 32'hc67178f2;
            endcase
        end
    endfunction

    function [31:0] rotr;
        input [31:0] x;
        input [4:0]  n;
        begin
            rotr = (x >> n) | (x << (6'd32 - {1'b0, n}));
        end
    endfunction

    wire [31:0] s0 = rotr(W[1], 5'd7)  ^ rotr(W[1], 5'd18) ^ (W[1] >> 3);
    wire [31:0] s1 = rotr(W[14], 5'd17) ^ rotr(W[14], 5'd19) ^ (W[14] >> 10);
    wire [31:0] w_next = W[0] + s0 + W[9] + s1;
    wire [31:0] w_cur  = W[0];

    wire [31:0] S1  = rotr(e, 5'd6)  ^ rotr(e, 5'd11) ^ rotr(e, 5'd25);
    wire [31:0] ch  = (e & f) ^ ((~e) & g);
    wire [31:0] t1  = h + S1 + ch + K_rom(round_cnt[5:0]) + w_cur;
    wire [31:0] S0  = rotr(a, 5'd2)  ^ rotr(a, 5'd13) ^ rotr(a, 5'd22);
    wire [31:0] maj = (a & b) ^ (a & c) ^ (b & c);
    wire [31:0] t2  = S0 + maj;

    integer i;
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            H0 <= 32'd0; H1 <= 32'd0; H2 <= 32'd0; H3 <= 32'd0;
            H4 <= 32'd0; H5 <= 32'd0; H6 <= 32'd0; H7 <= 32'd0;
            a  <= 32'd0; b  <= 32'd0; c  <= 32'd0; d  <= 32'd0;
            e  <= 32'd0; f  <= 32'd0; g  <= 32'd0; h  <= 32'd0;
            for (i = 0; i < 16; i = i + 1) W[i] <= 32'd0;
            round_cnt <= 7'd0;
            running   <= 1'b0;
            done      <= 1'b0;
        end else if (wipe) begin
            H0 <= 32'd0; H1 <= 32'd0; H2 <= 32'd0; H3 <= 32'd0;
            H4 <= 32'd0; H5 <= 32'd0; H6 <= 32'd0; H7 <= 32'd0;
            a  <= 32'd0; b  <= 32'd0; c  <= 32'd0; d  <= 32'd0;
            e  <= 32'd0; f  <= 32'd0; g  <= 32'd0; h  <= 32'd0;
            for (i = 0; i < 16; i = i + 1) W[i] <= 32'd0;
            round_cnt <= 7'd0;
            running   <= 1'b0;
            done      <= 1'b0;
        end else begin
            done <= 1'b0;
            if (start && !running) begin
                if (init) begin
                    H0 <= IV0; H1 <= IV1; H2 <= IV2; H3 <= IV3;
                    H4 <= IV4; H5 <= IV5; H6 <= IV6; H7 <= IV7;
                    a  <= IV0; b  <= IV1; c  <= IV2; d  <= IV3;
                    e  <= IV4; f  <= IV5; g  <= IV6; h  <= IV7;
                end else begin
                    a  <= H0; b  <= H1; c  <= H2; d  <= H3;
                    e  <= H4; f  <= H5; g  <= H6; h  <= H7;
                end
                W[0]  <= block[511:480]; W[1]  <= block[479:448];
                W[2]  <= block[447:416]; W[3]  <= block[415:384];
                W[4]  <= block[383:352]; W[5]  <= block[351:320];
                W[6]  <= block[319:288]; W[7]  <= block[287:256];
                W[8]  <= block[255:224]; W[9]  <= block[223:192];
                W[10] <= block[191:160]; W[11] <= block[159:128];
                W[12] <= block[127:96];  W[13] <= block[95:64];
                W[14] <= block[63:32];   W[15] <= block[31:0];
                round_cnt <= 7'd0;
                running   <= 1'b1;
            end else if (running) begin
                if (round_cnt < 7'd64) begin
                    h <= g;
                    g <= f;
                    f <= e;
                    e <= d + t1;
                    d <= c;
                    c <= b;
                    b <= a;
                    a <= t1 + t2;
                    for (i = 0; i < 15; i = i + 1)
                        W[i] <= W[i + 1];
                    W[15] <= w_next;
                    round_cnt <= round_cnt + 7'd1;
                end else begin
                    H0 <= H0 + a;
                    H1 <= H1 + b;
                    H2 <= H2 + c;
                    H3 <= H3 + d;
                    H4 <= H4 + e;
                    H5 <= H5 + f;
                    H6 <= H6 + g;
                    H7 <= H7 + h;
                    running <= 1'b0;
                    done    <= 1'b1;
                end
            end
        end
    end
endmodule
