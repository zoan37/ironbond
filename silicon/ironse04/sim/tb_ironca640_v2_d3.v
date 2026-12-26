`timescale 1ns / 1ps

module tb_ironca640_v2_d3;
    reg clk = 0, rst_n = 0, start = 0, load_state = 0;
    reg [639:0] in_s0 = 0, in_s1 = 0, in_s2 = 0, in_s3 = 0;
    reg [23:0]  rnd_24b = 24'hA5C35A;
    wire busy, done;
    wire [639:0] out_s0, out_s1, out_s2, out_s3;

    ironse04_ironca640_v2_d3 dut (
        .clk(clk), .rst_n(rst_n), .start(start), .num_rounds(4'd12),
        .load_state(load_state),
        .in_s0(in_s0), .in_s1(in_s1), .in_s2(in_s2), .in_s3(in_s3),
        .rnd_24b(rnd_24b),
        .busy(busy), .done(done),
        .out_s0(out_s0), .out_s1(out_s1), .out_s2(out_s2), .out_s3(out_s3)
    );

    always #5 clk = ~clk;

    // Fresh LFSR randomness every cycle!
    reg [31:0] lfsr = 32'hDEADBEEF;
    always @(posedge clk) begin
        lfsr <= {lfsr[30:0], lfsr[31] ^ lfsr[21] ^ lfsr[1] ^ lfsr[0]};
        rnd_24b <= lfsr[23:0];
    end

    integer i, b, cyc;
    reg [639:0] unmasked, recomb, packed;

    task run_vec;
        input [639:0] cell_packed_in; // cell i at [i*5 +: 5]
        input [31:0]  vid;
        begin
            // Convert cell-packed -> 5x128b bitplanes
            unmasked = 640'd0;
            for (i = 0; i < 128; i = i + 1)
                for (b = 0; b < 5; b = b + 1)
                    unmasked[b * 128 + i] = cell_packed_in[i * 5 + b];

            // Random 4-share Boolean masking!
            for (i = 0; i < 20; i = i + 1) begin
                in_s1[i*32 +: 32] = 32'h13579BDF ^ (i * 32'h9E3779B9) ^ (vid * 32'h1234567);
                in_s2[i*32 +: 32] = 32'h2468ACE0 ^ (i * 32'hBF58476D) ^ (vid * 32'h7654321);
                in_s3[i*32 +: 32] = 32'hF0E1D2C3 ^ (i * 32'h94D049BB) ^ (vid * 32'hCAFEBABE);
            end
            in_s0 = unmasked ^ in_s1 ^ in_s2 ^ in_s3;

            @(negedge clk); load_state = 1; @(negedge clk); load_state = 0; start = 1; @(negedge clk); start = 0;
            cyc = 0;
            while (!done && cyc < 2000) begin @(posedge clk); cyc = cyc + 1; end

            recomb = out_s0 ^ out_s1 ^ out_s2 ^ out_s3;
            packed = 640'd0;
            for (i = 0; i < 128; i = i + 1)
                for (b = 0; b < 5; b = b + 1)
                    packed[i * 5 + b] = recomb[b * 128 + i];

            $display("%0d CYC=%0d OUT=%0160x", vid, cyc, packed);
        end
    endtask

    reg [639:0] v1;
    initial begin
        rst_n = 0; repeat(4) @(posedge clk); rst_n = 1; @(posedge clk);
        run_vec(640'd0, 0);
        v1 = 640'd0;
        for (i = 0; i < 128; i = i + 1) v1[i*5 +: 5] = ((i * 7) + 3) & 31;
        run_vec(v1, 1);
        run_vec(640'd1, 2);
        $finish;
    end
endmodule
