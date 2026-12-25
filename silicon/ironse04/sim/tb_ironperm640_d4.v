`timescale 1ns/1ps
module tb_ironperm640_d4;
    reg clk = 0, rst_n = 0, start = 0, load_state = 0;
    reg [639:0] in_s0, in_s1, in_s2, in_s3, in_s4;
    reg [37:0]  rnd_38b = 38'h2A_5C35_A1F3;
    wire busy, done;
    wire [639:0] out_s0, out_s1, out_s2, out_s3, out_s4;
    always #5 clk = ~clk;

    reg [63:0] prng = 64'hCAFE_BABE_1234_5678;
    always @(posedge clk) begin
        prng <= {prng[62:0], prng[63] ^ prng[62] ^ prng[60] ^ prng[59]};
        rnd_38b <= prng[37:0] ^ prng[63:26];
    end

    ironse04_ironperm640_d4_38r dut (
        .clk(clk), .rst_n(rst_n), .start(start), .num_rounds(4'd12),
        .load_state(load_state),
        .in_s0(in_s0), .in_s1(in_s1), .in_s2(in_s2), .in_s3(in_s3), .in_s4(in_s4),
        .rnd_38b(rnd_38b), .busy(busy), .done(done),
        .out_s0(out_s0), .out_s1(out_s1), .out_s2(out_s2), .out_s3(out_s3), .out_s4(out_s4)
    );

    localparam [639:0] GOLDEN_ZERO_12R    = 640'h947bd577624e39d673198642db556c58ccd7b24a46544f35c1ffd64a2bb769335d3117e97a29dd27e006b373e95da6f7e29f784ac29fe20a8cdf0955e0725a1d2e4f2f17c316f042db3639484a1b2b93;
    localparam [639:0] GOLDEN_NONZERO_12R = 640'he83680ccad8ffdc7182bffc5c1ebec913b44e845966bda89be0e8628540d4541e61d29daa92e217ac3396c0e883dd8b37b7fb2231cddca3c5895ac685a487bc8c3cfa39ff4d872cb08e2a0fc11f98e1c;
    localparam [639:0] TEST_IN_NONZERO    = {
        128'hCAFEBABEDEADBEEF0102030405060708,
        128'h112233445566778899AABBCCDDEEFF00,
        128'hA5A5A5A5A5A5A5A55A5A5A5A5A5A5A5A,
        128'hFEDCBA9876543210FEDCBA9876543210,
        128'h0123456789ABCDEF0123456789ABCDEF
    };

    wire [639:0] recomb = out_s0 ^ out_s1 ^ out_s2 ^ out_s3 ^ out_s4;
    integer cyc;

    task run_vec(input [639:0] pt, input [639:0] exp, input [255:0] label);
        reg [639:0] m1, m2, m3, m4;
        begin
            m1 = {5{128'h1357_9BDF_2468_ACE0_F0E1_D2C3_B4A5_9687}};
            m2 = {5{128'h9E37_79B9_7F4A_7C15_6A09_E667_BB67_AE85}};
            m3 = {5{128'h3C6E_F372_A54F_F53A_510E_527F_9B05_688C}};
            m4 = {5{128'hB7E1_5162_8AED_2A6A_BF71_5880_9CF4_F3C7}};
            in_s1 = m1; in_s2 = m2; in_s3 = m3; in_s4 = m4;
            in_s0 = pt ^ m1 ^ m2 ^ m3 ^ m4;
            @(negedge clk); load_state = 1;
            @(negedge clk); load_state = 0; start = 1;
            @(negedge clk); start = 0;
            cyc = 0;
            while (!done && cyc < 5000) begin @(posedge clk); cyc = cyc + 1; end
            if (recomb === exp && out_s0 !== exp && out_s1 !== 640'd0 && out_s4 !== 640'd0)
                $display("  [PASS] %0s (%0d cycles, ALL 5 SHARES ACTIVE, BIT-EXACT MATCH!)", label, cyc);
            else begin
                $display("  [FAIL] %0s got=%h exp=%h", label, recomb, exp);
                $finish(1);
            end
        end
    endtask

    initial begin
        $display("=== IronPerm-640 v2 (d=4, 5-SHARE! 7-AND Gold APN + Fano 38b) KAT ===");
        rst_n = 0; repeat(4) @(posedge clk); rst_n = 1; repeat(2) @(posedge clk);
        run_vec(640'd0,          GOLDEN_ZERO_12R,    "1. IronPerm-640 v2 d=4 12R ZERO KAT");
        run_vec(TEST_IN_NONZERO, GOLDEN_NONZERO_12R, "2. IronPerm-640 v2 d=4 12R NONZERO KAT");
        $display("=== ALL IronPerm-640 v2 d=4 (5-SHARE!) RTL TESTS PASSED! ===");
        $finish(0);
    end
endmodule
