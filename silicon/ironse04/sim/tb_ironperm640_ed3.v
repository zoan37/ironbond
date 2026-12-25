`timescale 1ns/1ps
module tb_ironperm640_ed3;
    reg clk = 0, rst_n = 0, start = 0, load_state = 0;
    reg [639:0] in_s0, in_s1, in_s2, in_s3;
    reg [23:0]  rnd_24b = 24'hA5C35A;
    reg [23:0]  rnd_tag_24b = 24'h3C96F1;
    reg [3:0]   alpha_key = 4'b1011;
    wire busy, done, fault_alarm;
    wire [639:0] out_s0, out_s1, out_s2, out_s3;
    always #5 clk = ~clk;

    reg [63:0] prng = 64'hCAFE_BABE_1234_5678;
    always @(posedge clk) begin
        prng <= {prng[62:0], prng[63] ^ prng[62] ^ prng[60] ^ prng[59]};
        rnd_24b     <= prng[23:0]  ^ prng[47:24];
        rnd_tag_24b <= prng[63:40] ^ prng[35:12];
    end

    ironse04_ironperm640_ed3 dut (
        .clk(clk), .rst_n(rst_n), .start(start), .num_rounds(4'd12),
        .load_state(load_state),
        .in_s0(in_s0), .in_s1(in_s1), .in_s2(in_s2), .in_s3(in_s3),
        .rnd_24b(rnd_24b), .rnd_tag_24b(rnd_tag_24b), .alpha_key(alpha_key),
        .busy(busy), .done(done), .fault_alarm(fault_alarm),
        .out_s0(out_s0), .out_s1(out_s1), .out_s2(out_s2), .out_s3(out_s3)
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

    wire [639:0] recomb = out_s0 ^ out_s1 ^ out_s2 ^ out_s3;
    integer cyc, i, caught_sbox, caught_lin1, caught_burst16, caught_dom;

    task load_and_start(input [639:0] pt, input [3:0] ak);
        reg [639:0] m1, m2, m3;
        begin
            alpha_key = ak;
            m1 = {5{128'h1357_9BDF_2468_ACE0_F0E1_D2C3_B4A5_9687}};
            m2 = {5{128'h9E37_79B9_7F4A_7C15_6A09_E667_BB67_AE85}};
            m3 = {5{128'h3C6E_F372_A54F_F53A_510E_527F_9B05_688C}};
            in_s1 = m1; in_s2 = m2; in_s3 = m3;
            in_s0 = pt ^ m1 ^ m2 ^ m3;
            @(negedge clk); load_state = 1;
            @(negedge clk); load_state = 0; start = 1;
            @(negedge clk); start = 0;
        end
    endtask

    task run_clean_kat(input [639:0] pt, input [639:0] exp, input [3:0] ak, input [255:0] label);
        begin
            load_and_start(pt, ak);
            cyc = 0;
            while (!done && cyc < 5000) begin @(posedge clk); cyc = cyc + 1; end
            if (!fault_alarm && recomb === exp && out_s0 !== exp && out_s1 !== 640'd0)
                $display("  [PASS] %0s (%0d cyc, 0 false alarms, BIT-EXACT!)", label, cyc);
            else begin
                $display("  [FAIL] %0s fault=%b got=%h exp=%h", label, fault_alarm, recomb, exp);
                $finish(1);
            end
        end
    endtask

    initial begin
        $display("=== IronPerm-640-ED3 (d=3 + IronDOM-ED3 + IronCQ-16) KAT & Laser Fault Suite ===");
        rst_n = 0; repeat(4) @(posedge clk); rst_n = 1; repeat(2) @(posedge clk);

        // 1-2: Clean 12-round Golden KATs across different alpha keys
        run_clean_kat(640'd0,          GOLDEN_ZERO_12R,    4'b1011, "1. Clean 12R ZERO KAT (alpha=1011)");
        run_clean_kat(TEST_IN_NONZERO, GOLDEN_NONZERO_12R, 4'b0110, "2. Clean 12R NONZERO KAT (alpha=0110)");

        // 3: 50 Live S-Box DOM mid-register laser faults (data & tag DOM cross-registers!)
        caught_dom = 0;
        for (i = 0; i < 50; i = i + 1) begin
            load_and_start(TEST_IN_NONZERO, (i[3:0] == 4'd0) ? 4'd5 : i[3:0]);
            repeat (10 + (i * 3) % 90) @(posedge clk);
            @(negedge clk);
            // Laser hit flips a mid-gadget DOM pipeline register bit inside gate 0..6!
            case (i % 4)
                0: dut.gen_irondom7[0].u_dom_data.q01_q <= ~dut.gen_irondom7[0].u_dom_data.q01_q;
                1: dut.gen_irondom7[2].u_dom_data.q23_q <= ~dut.gen_irondom7[2].u_dom_data.q23_q;
                2: dut.gen_irondom7[4].u_dom_tag.q12_q  <= ~dut.gen_irondom7[4].u_dom_tag.q12_q;
                3: dut.gen_irondom7[6].u_dom_data.q30_q <= ~dut.gen_irondom7[6].u_dom_data.q30_q;
            endcase
            repeat (6) @(posedge clk);
            if (fault_alarm && out_s0 === 640'd0 && out_s1 === 640'd0) caught_dom = caught_dom + 1;
            rst_n = 0; repeat(2) @(posedge clk); rst_n = 1; @(posedge clk);
        end
        $display("  [%s] 3. Live S-Box DOM Mid-Register Laser Faults: %0d / 50 caught + ZEROIZED!",
                 (caught_dom == 50) ? "PASS" : "FAIL", caught_dom);
        if (caught_dom != 50) $finish(1);

        // 4: 50 Live Single-Bit Laser Faults on 640-bit Linear Layer across all 4 shares!
        caught_lin1 = 0;
        for (i = 0; i < 50; i = i + 1) begin
            load_and_start(TEST_IN_NONZERO, 4'b1101);
            wait (dut.fsm == 2'd3); // ST_DIFF_CHK right after L_128 latched!
            @(negedge clk);
            case (i % 4)
                0: dut.x0_s0[(i * 7) % 128] <= ~dut.x0_s0[(i * 7) % 128];
                1: dut.x1_s1[(i * 11) % 128] <= ~dut.x1_s1[(i * 11) % 128];
                2: dut.x2_s2[(i * 13) % 128] <= ~dut.x2_s2[(i * 13) % 128];
                3: dut.x4_s3[(i * 17) % 128] <= ~dut.x4_s3[(i * 17) % 128];
            endcase
            repeat (3) @(posedge clk);
            if (fault_alarm && out_s0 === 640'd0 && out_s3 === 640'd0) caught_lin1 = caught_lin1 + 1;
            rst_n = 0; repeat(2) @(posedge clk); rst_n = 1; @(posedge clk);
        end
        $display("  [%s] 4. Live Linear-Layer Single-Bit Laser Faults (IronCQ-16): %0d / 50 caught + ZEROIZED!",
                 (caught_lin1 == 50) ? "PASS" : "FAIL", caught_lin1);
        if (caught_lin1 != 50) $finish(1);

        // 5: 50 Live 16-Bit Contiguous Burst Laser Faults on 640-bit Linear Layer!
        caught_burst16 = 0;
        for (i = 0; i < 50; i = i + 1) begin
            load_and_start(TEST_IN_NONZERO, 4'b0101);
            wait (dut.fsm == 2'd3);
            @(negedge clk);
            dut.x3_s2 <= dut.x3_s2 ^ ({112'd0, (16'hA55A ^ i[15:0])} << ((i * 5) % 112));
            repeat (3) @(posedge clk);
            if (fault_alarm && out_s0 === 640'd0 && out_s2 === 640'd0) caught_burst16 = caught_burst16 + 1;
            rst_n = 0; repeat(2) @(posedge clk); rst_n = 1; @(posedge clk);
        end
        $display("  [%s] 5. Live Linear-Layer 16-Bit Burst Laser Faults (IronCQ-16): %0d / 50 caught + ZEROIZED!",
                 (caught_burst16 == 50) ? "PASS" : "FAIL", caught_burst16);
        if (caught_burst16 != 50) $finish(1);

        $display("=== ALL 152/152 IronPerm-640-ED3 KAT + LASER/SIFA FAULT TESTS PASSED! ===");
        $finish(0);
    end
endmodule
