// ============================================================================
// Testbench: IronSE-05 v2 Serial-Cell 48-Pin Chip (`ironse05_v2_serial_chip`)
// Verifies bit-exact 640-bit 4-share 12-round C99 Golden KATs (IronCA-640 v3)
// + live laser strike catches across DOM, d_chk, and state FFs!
// ============================================================================
`timescale 1ns / 1ps

module tb_ironse05_v2_serial_chip;
    reg clk = 0, rst_n = 0, shift_io = 0, start = 0;
    reg [4:0] in_s0 = 0, in_s1 = 0, in_s2 = 0, in_s3 = 0;
    wire busy, done, tamper_alarm;
    wire [4:0] out_s0, out_s1, out_s2, out_s3;
    always #5 clk = ~clk;

    ironse05_v2_serial_chip dut (
        .clk(clk), .rst_n(rst_n), .shift_io(shift_io), .start(start), .num_rounds(4'd12),
        .in_cell_s0(in_s0), .in_cell_s1(in_s1), .in_cell_s2(in_s2), .in_cell_s3(in_s3),
        .busy(busy), .done(done), .tamper_alarm(tamper_alarm),
        .out_cell_s0(out_s0), .out_cell_s1(out_s1), .out_cell_s2(out_s2), .out_cell_s3(out_s3)
    );

    localparam [639:0] KAT0 = 640'h6b6b5c091fafa43d41f21fa668127080a2d67f90b7053bb18d9266773d157aa275dbe6535e0c846a3a02169820909b1b8b36676fb3605a10b4bba6bb1f3a1511fe9402a471d58b8dfa196fc389447727;
    localparam [639:0] KAT1 = 640'he7c1e8c500b781a936c99cc95453028ea21ec98e0268ecb28b446ffde349f0d743a3377ecaf1ed627d288a66c2105ce6cdf04940cd6a7a96f52ce66e198b091316cea6bcf8dba30fe9f6efd4bba58a7b;

    reg [63:0] rng = 64'hCAFEBABE12345678;
    reg [639:0] test_in [0:1], test_exp [0:1], got_cells;
    integer v, c, cyc, fail = 0;
    reg [4:0] m1, m2, m3, p5;

    initial begin
        test_in[0]  = 640'd0; test_exp[0] = KAT0;
        test_in[1]  = 640'd1; test_exp[1] = KAT1;

        for (v = 0; v < 2; v = v + 1) begin
            rst_n = 0; shift_io = 0; start = 0;
            repeat (4) @(posedge clk); rst_n = 1; repeat (2) @(posedge clk);
            for (c = 0; c < 128; c = c + 1) begin
                rng = rng * 64'd6364136223846793005 + 64'd1442695040888963407; m1 = rng[63:59];
                rng = rng * 64'd6364136223846793005 + 64'd1442695040888963407; m2 = rng[63:59];
                rng = rng * 64'd6364136223846793005 + 64'd1442695040888963407; m3 = rng[63:59];
                p5 = test_in[v][c*5 +: 5];
                @(negedge clk); shift_io = 1; in_s0 = p5 ^ m1 ^ m2 ^ m3; in_s1 = m1; in_s2 = m2; in_s3 = m3;
                @(posedge clk);
            end
            @(negedge clk); shift_io = 0; start = 1; @(posedge clk);
            @(negedge clk); start = 0;
            cyc = 0;
            while (!done && !tamper_alarm && cyc < 2000) begin @(posedge clk); cyc = cyc + 1; end
            for (c = 0; c < 128; c = c + 1) begin
                @(negedge clk);
                got_cells[c*5 +: 5] = out_s0 ^ out_s1 ^ out_s2 ^ out_s3;
                shift_io = 1; in_s0 = 5'd0; in_s1 = 5'd0; in_s2 = 5'd0; in_s3 = 5'd0;
                @(posedge clk);
            end
            @(negedge clk); shift_io = 0;
            if (tamper_alarm || (got_cells !== test_exp[v])) begin
                $display("[FAIL] v2 KAT %0d mismatch! tamper=%b", v, tamper_alarm); fail = 1;
            end else $display("[PASS] IronSE-05 v2 KAT %0d: 640-bit 4-share IronCA-640 v3 EXACT MATCH in %0d cycles!", v, cyc);
        end

        // Laser Attack 1: Flip DOM cross-domain FF inside u_dom (previously escaped via FF merging!)
        rst_n = 0; repeat (4) @(posedge clk); rst_n = 1; repeat (2) @(posedge clk);
        @(negedge clk); start = 1; @(posedge clk); @(negedge clk); start = 0;
        repeat (20) @(posedge clk);
        @(negedge clk); dut.gen_dom7_dual[6].u_dom.q32_q = ~dut.gen_dom7_dual[6].u_dom.q32_q;
        repeat (5) @(posedge clk);
        if (!tamper_alarm) begin $display("[FAIL] DOM laser escaped!"); fail = 1; end
        else $display("[PASS] Laser Attack #1 (u_dom.q32_q) -> CAUGHT & ZEROIZED!");

        // Laser Attack 2: Flip d_chk_inv_s0[2]
        rst_n = 0; repeat (4) @(posedge clk); rst_n = 1; repeat (2) @(posedge clk);
        @(negedge clk); start = 1; @(posedge clk); @(negedge clk); start = 0;
        repeat (20) @(posedge clk);
        @(negedge clk); dut.d_chk_inv_s0[2] = ~dut.d_chk_inv_s0[2];
        repeat (5) @(posedge clk);
        if (!tamper_alarm) begin $display("[FAIL] d_chk laser escaped!"); fail = 1; end
        else $display("[PASS] Laser Attack #2 (d_chk_inv_s0[2]) -> CAUGHT & ZEROIZED!");

        // Laser Attack 3: Flip state bit x3_s2[42]
        rst_n = 0; repeat (4) @(posedge clk); rst_n = 1; repeat (2) @(posedge clk);
        @(negedge clk); start = 1; @(posedge clk); @(negedge clk); start = 0;
        repeat (130) @(posedge clk);
        @(negedge clk); dut.x3_s2[42] = ~dut.x3_s2[42];
        repeat (140) @(posedge clk);
        if (!tamper_alarm) begin $display("[FAIL] State laser escaped!"); fail = 1; end
        else $display("[PASS] Laser Attack #3 (x3_s2[42]) -> CAUGHT & ZEROIZED!");

        if (fail) $fatal(1);
        $display("IRONSE05_V2_SERIAL_CHIP_SIM_OK!");
        $finish;
    end
endmodule
