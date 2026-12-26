// ============================================================================
// Testbench: IronSE-05 Serial-Cell 48-Pin Chip (`ironse05_serial_chip`)
// Verifies 3/3 bit-exact 640b 4-share serial-streamed vectors vs golden +
// live laser strike rejection!
// ============================================================================
`timescale 1ns / 1ps

module tb_ironse05_serial_chip;
    reg clk = 0, rst_n = 0, shift_io = 0, start = 0;
    reg [4:0] in_s0 = 0, in_s1 = 0, in_s2 = 0, in_s3 = 0;
    wire busy, done, tamper_alarm;
    wire [4:0] out_s0, out_s1, out_s2, out_s3;
    always #5 clk = ~clk;

    ironse05_serial_chip dut (
        .clk(clk), .rst_n(rst_n), .shift_io(shift_io), .start(start), .num_rounds(4'd12),
        .in_cell_s0(in_s0), .in_cell_s1(in_s1), .in_cell_s2(in_s2), .in_cell_s3(in_s3),
        .busy(busy), .done(done), .tamper_alarm(tamper_alarm),
        .out_cell_s0(out_s0), .out_cell_s1(out_s1), .out_cell_s2(out_s2), .out_cell_s3(out_s3)
    );

    reg ref_start = 0;
    reg [639:0] ref_in_cells;
    wire ref_busy, ref_done;
    wire [639:0] ref_out_cells;
    ironse04_ironca640_v2 u_golden (
        .clk(clk), .rst_n(rst_n), .start(ref_start),
        .state_in(ref_in_cells), .busy(ref_busy), .done(ref_done), .state_out(ref_out_cells)
    );

    reg [63:0] rng = 64'hCAFEBABE12345678;
    reg [639:0] test_vecs [0:2], got_cells;
    integer v, c, cyc, fail = 0;
    reg [4:0] m1, m2, m3, p5;

    initial begin
        test_vecs[0] = 640'd0;
        test_vecs[1] = 640'd1;
        test_vecs[2] = {10{64'h0123456789ABCDEF}};

        for (v = 0; v < 3; v = v + 1) begin
            rst_n = 0; shift_io = 0; start = 0; ref_start = 0;
            repeat (4) @(posedge clk); rst_n = 1; repeat (2) @(posedge clk);
            ref_in_cells = test_vecs[v];
            // Stream 128 masked 4-share cells in (128 cycles = zero 5,120-wire bus!)
            for (c = 0; c < 128; c = c + 1) begin
                rng = rng * 64'd6364136223846793005 + 64'd1442695040888963407; m1 = rng[63:59];
                rng = rng * 64'd6364136223846793005 + 64'd1442695040888963407; m2 = rng[63:59];
                rng = rng * 64'd6364136223846793005 + 64'd1442695040888963407; m3 = rng[63:59];
                p5 = test_vecs[v][c*5 +: 5];
                @(negedge clk); shift_io = 1; in_s0 = p5 ^ m1 ^ m2 ^ m3; in_s1 = m1; in_s2 = m2; in_s3 = m3;
                @(posedge clk);
            end
            @(negedge clk); shift_io = 0; start = 1; ref_start = 1;
            @(posedge clk);
            @(negedge clk); start = 0; ref_start = 0;
            cyc = 0;
            while (!done && !tamper_alarm && cyc < 2000) begin @(posedge clk); cyc = cyc + 1; end
            // Stream 128 masked 4-share cells out!
            for (c = 0; c < 128; c = c + 1) begin
                @(negedge clk);
                got_cells[c*5 +: 5] = out_s0 ^ out_s1 ^ out_s2 ^ out_s3;
                shift_io = 1; in_s0 = 5'd0; in_s1 = 5'd0; in_s2 = 5'd0; in_s3 = 5'd0;
                @(posedge clk);
            end
            @(negedge clk); shift_io = 0;
            if (tamper_alarm || (got_cells !== ref_out_cells)) begin
                $display("[FAIL] Serial Vec %0d mismatch! tamper=%b", v, tamper_alarm); fail = 1;
            end else $display("[PASS] Serial Vec %0d: 640-bit 4-share EXACT MATCH in %0d cycles!", v, cyc);
        end

        // Live laser strike on state FF -> CAUGHT & ZEROIZED!
        rst_n = 0; repeat (4) @(posedge clk); rst_n = 1; repeat (2) @(posedge clk);
        @(negedge clk); start = 1; @(posedge clk); @(negedge clk); start = 0;
        repeat (130) @(posedge clk);
        @(negedge clk); dut.x3_s2[42] = ~dut.x3_s2[42];
        repeat (140) @(posedge clk);
        if (!tamper_alarm || (out_s0 !== 5'd0)) begin $display("[FAIL] Laser escaped!"); fail = 1; end
        else $display("[PASS] Serial Chip Laser Strike -> CAUGHT & ZEROIZED!");

        if (fail) $fatal(1);
        $display("IRONSE05_SERIAL_CHIP_SIM_OK!");
        $finish;
    end
endmodule
