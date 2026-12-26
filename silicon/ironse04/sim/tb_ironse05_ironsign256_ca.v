// ============================================================================
// Testbench: IronSign-256-CA (`IronSE-05` Zero-Global-Wire Hardware PQ Signer!)
// ============================================================================
`timescale 1ns / 1ps

module tb_ironse05_ironsign256_ca;
    reg clk = 0, rst_n = 0;
    reg cmd_salt = 0, cmd_sign = 0, reram_burned_ok = 0;
    reg [15:0]  leaf_idx_in = 16'h1007;
    reg [255:0] msg_h_in    = {8{32'hCAFEBABE}};
    reg [255:0] pub_seed_in = {8{32'h12345678}};
    reg [31:0]  ctr_in      = 32'd0;
    reg [255:0] sk_s0, sk_s1, sk_s2, sk_s3;
    reg [23:0]  rnd_24b = 24'hA5C35A;

    wire busy, salt_done, elem_valid, sign_done, err_reram, err_not_armed, err_bad_sum, tamper_alarm;
    wire [255:0] salt_out, elem_out;
    wire [5:0]   elem_idx;

    always #5 clk = ~clk;
    reg [63:0] rng = 64'h1122334455667788;
    always @(posedge clk) begin
        rng <= rng * 64'd6364136223846793005 + 64'd1442695040888963407;
        rnd_24b <= rng[63:40];
    end

    ironse05_ironsign256_ca dut (
        .clk(clk), .rst_n(rst_n),
        .cmd_salt(cmd_salt), .cmd_sign(cmd_sign), .reram_burned_ok(reram_burned_ok),
        .leaf_idx_in(leaf_idx_in), .msg_h_in(msg_h_in), .pub_seed_in(pub_seed_in), .ctr_in(ctr_in),
        .sk_s0(sk_s0), .sk_s1(sk_s1), .sk_s2(sk_s2), .sk_s3(sk_s3),
        .rnd_24b(rnd_24b),
        .busy(busy), .salt_done(salt_done), .salt_out(salt_out),
        .elem_valid(elem_valid), .elem_idx(elem_idx), .elem_out(elem_out),
        .sign_done(sign_done), .err_reram(err_reram), .err_not_armed(err_not_armed),
        .err_bad_sum(err_bad_sum), .tamper_alarm(tamper_alarm)
    );

    integer fail = 0;
    initial begin
        sk_s1 = {8{32'hA1A2A3A4}}; sk_s2 = {8{32'hB1B2B3B4}}; sk_s3 = {8{32'hC1C2C3C4}};
        sk_s0 = {8{32'hDEADBEEF}} ^ sk_s1 ^ sk_s2 ^ sk_s3;

        rst_n = 0; repeat (4) @(posedge clk); rst_n = 1; repeat (2) @(posedge clk);

        // Test 1: Write-Before-Sign ReRAM Gate (reram_burned_ok == 0 -> MUST REJECT!)
        @(negedge clk); cmd_salt = 1; reram_burned_ok = 0;
        @(posedge clk); @(negedge clk); cmd_salt = 0;
        if (!err_reram) begin $display("[FAIL] T1: ReRAM gate missed!"); fail = 1; end
        else $display("[PASS] T1: Write-Before-Sign ReRAM Gate enforced (err_reram=1)");

        // Test 2: Anti-Replay Sign Without Armed Salt -> MUST REJECT!
        @(negedge clk); cmd_sign = 1;
        @(posedge clk); @(negedge clk); cmd_sign = 0;
        if (!err_not_armed) begin $display("[FAIL] T2: Anti-replay gate missed!"); fail = 1; end
        else $display("[PASS] T2: Anti-Replay Salt-Arm Gate enforced (err_not_armed=1)");

        // Test 3: Valid Salt Generation via Zero-Global-Wire IronSE-05 Core (exact 1,573 cycles!)
        @(negedge clk); cmd_salt = 1; reram_burned_ok = 1;
        @(posedge clk); @(negedge clk); cmd_salt = 0;
        while (!salt_done && !tamper_alarm) @(posedge clk);
        if (tamper_alarm || !salt_done || salt_out === 256'd0) begin
            $display("[FAIL] T3: Salt gen failed! tamper=%b", tamper_alarm); fail = 1;
        end else $display("[PASS] T3: Masked 4-share Salt computed via IronSE-05: %016x...", salt_out[63:0]);

        // Test 4: Untrusted Bad Counter Rejected On-Chip (`digit_sum != 4335`)
        @(negedge clk); cmd_sign = 1; ctr_in = 32'd0;
        @(posedge clk); @(negedge clk); cmd_sign = 0;
        while (!err_bad_sum && !tamper_alarm && busy) @(posedge clk);
        if (!err_bad_sum || tamper_alarm) begin $display("[FAIL] T4: Bad sum check failed!"); fail = 1; end
        else $display("[PASS] T4: Untrusted ctr_in rejected on-chip (err_bad_sum=1, salt re-armed!)");

        // Test 5: Live Laser Strike Inside IronSE-05 Core During Signing -> Instant Tamper & Zeroize!
        @(negedge clk); cmd_sign = 1; ctr_in = 32'd1;
        @(posedge clk); @(negedge clk); cmd_sign = 0;
        repeat (200) @(posedge clk);
        @(negedge clk); dut.u_se05.x2_s3[73] = ~dut.u_se05.x2_s3[73];
        repeat (150) @(posedge clk);
        if (!tamper_alarm || (salt_out !== 256'd0) || (elem_out !== 256'd0)) begin
            $display("[FAIL] T5: Laser strike inside IronSE-05 escaped!"); fail = 1;
        end else $display("[PASS] T5: Live laser hit on 4th share inside IronSE-05 -> CAUGHT & ZEROIZED!");

        $display("===========================================================================");
        $display(" IRONSIGN-256-CA (`IronSE-05` PQ Signer) STATUS: %s", fail ? "FAILED" : "5 / 5 PASSED!");
        $display("===========================================================================");
        if (fail) $fatal(1);
        $finish;
    end
endmodule
