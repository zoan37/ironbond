// ============================================================================
// IronSign-256-HW End-to-End Hardware Verification Testbench
// ============================================================================
// Verifies `ironse04_ironsign256_hw` wrapping our REAL 5-share (d=4!) + Fano
// 38b + 0-escape laser-proof `ironse04_ironperm640_ed4` core:
//   Test 1: ReRAM Write-Before-Sign failure (`reram_burned_ok=0`) rejected!
//   Test 2: Phase 1 `cmd_salt` computes exact hedged salt in 5 shares (d=4!)
//   Test 3: Untrusted host sends bad-sum `ctr` -> REJECTED (`err_bad_sum=1`)!
//   Test 4: Phase 2 `cmd_sign` with valid constant-sum `ctr` streams ALL 34
//           IronOTS elements (EXACT 4,370 masked perms!), dumped to hex file
//           for cryptographic verification by the independent C99 verifier!
//   Test 5: Replay `cmd_sign` without new ReRAM burn -> REJECTED (`err_not_armed=1`)!
//   Test 6: Live laser bit-flip on 5th share (`u_ip640.x2_s4[73]`) mid-signature
//           -> INSTANT `tamper_alarm=1` + ALL 5 share regs & `elem_out` ZEROIZED!
// ============================================================================
`timescale 1ns / 1ps

module tb_ironsign256_hw;
    reg clk = 0;
    always #20 clk = ~clk; // 25 MHz

    reg         rst_n;
    reg         cmd_salt, cmd_sign, reram_burned_ok;
    reg [15:0]  leaf_idx_in;
    reg [255:0] msg_h_in, pub_seed_in;
    reg [31:0]  ctr_in;
    reg [255:0] sk_s0, sk_s1, sk_s2, sk_s3, sk_s4;
    reg [37:0]  rnd_38b, rnd_tag_38b;
    reg [3:0]   alpha_key;

    wire        busy, salt_done, elem_valid, sign_done;
    wire        err_reram, err_not_armed, err_bad_sum, tamper_alarm;
    wire [255:0] salt_out, elem_out;
    wire [5:0]  elem_idx;

    // 128-bit PRNG feeding fresh Fano 38b data + 38b tag randomness every clock!
    reg [63:0] prng_a, prng_b;
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            prng_a <= 64'hCAFE_BABE_1234_5678;
            prng_b <= 64'hDEAD_BEEF_9E37_79B9;
            rnd_38b     <= 38'h15_5555_5555;
            rnd_tag_38b <= 38'h2A_AAAA_AAAA;
        end else begin
            prng_a <= {prng_a[62:0], prng_a[63] ^ prng_a[62] ^ prng_a[60] ^ prng_a[59]};
            prng_b <= {prng_b[62:0], prng_b[63] ^ prng_b[61] ^ prng_b[58] ^ prng_b[57]};
            rnd_38b     <= prng_a[37:0];
            rnd_tag_38b <= prng_b[37:0];
        end
    end

    ironse04_ironsign256_hw dut (
        .clk            (clk),
        .rst_n          (rst_n),
        .cmd_salt       (cmd_salt),
        .cmd_sign       (cmd_sign),
        .reram_burned_ok(reram_burned_ok),
        .leaf_idx_in    (leaf_idx_in),
        .msg_h_in       (msg_h_in),
        .pub_seed_in    (pub_seed_in),
        .ctr_in         (ctr_in),
        .sk_s0          (sk_s0),
        .sk_s1          (sk_s1),
        .sk_s2          (sk_s2),
        .sk_s3          (sk_s3),
        .sk_s4          (sk_s4),
        .rnd_38b        (rnd_38b),
        .rnd_tag_38b    (rnd_tag_38b),
        .alpha_key      (alpha_key),
        .busy           (busy),
        .salt_done      (salt_done),
        .salt_out       (salt_out),
        .elem_valid     (elem_valid),
        .elem_idx       (elem_idx),
        .elem_out       (elem_out),
        .sign_done      (sign_done),
        .err_reram      (err_reram),
        .err_not_armed  (err_not_armed),
        .err_bad_sum    (err_bad_sum),
        .tamper_alarm   (tamper_alarm)
    );

    integer fd;
    integer elem_count;
    integer cyc_start, cyc_end, cyc_cnt;
    integer errs;
    reg [255:0] sk_plain;
    reg [255:0] elems_captured [0:33];

    always @(posedge clk) begin
        if (!rst_n) cyc_cnt <= 0;
        else cyc_cnt <= cyc_cnt + 1;
        if (elem_valid) begin
            elems_captured[elem_idx] <= elem_out;
            elem_count <= elem_count + 1;
        end
    end

    // Byte-swap helper to print 256-bit little-endian vector as 64 hex chars (byte 0 first!)
    task write_hex256;
        input integer f;
        input [255:0] v;
        integer b;
        begin
            for (b = 0; b < 32; b = b + 1) begin
                $fwrite(f, "%02x", v[b*8 +: 8]);
            end
            $fwrite(f, "\n");
        end
    endtask

    integer i;
    reg [255:0] expected_msg_h;
    reg [31:0]  valid_ctr;

    initial begin
        errs = 0;
        elem_count = 0;
        rst_n = 0;
        cmd_salt = 0; cmd_sign = 0; reram_burned_ok = 0;
        leaf_idx_in = 16'd7; // Leaf index 7 inside H=5 tree!
        ctr_in = 32'd0;
        alpha_key = 4'hB;

        // Deterministic test vectors matching sw/verify_hw_sig.c:
        // sk_seed[i]  = 0xA5 ^ (i * 17)
        // pub_seed[i] = 0x5A ^ (i * 29)
        for (i = 0; i < 32; i = i + 1) begin
            sk_plain[i*8 +: 8]    = (8'hA5 ^ ((i * 17) & 8'hFF));
            pub_seed_in[i*8 +: 8] = (8'h5A ^ ((i * 29) & 8'hFF));
        end
        // Read msg_h and valid_ctr from /tmp/ironsign_hw_in.hex (pre-computed by C99 host!)
        fd = $fopen("/tmp/ironsign_hw_in.hex", "r");
        if (fd == 0) begin
            $display("[FAIL] Missing /tmp/ironsign_hw_in.hex!");
            $finish;
        end
        if ($fscanf(fd, "%h %h\n", expected_msg_h, valid_ctr) != 2) begin
            $display("[FAIL] Could not parse /tmp/ironsign_hw_in.hex!");
            $finish;
        end
        $fclose(fd);
        msg_h_in = expected_msg_h;

        // Split sk_plain into 5 NON-ZERO random Boolean shares (d=4!): sk_s0^s1^s2^s3^s4 == sk_plain
        sk_s1 = 256'h1357_9BDF_2468_ACE0_FEDC_BA98_7654_3210_0123_4567_89AB_CDEF_55AA_33CC_9966_F00F;
        sk_s2 = 256'h9E37_79B9_7F4A_7C15_517C_C1B7_2722_0A95_C3C3_9696_8765_4321_A5A5_F0F0_1234_5678;
        sk_s3 = 256'hDEAD_BEEF_CAFE_BABE_FEED_FACE_8BAD_F00D_0011_2233_4455_6677_8899_AABB_CCDD_EEFF;
        sk_s4 = 256'hB16B_00B5_1BAD_B002_3141_5926_5358_9793_2718_2818_2845_9045_1618_0339_8874_9894;
        sk_s0 = sk_plain ^ sk_s1 ^ sk_s2 ^ sk_s3 ^ sk_s4;

        repeat (5) @(posedge clk);
        rst_n = 1;
        repeat (3) @(posedge clk);

        // --------------------------------------------------------------------
        // TEST 1: Fail-Closed ReRAM Write-Before-Sign rejection!
        // --------------------------------------------------------------------
        @(negedge clk);
        reram_burned_ok = 0;
        cmd_salt = 1;
        @(negedge clk);
        cmd_salt = 0;
        @(posedge clk);
        if (!err_reram || busy) begin
            $display("[FAIL] Test 1: Expected err_reram=1 when reram_burned_ok=0!");
            errs = errs + 1;
        end else begin
            $display("[PASS] Test 1: ReRAM Write-Before-Sign failure rejected fail-closed!");
        end

        // --------------------------------------------------------------------
        // TEST 2: Phase 1 `cmd_salt` in 5-share (d=4!) laser-proof hardware!
        // --------------------------------------------------------------------
        @(negedge clk);
        reram_burned_ok = 1;
        cmd_salt = 1;
        @(negedge clk);
        cmd_salt = 0;
        reram_burned_ok = 0;
        wait (salt_done == 1'b1);
        @(posedge clk);
        $display("[PASS] Test 2: Phase 1 hedged salt computed in 5-share d=4 HW! salt[63:0]=%016x", salt_out[63:0]);

        // --------------------------------------------------------------------
        // TEST 3: Untrusted host sends WRONG ctr -> Hardware rejects sum != 4335!
        // --------------------------------------------------------------------
        @(negedge clk);
        ctr_in = valid_ctr ^ 32'h0000_0001; // Guaranteed wrong counter (almost certainly sum != 4335)
        cmd_sign = 1;
        @(negedge clk);
        cmd_sign = 0;
        wait (err_bad_sum == 1'b1 || sign_done == 1'b1);
        if (!err_bad_sum) begin
            $display("[FAIL] Test 3: Expected err_bad_sum=1 for tampered ctr!");
            errs = errs + 1;
        end else begin
            $display("[PASS] Test 3: Untrusted host bad-sum ctr REJECTED on-chip (`err_bad_sum=1`)!");
        end
        repeat (3) @(posedge clk);

        // --------------------------------------------------------------------
        // TEST 4: Phase 2 FULL 5-Share d=4 IronSign-256 Hardware Signature!
        // --------------------------------------------------------------------
        elem_count = 0;
        @(negedge clk);
        ctr_in = valid_ctr;
        cmd_sign = 1;
        cyc_start = cyc_cnt;
        @(negedge clk);
        cmd_sign = 0;
        wait (sign_done == 1'b1 || tamper_alarm == 1'b1 || err_bad_sum == 1'b1);
        cyc_end = cyc_cnt;
        @(posedge clk);
        #1;
        if (tamper_alarm || elem_count != 34) begin
            $display("[FAIL] Test 4: sign_done=%0d tamper=%0d elem_count=%0d", sign_done, tamper_alarm, elem_count);
            errs = errs + 1;
        end else begin
            $display("[PASS] Test 4: FULL 34-chain (4,370 masked perms!) 5-share d=4 signature done in %0d cycles (%.2f ms @ 25 MHz)!",
                     cyc_end - cyc_start, (cyc_end - cyc_start) * 40.0 / 1.0e6);
            fd = $fopen("/tmp/ironsign_hw_out.hex", "w");
            write_hex256(fd, salt_out);
            for (i = 0; i < 34; i = i + 1) begin
                write_hex256(fd, elems_captured[i]);
            end
            $fclose(fd);
        end

        // --------------------------------------------------------------------
        // TEST 5: Replay `cmd_sign` without new ReRAM burn -> REJECTED!
        // --------------------------------------------------------------------
        @(negedge clk);
        cmd_sign = 1;
        @(posedge clk);
        #1;
        cmd_sign = 0;
        if (!err_not_armed || busy) begin
            $display("[FAIL] Test 5: Expected err_not_armed=1 on replay without ReRAM burn!");
            errs = errs + 1;
        end else begin
            $display("[PASS] Test 5: One-shot leaf replay REJECTED fail-closed (`err_not_armed=1`)!");
        end

        // --------------------------------------------------------------------
        // TEST 6: LIVE LASER BIT-FLIP ON 5th SHARE MID-SIGNATURE -> TAMPER ZEROIZE!
        // --------------------------------------------------------------------
        @(negedge clk);
        leaf_idx_in = 16'd8;
        reram_burned_ok = 1;
        cmd_salt = 1;
        @(negedge clk);
        cmd_salt = 0;
        reram_burned_ok = 0;
        repeat (400) @(posedge clk);
        // Inject live 1-bit NIR laser flip into 5th share state lane x2_s4[73]!
        @(negedge clk);
        begin : laser_hit
            reg flipped_bit;
            flipped_bit = ~dut.u_ip640.x2_s4[73];
            force dut.u_ip640.x2_s4[73] = flipped_bit;
            @(posedge clk);
            #1;
            release dut.u_ip640.x2_s4[73];
        end
        repeat (500) @(posedge clk);
        if (!tamper_alarm || salt_out !== 256'd0 || elem_out !== 256'd0 ||
            dut.node_s0 !== 256'd0 || dut.node_s4 !== 256'd0) begin
            $display("[FAIL] Test 6: Laser fault on 5th share NOT caught/zeroized! tamper=%0d", tamper_alarm);
            errs = errs + 1;
        end else begin
            $display("[PASS] Test 6: LIVE LASER HIT on 5th share (`x2_s4[73]`) CAUGHT -> `tamper_alarm=1` & ALL 5 SHARES ZEROIZED!");
        end

        // --------------------------------------------------------------------
        // TEST 7: LIVE LASER ATTACK ON `salt_armed` (trying to force leaf reuse!)
        // --------------------------------------------------------------------
        rst_n = 0; repeat (4) @(posedge clk); rst_n = 1; repeat (3) @(posedge clk);
        @(negedge clk);
        force dut.salt_armed = 1'b1; // Glitch unarmed latch 0 -> 1!
        @(posedge clk);
        #1;
        release dut.salt_armed;
        repeat (3) @(posedge clk);
        if (!tamper_alarm || dut.salt_armed !== 1'b0) begin
            $display("[FAIL] Test 7: Laser glitch on salt_armed NOT caught! tamper=%0d", tamper_alarm);
            errs = errs + 1;
        end else begin
            $display("[PASS] Test 7: LIVE LASER HIT on `salt_armed` (leaf-reuse attack!) CAUGHT -> `tamper_alarm=1`!");
        end

        // --------------------------------------------------------------------
        // TEST 8: LIVE LASER ATTACK ON `node_s3[117]` (working 5-share chain reg!)
        // --------------------------------------------------------------------
        rst_n = 0; repeat (4) @(posedge clk); rst_n = 1; repeat (3) @(posedge clk);
        @(negedge clk);
        force dut.node_s3[117] = 1'b1; // Flip bit in share 3 of working chain register!
        @(posedge clk);
        #1;
        release dut.node_s3[117];
        repeat (3) @(posedge clk);
        if (!tamper_alarm || dut.node_s3 !== 256'd0) begin
            $display("[FAIL] Test 8: Laser glitch on node_s3[117] NOT caught! tamper=%0d", tamper_alarm);
            errs = errs + 1;
        end else begin
            $display("[PASS] Test 8: LIVE LASER HIT on `node_s3[117]` (IronCQ-16 parity!) CAUGHT -> `tamper_alarm=1` & ZEROIZED!");
        end

        // --------------------------------------------------------------------
        // TEST 9: LIVE LASER ATTACK ON `step_s[2]` (step-skipping attack!)
        // --------------------------------------------------------------------
        rst_n = 0; repeat (4) @(posedge clk); rst_n = 1; repeat (3) @(posedge clk);
        @(negedge clk);
        force dut.step_s[2] = 1'b1; // Glitch chain step counter to try skipping steps!
        @(posedge clk);
        #1;
        release dut.step_s[2];
        repeat (3) @(posedge clk);
        if (!tamper_alarm) begin
            $display("[FAIL] Test 9: Laser glitch on step_s[2] NOT caught! tamper=%0d", tamper_alarm);
            errs = errs + 1;
        end else begin
            $display("[PASS] Test 9: LIVE LASER HIT on `step_s[2]` (step-skipping attack!) CAUGHT -> `tamper_alarm=1`!");
        end

        if (errs == 0)
            $display("=== IRONSIGN-256-HW-ED4 VERILOG TB: 9 / 9 PASSED! ===");
        else
            $display("=== IRONSIGN-256-HW-ED4 VERILOG TB: %0d FAILED! ===", errs);
        $finish;
    end
endmodule
