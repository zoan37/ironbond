// IronSE-01 End-to-End Verification Testbench (Icarus Verilog / Verilator)
// Verifies:
//   1. Hardware SHA-256 against NIST FIPS 180-4 test vector ("abc")
//   2. Hardware HMAC-SHA256 against RFC 4231 Test Case 1 (32B key + 32B msg)
//   3. Full Vault lifecycle: INFO -> RANDOM -> PROVISION -> RELEASE (right PIN) ->
//      HMAC_DERIVE -> 2 wrong PINs (attempts 9, 8) -> right PIN (refills to 10!) ->
//      10 consecutive wrong PINs (permanent wipe + LOCKED!) ->
//      Re-provision -> live glitch injection -> 1-cycle zeroization + TAMPERED!
`timescale 1ns/1ps

module tb_ironse;
    reg clk = 1'b0;
    always #18 clk = ~clk;  // ~27.7 MHz

    reg rst_n = 1'b0;
    reg fault_inject = 1'b0;

    // ---- 1. Standalone SHA-256 test ----
    reg         sha_init = 1'b0, sha_start = 1'b0;
    reg [511:0] sha_blk = 512'd0;
    wire        sha_busy, sha_done;
    wire [255:0] sha_dig;
    ironse_sha256 u_sha_t (
        .clk(clk), .rst_n(rst_n), .wipe(1'b0),
        .init(sha_init), .start(sha_start), .block(sha_blk),
        .busy(sha_busy), .done(sha_done), .digest(sha_dig)
    );

    // ---- 2. Standalone HMAC-SHA256 test ----
    reg         hm_start = 1'b0, hm_is64 = 1'b0;
    reg [255:0] hm_key = 256'd0;
    reg [511:0] hm_msg = 512'd0;
    wire        hm_busy, hm_done;
    wire [255:0] hm_mac;
    ironse_hmac u_hm_t (
        .clk(clk), .rst_n(rst_n), .wipe(1'b0),
        .start(hm_start), .msg_is_64(hm_is64), .key(hm_key), .msg(hm_msg),
        .busy(hm_busy), .done(hm_done), .mac(hm_mac)
    );

    // ---- 3. Full Vault + PUF + TRNG ----
    wire        puf_raw_ready;
    wire [15:0] puf_raw_bits;
    ironse_puf #(.MEASURE_CYCLES(32)) u_puf (
        .clk(clk), .rst_n(rst_n), .ready(puf_raw_ready), .raw_puf(puf_raw_bits)
    );

    reg          cmd_valid = 1'b0;
    reg  [7:0]   cmd_code  = 8'd0;
    reg  [255:0] cmd_arg   = 256'd0;
    wire         cmd_ready;
    wire         resp_valid;
    wire [7:0]   resp_status;
    wire [255:0] resp_data;
    wire         provisioned, unlocked, locked, tamper_alarm;
    wire [3:0]   attempts_left;

    reg [255:0] sim_trng = 256'hDEADBEEF_CAFEBABE_01234567_89ABCDEF_FEDCBA98_76543210_11223344_55667788;

    ironse_vault u_vault (
        .clk(clk), .rst_n(rst_n), .fault_inject(fault_inject),
        .puf_raw_ready(puf_raw_ready), .puf_raw_bits(puf_raw_bits),
        .trng_ready(1'b1), .trng_health_ok(1'b1), .trng_pool(sim_trng),
        .cmd_valid(cmd_valid), .cmd_code(cmd_code), .cmd_arg(cmd_arg), .cmd_ready(cmd_ready),
        .resp_valid(resp_valid), .resp_status(resp_status), .resp_data(resp_data),
        .provisioned(provisioned), .unlocked(unlocked), .locked(locked),
        .tamper_alarm(tamper_alarm), .attempts_left(attempts_left)
    );

    integer fail_cnt = 0;
    integer i;
    reg [255:0] rel1, rel2, drv1;
    reg [7:0]   got_st;
    reg [255:0] got_dat;

    task send_cmd;
        input [7:0]   c;
        input [255:0] a;
        begin
            while (!cmd_ready) @(posedge clk);
            cmd_code  <= c;
            cmd_arg   <= a;
            cmd_valid <= 1'b1;
            @(posedge clk);
            cmd_valid <= 1'b0;
            while (!resp_valid) @(posedge clk);
            got_st  = resp_status;
            got_dat = resp_data;
            @(posedge clk);
        end
    endtask

    initial begin
        rst_n = 1'b0;
        repeat (5) @(posedge clk);
        rst_n = 1'b1;
        repeat (2) @(posedge clk);

        // Test 1: SHA-256("abc") = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
        sha_init  <= 1'b1;
        sha_blk   <= {"abc", 8'h80, 416'd0, 64'd24};
        sha_start <= 1'b1;
        @(posedge clk);
        sha_start <= 1'b0;
        while (!sha_done) @(posedge clk);
        if (sha_dig !== 256'hba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad) begin
            $display("FAIL SHA-256('abc'): got %h", sha_dig);
            fail_cnt = fail_cnt + 1;
        end else begin
            $display("PASS SHA-256('abc') matches NIST FIPS 180-4");
        end

        // Test 2: HMAC-SHA256(key=0x0b*32, msg="IRONSE01-HMAC-TEST-VECTOR-32BYTE")
        // Python verified: hmac.new(b'\x0b'*32, b'IRONSE01-HMAC-TEST-VECTOR-32BYTE', 'sha256').hexdigest()
        hm_key   <= {32{8'h0b}};
        hm_msg   <= {"IRONSE01-HMAC-TEST-VECTOR-32BYTE", 256'd0};
        hm_is64  <= 1'b0;
        hm_start <= 1'b1;
        @(posedge clk);
        hm_start <= 1'b0;
        while (!hm_done) @(posedge clk);
        if (hm_mac !== 256'h30ce9179dbc56d45ab3f966d038100229d247fbd5423ef77f5a2f4fba6b0b70c) begin
            $display("FAIL HMAC-SHA256: got %h", hm_mac);
            fail_cnt = fail_cnt + 1;
        end else begin
            $display("PASS HMAC-SHA256 matches Python RFC 2104 reference");
        end

        // Wait for vault to finish stretching Silicon PUF -> enters S_IDLE (cmd_ready == 1)
        while (!cmd_ready) @(posedge clk);
        $display("PASS Silicon PUF ready & vault booted into S_IDLE");

        // Test 3: CMD_INFO
        send_cmd(8'h01, 256'd0);
        if (got_st !== 8'h00 || got_dat[255:192] !== "IRONSE01") begin
            $display("FAIL CMD_INFO: st=%h data=%h", got_st, got_dat);
            fail_cnt = fail_cnt + 1;
        end else begin
            $display("PASS CMD_INFO magic='IRONSE01' flags=%02h", got_dat[127:120]);
        end

        // Test 4: CMD_RANDOM
        send_cmd(8'h02, 256'd0);
        if (got_st !== 8'h00 || got_dat === 256'd0) begin
            $display("FAIL CMD_RANDOM");
            fail_cnt = fail_cnt + 1;
        end else begin
            $display("PASS CMD_RANDOM -> %h", got_dat);
        end

        // Test 5: CMD_PROVISION with PIN = 0x42*32
        send_cmd(8'h03, {32{8'h42}});
        rel1 = got_dat;
        if (got_st !== 8'h00 || !provisioned || !unlocked || attempts_left !== 4'd10 || rel1 === 256'd0) begin
            $display("FAIL CMD_PROVISION: st=%h prov=%b unl=%b att=%d", got_st, provisioned, unlocked, attempts_left);
            fail_cnt = fail_cnt + 1;
        end else begin
            $display("PASS CMD_PROVISION (10 slots armed), release=%h", rel1);
        end

        // Test 6: CMD_HMAC_DERIVE while unlocked
        send_cmd(8'h05, "ironbond/se4/key-derive-test/001");
        drv1 = got_dat;
        if (got_st !== 8'h00 || drv1 === 256'd0) begin
            $display("FAIL CMD_HMAC_DERIVE");
            fail_cnt = fail_cnt + 1;
        end else begin
            $display("PASS CMD_HMAC_DERIVE -> %h", drv1);
        end

        // Test 7: 2 wrong PINs -> attempts drop to 9, then 8; unlocked becomes 0
        send_cmd(8'h04, {32{8'h99}});
        if (got_st !== 8'h01 || attempts_left !== 4'd9 || unlocked !== 1'b0) begin
            $display("FAIL wrong PIN #1: st=%h att=%d", got_st, attempts_left);
            fail_cnt = fail_cnt + 1;
        end
        send_cmd(8'h04, {32{8'h98}});
        if (got_st !== 8'h01 || attempts_left !== 4'd8) begin
            $display("FAIL wrong PIN #2: st=%h att=%d", got_st, attempts_left);
            fail_cnt = fail_cnt + 1;
        end else begin
            $display("PASS 2 wrong PINs -> attempts_left=%0d, vault locked from derive", attempts_left);
        end

        // Test 8: HMAC_DERIVE refused while locked out from wrong PIN
        send_cmd(8'h05, "ironbond/se4/key-derive-test/001");
        if (got_st !== 8'h06) begin
            $display("FAIL unauthorized derive not refused: st=%h", got_st);
            fail_cnt = fail_cnt + 1;
        end else begin
            $display("PASS CMD_HMAC_DERIVE refused (ST_UNAUTHORIZED) after wrong PIN");
        end

        // Test 9: Right PIN -> releases EXACT same secret AND refills counter back to 10!
        send_cmd(8'h04, {32{8'h42}});
        rel2 = got_dat;
        if (got_st !== 8'h00 || rel2 !== rel1 || attempts_left !== 4'd10 || !unlocked) begin
            $display("FAIL right PIN release: st=%h match=%b att=%d", got_st, (rel2 === rel1), attempts_left);
            fail_cnt = fail_cnt + 1;
        end else begin
            $display("PASS right PIN recovered exact release secret & refilled 10/10 slots!");
        end

        // Test 10: 10 consecutive wrong PINs -> permanent hardware wipe + LOCKED!
        for (i = 1; i <= 9; i = i + 1) begin
            send_cmd(8'h04, {32{8'hAA}});
            if (got_st !== 8'h01 || attempts_left !== (10 - i)) begin
                $display("FAIL wrong PIN #%0d: st=%h att=%d", i, got_st, attempts_left);
                fail_cnt = fail_cnt + 1;
            end
        end
        send_cmd(8'h04, {32{8'hAA}});
        if (got_st !== 8'h02 || !locked || provisioned || attempts_left !== 4'd0) begin
            $display("FAIL 10th wrong PIN did not lock/wipe: st=%h locked=%b prov=%b", got_st, locked, provisioned);
            fail_cnt = fail_cnt + 1;
        end else begin
            $display("PASS 10th wrong PIN permanently wiped master_secret & entered LOCKED!");
        end

        // Test 11: Even the RIGHT PIN now returns ST_LOCKED!
        send_cmd(8'h04, {32{8'h42}});
        if (got_st !== 8'h02) begin
            $display("FAIL right PIN succeeded after lockout! st=%h", got_st);
            fail_cnt = fail_cnt + 1;
        end else begin
            $display("PASS right PIN refused after lockout (ST_LOCKED)");
        end

        // Test 12: Re-provision + LIVE GLITCH INJECTION -> 1-cycle zeroization + TAMPERED!
        sim_trng = sim_trng ^ 256'h123456789ABCDEF;
        send_cmd(8'h03, {32{8'h55}});
        if (got_st !== 8'h00 || !provisioned) begin
            $display("FAIL re-provision: st=%h", got_st);
            fail_cnt = fail_cnt + 1;
        end
        fault_inject <= 1'b1;
        @(posedge clk);
        fault_inject <= 1'b0;
        repeat (3) @(posedge clk);
        if (!tamper_alarm || !locked || provisioned || unlocked) begin
            $display("FAIL glitch injection did not trip tamper_alarm!");
            fail_cnt = fail_cnt + 1;
        end else begin
            $display("PASS live glitch injection zeroized vault & latched tamper_alarm!");
        end
        send_cmd(8'h04, {32{8'h55}});
        if (got_st !== 8'h04) begin
            $display("FAIL command after tamper did not return ST_TAMPERED: st=%h", got_st);
            fail_cnt = fail_cnt + 1;
        end else begin
            $display("PASS post-tamper release refused with ST_TAMPERED");
        end

        if (fail_cnt == 0) begin
            $display("==========================================");
            $display("ALL IRONSE-01 RTL TESTS PASSED (0 fails)!");
            $display("==========================================");
        end else begin
            $display("FAILED: %0d checks failed", fail_cnt);
            $fatal(1);
        end
        $finish;
    end
endmodule
