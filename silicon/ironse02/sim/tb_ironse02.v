// IronSE-02 End-to-End Adversarial Testbench:
//   - PQ Symmetric Session + Encrypt-then-MAC AEAD + Anti-Replay + Tamper-MAC Refusal
//   - Plaintext Sensitive-Opcode Hard Refusal
//   - Boolean-Masked Share Refresh (Continuous DPA Mask Rotation Check)
//   - Spend-Before-Check MAC-and-Destroy + Right-PIN Refill + Hardware HMAC Derive
//   - Silicon-PUF-Wrapped NVM Export / Wipe / Restore + Cross-Die Tamper Refusal
//   - Hardware SPI Mode-0 Slave Bit-Level Transaction Verification
//   - Live 1-Bit Laser Lockstep Fault Injection (1-cycle zeroization check!)
//   - Live All-Digital RO Glitch Canary Brownout Detection
`timescale 1ns/1ps

module tb_ironse02;
    reg clk = 1'b0;
    always #18.5 clk = ~clk; // ~27 MHz

    reg        rst_n = 1'b0;
    reg        fault_inject = 1'b0;
    reg [7:0]  tamper_analog = 8'd0;
    reg        canary_sim_bad = 1'b0;

    wire       canary_alarm, tamper_any;
    ironse02_glitch_canary #(
        .WINDOW_CLKS(64),
        .MIN_EDGES(2),
        .MAX_EDGES(60)
    ) u_canary (
        .clk            (clk),
        .rst_n          (rst_n),
        .fault_inject   (fault_inject),
        .tamper_analog  (tamper_analog),
        .canary_sim_bad (canary_sim_bad),
        .canary_alarm   (canary_alarm),
        .tamper_any     (tamper_any)
    );

    wire        puf_ready;
    wire [15:0] puf_raw;
    ironse02_puf u_puf (.clk(clk), .rst_n(rst_n), .ready(puf_ready), .raw_puf(puf_raw));

    wire         trng_ready, trng_health;
    wire [255:0] trng_pool;
    wire         tamper_alarm;
    ironse02_ro_trng u_trng (
        .clk(clk), .rst_n(rst_n), .wipe(tamper_alarm),
        .entropy_pool(trng_pool), .ready(trng_ready), .health_ok(trng_health)
    );

    // Direct Vault command bus (muxed with SPI slave test)
    reg          tb_cmd_valid = 1'b0;
    reg  [7:0]   tb_cmd_code  = 8'd0;
    reg  [5:0]   tb_cmd_len   = 6'd0;
    reg  [447:0] tb_cmd_arg   = 448'd0;

    reg          use_spi = 1'b0;
    reg          spi_sck = 1'b0, spi_mosi = 1'b0, spi_cs_n = 1'b1;
    wire         spi_miso;
    wire         spi_cmd_valid;
    wire [7:0]   spi_cmd_code;
    wire [5:0]   spi_cmd_len;
    wire [447:0] spi_cmd_arg;

    wire         v_cmd_ready, v_resp_valid;
    wire [7:0]   v_resp_status;
    wire [5:0]   v_resp_len;
    wire [447:0] v_resp_data;

    wire provisioned, unlocked, locked, session_active, lockstep_fault;
    wire [3:0] attempts_left;

    ironse02_spi_slave u_spi (
        .clk(clk), .rst_n(rst_n),
        .spi_sck(spi_sck), .spi_mosi(spi_mosi), .spi_miso(spi_miso), .spi_cs_n(spi_cs_n),
        .cmd_valid(spi_cmd_valid), .cmd_code(spi_cmd_code), .cmd_len(spi_cmd_len), .cmd_arg(spi_cmd_arg),
        .cmd_ready(v_cmd_ready & use_spi),
        .resp_valid(v_resp_valid & use_spi), .resp_status(v_resp_status), .resp_len(v_resp_len), .resp_data(v_resp_data)
    );

    ironse02_vault_lockstep u_vault (
        .clk(clk), .rst_n(rst_n), .tamper_any(tamper_any),
        .puf_raw_ready(puf_ready), .puf_raw_bits(puf_raw),
        .trng_ready(trng_ready), .trng_health_ok(trng_health), .trng_pool(trng_pool),
        .cmd_valid(use_spi ? spi_cmd_valid : tb_cmd_valid),
        .cmd_code (use_spi ? spi_cmd_code  : tb_cmd_code),
        .cmd_len  (use_spi ? spi_cmd_len   : tb_cmd_len),
        .cmd_arg  (use_spi ? spi_cmd_arg   : tb_cmd_arg),
        .cmd_ready(v_cmd_ready),
        .resp_valid(v_resp_valid), .resp_status(v_resp_status), .resp_len(v_resp_len), .resp_data(v_resp_data),
        .provisioned(provisioned), .unlocked(unlocked), .locked(locked),
        .session_active(session_active), .tamper_alarm(tamper_alarm),
        .lockstep_fault_out(lockstep_fault), .attempts_left(attempts_left)
    );

    // Reference HMAC-SHA256 helper instance in testbench (host-side crypto oracle!)
    reg          h_start = 1'b0;
    reg  [255:0] h_key = 256'd0;
    reg  [439:0] h_msg = 440'd0;
    reg  [5:0]   h_len = 6'd0;
    wire [255:0] h_mac;
    wire         h_done, h_busy;
    ironse02_hmac u_host_hmac (
        .clk(clk), .rst_n(rst_n), .wipe(1'b0),
        .start(h_start), .key_a(h_key), .key_b(256'd0),
        .msg(h_msg), .msg_len(h_len), .jitter_bits(3'd0),
        .mac(h_mac), .done(h_done), .busy(h_busy)
    );

    integer fails = 0;
    task check;
        input cond;
        input [511:0] msg_txt;
        begin
            if (cond) $display("PASS %0s", msg_txt);
            else begin
                $display("FAIL %0s", msg_txt);
                fails = fails + 1;
            end
        end
    endtask

    task host_hmac;
        input  [255:0] k;
        input  [439:0] m;
        input  [5:0]   l;
        output [255:0] out;
        begin
            @(negedge clk);
            h_key   = k;
            h_msg   = m;
            h_len   = l;
            h_start = 1'b1;
            @(negedge clk);
            h_start = 1'b0;
            wait(h_done);
            out = h_mac;
            @(negedge clk);
        end
    endtask

    reg [7:0]   last_st;
    reg [5:0]   last_len;
    reg [447:0] last_data;

    task send_cmd;
        input [7:0]   op;
        input [5:0]   len;
        input [447:0] arg;
        begin
            wait(v_cmd_ready);
            @(negedge clk);
            tb_cmd_code  = op;
            tb_cmd_len   = len;
            tb_cmd_arg   = arg;
            tb_cmd_valid = 1'b1;
            @(negedge clk);
            tb_cmd_valid = 1'b0;
            wait(v_resp_valid);
            last_st   = v_resp_status;
            last_len  = v_resp_len;
            last_data = v_resp_data;
            @(negedge clk);
        end
    endtask

    // Host PQ-AEAD Encrypted Command Wrapper
    localparam [255:0] PAIR_KEY = 256'h49524f4e53453032_504149524b45595f_323032365f50515f_53594d4d45545249;
    reg [255:0] sess_key;
    reg [31:0]  host_tx_seq = 32'd1;
    reg [31:0]  host_rx_seq = 32'd1;

    reg [7:0]   dec_inner_st;
    reg [255:0] dec_inner_pt;

    task send_enc;
        input [7:0]   inner_op;
        input [255:0] pt;
        reg   [255:0] ks, tag_full, ct, r_ks, r_tag;
        reg   [31:0]  r_seq;
        reg   [7:0]   r_st;
        reg   [255:0] r_ct;
        reg   [127:0] r_mac;
        begin
            host_hmac(sess_key, {"SE02_CTR", 8'h01, host_tx_seq, 336'd0}, 6'd13, ks);
            ct = pt ^ ks;
            host_hmac(sess_key, {"SE02_MAC", 8'h01, host_tx_seq, inner_op, ct, 72'd0}, 6'd46, tag_full);
            send_cmd(8'h10, 6'd53, {host_tx_seq, inner_op, ct, tag_full[255:128], 24'd0});
            host_tx_seq = host_tx_seq + 32'd1;
            if (last_st == 8'h00 && last_len == 6'd53) begin
                r_seq = last_data[447:416];
                r_st  = last_data[415:408];
                r_ct  = last_data[407:152];
                r_mac = last_data[151:24];
                host_hmac(sess_key, {"SE02_MAC", 8'h02, r_seq, r_st, r_ct, 72'd0}, 6'd46, r_tag);
                if (r_tag[255:128] != r_mac || r_seq != host_rx_seq) begin
                    $display("FAIL Host AEAD response MAC/seq verification failed!");
                    fails = fails + 1;
                end
                host_hmac(sess_key, {"SE02_CTR", 8'h02, r_seq, 336'd0}, 6'd13, r_ks);
                dec_inner_st = r_st;
                dec_inner_pt = r_ct ^ r_ks;
                host_rx_seq  = host_rx_seq + 32'd1;
            end else begin
                dec_inner_st = last_st;
                dec_inner_pt = 256'd0;
            end
        end
    endtask

    // SPI Mode-0 byte transfer helper
    task spi_xfer_byte;
        input  [7:0] tx_b;
        output [7:0] rx_b;
        integer b;
        begin
            rx_b = 8'd0;
            for (b = 7; b >= 0; b = b - 1) begin
                spi_mosi = tx_b[b];
                repeat(4) @(posedge clk);
                spi_sck = 1'b1;
                repeat(4) @(posedge clk);
                rx_b[b] = spi_miso;
                spi_sck = 1'b0;
                repeat(4) @(posedge clk);
            end
        end
    endtask

    reg [127:0] host_nonce = 128'h11223344_55667788_99AABBCC_DDEEFF01;
    reg [127:0] dev_nonce, ack_rx;
    reg [255:0] ack_exp, pin_good, pin_bad, rel_prov, hmac1, hmac2, nvm_blob;
    reg [255:0] ma_snap1, mb_snap1, ma_snap2, mb_snap2;
    reg [255:0] bad_ct, bad_ks, bad_tag;
    reg [7:0]   sb;
    integer     k;

    initial begin
        pin_good = 256'hCAFEBABE_12345678_9ABCDEF0_0FEDCBA9_55AA55AA_1337C0DE_00112233_44556677;
        pin_bad  = 256'hDEADDEAD_00000000_00000000_00000000_00000000_00000000_00000000_00000001;

        repeat(5) @(posedge clk);
        rst_n = 1'b1;

        // Wait for PUF + TRNG ready
        wait(puf_ready && trng_ready && v_cmd_ready);
        repeat(10) @(posedge clk);

        // 1. CMD_INFO
        send_cmd(8'h01, 6'd0, 448'd0);
        check(last_st == 8'h00 && last_data[447:384] == "IRONSE02", "CMD_INFO returns IRONSE02 magic & healthy flags");

        // 2. Plaintext sensitive command MUST be refused!
        send_cmd(8'h20, 6'd32, {pin_good, 192'd0});
        check(last_st == 8'h06, "Plaintext INNER_PROVISION refused fail-closed (ST_NO_SESSION)");

        // 3. PQ Symmetric Session Handshake
        send_cmd(8'h03, 6'd16, {host_nonce, 320'd0});
        dev_nonce = last_data[447:320];
        ack_rx    = last_data[319:192];
        host_hmac(PAIR_KEY, {"SE02SESS", host_nonce, dev_nonce, 120'd0}, 6'd40, sess_key);
        host_hmac(sess_key, {"SE02_ACK", host_nonce, dev_nonce, 120'd0}, 6'd40, ack_exp);
        check(last_st == 8'h00 && ack_rx == ack_exp[255:128] && session_active,
              "PQ Symmetric Session handshake & mutual auth_tag verified");

        // 4. Encrypted PROVISION
        send_enc(8'h20, pin_good);
        rel_prov = dec_inner_pt;
        check(dec_inner_st == 8'h00 && provisioned && unlocked && attempts_left == 4'd10,
              "Encrypted INNER_PROVISION armed 10 Boolean-masked slots");

        // 5. Replay attack MUST be refused (re-sending seq=1)
        host_hmac(sess_key, {"SE02_CTR", 8'h01, 32'd1, 336'd0}, 6'd13, bad_ks);
        bad_ct = pin_good ^ bad_ks;
        host_hmac(sess_key, {"SE02_MAC", 8'h01, 32'd1, 8'h20, bad_ct, 72'd0}, 6'd46, bad_tag);
        send_cmd(8'h10, 6'd53, {32'd1, 8'h20, bad_ct, bad_tag[255:128], 24'd0});
        check(last_st == 8'h07, "Replayed AEAD frame (seq=1) refused (ST_REPLAY)");

        // 6. 1-bit ciphertext tamper MUST be refused BEFORE decrypting (ST_BAD_MAC)
        host_hmac(sess_key, {"SE02_CTR", 8'h01, host_tx_seq, 336'd0}, 6'd13, bad_ks);
        bad_ct = pin_good ^ bad_ks;
        host_hmac(sess_key, {"SE02_MAC", 8'h01, host_tx_seq, 8'h21, bad_ct, 72'd0}, 6'd46, bad_tag);
        send_cmd(8'h10, 6'd53, {host_tx_seq, 8'h21, (bad_ct ^ 256'h1), bad_tag[255:128], 24'd0});
        check(last_st == 8'h08 && attempts_left == 4'd10,
              "1-bit tampered AEAD ciphertext rejected (ST_BAD_MAC) without burning slot");

        // 7. DPA Side-Channel Check: Boolean shares continuously rotate while secret stays invariant!
        ma_snap1 = u_vault.master_a;
        mb_snap1 = u_vault.master_b;
        repeat(20) @(posedge clk);
        ma_snap2 = u_vault.master_a;
        mb_snap2 = u_vault.master_b;
        check((ma_snap1 != ma_snap2) && (mb_snap1 != mb_snap2) && ((ma_snap1 ^ mb_snap1) == (ma_snap2 ^ mb_snap2)),
              "DPA Boolean-mask scrubber rotates shares live while preserving master_secret");

        // 8. Hardware HMAC derivation
        send_enc(8'h22, 256'h01234567_89ABCDEF_FEDCBA98_76543210_AAAABBBB_CCCCDDDD_EEEEFFFF_12345678);
        hmac1 = dec_inner_pt;
        check(dec_inner_st == 8'h00 && hmac1 != 256'd0, "Encrypted INNER_HMAC derived 256-bit key");

        // 9. Wrong PIN burns slot & blocks HMAC derivation
        send_enc(8'h21, pin_bad);
        check(dec_inner_st == 8'h01 && attempts_left == 4'd9 && !unlocked,
              "Wrong PIN burned 1 masked slot (attempts_left=9, unlocked=0)");
        send_enc(8'h22, 256'h01234567_89ABCDEF_FEDCBA98_76543210_AAAABBBB_CCCCDDDD_EEEEFFFF_12345678);
        check(dec_inner_st == 8'h04, "INNER_HMAC refused (ST_UNAUTH) while locked after wrong PIN");

        // 10. Right PIN recovers exact release secret & refills 10/10
        send_enc(8'h21, pin_good);
        check(dec_inner_st == 8'h00 && dec_inner_pt[255:128] == rel_prov[255:128] && attempts_left == 4'd10 && unlocked,
              "Right PIN recovered exact release_secret & refilled 10/10 masked slots");

        // 11. Silicon-PUF-Wrapped NVM Export, Wipe, Tamper Refusal, & Clean Restore
        send_enc(8'h24, 256'd0);
        nvm_blob = dec_inner_pt;
        check(dec_inner_st == 8'h00 && nvm_blob != 256'd0, "INNER_NVM_EXPORT produced PUF-authenticated blob");

        send_enc(8'h23, 256'd0);
        check(dec_inner_st == 8'h00 && !provisioned && u_vault.master_a == 256'd0, "INNER_WIPE zeroized vault");

        send_enc(8'h25, nvm_blob ^ 256'h1);
        check(dec_inner_st == 8'h08 && !provisioned, "Tampered/wrong-die PUF NVM blob rejected (ST_BAD_MAC)");

        send_enc(8'h25, nvm_blob);
        check(dec_inner_st == 8'h00 && provisioned && unlocked, "Valid same-die PUF NVM blob restored vault!");

        // 12. Hardware SPI Mode-0 Slave live CMD_INFO transaction!
        use_spi = 1'b1;
        @(negedge clk);
        spi_cs_n = 1'b0;
        // Frame: A5 5A 01 00 CRC8(01,00)=0x15
        spi_xfer_byte(8'hA5, sb);
        spi_xfer_byte(8'h5A, sb);
        spi_xfer_byte(8'h01, sb);
        spi_xfer_byte(8'h00, sb);
        spi_xfer_byte(8'h15, sb);
        spi_cs_n = 1'b1;
        repeat(20) @(posedge clk);
        spi_cs_n = 1'b0;
        spi_xfer_byte(8'h00, sb); check(sb == 8'h5A, "SPI Mode-0 Slave response sync0 = 0x5A");
        spi_xfer_byte(8'h00, sb); check(sb == 8'hA5, "SPI Mode-0 Slave response sync1 = 0xA5");
        spi_xfer_byte(8'h00, sb); check(sb == 8'h00, "SPI Mode-0 Slave CMD_INFO status = ST_OK");
        spi_xfer_byte(8'h00, sb); check(sb == 8'd24, "SPI Mode-0 Slave CMD_INFO len = 24B");
        spi_cs_n = 1'b1;
        use_spi  = 1'b0;
        repeat(5) @(posedge clk);

        // 13. LIVE LASER LOCKSTEP FAULT INJECTION (flip 1 bit directly in shadow counter att_s!)
        force u_vault.att_s = u_vault.att_s ^ 4'b0001;
        @(posedge clk);
        @(negedge clk);
        release u_vault.att_s;
        check(tamper_alarm && u_vault.master_a == 256'd0 && u_vault.master_b == 256'd0 && u_vault.vault_mask == 256'd0 &&
              u_vault.sess_a == 256'd0 && u_vault.slot_a[0] == 128'd0 && !unlocked && !session_active,
              "1-bit lockstep fault injection zeroized ALL secret shares in 1 cycle!");

        // 14. Reset & test All-Digital RO Glitch Canary (voltage brownout stalls RO!)
        rst_n = 1'b0; repeat(5) @(posedge clk); rst_n = 1'b1;
        wait(puf_ready && trng_ready && v_cmd_ready);
        canary_sim_bad = 1'b1;
        repeat(160) @(posedge clk);
        check(canary_alarm && tamper_alarm, "All-digital RO Glitch Canary detected brownout & tripped S_TAMPER!");

        $display("==============================================");
        if (fails == 0)
            $display("ALL IRONSE-02 TIER-2 RTL TESTS PASSED (0 fails)!");
        else
            $display("IRONSE-02 FAILED %0d CHECKS!", fails);
        $display("==============================================");
        if (fails != 0) $fatal(1);
        $finish;
    end
endmodule
