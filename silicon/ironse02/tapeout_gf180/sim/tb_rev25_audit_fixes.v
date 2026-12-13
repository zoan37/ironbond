// IronSE-02 Rev 2.5 — Targeted Verification of All 3-Engine Audit Fixes (AGY + Claude + Codex)
`timescale 1ns/1ps

module tb_rev25_audit_fixes;
    reg clk = 0; always #25 clk = ~clk;
    reg rst_n = 0;
    reg cmd_valid = 0;
    reg [7:0] cmd_code = 0;
    reg [5:0] cmd_len = 0;
    reg [447:0] cmd_arg = 0;
    wire cmd_ready, resp_valid;
    wire [7:0] resp_status;
    wire [5:0] resp_len;
    wire [447:0] resp_data;
    wire prov, unlk, locked, sess, tamp, ls_flt;
    wire [3:0] att;

    reg [15:0] puf_bits = 16'hBEEF;
    reg [255:0] trng_p = 256'h123456789ABCDEF0_FEDCBA9876543210_A5A5A5A55A5A5A5A_0F1E2D3C4B5A6978;
    always @(posedge clk) trng_p <= {trng_p[254:0], trng_p[255] ^ trng_p[9] ^ trng_p[4] ^ trng_p[1]};

    ironse02_vault_lockstep #(.PRODUCTION_MODE(1'b0)) dut (
        .clk(clk), .rst_n(rst_n), .tamper_any(1'b0),
        .puf_raw_ready(1'b1), .puf_raw_bits(puf_bits),
        .trng_ready(1'b1), .trng_health_ok(1'b1), .trng_pool(trng_p),
        .otp_pair_key(256'd0), .otp_dev_root_key(256'd0),
        .cmd_valid(cmd_valid), .cmd_code(cmd_code), .cmd_len(cmd_len), .cmd_arg(cmd_arg),
        .cmd_ready(cmd_ready),
        .resp_valid(resp_valid), .resp_status(resp_status), .resp_len(resp_len), .resp_data(resp_data),
        .provisioned(prov), .unlocked(unlk), .locked(locked), .session_active(sess),
        .tamper_alarm(tamp), .lockstep_fault_out(ls_flt), .attempts_left(att)
    );

    reg h_start = 0; reg [255:0] h_key = 0; reg [439:0] h_msg = 0; reg [5:0] h_len = 0;
    wire [255:0] h_mac; wire h_done, h_busy;
    ironse02_hmac u_hh (
        .clk(clk), .rst_n(rst_n), .wipe(1'b0), .start(h_start),
        .key_a(h_key), .key_b(256'd0), .msg(h_msg), .msg_len(h_len), .jitter_bits(3'd0),
        .mac(h_mac), .done(h_done), .busy(h_busy)
    );

    integer fails = 0;
    task chk;
        input c;
        input [511:0] m;
        begin
            if (c) $display("PASS: %0s", m);
            else begin $display("FAIL: %0s", m); fails = fails + 1; end
        end
    endtask

    task h_calc;
        input [255:0] k;
        input [439:0] m;
        input [5:0] l;
        output [255:0] o;
        begin
            @(negedge clk); h_key = k; h_msg = m; h_len = l; h_start = 1;
            @(negedge clk); h_start = 0; wait(h_done); o = h_mac; @(negedge clk);
        end
    endtask

    reg [7:0] r_st; reg [5:0] r_ln; reg [447:0] r_dat;
    task send_cmd;
        input [7:0] op;
        input [5:0] ln;
        input [447:0] arg;
        begin
            wait(cmd_ready); @(negedge clk);
            cmd_code = op; cmd_len = ln; cmd_arg = arg; cmd_valid = 1;
            @(negedge clk); cmd_valid = 0;
            wait(resp_valid); r_st = resp_status; r_ln = resp_len; r_dat = resp_data;
            @(negedge clk);
        end
    endtask

    localparam [255:0] K_PAIR = 256'h49524f4e53453032_504149524b45595f_323032365f50515f_53594d4d45545249;
    reg [255:0] sk, ks, mac, ct;
    reg [31:0] seq;
    reg [7:0] in_st;

    task open_sess;
        input [127:0] hn;
        begin
            h_calc(K_PAIR, {"SE02INIT", hn, 248'd0}, 6'd24, mac);
            send_cmd(8'h03, 6'd32, {hn, mac[255:128], 192'd0});
            h_calc(K_PAIR, {"SE02SESS", hn, r_dat[447:320], 120'd0}, 6'd40, sk);
            seq = 32'd1;
        end
    endtask

    task enc_cmd;
        input [7:0] iop;
        input [255:0] pt;
        begin
            h_calc(sk, {"SE02_CTR", 8'h01, seq, 336'd0}, 6'd13, ks);
            ct = pt ^ ks;
            h_calc(sk, {"SE02_MAC", 8'h01, seq, iop, ct, 72'd0}, 6'd46, mac);
            send_cmd(8'h10, 6'd53, {seq, iop, ct, mac[255:128], 24'd0});
            in_st = r_dat[415:408];
            seq = seq + 32'd1;
        end
    endtask

    integer attempt_i;
    initial begin
        #100; rst_n = 1;
        wait(dut.state_m == 6'b001001); // S_IDLE

        // [F8] Check CMD_INFO rev 0x27 + raw PUF bits (0xBEEF) in info_tail!
        send_cmd(8'h01, 6'd0, 448'd0);
        $display("[INFO] info_tail=0x%08x", r_dat[287:256]);
        chk(r_dat[287:272] == 16'hBEEF && r_dat[271:264] == 8'h27, "CMD_INFO exposes raw PUF 0xBEEF + Rev 0x27");

        // [Rev 2.7] Verify session replacement mid-NVM-import invalidates nvm_import_stage (rejects stale commit!)
        open_sess(128'h0102030405060708090A0B0C0D0E0F10);
        enc_cmd(8'h25, 256'hCAFEBABE_DEADBEEF);
        enc_cmd(8'h28, 256'h12345678);
        open_sess(128'h100F0E0D0C0B0A090807060504030201);
        enc_cmd(8'h27, {128'hBAD0_BAD0, 8'd1, 8'd10, 32'h12345678, 80'd0});
        chk(in_st == 8'h04 && !locked && !prov, "[Rev 2.7] Session replace mid-NVM-import invalidates pending import (ST_UNAUTH=0x04)!");

        // [F1] Verify 3-failure NVM import lockout -> S_LOCKED!
        open_sess(128'h112233445566778899AABBCCDDEEFF00);
        for (attempt_i = 1; attempt_i <= 3; attempt_i = attempt_i + 1) begin
            enc_cmd(8'h25, 256'hCAFEBABE_DEADBEEF);
            enc_cmd(8'h28, 256'h11111111 + attempt_i);
            enc_cmd(8'h27, {128'hBAD0_BAD0, 8'd1, 8'd10, 32'h12345678, 80'd0});
            $display("[F1] NVM import bad attempt #%0d -> inner_status=0x%02x locked=%b", attempt_i, in_st, locked);
            if (attempt_i < 3) chk(in_st == 8'h08 && !locked, "NVM import fail #1/#2 returns ST_BAD_MAC (0x08)");
            else               chk(in_st == 8'h02 && locked,  "NVM import 3rd fail locks chip into S_LOCKED (0x02)!");
        end

        // Reset & test [F2]: Coherent dual-rail jump into S_HMAC_WAIT (6'b010111) while LOCKED -> 1-cycle S_TAMPER!
        rst_n = 0; repeat (4) @(posedge clk); rst_n = 1;
        wait(dut.state_m == 6'b001001);
        open_sess(128'hAABBCCDDEEFF00112233445566778899);
        enc_cmd(8'h20, 256'hAA55AA55);
        open_sess(128'h00112233445566778899AABBCCDDEEFF);
        chk(prov && !unlk && sess && !tamp, "Vault provisioned & LOCKED before [F2] attack");

        @(negedge clk);
        force dut.state_m = 6'b010111;
        force dut.state_s = ~6'b010111;
        @(posedge clk); #1;
        release dut.state_m;
        release dut.state_s;
        @(posedge clk); #1;
        chk(tamp && !unlk && !prov && dut.master_a == 256'd0,
            "[F2] Coherent dual-rail jump into S_HMAC_WAIT while locked caught in 1 cycle -> S_TAMPER!");

        // Reset & test [Rev 2.6]: Coherent dual-rail jump into S_PROV_FILL (6'b101000) while prov=1, rel_auth=0 -> 1-cycle S_TAMPER!
        rst_n = 0; repeat (4) @(posedge clk); rst_n = 1;
        wait(dut.state_m == 6'b001001);
        open_sess(128'h11112222333344445555666677778888);
        enc_cmd(8'h20, 256'hAA55AA55);
        open_sess(128'h88887777666655554444333322221111);
        chk(prov && !unlk && sess && !tamp, "Vault provisioned & LOCKED before [Rev 2.6] S_PROV_FILL jump attack");

        @(negedge clk);
        force dut.state_m = 6'b101000;
        force dut.state_s = ~6'b101000;
        @(posedge clk); #1;
        release dut.state_m;
        release dut.state_s;
        @(posedge clk); #1;
        chk(tamp && !unlk && !prov && dut.master_a == 256'd0,
            "[Rev 2.6] Coherent dual-rail jump into S_PROV_FILL without S_REL_CHK2 rel_auth caught in 1 cycle -> S_TAMPER!");

        $display("=========================================================");
        if (fails == 0) $display("ALL REV 2.7 AUDIT-FIX TESTS PASSED (0 FAILS)!");
        else            $display("FAILED %0d TESTS!", fails);
        $display("=========================================================");
        $finish;
    end
endmodule
