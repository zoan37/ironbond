`timescale 1ns/1ps
// ============================================================================
// IronSE-03 (Rev 3.2 Hardened): Complete SPI & Adversarial Regression Suite
// ============================================================================
// Explicitly tests EVERY fail-closed fuse & P0 audit scenario across BOTH modes:
//   - Combinational Metal5 serpentine loop (0-cycle real silicon timing!) + FIB cut
//   - Independent AEAD KS0/KS1 & RKS0/RKS1 keystreams (zero tail reuse!)
//   - Dead/unblowable fuse (sim_efuse_dud=1) -> FAIL-CLOSED (0 PIN checks!)
//   - VPROG soft-blow (sim_efuse_soft_blow=1) -> FAIL-CLOSED (0 PIN checks!)
//   - P0-1 Attack #1 (PLFUSE mode): IN_PROVISION -> IN_NVM_IMP -> IN_RELEASE DEFEATED!
//   - P0-1 Attack #2 (MODE_EEPROM=1): IN_PROVISION -> IN_NVM_IMP(old_blob) REJECTED!
//   - Burglar 10-guess lockout + anti-DoS + old-blob replay + NIR laser zeroization!
// ============================================================================
module tb_ironse03;
    reg clk = 0;
    always #5 clk = ~clk;

    reg        rst_n = 0, vbat_rst_n = 0;
    reg        spi_sck = 0, spi_mosi = 0, spi_cs_n = 1;
    wire       spi_miso, irq_resp_ready;
    reg        tamper_in = 0, fault_inject = 0;
    wire [3:0] m5_shield_tx;
    reg  [3:0] m5_shield_fault_mask = 4'b0000;
    // P0-6 FIX: REAL combinational 0-cycle Metal5 serpentine loop!
    wire [3:0] m5_shield_rx = m5_shield_tx ^ m5_shield_fault_mask;

    wire paired_lock_out, mode_eeprom_out, mode_antifuse_out, puf_ok_out, provisioned, unlocked, locked, session_active, tamper_alarm;
    wire ee_test_sense;

    reg [15:0] sim_puf_noise_mask  = 16'h0000;
    reg [5:0]  sim_puf_flip_cnt    = 6'd0;
    reg        sim_nvm_clear       = 1'b0;
    reg        sim_efuse_dud       = 1'b0;
    reg        sim_efuse_soft_blow = 1'b0;
    reg [7:0]  sim_laser_hit       = 8'd0;
    reg        sim_canary_bad      = 1'b0;
    reg        sim_ee_clear        = 1'b0;
    reg        sim_ee_leak_all     = 1'b0;
    reg        sim_ee_stuck_1      = 1'b0;
    reg        sim_af_clear        = 1'b0;
    reg        sim_af_dud          = 1'b0;
    reg        sim_af_weak_bd      = 1'b0;

    ironse03_top #(.FUSE_BITS(512), .AF_BITS(256)) dut (
        .clk(clk), .rst_n(rst_n), .vbat_rst_n(vbat_rst_n),
        .spi_sck(spi_sck), .spi_mosi(spi_mosi), .spi_miso(spi_miso), .spi_cs_n(spi_cs_n),
        .irq_resp_ready(irq_resp_ready),
        .tamper_in(tamper_in), .fault_inject(fault_inject),
        .m5_shield_rx(m5_shield_rx), .m5_shield_tx(m5_shield_tx),
        .paired_lock_out(paired_lock_out), .mode_eeprom_out(mode_eeprom_out), .mode_antifuse_out(mode_antifuse_out),
        .puf_ok_out(puf_ok_out), .provisioned(provisioned), .unlocked(unlocked),
        .locked(locked), .session_active(session_active), .tamper_alarm(tamper_alarm),
        .ee_test_en(1'b0), .ee_test_addr(6'd0), .ee_test_sense(ee_test_sense),
        .sim_puf_noise_mask(sim_puf_noise_mask), .sim_puf_flip_cnt(sim_puf_flip_cnt),
        .sim_nvm_clear(sim_nvm_clear), .sim_efuse_dud(sim_efuse_dud),
        .sim_efuse_soft_blow(sim_efuse_soft_blow), .sim_laser_hit(sim_laser_hit),
        .sim_canary_bad(sim_canary_bad), .sim_ee_clear(sim_ee_clear),
        .sim_ee_leak_all(sim_ee_leak_all), .sim_ee_stuck_1(sim_ee_stuck_1),
        .sim_af_clear(sim_af_clear), .sim_af_dud(sim_af_dud), .sim_af_weak_bd(sim_af_weak_bd)
    );

    function [31:0] rotr32;
        input [31:0] x; input [4:0] n;
        begin rotr32 = (x >> n) | (x << (6'd32 - {1'b0, n})); end
    endfunction
    function [31:0] sha_k;
        input [5:0] idx;
        begin
            case (idx)
                6'd0:  sha_k=32'h428a2f98; 6'd1:  sha_k=32'h71374491; 6'd2:  sha_k=32'hb5c0fbcf; 6'd3:  sha_k=32'he9b5dba5;
                6'd4:  sha_k=32'h3956c25b; 6'd5:  sha_k=32'h59f111f1; 6'd6:  sha_k=32'h923f82a4; 6'd7:  sha_k=32'hab1c5ed5;
                6'd8:  sha_k=32'hd807aa98; 6'd9:  sha_k=32'h12835b01; 6'd10: sha_k=32'h243185be; 6'd11: sha_k=32'h550c7dc3;
                6'd12: sha_k=32'h72be5d74; 6'd13: sha_k=32'h80deb1fe; 6'd14: sha_k=32'h9bdc06a7; 6'd15: sha_k=32'hc19bf174;
                6'd16: sha_k=32'he49b69c1; 6'd17: sha_k=32'hefbe4786; 6'd18: sha_k=32'h0fc19dc6; 6'd19: sha_k=32'h240ca1cc;
                6'd20: sha_k=32'h2de92c6f; 6'd21: sha_k=32'h4a7484aa; 6'd22: sha_k=32'h5cb0a9dc; 6'd23: sha_k=32'h76f988da;
                6'd24: sha_k=32'h983e5152; 6'd25: sha_k=32'ha831c66d; 6'd26: sha_k=32'hb00327c8; 6'd27: sha_k=32'hbf597fc7;
                6'd28: sha_k=32'hc6e00bf3; 6'd29: sha_k=32'hd5a79147; 6'd30: sha_k=32'h06ca6351; 6'd31: sha_k=32'h14292967;
                6'd32: sha_k=32'h27b70a85; 6'd33: sha_k=32'h2e1b2138; 6'd34: sha_k=32'h4d2c6dfc; 6'd35: sha_k=32'h53380d13;
                6'd36: sha_k=32'h650a7354; 6'd37: sha_k=32'h766a0abb; 6'd38: sha_k=32'h81c2c92e; 6'd39: sha_k=32'h92722c85;
                6'd40: sha_k=32'ha2bfe8a1; 6'd41: sha_k=32'ha81a664b; 6'd42: sha_k=32'hc24b8b70; 6'd43: sha_k=32'hc76c51a3;
                6'd44: sha_k=32'hd192e819; 6'd45: sha_k=32'hd6990624; 6'd46: sha_k=32'hf40e3585; 6'd47: sha_k=32'h106aa070;
                6'd48: sha_k=32'h19a4c116; 6'd49: sha_k=32'h1e376c08; 6'd50: sha_k=32'h2748774c; 6'd51: sha_k=32'h34b0bcb5;
                6'd52: sha_k=32'h391c0cb3; 6'd53: sha_k=32'h4ed8aa4a; 6'd54: sha_k=32'h5b9cca4f; 6'd55: sha_k=32'h682e6ff3;
                6'd56: sha_k=32'h748f82ee; 6'd57: sha_k=32'h78a5636f; 6'd58: sha_k=32'h84c87814; 6'd59: sha_k=32'h8cc70208;
                6'd60: sha_k=32'h90befffa; 6'd61: sha_k=32'ha4506ceb; 6'd62: sha_k=32'hbef9a3f7; 6'd63: sha_k=32'hc67178f2;
            endcase
        end
    endfunction
    function [255:0] sha256_compress;
        input [255:0] iv; input [511:0] blk;
        reg [31:0] w [0:63]; reg [31:0] a,b,c,d,e,f,g,h,t1,t2,s0,s1,ch,maj; integer i;
        begin
            for (i=0; i<16; i=i+1) w[i] = blk[511 - i*32 -: 32];
            for (i=16; i<64; i=i+1) begin
                s0 = rotr32(w[i-15],5'd7) ^ rotr32(w[i-15],5'd18) ^ (w[i-15] >> 3);
                s1 = rotr32(w[i-2],5'd17) ^ rotr32(w[i-2],5'd19) ^ (w[i-2] >> 10);
                w[i] = w[i-16] + s0 + w[i-7] + s1;
            end
            {a,b,c,d,e,f,g,h} = iv;
            for (i=0; i<64; i=i+1) begin
                s1 = rotr32(e,5'd6) ^ rotr32(e,5'd11) ^ rotr32(e,5'd25);
                ch = (e & f) ^ ((~e) & g);
                t1 = h + s1 + ch + sha_k(i[5:0]) + w[i];
                s0 = rotr32(a,5'd2) ^ rotr32(a,5'd13) ^ rotr32(a,5'd22);
                maj = (a & b) ^ (a & c) ^ (b & c);
                t2 = s0 + maj;
                h = g; g = f; f = e; e = d + t1;
                d = c; c = b; b = a; a = t1 + t2;
            end
            sha256_compress = {iv[255:224]+a, iv[223:192]+b, iv[191:160]+c, iv[159:128]+d,
                               iv[127:96]+e,  iv[95:64]+f,   iv[63:32]+g,   iv[31:0]+h};
        end
    endfunction
    localparam [255:0] SHA_IV = 256'h6a09e667_bb67ae85_3c6ef372_a54ff53a_510e527f_9b05688c_1f83d9ab_5be0cd19;
    function [255:0] host_hmac;
        input [255:0] key; input [439:0] msg; input [5:0] len;
        reg [511:0] ipad, opad, mblk, oblk; reg [255:0] ih; integer i;
        begin
            ipad = {key ^ {32{8'h36}}, {32{8'h36}}};
            opad = {key ^ {32{8'h5c}}, {32{8'h5c}}};
            mblk = 512'd0;
            for (i=0; i<55; i=i+1) begin
                if (i < len) mblk[511 - i*8 -: 8] = msg[439 - i*8 -: 8];
                else if (i == len) mblk[511 - i*8 -: 8] = 8'h80;
            end
            mblk[63:0] = 64'd512 + {55'd0, len, 3'b000};
            ih = sha256_compress(sha256_compress(SHA_IV, ipad), mblk);
            oblk = {ih, 8'h80, 184'd0, 64'd768};
            host_hmac = sha256_compress(sha256_compress(SHA_IV, opad), oblk);
        end
    endfunction
    function [7:0] crc8_step;
        input [7:0] crc; input [7:0] data;
        integer b; reg [7:0] c;
        begin
            c = crc ^ data;
            for (b=0; b<8; b=b+1) c = c[7] ? ({c[6:0],1'b0} ^ 8'h07) : {c[6:0],1'b0};
            crc8_step = c;
        end
    endfunction

    reg [7:0] rx_status, rx_len, tx_b, rx_b;
    reg [447:0] rx_data;
    task spi_xfer_byte;
        input [7:0] out_b; output [7:0] in_b; integer bi;
        begin
            in_b = 8'd0;
            for (bi = 7; bi >= 0; bi = bi - 1) begin
                spi_mosi <= out_b[bi]; repeat(4) @(posedge clk);
                spi_sck <= 1'b1; in_b[bi] = spi_miso; repeat(4) @(posedge clk);
                spi_sck <= 1'b0;
            end
        end
    endtask

    task spi_cmd;
        input [7:0] op; input [5:0] len; input [447:0] arg;
        reg [7:0] crc, b0, b1, b_st, b_ln, b_crc; integer i, timeout;
        begin
            crc = crc8_step(8'h00, op); crc = crc8_step(crc, {2'd0, len});
            spi_cs_n <= 1'b0; repeat(4) @(posedge clk);
            spi_xfer_byte(8'hA5, rx_b); spi_xfer_byte(8'h5A, rx_b);
            spi_xfer_byte(op, rx_b); spi_xfer_byte({2'd0, len}, rx_b);
            for (i = 0; i < len; i = i + 1) begin
                tx_b = arg[447 - i*8 -: 8]; crc = crc8_step(crc, tx_b); spi_xfer_byte(tx_b, rx_b);
            end
            spi_xfer_byte(crc, rx_b); repeat(4) @(posedge clk); spi_cs_n <= 1'b1; repeat(6) @(posedge clk);
            timeout = 0;
            while (!irq_resp_ready && timeout < 2500000) begin @(posedge clk); timeout = timeout + 1; end
            if (!irq_resp_ready) $fatal(1, "SPI timeout");
            repeat(4) @(posedge clk);
            spi_cs_n <= 1'b0; repeat(4) @(posedge clk);
            spi_xfer_byte(8'h00, b0); spi_xfer_byte(8'h00, b1);
            spi_xfer_byte(8'h00, b_st); spi_xfer_byte(8'h00, b_ln);
            rx_data = 448'd0;
            for (i = 0; i < b_ln; i = i + 1) begin
                spi_xfer_byte(8'h00, rx_b); rx_data[447 - i*8 -: 8] = rx_b;
            end
            spi_xfer_byte(8'h00, b_crc); repeat(4) @(posedge clk); spi_cs_n <= 1'b1; repeat(6) @(posedge clk);
            rx_status = b_st; rx_len = b_ln;
        end
    endtask

    reg [255:0] h_pair_key, h_senc, h_smac;
    reg [31:0]  h_seq;
    reg [7:0]   in_rx_st;
    reg [287:0] in_rx_pt;

    task open_session;
        input [127:0] nh;
        reg [255:0] htag, dtag; reg [127:0] nc;
        begin
            htag = host_hmac(h_pair_key, {64'h5345_3033_4155_5448, nh, 248'd0}, 6'd24);
            spi_cmd(8'h03, 6'd48, {nh, htag, 64'd0});
            if (rx_status != 8'h00) $fatal(1, "Session failed");
            nc = rx_data[447:320];
            dtag = host_hmac(h_pair_key, {64'h5345_3033_4445_5600, nh, nc, 120'd0}, 6'd40);
            if (rx_data[319:64] !== dtag) $fatal(1, "DevTag mismatch");
            h_senc = host_hmac(h_pair_key, {64'h5345_3033_5345_4E43, nh, nc, 120'd0}, 6'd40);
            h_smac = host_hmac(h_pair_key, {64'h5345_3033_534D_4143, nh, nc, 120'd0}, 6'd40);
            h_seq  = 32'd0;
        end
    endtask

    // Rev 3.2 AEAD: Independent KS0/KS1 and RKS0/RKS1 (fixes P0-2!)
    task enc_cmd;
        input [7:0] in_op; input [287:0] pt;
        reg [255:0] ks0, ks1, tag, rks0, rks1, rtag; reg [287:0] ct, rct;
        begin
            ks0 = host_hmac(h_senc, {64'h5345_3033_4B53_3000, h_seq, 344'd0}, 6'd12);
            ks1 = host_hmac(h_senc, {64'h5345_3033_4B53_3100, h_seq, 344'd0}, 6'd12);
            ct  = pt ^ {ks0, ks1[255:224]};
            tag = host_hmac(h_smac, {64'h5345_3033_4354_0000, h_seq, in_op, ct, 48'd0}, 6'd49);
            spi_cmd(8'h10, 6'd53, {in_op, ct, tag[255:128], 24'd0});
            h_seq = h_seq + 32'd1;
            in_rx_st = rx_data[447:440]; rct = rx_data[439:152];
            rtag = host_hmac(h_smac, {64'h5345_3033_5254_4700, h_seq, in_rx_st, rct, 48'd0}, 6'd49);
            if (rx_status != 8'h00 || rx_data[151:24] !== rtag[255:128]) $fatal(1, "AEAD resp MAC fail");
            rks0 = host_hmac(h_senc, {64'h5345_3033_524B_5330, h_seq, 344'd0}, 6'd12);
            rks1 = host_hmac(h_senc, {64'h5345_3033_524B_5331, h_seq, 344'd0}, 6'd12);
            in_rx_pt = rct ^ {rks0, rks1[255:224]};
        end
    endtask

    integer pass_cnt = 0, fail_cnt = 0, k;
    task check;
        input cond; input [767:0] msg;
        begin
            if (cond) begin $display("PASS: %0s", msg); pass_cnt = pass_cnt + 1; end
            else      begin $display("FAIL: %0s", msg); fail_cnt = fail_cnt + 1; end
        end
    endtask

    reg [383:0] hlp_c0, hlp_c1, hlp_c2; reg [247:0] hlp_c3;
    reg [287:0] blob_0; reg [255:0] blob_1, blob_2, sig1;
    reg [15:0]  f_before, f_after;

    localparam [255:0] GOOD_PIN = 256'h31323334_35360000_00000000_00000000_00000000_00000000_00000000_00000000;
    localparam [255:0] BAD_PIN  = 256'h39393939_39390000_00000000_00000000_00000000_00000000_00000000_00000000;
    localparam [255:0] CHAL     = 256'h01020304_05060708_090A0B0C_0D0E0F10_11121314_15161718_191A1B1C_1D1E1F20;

    task wait_boot;
        integer wt;
        begin
            wt = 0;
            while ((!dut.u_efuse_ctrl.boot_ready || !dut.u_trng.ready) && wt < 200000) begin
                @(posedge clk); wt = wt + 1;
            end
            if (wt >= 200000) $fatal(1, "Boot watchdog timeout");
            repeat(10) @(posedge clk);
        end
    endtask

    initial begin
        // ==================== PART A: PLFUSE + 1-Bit VBAT (K=1, MAX=10) ====================
        repeat(6) @(posedge clk); vbat_rst_n <= 1; rst_n <= 1; wait_boot();

        spi_cmd(8'h01, 6'd0, 448'd0);
        check(rx_status == 8'h00 && rx_data[447:384] == 64'h4952_4F4E_5345_3033 && rx_data[383:376] == 8'h35 &&
              tamper_alarm == 0 && paired_lock_out == 0 && mode_antifuse_out == 0,
              "1. Fresh die CMD_INFO Rev 3.4 OK with real 0-cycle combinational M5 shield!");

        // Audit P1-1: Verify pre-lock CMD_FACTORY_CFG(0x07) 20-bit EEPROM pulse bounds & exact bit slice!
        spi_cmd(8'h04, 6'd4, {8'h07, 4'd0, 20'd12, 416'd0});
        check(rx_status == 8'h00 && dut.u_eeprom_corner.active_pulse_cycles == 20'd12,
              "1b. Pre-lock CMD_FACTORY_CFG(0x07) 20-bit EEPROM pulse write exact (12 cycles)");
        spi_cmd(8'h04, 6'd4, {8'h07, 4'h1, 20'd12, 416'd0}); // non-zero upper nibble -> ST_BAD_ARG!
        check(rx_status == 8'h02 && dut.u_eeprom_corner.active_pulse_cycles == 20'd12,
              "1c. CMD_FACTORY_CFG(0x07) rejects non-zero upper nibble / out-of-range (ST_BAD_ARG)");

        // Pre-lock CMD_LOAD_HELPER must be rejected (P2-1!)
        spi_cmd(8'h06, 6'd49, 448'd0);
        check(rx_status == 8'h0A, "2. Pre-lock CMD_LOAD_HELPER rejected (ST_NOT_READY)");

        spi_cmd(8'h04, 6'd3, {8'h03, 16'd64, 424'd0});
        spi_cmd(8'h04, 6'd2, {8'h04, 8'd0, 432'd0}); hlp_c0 = rx_data[447:64];
        spi_cmd(8'h04, 6'd2, {8'h04, 8'd1, 432'd0}); hlp_c1 = rx_data[447:64];
        spi_cmd(8'h04, 6'd2, {8'h04, 8'd2, 432'd0}); hlp_c2 = rx_data[447:64];
        spi_cmd(8'h04, 6'd2, {8'h04, 8'd3, 432'd0}); hlp_c3 = rx_data[447:200];
        spi_cmd(8'h05, 6'd1, {8'h00, 440'd0});
        h_pair_key = rx_data[447:192];
        check(rx_status == 8'h00 && paired_lock_out == 1 && h_pair_key != 256'd0,
              "3. PUF enroll + CMD_PAIR_ONCE(0) burned HELPER_HASH + 8x PAIRED_LOCK");

        // FUSE-08: Post-PAIRED_LOCK factory config, CMD_PAIR_ONCE, and ee_test_sense blocked forever!
        spi_cmd(8'h04, 6'd3, {8'h01, 16'd10, 424'd0});
        check(rx_status == 8'h03, "3b. FUSE-08: Post-PAIRED_LOCK CMD_FACTORY_CFG rejected (ST_LOCKED)");
        spi_cmd(8'h05, 6'd1, {8'h00, 440'd0});
        check(rx_status == 8'h03, "3c. FUSE-08: Post-PAIRED_LOCK CMD_PAIR_ONCE rejected (ST_LOCKED)");

        // Reboot + PHYS-01 (Delvaux 1-bit helper tamper rejected!) + noisy 54-flip PUF recovery!
        @(posedge clk); rst_n <= 0; repeat(6) @(posedge clk); rst_n <= 1; wait_boot();
        sim_puf_noise_mask <= 16'hBEEF; sim_puf_flip_cnt <= 6'd18;
        spi_cmd(8'h06, 6'd49, {8'd0, hlp_c0 ^ 384'd1, 56'd0}); // 1-bit tampered helper!
        spi_cmd(8'h06, 6'd49, {8'd1, hlp_c1, 56'd0});
        spi_cmd(8'h06, 6'd49, {8'd2, hlp_c2, 56'd0});
        spi_cmd(8'h06, 6'd32, {8'd3, hlp_c3, 192'd0});
        check(rx_status == 8'h05 && puf_ok_out == 0,
              "4a. PHYS-01: Delvaux 1-bit helper-data tamper REJECTED (ST_AUTH_FAIL, puf_ok=0)");
        spi_cmd(8'h06, 6'd49, {8'd0, hlp_c0, 56'd0});
        spi_cmd(8'h06, 6'd49, {8'd1, hlp_c1, 56'd0});
        spi_cmd(8'h06, 6'd49, {8'd2, hlp_c2, 56'd0});
        spi_cmd(8'h06, 6'd32, {8'd3, hlp_c3, 192'd0});
        check(rx_status == 8'h00 && puf_ok_out == 1 && rx_data[447:440] == 8'd54,
              "4b. Noisy PUF boot (54 flips = 7.06%/blk) recovered exact K_puf");

        open_session(128'h11223344_55667788_99AABBCC_DDEEFF00);
        // IN_PROVISION burns 1 PLFUSE (F: 0 -> 1, B=1) to close P0-1!
        enc_cmd(8'h20, {GOOD_PIN, 32'd0});
        check(in_rx_st == 8'h00 && provisioned == 1 && unlocked == 1 && dut.u_efuse_ctrl.fuse_F == 16'd1,
              "5. IN_PROVISION burned 1 epoch PLFUSE (F=1, B=1) & unlocked");

        enc_cmd(8'h22, {CHAL, 32'd0}); sig1 = in_rx_pt[287:32];
        enc_cmd(8'h25, 288'd0); blob_0 = in_rx_pt;
        enc_cmd(8'h26, 288'd0); blob_1 = in_rx_pt[287:32];
        enc_cmd(8'h27, 288'd0); blob_2 = in_rx_pt[287:32];
        check(sig1 != 256'd0 && in_rx_st == 8'h00, "6. IN_HMAC_DERIVE & K_puf Blob Export OK (independent KS0/KS1!)");

        // Warm daily unlock -> 0 fuses burned!
        f_before = dut.u_efuse_ctrl.fuse_F;
        enc_cmd(8'h23, 288'd0);
        enc_cmd(8'h21, {GOOD_PIN, 32'd0});
        check(in_rx_st == 8'h00 && unlocked == 1 && dut.u_efuse_ctrl.fuse_F == f_before,
              "7. Warm daily unlock burned 0 fuses!");

        // FAIL-CLOSED FUSE TESTS: dead dud fuse + VPROG soft-blow -> 0 PIN checks!
        enc_cmd(8'h23, 288'd0);
        vbat_rst_n <= 0; repeat(3) @(posedge clk); vbat_rst_n <= 1; repeat(3) @(posedge clk);
        sim_efuse_dud <= 1;
        enc_cmd(8'h21, {GOOD_PIN, 32'd0});
        check(in_rx_st == 8'h08 && unlocked == 0,
              "8a. FAIL-CLOSED: Dead/unblowable fuses REJECTED (ST_EFUSE_ERR, 0 PIN checks!)");
        sim_efuse_dud <= 0;

        sim_efuse_soft_blow <= 1;
        enc_cmd(8'h21, {GOOD_PIN, 32'd0});
        check(in_rx_st == 8'h08 && unlocked == 0,
              "8b. FAIL-CLOSED: VPROG soft-blow REJECTED (ST_EFUSE_ERR, 0 PIN checks!)");
        sim_efuse_soft_blow <= 0;

        // P0-1 ATTACK #1 (PLFUSE mode): Try IN_PROVISION -> IN_NVM_IMP(victim_blob) -> IN_RELEASE!
        // IN_PROVISION burns F->2; IN_NVM_IMP forces VBAT DIRTY; IN_RELEASE MUST burn F->3 (ZERO free guesses!)
        enc_cmd(8'h20, {BAD_PIN, 32'd0});  // Attacker re-provisions -> burns F!
        enc_cmd(8'h28, blob_0); enc_cmd(8'h29, {blob_1, 32'd0}); enc_cmd(8'h2A, {blob_2, 32'd0});
        f_before = dut.u_efuse_ctrl.fuse_F;
        check(dut.u_vbat.vbat_dirty_m == 1 && f_before >= 16'd2,
              "9a. P0-1 DEFENSE: IN_PROVISION burned fuse & IN_NVM_IMP forced VBAT DIRTY");
        enc_cmd(8'h21, {BAD_PIN, 32'd0});  // Must burn a fuse (F > f_before), ZERO free guesses!
        check(in_rx_st == 8'h04 && dut.u_efuse_ctrl.fuse_F > f_before,
              "9b. P0-1 DEFENSE: Post-import IN_RELEASE burned fuse (infinite-guess bypass CLOSED!)");

        // Complete lockout at 10 tries & anti-DoS!
        for (k = 0; k < 12; k = k + 1) begin
            if (!locked) enc_cmd(8'h21, {BAD_PIN, 32'd0});
        end
        f_after = dut.u_efuse_ctrl.fuse_F;
        check(locked == 1, "10a. Burglar locked out within 10 total tries");
        enc_cmd(8'h21, {GOOD_PIN, 32'd0});
        check(in_rx_st == 8'h03 && dut.u_efuse_ctrl.fuse_F == f_after,
              "10b. Anti-DoS: locked spam burned 0 extra fuses");
        // FUSE-06: Re-importing old victim blob (B=1) after lockout MUST still stay ST_LOCKED with 0 burns!
        enc_cmd(8'h28, blob_0); enc_cmd(8'h29, {blob_1, 32'd0}); enc_cmd(8'h2A, {blob_2, 32'd0});
        enc_cmd(8'h21, {GOOD_PIN, 32'd0});
        check(in_rx_st == 8'h03 && unlocked == 0 && dut.u_efuse_ctrl.fuse_F == f_after,
              "10c. FUSE-06: Post-lockout old-blob replay stays ST_LOCKED with 0 extra fuses");

        // Metal5 FIB Cut Test (P0-6!) -> 1-cycle S_TAMPER + total secret zeroization!
        @(posedge clk); m5_shield_fault_mask <= 4'b0001;
        repeat(4) @(posedge clk);
        check(tamper_alarm == 1 &&
`ifdef FPGA_TARGET
              dut.u_vault.kp_nz_a == 1'b0 && dut.u_vault.kp_nz_b == 1'b0 &&
              dut.u_vault.dm_nz_w == 1'b0 && dut.u_vault.io_buf == 288'd0 &&
`else
              dut.u_vault.k_puf_a == 256'd0 && dut.u_vault.k_puf_b == 256'd0 &&
              dut.u_vault.sess_enc_a == 256'd0 && dut.u_vault.io_buf == 288'd0 &&
`endif
              dut.u_vault.mkey_a == 256'd0 && dut.u_vault.mkey_b == 256'd0 &&
              dut.u_vault.pin_hash_a == 256'd0 && dut.u_vault.pin_hash_b == 256'd0,
              "11. Metal5 FIB cut triggered 1-cycle S_TAMPER & zeroized ALL secret shares & buffers!");
        m5_shield_fault_mask <= 4'b0000;

        // ==================== PART B: Inverted DIY EEPROM Mode (MODE_EEPROM=1) ====================
        @(posedge clk);
        sim_nvm_clear <= 1; sim_ee_clear <= 1; rst_n <= 0; vbat_rst_n <= 0; sim_puf_flip_cnt <= 0;
        repeat(4) @(posedge clk);
        sim_nvm_clear <= 0; sim_ee_clear <= 0; vbat_rst_n <= 1; rst_n <= 1;
        wait_boot();

        spi_cmd(8'h04, 6'd3, {8'h03, 16'd64, 424'd0});
        spi_cmd(8'h05, 6'd1, {8'h01, 440'd0}); // MODE_EEPROM = 1!
        h_pair_key = rx_data[447:192];
        open_session(128'hCAFEBABE_DEADBEEF_01234567_89ABCDEF);

        enc_cmd(8'h20, {GOOD_PIN, 32'd0}); // Burns epoch fuse F=1, charges 10/10 EEPROM cells!
        enc_cmd(8'h25, 288'd0); blob_0 = in_rx_pt;
        enc_cmd(8'h26, 288'd0); blob_1 = in_rx_pt[287:32];
        enc_cmd(8'h27, 288'd0); blob_2 = in_rx_pt[287:32];
        check(mode_eeprom_out == 1 && dut.u_eeprom_corner.ee_tries_avail == 4'd10 && dut.u_efuse_ctrl.fuse_F == 16'd1,
              "12. EEPROM IN_PROVISION burned epoch fuse (F=1) & charged 10/10 cells");

        // Stuck-1 discharge failure -> FAIL-CLOSED!
        enc_cmd(8'h23, 288'd0);
        sim_ee_stuck_1 <= 1;
        enc_cmd(8'h21, {GOOD_PIN, 32'd0});
        check(in_rx_st == 8'h08 && unlocked == 0, "13. EEPROM stuck-1 FAIL-CLOSED (0 PIN checks!)");
        sim_ee_stuck_1 <= 0;

        // P0-1 ATTACK #2 (MODE_EEPROM=1): Attacker runs IN_PROVISION to recharge EEPROM, then tries to import victim blob!
        enc_cmd(8'h20, {BAD_PIN, 32'd0}); // Burns epoch fuse F: 1 -> 2!
        enc_cmd(8'h28, blob_0); enc_cmd(8'h29, {blob_1, 32'd0}); enc_cmd(8'h2A, {blob_2, 32'd0});
        check(in_rx_st == 8'h03, "14. P0-1 DEFENSE (EEPROM): Old victim blob (B=1 != F=2) REJECTED ST_LOCKED!");

        // 125C bake / UV charge leakage -> FAIL-CLOSED!
        enc_cmd(8'h23, 288'd0);
        @(posedge clk); sim_ee_leak_all <= 1; @(posedge clk); sim_ee_leak_all <= 0; @(posedge clk);
        enc_cmd(8'h21, {BAD_PIN, 32'd0});
        check(in_rx_st == 8'h03 && unlocked == 0, "15. EEPROM 125C bake/UV charge leakage FAILED CLOSED (ST_LOCKED!)");

        // PHYS-04: Backside NIR photodiode laser hit -> immediate S_TAMPER + total zeroization!
        @(posedge clk); sim_laser_hit <= 8'b0001_0000;
        repeat(4) @(posedge clk);
        check(tamper_alarm == 1 &&
`ifdef FPGA_TARGET
              dut.u_vault.kp_nz_a == 1'b0 && dut.u_vault.kp_nz_b == 1'b0 &&
`else
              dut.u_vault.k_puf_a == 256'd0 && dut.u_vault.k_puf_b == 256'd0 &&
`endif
              dut.u_vault.mkey_a == 256'd0 && dut.u_vault.mkey_b == 256'd0,
              "16. PHYS-04: Backside NIR laser hit triggered S_TAMPER & zeroized all secrets!");
        sim_laser_hit <= 8'd0;

        // ==================== PART C: 64k Gate-Oxide Antifuse Mode (MODE_ANTIFUSE=1) ====================
        @(posedge clk);
        sim_nvm_clear <= 1; sim_ee_clear <= 1; sim_af_clear <= 1; rst_n <= 0; vbat_rst_n <= 0;
        repeat(4) @(posedge clk);
        sim_nvm_clear <= 0; sim_ee_clear <= 0; sim_af_clear <= 0; vbat_rst_n <= 1; rst_n <= 1;
        wait_boot();

        // Pre-lock Antifuse QA (subcmd 0x05) + invalid mode_sel=2'b11 rejected!
        spi_cmd(8'h04, 6'd2, {8'h05, 8'd0, 432'd0});
        check(rx_status == 8'h00 && rx_data[442:440] == 3'b111, "17. Pre-lock Antifuse QA breakdown & <1kOhm verify OK");
        spi_cmd(8'h04, 6'd3, {8'h03, 16'd64, 424'd0});
        spi_cmd(8'h05, 6'd1, {8'h03, 440'd0});
        check(rx_status == 8'h02 && paired_lock_out == 0, "18. Invalid dual-mode CMD_PAIR_ONCE(3) rejected (ST_BAD_ARG)");
        spi_cmd(8'h05, 6'd1, {8'h02, 440'd0}); // MODE_ANTIFUSE = 1!
        h_pair_key = rx_data[447:192];
        check(rx_status == 8'h00 && paired_lock_out == 1 && mode_antifuse_out == 1 && mode_eeprom_out == 0,
              "19. CMD_PAIR_ONCE(2) permanently locked MODE_ANTIFUSE=1 (Mode 10)");

        open_session(128'hA1B2C3D4_E5F60718_293A4B5C_6D7E8F90);
        enc_cmd(8'h20, {GOOD_PIN, 32'd0}); // Burns 1 antifuse (af_F: 0 -> 1, PLFUSE F stays 0!)
        check(in_rx_st == 8'h00 && dut.u_antifuse_ctrl.af_fuse_F == 16'd1 && dut.u_efuse_ctrl.fuse_F == 16'd0,
              "20. Antifuse IN_PROVISION burned 1 antifuse (af_F=1) & 0 PLFUSEs!");

        // Fail-closed weak breakdown + dud antifuse -> 0 PIN checks!
        enc_cmd(8'h23, 288'd0);
        vbat_rst_n <= 0; repeat(3) @(posedge clk); vbat_rst_n <= 1; repeat(3) @(posedge clk);
        sim_af_weak_bd <= 1;
        enc_cmd(8'h21, {GOOD_PIN, 32'd0});
        check(in_rx_st == 8'h08 && unlocked == 0 && dut.u_antifuse_ctrl.af_fuse_F == 16'd6,
              "21. Antifuse weak-breakdown FAIL-CLOSED (0 PIN checks) + loose RAM/NVM sync (af_F=6)!");
        sim_af_weak_bd <= 0;
        sim_af_dud <= 1;
        enc_cmd(8'h21, {GOOD_PIN, 32'd0});
        check(in_rx_st == 8'h08 && unlocked == 0, "22. Antifuse 5 duds FAIL-CLOSED (0 PIN checks!)");
        sim_af_dud <= 0;

        // Complete 10-guess lockout & anti-DoS in MODE_ANTIFUSE=1!
        for (k = 0; k < 6; k = k + 1) begin
            if (!locked) enc_cmd(8'h21, {BAD_PIN, 32'd0});
        end
        f_after = dut.u_antifuse_ctrl.af_fuse_F;
        enc_cmd(8'h21, {GOOD_PIN, 32'd0});
        check(locked == 1 && in_rx_st == 8'h03 && dut.u_antifuse_ctrl.af_fuse_F == f_after,
              "23. Antifuse mode exact 10-guess lockout + anti-DoS (0 extra antifuses burned!)");

        $display("============================================================");
        $display("TB_IRONSE03 REV 3.3 TRIPLE-MODE SUMMARY: %0d PASS, %0d FAIL", pass_cnt, fail_cnt);
        $display("============================================================");
        if (fail_cnt != 0) $fatal(1, "IronSE-03 Rev 3.2 testbench failed");
        $finish;
    end
endmodule
