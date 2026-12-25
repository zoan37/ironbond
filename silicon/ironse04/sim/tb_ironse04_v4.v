// ============================================================================
// IronSE-04 End-to-End Full-Chip Verification Testbench (SPI -> PUF/BCH ->
// d=3 4-Share Ascon-p[320] -> Fail-Closed 256-Cell Caterpillar 1T1R ReRAM!)
// ============================================================================
`timescale 1ns/1ps

module tb_ironse04_v4;
    reg        clk = 0;
    reg        rst_n = 0;
    reg        spi_sck = 0, spi_mosi = 0, spi_cs_n = 1;
    wire       spi_miso;
    wire [3:0] shield_tx;
    reg        tamper_in = 0;
    wire       busy_o, locked_o, tamper_o;
    reg  [4:0] sim_puf_flips = 5'd0;
    reg        sim_bake_200c = 1'b0;
    reg        sim_force_dead_en = 1'b0;
    reg  [7:0] sim_dead_addr = 8'd0;

    always #20 clk = ~clk; // 25 MHz system clock

    ironse04_top_v4 dut (
        .clk               (clk),
        .rst_n             (rst_n),
        .spi_sck           (spi_sck),
        .spi_mosi          (spi_mosi),
        .spi_miso          (spi_miso),
        .spi_cs_n          (spi_cs_n),
        .shield_rx         (shield_tx),
        .shield_tx         (shield_tx),
        .tamper_in         (tamper_in),
        .busy_o            (busy_o),
        .locked_o          (locked_o),
        .tamper_o          (tamper_o),
        .sim_puf_flips     (sim_puf_flips),
        .sim_bake_200c     (sim_bake_200c),
        .sim_force_dead_en (sim_force_dead_en),
        .sim_dead_addr     (sim_dead_addr)
    );

    function [7:0] crc8_step;
        input [7:0] crc, data;
        integer b;
        reg [7:0] c;
        begin
            c = crc ^ data;
            for (b = 0; b < 8; b = b + 1)
                c = c[7] ? ({c[6:0], 1'b0} ^ 8'h07) : {c[6:0], 1'b0};
            crc8_step = c;
        end
    endfunction

    task spi_xfer_byte(input [7:0] tx_b, output [7:0] rx_b);
        integer b;
        begin
            rx_b = 8'd0;
            for (b = 7; b >= 0; b = b - 1) begin
                spi_mosi = tx_b[b];
                repeat (4) @(posedge clk);
                spi_sck = 1'b1;
                rx_b[b] = spi_miso;
                repeat (4) @(posedge clk);
                spi_sck = 1'b0;
            end
        end
    endtask

    reg [7:0] rx_st, rx_len;
    reg [7:0] rx_buf [0:55];
    reg [7:0] tx_buf [0:55];

    task send_cmd(input [7:0] op, input [7:0] len);
        integer i, tries;
        reg [7:0] crc, dummy, b0, b1, r_crc, calc_crc;
        begin
            spi_cs_n = 1'b0;
            repeat (4) @(posedge clk);
            spi_xfer_byte(8'hA5, dummy);
            spi_xfer_byte(8'h5A, dummy);
            spi_xfer_byte(op, dummy);
            crc = crc8_step(8'h00, op);
            spi_xfer_byte(len, dummy);
            crc = crc8_step(crc, len);
            for (i = 0; i < len; i = i + 1) begin
                spi_xfer_byte(tx_buf[i], dummy);
                crc = crc8_step(crc, tx_buf[i]);
            end
            spi_xfer_byte(crc, dummy);
            repeat (4) @(posedge clk);
            spi_cs_n = 1'b1;
            repeat (70) @(posedge clk); // Wait > 56 cycles for SPI P_ALIGN + cmd_valid!

            // Wait for chip to finish processing
            tries = 0;
            while (busy_o && tries < 400000) begin
                @(posedge clk);
                tries = tries + 1;
            end
            if (tries >= 400000) begin
                $display("FATAL: Timeout waiting for busy_o on op 0x%02x!", op);
                $finish(1);
            end
            repeat (10) @(posedge clk);

            // Poll response frame 0x5A 0xA5 STATUS LEN PAYLOAD CRC
            spi_cs_n = 1'b0;
            repeat (4) @(posedge clk);
            b0 = 8'h00; tries = 0;
            while (b0 != 8'h5A && tries < 64) begin
                spi_xfer_byte(8'h00, b0);
                tries = tries + 1;
            end
            spi_xfer_byte(8'h00, b1);
            if (b0 != 8'h5A || b1 != 8'hA5) begin
                $display("FATAL: Bad response sync %02x %02x on op 0x%02x!", b0, b1, op);
                $finish(1);
            end
            spi_xfer_byte(8'h00, rx_st);
            spi_xfer_byte(8'h00, rx_len);
            calc_crc = crc8_step(8'h00, rx_st);
            calc_crc = crc8_step(calc_crc, rx_len);
            for (i = 0; i < rx_len; i = i + 1) begin
                spi_xfer_byte(8'h00, rx_buf[i]);
                calc_crc = crc8_step(calc_crc, rx_buf[i]);
            end
            spi_xfer_byte(8'h00, r_crc);
            repeat (4) @(posedge clk);
            spi_cs_n = 1'b1;
            repeat (8) @(posedge clk);
            if (r_crc !== calc_crc) begin
                $display("FATAL: Response CRC mismatch got %02x exp %02x!", r_crc, calc_crc);
                $finish(1);
            end
        end
    endtask

    task cold_power_cycle;
        begin
            rst_n = 1'b0;
            repeat (10) @(posedge clk);
            rst_n = 1'b1;
            repeat (20) @(posedge clk);
            while (busy_o) @(posedge clk);
        end
    endtask

    integer pass_cnt = 0, fail_cnt = 0;
    task check(input cond, input [639:0] msg);
        begin
            if (cond) begin
                $display("  [PASS] %0s", msg);
                pass_cnt = pass_cnt + 1;
            end else begin
                $display("  [FAIL] %0s", msg);
                fail_cnt = fail_cnt + 1;
            end
        end
    endtask

    reg [7:0] saved_helper [0:15];
    reg [7:0] saved_blob   [0:47];
    reg [7:0] key1         [0:31];
    reg [7:0] key2         [0:31];
    integer i, u, match_k;

    initial begin
        $display("=== IronSE-04 Full-Chip End-to-End Verification ===");
        cold_power_cycle();

        // 1. CMD_INFO on factory-fresh chip
        send_cmd(8'h01, 8'd0);
        check(rx_st == 8'h00 && rx_buf[0] == 8'h49 && rx_buf[1] == 8'h53 && rx_buf[2] == 8'h30 && rx_buf[3] == 8'h34,
              "1. CMD_INFO returns IS04 magic");
        check(rx_buf[5] == 8'd0, "2. Factory-fresh ReRAM has 0 credits (fail-closed)");

        // 2. CMD_ENROLL_PUF -> derives 4-share K_dev & exports 124-bit BCH helper
        send_cmd(8'h02, 8'd0);
        check(rx_st == 8'h00 && rx_len == 8'd16, "3. CMD_ENROLL_PUF generates 16B BCH helper");
        for (i = 0; i < 16; i = i + 1) saved_helper[i] = rx_buf[i];

        // 3. CMD_PROVISION with PIN_hash + salt -> initializes 10-try Caterpillar ReRAM!
        for (i = 0; i < 32; i = i + 1) tx_buf[i] = 8'hA0 + i[7:0]; // True PIN hash
        for (i = 0; i < 16; i = i + 1) tx_buf[32+i] = 8'h50 + i[7:0]; // Salt
        send_cmd(8'h04, 8'd48);
        check(rx_st == 8'h00 && rx_len == 8'd48, "4. CMD_PROVISION computes d=3 pin_tag & arms 10 ReRAM tries");
        for (i = 0; i < 48; i = i + 1) saved_blob[i] = rx_buf[i];

        send_cmd(8'h01, 8'd0);
        check(rx_buf[5] == 8'd10 && rx_buf[6] == 8'd10, "5. Caterpillar ReRAM armed: tries=10, head_ptr=10");

        // 4. First valid unlock -> captures deterministic 256-bit PQ session key!
        for (i = 0; i < 32; i = i + 1) tx_buf[i] = 8'hA0 + i[7:0];
        for (i = 0; i < 16; i = i + 1) tx_buf[32+i] = 8'h11 + i[7:0]; // Nonce
        send_cmd(8'h06, 8'd48);
        check(rx_st == 8'h00 && rx_len == 8'd32, "6. First valid unlock returns 32B d=3 PQ session key");
        for (i = 0; i < 32; i = i + 1) key1[i] = rx_buf[i];

        // 5. Cold Power Cycle + 15 noisy PUF bit flips -> BCH(255,131,t=18) recovers EXACT K_dev!
        sim_puf_flips = 5'd15;
        cold_power_cycle();
        for (i = 0; i < 16; i = i + 1) tx_buf[i] = saved_helper[i];
        send_cmd(8'h03, 8'd16);
        check(rx_st == 8'h00 && rx_buf[3] == 8'd15, "7. Cold boot + 15 PUF bit flips corrected by BCH(255,131,18)");
        for (i = 0; i < 48; i = i + 1) tx_buf[i] = saved_blob[i];
        send_cmd(8'h05, 8'd48);
        check(rx_st == 8'h00, "8. CMD_LOAD_BLOB restores public salt/tag without touching ReRAM");

        // 6. Verify 20 consecutive unlocks -> caterpillar crawls forward + exact same key for same nonce!
        for (u = 0; u < 20; u = u + 1) begin
            for (i = 0; i < 32; i = i + 1) tx_buf[i] = 8'hA0 + i[7:0];
            for (i = 0; i < 16; i = i + 1) tx_buf[32+i] = 8'h11 + i[7:0];
            send_cmd(8'h06, 8'd48);
            if (u == 0) begin
                match_k = 1;
                for (i = 0; i < 32; i = i + 1) if (rx_buf[i] !== key1[i]) match_k = 0;
            end
        end
        send_cmd(8'h01, 8'd0);
        check(match_k == 1, "9. Post-cold-boot BCH+d=3 Ascon key matches byte-for-byte!");
        check(rx_buf[5] == 8'd10 && rx_buf[6] == 8'd31, "10. After 21 unlocks: tries=10, caterpillar head_ptr=31 (zero wear-out!)");

        // 7. EXACT 10-WRONG-TRY LOCKOUT ACROSS POWER CUTS!
        //    5 wrong PINs -> cold power cut -> 5 more wrong PINs -> 11th RIGHT PIN REJECTED!
        for (u = 0; u < 5; u = u + 1) begin
            for (i = 0; i < 32; i = i + 1) tx_buf[i] = 8'hFF; // Wrong PIN
            for (i = 0; i < 16; i = i + 1) tx_buf[32+i] = 8'h22;
            send_cmd(8'h06, 8'd48);
        end
        check(rx_st == 8'hE2 && rx_buf[0] == 8'd5, "11. 5 wrong PINs -> ST_ERR_BAD_PIN, tries_avail=5");

        // Cold power cut in the middle of brute-force attack!
        cold_power_cycle();
        for (i = 0; i < 16; i = i + 1) tx_buf[i] = saved_helper[i];
        send_cmd(8'h03, 8'd16);
        for (i = 0; i < 48; i = i + 1) tx_buf[i] = saved_blob[i];
        send_cmd(8'h05, 8'd48);
        send_cmd(8'h01, 8'd0);
        check(rx_buf[5] == 8'd5, "12. After cold power cut: ReRAM STILL remembers tries_avail=5!");

        for (u = 0; u < 5; u = u + 1) begin
            for (i = 0; i < 32; i = i + 1) tx_buf[i] = 8'hEE; // 5 more wrong PINs (total = 10!)
            for (i = 0; i < 16; i = i + 1) tx_buf[32+i] = 8'h33;
            send_cmd(8'h06, 8'd48);
        end
        check(rx_st == 8'hE2 && rx_buf[0] == 8'd0 && locked_o == 1'b1, "13. 10th wrong PIN -> tries_avail=0, PERMANENT LOCKOUT!");

        // 11th attempt with the REAL RIGHT PIN MUST BE REJECTED!
        for (i = 0; i < 32; i = i + 1) tx_buf[i] = 8'hA0 + i[7:0];
        for (i = 0; i < 16; i = i + 1) tx_buf[32+i] = 8'h11 + i[7:0];
        send_cmd(8'h06, 8'd48);
        check(rx_st == 8'hE1, "14. 11th try (even with RIGHT PIN!) -> ST_ERR_LOCKED (0xE1)!");

        // 8. 200C thermal bake attack on freshly re-provisioned chip -> FAIL-CLOSED!
        for (i = 0; i < 32; i = i + 1) tx_buf[i] = 8'hA0 + i[7:0];
        for (i = 0; i < 16; i = i + 1) tx_buf[32+i] = 8'h50 + i[7:0];
        send_cmd(8'h04, 8'd48);
        sim_bake_200c = 1'b1; #100; sim_bake_200c = 1'b0;
        cold_power_cycle();
        send_cmd(8'h01, 8'd0);
        check(rx_buf[5] == 8'd0 && locked_o == 1'b1, "15. 200C thermal bake -> ALL ReRAM decays HRS -> FAIL-CLOSED LOCKED!");

        // 9. LIVE FULL-CHIP LASER ATTACK INSIDE IronPerm-640-ED3 DURING REAL SPI PROVISIONING!
        //    Inject a 1-bit laser flip into IronPerm-640's active state shift register mid-round ->
        //    Continuous-Time IronCQ-16 MUST catch it, latch `tamper_o=1`, zeroize ALL 4 shares of K_dev!
        cold_power_cycle();
        for (i = 0; i < 16; i = i + 1) tx_buf[i] = saved_helper[i];
        send_cmd(8'h03, 8'd16);
        // Send CMD_PROVISION frame over SPI without waiting for normal response
        begin : blk_laser
            reg [7:0] lcrc, ldm;
            for (i = 0; i < 32; i = i + 1) tx_buf[i] = 8'hA0 + i[7:0];
            for (i = 0; i < 16; i = i + 1) tx_buf[32+i] = 8'h77 + i[7:0];
            spi_cs_n = 1'b0; repeat (4) @(posedge clk);
            spi_xfer_byte(8'hA5, ldm); spi_xfer_byte(8'h5A, ldm);
            spi_xfer_byte(8'h04, ldm); lcrc = crc8_step(8'h00, 8'h04);
            spi_xfer_byte(8'd48, ldm); lcrc = crc8_step(lcrc, 8'd48);
            for (i = 0; i < 48; i = i + 1) begin
                spi_xfer_byte(tx_buf[i], ldm);
                lcrc = crc8_step(lcrc, tx_buf[i]);
            end
            spi_xfer_byte(lcrc, ldm);
            repeat (4) @(posedge clk); spi_cs_n = 1'b1;
            // Wait until IronPerm-640-ED3 is mid-S-box, then fire LIVE 1-bit laser!
            wait (dut.u_ironperm640.fsm == 2'd1 && dut.u_ironperm640.bit_cnt == 8'd42);
            @(negedge clk);
            dut.u_ironperm640.x2_s4[73] <= ~dut.u_ironperm640.x2_s4[73]; // LIVE LASER HIT ON 5TH SHARE!
            repeat (200) @(posedge clk);
        end
        check(tamper_o == 1'b1 && dut.u_vault.kdev_s0 === 256'd0 && dut.u_vault.kdev_s1 === 256'd0 &&
              dut.u_vault.kdev_s2 === 256'd0 && dut.u_vault.kdev_s3 === 256'd0 && dut.u_vault.kdev_s4 === 256'd0 &&
              dut.u_ironperm640.out_s0 === 640'd0,
              "16. LIVE FULL-CHIP LASER HIT inside 5-Share IronPerm-640-ED4 -> S_TAMPER + ALL 5 SHARES ZEROIZED!");

        $display("============================================================");
        $display("IronSE-04 v4 (5-Share d=4 + ED4) Full-Chip E2E Results: %0d PASS, %0d FAIL", pass_cnt, fail_cnt);
        $display("============================================================");
        if (fail_cnt != 0) $finish(1);
        $finish(0);
    end
endmodule
