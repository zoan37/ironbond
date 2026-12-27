// ============================================================================
// IronSE-05 Production Full-Chip Adversarial End-to-End Testbench
// (`ironse05_top`: SPI -> RO-PUF/BCH -> 16R IronCA-640 v3 + IronDOM-CycleNull
//  -> 240-Cell Caterpillar ReRAM + 16-Cell Monotonic Wipe-Epoch -> HD>=3 Vault!)
// ============================================================================
`timescale 1ns/1ps

module tb_ironse05_top;
    reg        clk = 0;
    reg        rst_n = 0;
    reg        spi_sck = 0, spi_mosi = 0, spi_cs_n = 1;
    wire       spi_miso;
    wire [3:0] shield_tx;
    reg        tamper_in = 0;
    reg        factory_birth_en = 0;
    wire       busy_o, locked_o, tamper_o;
    reg  [4:0] sim_puf_flips = 5'd0;
    reg        sim_bake_200c = 1'b0;
    reg        sim_force_dead_en = 1'b0;
    reg  [7:0] sim_dead_addr = 8'd0;

    always #20 clk = ~clk; // 25 MHz system clock

    ironse05_top dut (
        .clk               (clk),
        .rst_n             (rst_n),
        .spi_sck           (spi_sck),
        .spi_mosi          (spi_mosi),
        .spi_miso          (spi_miso),
        .spi_cs_n          (spi_cs_n),
        .shield_rx         (shield_tx),
        .shield_tx         (shield_tx),
        .tamper_in         (tamper_in),
        .factory_birth_en  (factory_birth_en),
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

    task send_cmd_nowait(input [7:0] op, input [7:0] len);
        integer i;
        reg [7:0] crc, dummy;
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
        end
    endtask

    task send_cmd(input [7:0] op, input [7:0] len);
        integer i, tries;
        reg [7:0] b0, b1, r_crc, calc_crc;
        begin
            send_cmd_nowait(op, len);
            repeat (70) @(posedge clk);

            tries = 0;
            while (busy_o && tries < 600000) begin
                @(posedge clk);
                tries = tries + 1;
            end
            if (tries >= 600000) begin
                $display("FATAL: Timeout waiting for busy_o on op 0x%02x (st=%b)!", op, dut.u_vault.st);
                $finish(1);
            end
            repeat (10) @(posedge clk);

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
    task check(input cond, input [799:0] msg);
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
    reg [7:0] saved_blob_ep1 [0:47];
    reg [7:0] key1 [0:31];
    reg [7:0] key_n2 [0:31];
    reg [7:0] trng1 [0:31];
    integer i, u, match_k, diff_k, nz_trng, diff_trng;

    initial begin
        $display("=== IronSE-05 Production Full-Chip Adversarial E2E Verification ===");
        cold_power_cycle();

        // 1. CMD_INFO on unbirthed factory-fresh chip (ReRAM all HRS -> epoch=16, tries=0, locked=1!)
        send_cmd(8'h01, 8'd0);
        check(rx_st == 8'h00 && rx_len == 8'd9 &&
              rx_buf[0] == 8'h49 && rx_buf[1] == 8'h53 && rx_buf[2] == 8'h30 && rx_buf[3] == 8'h35,
              "1. CMD_INFO returns 'IS05' 9-byte telemetry frame");
        check(rx_buf[5] == 8'd0 && rx_buf[6] == 8'd16 && locked_o == 1'b1,
              "2. Unbirthed chip is fail-closed: tries=0, wipe_epoch=16, locked=1");

        // 2. CMD_BIRTH_INIT MUST be rejected when factory_birth_en == 0!
        send_cmd(8'h08, 8'd0);
        check(rx_st == 8'hE1, "3. CMD_BIRTH_INIT refused when factory_birth_en=0 (ST_ERR_LOCKED)");

        // 3. One-time Factory Birth (factory_birth_en=1), then PERMANENTLY tie to 0!
        factory_birth_en = 1'b1;
        send_cmd(8'h08, 8'd0);
        factory_birth_en = 1'b0;
        check(rx_st == 8'h00 && rx_buf[0] == 8'd0,
              "4. One-time Factory Birth arms 16 monotonic epoch cells (wipe_epoch=0)");

        // 4. CMD_GET_TRNG returns 2 distinct non-zero 32-byte TRNG blocks
        send_cmd(8'h09, 8'd0);
        nz_trng = 0;
        for (i = 0; i < 32; i = i + 1) begin
            trng1[i] = rx_buf[i];
            if (rx_buf[i] != 8'd0) nz_trng = 1;
        end
        send_cmd(8'h09, 8'd0);
        diff_trng = 0;
        for (i = 0; i < 32; i = i + 1) if (rx_buf[i] !== trng1[i]) diff_trng = 1;
        check(rx_st == 8'h00 && rx_len == 8'd32 && nz_trng == 1 && diff_trng == 1,
              "5. CMD_GET_TRNG exports fresh distinct 256-bit dual-bank silicon entropy");

        // 5. CMD_ENROLL_PUF -> derives 4-share K_dev via 16R IronCA-640 v3
        send_cmd(8'h02, 8'd0);
        check(rx_st == 8'h00 && rx_len == 8'd16, "6. CMD_ENROLL_PUF generates 16B BCH(255,131,18) helper");
        for (i = 0; i < 16; i = i + 1) saved_helper[i] = rx_buf[i];

        // 6. CMD_PROVISION (32-byte pin_hash ONLY!) -> burns epoch 0->1, TRNG salt, arms 10 tries!
        for (i = 0; i < 32; i = i + 1) tx_buf[i] = 8'hA0 + i[7:0];
        send_cmd(8'h04, 8'd32);
        check(rx_st == 8'h00 && rx_len == 8'd48,
              "7. CMD_PROVISION (32B pin_hash) burns epoch 0->1 & returns 48B (TRNG salt || pin_tag)");
        for (i = 0; i < 48; i = i + 1) saved_blob_ep1[i] = rx_buf[i];

        send_cmd(8'h01, 8'd0);
        check(rx_buf[5] == 8'd10 && rx_buf[6] == 8'd1 && rx_buf[7] == 8'd10,
              "8. ReRAM armed: tries=10, wipe_epoch=1, caterpillar head_ptr=10");

        // 7. First valid unlock -> captures deterministic 256-bit PQ session key!
        for (i = 0; i < 32; i = i + 1) tx_buf[i] = 8'hA0 + i[7:0];
        for (i = 0; i < 16; i = i + 1) tx_buf[32+i] = 8'h11 + i[7:0];
        send_cmd(8'h06, 8'd48);
        check(rx_st == 8'h00 && rx_len == 8'd32, "9. First valid unlock returns 32B 16R IronCA-640 v3 session key");
        for (i = 0; i < 32; i = i + 1) key1[i] = rx_buf[i];

        // 8. Cold Power Cycle + 15 noisy PUF bit flips -> BCH(255,131,t=18) recovers EXACT K_dev!
        sim_puf_flips = 5'd15;
        cold_power_cycle();
        for (i = 0; i < 16; i = i + 1) tx_buf[i] = saved_helper[i];
        send_cmd(8'h03, 8'd16);
        check(rx_st == 8'h00 && rx_buf[3] == 8'd15,
              "10. Cold boot + 15 PUF bit flips corrected by BCH(255,131,18)");
        for (i = 0; i < 48; i = i + 1) tx_buf[i] = saved_blob_ep1[i];
        send_cmd(8'h05, 8'd48);
        check(rx_st == 8'h00, "11. CMD_LOAD_BLOB restores epoch-1 public salt/tag without touching ReRAM");

        // 9. 12 consecutive unlocks -> exact same key for same nonce, different key for new nonce, caterpillar crawls!
        for (u = 0; u < 12; u = u + 1) begin
            for (i = 0; i < 32; i = i + 1) tx_buf[i] = 8'hA0 + i[7:0];
            for (i = 0; i < 16; i = i + 1) tx_buf[32+i] = (u == 11) ? (8'h99 + i[7:0]) : (8'h11 + i[7:0]);
            send_cmd(8'h06, 8'd48);
            if (u == 0) begin
                match_k = 1;
                for (i = 0; i < 32; i = i + 1) if (rx_buf[i] !== key1[i]) match_k = 0;
            end
            if (u == 11) begin
                diff_k = 0;
                for (i = 0; i < 32; i = i + 1) if (rx_buf[i] !== key1[i]) diff_k = 1;
            end
        end
        send_cmd(8'h01, 8'd0);
        check(match_k == 1 && diff_k == 1 && rx_buf[5] == 8'd10 && rx_buf[7] == 8'd23,
              "12. 13 unlocks: deterministic key match, distinct nonce key, tries=10, head_ptr=23");

        // 10. EXACT 10-WRONG-PIN LOCKOUT ACROSS POWER CUTS!
        for (u = 0; u < 5; u = u + 1) begin
            for (i = 0; i < 32; i = i + 1) tx_buf[i] = 8'hFF;
            for (i = 0; i < 16; i = i + 1) tx_buf[32+i] = 8'h22;
            send_cmd(8'h06, 8'd48);
        end
        check(rx_st == 8'hE2 && rx_buf[0] == 8'd5, "13. 5 wrong PINs -> ST_ERR_BAD_PIN, tries_avail=5");

        cold_power_cycle();
        for (i = 0; i < 16; i = i + 1) tx_buf[i] = saved_helper[i];
        send_cmd(8'h03, 8'd16);
        for (i = 0; i < 48; i = i + 1) tx_buf[i] = saved_blob_ep1[i];
        send_cmd(8'h05, 8'd48);
        for (u = 0; u < 5; u = u + 1) begin
            for (i = 0; i < 32; i = i + 1) tx_buf[i] = 8'hEE;
            for (i = 0; i < 16; i = i + 1) tx_buf[32+i] = 8'h33;
            send_cmd(8'h06, 8'd48);
        end
        check(rx_st == 8'hE2 && rx_buf[0] == 8'd0 && locked_o == 1'b1,
              "14. Cold power cut + 5 more wrong PINs -> tries=0, LOCKED!");

        // 11th try with RIGHT PIN MUST BE REJECTED!
        for (i = 0; i < 32; i = i + 1) tx_buf[i] = 8'hA0 + i[7:0];
        for (i = 0; i < 16; i = i + 1) tx_buf[32+i] = 8'h11 + i[7:0];
        send_cmd(8'h06, 8'd48);
        check(rx_st == 8'hE1, "15. 11th attempt (even with REAL PIN!) -> ST_ERR_LOCKED (0xE1)");

        // 11. ADVERSARIAL REFILL-REPLAY ATTACK (Audit Finding #3 — KILLED FOREVER!):
        //     Attacker tries: CMD_PROVISION(dummy) to refill tries=10 ->
        //     CMD_LOAD_BLOB(old_epoch1_blob) -> CMD_UNLOCK(victim_real_pin)!
        //     Because CMD_PROVISION physically burned epoch 1 -> 2 BEFORE refilling tries,
        //     the old epoch-1 blob MUST FAIL AUTHENTICATION even with the REAL victim PIN!
        for (i = 0; i < 32; i = i + 1) tx_buf[i] = 8'hDE; // Attacker dummy PIN
        send_cmd(8'h04, 8'd32);
        send_cmd(8'h01, 8'd0);
        check(rx_buf[5] == 8'd10 && rx_buf[6] == 8'd2,
              "16. Adversarial CMD_PROVISION refill burns wipe_epoch 1 -> 2 in ReRAM!");

        for (i = 0; i < 48; i = i + 1) tx_buf[i] = saved_blob_ep1[i]; // Replay victim's epoch-1 blob!
        send_cmd(8'h05, 8'd48);
        for (i = 0; i < 32; i = i + 1) tx_buf[i] = 8'hA0 + i[7:0];   // Try victim's REAL PIN!
        for (i = 0; i < 16; i = i + 1) tx_buf[32+i] = 8'h11 + i[7:0];
        send_cmd(8'h06, 8'd48);
        check(rx_st == 8'hE2,
              "17. ADVERSARIAL REFILL-REPLAY KILLED! Old epoch-1 blob rejected even with REAL PIN!");

        // 12. 200C THERMAL BAKE ATTACK -> dissolves PIN AND epoch cells (epoch=16) -> PERMANENTLY DEAD!
        sim_bake_200c = 1'b1; #100; sim_bake_200c = 1'b0;
        cold_power_cycle();
        for (i = 0; i < 16; i = i + 1) tx_buf[i] = saved_helper[i];
        send_cmd(8'h03, 8'd16);
        send_cmd(8'h01, 8'd0);
        check(rx_buf[5] == 8'd0 && rx_buf[6] == 8'd16 && locked_o == 1'b1,
              "18. 200C thermal bake -> tries=0, wipe_epoch=16, PERMANENTLY FAIL-CLOSED!");
        for (i = 0; i < 32; i = i + 1) tx_buf[i] = 8'hA0 + i[7:0];
        send_cmd(8'h04, 8'd32);
        check(rx_st == 8'hE1, "19. Post-bake CMD_PROVISION ALSO permanently refused (ST_ERR_LOCKED)!");

        // 13. LIVE ADVERSARIAL LASER SUITE (4/4 CAUGHT & ZEROIZED!):
        //     Re-birth for laser testbench runs (sim only)
        factory_birth_en = 1'b1; send_cmd(8'h08, 8'd0); factory_birth_en = 1'b0;

        // 13a. Laser flip on IronDOM-CycleNull S-box cross-domain FF!
        for (i = 0; i < 32; i = i + 1) tx_buf[i] = 8'hA0 + i[7:0];
        send_cmd_nowait(8'h04, 8'd32);
        wait (dut.u_ca640_v3.fsm == dut.u_ca640_v3.ST_SBOX && dut.u_ca640_v3.bit_cnt == 8'd37);
        @(negedge clk);
        dut.u_ca640_v3.gen_dom7_dual[6].u_dom.q32_q <= ~dut.u_ca640_v3.gen_dom7_dual[6].u_dom.q32_q;
        repeat (50) @(posedge clk);
        check(tamper_o == 1'b1 && dut.u_vault.kdev_s0 === 256'd0 && dut.u_vault.kdev_s3 === 256'd0 &&
              dut.u_ca640_v3.x0_s0 === 128'd0 && dut.u_ca640_v3.x4_s3 === 128'd0,
              "20. LASER #1 (IronDOM-CycleNull S-box FF) -> CAUGHT & ALL 4 SHARES ZEROIZED!");

        // 13b. Laser flip on IronCA-640 v3 state register (Column-Parity Homomorphism!)
        cold_power_cycle();
        for (i = 0; i < 16; i = i + 1) tx_buf[i] = saved_helper[i];
        send_cmd(8'h03, 8'd16);
        for (i = 0; i < 32; i = i + 1) tx_buf[i] = 8'hA0 + i[7:0];
        send_cmd_nowait(8'h04, 8'd32);
        wait (dut.u_ca640_v3.fsm == dut.u_ca640_v3.ST_SBOX && dut.u_ca640_v3.bit_cnt == 8'd64);
        @(negedge clk);
        dut.u_ca640_v3.x2_s3[73] <= ~dut.u_ca640_v3.x2_s3[73];
        repeat (200) @(posedge clk);
        check(tamper_o == 1'b1 && dut.u_vault.kdev_s0 === 256'd0 && dut.u_ca640_v3.x2_s3 === 128'd0,
              "21. LASER #2 (IronCA-640 v3 State FF) -> Column-Parity Homomorphism CAUGHT & ZEROIZED!");

        // 13c. Laser flip on Hamming(7,4) HD>=3 Vault FSM!
        cold_power_cycle();
        for (i = 0; i < 16; i = i + 1) tx_buf[i] = saved_helper[i];
        send_cmd(8'h03, 8'd16);
        @(negedge clk);
        dut.u_vault.st[0] <= ~dut.u_vault.st[0];
        repeat (20) @(posedge clk);
        check(tamper_o == 1'b1 && dut.u_vault.kdev_s0 === 256'd0 && dut.u_vault.st === 7'b1111_111,
              "22. LASER #3 (Hamming(7,4) Vault FSM FF) -> Dual-Rail HD>=3 CAUGHT & ZEROIZED!");

        // 13d. Laser glitch attempting direct jump to JOB_SESS without pin_verified_m/s_n!
        cold_power_cycle();
        for (i = 0; i < 16; i = i + 1) tx_buf[i] = saved_helper[i];
        send_cmd(8'h03, 8'd16);
        @(negedge clk);
        dut.u_vault.st <= 7'b1001_100; dut.u_vault.st_inv <= ~7'b1001_100; // S_SP_SQUEEZE
        dut.u_vault.job_q <= 5'b11110; dut.u_vault.job_inv <= ~5'b11110;   // JOB_SESS (without PIN!)
        dut.u_ca640_v3.done <= 1'b1;
        repeat (20) @(posedge clk);
        check(tamper_o == 1'b1 && dut.u_vault.kdev_s0 === 256'd0 && dut.u_vault.resp_valid === 1'b0,
              "23. LASER #4 (Direct jump to JOB_SESS bypassing PIN) -> Disjoint Auth Token CAUGHT & ZEROIZED!");

        $display("============================================================");
        $display("IronSE-05 Production Full-Chip E2E Results: %0d PASS, %0d FAIL", pass_cnt, fail_cnt);
        $display("============================================================");
        if (fail_cnt != 0) $finish(1);
        $finish(0);
    end
endmodule
