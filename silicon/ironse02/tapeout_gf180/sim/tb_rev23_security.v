// IronSE-02 Rev 2.3 — Targeted Security & Bring-Up Regression Suite (Claude R2 Conditions)
// Verifies:
//   1. Dead-TRNG bring-up safety: CMD_INFO answers during S_BOOT_WAIT while secret cmds fail closed (ST_TRNG_FAIL)
//   2. Aborted mid-frame SPI read -> resp_ready drops cleanly -> subsequent CMD_SESSION_INIT succeeds intact
//   3. Single-wire laser fault forcing rel_eq_chk=1 with WRONG PIN in S_REL_CHK is CAUGHT by S_REL_CHK2
//      and triggers 1-cycle total zeroization into S_TAMPER!
`timescale 1ns/1ps

module tb_rev23_security;
    reg clk_drv = 1'b0;
    always #25 clk_drv = ~clk_drv; // 20 MHz

    reg        rst_n_drv     = 1'b0;
    reg        spi_cs_n_drv  = 1'b1;
    reg        spi_sck_drv   = 1'b0;
    reg        spi_mosi_drv  = 1'b0;
    reg        canary_en_drv = 1'b1;
    reg        puf_byp_drv   = 1'b0;

    wire clk_PAD   = clk_drv;
    wire rst_n_PAD = rst_n_drv;
    wire [3:0]  input_PAD = {canary_en_drv, spi_mosi_drv, spi_sck_drv, spi_cs_n_drv};
    wire [45:0] bidir_PAD;
    wire [3:0]  analog_PAD;

    assign bidir_PAD[18]    = 1'b0;
    assign bidir_PAD[26:19] = 8'd0;
    assign bidir_PAD[34:27] = 8'd0;
    assign bidir_PAD[35]    = puf_byp_drv;

    wire pad_miso     = bidir_PAD[0];
    wire pad_sess     = bidir_PAD[2];
    wire pad_prov     = bidir_PAD[3];
    wire pad_unlk     = bidir_PAD[4];
    wire pad_tamper   = bidir_PAD[6];
    wire pad_puf_rdy  = bidir_PAD[8];
    wire pad_trng_rdy = bidir_PAD[9];
    wire pad_cmd_rdy  = bidir_PAD[10];
    wire pad_resp_rdy = bidir_PAD[36];

    chip_top dut (
        .clk_PAD    (clk_PAD),
        .rst_n_PAD  (rst_n_PAD),
        .input_PAD  (input_PAD),
        .bidir_PAD  (bidir_PAD),
        .analog_PAD (analog_PAD)
    );

    reg          h_rst_n = 1'b0, h_start = 1'b0;
    reg  [255:0] h_key = 256'd0;
    reg  [439:0] h_msg = 440'd0;
    reg  [5:0]   h_len = 6'd0;
    wire [255:0] h_mac; wire h_done, h_busy;
    ironse02_hmac u_host_hmac (
        .clk(clk_drv), .rst_n(h_rst_n), .wipe(1'b0),
        .start(h_start), .key_a(h_key), .key_b(256'd0),
        .msg(h_msg), .msg_len(h_len), .jitter_bits(3'd0),
        .mac(h_mac), .done(h_done), .busy(h_busy)
    );

    function [7:0] crc8_step;
        input [7:0] crc, data;
        integer b; reg [7:0] c;
        begin
            c = crc ^ data;
            for (b = 0; b < 8; b = b + 1)
                c = c[7] ? ({c[6:0], 1'b0} ^ 8'h07) : {c[6:0], 1'b0};
            crc8_step = c;
        end
    endfunction

    task host_hmac;
        input [255:0] k; input [439:0] m; input [5:0] l; output [255:0] out;
        begin
            @(negedge clk_drv); h_key = k; h_msg = m; h_len = l; h_start = 1'b1;
            @(negedge clk_drv); h_start = 1'b0; wait(h_done); out = h_mac; @(negedge clk_drv);
        end
    endtask

    task spi_xfer_byte;
        input [7:0] tx_b; output [7:0] rx_b;
        integer bit_i;
        begin
            rx_b = 8'd0;
            for (bit_i = 7; bit_i >= 0; bit_i = bit_i - 1) begin
                spi_mosi_drv = tx_b[bit_i];
                #400; spi_sck_drv = 1'b1; #1; rx_b[bit_i] = pad_miso; #399; spi_sck_drv = 1'b0;
            end
        end
    endtask

    reg [7:0] rx_status, rx_len; reg [447:0] rx_data; reg rx_ok;
    task spi_cmd;
        input [7:0] op; input [5:0] len; input [447:0] payload; input abort_early;
        integer i, tries; reg [7:0] crc, b_in, b_out, calc_crc, b0, b1;
        begin
            spi_cs_n_drv = 1'b0; #200;
            spi_xfer_byte(8'hA5, b_in); spi_xfer_byte(8'h5A, b_in);
            spi_xfer_byte(op, b_in); crc = crc8_step(8'h00, op);
            spi_xfer_byte({2'd0, len}, b_in); crc = crc8_step(crc, {2'd0, len});
            for (i = 0; i < len; i = i + 1) begin
                b_out = payload[447 - i*8 -: 8];
                spi_xfer_byte(b_out, b_in); crc = crc8_step(crc, b_out);
            end
            spi_xfer_byte(crc, b_in); #100; spi_cs_n_drv = 1'b1;
            tries = 0; while (!pad_resp_rdy && tries < 60000) begin @(posedge clk_drv); tries = tries + 1; end
            repeat (6) @(posedge clk_drv);
            spi_cs_n_drv = 1'b0; #200;
            spi_xfer_byte(8'h00, b0); spi_xfer_byte(8'h00, b1);
            if (abort_early) begin
                spi_xfer_byte(8'h00, b_in); // Abort after 3 bytes!
                #100; spi_cs_n_drv = 1'b1; #200;
                rx_ok = (b0 == 8'h5A && b1 == 8'hA5);
            end else begin
                rx_ok = 1'b0; rx_status = 8'hFF; rx_len = 8'd0; rx_data = 448'd0;
                if (b0 == 8'h5A && b1 == 8'hA5) begin
                    spi_xfer_byte(8'h00, rx_status); calc_crc = crc8_step(8'h00, rx_status);
                    spi_xfer_byte(8'h00, rx_len);    calc_crc = crc8_step(calc_crc, rx_len);
                    for (i = 0; i < rx_len; i = i + 1) begin
                        spi_xfer_byte(8'h00, b_in);
                        rx_data[447 - i*8 -: 8] = b_in;
                        calc_crc = crc8_step(calc_crc, b_in);
                    end
                    spi_xfer_byte(8'h00, b_in);
                    rx_ok = (b_in == calc_crc);
                end
                #100; spi_cs_n_drv = 1'b1; #200;
            end
        end
    endtask

    integer fails = 0;
    task check;
        input cond; input [767:0] txt;
        begin
            if (cond) $display("PASS %0s", txt);
            else begin $display("FAIL %0s", txt); fails = fails + 1; end
        end
    endtask

    localparam [255:0] PAIR_KEY = 256'h49524f4e53453032_504149524b45595f_323032365f50515f_53594d4d45545249;
    localparam [127:0] H_NONCE  = 128'h123456789ABCDEF0_FEDCBA9876543210;
    localparam [255:0] PIN_GOOD = 256'hA1A2A3A4A5A6A7A8_B1B2B3B4B5B6B7B8_C1C2C3C4C5C6C7C8_D1D2D3D4D5D6D7D8;
    localparam [255:0] PIN_BAD  = 256'hBAD0BAD0BAD0BAD0_0000000000000000_0000000000000000_1111111111111111;
    reg [255:0] tmp_mac, sess_key, ks_tx, mac_tx, ct_tx;
    reg [127:0] dev_nonce, got_ack;

    initial begin
        $display("=====================================================================");
        $display("  IronSE-02 Rev 2.3 — Targeted Security & Bring-Up Regression");
        $display("=====================================================================");

        // Test 1: Dead-TRNG bring-up diagnostics (CMD_INFO answers in S_BOOT_WAIT!)
        force dut.i_chip_core.u_trng.ready = 1'b0;
        rst_n_drv = 1'b0; h_rst_n = 1'b0; #400;
        rst_n_drv = 1'b1; h_rst_n = 1'b1;
        repeat (50) @(posedge clk_drv);
        check(!pad_trng_rdy && pad_cmd_rdy, "Dead TRNG keeps chip in S_BOOT_WAIT with cmd_ready=1");
        spi_cmd(8'h01, 6'd0, 448'd0, 1'b0);
        check(rx_ok && rx_status == 8'h00 && rx_data[447:384] == "IRONSE02" && rx_data[312] == 1'b0,
              "CMD_INFO answers cleanly during dead-TRNG S_BOOT_WAIT (trng_ready=0 visible!)");
        spi_cmd(8'h02, 6'd0, 448'd0, 1'b0);
        check(rx_ok && rx_status == 8'h09, "Secret/RNG commands fail closed (ST_TRNG_FAIL=0x09) when TRNG dead");
        release dut.i_chip_core.u_trng.ready;

        // Normal boot
        wait(pad_puf_rdy && pad_trng_rdy && pad_cmd_rdy);
        repeat (20) @(posedge clk_drv);

        // Test 2: Aborted mid-frame SPI read -> resp_ready drops -> CMD_SESSION_INIT succeeds cleanly!
        spi_cmd(8'h01, 6'd0, 448'd0, 1'b1); // Abort after 3 bytes!
        repeat (6) @(posedge clk_drv);
        check(!pad_resp_rdy, "Aborted mid-frame SPI read cleanly drops resp_ready to 0!");

        host_hmac(PAIR_KEY, {"SE02INIT", H_NONCE, 248'd0}, 6'd24, tmp_mac);
        spi_cmd(8'h03, 6'd32, {H_NONCE, tmp_mac[255:128], 192'd0}, 1'b0);
        dev_nonce = rx_data[447:320]; got_ack = rx_data[319:192];
        host_hmac(PAIR_KEY, {"SE02SESS", H_NONCE, dev_nonce, 120'd0}, 6'd40, sess_key);
        host_hmac(sess_key, {"SE02_ACK", H_NONCE, dev_nonce, 120'd0}, 6'd40, tmp_mac);
        check(rx_ok && rx_status == 8'h00 && pad_sess && (got_ack == tmp_mac[255:128]),
              "CMD_SESSION_INIT immediately after aborted read succeeds with zero stale bytes!");

        // Provision wallet
        host_hmac(sess_key, {"SE02_CTR", 8'h01, 32'd1, 336'd0}, 6'd13, ks_tx);
        ct_tx = PIN_GOOD ^ ks_tx;
        host_hmac(sess_key, {"SE02_MAC", 8'h01, 32'd1, 8'h20, ct_tx, 72'd0}, 6'd46, mac_tx);
        spi_cmd(8'h10, 6'd53, {32'd1, 8'h20, ct_tx, mac_tx[255:128], 24'd0}, 1'b0);
        check(rx_ok && pad_prov, "Provisioned wallet for S_REL_CHK2 laser fault test");

        // Test 3: Single-wire laser fault forcing rel_eq_chk=1 with WRONG PIN during S_REL_CHK!
        // Must be caught by redundant S_REL_CHK2 pass and immediately trigger S_TAMPER zeroization!
        host_hmac(sess_key, {"SE02_CTR", 8'h01, 32'd2, 336'd0}, 6'd13, ks_tx);
        ct_tx = PIN_BAD ^ ks_tx;
        host_hmac(sess_key, {"SE02_MAC", 8'h01, 32'd2, 8'h21, ct_tx, 72'd0}, 6'd46, mac_tx);

        fork
            begin : send_bad_pin
                spi_cs_n_drv = 1'b0; #200;
                spi_xfer_byte(8'hA5, rx_status); spi_xfer_byte(8'h5A, rx_status);
                spi_xfer_byte(8'h10, rx_status);
                rx_len = crc8_step(8'h00, 8'h10);
                spi_xfer_byte(8'd53, rx_status);
                rx_len = crc8_step(rx_len, 8'd53);
                begin : pay_loop
                    integer pi; reg [447:0] pay_w; reg [7:0] pb, dummy;
                    pay_w = {32'd2, 8'h21, ct_tx, mac_tx[255:128], 24'd0};
                    for (pi = 0; pi < 53; pi = pi + 1) begin
                        pb = pay_w[447 - pi*8 -: 8];
                        spi_xfer_byte(pb, dummy);
                        rx_len = crc8_step(rx_len, pb);
                    end
                end
                spi_xfer_byte(rx_len, rx_status);
                #100; spi_cs_n_drv = 1'b1;
            end
            begin : inject_laser_on_rel_eq_chk
                // Laser forces rel_eq_chk=1 during S_REL_CHK (pass 1): Rev 2.5 cmp_fault catches it on Pass 1 -> S_TAMPER (6'b111111)!
                wait(dut.i_chip_core.u_vault.state_m == 6'b001111);
                force dut.i_chip_core.u_vault.rel_eq_chk = 1'b1;
                wait(dut.i_chip_core.u_vault.state_m == 6'b110101 || dut.i_chip_core.u_vault.state_m == 6'b111111);
                release dut.i_chip_core.u_vault.rel_eq_chk;
            end
        join

        // Wait for S_REL_CHK2 to complete its independent verification and trap into S_TAMPER!
        repeat (1000) @(posedge clk_drv);
        $display("[CHK2-DEBUG] state_m=%06b tamper=%b unlk=%b prov=%b",
                 dut.i_chip_core.u_vault.state_m, pad_tamper, pad_unlk, pad_prov);
        check(pad_tamper && !pad_unlk && !pad_prov && dut.i_chip_core.u_vault.master_a == 256'd0,
              "S_REL_CHK2 caught 1-wire laser glitch on rel_eq_chk & zeroized ALL secrets into S_TAMPER!");

        $display("=====================================================================");
        if (fails == 0) $display("ALL REV 2.3 SECURITY & BRING-UP REGRESSIONS PASSED (0 fails)!");
        else            $display("FAILED %0d TESTS!", fails);
        $display("=====================================================================");
        $finish;
    end
endmodule
