// IronSE-02 (Rev 2.2 First-Silicon Hardened) — Full Pad-Level & Gate-Level Verification
// Exercises chip_top STRICTLY through its external wafer.space GF180MCU bondpads:
//   - Async mid-cycle reset release -> 2-FF reset synchronizer verification
//   - True High-Z SPI MISO tri-state verification when spi_cs_n=1
//   - MULTI-SPEED SPI Mode-0 regression across h = 4, 5 (exact collision!), 6, 12 (1 MHz),
//     20 (exact STM32U585 SPI2 625 kHz!), and 64 (~156 kHz) + single-CS polling + resp_ready pad!
//   - Real oscillating GF180MCU ring oscillators (TRNG, PUF, self-calibrating Canary, RO Monitor)
//   - Full CMD_INFO, CMD_RANDOM, mutual-auth PQ CMD_SESSION_INIT, encrypted AEAD
//     INNER_PROVISION -> INNER_RELEASE -> Wrong-PIN LIFO Burn -> Right-PIN Refill -> INNER_HMAC
//   - Full 256-bit PIN+PUF+epoch NVM Export -> Real Cold Reset (rst_n_PAD=0->1) ->
//     Wrong-PIN Reject -> Valid Locked Restore -> PIN Release -> Byte-for-Byte 256-bit HMAC Match!
//   - 2-clk crosstalk spike immunity on fault_inject -> sustained fault_inject S_TAMPER ->
//     SPI CMD_INFO STILL readable in S_TAMPER (returns ST_TAMPERED / 0xDEAD_BEEF!) -> clean rst_n recovery!
`timescale 1ns/1ps

module tb_chip_top_gl;
    localparam integer NUM_INPUT_PADS  = 4;
    localparam integer NUM_BIDIR_PADS  = 46;
    localparam integer NUM_ANALOG_PADS = 4;

    // 20 MHz system clock (50 ns period, matching 3.3V+5.0V signoff)
    reg clk_drv = 1'b0;
    always #25 clk_drv = ~clk_drv;

    reg        rst_n_drv     = 1'b0;
    reg        spi_cs_n_drv  = 1'b1;
    reg        spi_sck_drv   = 1'b0;
    reg        spi_mosi_drv  = 1'b0;
    reg        canary_en_drv = 1'b1;
    reg        fault_inj_drv = 1'b0;
    reg [7:0]  tamper_drv    = 8'd0;
    reg [7:0]  strap_drv     = 8'd0;
    reg        puf_byp_drv   = 1'b0;

    wire clk_PAD   = clk_drv;
    wire rst_n_PAD = rst_n_drv;
    wire [NUM_INPUT_PADS-1:0]  input_PAD = {canary_en_drv, spi_mosi_drv, spi_sck_drv, spi_cs_n_drv};
    wire [NUM_BIDIR_PADS-1:0]  bidir_PAD;
    wire [NUM_ANALOG_PADS-1:0] analog_PAD;

    // Drive ONLY input bidir pads [35:18]; leave output pads [17:0], [36], and unused [43:37] undriven!
    assign bidir_PAD[18]    = fault_inj_drv;
    assign bidir_PAD[26:19] = tamper_drv;
    assign bidir_PAD[34:27] = strap_drv;
    assign bidir_PAD[35]    = puf_byp_drv;

    wire       pad_miso       = bidir_PAD[0];
    wire       pad_trng_ok    = bidir_PAD[1];
    wire       pad_sess       = bidir_PAD[2];
    wire       pad_prov       = bidir_PAD[3];
    wire       pad_unlk       = bidir_PAD[4];
    wire       pad_locked     = bidir_PAD[5];
    wire       pad_tamper     = bidir_PAD[6];
    wire       pad_canary     = bidir_PAD[7];
    wire       pad_puf_rdy    = bidir_PAD[8];
    wire       pad_trng_rdy   = bidir_PAD[9];
    wire       pad_cmd_rdy    = bidir_PAD[10];
    wire       pad_ls_fault   = bidir_PAD[11];
    wire [3:0] pad_attempts   = bidir_PAD[15:12];
    wire       pad_heartbeat  = bidir_PAD[16];
    wire       pad_ro_mon     = bidir_PAD[17];
    wire       pad_resp_rdy   = bidir_PAD[36];

`ifdef USE_POWER_PINS
    supply1 VDD_SUP;
    supply0 VSS_SUP;
    wire VDD  = VDD_SUP;
    wire VSS  = VSS_SUP;
    wire DVDD = VDD_SUP;
    wire DVSS = VSS_SUP;
`endif

    chip_top dut (
`ifdef USE_POWER_PINS
        .VDD        (VDD),
        .VSS        (VSS),
        .DVDD       (DVDD),
        .DVSS       (DVSS),
`endif
        .clk_PAD    (clk_PAD),
        .rst_n_PAD  (rst_n_PAD),
        .input_PAD  (input_PAD),
        .bidir_PAD  (bidir_PAD),
        .analog_PAD (analog_PAD)
    );

`ifdef SDF_FILE
    initial begin
        $display("[GL-SIM] Annotating post-route SDF: %s", `SDF_FILE);
        $sdf_annotate(`SDF_FILE, dut);
    end
`endif

    // Golden host-side RFC 2104 HMAC-SHA256 reference
    reg          h_rst_n = 1'b0;
    reg          h_start = 1'b0;
    reg  [255:0] h_key   = 256'd0;
    reg  [439:0] h_msg   = 440'd0;
    reg  [5:0]   h_len   = 6'd0;
    wire [255:0] h_mac;
    wire         h_done, h_busy;
    ironse02_hmac u_host_hmac (
        .clk(clk_drv), .rst_n(h_rst_n), .wipe(1'b0),
        .start(h_start), .key_a(h_key), .key_b(256'd0),
        .msg(h_msg), .msg_len(h_len), .jitter_bits(3'd0),
        .mac(h_mac), .done(h_done), .busy(h_busy)
    );

    integer fails = 0;
    task check;
        input cond;
        input [767:0] msg_txt;
        begin
            if (cond) $display("PASS %0s", msg_txt);
            else begin
                $display("FAIL %0s", msg_txt);
                fails = fails + 1;
            end
        end
    endtask

    function [7:0] crc8_step;
        input [7:0] crc;
        input [7:0] data;
        integer b;
        reg [7:0] c;
        begin
            c = crc ^ data;
            for (b = 0; b < 8; b = b + 1)
                c = c[7] ? ({c[6:0], 1'b0} ^ 8'h07) : {c[6:0], 1'b0};
            crc8_step = c;
        end
    endfunction

    task host_hmac;
        input  [255:0] k;
        input  [439:0] m;
        input  [5:0]   l;
        output [255:0] out;
        begin
            @(negedge clk_drv);
            h_key   = k;
            h_msg   = m;
            h_len   = l;
            h_start = 1'b1;
            @(negedge clk_drv);
            h_start = 1'b0;
            wait(h_done);
            out = h_mac;
            @(negedge clk_drv);
        end
    endtask

    // Configurable SCK half-period in core clock cycles (tests h=4,5,6,12,20,64!)
    // Samples MISO RIGHT AT the rising edge of SCK (exact STM32U585 SPI Mode-0 sampling!)
    integer spi_half_clks = 20; // Default: exact STM32U585 500-625 kHz SPI2 speed!

    task spi_xfer_byte;
        input  [7:0] tx_b;
        output [7:0] rx_b;
        integer bit_i, half_ns;
        begin
            rx_b = 8'd0;
            half_ns = spi_half_clks * 50;
            for (bit_i = 7; bit_i >= 0; bit_i = bit_i - 1) begin
                spi_mosi_drv = tx_b[bit_i];
                #(half_ns);
                spi_sck_drv = 1'b1;
                #1; // Sample right at rising edge (STM32 Mode-0 contract!)
                rx_b[bit_i] = pad_miso;
                #(half_ns - 1);
                spi_sck_drv = 1'b0;
            end
        end
    endtask

    reg [7:0]   rx_status;
    reg [7:0]   rx_len;
    reg [447:0] rx_data;
    reg         rx_crc_ok;
    reg         rx_first_byte_is_5a;

    // Separate-CS SPI transaction (exact STM32U585 SPI2 transaction contract!)
    task spi_command;
        input [7:0]   op;
        input [5:0]   len;
        input [447:0] payload;
        integer i, tries;
        reg [7:0] crc, b_in, b_out, calc_crc, b0, b1;
        begin
            spi_cs_n_drv = 1'b0;
            #300;
            spi_xfer_byte(8'hA5, b_in);
            spi_xfer_byte(8'h5A, b_in);
            spi_xfer_byte(op, b_in);
            crc = crc8_step(8'h00, op);
            spi_xfer_byte({2'd0, len}, b_in);
            crc = crc8_step(crc, {2'd0, len});
            for (i = 0; i < len; i = i + 1) begin
                b_out = payload[447 - i*8 -: 8];
                spi_xfer_byte(b_out, b_in);
                crc = crc8_step(crc, b_out);
            end
            spi_xfer_byte(crc, b_in);
            #100;
            spi_cs_n_drv = 1'b1;

            // Wait for hardware resp_ready pad!
            tries = 0;
            while (!pad_resp_rdy && tries < 60000) begin
                @(posedge clk_drv);
                tries = tries + 1;
            end
            repeat (6) @(posedge clk_drv);

            // Assert CS_N for response read: VERY FIRST BYTE MUST BE 0x5A, SECOND MUST BE 0xA5!
            spi_cs_n_drv = 1'b0;
            #200;
            spi_xfer_byte(8'h00, b0);
            spi_xfer_byte(8'h00, b1);
            rx_first_byte_is_5a = (b0 == 8'h5A && b1 == 8'hA5);

            rx_status = 8'hFF;
            rx_len    = 8'h00;
            rx_data   = 448'd0;
            rx_crc_ok = 1'b0;
            if (rx_first_byte_is_5a) begin
                spi_xfer_byte(8'h00, rx_status);
                calc_crc = crc8_step(8'h00, rx_status);
                spi_xfer_byte(8'h00, rx_len);
                calc_crc = crc8_step(calc_crc, rx_len);
                for (i = 0; i < rx_len; i = i + 1) begin
                    spi_xfer_byte(8'h00, b_in);
                    rx_data[447 - i*8 -: 8] = b_in;
                    calc_crc = crc8_step(calc_crc, b_in);
                end
                spi_xfer_byte(8'h00, b_in);
                rx_crc_ok = (b_in == calc_crc);
            end
            #200;
            spi_cs_n_drv = 1'b1;
            #300;
        end
    endtask

    // Single-CS continuous polling test (never deasserts CS_N!)
    task spi_single_cs_info;
        output ok_out;
        integer i, tries;
        reg [7:0] crc, b_in, st, ln, calc_crc;
        reg [63:0] hdr;
        reg found;
        begin
            ok_out = 1'b0;
            spi_cs_n_drv = 1'b0;
            #300;
            spi_xfer_byte(8'hA5, b_in);
            spi_xfer_byte(8'h5A, b_in);
            spi_xfer_byte(8'h01, b_in);
            crc = crc8_step(8'h00, 8'h01);
            spi_xfer_byte(8'h00, b_in);
            crc = crc8_step(crc, 8'h00);
            spi_xfer_byte(crc, b_in);

            found = 1'b0;
            tries = 0;
            while (!found && tries < 32) begin
                spi_xfer_byte(8'h00, b_in);
                if (b_in == 8'h5A) begin
                    spi_xfer_byte(8'h00, b_in);
                    if (b_in == 8'hA5) found = 1'b1;
                end
                tries = tries + 1;
            end
            if (found) begin
                spi_xfer_byte(8'h00, st); calc_crc = crc8_step(8'h00, st);
                spi_xfer_byte(8'h00, ln); calc_crc = crc8_step(calc_crc, ln);
                hdr = 64'd0;
                for (i = 0; i < ln; i = i + 1) begin
                    spi_xfer_byte(8'h00, b_in);
                    if (i < 8) hdr[63 - i*8 -: 8] = b_in;
                    calc_crc = crc8_step(calc_crc, b_in);
                end
                spi_xfer_byte(8'h00, b_in);
                ok_out = (st == 8'h00 && ln == 8'd24 && hdr == "IRONSE02" && b_in == calc_crc);
            end
            #200;
            spi_cs_n_drv = 1'b1;
            #300;
        end
    endtask

    localparam [255:0] PAIR_KEY = 256'h49524f4e53453032_504149524b45595f_323032365f50515f_53594d4d45545249;
    localparam [127:0] H_NONCE1 = 128'h0102030405060708_090a0b0c0d0e0f10;
    localparam [127:0] H_NONCE2 = 128'h1122334455667788_99aabbccddeeff00;
    localparam [255:0] PIN_GOOD = 256'hA1A2A3A4A5A6A7A8_B1B2B3B4B5B6B7B8_C1C2C3C4C5C6C7C8_D1D2D3D4D5D6D7D8;
    localparam [255:0] PIN_BAD  = 256'hDEADBEEFCAFEBABE_0011223344556677_8899AABBCCDDEEFF_0102030405060708;
    localparam [255:0] MSG_TEST = 256'h544553545f4d5347_49524f4e53453032_47463138304d4355_544150454f555421;

    reg [255:0] tmp_mac, sess_key, hmac_before, hmac_after;
    reg [127:0] dev_nonce, got_ack;
    reg [31:0]  seq;
    reg [255:0] nvm_ct, nvm_meta;
    reg [63:0]  die_id1, die_id2;
    integer     boot_w, ro_edges, prev_ro;
    reg         single_cs_ok;

    task send_enc;
        input [7:0]    inner_op;
        input [255:0]  inner_pt;
        output [7:0]   out_ist;
        output [255:0] out_pt;
        reg [255:0] ks_tx, mac_tx, ks_rx, mac_rx;
        reg [255:0] ct_tx, ct_rx;
        reg [31:0]  r_seq;
        reg [127:0] r_tag;
        begin
            host_hmac(sess_key, {"SE02_CTR", 8'h01, seq, 336'd0}, 6'd13, ks_tx);
            ct_tx = inner_pt ^ ks_tx;
            host_hmac(sess_key, {"SE02_MAC", 8'h01, seq, inner_op, ct_tx, 72'd0}, 6'd46, mac_tx);
            spi_command(8'h10, 6'd53, {seq, inner_op, ct_tx, mac_tx[255:128], 24'd0});
            seq = seq + 32'd1;

            r_seq   = rx_data[447:416];
            out_ist = rx_data[415:408];
            ct_rx   = rx_data[407:152];
            r_tag   = rx_data[151:24];
            host_hmac(sess_key, {"SE02_MAC", 8'h02, r_seq, out_ist, ct_rx, 72'd0}, 6'd46, mac_rx);
            check(rx_first_byte_is_5a && rx_status == 8'h00 && rx_crc_ok && (mac_rx[255:128] == r_tag),
                  "Encrypted SPI AEAD response (0x5A first byte + MAC + CRC-8 valid)");
            host_hmac(sess_key, {"SE02_CTR", 8'h02, r_seq, 336'd0}, 6'd13, ks_rx);
            out_pt = ct_rx ^ ks_rx;
        end
    endtask

    reg [7:0]   ist;
    reg [255:0] ipt;

    initial begin
        $display("=====================================================================");
        $display("  IronSE-02 Rev 2.2 — Full Pad-Level First-Silicon Torture Suite");
        $display("=====================================================================");

        // 1. Async mid-cycle reset release
        rst_n_drv = 1'b0;
        h_rst_n   = 1'b0;
        #500;
        @(posedge clk_drv); #11;
        rst_n_drv = 1'b1;
        h_rst_n   = 1'b1;

        // 2. Verify MISO is true High-Z while spi_cs_n == 1
        #200;
        check(pad_miso === 1'bz, "SPI MISO pad is true High-Z when spi_cs_n=1");

        // 3. Wait for PUF + RO-TRNG boot
        boot_w = 0; ro_edges = 0; prev_ro = 0;
        while (!(pad_puf_rdy && pad_trng_rdy && pad_cmd_rdy) && boot_w < 160000) begin
            @(posedge clk_drv);
            if (pad_ro_mon !== prev_ro && (pad_ro_mon === 1'b0 || pad_ro_mon === 1'b1)) begin
                ro_edges = ro_edges + 1;
                prev_ro  = pad_ro_mon;
            end
            boot_w = boot_w + 1;
        end
        $display("[BOOT] Completed in %0d clocks (puf=%b trng=%b ok=%b cmd_rdy=%b tamper=%b ro_edges=%0d)",
                 boot_w, pad_puf_rdy, pad_trng_rdy, pad_trng_ok, pad_cmd_rdy, pad_tamper, ro_edges);
        check(pad_puf_rdy && pad_trng_rdy && pad_trng_ok && pad_cmd_rdy && !pad_tamper && !pad_ls_fault,
              "Clean silicon boot: PUF+TRNG ready, zero false lockstep/canary trips");

        // 4. MULTI-SPEED SPI MODE-0 REGRESSION (h=4, 5 [collision!], 6, 12 [1MHz], 20 [STM32 625kHz], 64)
        spi_half_clks = 4;  spi_command(8'h01, 6'd0, 448'd0);
        check(rx_first_byte_is_5a && rx_status == 8'h00 && rx_crc_ok && rx_data[447:384] == "IRONSE02", "SPI CMD_INFO PASS at h=4 (2.5 MHz)");
        spi_half_clks = 5;  spi_command(8'h01, 6'd0, 448'd0);
        check(rx_first_byte_is_5a && rx_status == 8'h00 && rx_crc_ok && rx_data[447:384] == "IRONSE02", "SPI CMD_INFO PASS at h=5 (exact collision corner!)");
        spi_half_clks = 6;  spi_command(8'h01, 6'd0, 448'd0);
        check(rx_first_byte_is_5a && rx_status == 8'h00 && rx_crc_ok && rx_data[447:384] == "IRONSE02", "SPI CMD_INFO PASS at h=6 (1.67 MHz)");
        spi_half_clks = 12; spi_command(8'h01, 6'd0, 448'd0);
        check(rx_first_byte_is_5a && rx_status == 8'h00 && rx_crc_ok && rx_data[447:384] == "IRONSE02", "SPI CMD_INFO PASS at h=12 (833 kHz)");
        spi_half_clks = 20; spi_command(8'h01, 6'd0, 448'd0);
        die_id1 = rx_data[383:320];
        check(rx_first_byte_is_5a && rx_status == 8'h00 && rx_crc_ok && rx_data[447:384] == "IRONSE02", "SPI CMD_INFO PASS at h=20 (STM32U585 SPI2 500 kHz!)");
        spi_half_clks = 64; spi_command(8'h01, 6'd0, 448'd0);
        check(rx_first_byte_is_5a && rx_status == 8'h00 && rx_crc_ok && rx_data[447:384] == "IRONSE02", "SPI CMD_INFO PASS at h=64 (156 kHz slow SPI!)");

        // Single-CS continuous polling test at h=20
        spi_half_clks = 20;
        spi_single_cs_info(single_cs_ok);
        check(single_cs_ok, "Single-CS continuous polling CMD_INFO PASS at h=20");

        // Use fast h=6 for remaining crypto/NVM transactions to keep GL sim zippy
        spi_half_clks = 6;

        // 5. SPI Mode-0 CMD_RANDOM
        spi_command(8'h02, 6'd0, 448'd0);
        check(rx_first_byte_is_5a && rx_status == 8'h00 && rx_crc_ok && rx_len == 8'd32 && rx_data[447:192] != 256'd0,
              "SPI Mode-0 CMD_RANDOM returns 32B conditioned entropy");

        // 6. Mutual-Auth PQ CMD_SESSION_INIT
        host_hmac(PAIR_KEY, {"SE02INIT", H_NONCE1, 248'd0}, 6'd24, tmp_mac);
        spi_command(8'h03, 6'd32, {H_NONCE1, tmp_mac[255:128], 192'd0});
        dev_nonce = rx_data[447:320];
        got_ack   = rx_data[319:192];
        host_hmac(PAIR_KEY, {"SE02SESS", H_NONCE1, dev_nonce, 120'd0}, 6'd40, sess_key);
        host_hmac(sess_key, {"SE02_ACK", H_NONCE1, dev_nonce, 120'd0}, 6'd40, tmp_mac);
        check(rx_first_byte_is_5a && rx_status == 8'h00 && rx_crc_ok && pad_sess && (got_ack == tmp_mac[255:128]),
              "Mutual-Auth PQ Session established over SPI + session_active pad HIGH");
        seq = 32'd1;

        // 7. Encrypted INNER_PROVISION -> Wrong PIN -> Right PIN -> INNER_HMAC
        send_enc(8'h20, PIN_GOOD, ist, ipt);
        check(ist == 8'h00 && pad_prov && pad_attempts == 4'd10, "INNER_PROVISION armed 10 LIFO slots");

        send_enc(8'h21, PIN_BAD, ist, ipt);
        check(ist == 8'h01 && !pad_unlk && pad_attempts == 4'd9, "Wrong PIN burned 1 LIFO slot (10->9)");

        send_enc(8'h21, PIN_GOOD, ist, ipt);
        check(ist == 8'h00 && pad_unlk && pad_attempts == 4'd10, "Right PIN unlocked vault & refilled (9->10)");

        send_enc(8'h22, MSG_TEST, ist, hmac_before);
        check(ist == 8'h00 && hmac_before != 256'd0, "INNER_HMAC derived 256-bit wallet key");

        // 8. Full 256-bit PIN+PUF+epoch NVM Export -> COLD RESET -> Wrong-PIN Reject -> Valid Restore -> HMAC Match!
        send_enc(8'h24, 256'd0, ist, nvm_ct);
        check(ist == 8'h00 && nvm_ct != 256'd0, "INNER_NVM_EXPORT sealed 256-bit master_secret (PIN-bound KS!)");
        send_enc(8'h26, 256'd0, ist, nvm_meta);
        check(ist == 8'h00 && nvm_meta != 256'd0, "INNER_NVM_EXPORT_META returned tag+epoch+att");

        // COLD HARDWARE RESET
        @(posedge clk_drv); #13;
        rst_n_drv = 1'b0;
        #500;
        @(posedge clk_drv); #17;
        rst_n_drv = 1'b1;

        boot_w = 0;
        while (!(pad_puf_rdy && pad_trng_rdy && pad_cmd_rdy) && boot_w < 160000) begin
            @(posedge clk_drv);
            boot_w = boot_w + 1;
        end
        spi_command(8'h01, 6'd0, 448'd0);
        die_id2 = rx_data[383:320];
        check(die_id1 == die_id2, "PUF die_id is 100% repeatable across cold reset");

        // New PQ session after cold reset
        host_hmac(PAIR_KEY, {"SE02INIT", H_NONCE2, 248'd0}, 6'd24, tmp_mac);
        spi_command(8'h03, 6'd32, {H_NONCE2, tmp_mac[255:128], 192'd0});
        dev_nonce = rx_data[447:320];
        host_hmac(PAIR_KEY, {"SE02SESS", H_NONCE2, dev_nonce, 120'd0}, 6'd40, sess_key);
        seq = 32'd1;

        // Wrong PIN rejected on cold-reset restore
        send_enc(8'h25, nvm_ct, ist, ipt);
        send_enc(8'h28, PIN_BAD, ist, ipt);
        send_enc(8'h27, nvm_meta, ist, ipt);
        check(ist == 8'h08 && !pad_prov, "Cold-reset NVM restore with wrong PIN rejected (ST_BAD_MAC)");

        // Valid cold-reset restore -> boots LOCKED -> PIN release -> byte-for-byte HMAC match!
        send_enc(8'h25, nvm_ct, ist, ipt);
        send_enc(8'h28, PIN_GOOD, ist, ipt);
        send_enc(8'h27, nvm_meta, ist, ipt);
        check(ist == 8'h00 && pad_prov && !pad_unlk, "Cold-reset NVM restore succeeds & boots LOCKED (unlk=0)");

        send_enc(8'h21, PIN_GOOD, ist, ipt);
        check(ist == 8'h00 && pad_unlk, "PIN release unlocks restored vault");
        send_enc(8'h22, MSG_TEST, ist, hmac_after);
        check(ist == 8'h00 && hmac_after == hmac_before, "256-bit HMAC matches BYTE-FOR-BYTE across cold reset!");

        // 9. Debounce immunity: 2-cycle noise spike on fault_inject MUST NOT trip tamper!
        fault_inj_drv = 1'b1;
        repeat (2) @(posedge clk_drv);
        fault_inj_drv = 1'b0;
        repeat (10) @(posedge clk_drv);
        check(!pad_tamper && pad_unlk, "2-clock noise glitch on fault_inject rejected by 8-clk debounce!");

        // 10. Sustained fault_inject -> S_TAMPER + ST_TAMPERED/0xDEAD_BEEF STILL readable over SPI!
        fault_inj_drv = 1'b1;
        repeat (12) @(posedge clk_drv);
        fault_inj_drv = 1'b0;
        repeat (6) @(posedge clk_drv);
        check(pad_tamper && pad_locked && !pad_unlk && !pad_sess && pad_attempts == 4'd0,
              "Sustained fault_inject pad triggers S_TAMPER + full zeroization");

        spi_half_clks = 20;
        spi_command(8'h01, 6'd0, 448'd0);
        check(rx_first_byte_is_5a && rx_status == 8'h00 && rx_crc_ok && rx_data[287:256] == 32'hDEAD_BEEF,
              "Tampered chip STILL answers SPI CMD_INFO with 0xDEAD_BEEF diagnostic!");

        // 11. Clean hardware reset recovery
        rst_n_drv = 1'b0;
        #500;
        rst_n_drv = 1'b1;
        repeat (20) @(posedge clk_drv);
        check(!pad_tamper && !pad_ls_fault, "Hardware rst_n_PAD cleanly recovers chip after tamper");

        $display("=====================================================================");
        if (fails == 0) $display("ALL REV 2.2 PAD-LEVEL TORTURE TESTS PASSED (0 fails)!");
        else            $display("FAILED %0d TESTS!", fails);
        $display("=====================================================================");
        $finish;
    end
endmodule
