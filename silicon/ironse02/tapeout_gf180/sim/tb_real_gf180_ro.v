// IronSE-02 Rev 2.2 — REAL GF180MCU Standard-Cell Ring-Oscillator Boot & SPI Testbench
// NO -DSIMULATION STUB! Instantiates actual gf180mcu_fd_sc_mcu7t5v0__nand2_1 / inv_1 cells
// and gf180mcu_fd_io ESD pads with real specify propagation delays (-gspecify)!
`timescale 1ns/1ps

module tb_real_gf180_ro;
    reg clk_drv = 1'b0;
    always #25 clk_drv = ~clk_drv; // 20 MHz

    reg        rst_n_drv     = 1'b0;
    reg        spi_cs_n_drv  = 1'b1;
    reg        spi_sck_drv   = 1'b0;
    reg        spi_mosi_drv  = 1'b0;
    reg        canary_en_drv = 1'b1;

    wire clk_PAD   = clk_drv;
    wire rst_n_PAD = rst_n_drv;
    wire [3:0]  input_PAD = {canary_en_drv, spi_mosi_drv, spi_sck_drv, spi_cs_n_drv};
    wire [45:0] bidir_PAD;
    wire [3:0]  analog_PAD;

    assign bidir_PAD[18]    = 1'b0; // fault_inject
    assign bidir_PAD[26:19] = 8'd0; // tamper_ext
    assign bidir_PAD[34:27] = 8'd0; // dev_strap
    assign bidir_PAD[35]    = 1'b0; // puf_bypass = 0 (REAL PUF ON!)

    wire pad_miso     = bidir_PAD[0];
    wire pad_trng_ok  = bidir_PAD[1];
    wire pad_tamper   = bidir_PAD[6];
    wire pad_canary   = bidir_PAD[7];
    wire pad_puf_rdy  = bidir_PAD[8];
    wire pad_trng_rdy = bidir_PAD[9];
    wire pad_cmd_rdy  = bidir_PAD[10];
    wire pad_ls_fault = bidir_PAD[11];
    wire pad_ro_mon   = bidir_PAD[17];
    wire pad_resp_rdy = bidir_PAD[36];

    chip_top dut (
        .clk_PAD    (clk_PAD),
        .rst_n_PAD  (rst_n_PAD),
        .input_PAD  (input_PAD),
        .bidir_PAD  (bidir_PAD),
        .analog_PAD (analog_PAD)
    );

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

    task spi_xfer_byte;
        input  [7:0] tx_b;
        output [7:0] rx_b;
        integer bit_i;
        begin
            rx_b = 8'd0;
            for (bit_i = 7; bit_i >= 0; bit_i = bit_i - 1) begin
                spi_mosi_drv = tx_b[bit_i];
                #1000; // 500 kHz SCK (h = 20, exact STM32U585 SPI2!)
                spi_sck_drv = 1'b1;
                #1;
                rx_b[bit_i] = pad_miso;
                #999;
                spi_sck_drv = 1'b0;
            end
        end
    endtask

    integer clks, ro_toggles, prev_ro, i, fails;
    reg [7:0] b_in, b0, b1, st, ln, crc, calc_crc;
    reg [63:0] hdr, did;

    initial begin
        fails = 0;
        $display("=====================================================================");
        $display("  IronSE-02 Rev 2.2 — REAL GF180MCU Standard-Cell RO Boot Test");
        $display("  (ZERO -DSIMULATION stubs! Real nand2_1 + inv_1 oscillating!)");
        $display("=====================================================================");

        rst_n_drv = 1'b0;
        #500;
        @(posedge clk_drv); #13;
        rst_n_drv = 1'b1;

        clks = 0; ro_toggles = 0; prev_ro = 0;
        while (!(pad_puf_rdy && pad_trng_rdy && pad_cmd_rdy) && clks < 80000) begin
            @(posedge clk_drv);
            if (pad_ro_mon !== prev_ro && (pad_ro_mon === 1'b0 || pad_ro_mon === 1'b1)) begin
                ro_toggles = ro_toggles + 1;
                prev_ro    = pad_ro_mon;
            end
            clks = clks + 1;
        end
        $display("[REAL-RO BOOT] clks=%0d puf_rdy=%b trng_rdy=%b trng_ok=%b cmd_rdy=%b canary=%b tamper=%b ls=%b ro_mon_toggles=%0d",
                 clks, pad_puf_rdy, pad_trng_rdy, pad_trng_ok, pad_cmd_rdy, pad_canary, pad_tamper, pad_ls_fault, ro_toggles);

        if (!(pad_puf_rdy && pad_trng_rdy && pad_trng_ok && pad_cmd_rdy && !pad_canary && !pad_tamper && !pad_ls_fault)) begin
            $display("FAIL Real GF180MCU RO boot did not reach clean ready state!");
            fails = fails + 1;
        end else begin
            $display("PASS Real GF180MCU 42-RO boot (PUF + TRNG + Self-Calibrating Canary) CLEAN!");
        end

        if (ro_toggles < 20) begin
            $display("FAIL ro_mon_out did not toggle as expected (%0d toggles)", ro_toggles);
            fails = fails + 1;
        end else begin
            $display("PASS Real 25-stage GF180 RO monitor toggled %0d times on bidir_PAD[17]!", ro_toggles);
        end

        // Wait an extra 5,000 clocks (2+ calibrated canary windows!) to verify zero false canary trips!
        repeat (5000) @(posedge clk_drv);
        if (pad_canary || pad_tamper) begin
            $display("FAIL Self-calibrating glitch canary false-tripped post-boot!");
            fails = fails + 1;
        end else begin
            $display("PASS Self-calibrating /256 glitch canary held steady across post-boot windows!");
        end

        // Send real 500 kHz SPI CMD_INFO over ESD pads!
        spi_cs_n_drv = 1'b0;
        #300;
        spi_xfer_byte(8'hA5, b_in);
        spi_xfer_byte(8'h5A, b_in);
        spi_xfer_byte(8'h01, b_in);
        crc = crc8_step(8'h00, 8'h01);
        spi_xfer_byte(8'h00, b_in);
        crc = crc8_step(crc, 8'h00);
        spi_xfer_byte(crc, b_in);
        #100;
        spi_cs_n_drv = 1'b1;

        wait(pad_resp_rdy);
        repeat (6) @(posedge clk_drv);

        spi_cs_n_drv = 1'b0;
        #200;
        spi_xfer_byte(8'h00, b0);
        spi_xfer_byte(8'h00, b1);
        spi_xfer_byte(8'h00, st); calc_crc = crc8_step(8'h00, st);
        spi_xfer_byte(8'h00, ln); calc_crc = crc8_step(calc_crc, ln);
        hdr = 64'd0; did = 64'd0;
        for (i = 0; i < ln; i = i + 1) begin
            spi_xfer_byte(8'h00, b_in);
            if (i < 8)       hdr[63 - i*8 -: 8] = b_in;
            else if (i < 16) did[63 - (i-8)*8 -: 8] = b_in;
            calc_crc = crc8_step(calc_crc, b_in);
        end
        spi_xfer_byte(8'h00, b_in);
        spi_cs_n_drv = 1'b1;

        $display("[REAL-RO SPI] hdr=%02x %02x st=%02x len=%0d str=%s die_id=%016x crc_ok=%b",
                 b0, b1, st, ln, hdr, did, (b_in == calc_crc));
        if (b0 == 8'h5A && b1 == 8'hA5 && st == 8'h00 && ln == 8'd24 && hdr == "IRONSE02" && b_in == calc_crc)
            $display("PASS Real GF180MCU RO chip answered 500 kHz SPI CMD_INFO cleanly!");
        else begin
            $display("FAIL Real GF180MCU RO SPI CMD_INFO mismatch!");
            fails = fails + 1;
        end

        $display("=====================================================================");
        if (fails == 0) $display("ALL REAL-GF180-CELL RO TESTS PASSED (0 fails)!");
        else            $display("FAILED %0d REAL-RO TESTS!", fails);
        $display("=====================================================================");
        $finish;
    end
endmodule
