// ============================================================================
// IronSE-04 Caravel `user_project_wrapper` Full-Stack Verification Testbench
// ============================================================================
// Verifies Wishbone MMIO ("IS04" ID, live status, ReRAM periphery triggers),
// exact `io_oeb[37:0]` directions, `user_irq`, and live SPI `CMD_INFO` through
// the exact ChipFoundry Caravel `user_project_wrapper` pinout!
// ============================================================================
`timescale 1ns/1ps
`define MPRJ_IO_PADS 38

module ironse04_reram_periph (
    input  wire en_rd, en_set, en_rst,
    output wire dout_s, dout_l,
    inout  wire vpp, vset, vrst, vwl_set, g_cl, wl, bl, sl, bl_sa, ns_cmp, nl_cmp
);
    assign dout_s = en_rd;
    assign dout_l = en_rd | en_set;
endmodule

module tb_caravel_wrapper;
    reg         wb_clk_i = 0;
    reg         wb_rst_i = 1;
    reg         wbs_stb_i = 0, wbs_cyc_i = 0, wbs_we_i = 0;
    reg  [3:0]  wbs_sel_i = 4'hF;
    reg  [31:0] wbs_dat_i = 0, wbs_adr_i = 0;
    wire        wbs_ack_o;
    wire [31:0] wbs_dat_o;

    reg  [127:0] la_data_in = 0, la_oenb = 0;
    wire [127:0] la_data_out;
    reg  [37:0]  io_in = 38'd0;
    wire [37:0]  io_out, io_oeb;
    wire [28:0]  analog_io;
    wire [2:0]   user_irq;

    always #20 wb_clk_i = ~wb_clk_i; // 25 MHz

    user_project_wrapper dut (
        .wb_clk_i(wb_clk_i), .wb_rst_i(wb_rst_i),
        .wbs_stb_i(wbs_stb_i), .wbs_cyc_i(wbs_cyc_i), .wbs_we_i(wbs_we_i),
        .wbs_sel_i(wbs_sel_i), .wbs_dat_i(wbs_dat_i), .wbs_adr_i(wbs_adr_i),
        .wbs_ack_o(wbs_ack_o), .wbs_dat_o(wbs_dat_o),
        .la_data_in(la_data_in), .la_data_out(la_data_out), .la_oenb(la_oenb),
        .io_in(io_in), .io_out(io_out), .io_oeb(io_oeb),
        .analog_io(analog_io), .user_clock2(1'b0), .user_irq(user_irq)
    );

    // Loopback active shield_tx -> shield_rx
    always @(*) io_in[17:14] = io_out[21:18];

    integer pass = 0, fail = 0;
    task chk(input cond, input [511:0] msg);
        if (cond) begin pass = pass + 1; $display("  [PASS] %0s", msg); end
        else      begin fail = fail + 1; $display("  [FAIL] %0s", msg); end
    endtask

    function [7:0] crc8_step(input [7:0] c, input [7:0] d);
        integer i;
        reg [7:0] x;
        begin
            x = c ^ d;
            for (i = 0; i < 8; i = i + 1)
                x = x[7] ? ((x << 1) ^ 8'h07) : (x << 1);
            crc8_step = x;
        end
    endfunction

    task wb_read(input [31:0] addr, output [31:0] data);
        begin
            @(posedge wb_clk_i);
            wbs_adr_i = addr; wbs_we_i = 0; wbs_cyc_i = 1; wbs_stb_i = 1;
            wait (wbs_ack_o === 1'b1);
            data = wbs_dat_o;
            @(posedge wb_clk_i);
            wbs_cyc_i = 0; wbs_stb_i = 0;
        end
    endtask

    task wb_write(input [31:0] addr, input [31:0] data);
        begin
            @(posedge wb_clk_i);
            wbs_adr_i = addr; wbs_dat_i = data; wbs_we_i = 1; wbs_cyc_i = 1; wbs_stb_i = 1;
            wait (wbs_ack_o === 1'b1);
            @(posedge wb_clk_i);
            wbs_cyc_i = 0; wbs_stb_i = 0; wbs_we_i = 0;
        end
    endtask

    task spi_xfer(input [7:0] tx, output [7:0] rx);
        integer b;
        begin
            rx = 0;
            for (b = 7; b >= 0; b = b - 1) begin
                io_in[8] = tx[b]; // spi_mosi
                #100; io_in[7] = 1'b1; // spi_sck rise
                #50; rx[b] = io_out[9]; // spi_miso
                #50; io_in[7] = 1'b0; // spi_sck fall
            end
        end
    endtask

    reg [31:0] rd;
    reg [7:0]  rx_b;
    reg [7:0]  hdr0, hdr1, id0, id1, id2, id3;
    integer    k;

    initial begin
        io_in[5] = 1'b1; // ext_rst_n = 1
        io_in[6] = 1'b1; // spi_cs_n = 1 (idle)
        repeat (6) @(posedge wb_clk_i);
        wb_rst_i = 1'b0;
        repeat (10) @(posedge wb_clk_i);

        // 1. Verify exact Caravel io_oeb[37:0] directions (outputs=0, inputs/analog=1)
        chk(io_oeb === 38'h3F_FF03_E1FF, "Caravel io_oeb[37:0] exact direction mask");

        // 2. Wishbone ID register (0x3000_0000 -> "IS04" rev 3)
        wb_read(32'h3000_0000, rd);
        chk(rd === 32'h4953_0403, "Wishbone 0x3000_0000 returns IS04 ID");

        // 3. Wishbone ReRAM periphery trigger -> dout_s/dout_l on GPIO[22:23] + status reg
        wb_write(32'h3000_0008, 32'h1); // en_rd=1
        repeat (2) @(posedge wb_clk_i);
        wb_read(32'h3000_0004, rd);
        chk(io_out[22] === 1'b1 && io_out[23] === 1'b1 && rd[4:3] === 2'b11,
            "Wishbone en_rd drives 59-FET ReRAM periphery & GPIO[22:23]");
        wb_write(32'h3000_0008, 32'h0);

        // 4. Live SPI CMD_INFO (0xA5 0x5A 0x01 0x00 CRC) through Caravel GPIO[6..9]!
        io_in[6] = 1'b0; // cs_n low
        repeat (4) @(posedge wb_clk_i);
        spi_xfer(8'hA5, rx_b);
        spi_xfer(8'h5A, rx_b);
        spi_xfer(8'h01, rx_b);
        spi_xfer(8'h00, rx_b);
        spi_xfer(crc8_step(crc8_step(8'h00, 8'h01), 8'h00), rx_b);
        repeat (4) @(posedge wb_clk_i);
        io_in[6] = 1'b1;
        repeat (100) @(posedge wb_clk_i);
        io_in[6] = 1'b0;
        repeat (4) @(posedge wb_clk_i);
        hdr0 = 8'h00; k = 0;
        while (hdr0 != 8'h5A && k < 64) begin
            spi_xfer(8'h00, hdr0);
            k = k + 1;
        end
        spi_xfer(8'h00, hdr1); // 0xA5
        spi_xfer(8'h00, rx_b); // status = 0x00
        spi_xfer(8'h00, rx_b); // len
        spi_xfer(8'h00, id0);  // 'I' = 0x49
        spi_xfer(8'h00, id1);  // 'S' = 0x53
        spi_xfer(8'h00, id2);  // '0' = 0x30
        spi_xfer(8'h00, id3);  // '4' = 0x34
        io_in[6] = 1'b1;
        chk(hdr0 === 8'h5A && hdr1 === 8'hA5 && id0 === 8'h49 && id1 === 8'h53 && id2 === 8'h30 && id3 === 8'h34,
            "Live SPI CMD_INFO through Caravel pads returns 'IS04'");

        $display("=== CARAVEL WRAPPER TB: %0d/%0d PASSED ===", pass, pass + fail);
        if (fail != 0) $fatal(1, "Caravel wrapper TB failed!");
        $finish;
    end
endmodule
