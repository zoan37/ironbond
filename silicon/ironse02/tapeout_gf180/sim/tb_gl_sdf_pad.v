// IronSE-02 Rev 2.4 — Fast Real-SDF Post-Route Bondpad Smoke Verification
// Exercises final/nl/chip_top.nl.v + official GF180MCU PDK IO/SC cells + REAL extracted SDF
// strictly through external wafer.space bondpads at the 13.33 MHz (75 ns) signoff clock!
`timescale 1ns/1ps

module tb_gl_sdf_pad;
    localparam integer NUM_INPUT_PADS  = 4;
    localparam integer NUM_BIDIR_PADS  = 46;
    localparam integer NUM_ANALOG_PADS = 4;

    // 13.33 MHz signoff clock (75 ns period, 37.5 ns half-period)
    reg clk_drv = 1'b0;
    always #37.5 clk_drv = ~clk_drv;

    reg        rst_n_drv     = 1'b0;
    reg        spi_cs_n_drv  = 1'b1;
    reg        spi_sck_drv   = 1'b0;
    reg        spi_mosi_drv  = 1'b0;
    reg        canary_en_drv = 1'b1;
    reg        fault_inj_drv = 1'b0;
    reg [7:0]  tamper_drv    = 8'd0;
    reg [7:0]  strap_drv     = 8'd0;
    reg        puf_byp_drv   = 1'b0; // ZERO bypass: real 32-RO 3-vote PUF + real 8-RO TRNG!

    wire clk_PAD   = clk_drv;
    wire rst_n_PAD = rst_n_drv;
    wire [NUM_INPUT_PADS-1:0]  input_PAD = {canary_en_drv, spi_mosi_drv, spi_sck_drv, spi_cs_n_drv};
    wire [NUM_BIDIR_PADS-1:0]  bidir_PAD;
    wire [NUM_ANALOG_PADS-1:0] analog_PAD;

    assign bidir_PAD[18]    = fault_inj_drv;
    assign bidir_PAD[26:19] = tamper_drv;
    assign bidir_PAD[34:27] = strap_drv;
    assign bidir_PAD[35]    = puf_byp_drv;

    wire       pad_miso      = bidir_PAD[0];
    wire       pad_trng_ok   = bidir_PAD[1];
    wire       pad_tamper    = bidir_PAD[6];
    wire       pad_canary    = bidir_PAD[7];
    wire       pad_puf_rdy   = bidir_PAD[8];
    wire       pad_trng_rdy  = bidir_PAD[9];
    wire       pad_cmd_rdy   = bidir_PAD[10];
    wire       pad_ls_fault  = bidir_PAD[11];
    wire       pad_resp_rdy  = bidir_PAD[36];

    chip_top dut (
        .clk_PAD    (clk_PAD),
        .rst_n_PAD  (rst_n_PAD),
        .input_PAD  (input_PAD),
        .bidir_PAD  (bidir_PAD),
        .analog_PAD (analog_PAD)
    );

`ifdef SDF_FILE
    initial begin
        $display("[SDF-GL] Annotating real extracted SDF: %s", `SDF_FILE);
        $sdf_annotate(`SDF_FILE, dut);
        $fflush;
    end
`endif

    integer fails = 0;
    task check;
        input cond;
        input [511:0] msg;
        begin
            if (cond) $display("PASS: %0s", msg);
            else begin
                $display("FAIL: %0s", msg);
                fails = fails + 1;
            end
            $fflush;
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

    task spi_xfer_byte;
        input  [7:0] tx_b;
        output [7:0] rx_b;
        integer bit_i;
        begin
            rx_b = 8'd0;
            for (bit_i = 7; bit_i >= 0; bit_i = bit_i - 1) begin
                spi_mosi_drv = tx_b[bit_i];
                #450; // 6 core clocks half-period (~1.1 MHz SCK)
                spi_sck_drv = 1'b1;
                #5;
                rx_b[bit_i] = pad_miso;
                #445;
                spi_sck_drv = 1'b0;
            end
        end
    endtask

    reg [7:0]   rx_status, rx_len;
    reg [447:0] rx_data;
    reg         rx_crc_ok, rx_hdr_ok;

    task spi_cmd;
        input [7:0] op;
        integer i, tries;
        reg [7:0] crc, b_in, b0, b1, calc_crc;
        begin
            spi_cs_n_drv = 1'b0;
            #400;
            spi_xfer_byte(8'hA5, b_in);
            spi_xfer_byte(8'h5A, b_in);
            spi_xfer_byte(op, b_in);
            crc = crc8_step(8'h00, op);
            spi_xfer_byte(8'h00, b_in);
            crc = crc8_step(crc, 8'h00);
            spi_xfer_byte(crc, b_in);
            #150;
            spi_cs_n_drv = 1'b1;

            tries = 0;
            while (!pad_resp_rdy && tries < 20000) begin
                @(posedge clk_drv);
                tries = tries + 1;
            end
            repeat (6) @(posedge clk_drv);

            spi_cs_n_drv = 1'b0;
            #300;
            spi_xfer_byte(8'h00, b0);
            spi_xfer_byte(8'h00, b1);
            rx_hdr_ok = (b0 === 8'h5A && b1 === 8'hA5);
            rx_status = 8'hFF; rx_len = 8'h00; rx_data = 448'd0; rx_crc_ok = 1'b0;
            if (rx_hdr_ok) begin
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
                rx_crc_ok = (b_in === calc_crc);
            end
            #200;
            spi_cs_n_drv = 1'b1;
            #400;
        end
    endtask

    integer cyc;
    reg [255:0] rnd1, rnd2;

    initial begin
        $display("=== IronSE-02 Rev 2.4 POST-ROUTE GATE-LEVEL BONDPAD VERIFICATION ===");
        $fflush;
        #500;
        check(pad_miso === 1'bz, "MISO bondpad is true High-Z (1'bz) in reset with CS_N=1");

        // Mid-cycle async reset release
        #18;
        rst_n_drv = 1'b1;
        repeat (20) @(posedge clk_drv);
        check(pad_miso === 1'bz, "MISO bondpad stays High-Z (1'bz) after reset when CS_N=1");
        check(pad_tamper === 1'b0 && pad_ls_fault === 1'b0, "No false tamper or lockstep fault at boot");

        // Wait for real oscillating 32-RO 3-vote PUF + 8-RO TRNG (~50,400 clks = 3.78 ms on real silicon)
        cyc = 0;
        while ((!pad_puf_rdy || !pad_trng_rdy || !pad_cmd_rdy) && cyc < 60000) begin
            @(posedge clk_drv);
            cyc = cyc + 1;
            if ((cyc % 10000) == 0) begin
                $display("[BOOT] cyc=%0d puf_rdy=%b trng_rdy=%b cmd_rdy=%b trng_ok=%b tamp=%b",
                         cyc, pad_puf_rdy, pad_trng_rdy, pad_cmd_rdy, pad_trng_ok, pad_tamper);
                $fflush;
            end
        end
        $display("[INFO] Booted real PUF+TRNG in %0d clks (puf_rdy=%b trng_rdy=%b trng_ok=%b cmd_rdy=%b canary=%b)",
                 cyc, pad_puf_rdy, pad_trng_rdy, pad_trng_ok, pad_cmd_rdy, pad_canary);
        $fflush;
        check(pad_puf_rdy === 1'b1 && pad_trng_rdy === 1'b1 && pad_cmd_rdy === 1'b1,
              "Real gate-level 32-RO PUF + 8-RO TRNG booted cleanly (~50.4k clks)");

        // Test 1: CMD_INFO (0x01) through bondpads
        spi_cmd(8'h01);
        $display("[INFO] CMD_INFO: hdr=%b status=0x%02x len=%0d crc_ok=%b magic=\"%s\"",
                 rx_hdr_ok, rx_status, rx_len, rx_crc_ok, rx_data[447:384]);
        $fflush;
        check(rx_hdr_ok && rx_crc_ok && rx_status === 8'h00 && rx_data[447:384] === "IRONSE02",
              "SPI bondpad CMD_INFO returned 0x5A/0xA5 + valid CRC8 + magic IRONSE02");
        check(pad_miso === 1'bz, "MISO bondpad returned to High-Z (1'bz) after CS_N=1");

        // Test 2: CMD_RANDOM (0x02) x2 from real oscillating TRNG ROs
        spi_cmd(8'h02);
        rnd1 = rx_data[447:192];
        check(rx_hdr_ok && rx_crc_ok && rx_status === 8'h00 && rx_len === 8'd32 && rnd1 !== 256'd0,
              "CMD_RANDOM #1 returned 32 non-zero hardware entropy bytes");
        spi_cmd(8'h02);
        rnd2 = rx_data[447:192];
        check(rx_hdr_ok && rx_crc_ok && rx_status === 8'h00 && rnd2 !== rnd1,
              "CMD_RANDOM #2 returned fresh distinct hardware entropy");

        // Test 3a: Short 4-clk crosstalk spike on bidir_PAD[18] MUST be rejected by 8-clk debouncer!
        fault_inj_drv = 1'b1;
        repeat (4) @(posedge clk_drv);
        fault_inj_drv = 1'b0;
        repeat (4) @(posedge clk_drv);
        check(pad_tamper === 1'b0, "4-clk crosstalk spike on bidir_PAD[18] cleanly rejected by debouncer");

        // Test 3b: Sustained 14-clk fault_inject on bidir_PAD[18] -> S_TAMPER -> CMD_INFO still readable!
        fault_inj_drv = 1'b1;
        repeat (14) @(posedge clk_drv);
        fault_inj_drv = 1'b0;
        repeat (4) @(posedge clk_drv);
        check(pad_tamper === 1'b1, "Sustained 14-clk fault_inject on bidir_PAD[18] tripped S_TAMPER");

        spi_cmd(8'h01);
        $display("[INFO] S_TAMPER CMD_INFO: hdr=%b status=0x%02x crc_ok=%b", rx_hdr_ok, rx_status, rx_crc_ok);
        $fflush;
        check(rx_hdr_ok && rx_crc_ok && rx_status === 8'h00,
              "SPI CMD_INFO stays readable in S_TAMPER with valid CRC8");
        spi_cmd(8'h02);
        $display("[INFO] S_TAMPER CMD_RANDOM: hdr=%b status=0x%02x crc_ok=%b", rx_hdr_ok, rx_status, rx_crc_ok);
        $fflush;
        check(rx_hdr_ok && rx_crc_ok && rx_status === 8'h03,
              "Crypto CMD_RANDOM in S_TAMPER properly rejected with ST_TAMPERED (0x03)");

        // Test 4: Clean rst_n recovery
        rst_n_drv = 1'b0;
        repeat (8) @(posedge clk_drv);
        rst_n_drv = 1'b1;
        repeat (10) @(posedge clk_drv);
        check(pad_tamper === 1'b0 && pad_ls_fault === 1'b0, "Clean rst_n_PAD recovery cleared S_TAMPER");

        $display("===================================================================");
        if (fails == 0)
            $display(" ALL POST-ROUTE GATE-LEVEL BONDPAD TESTS PASSED (0 FAILS)!");
        else
            $display(" GATE-LEVEL BONDPAD VERIFICATION FAILED (%0d fails)", fails);
        $display("===================================================================");
        $fflush;
        $finish;
    end
endmodule
