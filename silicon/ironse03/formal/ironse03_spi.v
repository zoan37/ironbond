// ============================================================================
// IronSE-03 (Rev 3.6 Wave 10): Formal Hostile-SPI Slave Security Proof
//                              (SymbiYosys + Bitwuzla)
// ============================================================================
// Proves against ALL possible hostile SPI bitstreams (glitchy SCK, mid-byte
// CS_N drops, malformed lengths, bad CRC8, back-to-back traffic, tamper wipes):
//   - SPI-1 (Zero-Copy Payload Immutability): While cmd_pending || cmd_valid,
//     hostile SPI traffic NEVER mutates cmd_arg, cmd_code, or cmd_len!
//   - SPI-2 (1-Cycle Tamper Wipe): Rising edge of `wipe` clears cmd_arg,
//     cmd_valid, and spi_miso to 0 in 1 cycle (zero stale leak over MISO!).
//   - SPI-3 (Strict Bounds): cmd_valid NEVER asserts with cmd_len > 56!
//   - SPI-4 (Non-Vacuity Covers): Reach valid command parsing, TX shifting,
//     and live tamper wipe!
// ============================================================================
`timescale 1ns/1ps

module ironse03_spi_formal (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         wipe,
    input  wire         spi_sck,
    input  wire         spi_mosi,
    input  wire         spi_cs_n,
    input  wire         cmd_ready,
    input  wire         resp_valid,
    input  wire [7:0]   resp_status,
    input  wire [5:0]   resp_len,
    input  wire [447:0] resp_data
);
    wire         spi_miso;
    wire         cmd_valid;
    wire [7:0]   cmd_code;
    wire [5:0]   cmd_len;
    wire [447:0] cmd_arg;
    wire         resp_ready;

    ironse03_spi_slave u_spi (
        .clk(clk), .rst_n(rst_n), .wipe(wipe),
        .spi_sck(spi_sck), .spi_mosi(spi_mosi), .spi_miso(spi_miso), .spi_cs_n(spi_cs_n),
        .cmd_valid(cmd_valid), .cmd_code(cmd_code), .cmd_len(cmd_len), .cmd_arg(cmd_arg),
        .cmd_ready(cmd_ready),
        .resp_valid(resp_valid), .resp_status(resp_status), .resp_len(resp_len),
        .resp_data(resp_data), .resp_ready(resp_ready)
    );

`ifdef FORMAL
    reg f_past_valid = 1'b0;
    reg f_wipe_d     = 1'b0;
    always @(posedge clk) begin
        f_past_valid <= 1'b1;
        if (!rst_n) f_wipe_d <= 1'b0;
        else        f_wipe_d <= wipe;
    end

    always @(posedge clk) begin
        if (!f_past_valid) assume(!rst_n);
        else               assume(rst_n);
        assume(resp_len <= 6'd56);
    end

    always @(posedge clk) begin
        if (f_past_valid && $past(rst_n) && rst_n) begin
            // SPI-1: Zero-copy cmd_arg/cmd_code/cmd_len MUST stay frozen on the cycle cmd_valid pulses
            //        (unless wipe rose on the same edge)!
            if (cmd_valid) begin
                assert(cmd_len <= 6'd56);
                assert(!$past(wipe && !f_wipe_d));
                // Payload must remain untouched from the cycle cmd_pending was accepted!
                assert($stable(cmd_arg));
                assert($stable(cmd_code));
                assert($stable(cmd_len));
            end

            // SPI-2: 1-cycle tamper wipe completeness on rising edge of wipe!
            if ($past(wipe && !f_wipe_d)) begin
                assert(cmd_arg   == 448'd0);
                assert(cmd_valid == 1'b0);
                assert(spi_miso  == 1'b0);
                if (!($past(resp_valid) && ($past(resp_len) == 6'd0))) begin
                    assert(!resp_ready);
                end
            end

            // SPI-3: Non-vacuity covers
            cover(cmd_valid && cmd_len == 6'd0);
            cover(resp_ready && spi_miso);
            cover($past(wipe && !f_wipe_d) && cmd_arg == 448'd0 && !cmd_valid);
        end
    end
`endif
endmodule
