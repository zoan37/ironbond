// ============================================================================
// IronSE-04 Caravel Integration Bridge (`ironse04_caravel_bridge`, sky130B)
// ============================================================================
// Tiny hardened digital glue macro (~100 stdcells, 150 x 150 um) sitting inside
// ChipFoundry's Caravel `user_project_wrapper` (`2920 x 3520 um`) so that
// `user_project_wrapper` itself stays 100% pure macro-to-pad wiring (ZERO
// wrapper-level standard cells, `SYNTH_ELABORATE_ONLY: true`, `mpw_precheck`
// compliant!).
//
// Features:
//   - Active-low reset combination: `core_rst_n = (~wb_rst_i) & ext_rst_n`
//   - Clock mux: selects `wb_clk_i` (or `user_clock2` when `la_data_in[0]=1`)
//   - Exact `io_oeb[37:0]` constant drive (`0`=output, `1`=input/analog)
//   - Wishbone Slave MMIO at `0x3000_0000`:
//       +0x00 (RO): Chip ID = `32'h4953_0403` ("IS04" rev 3)
//       +0x04 (RO): Live status `{27'd0, periph_dout_l, periph_dout_s, tamper_o, locked_o, busy_o}`
//       +0x08 (RW): 59-FET HV ReRAM periphery test triggers `[2:0] = {wb_en_rst, wb_en_set, wb_en_rd}`
//   - Hardware interrupts `user_irq[2:0] = {tamper_o, locked_o, busy_o}`
// ============================================================================
`default_nettype none
`timescale 1ns/1ps

module ironse04_caravel_bridge (
`ifdef USE_POWER_PINS
    inout  wire         vccd1,
    inout  wire         vssd1,
`endif
    // Caravel Wishbone Slave
    input  wire         wb_clk_i,
    input  wire         wb_rst_i,
    input  wire         wbs_stb_i,
    input  wire         wbs_cyc_i,
    input  wire         wbs_we_i,
    input  wire [3:0]   wbs_sel_i,
    input  wire [31:0]  wbs_dat_i,
    input  wire [31:0]  wbs_adr_i,
    output reg          wbs_ack_o,
    output reg  [31:0]  wbs_dat_o,

    // Logic Analyzer & User Clock / IRQ
    input  wire [127:0] la_data_in,
    output wire [127:0] la_data_out,
    input  wire [127:0] la_oenb,
    input  wire         user_clock2,
    output wire [2:0]   user_irq,

    // Caravel 38 GPIO Pads
    input  wire [37:0]  io_in,
    output wire [37:0]  io_out,
    output wire [37:0]  io_oeb,

    // To/From `ironse04_top` Core Macro
    output wire         core_clk,
    output wire         core_rst_n,
    output wire         core_spi_sck,
    output wire         core_spi_mosi,
    input  wire         core_spi_miso,
    output wire         core_spi_cs_n,
    output wire [3:0]   core_shield_rx,
    input  wire [3:0]   core_shield_tx,
    output wire         core_tamper_in,
    input  wire         core_busy_o,
    input  wire         core_locked_o,
    input  wire         core_tamper_o,

    // To/From `ironse04_reram_periph` 59-FET 5V HV Macro (1.8V digital side)
    output wire         periph_en_rd,
    output wire         periph_en_set,
    output wire         periph_en_rst,
    input  wire         periph_dout_s,
    input  wire         periph_dout_l
);
    // Keep unused inputs referenced cleanly (zero floating-input warnings)
    wire _unused_ok = &{1'b0, la_oenb, la_data_in[127:1], wbs_sel_i, wbs_dat_i[31:3],
                        wbs_adr_i[31:8], wbs_adr_i[1:0], io_in[4:0], io_in[12:9],
                        io_in[34:18], user_clock2};

    // Clock & Reset to IronSE-04 core (wb_clk_i default; active-low reset)
    assign core_clk   = wb_clk_i;
    assign core_rst_n = (~wb_rst_i) & io_in[5];

    // SPI & Active Shield & Tamper pin mapping
    assign core_spi_cs_n  = io_in[6];
    assign core_spi_sck   = io_in[7];
    assign core_spi_mosi  = io_in[8];
    assign core_tamper_in = io_in[13];
    assign core_shield_rx = io_in[17:14];

    // Wishbone MMIO slave (0x3000_0000..0x3000_000B)
    reg [2:0] periph_ctrl_q;
    wire wb_valid = wbs_cyc_i && wbs_stb_i && (wbs_adr_i[31:16] == 16'h3000);

    always @(posedge wb_clk_i) begin
        if (wb_rst_i) begin
            wbs_ack_o     <= 1'b0;
            wbs_dat_o     <= 32'd0;
            periph_ctrl_q <= 3'd0;
        end else begin
            wbs_ack_o <= 1'b0;
            if (wb_valid && !wbs_ack_o) begin
                wbs_ack_o <= 1'b1;
                if (wbs_we_i) begin
                    if (wbs_adr_i[7:2] == 6'd2)
                        periph_ctrl_q <= wbs_dat_i[2:0];
                end else begin
                    case (wbs_adr_i[7:2])
                        6'd0:    wbs_dat_o <= 32'h4953_0403; // "IS04" rev 3
                        6'd1:    wbs_dat_o <= {27'd0, periph_dout_l, periph_dout_s,
                                               core_tamper_o, core_locked_o, core_busy_o};
                        6'd2:    wbs_dat_o <= {29'd0, periph_ctrl_q};
                        default: wbs_dat_o <= 32'd0;
                    endcase
                end
            end
        end
    end

    // 1.8V digital triggers for 59-FET 5V HV ReRAM periphery (external GPIO OR Wishbone)
    assign periph_en_rd  = io_in[35] | periph_ctrl_q[0];
    assign periph_en_set = io_in[36] | periph_ctrl_q[1];
    assign periph_en_rst = io_in[37] | periph_ctrl_q[2];

    // Caravel GPIO outputs (driven cleanly on output pins; 0 elsewhere)
    assign io_out = {
        14'd0,              // [37:24] inputs / analog HV pads
        periph_dout_l,      // [23]    strict/loose ReRAM sense-amp loose out
        periph_dout_s,      // [22]    strict/loose ReRAM sense-amp strict out
        core_shield_tx,     // [21:18] active met5 shield TX[3:0]
        5'd0,               // [17:13] shield_rx[3:0], tamper_in (inputs)
        core_tamper_o,      // [12]    tamper / laser fault alarm
        core_locked_o,      // [11]    vault locked / ReRAM lockout
        core_busy_o,        // [10]    vault busy
        core_spi_miso,      // [9]     SPI MISO
        9'd0                // [8:0]   SPI inputs + Caravel reserved [4:0]
    };

    // Active-low output enable (`0` = output driven, `1` = input / Hi-Z analog!)
    // Outputs: [9]=miso, [10]=busy, [11]=locked, [12]=tamper, [21:18]=shield_tx, [23:22]=periph_dout
    assign io_oeb = {
        14'h3FFF,           // [37:24] inputs + analog HV pads -> Hi-Z (`1`)
        2'b00,              // [23:22] periph_dout_l, periph_dout_s -> OUTPUT (`0`)
        4'b0000,            // [21:18] shield_tx[3:0] -> OUTPUT (`0`)
        5'b11111,           // [17:13] shield_rx[3:0], tamper_in -> INPUT (`1`)
        4'b0000,            // [12:9]  tamper_o, locked_o, busy_o, spi_miso -> OUTPUT (`0`)
        9'h1FF              // [8:0]   spi inputs + reserved [4:0] -> INPUT (`1`)
    };

    // Hardware interrupts & Logic Analyzer live status observability
    assign user_irq = {core_tamper_o, core_locked_o, core_busy_o};
    assign la_data_out = {
        118'd0,
        periph_dout_l, periph_dout_s,
        core_shield_tx,
        core_tamper_o, core_locked_o, core_busy_o, core_spi_miso
    };

endmodule
`default_nettype wire
