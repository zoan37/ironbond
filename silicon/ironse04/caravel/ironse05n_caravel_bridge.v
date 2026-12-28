// ============================================================================
// IronSE-05N Caravel Integration Bridge (`ironse05n_caravel_bridge`, sky130B)
// ============================================================================
// Hardened digital glue macro (`560 x 180 um`) sitting inside ChipFoundry's
// Caravel `user_project_wrapper` (`2920 x 3520 um`) so `user_project_wrapper`
// stays 100% pure macro-to-pad wiring (ZERO wrapper stdcells, `mpw_precheck`
// compliant!):
//   - Wishbone Slave MMIO at `0x3000_0000`:
//       +0x00 (RO): Chip ID = `32'h4953_354E` ("IS5N"!)
//       +0x04 (RO): Live status `{27'd0, periph_dout_l, periph_dout_s, core_tamper_o, core_locked_o, core_busy_o}`
//   - Security Lockout: Caravel Mgmt-SoC CANNOT drive ReRAM HV enables directly;
//     ONLY `u_ironse05n`'s formally-proved `ironse05_reram_counter` owns the
//     1.8V -> 5V-HV ReRAM control bus (`rr_row_en`, `rr_col_en`, `rr_en_*`)!
//   - Dual-Gated One-Time Factory Birth Enable:
//       `core_factory_birth_en = la_data_in[31] & (~la_oenb[31]) & io_in[35] & io_in[36] & io_in[37]`
//   - Hardware interrupts `user_irq[2:0] = {core_tamper_o, core_locked_o, core_busy_o}`
// ============================================================================
`default_nettype none
`timescale 1ns/1ps

module ironse05n_caravel_bridge (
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

    // To/From `ironse05n_top` Core Macro
    output wire         core_clk,
    output wire         core_rst_n,
    output wire         core_spi_sck,
    output wire         core_spi_mosi,
    input  wire         core_spi_miso,
    output wire         core_spi_cs_n,
    output wire [3:0]   core_shield_rx,
    input  wire [3:0]   core_shield_tx,
    output wire         core_tamper_in,
    output wire         core_factory_birth_en,
    input  wire         core_busy_o,
    input  wire         core_locked_o,
    input  wire         core_tamper_o,

    // Read-only sense-amp telemetry from 5V-HV ReRAM periphery
    input  wire         periph_dout_s,
    input  wire         periph_dout_l
);
    wire _unused_ok = &{1'b0, la_oenb[127:32], la_oenb[30:0], la_data_in[127:32], la_data_in[30:0],
                        wbs_sel_i, wbs_dat_i, wbs_adr_i[31:8], wbs_adr_i[1:0],
                        io_in[4:0], io_in[12:9], io_in[34:18], user_clock2};

    assign core_clk   = wb_clk_i;
    assign core_rst_n = (~wb_rst_i) & io_in[5];

    assign core_spi_cs_n         = io_in[6];
    assign core_spi_sck          = io_in[7];
    assign core_spi_mosi         = io_in[8];
    assign core_tamper_in        = io_in[13];
    assign core_shield_rx        = io_in[17:14];
    assign core_factory_birth_en = la_data_in[31] & (~la_oenb[31]) & io_in[35] & io_in[36] & io_in[37];

    wire wb_valid = wbs_cyc_i && wbs_stb_i && (wbs_adr_i[31:16] == 16'h3000);

    // 2-FF synchronizers for asynchronous analog sense-amp telemetry (R2-H5 fix!)
    reg [1:0] ds_sync_q, dl_sync_q;
    wire      dout_s_sync = ds_sync_q[1];
    wire      dout_l_sync = dl_sync_q[1];

    always @(posedge wb_clk_i) begin
        if (wb_rst_i) begin
            wbs_ack_o <= 1'b0;
            wbs_dat_o <= 32'd0;
            ds_sync_q <= 2'b00;
            dl_sync_q <= 2'b00;
        end else begin
            ds_sync_q <= {ds_sync_q[0], periph_dout_s};
            dl_sync_q <= {dl_sync_q[0], periph_dout_l};
            wbs_ack_o <= 1'b0;
            if (wb_valid && !wbs_ack_o) begin
                wbs_ack_o <= 1'b1;
                if (!wbs_we_i) begin
                    case (wbs_adr_i[7:2])
                        6'd0:    wbs_dat_o <= 32'h4953_354E; // "IS5N"
                        6'd1:    wbs_dat_o <= {27'd0, dout_l_sync, dout_s_sync,
                                               core_tamper_o, core_locked_o, core_busy_o};
                        default: wbs_dat_o <= 32'd0;
                    endcase
                end
            end
        end
    end

    assign io_out = {
        14'd0,              // [37:24] inputs / analog HV pads
        periph_dout_l,      // [23]    ReRAM sense-amp loose out
        periph_dout_s,      // [22]    ReRAM sense-amp strict out
        core_shield_tx,     // [21:18] active met5 shield TX[3:0]
        5'd0,               // [17:13] shield_rx[3:0], tamper_in (inputs)
        core_tamper_o,      // [12]    tamper / glitch / TRNG-health / laser alarm
        core_locked_o,      // [11]    vault locked / ReRAM lockout
        core_busy_o,        // [10]    vault busy
        core_spi_miso,      // [9]     SPI MISO (100% IronNoise-CA encrypted!)
        9'd0                // [8:0]   SPI inputs + Caravel reserved [4:0]
    };

    assign io_oeb = {
        14'h3FFF,           // [37:24] inputs + analog HV pads -> Hi-Z (`1`)
        2'b00,              // [23:22] periph_dout_l, periph_dout_s -> OUTPUT (`0`)
        4'b0000,            // [21:18] shield_tx[3:0] -> OUTPUT (`0`)
        5'b11111,           // [17:13] shield_rx[3:0], tamper_in -> INPUT (`1`)
        4'b0000,            // [12:9]  tamper_o, locked_o, busy_o, spi_miso -> OUTPUT (`0`)
        9'h1FF              // [8:0]   spi inputs + reserved [4:0] -> INPUT (`1`)
    };

    assign user_irq = {core_tamper_o, core_locked_o, core_busy_o};
    assign la_data_out = {
        118'd0,
        periph_dout_l, periph_dout_s,
        core_shield_tx,
        core_tamper_o, core_locked_o, core_busy_o, core_spi_miso
    };

endmodule
`default_nettype wire
