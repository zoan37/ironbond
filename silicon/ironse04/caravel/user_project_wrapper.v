// ============================================================================
// IronSE-04 Production ChipFoundry Caravel `user_project_wrapper.v` (`sky130B`)
// ============================================================================
// Pure macro-level integration (ZERO wrapper-level standard cells, 100%
// compliant with ChipFoundry `2920 x 3520 um` Caravel `mpw_precheck`!):
//   1. `u_ironse04`     (`ironse04_top`,          2050 x 2050 um): Full IronSE-04
//                       post-quantum secure element (d=3 4-share IronPerm-640-ED3
//                       + 256-cell 1T1R ReRAM hard macro + 256-pair RO-PUF + BCH
//                       + dual-bank RO-TRNG + active shield + 5-wire SPI)
//   2. `u_reram_periph` (`ironse04_reram_periph`,  984 x 121.6 um): 59-FET 5V
//                       thick-oxide HV level shifters + WL/BL/SL drivers +
//                       dual-threshold fail-closed sense amp
//   3. `u_bridge`       (`ironse04_caravel_bridge`, 200 x 120 um): Wishbone MMIO
//                       + active-low reset + exact `io_oeb` + IRQ glue macro
// ============================================================================
`default_nettype none

module user_project_wrapper #(
    parameter BITS = 32
) (
`ifdef USE_POWER_PINS
    inout vdda1,
    inout vdda2,
    inout vssa1,
    inout vssa2,
    inout vccd1,
    inout vccd2,
    inout vssd1,
    inout vssd2,
`endif

    // Wishbone Slave ports (WB MI A)
    input  wire        wb_clk_i,
    input  wire        wb_rst_i,
    input  wire        wbs_stb_i,
    input  wire        wbs_cyc_i,
    input  wire        wbs_we_i,
    input  wire [3:0]  wbs_sel_i,
    input  wire [31:0] wbs_dat_i,
    input  wire [31:0] wbs_adr_i,
    output wire        wbs_ack_o,
    output wire [31:0] wbs_dat_o,

    // Logic Analyzer Signals
    input  wire [127:0] la_data_in,
    output wire [127:0] la_data_out,
    input  wire [127:0] la_oenb,

    // General Purpose IOs (38 MPRJ IO Pads)
    input  wire [`MPRJ_IO_PADS-1:0] io_in,
    output wire [`MPRJ_IO_PADS-1:0] io_out,
    output wire [`MPRJ_IO_PADS-1:0] io_oeb,

    // Direct Analog I/O (29 pads: analog_io[i] <-> mprj_io[i+7])
    inout  wire [`MPRJ_IO_PADS-10:0] analog_io,

    // Independent User Clock
    input  wire        user_clock2,

    // User Maskable Interrupt Signals
    output wire [2:0]  user_irq
);

    wire       core_clk, core_rst_n;
    wire       core_spi_sck, core_spi_mosi, core_spi_miso, core_spi_cs_n;
    wire [3:0] core_shield_rx, core_shield_tx;
    wire       core_tamper_in, core_busy_o, core_locked_o, core_tamper_o;
    wire       periph_en_rd, periph_en_set, periph_en_rst;
    wire       periph_dout_s, periph_dout_l;

    // ------------------------------------------------------------------------
    // 1. Caravel Wishbone / GPIO / Reset Glue Macro (`200 x 120 um`)
    // ------------------------------------------------------------------------
    ironse04_caravel_bridge u_bridge (
`ifdef USE_POWER_PINS
        .vccd1          (vccd1),
        .vssd1          (vssd1),
`endif
        .wb_clk_i       (wb_clk_i),
        .wb_rst_i       (wb_rst_i),
        .wbs_stb_i      (wbs_stb_i),
        .wbs_cyc_i      (wbs_cyc_i),
        .wbs_we_i       (wbs_we_i),
        .wbs_sel_i      (wbs_sel_i),
        .wbs_dat_i      (wbs_dat_i),
        .wbs_adr_i      (wbs_adr_i),
        .wbs_ack_o      (wbs_ack_o),
        .wbs_dat_o      (wbs_dat_o),
        .la_data_in     (la_data_in),
        .la_data_out    (la_data_out),
        .la_oenb        (la_oenb),
        .user_clock2    (user_clock2),
        .user_irq       (user_irq),
        .io_in          (io_in),
        .io_out         (io_out),
        .io_oeb         (io_oeb),
        .core_clk       (core_clk),
        .core_rst_n     (core_rst_n),
        .core_spi_sck   (core_spi_sck),
        .core_spi_mosi  (core_spi_mosi),
        .core_spi_miso  (core_spi_miso),
        .core_spi_cs_n  (core_spi_cs_n),
        .core_shield_rx (core_shield_rx),
        .core_shield_tx (core_shield_tx),
        .core_tamper_in (core_tamper_in),
        .core_busy_o    (core_busy_o),
        .core_locked_o  (core_locked_o),
        .core_tamper_o  (core_tamper_o),
        .periph_en_rd   (periph_en_rd),
        .periph_en_set  (periph_en_set),
        .periph_en_rst  (periph_en_rst),
        .periph_dout_s  (periph_dout_s),
        .periph_dout_l  (periph_dout_l)
    );

    // ------------------------------------------------------------------------
    // 2. IronSE-04 Post-Quantum Secure Element Core (`2050 x 2050 um`)
    // ------------------------------------------------------------------------
    ironse04_top u_ironse04 (
`ifdef USE_POWER_PINS
        .VPWR      (vccd1),
        .VGND      (vssd1),
`endif
        .clk       (core_clk),
        .rst_n     (core_rst_n),
        .spi_sck   (core_spi_sck),
        .spi_mosi  (core_spi_mosi),
        .spi_miso  (core_spi_miso),
        .spi_cs_n  (core_spi_cs_n),
        .shield_rx (core_shield_rx),
        .shield_tx (core_shield_tx),
        .tamper_in (core_tamper_in),
        .busy_o    (core_busy_o),
        .locked_o  (core_locked_o),
        .tamper_o  (core_tamper_o)
    );

    // ------------------------------------------------------------------------
    // 3. 59-FET 5V Thick-Oxide HV ReRAM Periphery Hard Macro (`984 x 121.6 um`)
    // ------------------------------------------------------------------------
    ironse04_reram_periph u_reram_periph (
`ifdef USE_POWER_PINS
        .vdd     (vccd1),
        .gnd     (vssd1),
`endif
        .en_rd   (periph_en_rd),
        .en_set  (periph_en_set),
        .en_rst  (periph_en_rst),
        .dout_s  (periph_dout_s),
        .dout_l  (periph_dout_l),
        .vpp     (analog_io[17]),
        .vset    (analog_io[18]),
        .vrst    (analog_io[19]),
        .vwl_set (analog_io[20]),
        .g_cl    (analog_io[21]),
        .wl      (analog_io[22]),
        .bl      (analog_io[23]),
        .sl      (analog_io[24]),
        .bl_sa   (analog_io[25]),
        .ns_cmp  (analog_io[26]),
        .nl_cmp  (analog_io[27])
    );

endmodule
`default_nettype wire
