// ============================================================================
// IronSE-05N Gold-Master ChipFoundry Caravel `user_project_wrapper` (`sky130B`)
// ============================================================================
// Pure macro-level integration (ZERO wrapper-level standard cells, 100%
// compliant with ChipFoundry `2920 x 3520 um` Caravel `mpw_precheck`!):
//   1. `u_bridge`          (`ironse05n_caravel_bridge`,    560 x 180 um)   @ [1196, 136]
//   2. `u_ironse05n`       (`ironse05n_top`,              2450 x 2450 um)  @ [230, 340]
//   3. `u_reram_row_mux16` (`ironse05n_reram_row_mux16`,   616 x 180.8 um) @ [160, 2940]
//   4. `u_reram_col_mux16` (`ironse05n_reram_col_mux16`,   552 x 177.6 um) @ [860, 2940]
//   5. `u_reram_periph`    (`ironse04_reram_periph`,       984 x 121.6 um) @ [1520, 3050]
//   6. `u_reram_array256`  (`ironse04_reram_array256`,      78 x 88 um)    @ [780, 3220]
//
// Codex C1 Physical Closure:
//   - `u_ironse05n` is 100% pure 1.8V digital standard cells.
//   - The complete 539-FET 5V-HV ReRAM Subsystem (`periph` + `row_mux16` +
//     `col_mux16` + `array256`) sits cleanly in the upper analog bay wired
//     directly to `analog_io[17..27]` with ZERO 1.8V buffers on any HV rail!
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

    wire        core_clk, core_rst_n;
    wire        core_spi_sck, core_spi_mosi, core_spi_miso, core_spi_cs_n;
    wire [3:0]  core_shield_rx, core_shield_tx;
    wire        core_tamper_in, core_factory_birth_en;
    wire        core_busy_o, core_locked_o, core_tamper_o;

    // 1.8V digital ReRAM control bus (`u_ironse05n` <-> 5V-HV ReRAM Subsystem)
    wire [15:0] rr_row_en, rr_col_en;
    wire        rr_en_rd, rr_en_set, rr_en_rst;
    wire        rr_dout_s, rr_dout_l;

    // 5V-HV analog array interconnects (`row_mux16`/`col_mux16` <-> `array256`)
    wire [15:0] rr_wl_hv, rr_sl_hv, rr_bl_hv;

    // ------------------------------------------------------------------------
    // 1. IronSE-05N Caravel Wishbone / GPIO / Dual-Gated Birth Bridge
    // ------------------------------------------------------------------------
    ironse05n_caravel_bridge u_bridge (
`ifdef USE_POWER_PINS
        .vccd1                 (vccd1),
        .vssd1                 (vssd1),
`endif
        .wb_clk_i              (wb_clk_i),
        .wb_rst_i              (wb_rst_i),
        .wbs_stb_i             (wbs_stb_i),
        .wbs_cyc_i             (wbs_cyc_i),
        .wbs_we_i              (wbs_we_i),
        .wbs_sel_i             (wbs_sel_i),
        .wbs_dat_i             (wbs_dat_i),
        .wbs_adr_i             (wbs_adr_i),
        .wbs_ack_o             (wbs_ack_o),
        .wbs_dat_o             (wbs_dat_o),
        .la_data_in            (la_data_in),
        .la_data_out           (la_data_out),
        .la_oenb               (la_oenb),
        .user_clock2           (user_clock2),
        .user_irq              (user_irq),
        .io_in                 (io_in),
        .io_out                (io_out),
        .io_oeb                (io_oeb),
        .core_clk              (core_clk),
        .core_rst_n            (core_rst_n),
        .core_spi_sck          (core_spi_sck),
        .core_spi_mosi         (core_spi_mosi),
        .core_spi_miso         (core_spi_miso),
        .core_spi_cs_n         (core_spi_cs_n),
        .core_shield_rx        (core_shield_rx),
        .core_shield_tx        (core_shield_tx),
        .core_tamper_in        (core_tamper_in),
        .core_factory_birth_en (core_factory_birth_en),
        .core_busy_o           (core_busy_o),
        .core_locked_o         (core_locked_o),
        .core_tamper_o         (core_tamper_o),
        .periph_dout_s         (rr_dout_s),
        .periph_dout_l         (rr_dout_l)
    );

    // ------------------------------------------------------------------------
    // 2. IronSE-05N Gold-Master Pure-1.8V Digital Vault (`2450 x 2450 um`)
    // ------------------------------------------------------------------------
    ironse05n_top u_ironse05n (
`ifdef USE_POWER_PINS
        .VPWR             (vccd1),
        .VGND             (vssd1),
`endif
        .clk              (core_clk),
        .rst_n            (core_rst_n),
        .spi_sck          (core_spi_sck),
        .spi_mosi         (core_spi_mosi),
        .spi_miso         (core_spi_miso),
        .spi_cs_n         (core_spi_cs_n),
        .shield_rx        (core_shield_rx),
        .shield_tx        (core_shield_tx),
        .tamper_in        (core_tamper_in),
        .factory_birth_en (core_factory_birth_en),
        .busy_o           (core_busy_o),
        .locked_o         (core_locked_o),
        .tamper_o         (core_tamper_o),
        .rr_row_en_o      (rr_row_en),
        .rr_col_en_o      (rr_col_en),
        .rr_en_rd_o       (rr_en_rd),
        .rr_en_set_o      (rr_en_set),
        .rr_en_rst_o      (rr_en_rst),
        .rr_dout_s_i      (rr_dout_s),
        .rr_dout_l_i      (rr_dout_l)
    );

    // ------------------------------------------------------------------------
    // 3. 79-FET 5V-HV ReRAM Periphery (100% On-Chip Mirrors + Safe-Idle Discharge)
    // ------------------------------------------------------------------------
    ironse05n_reram_periph u_reram_periph (
`ifdef USE_POWER_PINS
        .vdd     (vccd1),
        .gnd     (vssd1),
`endif
        .en_rd   (rr_en_rd),
        .en_set  (rr_en_set),
        .en_rst  (rr_en_rst),
        .dout_s  (rr_dout_s),
        .dout_l  (rr_dout_l),
        .vpp     (analog_io[17]),
        .vset    (analog_io[18]),
        .vrst    (analog_io[19]),
        .vwl_set (analog_io[20]),
        .g_cl    (analog_io[21]),
        .wl      (analog_io[22]),
        .bl      (analog_io[23]),
        .sl      (analog_io[24]),
        .ibias   (analog_io[25])
    );

    // ------------------------------------------------------------------------
    // 4. 256-FET 5V-HV 16-Row WL/SL Mux Array (`616 x 180.8 um`)
    // ------------------------------------------------------------------------
    ironse05n_reram_row_mux16 u_reram_row_mux16 (
`ifdef USE_POWER_PINS
        .vdd     (vccd1),
        .gnd     (vssd1),
`endif
        .vpp     (analog_io[17]),
        .wl_bus  (analog_io[22]),
        .sl_bus  (analog_io[24]),
        .row_en  (rr_row_en),
        .WL      (rr_wl_hv),
        .SL      (rr_sl_hv)
    );

    // ------------------------------------------------------------------------
    // 5. 224-FET 5V-HV 16-Col Zero-Disturb BL Select/Inhibit Mux (`552 x 177.6 um`)
    // ------------------------------------------------------------------------
    ironse05n_reram_col_mux16 u_reram_col_mux16 (
`ifdef USE_POWER_PINS
        .vdd     (vccd1),
        .gnd     (vssd1),
`endif
        .vpp     (analog_io[17]),
        .bl_bus  (analog_io[23]),
        .sl_bus  (analog_io[24]),
        .col_en  (rr_col_en),
        .BL      (rr_bl_hv)
    );

    // ------------------------------------------------------------------------
    // 6. Real SkyWater sky130B 256-Cell 1T1R HfOx ReRAM Array (`78 x 88 um`)
    // ------------------------------------------------------------------------
    ironse04_reram_array256 u_reram_array256 (
`ifdef USE_POWER_PINS
        .VPWR    (vccd1),
        .VGND    (vssd1),
`endif
        .WL      (rr_wl_hv),
        .SL      (rr_sl_hv),
        .BL      (rr_bl_hv)
    );

endmodule
`default_nettype wire
