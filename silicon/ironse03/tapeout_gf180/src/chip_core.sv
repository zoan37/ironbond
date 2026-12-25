// IronSE-03 (Rev 3.4 Triple-Mode) — wafer.space GF180MCU (1x1) Chip Core
// 100% Open-GDSII, Zero-CPU, Zero-Firmware, Standalone Post-Quantum Secure Element
//   - Mode 00 (Default):  32,768-bit Foundry PLFUSE + 1-bit VBAT supercap island
//   - Mode 01 (Optional): 64-bit Fail-Closed Inverted DIY Single-Poly EEPROM
//   - Mode 10 (Optional): 65,536-bit 3.3V Gate-Oxide Antifuse (179.5 yrs @ 1/day!)
//
// Pinout (wafer.space 1x1: 12 inputs, 40 bidirs, 2 analog asig_5p0 pads):
//   clk_PAD        : 10-12.5 MHz system clock (signed off 3.0V-5.5V all 6 corners)
//   rst_n_PAD      : Active-low hardware reset (Schmitt + PD; 2-FF synchronized)
//   input_PAD[0]   : spi_cs_n      (SPI Mode-0 CS#, internal PU)
//   input_PAD[1]   : spi_sck       (SPI Mode-0 SCK, internal PD)
//   input_PAD[2]   : spi_mosi      (SPI Mode-0 MOSI, internal PD)
//   input_PAD[3]   : vbat_rst_n    (Supercap VBAT POR supervisor, fail-closed PD + 2-FF sync!)
//   input_PAD[4]   : tamper_in     (External active-high tamper mesh, internal PD)
//   input_PAD[5]   : fault_inject  (Bench fault-injection trigger, internal PD)
//   input_PAD[6]   : ee_test_en    (Pre-lock DIY EEPROM probe enable, internal PD)
//   input_PAD[11:7]: ee_test_addr[4:0] (Pre-lock DIY EEPROM cell address, internal PD)
//   bidir_PAD[0]   : spi_miso      (True High-Z when CS#=1, fast slew)
//   bidir_PAD[1]   : irq_resp_ready
//   bidir_PAD[2]   : paired_lock_out
//   bidir_PAD[3]   : mode_eeprom_out
//   bidir_PAD[4]   : mode_antifuse_out
//   bidir_PAD[5]   : puf_ok_out
//   bidir_PAD[6]   : provisioned
//   bidir_PAD[7]   : unlocked
//   bidir_PAD[8]   : locked
//   bidir_PAD[9]   : session_active
//   bidir_PAD[10]  : tamper_alarm
//   bidir_PAD[11]  : ee_test_sense
//   bidir_PAD[12]  : heartbeat (clk / 2^23)
//   bidir_PAD[13]  : ro_mon_out (25-stage RO / 1024 bench monitor)
//   analog_PAD[0]  : VPROG_5V (5V PLFUSE supply, native asig_5p0)
//   analog_PAD[1]  : VBAT_SUPCAP / V_HV_PROG analog pad (native asig_5p0)

`default_nettype none

module chip_core #(
    parameter NUM_INPUT_PADS = 12,
    parameter NUM_BIDIR_PADS = 40,
    parameter NUM_ANALOG_PADS = 2
) (
`ifdef USE_POWER_PINS
    inout  wire VDD,
    inout  wire VSS,
`ifdef WAVE16_SHUTTLE
    inout  wire VBAT,
`endif
`endif
    input  wire clk,
    input  wire rst_n,

    input  wire [NUM_INPUT_PADS-1:0]  input_in,
    output wire [NUM_INPUT_PADS-1:0]  input_pu,
    output wire [NUM_INPUT_PADS-1:0]  input_pd,

    input  wire [NUM_BIDIR_PADS-1:0]  bidir_in,
    output wire [NUM_BIDIR_PADS-1:0]  bidir_out,
    output wire [NUM_BIDIR_PADS-1:0]  bidir_oe,
    output wire [NUM_BIDIR_PADS-1:0]  bidir_cs,
    output wire [NUM_BIDIR_PADS-1:0]  bidir_sl,
    output wire [NUM_BIDIR_PADS-1:0]  bidir_ie,
    output wire [NUM_BIDIR_PADS-1:0]  bidir_pu,
    output wire [NUM_BIDIR_PADS-1:0]  bidir_pd
`ifndef WAVE16_SHUTTLE
    ,inout  wire [NUM_ANALOG_PADS-1:0] analog
`endif
);
    // 2-FF Async-Assert, Sync-Deassert Reset Synchronizer (VDD POR)
    (* keep = "true" *) reg [1:0] rst_sync;
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) rst_sync <= 2'b00;
        else        rst_sync <= {rst_sync[0], 1'b1};
    end
    wire rst_n_sync = rst_sync[1];

    // Audit P0-5 / P2-1 FIX: Fail-closed pull-down on vbat_rst_n (input_PAD[3]) + 2-FF async-assert synchronizer!
    // Only [0]=spi_cs_n uses internal PU; all other inputs (including vbat_rst_n) fail-closed with internal PD.
    assign input_pu = 12'b0000_0000_0001;
    assign input_pd = 12'b1111_1111_1110;

    wire       spi_cs_n_in     = input_in[0];
    wire       spi_sck_in      = input_in[1];
    wire       spi_mosi_in     = input_in[2];
    wire       vbat_rst_n_raw  = input_in[3];
    (* keep = "true" *) reg [1:0] vbat_rst_sync;
    always @(posedge clk or negedge vbat_rst_n_raw) begin
        if (!vbat_rst_n_raw) vbat_rst_sync <= 2'b00;
        else                 vbat_rst_sync <= {vbat_rst_sync[0], 1'b1};
    end
    wire       vbat_rst_n_in   = vbat_rst_sync[1];
    wire       tamper_in       = input_in[4];
    wire       fault_inject_in = input_in[5];
    wire       ee_test_en_in   = input_in[6];
    wire [5:0] ee_test_addr_in = {1'b0, input_in[11:7]};

    // Active Metal5 PRNG Tamper Shield Loopback (4 independent channels!)
    // Anchored through keep buffers so post-route Metal5 serpentine mesh wraps the entire core!
    wire [3:0] m5_shield_tx;
    wire [3:0] m5_shield_rx;
    genvar sh;
    generate
        for (sh = 0; sh < 4; sh = sh + 1) begin : gen_m5_shield_loop
            (* keep = "true", dont_touch = "true" *) gf180mcu_fd_sc_mcu7t5v0__buf_4 u_m5_drv (
                .I (m5_shield_tx[sh]),
                .Z (m5_shield_rx[sh])
            );
        end
    endgenerate

    wire spi_miso_int, irq_resp_ready;
    wire paired_lock_out, mode_eeprom_out, mode_antifuse_out, puf_ok_out;
    wire provisioned, unlocked, locked, session_active, tamper_alarm, ee_test_sense;

    ironse03_top #(
        .FUSE_BITS (32768),
        .AF_BITS   (65536)
    ) u_ironse03 (
        .clk               (clk),
        .rst_n             (rst_n_sync),
        .vbat_rst_n        (vbat_rst_n_in),
        .spi_sck           (spi_sck_in),
        .spi_mosi          (spi_mosi_in),
        .spi_miso          (spi_miso_int),
        .spi_cs_n          (spi_cs_n_in),
        .irq_resp_ready    (irq_resp_ready),
        .tamper_in         (tamper_in),
        .fault_inject      (fault_inject_in),
        .m5_shield_rx      (m5_shield_rx),
        .m5_shield_tx      (m5_shield_tx),
        .paired_lock_out   (paired_lock_out),
        .mode_eeprom_out   (mode_eeprom_out),
        .mode_antifuse_out (mode_antifuse_out),
        .puf_ok_out        (puf_ok_out),
        .provisioned       (provisioned),
        .unlocked          (unlocked),
        .locked            (locked),
        .session_active    (session_active),
        .tamper_alarm      (tamper_alarm),
        .ee_test_en        (ee_test_en_in),
        .ee_test_addr      (ee_test_addr_in),
        .ee_test_sense     (ee_test_sense)
    );

    // Bench Diagnostics: Heartbeat + 25-Stage RO / 1024 Frequency Monitor
    reg [22:0] hb_cnt;
    reg        ro_mon_clr_n_q, ro_mon_run_q;
    always @(posedge clk) begin
        if (!rst_n_sync || tamper_alarm) begin
            hb_cnt         <= 23'd0;
            ro_mon_clr_n_q <= 1'b0;
            ro_mon_run_q   <= 1'b0;
        end else begin
            hb_cnt         <= hb_cnt + 23'd1;
            ro_mon_clr_n_q <= 1'b1;
            ro_mon_run_q   <= ro_mon_clr_n_q;
        end
    end

    wire ro_mon_raw;
    ironse02_ro_ring #(.STAGES(25)) u_ro_mon (
        .en      (ro_mon_run_q),
        .osc_out (ro_mon_raw)
    );
    wire [9:0] ro_mon_div;
    ironse02_tff_async u_rm0 (.clk_in(ro_mon_raw), .rst_n(ro_mon_clr_n_q), .q(ro_mon_div[0]));
    genvar m;
    generate
        for (m = 1; m < 10; m = m + 1) begin : gen_rmon
            ironse02_tff_async u_rm (.clk_in(~ro_mon_div[m-1]), .rst_n(ro_mon_clr_n_q), .q(ro_mon_div[m]));
        end
    endgenerate

    // Bidirectional Pad Muxing
    wire [NUM_BIDIR_PADS-1:0] out_bus;
    wire [NUM_BIDIR_PADS-1:0] oe_bus;
    wire [NUM_BIDIR_PADS-1:0] ie_bus;
    wire [NUM_BIDIR_PADS-1:0] cs_bus;
    wire [NUM_BIDIR_PADS-1:0] sl_bus;
    wire [NUM_BIDIR_PADS-1:0] pd_bus;

    assign out_bus[0]  = spi_miso_int;
    assign out_bus[1]  = irq_resp_ready;
    assign out_bus[2]  = paired_lock_out;
    assign out_bus[3]  = mode_eeprom_out;
    assign out_bus[4]  = mode_antifuse_out;
    assign out_bus[5]  = puf_ok_out;
    assign out_bus[6]  = provisioned;
    assign out_bus[7]  = unlocked;
    assign out_bus[8]  = locked;
    assign out_bus[9]  = session_active;
    assign out_bus[10] = tamper_alarm;
    assign out_bus[11] = ee_test_sense;
    assign out_bus[12] = hb_cnt[22];
    assign out_bus[13] = ro_mon_div[9];
    assign out_bus[NUM_BIDIR_PADS-1:14] = {(NUM_BIDIR_PADS-14){1'b0}};

    assign oe_bus[0]  = (~spi_cs_n_in) & rst_n_sync; // True High-Z SPI MISO
    assign oe_bus[13:1] = 13'h1FFF;
    assign oe_bus[NUM_BIDIR_PADS-1:14] = {(NUM_BIDIR_PADS-14){1'b0}};

    assign ie_bus = {NUM_BIDIR_PADS{1'b0}};
    assign cs_bus = {NUM_BIDIR_PADS{1'b0}};
    assign sl_bus[0] = 1'b0; // Fast slew on SPI MISO
    assign sl_bus[13:1] = 13'h1FFF; // Slow slew on status outputs
    assign sl_bus[NUM_BIDIR_PADS-1:14] = {(NUM_BIDIR_PADS-14){1'b0}};
    assign pd_bus[13:0] = 14'd0;
    assign pd_bus[NUM_BIDIR_PADS-1:14] = {(NUM_BIDIR_PADS-14){1'b1}}; // Safe PD on unused pads

    assign bidir_out = out_bus;
    assign bidir_oe  = oe_bus;
    assign bidir_ie  = ie_bus;
    assign bidir_cs  = cs_bus;
    assign bidir_sl  = sl_bus;
    assign bidir_pu  = {NUM_BIDIR_PADS{1'b0}};
    assign bidir_pd  = pd_bus;

    wire _unused_ok = &{1'b0, bidir_in};
endmodule

`default_nettype wire
