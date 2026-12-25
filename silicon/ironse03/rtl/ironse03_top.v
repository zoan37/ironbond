// ============================================================================
// IronSE-03 (Rev 3.3 Triple-Mode): 100% Open-GDSII Standalone Secure Element
// ============================================================================
// Three permanently PAIRED_LOCK-selectable counter modes on ONE GF180MCU die:
//   - Mode 00 (Default):  16k/32k foundry-qualified PLFUSE + 1-bit VBAT island
//   - Mode 01 (Optional): 64-bit fail-closed inverted DIY single-poly EEPROM
//   - Mode 10 (Optional): 65,536-bit Gate-Oxide Antifuse (179.5 yrs @ 1/day!)
// ============================================================================
`timescale 1ns/1ps

module ironse03_top #(
    parameter integer FUSE_BITS = 32768, // Mode 00 PLFUSE (8192 / 16384 / 32768)
    parameter integer AF_BITS   = 65536  // Mode 10 Gate-Oxide Antifuse (65536 = 179.5 yrs!)
)(
    input  wire       clk,
    input  wire       rst_n,
    input  wire       vbat_rst_n,

    // Host SPI Mode-0 Interface
    input  wire       spi_sck,
    input  wire       spi_mosi,
    output wire       spi_miso,
    input  wire       spi_cs_n,
    output wire       irq_resp_ready,

    // Physical Security Pins
    input  wire       tamper_in,
    input  wire       fault_inject,
    input  wire [3:0] m5_shield_rx,
    output wire [3:0] m5_shield_tx,

    // Status Outputs
    output wire       paired_lock_out,
    output wire       mode_eeprom_out,
    output wire       mode_antifuse_out,
    output wire       puf_ok_out,
    output wire       provisioned,
    output wire       unlocked,
    output wire       locked,
    output wire       session_active,
    output wire       tamper_alarm,

    // Corner R&D Test Pad (64-bit DIY EEPROM probe, gated by ~paired_lock)
    input  wire       ee_test_en,
    input  wire [5:0] ee_test_addr,
    output wire       ee_test_sense

`ifdef SIMULATION
    ,input  wire [15:0] sim_puf_noise_mask
    ,input  wire [5:0]  sim_puf_flip_cnt
    ,input  wire        sim_nvm_clear
    ,input  wire        sim_efuse_dud
    ,input  wire        sim_efuse_soft_blow
    ,input  wire [7:0]  sim_laser_hit
    ,input  wire        sim_canary_bad
    ,input  wire        sim_ee_clear
    ,input  wire        sim_ee_leak_all
    ,input  wire        sim_ee_stuck_1
    ,input  wire        sim_af_clear
    ,input  wire        sim_af_dud
    ,input  wire        sim_af_weak_bd
`endif
);

    // P1-6 FIX: 2-FF synchronizers on external asynchronous tamper_in & fault_inject!
    reg [1:0] tamper_sync, fault_sync;
    always @(posedge clk) begin
        if (!rst_n) begin
            tamper_sync <= 2'b00;
            fault_sync  <= 2'b00;
        end else begin
            tamper_sync <= {tamper_sync[0], tamper_in};
            fault_sync  <= {fault_sync[0],  fault_inject};
        end
    end

    wire canary_alarm, tamper_any;
    ironse02_glitch_canary #(
        .WINDOW_CLKS(1024), .MIN_EDGES(4), .MAX_EDGES(1020)
    ) u_canary (
        .clk            (clk),
        .rst_n          (rst_n),
        .fault_inject   (fault_sync[1]),
        .tamper_analog  ({7'd0, tamper_sync[1]}),
`ifdef SIMULATION
        .canary_sim_bad (sim_canary_bad),
`else
        .canary_sim_bad (1'b0),
`endif
        .canary_alarm   (canary_alarm),
        .tamper_any     (tamper_any)
    );

    wire         trng_ready, trng_health_ok;
    wire [255:0] trng_pool;
    ironse02_ro_trng u_trng (
        .clk          (clk),
        .rst_n        (rst_n),
        .wipe         (tamper_alarm),
        .entropy_pool (trng_pool),
        .ready        (trng_ready),
        .health_ok    (trng_health_ok)
    );

    wire [7:0] nir_pd_alarm;
`ifdef WAVE16_SHUTTLE
    ironse03_nir_photodiode_array u_nir_pd (
        .pd_alarm_out (nir_pd_alarm)
    );
`else
    ironse03_nir_photodiode_array u_nir_pd (
        .clk          (clk),
        .rst_n        (rst_n),
`ifdef SIMULATION
        .sim_laser_hit(sim_laser_hit),
`endif
        .pd_alarm_out (nir_pd_alarm)
    );
`endif

    wire [255:0] ef_helper_hash;
    wire shield_alarm;
    ironse03_shield_prng u_shield (
        .clk          (clk),
        .rst_n        (rst_n),
        .trng_seed    (trng_pool[63:32] ^ ef_helper_hash[31:0]),
        .shield_rx    (m5_shield_rx),
        .nir_pd_alarm (nir_pd_alarm),
        .shield_tx    (m5_shield_tx),
        .shield_alarm (shield_alarm)
    );

    wire        puf_start, puf_busy, puf_done, puf_bit_valid, puf_bit_val, puf_bit_stable;
    wire [9:0]  puf_pair_idx;
    wire [15:0] puf_bit_margin;
    ironse03_puf_1024 u_puf (
        .clk            (clk),
        .rst_n          (rst_n),
        .wipe           (tamper_alarm),
        .start          (puf_start),
`ifdef SIMULATION
        .sim_noise_mask (sim_puf_noise_mask),
        .sim_flip_cnt   (sim_puf_flip_cnt),
`endif
        .busy           (puf_busy),
        .done           (puf_done),
        .bit_valid      (puf_bit_valid),
        .pair_idx       (puf_pair_idx),
        .bit_val        (puf_bit_val),
        .bit_stable     (puf_bit_stable),
        .bit_margin     (puf_bit_margin)
    );

    wire         bch_start, bch_mode_decode, bch_busy, bch_done, bch_decode_fail;
    wire [4:0]   bch_err_count;
    wire [254:0] bch_word_in, bch_word_out;
    wire [123:0] bch_syn_in, bch_syn_out;
    ironse03_bch255 u_bch (
        .clk         (clk),
        .rst_n       (rst_n),
        .wipe        (tamper_alarm),
        .start       (bch_start),
        .mode_decode (bch_mode_decode),
        .word_in     (bch_word_in),
        .syn_in      (bch_syn_in),
        .busy        (bch_busy),
        .done        (bch_done),
        .decode_fail (bch_decode_fail),
        .err_count   (bch_err_count),
        .syn_out     (bch_syn_out),
        .word_out    (bch_word_out)
    );

    wire         ef_cfg_pulse_wr, ef_op_start, ef_req_mode_eeprom, ef_req_mode_antifuse;
    wire         ef_boot_ready, ef_op_busy, ef_op_done, ef_op_ok, ef_op_err;
    wire         ef_qa_loose, ef_qa_strict, ef_paired_lock, ef_mode_eeprom, ef_mode_antifuse;
    wire [10:0]  ef_cfg_pulse_cycles;
    wire [1:0]   ef_op_code;
    wire [4:0]   ef_qa_bit_idx;
    wire [255:0] ef_helper_hash_in;
    wire [15:0]  ef_fuse_F, ef_fuses_remaining;
    wire [15:0]  phy_addr;
    wire         phy_prog_en, phy_read_en, phy_margin_strict, phy_sense_out;
`ifdef WAVE16_SHUTTLE
    wire         phy_ack;
`endif

    ironse03_efuse_ctrl #(.FUSE_BITS(FUSE_BITS)) u_efuse_ctrl (
        .clk                 (clk),
        .rst_n               (rst_n),
        .wipe                (tamper_alarm),
        .cfg_pulse_wr        (ef_cfg_pulse_wr),
        .cfg_pulse_cycles    (ef_cfg_pulse_cycles),
        .op_start            (ef_op_start),
        .op_code             (ef_op_code),
        .qa_bit_idx          (ef_qa_bit_idx),
`ifdef WAVE16_SHUTTLE
        .req_mode_eeprom     (1'b0),
        .req_mode_antifuse   (1'b0),
`else
        .req_mode_eeprom     (ef_req_mode_eeprom),
        .req_mode_antifuse   (ef_req_mode_antifuse),
`endif
        .helper_hash_in      (ef_helper_hash_in),
        .boot_ready          (ef_boot_ready),
        .op_busy             (ef_op_busy),
        .op_done             (ef_op_done),
        .op_ok               (ef_op_ok),
        .op_err              (ef_op_err),
        .qa_loose_out        (ef_qa_loose),
        .qa_strict_out       (ef_qa_strict),
        .helper_hash_out     (ef_helper_hash),
        .paired_lock         (ef_paired_lock),
        .mode_eeprom         (ef_mode_eeprom),
        .mode_antifuse       (ef_mode_antifuse),
        .fuse_F              (ef_fuse_F),
        .fuses_remaining     (ef_fuses_remaining),
        .active_pulse_cycles (),
        .phy_addr            (phy_addr),
        .phy_prog_en         (phy_prog_en),
        .phy_read_en         (phy_read_en),
        .phy_margin_strict   (phy_margin_strict),
`ifdef WAVE16_SHUTTLE
        .phy_ack             (phy_ack),
`endif
        .phy_sense_out       (phy_sense_out)
    );

`ifdef WAVE16_SHUTTLE
    ironse03_plfuse_wb_bridge u_plfuse_wb (
        .clk       (clk),
        .rst_n     (rst_n),
        .wipe      (tamper_alarm),
        .addr      (phy_addr),
        .prog_en   (phy_prog_en),
        .read_en   (phy_read_en),
        .ack_out   (phy_ack),
        .sense_out (phy_sense_out)
    );
`else
    ironse03_plfuse_macro #(.FUSE_BITS(FUSE_BITS)) u_plfuse_phy (
        .clk           (clk),
        .addr          (phy_addr),
        .prog_en       (phy_prog_en),
        .read_en       (phy_read_en),
        .margin_strict (phy_margin_strict),
`ifdef SIMULATION
        .sim_nvm_clear (sim_nvm_clear),
        .sim_force_dud (sim_efuse_dud),
        .sim_soft_blow (sim_efuse_soft_blow),
`endif
        .sense_out     (phy_sense_out)
    );
`endif

    wire vbat_dirty_req_m, vbat_dirty_req_s, vbat_clean_req_m, vbat_clean_req_s, vbat_force_dirty;
    wire vbat_dirty_m, vbat_dirty_s, vbat_por_m, vbat_por_s, vbat_fault;
    ironse03_vbat_latch u_vbat (
        .clk          (clk),
        .vdd_rst_n    (rst_n),
        .vbat_rst_n   (vbat_rst_n),
        .set_dirty_m  (vbat_dirty_req_m),
        .set_dirty_s  (vbat_dirty_req_s),
        .clean_req_m  (vbat_clean_req_m),
        .clean_req_s  (vbat_clean_req_s),
        .force_dirty  (vbat_force_dirty),
        .vbat_dirty_m (vbat_dirty_m),
        .vbat_dirty_s (vbat_dirty_s),
        .vbat_por_m   (vbat_por_m),
        .vbat_por_s   (vbat_por_s),
        .vbat_fault   (vbat_fault)
    );

    wire        ee_cfg_pulse_wr, ee_op_start, ee_op_busy, ee_op_done, ee_op_ok, ee_op_err;
    wire [19:0] ee_cfg_pulse_cycles;
    wire [1:0]  ee_op_code;
    wire [3:0]  ee_tries_avail;
`ifdef WAVE16_SHUTTLE
    // Wave 16 Flagship Mode-00 Shuttle Die: ZERO unwired EEPROM/Antifuse blackbox shells!
    assign ee_op_busy     = 1'b0;
    assign ee_op_done     = 1'b0;
    assign ee_op_ok       = 1'b0;
    assign ee_op_err      = 1'b0;
    assign ee_tries_avail = 4'd0;
    assign ee_test_sense  = 1'b0;

    wire        af_cfg_pulse_wr, af_op_start;
    wire [10:0] af_cfg_pulse_cycles;
    wire [1:0]  af_op_code;
    wire [4:0]  af_qa_bit_idx;
    wire        af_boot_ready      = 1'b1;
    wire        af_op_busy         = 1'b0;
    wire        af_op_done         = 1'b0;
    wire        af_op_ok           = 1'b0;
    wire        af_op_err          = 1'b0;
    wire        af_qa_loose        = 1'b0;
    wire        af_qa_strict       = 1'b0;
    wire [15:0] af_fuse_F          = 16'd0;
    wire [15:0] af_fuses_remaining = 16'd0;
    wire _unused_w16_ok = &{1'b0, ee_cfg_pulse_wr, ee_op_start, ee_cfg_pulse_cycles, ee_op_code,
                            ee_test_en, ee_test_addr, af_cfg_pulse_wr, af_op_start,
                            af_cfg_pulse_cycles, af_op_code, af_qa_bit_idx,
                            ef_req_mode_eeprom, ef_req_mode_antifuse};
`else
    ironse03_eeprom_tile64 u_eeprom_corner (
        .clk              (clk),
        .rst_n            (rst_n),
        .wipe             (tamper_alarm),
        .paired_lock      (ef_paired_lock),
        .mode_eeprom      (ef_mode_eeprom),
        .cfg_pulse_wr     (ee_cfg_pulse_wr),
        .cfg_pulse_cycles (ee_cfg_pulse_cycles),
        .ee_op_start      (ee_op_start),
        .ee_op_code     (ee_op_code),
        .ee_op_busy     (ee_op_busy),
        .ee_op_done     (ee_op_done),
        .ee_op_ok       (ee_op_ok),
        .ee_op_err      (ee_op_err),
        .ee_tries_avail (ee_tries_avail),
        .ee_test_en     (ee_test_en),
        .ee_test_addr   (ee_test_addr),
        .ee_test_sense  (ee_test_sense)
`ifdef SIMULATION
        ,.sim_ee_clear    (sim_ee_clear)
        ,.sim_ee_leak_all (sim_ee_leak_all)
        ,.sim_ee_stuck_1  (sim_ee_stuck_1)
`endif
    );

    // Mode 10: 65,536-Bit Gate-Oxide Antifuse Counter Engine + (* blackbox *) Array
    wire        af_cfg_pulse_wr, af_op_start;
    wire [10:0] af_cfg_pulse_cycles;
    wire [1:0]  af_op_code;
    wire [4:0]  af_qa_bit_idx;
    wire        af_boot_ready, af_op_busy, af_op_done, af_op_ok, af_op_err;
    wire        af_qa_loose, af_qa_strict;
    wire [15:0] af_fuse_F, af_fuses_remaining;
    wire [15:0] af_phy_addr;
    wire        af_phy_prog_en, af_phy_read_en, af_phy_margin_strict, af_phy_sense_out;

    ironse03_antifuse_ctrl #(.AF_BITS(AF_BITS)) u_antifuse_ctrl (
        .clk                 (clk),
        .rst_n               (rst_n),
        .wipe                (tamper_alarm),
        .paired_lock         (ef_paired_lock),
        .mode_antifuse       (ef_mode_antifuse),
        .cfg_pulse_wr        (af_cfg_pulse_wr),
        .cfg_pulse_cycles    (af_cfg_pulse_cycles),
        .active_pulse_cycles (),
        .op_start            (af_op_start),
        .op_code             (af_op_code),
        .qa_bit_idx          (af_qa_bit_idx),
        .boot_ready          (af_boot_ready),
        .op_busy             (af_op_busy),
        .op_done             (af_op_done),
        .op_ok               (af_op_ok),
        .op_err              (af_op_err),
        .qa_loose_out        (af_qa_loose),
        .qa_strict_out       (af_qa_strict),
        .af_fuse_F           (af_fuse_F),
        .af_fuses_remaining  (af_fuses_remaining),
        .phy_addr            (af_phy_addr),
        .phy_prog_en         (af_phy_prog_en),
        .phy_read_en         (af_phy_read_en),
        .phy_margin_strict   (af_phy_margin_strict),
        .phy_sense_out       (af_phy_sense_out)
    );

    ironse03_antifuse_macro #(.AF_BITS(AF_BITS)) u_antifuse_phy (
        .clk            (clk),
        .addr           (af_phy_addr),
        .prog_en        (af_phy_prog_en),
        .read_en        (af_phy_read_en),
        .margin_strict  (af_phy_margin_strict),
`ifdef SIMULATION
        .sim_af_clear   (sim_af_clear),
        .sim_af_dud     (sim_af_dud),
        .sim_af_weak_bd (sim_af_weak_bd),
`endif
        .sense_out      (af_phy_sense_out)
    );
`endif

    wire         v_cmd_valid, v_cmd_ready;
    wire [7:0]   v_cmd_code;
    wire [5:0]   v_cmd_len;
    wire [447:0] v_cmd_arg;
    wire         v_resp_valid;
    wire [7:0]   v_resp_status;
    wire [5:0]   v_resp_len;
    wire [447:0] v_resp_data;

    ironse03_spi_slave u_spi (
        .clk         (clk),
        .rst_n       (rst_n),
        .wipe        (tamper_alarm),
        .spi_sck     (spi_sck),
        .spi_mosi    (spi_mosi),
        .spi_miso    (spi_miso),
        .spi_cs_n    (spi_cs_n),
        .cmd_valid   (v_cmd_valid),
        .cmd_code    (v_cmd_code),
        .cmd_len     (v_cmd_len),
        .cmd_arg     (v_cmd_arg),
        .cmd_ready   (v_cmd_ready),
        .resp_valid  (v_resp_valid),
        .resp_status (v_resp_status),
        .resp_len    (v_resp_len),
        .resp_data   (v_resp_data),
        .resp_ready  (irq_resp_ready)
    );

    ironse03_vault_lockstep #(.FUSE_BITS(FUSE_BITS)) u_vault (
        .clk                 (clk),
        .rst_n               (rst_n),
        .tamper_any          (tamper_any),
        .shield_alarm        (shield_alarm),
        .vbat_fault          (vbat_fault),
        .trng_ready          (trng_ready),
        .trng_health_ok      (trng_health_ok),
        .trng_pool           (trng_pool),
        .puf_start           (puf_start),
        .puf_busy            (puf_busy),
        .puf_done            (puf_done),
        .puf_bit_valid       (puf_bit_valid),
        .puf_pair_idx        (puf_pair_idx),
        .puf_bit_val         (puf_bit_val),
        .puf_bit_stable      (puf_bit_stable),
        .puf_bit_margin      (puf_bit_margin),
        .bch_start           (bch_start),
        .bch_mode_decode     (bch_mode_decode),
        .bch_word_in         (bch_word_in),
        .bch_syn_in          (bch_syn_in),
        .bch_busy            (bch_busy),
        .bch_done            (bch_done),
        .bch_decode_fail     (bch_decode_fail),
        .bch_err_count       (bch_err_count),
        .bch_syn_out         (bch_syn_out),
        .bch_word_out        (bch_word_out),
        .ef_cfg_pulse_wr     (ef_cfg_pulse_wr),
        .ef_cfg_pulse_cycles (ef_cfg_pulse_cycles),
        .ef_op_start         (ef_op_start),
        .ef_op_code          (ef_op_code),
        .ef_qa_bit_idx       (ef_qa_bit_idx),
        .ef_req_mode_eeprom  (ef_req_mode_eeprom),
        .ef_req_mode_antifuse(ef_req_mode_antifuse),
        .ef_helper_hash_in   (ef_helper_hash_in),
        .ef_boot_ready       (ef_boot_ready),
        .ef_op_busy          (ef_op_busy),
        .ef_op_done          (ef_op_done),
        .ef_op_ok            (ef_op_ok),
        .ef_op_err           (ef_op_err),
        .ef_qa_loose         (ef_qa_loose),
        .ef_qa_strict        (ef_qa_strict),
        .ef_helper_hash      (ef_helper_hash),
        .ef_paired_lock      (ef_paired_lock),
        .ef_mode_eeprom      (ef_mode_eeprom),
        .ef_mode_antifuse    (ef_mode_antifuse),
        .ef_fuse_F           (ef_fuse_F),
        .ef_fuses_remaining  (ef_fuses_remaining),
        .af_cfg_pulse_wr     (af_cfg_pulse_wr),
        .af_cfg_pulse_cycles (af_cfg_pulse_cycles),
        .af_op_start         (af_op_start),
        .af_op_code          (af_op_code),
        .af_qa_bit_idx       (af_qa_bit_idx),
        .af_boot_ready       (af_boot_ready),
        .af_op_busy          (af_op_busy),
        .af_op_done          (af_op_done),
        .af_op_ok            (af_op_ok),
        .af_op_err           (af_op_err),
        .af_qa_loose         (af_qa_loose),
        .af_qa_strict        (af_qa_strict),
        .af_fuse_F           (af_fuse_F),
        .af_fuses_remaining  (af_fuses_remaining),
        .vbat_dirty_req_m    (vbat_dirty_req_m),
        .vbat_dirty_req_s    (vbat_dirty_req_s),
        .vbat_clean_req_m    (vbat_clean_req_m),
        .vbat_clean_req_s    (vbat_clean_req_s),
        .vbat_force_dirty    (vbat_force_dirty),
        .vbat_dirty_m        (vbat_dirty_m),
        .vbat_dirty_s        (vbat_dirty_s),
        .vbat_por_m          (vbat_por_m),
        .vbat_por_s          (vbat_por_s),
        .ee_cfg_pulse_wr     (ee_cfg_pulse_wr),
        .ee_cfg_pulse_cycles (ee_cfg_pulse_cycles),
        .ee_op_start         (ee_op_start),
        .ee_op_code          (ee_op_code),
        .ee_op_done          (ee_op_done),
        .ee_op_ok            (ee_op_ok),
        .ee_op_err           (ee_op_err),
        .ee_tries_avail      (ee_tries_avail),
        .cmd_valid           (v_cmd_valid),
        .cmd_code            (v_cmd_code),
        .cmd_len             (v_cmd_len),
        .cmd_arg             (v_cmd_arg),
        .cmd_ready           (v_cmd_ready),
        .resp_valid          (v_resp_valid),
        .resp_status         (v_resp_status),
        .resp_len            (v_resp_len),
        .resp_data           (v_resp_data),
        .paired_lock_out     (paired_lock_out),
        .mode_eeprom_out     (mode_eeprom_out),
        .mode_antifuse_out   (mode_antifuse_out),
        .puf_ok_out          (puf_ok_out),
        .provisioned         (provisioned),
        .unlocked            (unlocked),
        .locked              (locked),
        .session_active      (session_active),
        .tamper_alarm        (tamper_alarm),
        .lockstep_fault_out  (),
        .attempts_left_out   ()
    );
endmodule
