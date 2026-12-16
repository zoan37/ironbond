// ============================================================================
// IronSE-03 (Rev 3.6 Wave 10C) Live FPGA Top-Level for Sipeed Tang Nano 20K
// ============================================================================
// Runs our FULL Gen-2 IronSE-03 Vault on real Gowin GW2AR-LV18 FPGA silicon:
//   - 2nd-Order (d=2, 3-Share) Glitch-Extended Nibble-Serial DOM SHA-256/HMAC
//   - Physically Dual-Rail Lockstep Vault FSM (zero Hamming-1 states)
//   - BCH(255,131,t=18) Fuzzy Extractor + 16-Pair Physical Tang Nano 20K RO-PUF
//   - Triple-Mode Counter Architecture (4k BSRAM PLFUSE + 64b EEPROM + 4k Antifuse)
//   - 8-RO SP 800-90B TRNG + Glitch Canary + Active Shield PRNG + VBAT Latch
//   - USB-UART 115200 8N1 (/dev/ttyUSB1) by default (or -DUSE_SPI_HOST for SPI2)
// ============================================================================
`timescale 1ns/1ps

module ironse03_tangnano20k_top (
    input  wire       clk,        // 27 MHz oscillator (Pin 4)
    input  wire       btn_s1,     // Hardware Reset (Pin 88, active-high)
    input  wire       btn_s2,     // Physical Fault/Tamper Demo (Pin 87, active-high)
    input  wire       uart_rx,    // FT2232H UART RX (Pin 70)
    output wire       uart_tx,    // FT2232H UART TX (Pin 69)
    input  wire       spi_sck,    // 3.3V Header SPI SCK  (Pin 25)
    input  wire       spi_mosi,   // 3.3V Header SPI MOSI (Pin 26)
    output wire       spi_miso,   // 3.3V Header SPI MISO (Pin 27)
    input  wire       spi_cs_n,   // 3.3V Header SPI CS_N (Pin 28)
    output wire       spi_irq,    // 3.3V Header IRQ_RESP_READY (Pin 29, active-high)
    output wire [5:0] led         // 6 active-low onboard LEDs (Pins 15..20)
);
    localparam integer FUSE_BITS = 16384;
    localparam integer AF_BITS   = 16384;

    // Power-on reset + Button S1 reset (vbat_rst_n only resets on initial power-on!)
    reg [15:0] por_cnt = 16'd0;
    wire por_done = &por_cnt;
    always @(posedge clk) begin
        if (btn_s1)         por_cnt <= 16'd0;
        else if (!por_done) por_cnt <= por_cnt + 16'd1;
    end
    wire rst_n = por_done & ~btn_s1;

    reg [15:0] vbat_por_cnt = 16'd0;
    wire vbat_rst_n = &vbat_por_cnt;
    always @(posedge clk) begin
        if (!vbat_rst_n) vbat_por_cnt <= vbat_por_cnt + 16'd1;
    end

    // Debounce S2 physical tamper / fault trigger
    reg [19:0] s2_cnt;
    reg        fault_pulse;
    always @(posedge clk) begin
        if (!rst_n) begin
            s2_cnt      <= 20'd0;
            fault_pulse <= 1'b0;
        end else if (btn_s2) begin
            if (&s2_cnt) fault_pulse <= 1'b1;
            else         s2_cnt <= s2_cnt + 20'd1;
        end else begin
            s2_cnt      <= 20'd0;
            fault_pulse <= 1'b0;
        end
    end

    // Heartbeat LED (~1.6 Hz @ 27 MHz)
    reg [24:0] hb_cnt;
    always @(posedge clk) begin
        if (!rst_n) hb_cnt <= 25'd0;
        else        hb_cnt <= hb_cnt + 25'd1;
    end

    wire canary_alarm, tamper_any;
    ironse02_glitch_canary #(
        .WINDOW_CLKS(1024), .MIN_EDGES(4), .MAX_EDGES(1020)
    ) u_canary (
        .clk            (clk),
        .rst_n          (rst_n),
        .fault_inject   (fault_pulse),
        .tamper_analog  (8'd0),
        .canary_sim_bad (1'b0),
        .canary_alarm   (canary_alarm),
        .tamper_any     (tamper_any)
    );

    wire         trng_ready, trng_health_ok;
    wire [255:0] trng_pool;
    wire         tamper_alarm;
    ironse02_ro_trng u_trng (
        .clk          (clk),
        .rst_n        (rst_n),
        .wipe         (tamper_alarm),
        .entropy_pool (trng_pool),
        .ready        (trng_ready),
        .health_ok    (trng_health_ok)
    );

    wire [7:0] nir_pd_alarm;
    ironse03_nir_photodiode_array u_nir_pd (
        .clk          (clk),
        .rst_n        (rst_n),
        .pd_alarm_out (nir_pd_alarm)
    );

    wire [255:0] ef_helper_hash;
    wire [3:0]   m5_shield_tx;
    wire         shield_alarm;
    ironse03_shield_prng u_shield (
        .clk          (clk),
        .rst_n        (rst_n),
        .trng_seed    (trng_pool[63:32] ^ ef_helper_hash[31:0]),
        .shield_rx    (m5_shield_tx),
        .nir_pd_alarm (nir_pd_alarm),
        .shield_tx    (m5_shield_tx),
        .shield_alarm (shield_alarm)
    );

    wire        puf_start, puf_busy, puf_done, puf_bit_valid, puf_bit_val, puf_bit_stable;
    wire [9:0]  puf_pair_idx;
    wire [15:0] puf_bit_margin;
    ironse03_puf_fpga_1024 u_puf (
        .clk        (clk),
        .rst_n      (rst_n),
        .wipe       (tamper_alarm),
        .start      (puf_start),
        .busy       (puf_busy),
        .done       (puf_done),
        .bit_valid  (puf_bit_valid),
        .pair_idx   (puf_pair_idx),
        .bit_val    (puf_bit_val),
        .bit_stable (puf_bit_stable),
        .bit_margin (puf_bit_margin)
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

    ironse03_efuse_ctrl #(.FUSE_BITS(FUSE_BITS)) u_efuse_ctrl (
        .clk                 (clk),
        .rst_n               (rst_n),
        .wipe                (tamper_alarm),
        .cfg_pulse_wr        (ef_cfg_pulse_wr),
        .cfg_pulse_cycles    (ef_cfg_pulse_cycles),
        .op_start            (ef_op_start),
        .op_code             (ef_op_code),
        .qa_bit_idx          (ef_qa_bit_idx),
        .req_mode_eeprom     (ef_req_mode_eeprom),
        .req_mode_antifuse   (ef_req_mode_antifuse),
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
        .phy_sense_out       (phy_sense_out)
    );

    ironse03_plfuse_macro #(.FUSE_BITS(FUSE_BITS)) u_plfuse_phy (
        .clk           (clk),
        .addr          (phy_addr),
        .prog_en       (phy_prog_en),
        .read_en       (phy_read_en),
        .margin_strict (phy_margin_strict),
        .sense_out     (phy_sense_out)
    );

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
    ironse03_eeprom_tile64 u_eeprom_corner (
        .clk              (clk),
        .rst_n            (rst_n),
        .wipe             (tamper_alarm),
        .paired_lock      (ef_paired_lock),
        .mode_eeprom      (ef_mode_eeprom),
        .cfg_pulse_wr     (ee_cfg_pulse_wr),
        .cfg_pulse_cycles (ee_cfg_pulse_cycles),
        .ee_op_start      (ee_op_start),
        .ee_op_code       (ee_op_code),
        .ee_op_busy       (ee_op_busy),
        .ee_op_done       (ee_op_done),
        .ee_op_ok         (ee_op_ok),
        .ee_op_err        (ee_op_err),
        .ee_tries_avail   (ee_tries_avail),
        .ee_test_en       (1'b0),
        .ee_test_addr     (6'd0),
        .ee_test_sense    ()
    );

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
        .clk           (clk),
        .addr          (af_phy_addr),
        .prog_en       (af_phy_prog_en),
        .read_en       (af_phy_read_en),
        .margin_strict (af_phy_margin_strict),
        .sense_out     (af_phy_sense_out)
    );

    wire         v_cmd_valid, v_cmd_ready;
    wire [7:0]   v_cmd_code;
    wire [5:0]   v_cmd_len;
    wire [447:0] v_cmd_arg;
    wire         v_resp_valid;
    wire [7:0]   v_resp_status;
    wire [5:0]   v_resp_len;
    wire [447:0] v_resp_data;

`ifdef USE_SPI_HOST
    assign uart_tx = 1'b1;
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
        .resp_ready  (spi_irq)
    );
`else
    assign spi_miso = 1'b0;
    assign spi_irq  = 1'b0;
    ironse02_uart #(.CLKS_PER_BIT(234)) u_uart (
        .clk         (clk),
        .rst_n       (rst_n),
        .wipe        (tamper_alarm),
        .rx          (uart_rx),
        .tx          (uart_tx),
        .cmd_valid   (v_cmd_valid),
        .cmd_code    (v_cmd_code),
        .cmd_len     (v_cmd_len),
        .cmd_arg     (v_cmd_arg),
        .cmd_ready   (v_cmd_ready),
        .resp_valid  (v_resp_valid),
        .resp_status (v_resp_status),
        .resp_len    (v_resp_len),
        .resp_data   (v_resp_data)
    );
`endif

    wire paired_lock_out, mode_eeprom_out, mode_antifuse_out, puf_ok_out;
    wire provisioned, unlocked, locked, session_active;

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

    // 6 active-low onboard LEDs: [0]=HB, [1]=PUF_OK, [2]=PAIRED, [3]=PROV, [4]=UNLOCK, [5]=TAMPER
    assign led = ~{tamper_alarm, unlocked, provisioned, paired_lock_out, puf_ok_out, hb_cnt[24]};
endmodule
