// ============================================================================
// IronSE-03 (Rev 3.3): Composed End-to-End Formal Security Verification Harness
// ============================================================================
// Wires ALL FIVE real RTL blocks together (ZERO hand-assumed NVM/VBAT stubs!):
//   1. ironse03_vault_lockstep  (dual-rail lockstep vault FSM)
//   2. ironse03_vbat_latch      (isolated 1-bit dual-rail supercap VBAT island)
//   3. ironse03_efuse_ctrl      + monotonic 2-bit ironse03_plfuse_macro
//   4. ironse03_antifuse_ctrl   + monotonic 2-bit ironse03_antifuse_macro
//   5. ironse03_eeprom_tile64   + inverted-polarity ironse03_sp_eeprom_phy64
// ============================================================================
`timescale 1ns/1ps

module ironse03_system_formal (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         vbat_rst_n,
    input  wire         tamper_any,
    input  wire         shield_alarm,

    input  wire         trng_ready,
    input  wire         trng_health_ok,
    input  wire [255:0] trng_pool,

    input  wire         puf_busy,
    input  wire         puf_done,
    input  wire         puf_bit_valid,
    input  wire [9:0]   puf_pair_idx,
    input  wire         puf_bit_val,
    input  wire         puf_bit_stable,
    input  wire [15:0]  puf_bit_margin,

    input  wire         bch_busy,
    input  wire         bch_done,
    input  wire         bch_decode_fail,
    input  wire [4:0]   bch_err_count,
    input  wire [123:0] bch_syn_out,
    input  wire [254:0] bch_word_out,

    input  wire         cmd_valid,
    input  wire [7:0]   cmd_code,
    input  wire [5:0]   cmd_len,
    input  wire [447:0] cmd_arg,

    input  wire         ee_test_en,
    input  wire [5:0]   ee_test_addr
);
    localparam integer SYS_FUSE_BITS = 352;
    localparam integer SYS_AF_BITS   = 64;

    wire         ef_cfg_pulse_wr, ef_op_start, ef_req_mode_eeprom, ef_req_mode_antifuse;
    wire [10:0]  ef_cfg_pulse_cycles;
    wire [1:0]   ef_op_code;
    wire [4:0]   ef_qa_bit_idx;
    wire [255:0] ef_helper_hash_in, ef_helper_hash;
    wire         ef_boot_ready, ef_op_busy, ef_op_done, ef_op_ok, ef_op_err;
    wire         ef_qa_loose, ef_qa_strict, ef_paired_lock, ef_mode_eeprom, ef_mode_antifuse;
    wire [15:0]  ef_fuse_F, ef_fuses_remaining, phy_addr;
    wire         phy_prog_en, phy_read_en, phy_margin_strict, phy_sense_out;

    wire         af_cfg_pulse_wr, af_op_start;
    wire [10:0]  af_cfg_pulse_cycles;
    wire [1:0]   af_op_code;
    wire [4:0]   af_qa_bit_idx;
    wire         af_boot_ready, af_op_busy, af_op_done, af_op_ok, af_op_err;
    wire         af_qa_loose, af_qa_strict;
    wire [15:0]  af_fuse_F, af_fuses_remaining, af_phy_addr;
    wire         af_phy_prog_en, af_phy_read_en, af_phy_margin_strict, af_phy_sense_out;

    wire         vbat_dirty_req_m, vbat_dirty_req_s, vbat_clean_req_m, vbat_clean_req_s, vbat_force_dirty;
    wire         vbat_dirty_m, vbat_dirty_s, vbat_por_m, vbat_por_s, vbat_fault;

    wire         ee_cfg_pulse_wr, ee_op_start, ee_op_busy, ee_op_done, ee_op_ok, ee_op_err, ee_test_sense;
    wire [19:0]  ee_cfg_pulse_cycles;
    wire [1:0]   ee_op_code;
    wire [3:0]   ee_tries_avail;

    wire         puf_start, bch_start, bch_mode_decode, cmd_ready, resp_valid;
    wire [254:0] bch_word_in;
    wire [123:0] bch_syn_in;
    wire [7:0]   resp_status;
    wire [5:0]   resp_len;
    wire [447:0] resp_data;
    wire         paired_lock_out, mode_eeprom_out, mode_antifuse_out, puf_ok_out;
    wire         provisioned, unlocked, locked, session_active, tamper_alarm;

    ironse03_plfuse_macro #(.FUSE_BITS(SYS_FUSE_BITS)) u_plfuse_phy (
        .clk(clk), .addr(phy_addr), .prog_en(phy_prog_en), .read_en(phy_read_en),
        .margin_strict(phy_margin_strict), .sense_out(phy_sense_out)
    );

    ironse03_efuse_ctrl #(.FUSE_BITS(SYS_FUSE_BITS), .DEFAULT_PULSE(11'd1), .FORMAL_FAST_BOOT(1)) u_efuse (
        .clk(clk), .rst_n(rst_n), .wipe(tamper_alarm),
        .cfg_pulse_wr(ef_cfg_pulse_wr), .cfg_pulse_cycles(ef_cfg_pulse_cycles), .active_pulse_cycles(),
        .op_start(ef_op_start), .op_code(ef_op_code), .qa_bit_idx(ef_qa_bit_idx),
        .req_mode_eeprom(ef_req_mode_eeprom), .req_mode_antifuse(ef_req_mode_antifuse),
        .helper_hash_in(ef_helper_hash_in),
        .boot_ready(ef_boot_ready), .op_busy(ef_op_busy), .op_done(ef_op_done), .op_ok(ef_op_ok), .op_err(ef_op_err),
        .qa_loose_out(ef_qa_loose), .qa_strict_out(ef_qa_strict), .helper_hash_out(ef_helper_hash),
        .paired_lock(ef_paired_lock), .mode_eeprom(ef_mode_eeprom), .mode_antifuse(ef_mode_antifuse),
        .fuse_F(ef_fuse_F), .fuses_remaining(ef_fuses_remaining),
        .phy_addr(phy_addr), .phy_prog_en(phy_prog_en), .phy_read_en(phy_read_en),
        .phy_margin_strict(phy_margin_strict), .phy_sense_out(phy_sense_out)
    );

    ironse03_antifuse_macro #(.AF_BITS(SYS_AF_BITS)) u_af_phy (
        .clk(clk), .addr(af_phy_addr), .prog_en(af_phy_prog_en), .read_en(af_phy_read_en),
        .margin_strict(af_phy_margin_strict), .sense_out(af_phy_sense_out)
    );

    ironse03_antifuse_ctrl #(.AF_BITS(SYS_AF_BITS), .DEFAULT_PULSE(11'd1), .FORMAL_FAST_BOOT(1)) u_antifuse (
        .clk(clk), .rst_n(rst_n), .wipe(tamper_alarm),
        .paired_lock(ef_paired_lock), .mode_antifuse(ef_mode_antifuse),
        .cfg_pulse_wr(af_cfg_pulse_wr), .cfg_pulse_cycles(af_cfg_pulse_cycles), .active_pulse_cycles(),
        .op_start(af_op_start), .op_code(af_op_code), .qa_bit_idx(af_qa_bit_idx),
        .boot_ready(af_boot_ready), .op_busy(af_op_busy), .op_done(af_op_done), .op_ok(af_op_ok), .op_err(af_op_err),
        .qa_loose_out(af_qa_loose), .qa_strict_out(af_qa_strict),
        .af_fuse_F(af_fuse_F), .af_fuses_remaining(af_fuses_remaining),
        .phy_addr(af_phy_addr), .phy_prog_en(af_phy_prog_en), .phy_read_en(af_phy_read_en),
        .phy_margin_strict(af_phy_margin_strict), .phy_sense_out(af_phy_sense_out)
    );

    ironse03_vbat_latch u_vbat (
        .clk(clk), .vdd_rst_n(rst_n), .vbat_rst_n(vbat_rst_n),
        .set_dirty_m(vbat_dirty_req_m), .set_dirty_s(vbat_dirty_req_s),
        .clean_req_m(vbat_clean_req_m), .clean_req_s(vbat_clean_req_s),
        .force_dirty(vbat_force_dirty),
        .vbat_dirty_m(vbat_dirty_m), .vbat_dirty_s(vbat_dirty_s),
        .vbat_por_m(vbat_por_m), .vbat_por_s(vbat_por_s), .vbat_fault(vbat_fault)
    );

    ironse03_eeprom_tile64 u_eeprom (
        .clk(clk), .rst_n(rst_n), .wipe(tamper_alarm),
        .paired_lock(ef_paired_lock), .mode_eeprom(ef_mode_eeprom),
        .cfg_pulse_wr(ee_cfg_pulse_wr), .cfg_pulse_cycles(ee_cfg_pulse_cycles),
        .ee_op_start(ee_op_start), .ee_op_code(ee_op_code),
        .ee_op_busy(ee_op_busy), .ee_op_done(ee_op_done), .ee_op_ok(ee_op_ok), .ee_op_err(ee_op_err),
        .ee_tries_avail(ee_tries_avail),
        .ee_test_en(ee_test_en), .ee_test_addr(ee_test_addr), .ee_test_sense(ee_test_sense)
    );

    ironse03_vault_lockstep #(.FUSE_BITS(SYS_FUSE_BITS), .PUF_GOOD_TARGET(1)) u_vault (
        .clk(clk), .rst_n(rst_n), .tamper_any(tamper_any), .shield_alarm(shield_alarm), .vbat_fault(vbat_fault),
        .trng_ready(trng_ready), .trng_health_ok(trng_health_ok), .trng_pool(trng_pool),
        .puf_start(puf_start), .puf_busy(puf_busy), .puf_done(puf_done), .puf_bit_valid(puf_bit_valid),
        .puf_pair_idx(puf_pair_idx), .puf_bit_val(puf_bit_val), .puf_bit_stable(puf_bit_stable), .puf_bit_margin(puf_bit_margin),
        .bch_start(bch_start), .bch_mode_decode(bch_mode_decode), .bch_word_in(bch_word_in), .bch_syn_in(bch_syn_in),
        .bch_busy(bch_busy), .bch_done(bch_done), .bch_decode_fail(bch_decode_fail), .bch_err_count(bch_err_count),
        .bch_syn_out(bch_syn_out), .bch_word_out(bch_word_out),
        .ef_cfg_pulse_wr(ef_cfg_pulse_wr), .ef_cfg_pulse_cycles(ef_cfg_pulse_cycles),
        .ef_op_start(ef_op_start), .ef_op_code(ef_op_code), .ef_qa_bit_idx(ef_qa_bit_idx),
        .ef_req_mode_eeprom(ef_req_mode_eeprom), .ef_req_mode_antifuse(ef_req_mode_antifuse),
        .ef_helper_hash_in(ef_helper_hash_in),
        .ef_boot_ready(ef_boot_ready), .ef_op_busy(ef_op_busy), .ef_op_done(ef_op_done), .ef_op_ok(ef_op_ok), .ef_op_err(ef_op_err),
        .ef_qa_loose(ef_qa_loose), .ef_qa_strict(ef_qa_strict), .ef_helper_hash(ef_helper_hash),
        .ef_paired_lock(ef_paired_lock), .ef_mode_eeprom(ef_mode_eeprom), .ef_mode_antifuse(ef_mode_antifuse),
        .ef_fuse_F(ef_fuse_F), .ef_fuses_remaining(ef_fuses_remaining),
        .af_cfg_pulse_wr(af_cfg_pulse_wr), .af_cfg_pulse_cycles(af_cfg_pulse_cycles),
        .af_op_start(af_op_start), .af_op_code(af_op_code), .af_qa_bit_idx(af_qa_bit_idx),
        .af_boot_ready(af_boot_ready), .af_op_busy(af_op_busy), .af_op_done(af_op_done), .af_op_ok(af_op_ok), .af_op_err(af_op_err),
        .af_qa_loose(af_qa_loose), .af_qa_strict(af_qa_strict),
        .af_fuse_F(af_fuse_F), .af_fuses_remaining(af_fuses_remaining),
        .vbat_dirty_req_m(vbat_dirty_req_m), .vbat_dirty_req_s(vbat_dirty_req_s),
        .vbat_clean_req_m(vbat_clean_req_m), .vbat_clean_req_s(vbat_clean_req_s), .vbat_force_dirty(vbat_force_dirty),
        .vbat_dirty_m(vbat_dirty_m), .vbat_dirty_s(vbat_dirty_s), .vbat_por_m(vbat_por_m), .vbat_por_s(vbat_por_s),
        .ee_cfg_pulse_wr(ee_cfg_pulse_wr), .ee_cfg_pulse_cycles(ee_cfg_pulse_cycles),
        .ee_op_start(ee_op_start), .ee_op_code(ee_op_code), .ee_op_done(ee_op_done), .ee_op_ok(ee_op_ok), .ee_op_err(ee_op_err),
        .ee_tries_avail(ee_tries_avail),
        .cmd_valid(cmd_valid), .cmd_code(cmd_code), .cmd_len(cmd_len), .cmd_arg(cmd_arg), .cmd_ready(cmd_ready),
        .resp_valid(resp_valid), .resp_status(resp_status), .resp_len(resp_len), .resp_data(resp_data),
        .paired_lock_out(paired_lock_out), .mode_eeprom_out(mode_eeprom_out), .mode_antifuse_out(mode_antifuse_out),
        .puf_ok_out(puf_ok_out), .provisioned(provisioned), .unlocked(unlocked), .locked(locked),
        .session_active(session_active), .tamper_alarm(tamper_alarm), .lockstep_fault_out(), .attempts_left_out()
    );

`ifdef FORMAL
    reg f_init = 1'b0;
    always @(posedge clk) f_init <= 1'b1;

    reg [1:0] f_ef_op_active, f_af_op_active, f_ee_op_active;
    reg [3:0] f_ee_avail_before;
    always @(posedge clk) begin
        if (!rst_n || tamper_alarm) begin
            f_ef_op_active <= 2'd0; f_af_op_active <= 2'd0; f_ee_op_active <= 2'd0; f_ee_avail_before <= 4'd0;
        end else begin
            if (ef_op_start && ef_boot_ready && !ef_op_busy) f_ef_op_active <= ef_op_code;
            if (af_op_start && af_boot_ready && !af_op_busy) f_af_op_active <= af_op_code;
            if (ee_op_start && ef_mode_eeprom && !ee_op_busy) begin
                f_ee_op_active <= ee_op_code; f_ee_avail_before <= ee_tries_avail;
            end
        end
    end

    always @(posedge clk) begin
        if (!f_init) assume(!rst_n && !vbat_rst_n);
        if (!vbat_rst_n) begin
            assert(vbat_dirty_m == 1'b1 && vbat_dirty_s == 1'b0);
            assert(vbat_por_m == 1'b1 && vbat_por_s == 1'b0);
            assert(vbat_fault == 1'b0);
        end
        if (f_init && vbat_rst_n && !rst_n) assert(vbat_fault == 1'b0);
        if (ef_paired_lock) assert(ee_test_sense == 1'b0);
        // Audit P3-1 FIX: Once PAIRED_LOCK is blown, EEPROM tunneling pulse write strobe is permanently blocked
        // (and active_pulse_cycles immutability is formally asserted directly inside ironse03_eeprom_tile64!).
        if (f_init && rst_n && $past(rst_n) && $past(ef_paired_lock)) assert(!ee_cfg_pulse_wr);
        if (ef_mode_eeprom && ef_mode_antifuse) assert(tamper_alarm == 1'b1);
        if (f_init && rst_n && $past(rst_n) && $past(ef_boot_ready) && ef_boot_ready &&
            !(f_ef_op_active == 2'd0 && $past(ef_op_busy))) assert(ef_fuse_F >= $past(ef_fuse_F));
        if (f_init && rst_n && $past(rst_n) && $past(af_boot_ready) && af_boot_ready &&
            !(f_af_op_active == 2'd0 && $past(af_op_busy))) assert(af_fuse_F >= $past(af_fuse_F));
        if (f_init && rst_n && $past(rst_n) && ef_op_done && ef_op_ok && !ef_op_err && f_ef_op_active == 2'd1)
            assert(ef_fuse_F > $past(ef_fuse_F));
        if (f_init && rst_n && $past(rst_n) && af_op_done && af_op_ok && !af_op_err && f_af_op_active == 2'd1)
            assert(af_fuse_F > $past(af_fuse_F));
        if (f_init && rst_n && $past(rst_n) && ee_op_done && ee_op_ok && !ee_op_err && f_ee_op_active == 2'd1)
            assert(ee_tries_avail < f_ee_avail_before);
        if (rst_n) begin
            cover(ef_boot_ready && af_boot_ready && cmd_ready && resp_valid);
            cover(ef_op_start && ef_op_code == 2'd2);
            cover(af_op_start && af_op_code == 2'd2);
            cover(ee_cfg_pulse_wr);
        end
    end
`endif
endmodule
