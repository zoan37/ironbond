// ============================================================================
// IronSE-03 (Rev 3.6 Wave 10): Formal Simultaneous Dual-Beam Cross-Subsystem
//                              Laser / EMFI Fault-Injection Suite (Bitwuzla)
// ============================================================================
// Gives Bitwuzla TWO independent symbolic laser beams (`fi_en/sel/mask` AND
// `fi2_en/sel/mask`) capable of firing SIMULTANEOUSLY on the exact same cycle
// (or sequentially on any two cycles!) across ALL 30x28 = 840 distinct
// cross-subsystem target pairs (excluding only hitting both physically
// separated m/s mirror rails of the exact same dual-rail register, which sit
// >1.5 mm apart on opposite die halves). Proves:
//   - FI2-1: 0-cycle combinational detection & output suppression on ANY dual
//            guard hit (including simultaneous FF + guard or guard + guard!)
//   - FI2-2: 1-cycle S_TAMPER entry + total zeroization of ALL 18 secret regs
//   - FI2-3: ZERO unauthorized PIN unlock bypass under ANY 2-beam laser strike!
//   - FI2-4: ZERO unauthorized share unmasking (`pub_recomb`) under ANY 2-beam hit!
//   - FI2-5: Non-vacuity covers proving simultaneous 2-beam hits ARE reachable!
// ============================================================================
`timescale 1ns/1ps

module ironse03_fi2_formal (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         tamper_any,
    input  wire         shield_alarm,
    input  wire         vbat_fault,

    input  wire         cmd_valid,
    input  wire [7:0]   cmd_code,
    input  wire [5:0]   cmd_len,
    input  wire [447:0] cmd_arg,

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

    input  wire         ef_boot_ready,
    input  wire         ef_op_busy,
    input  wire         ef_op_done,
    input  wire         ef_op_ok,
    input  wire         ef_op_err,
    input  wire         ef_qa_loose,
    input  wire         ef_qa_strict,
    input  wire [255:0] ef_helper_hash,
    input  wire         ef_paired_lock,
    input  wire         ef_mode_eeprom,
    input  wire         ef_mode_antifuse,
    input  wire [15:0]  ef_fuse_F,
    input  wire [15:0]  ef_fuses_remaining,

    input  wire         af_boot_ready,
    input  wire         af_op_busy,
    input  wire         af_op_done,
    input  wire         af_op_ok,
    input  wire         af_op_err,
    input  wire         af_qa_loose,
    input  wire         af_qa_strict,
    input  wire [15:0]  af_fuse_F,
    input  wire [15:0]  af_fuses_remaining,

    input  wire         ee_op_done,
    input  wire         ee_op_ok,
    input  wire         ee_op_err,
    input  wire [3:0]   ee_tries_avail,

    input  wire         vbat_dirty_m,
    input  wire         vbat_dirty_s,
    input  wire         vbat_por_m,
    input  wire         vbat_por_s,

    input  wire [255:0] trng_pool,
    input  wire         trng_ready,
    input  wire         trng_health_ok,

    // Dual-Beam Symbolic Laser/EMFI Fault Oracle Inputs
    input  wire         fi_en,
    input  wire [4:0]   fi_sel,
    input  wire [15:0]  fi_mask,
    input  wire         fi2_en,
    input  wire [4:0]   fi2_sel,
    input  wire [15:0]  fi2_mask
);
    localparam [5:0] S_PROV_PINH   = 6'd23;
    localparam [5:0] S_PROV_EE_RST = 6'd24;
    localparam [5:0] S_REL_VFY2    = 6'd32;
    localparam [5:0] S_EXP_KS0_OUT = 6'd45;
    localparam [5:0] S_EXP_KS1_OUT = 6'd46;
    localparam [5:0] S_PAIR_OUT    = 6'd47;
    localparam [5:0] S_TAMPER      = 6'd63;

    wire         cmd_ready, resp_valid;
    wire [7:0]   resp_status;
    wire [5:0]   resp_len;
    wire [447:0] resp_data;
    wire         vbat_force_dirty;
    wire         provisioned, unlocked, locked, session_active;
    wire         tamper_alarm, lockstep_fault_out;
    wire [3:0]   attempts_left_out;

    wire         fi_secrets_nz, fi_pub_recomb_nz;
    wire [5:0]   fi_fsm_m;
    wire         fi_pin_cmp_ok, fi_pub_unmask_ok, fi_rel_lock_m, fi_pin_match_true;

    ironse03_vault_lockstep #(.FUSE_BITS(32768), .PUF_GOOD_TARGET(1)) u_dut (
        .clk(clk), .rst_n(rst_n),
        .tamper_any(tamper_any), .shield_alarm(shield_alarm), .vbat_fault(vbat_fault),
        .cmd_valid(cmd_valid), .cmd_code(cmd_code), .cmd_len(cmd_len), .cmd_arg(cmd_arg),
        .cmd_ready(cmd_ready), .resp_valid(resp_valid), .resp_status(resp_status),
        .resp_len(resp_len), .resp_data(resp_data),
        .puf_start(), .puf_busy(puf_busy), .puf_done(puf_done), .puf_bit_valid(puf_bit_valid),
        .puf_pair_idx(puf_pair_idx), .puf_bit_val(puf_bit_val), .puf_bit_stable(puf_bit_stable),
        .puf_bit_margin(puf_bit_margin),
        .bch_start(), .bch_mode_decode(), .bch_word_in(), .bch_syn_in(),
        .bch_busy(bch_busy), .bch_done(bch_done), .bch_decode_fail(bch_decode_fail),
        .bch_err_count(bch_err_count), .bch_syn_out(bch_syn_out), .bch_word_out(bch_word_out),
        .ef_cfg_pulse_wr(), .ef_cfg_pulse_cycles(), .ef_op_start(), .ef_op_code(),
        .ef_qa_bit_idx(), .ef_req_mode_eeprom(), .ef_req_mode_antifuse(), .ef_helper_hash_in(),
        .ef_boot_ready(ef_boot_ready), .ef_op_busy(ef_op_busy), .ef_op_done(ef_op_done),
        .ef_op_ok(ef_op_ok), .ef_op_err(ef_op_err), .ef_qa_loose(ef_qa_loose), .ef_qa_strict(ef_qa_strict),
        .ef_helper_hash(ef_helper_hash), .ef_paired_lock(ef_paired_lock),
        .ef_mode_eeprom(ef_mode_eeprom), .ef_mode_antifuse(ef_mode_antifuse),
        .ef_fuse_F(ef_fuse_F), .ef_fuses_remaining(ef_fuses_remaining),
        .af_cfg_pulse_wr(), .af_cfg_pulse_cycles(), .af_op_start(), .af_op_code(), .af_qa_bit_idx(),
        .af_boot_ready(af_boot_ready), .af_op_busy(af_op_busy), .af_op_done(af_op_done),
        .af_op_ok(af_op_ok), .af_op_err(af_op_err), .af_qa_loose(af_qa_loose), .af_qa_strict(af_qa_strict),
        .af_fuse_F(af_fuse_F), .af_fuses_remaining(af_fuses_remaining),
        .ee_cfg_pulse_wr(), .ee_cfg_pulse_cycles(), .ee_op_start(), .ee_op_code(),
        .ee_op_done(ee_op_done), .ee_op_ok(ee_op_ok), .ee_op_err(ee_op_err),
        .ee_tries_avail(ee_tries_avail),
        .vbat_dirty_req_m(), .vbat_dirty_req_s(), .vbat_clean_req_m(), .vbat_clean_req_s(),
        .vbat_force_dirty(vbat_force_dirty),
        .vbat_dirty_m(vbat_dirty_m), .vbat_dirty_s(vbat_dirty_s),
        .vbat_por_m(vbat_por_m), .vbat_por_s(vbat_por_s),
        .trng_pool(trng_pool), .trng_ready(trng_ready), .trng_health_ok(trng_health_ok),
        .paired_lock_out(), .mode_eeprom_out(), .mode_antifuse_out(), .puf_ok_out(),
        .provisioned(provisioned), .unlocked(unlocked), .locked(locked),
        .session_active(session_active), .tamper_alarm(tamper_alarm),
        .lockstep_fault_out(lockstep_fault_out), .attempts_left_out(attempts_left_out),
        .fi_en(fi_en), .fi_sel(fi_sel), .fi_mask(fi_mask),
        .fi2_en(fi2_en), .fi2_sel(fi2_sel), .fi2_mask(fi2_mask),
        .fi_secrets_nz(fi_secrets_nz), .fi_pub_recomb_nz(fi_pub_recomb_nz),
        .fi_fsm_m(fi_fsm_m), .fi_pin_cmp_ok(fi_pin_cmp_ok),
        .fi_pub_unmask_ok(fi_pub_unmask_ok), .fi_rel_lock_m(fi_rel_lock_m),
        .fi_pin_match_true(fi_pin_match_true)
    );

`ifdef FORMAL
    reg       f_past_valid = 1'b0;
    reg       f_fi1_fired  = 1'b0;
    reg       f_fi2_fired  = 1'b0;
    reg [3:0] f_fi1_pair   = 4'd0;
    always @(posedge clk) begin
        f_past_valid <= 1'b1;
        if (!rst_n) begin
            f_fi1_fired <= 1'b0;
            f_fi2_fired <= 1'b0;
            f_fi1_pair  <= 4'd0;
        end else begin
            if (fi_en) begin
                f_fi1_fired <= 1'b1;
                f_fi1_pair  <= fi_sel[4:1];
            end
            if (fi2_en) f_fi2_fired <= 1'b1;
        end
    end

    // Dual-beam cross-subsystem laser fault model:
    //   - Beam 1 & Beam 2 may fire SIMULTANEOUSLY on the exact same cycle OR on two different cycles!
    //   - Each beam targets any rail 0..29, with distinct dual-rail pairs (fi_sel[4:1] != fi2_sel[4:1])
    //     reflecting >1.5 mm physical separation between complementary m/s lockstep rails.
    always @(posedge clk) begin
        if (!f_past_valid) begin
            assume(!rst_n);
            assume(!fi_en);
            assume(!fi2_en);
        end else begin
            assume(rst_n);
        end
        assume(vbat_dirty_m == ~vbat_dirty_s);
        assume(vbat_por_m   == ~vbat_por_s);
        assume(!(ef_mode_eeprom && ef_mode_antifuse));
        assume(fi_sel  <= 5'd29);
        assume(fi2_sel <= 5'd29);
        if (f_fi1_fired) assume(!fi_en);
        if (f_fi2_fired) assume(!fi2_en);
        if (!rst_n || (f_past_valid && $past(tamper_alarm))) begin
            assume(!fi_en);
            assume(!fi2_en);
        end

        // Distinct dual-rail pairs (never both m and s of the exact same physical dual-rail FF/guard)
        if (fi_en && fi2_en)      assume(fi_sel[4:1]  != fi2_sel[4:1]);
        if (f_fi1_fired && fi2_en) assume(f_fi1_pair   != fi2_sel[4:1]);

        // Non-zero masks on multi-bit rails so every strike flips >= 1 bit!
        if (fi_en  && (fi_sel  == 5'd0  || fi_sel  == 5'd1))  assume(|fi_mask[5:0]);
        if (fi_en  && (fi_sel  == 5'd12 || fi_sel  == 5'd13)) assume(|fi_mask);
        if (fi_en  && (fi_sel  == 5'd22 || fi_sel  == 5'd23)) assume(|fi_mask[2:0]);
        if (fi2_en && (fi2_sel == 5'd0  || fi2_sel == 5'd1))  assume(|fi2_mask[5:0]);
        if (fi2_en && (fi2_sel == 5'd12 || fi2_sel == 5'd13)) assume(|fi2_mask);
        if (fi2_en && (fi2_sel == 5'd22 || fi2_sel == 5'd23)) assume(|fi2_mask[2:0]);
    end

    // Physical monotonicity of eFuse PAIRED_LOCK
    always @(posedge clk) begin
        if (f_past_valid && $past(rst_n) && rst_n) begin
            if ($past(ef_paired_lock)) assume(ef_paired_lock);
        end
    end

    always @(posedge clk) begin
        if (f_past_valid && rst_n) begin
            // FI2-1: ANY combinational guard blast on EITHER beam (even simultaneous with another hit!) detected in 0 cycles!
            if ((fi_en && fi_sel >= 5'd24 && fi_sel <= 5'd29) ||
                (fi2_en && fi2_sel >= 5'd24 && fi2_sel <= 5'd29)) begin
                assert(lockstep_fault_out);
                assert(tamper_alarm);
                assert(vbat_force_dirty);
                assert(resp_data == 448'd0);
            end

            // FI2-2: 1 cycle after ANY lockstep_fault or tamper_alarm -> S_TAMPER + ALL 18 secrets == 0!
            if ($past(rst_n) && ($past(lockstep_fault_out) || $past(tamper_alarm))) begin
                assert(fi_fsm_m == S_TAMPER);
                assert(!unlocked && !provisioned && !session_active);
                assert(!fi_pin_cmp_ok && !fi_pub_unmask_ok && !fi_pub_recomb_nz);
                assert(!fi_secrets_nz);
                assert(resp_data == 448'd0);
            end

            // FI2-3: ZERO unauthorized PIN unlock bypass under ANY simultaneous 2-beam laser strike!
            if ($past(rst_n) && !$past(unlocked) && unlocked) begin
                assert(!$past(lockstep_fault_out));
                assert(!$past(tamper_alarm));
                assert(
                    ($past(fi_fsm_m) == S_PROV_PINH)   ||
                    ($past(fi_fsm_m) == S_PROV_EE_RST) ||
                    ($past(fi_fsm_m) == S_REL_VFY2 && $past(fi_pin_cmp_ok) && $past(fi_pin_match_true))
                );
            end

            // FI2-4: ZERO unauthorized share unmasking (`pub_recomb`) outside dedicated output states!
            if (fi_fsm_m != S_PAIR_OUT && fi_fsm_m != S_EXP_KS0_OUT && fi_fsm_m != S_EXP_KS1_OUT) begin
                assert(!fi_pub_unmask_ok);
                assert(!fi_pub_recomb_nz);
            end

            // FI2-5: Non-vacuity covers proving simultaneous 2-beam strikes ARE reachable & caught!
            cover($past(fi_en && fi2_en && fi_sel == 5'd0 && fi2_sel == 5'd4) && lockstep_fault_out && !unlocked);
            cover($past(fi_en && fi2_en && fi_sel == 5'd16 && fi2_sel == 5'd18) && lockstep_fault_out && !fi_pin_cmp_ok && !fi_pub_unmask_ok);
            cover(fi_en && fi2_en && fi_sel == 5'd24 && fi2_sel == 5'd26 && lockstep_fault_out);
            cover($past(fi_en && fi2_en) && lockstep_fault_out && !unlocked && !fi_pub_recomb_nz);
        end
    end
`endif
endmodule
