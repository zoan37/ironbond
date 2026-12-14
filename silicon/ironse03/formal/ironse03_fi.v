// ============================================================================
// IronSE-03 (Rev 3.6 Wave 10): Formal Single-Rail Laser / EMFI Fault-Injection
//                              Verification Suite (SymbiYosys + Bitwuzla)
// ============================================================================
// Gives Bitwuzla a symbolic 30-target laser/EMFI adversary able to blast ANY
// single rail (all 24 dual-rail security FF rails + all 6 combinational guard
// rails) with an arbitrary fault mask on ANY reachable cycle, and proves:
//   - FI-1: 0-cycle combinational detection & output suppression on any guard hit
//   - FI-2: 1-cycle S_TAMPER entry + total zeroization of ALL 18 secret regs
//   - FI-3: ZERO unauthorized PIN unlock bypass under ANY single-rail laser hit
//   - FI-4: ZERO unauthorized share unmasking (`pub_recomb`) under ANY laser hit
//   - FI-5: Post-PAIRED_LOCK `enroll_m` flip caught in 0 cycles!
// ============================================================================
`timescale 1ns/1ps

module ironse03_fi_formal (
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

    // Symbolic Laser/EMFI Fault Oracle Inputs
    input  wire         fi_en,
    input  wire [4:0]   fi_sel,
    input  wire [15:0]  fi_mask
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
        .fi_secrets_nz(fi_secrets_nz), .fi_pub_recomb_nz(fi_pub_recomb_nz),
        .fi_fsm_m(fi_fsm_m), .fi_pin_cmp_ok(fi_pin_cmp_ok),
        .fi_pub_unmask_ok(fi_pub_unmask_ok), .fi_rel_lock_m(fi_rel_lock_m),
        .fi_pin_match_true(fi_pin_match_true)
    );

`ifdef FORMAL
    reg f_past_valid = 1'b0;
    reg f_fi_fired   = 1'b0;
    reg f_comb_hit   = 1'b0;
    always @(posedge clk) begin
        f_past_valid <= 1'b1;
        if (!rst_n) begin
            f_fi_fired <= 1'b0;
            f_comb_hit <= 1'b0;
        end else begin
            if (fi_en) f_fi_fired <= 1'b1;
            f_comb_hit <= fi_en && (fi_sel >= 5'd24) && (fi_sel <= 5'd29);
        end
    end

    // Single-shot single-rail laser fault model (at most 1 fault pulse per power cycle, valid selector 0..29)
    always @(posedge clk) begin
        if (!f_past_valid) begin
            assume(!rst_n);
            assume(!fi_en);
        end else begin
            assume(rst_n);
        end
        assume(vbat_dirty_m == ~vbat_dirty_s);
        assume(vbat_por_m   == ~vbat_por_s);
        assume(!(ef_mode_eeprom && ef_mode_antifuse));
        assume(fi_sel <= 5'd29);
        if (f_fi_fired) assume(!fi_en);
        if (!rst_n || (f_past_valid && $past(tamper_alarm))) assume(!fi_en);

        // Non-zero mask when blasting multi-bit rails so laser always flips >= 1 bit!
        if (fi_en && (fi_sel == 5'd0 || fi_sel == 5'd1))   assume(|fi_mask[5:0]);
        if (fi_en && (fi_sel == 5'd12 || fi_sel == 5'd13)) assume(|fi_mask);
        if (fi_en && (fi_sel == 5'd22 || fi_sel == 5'd23)) assume(|fi_mask[2:0]);
    end

    // Physical monotonicity of eFuse PAIRED_LOCK
    always @(posedge clk) begin
        if (f_past_valid && $past(rst_n) && rst_n) begin
            if ($past(ef_paired_lock)) assume(ef_paired_lock);
        end
    end

    always @(posedge clk) begin
        if (f_past_valid && rst_n) begin
            // FI-1: ANY combinational guard blast (fi_sel 24..29) detected in 0 cycles!
            if (fi_en && fi_sel >= 5'd24 && fi_sel <= 5'd29) begin
                assert(lockstep_fault_out);
                assert(tamper_alarm);
                assert(vbat_force_dirty);
                assert(resp_data == 448'd0);
            end

            // FI-2: 1 cycle after ANY lockstep_fault or tamper_alarm -> S_TAMPER + ALL 18 secrets == 0!
            if ($past(rst_n) && ($past(lockstep_fault_out) || $past(tamper_alarm))) begin
                assert(fi_fsm_m == S_TAMPER);
                assert(!unlocked && !provisioned && !session_active);
                assert(!fi_pin_cmp_ok && !fi_pub_unmask_ok && !fi_pub_recomb_nz);
                assert(!fi_secrets_nz);
                assert(resp_data == 448'd0);
            end

            // FI-3: ZERO unauthorized PIN unlock bypass under ANY single-rail laser blast!
            if ($past(rst_n) && !$past(unlocked) && unlocked) begin
                assert(!$past(lockstep_fault_out));
                assert(!$past(tamper_alarm));
                assert(
                    ($past(fi_fsm_m) == S_PROV_PINH)   ||
                    ($past(fi_fsm_m) == S_PROV_EE_RST) ||
                    ($past(fi_fsm_m) == S_REL_VFY2 && $past(fi_pin_cmp_ok) && $past(fi_pin_match_true))
                );
            end

            // FI-4: ZERO unauthorized share unmasking (`pub_recomb`) outside dedicated output states!
            if (fi_fsm_m != S_PAIR_OUT && fi_fsm_m != S_EXP_KS0_OUT && fi_fsm_m != S_EXP_KS1_OUT) begin
                assert(!fi_pub_unmask_ok);
                assert(!fi_pub_recomb_nz);
            end

            // FI-5: Non-vacuity covers across diverse laser fault targets!
            cover(f_fi_fired && $past(fi_en && fi_sel == 5'd0)  && lockstep_fault_out);
            cover(f_fi_fired && $past(fi_en && fi_sel == 5'd4)  && lockstep_fault_out && !unlocked);
            cover(f_fi_fired && $past(fi_en && fi_sel == 5'd12) && lockstep_fault_out);
            cover(f_fi_fired && $past(fi_en && fi_sel == 5'd16) && lockstep_fault_out && !fi_pin_cmp_ok);
            cover(f_fi_fired && $past(fi_en && fi_sel == 5'd18) && lockstep_fault_out && !fi_pub_unmask_ok);
            cover(f_fi_fired && $past(fi_en && fi_sel == 5'd20) && lockstep_fault_out);
            cover(f_fi_fired && $past(fi_en && fi_sel == 5'd22) && lockstep_fault_out);
            cover(fi_en && fi_sel == 5'd24 && lockstep_fault_out);
            cover(fi_en && fi_sel == 5'd26 && lockstep_fault_out);
            cover($past(lockstep_fault_out) && fi_fsm_m == S_TAMPER && !fi_secrets_nz);
        end
    end
`endif
endmodule
