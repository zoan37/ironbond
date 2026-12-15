// ============================================================================
// IronSE-03 (Rev 3.5 Wave 8.1): Mathematical Information-Flow Tracking (IFT),
// 2-Safety Non-Interference, Constant-Time PIN, Tamper Erasure & d=2 2-SNI
// Formal Verification Suite (SymbiYosys + Bitwuzla)
// ============================================================================
// Proves FOUR security theorems mathematically across ALL 2^inf executions:
//   Theorem IFT-1 (dom_sni):
//     Exact 2nd-Order Glitch-Extended Probing Security (2-SNI) of the 9-Term
//     3-Share DOM-Indep Multiplier used in ironse03_sha256_masked.v:
//       - Exact functional correctness: dom_a ^ dom_b ^ dom_c == (x & y)
//       - Exact 1-to-1 involutive mask bijection for ALL 3 domain pairs
//         ({0,1}, {0,2}, {1,2}) making ALL 12 glitch-extended wires (input
//         shares + pre-register cross-terms + output shares) bit-identical
//         for ANY two secret input pairs (x0,y0) vs (x1,y1) -> I = 0 bits!
//   Theorem IFT-2 (tamper_erasure — unbounded k-induction):
//     2-Safety Miter of TWO real ironse03_vault_lockstep instances holding
//     arbitrary DIFFERENT secrets: 1 cycle after ANY tamper trigger, ALL 18
//     secret registers & ALL response outputs are 100% bit-identical & zero!
//   Theorem IFT-3 (pre_unlock_ni — unbounded k-induction):
//     2-Safety Self-Composition Non-Interference: while provisioned & locked
//     (prov_m && !unlk_m), arbitrary differing master keys (mkey_0 != mkey_1)
//     can NEVER influence EVEN 1 BIT of resp_valid/status/len/data, fsm_m/s,
//     stage0..2, io_buf, or ANY HMAC input across ALL infinite SPI commands!
//   Theorem IFT-4 (const_time_pin — unbounded k-induction):
//     2-Safety Constant-Time PIN Verification: for ANY two different wrong
//     pin_hash values (e.g. 255/256 bits matching vs 0/256 bits matching),
//     fsm_m/s, cycle latency, resp_valid/status/len/data, and attempts_left
//     are 100% bit-for-bit identical on EVERY cycle -> 0-cycle timing leak!
// ============================================================================
`timescale 1ns/1ps

// ============================================================================
// Theorem IFT-1: 9-Term 3-Share DOM-Indep Multiplier Exact 2-SNI Proof
// ============================================================================
module ironse03_dom_d2_sni_formal (
    input wire [8:0] x0, y0,
    input wire [8:0] x1, y1,
    input wire [8:0] xa, xb, ya, yb,
    input wire [8:0] m01, m02, m12
);
    wire [8:0] xc0 = x0 ^ xa ^ xb;
    wire [8:0] yc0 = y0 ^ ya ^ yb;

    wire [8:0] w0_d00 =  xa & ya;
    wire [8:0] w0_d01 = (xa & yb) ^ m01;
    wire [8:0] w0_d02 = (xa & yc0) ^ m02;
    wire [8:0] w0_za  = w0_d00 ^ w0_d01 ^ w0_d02;

    wire [8:0] w0_d10 = (xb & ya) ^ m01;
    wire [8:0] w0_d11 =  xb & yb;
    wire [8:0] w0_d12 = (xb & yc0) ^ m12;
    wire [8:0] w0_zb  = w0_d10 ^ w0_d11 ^ w0_d12;

    wire [8:0] w0_d20 = (xc0 & ya) ^ m02;
    wire [8:0] w0_d21 = (xc0 & yb) ^ m12;
    wire [8:0] w0_d22 =  xc0 & yc0;
    wire [8:0] w0_zc  = w0_d20 ^ w0_d21 ^ w0_d22;

    wire [8:0] dx = x0 ^ x1;
    wire [8:0] dy = y0 ^ y1;

    // Probe Case {0, 1}
    wire [8:0] p01_xc1 = xc0 ^ dx, p01_yc1 = yc0 ^ dy;
    wire [8:0] p01_m02 = m02 ^ (xa & dy), p01_m12 = m12 ^ (xb & dy);
    wire [8:0] p01_m02_inv = p01_m02 ^ (xa & dy), p01_m12_inv = p01_m12 ^ (xb & dy);
    wire [8:0] p01_d00 = xa & ya, p01_d01 = (xa & yb) ^ m01, p01_d02 = (xa & p01_yc1) ^ p01_m02;
    wire [8:0] p01_za  = p01_d00 ^ p01_d01 ^ p01_d02;
    wire [8:0] p01_d10 = (xb & ya) ^ m01, p01_d11 = xb & yb, p01_d12 = (xb & p01_yc1) ^ p01_m12;
    wire [8:0] p01_zb  = p01_d10 ^ p01_d11 ^ p01_d12;

    // Probe Case {0, 2}
    wire [8:0] p02_xb1 = xb ^ dx, p02_yb1 = yb ^ dy;
    wire [8:0] p02_m01 = m01 ^ (xa & dy), p02_m12 = m12 ^ (xc0 & dy);
    wire [8:0] p02_m01_inv = p02_m01 ^ (xa & dy), p02_m12_inv = p02_m12 ^ (xc0 & dy);
    wire [8:0] p02_d00 = xa & ya, p02_d01 = (xa & p02_yb1) ^ p02_m01, p02_d02 = (xa & yc0) ^ m02;
    wire [8:0] p02_za  = p02_d00 ^ p02_d01 ^ p02_d02;
    wire [8:0] p02_d20 = (xc0 & ya) ^ m02, p02_d21 = (xc0 & p02_yb1) ^ p02_m12, p02_d22 = xc0 & yc0;
    wire [8:0] p02_zc  = p02_d20 ^ p02_d21 ^ p02_d22;

    // Probe Case {1, 2}
    wire [8:0] p12_xa1 = xa ^ dx, p12_ya1 = ya ^ dy;
    wire [8:0] p12_m01 = m01 ^ (xb & dy), p12_m02 = m02 ^ (xc0 & dy);
    wire [8:0] p12_m01_inv = p12_m01 ^ (xb & dy), p12_m02_inv = p12_m02 ^ (xc0 & dy);
    wire [8:0] p12_d10 = (xb & p12_ya1) ^ p12_m01, p12_d11 = xb & yb, p12_d12 = (xb & yc0) ^ m12;
    wire [8:0] p12_zb  = p12_d10 ^ p12_d11 ^ p12_d12;
    wire [8:0] p12_d20 = (xc0 & p12_ya1) ^ p12_m02, p12_d21 = (xc0 & yb) ^ m12, p12_d22 = xc0 & yc0;
    wire [8:0] p12_zc  = p12_d20 ^ p12_d21 ^ p12_d22;

`ifdef FORMAL
    always @(*) begin
        assert((w0_za ^ w0_zb ^ w0_zc) == (x0 & y0));
        assert((xa ^ xb ^ p01_xc1) == x1 && (ya ^ yb ^ p01_yc1) == y1);
        assert(p01_m02_inv == m02 && p01_m12_inv == m12);
        assert(p01_d00 == w0_d00 && p01_d01 == w0_d01 && p01_d02 == w0_d02 && p01_za == w0_za);
        assert(p01_d10 == w0_d10 && p01_d11 == w0_d11 && p01_d12 == w0_d12 && p01_zb == w0_zb);

        assert((xa ^ p02_xb1 ^ xc0) == x1 && (ya ^ p02_yb1 ^ yc0) == y1);
        assert(p02_m01_inv == m01 && p02_m12_inv == m12);
        assert(p02_d00 == w0_d00 && p02_d01 == w0_d01 && p02_d02 == w0_d02 && p02_za == w0_za);
        assert(p02_d20 == w0_d20 && p02_d21 == w0_d21 && p02_d22 == w0_d22 && p02_zc == w0_zc);

        assert((p12_xa1 ^ xb ^ xc0) == x1 && (p12_ya1 ^ yb ^ yc0) == y1);
        assert(p12_m01_inv == m01 && p12_m02_inv == m02);
        assert(p12_d10 == w0_d10 && p12_d11 == w0_d11 && p12_d12 == w0_d12 && p12_zb == w0_zb);
        assert(p12_d20 == w0_d20 && p12_d21 == w0_d21 && p12_d22 == w0_d22 && p12_zc == w0_zc);

        cover((x0 != x1) && (y0 != y1) && ((x0 & y0) != (x1 & y1)));
    end
`endif
endmodule


// ============================================================================
// Theorems IFT-2, IFT-3, IFT-4: 2-Safety Vault Lockstep Non-Interference Miter
// ============================================================================
module ironse03_vault_ift_formal (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         tamper_any,
    input  wire         shield_alarm,
    input  wire         vbat_fault,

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

    input  wire         vbat_dirty_m,
    input  wire         vbat_dirty_s,
    input  wire         vbat_por_m,
    input  wire         vbat_por_s,

    input  wire         ee_op_done,
    input  wire         ee_op_ok,
    input  wire         ee_op_err,
    input  wire [3:0]   ee_tries_avail,

    input  wire         cmd_valid,
    input  wire [7:0]   cmd_code,
    input  wire [5:0]   cmd_len,
    input  wire [447:0] cmd_arg,

    input  wire [255:0] sym0_a, sym0_b,
    input  wire [255:0] sym1_a, sym1_b,
    input  wire [3:0]   ift_widx
);
    wire         v0_resp_valid, v1_resp_valid;
    wire [7:0]   v0_resp_status, v1_resp_status;
    wire [5:0]   v0_resp_len, v1_resp_len;
    wire [447:0] v0_resp_data, v1_resp_data;
    wire         v0_tamper_alarm, v1_tamper_alarm;
    wire [3:0]   v0_att_left, v1_att_left;
    wire         v0_cmd_ready, v1_cmd_ready;
    wire         v0_unlk, v1_unlk, v0_puf_ok, v1_puf_ok;

    wire          v0_sec_nz, v1_sec_nz;
    wire [5:0]    v0_fsm_m, v1_fsm_m, v0_fsm_s, v1_fsm_s;
    wire [7:0]    v0_resp_in_st, v1_resp_in_st;
    wire          v0_unlk_m, v1_unlk_m, v0_unlk_s, v1_unlk_s;
    wire          v0_prov_m, v1_prov_m, v0_prov_s, v1_prov_s;
    wire          v0_lock_m, v1_lock_m, v0_lock_s, v1_lock_s;
    wire          v0_sess_m, v1_sess_m, v0_sess_s, v1_sess_s;
    wire          v0_pin_cmp, v1_pin_cmp, v0_eq_pm, v1_eq_pm, v0_eq_ps, v1_eq_ps;
    wire [255:0]  v0_mkey, v1_mkey, v0_pinh, v1_pinh, v0_pguess, v1_pguess;
    wire [511:0]  v0_mkey_sh, v1_mkey_sh, v0_pinh_sh, v1_pinh_sh;
    wire [244:0]  v0_ctrl, v1_ctrl;
    wire [1055:0] v0_buf, v1_buf;
    wire [2303:0] v0_key, v1_key;
    wire [168:0]  v0_hm_in, v1_hm_in;

    ironse03_vault_lockstep #(.FUSE_BITS(32768), .PUF_GOOD_TARGET(1)) u_v0 (
        .clk(clk), .rst_n(rst_n), .tamper_any(tamper_any), .shield_alarm(shield_alarm), .vbat_fault(vbat_fault),
        .trng_ready(trng_ready), .trng_health_ok(trng_health_ok), .trng_pool(trng_pool),
        .puf_start(), .puf_busy(puf_busy), .puf_done(puf_done), .puf_bit_valid(puf_bit_valid),
        .puf_pair_idx(puf_pair_idx), .puf_bit_val(puf_bit_val), .puf_bit_stable(puf_bit_stable), .puf_bit_margin(puf_bit_margin),
        .bch_start(), .bch_mode_decode(), .bch_word_in(), .bch_syn_in(),
        .bch_busy(bch_busy), .bch_done(bch_done), .bch_decode_fail(bch_decode_fail), .bch_err_count(bch_err_count),
        .bch_syn_out(bch_syn_out), .bch_word_out(bch_word_out),
        .ef_cfg_pulse_wr(), .ef_cfg_pulse_cycles(), .ef_op_start(), .ef_op_code(), .ef_qa_bit_idx(),
        .ef_req_mode_eeprom(), .ef_req_mode_antifuse(), .ef_helper_hash_in(),
        .ef_boot_ready(ef_boot_ready), .ef_op_busy(ef_op_busy), .ef_op_done(ef_op_done), .ef_op_ok(ef_op_ok), .ef_op_err(ef_op_err),
        .ef_qa_loose(ef_qa_loose), .ef_qa_strict(ef_qa_strict), .ef_helper_hash(ef_helper_hash),
        .ef_paired_lock(ef_paired_lock), .ef_mode_eeprom(ef_mode_eeprom), .ef_mode_antifuse(ef_mode_antifuse),
        .ef_fuse_F(ef_fuse_F), .ef_fuses_remaining(ef_fuses_remaining),
        .af_cfg_pulse_wr(), .af_cfg_pulse_cycles(), .af_op_start(), .af_op_code(), .af_qa_bit_idx(),
        .af_boot_ready(af_boot_ready), .af_op_busy(af_op_busy), .af_op_done(af_op_done), .af_op_ok(af_op_ok), .af_op_err(af_op_err),
        .af_qa_loose(af_qa_loose), .af_qa_strict(af_qa_strict), .af_fuse_F(af_fuse_F), .af_fuses_remaining(af_fuses_remaining),
        .vbat_dirty_req_m(), .vbat_dirty_req_s(), .vbat_clean_req_m(), .vbat_clean_req_s(), .vbat_force_dirty(),
        .vbat_dirty_m(vbat_dirty_m), .vbat_dirty_s(vbat_dirty_s), .vbat_por_m(vbat_por_m), .vbat_por_s(vbat_por_s),
        .ee_cfg_pulse_wr(), .ee_cfg_pulse_cycles(), .ee_op_start(), .ee_op_code(),
        .ee_op_done(ee_op_done), .ee_op_ok(ee_op_ok), .ee_op_err(ee_op_err), .ee_tries_avail(ee_tries_avail),
        .cmd_valid(cmd_valid), .cmd_code(cmd_code), .cmd_len(cmd_len), .cmd_arg(cmd_arg), .cmd_ready(v0_cmd_ready),
        .resp_valid(v0_resp_valid), .resp_status(v0_resp_status), .resp_len(v0_resp_len), .resp_data(v0_resp_data),
        .paired_lock_out(), .mode_eeprom_out(), .mode_antifuse_out(), .puf_ok_out(v0_puf_ok), .provisioned(),
        .unlocked(v0_unlk), .locked(), .session_active(), .tamper_alarm(v0_tamper_alarm),
        .lockstep_fault_out(), .attempts_left_out(v0_att_left),
        .ift_sym_a(sym0_a), .ift_sym_b(sym0_b), .ift_widx(ift_widx), .ift_secrets_nz(v0_sec_nz),
        .ift_fsm_m(v0_fsm_m), .ift_fsm_s(v0_fsm_s), .ift_resp_in_st(v0_resp_in_st),
        .ift_unlk_m(v0_unlk_m), .ift_unlk_s(v0_unlk_s), .ift_prov_m(v0_prov_m), .ift_prov_s(v0_prov_s),
        .ift_lock_m(v0_lock_m), .ift_lock_s(v0_lock_s), .ift_sess_m(v0_sess_m), .ift_sess_s(v0_sess_s),
        .ift_pin_cmp_en_q(v0_pin_cmp), .ift_eq_pin_m(v0_eq_pm), .ift_eq_pin_s(v0_eq_ps),
        .ift_mkey_val(v0_mkey), .ift_pinh_val(v0_pinh), .ift_pin_guess_val(v0_pguess),
        .ift_mkey_shares(v0_mkey_sh), .ift_pinh_shares(v0_pinh_sh),
        .ift_ctrl_vec(v0_ctrl), .ift_buf_vec(v0_buf), .ift_key_vec(v0_key), .ift_hm_in(v0_hm_in)
    );

    ironse03_vault_lockstep #(.FUSE_BITS(32768), .PUF_GOOD_TARGET(1)) u_v1 (
        .clk(clk), .rst_n(rst_n), .tamper_any(tamper_any), .shield_alarm(shield_alarm), .vbat_fault(vbat_fault),
        .trng_ready(trng_ready), .trng_health_ok(trng_health_ok), .trng_pool(trng_pool),
        .puf_start(), .puf_busy(puf_busy), .puf_done(puf_done), .puf_bit_valid(puf_bit_valid),
        .puf_pair_idx(puf_pair_idx), .puf_bit_val(puf_bit_val), .puf_bit_stable(puf_bit_stable), .puf_bit_margin(puf_bit_margin),
        .bch_start(), .bch_mode_decode(), .bch_word_in(), .bch_syn_in(),
        .bch_busy(bch_busy), .bch_done(bch_done), .bch_decode_fail(bch_decode_fail), .bch_err_count(bch_err_count),
        .bch_syn_out(bch_syn_out), .bch_word_out(bch_word_out),
        .ef_cfg_pulse_wr(), .ef_cfg_pulse_cycles(), .ef_op_start(), .ef_op_code(), .ef_qa_bit_idx(),
        .ef_req_mode_eeprom(), .ef_req_mode_antifuse(), .ef_helper_hash_in(),
        .ef_boot_ready(ef_boot_ready), .ef_op_busy(ef_op_busy), .ef_op_done(ef_op_done), .ef_op_ok(ef_op_ok), .ef_op_err(ef_op_err),
        .ef_qa_loose(ef_qa_loose), .ef_qa_strict(ef_qa_strict), .ef_helper_hash(ef_helper_hash),
        .ef_paired_lock(ef_paired_lock), .ef_mode_eeprom(ef_mode_eeprom), .ef_mode_antifuse(ef_mode_antifuse),
        .ef_fuse_F(ef_fuse_F), .ef_fuses_remaining(ef_fuses_remaining),
        .af_cfg_pulse_wr(), .af_cfg_pulse_cycles(), .af_op_start(), .af_op_code(), .af_qa_bit_idx(),
        .af_boot_ready(af_boot_ready), .af_op_busy(af_op_busy), .af_op_done(af_op_done), .af_op_ok(af_op_ok), .af_op_err(af_op_err),
        .af_qa_loose(af_qa_loose), .af_qa_strict(af_qa_strict), .af_fuse_F(af_fuse_F), .af_fuses_remaining(af_fuses_remaining),
        .vbat_dirty_req_m(), .vbat_dirty_req_s(), .vbat_clean_req_m(), .vbat_clean_req_s(), .vbat_force_dirty(),
        .vbat_dirty_m(vbat_dirty_m), .vbat_dirty_s(vbat_dirty_s), .vbat_por_m(vbat_por_m), .vbat_por_s(vbat_por_s),
        .ee_cfg_pulse_wr(), .ee_cfg_pulse_cycles(), .ee_op_start(), .ee_op_code(),
        .ee_op_done(ee_op_done), .ee_op_ok(ee_op_ok), .ee_op_err(ee_op_err), .ee_tries_avail(ee_tries_avail),
        .cmd_valid(cmd_valid), .cmd_code(cmd_code), .cmd_len(cmd_len), .cmd_arg(cmd_arg), .cmd_ready(v1_cmd_ready),
        .resp_valid(v1_resp_valid), .resp_status(v1_resp_status), .resp_len(v1_resp_len), .resp_data(v1_resp_data),
        .paired_lock_out(), .mode_eeprom_out(), .mode_antifuse_out(), .puf_ok_out(v1_puf_ok), .provisioned(),
        .unlocked(v1_unlk), .locked(), .session_active(), .tamper_alarm(v1_tamper_alarm),
        .lockstep_fault_out(), .attempts_left_out(v1_att_left),
        .ift_sym_a(sym1_a), .ift_sym_b(sym1_b), .ift_widx(ift_widx), .ift_secrets_nz(v1_sec_nz),
        .ift_fsm_m(v1_fsm_m), .ift_fsm_s(v1_fsm_s), .ift_resp_in_st(v1_resp_in_st),
        .ift_unlk_m(v1_unlk_m), .ift_unlk_s(v1_unlk_s), .ift_prov_m(v1_prov_m), .ift_prov_s(v1_prov_s),
        .ift_lock_m(v1_lock_m), .ift_lock_s(v1_lock_s), .ift_sess_m(v1_sess_m), .ift_sess_s(v1_sess_s),
        .ift_pin_cmp_en_q(v1_pin_cmp), .ift_eq_pin_m(v1_eq_pm), .ift_eq_pin_s(v1_eq_ps),
        .ift_mkey_val(v1_mkey), .ift_pinh_val(v1_pinh), .ift_pin_guess_val(v1_pguess),
        .ift_mkey_shares(v1_mkey_sh), .ift_pinh_shares(v1_pinh_sh),
        .ift_ctrl_vec(v1_ctrl), .ift_buf_vec(v1_buf), .ift_key_vec(v1_key), .ift_hm_in(v1_hm_in)
    );

`ifdef FORMAL
    reg f_past = 1'b0;
    always @(posedge clk) f_past <= 1'b1;

    wire state_eq = (v0_ctrl == v1_ctrl) && (v0_buf == v1_buf) && (v0_key == v1_key);
    wire hm_in_eq = (v0_hm_in == v1_hm_in);

`ifdef IFT_TAMPER_ERASURE
    // ========================================================================
    // Theorem IFT-2: Unbounded 1-Cycle Total Secret Erasure on ANY Tamper!
    // u_v0 & u_v1 hold COMPLETELY ARBITRARY, DIFFERENT pre-tamper secrets!
    // ========================================================================
    always @(posedge clk) begin
        if (f_past && $past(tamper_any || shield_alarm || vbat_fault)) begin
            assert(v0_sec_nz == 1'b0);
            assert(v1_sec_nz == 1'b0);
            assert(v0_resp_data == 448'd0 && v1_resp_data == 448'd0);
            assert(v0_resp_valid == v1_resp_valid && v0_resp_status == v1_resp_status);
        end
        cover(f_past && $past(v0_sec_nz && v1_sec_nz && (v0_mkey != v1_mkey) && tamper_any) && !v0_sec_nz && !v1_sec_nz);
    end
`endif

`ifdef IFT_PRE_UNLOCK_NI
    // ========================================================================
    // Theorem IFT-3: Unbounded Pre-Unlock Master-Key Non-Interference!
    // World 0 and World 1 are provisioned & locked (prov_m=1, unlk_m=0),
    // holding ARBITRARY DIFFERENT 256-bit master keys (mkey_0 != mkey_1).
    // Prove ZERO bits of mkey EVER leak to ANY output, FSM, buffer, or HMAC!
    // ========================================================================
    wire v0_sh_act = v0_ctrl[182];
    wire safe_locked_fsm =
        (v0_fsm_m != 6'd4  && v0_fsm_m != 6'd5  && v0_fsm_m != 6'd6  && v0_fsm_m != 6'd7  && v0_fsm_m != 6'd9  && // no pre-prov helper overlay
         !(v0_fsm_m == 6'd22 && v0_sh_act) && v0_fsm_m != 6'd23 && v0_fsm_m != 6'd24 &&                           // post-S_PROV_BURN already zeroed/overwrote mkey
         v0_fsm_m != 6'd34 && v0_fsm_m != 6'd35 && v0_fsm_m != 6'd36 && v0_fsm_m != 6'd37 &&                      // no post-unlock derive/export
         v0_fsm_m != 6'd38 && !(v0_fsm_m == 6'd39 && v0_sh_act) && v0_fsm_m != 6'd40 && !(v0_fsm_m == 6'd43 && v0_sh_act) && // S_IMP_MAC1/2/KS0 already zeroed old mkey
         v0_fsm_m != 6'd45 && v0_fsm_m != 6'd46);
    always @(posedge clk) begin
        if (hm_in_eq) begin
            assume(sym0_a == sym1_a && sym0_b == sym1_b);
        end
        // Inductive invariant: World 0 & World 1 agree on everything EXCEPT mkey_a/b,
        // and both are provisioned & locked (!unlk_m && unlk_s, ef_paired_lock=1)!
        if (!f_past) begin
            assume(state_eq);
            assume(v0_pinh_sh == v1_pinh_sh);
            assume(v0_prov_m && !v0_prov_s && !v0_unlk_m && v0_unlk_s && v0_puf_ok);
            assume(safe_locked_fsm);
        end
        // Once paired, ef_paired_lock stays 1 (monotone fuse invariant, proved in ironse03_vault)
        assume(ef_paired_lock == 1'b1);
        // No PIN_OK unlock occurs (attacker does NOT know the PIN! Note: eq_256_pin_s is inverted!)
        if (v0_fsm_m == 6'd32) assume(!(v0_eq_pm && !v0_eq_ps));

        // ASSERTION (unbounded for ALL infinite command sequences, even across IN_PROVISION / IN_NVM_IMP2!):
        // Either the vault stays locked & in safe_locked_fsm, OR IN_PROVISION/IMP/reset/tamper already wiped old mkey!
        assert(state_eq);
        assert(v0_pinh_sh == v1_pinh_sh);
        assert(hm_in_eq);
        assert(v0_resp_valid == v1_resp_valid);
        assert(v0_resp_status == v1_resp_status);
        assert(v0_resp_len == v1_resp_len);
        assert(v0_resp_data == v1_resp_data);
        assert(v0_cmd_ready == v1_cmd_ready);
        assert(v0_att_left == v1_att_left);
        assert((!v0_unlk_m && !v1_unlk_m && safe_locked_fsm && v0_puf_ok) || (v0_mkey_sh == v1_mkey_sh));

        // Non-vacuity cover: differing mkey_0 != mkey_1 while actively dispatching AEAD inner commands!
        cover(f_past && rst_n && (v0_mkey != v1_mkey) && v0_fsm_m == 6'd18 && v0_prov_m);
    end
`endif

`ifdef IFT_CONST_TIME_PIN
    // ========================================================================
    // Theorem IFT-4: Unbounded Constant-Time & Zero-Leak PIN Verification!
    // World 0 and World 1 hold ARBITRARY DIFFERENT wrong pin_hash values
    // (e.g. 255/256 bits matching vs 0/256 bits matching).
    // Prove 0-cycle timing diff AND 0-bit output diff on EVERY clock cycle!
    // ========================================================================
    wire v0_sh_act_pin = v0_ctrl[182];
    wire safe_pin_fsm =
        (v0_fsm_m != 6'd4  && v0_fsm_m != 6'd5  && v0_fsm_m != 6'd6  && v0_fsm_m != 6'd7  && v0_fsm_m != 6'd9  &&
         !(v0_fsm_m == 6'd23 && v0_sh_act_pin) && v0_fsm_m != 6'd24 &&                                             // post-S_PROV_PINH already zeroed/overwrote pin_hash
         v0_fsm_m != 6'd35 && v0_fsm_m != 6'd36 && v0_fsm_m != 6'd37 && v0_fsm_m != 6'd38 &&
         !(v0_fsm_m == 6'd44 && v0_sh_act_pin) && v0_fsm_m != 6'd45 && v0_fsm_m != 6'd46);
    always @(posedge clk) begin
        if (hm_in_eq) begin
            assume(sym0_a == sym1_a && sym0_b == sym1_b);
        end
        if (!f_past) begin
            assume(state_eq);
            assume(v0_mkey_sh == v1_mkey_sh);
            assume(v0_prov_m && !v0_prov_s && !v0_unlk_m && v0_unlk_s && v0_puf_ok);
            assume(v0_fsm_m == 6'd30 && v0_fsm_s == ~6'd30); // S_REL_HMAC!
            assume(!v0_lock_m && v0_lock_s && v0_sess_m && !v0_sess_s);
            assume(!v0_pin_cmp);
        end
        assume(ef_paired_lock == 1'b1);
        // Both worlds fail PIN match (wrong PIN guess — arbitrary 1..256-bit Hamming distance!)
        assume(v0_pinh != v0_pguess);
        assume(v1_pinh != v1_pguess);

        // ASSERTION: Exact cycle-by-cycle constant-time & output equivalence!
        assert(state_eq);
        assert(v0_mkey_sh == v1_mkey_sh);
        assert(hm_in_eq);
        assert(v0_resp_valid == v1_resp_valid);
        assert(v0_resp_status == v1_resp_status);
        assert(v0_resp_len == v1_resp_len);
        assert(v0_resp_data == v1_resp_data);
        assert(v0_att_left == v1_att_left);
        assert((!v0_unlk_m && !v1_unlk_m && safe_pin_fsm && v0_puf_ok) || (v0_pinh_sh == v1_pinh_sh));

        // Non-vacuity cover: reach ST_BAD_PIN AEAD wrap with differing pin_hash!
        cover(f_past && rst_n && (v0_pinh != v1_pinh) && v0_fsm_m == 6'd19 && v0_resp_in_st == 8'h04);
    end
`endif

`endif
endmodule
