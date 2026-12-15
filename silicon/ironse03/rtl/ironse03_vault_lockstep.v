// ============================================================================
// IronSE-03 (Rev 3.2 Hardened): Standalone Dual-Rail Lockstep Vault FSM
// ============================================================================
// Closes ALL 7 P0 + P1 findings from Round-1 Antigravity + Codex Audits AND
// cuts ~3,100 duplicate staging FFs (~0.9 mm^2 saved on GF180MCU!):
//   - P0-1: IN_PROVISION ALWAYS burns 1 PLFUSE (F -> F+1, >50kOhm verify)
//           BEFORE setting B=F / VBAT CLEAN / EEPROM RECHARGE; IN_NVM_IMP2
//           ALWAYS forces & verifies VBAT DIRTY (PLFUSE mode) AND rejects
//           imp_B != F in MODE_EEPROM=1 -> closes infinite-PIN-guess bypass!
//   - P0-2: Independent 2nd HMAC ("SE03KS1\0" / "SE03RKS1") for AEAD tail
//           bits [31:0] -> ZERO keystream reuse!
//   - P0-3: Strict unmask_en gating on ironse03_hmac_masked (0 on ALL internal
//           key/PUF/session/blob hashes) + masked mkey decrypt in S_IMP_KS0!
//   - P0-4: Async-reset vbat_*_req_m/s + vbat_fault wired into fault_trigger!
//   - P0-5: Full 16-bit fuse_F / B addressing (supports 8k / 16k / 32k / 64k)!
//   - P0-7: Independent shadow-rail lockout & comparator logic (rel_would_lock_s,
//           eq_256_pin_s, eq_128_aead_s, eq_256_imp_s) driven from _s regs!
//   - P1-1/P1-2/P2-1: Clean 1-cycle post-valid puf_done, combinational HMAC/BCH
//           inputs (zero extra secret FF copies!), CMD_LOAD_HELPER gated on
//           ef_paired_lock, full 16-bit pulse clamp, S_REL_EE_RST error check!
// ============================================================================
`timescale 1ns/1ps

module ironse03_vault_lockstep #(
    parameter integer FUSE_BITS       = 32768,
    parameter integer PUF_GOOD_TARGET = 765
)(
    input  wire         clk,
    input  wire         rst_n,
    input  wire         tamper_any,
    input  wire         shield_alarm,
    input  wire         vbat_fault,

    // 8-RO TRNG (SP 800-90B RCT+APT)
    input  wire         trng_ready,
    input  wire         trng_health_ok,
    input  wire [255:0] trng_pool,

    // 1,024-Pair Muxed Differential RO PUF
    output reg          puf_start,
    input  wire         puf_busy,
    input  wire         puf_done,
    input  wire         puf_bit_valid,
    input  wire [9:0]   puf_pair_idx,
    input  wire         puf_bit_val,
    input  wire         puf_bit_stable,
    input  wire [15:0]  puf_bit_margin,

    // Shared GF(2^8) BCH(255, 131, t=18) Core (combinational data wires -> 0 duplicate FFs!)
    output reg          bch_start,
    output wire         bch_mode_decode,
    output wire [254:0] bch_word_in,
    output wire [123:0] bch_syn_in,
    input  wire         bch_busy,
    input  wire         bch_done,
    input  wire         bch_decode_fail,
    input  wire [4:0]   bch_err_count,
    input  wire [123:0] bch_syn_out,
    input  wire [254:0] bch_word_out,

    // 16-Bit Banked GF180MCU PLFUSE Controller (8k / 16k / 32k / 64k!)
    output reg          ef_cfg_pulse_wr,
    output reg  [10:0]  ef_cfg_pulse_cycles,
    output reg          ef_op_start,
    output reg  [1:0]   ef_op_code,
    output reg  [4:0]   ef_qa_bit_idx,
    output reg          ef_req_mode_eeprom,
    output reg          ef_req_mode_antifuse,
    output wire [255:0] ef_helper_hash_in,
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

    // Optional 65,536-Bit Gate-Oxide Antifuse Controller (Mode 2: MODE_ANTIFUSE!)
    output reg          af_cfg_pulse_wr,
    output reg  [10:0]  af_cfg_pulse_cycles,
    output reg          af_op_start,
    output reg  [1:0]   af_op_code,
    output reg  [4:0]   af_qa_bit_idx,
    input  wire         af_boot_ready,
    input  wire         af_op_busy,
    input  wire         af_op_done,
    input  wire         af_op_ok,
    input  wire         af_op_err,
    input  wire         af_qa_loose,
    input  wire         af_qa_strict,
    input  wire [15:0]  af_fuse_F,
    input  wire [15:0]  af_fuses_remaining,

    // Isolated 1-Bit Dual-Rail Supercap VBAT Domain (async-reset safe strobes!)
    output reg          vbat_dirty_req_m,
    output reg          vbat_dirty_req_s,
    output reg          vbat_clean_req_m,
    output reg          vbat_clean_req_s,
    output wire         vbat_force_dirty,
    input  wire         vbat_dirty_m,
    input  wire         vbat_dirty_s,
    input  wire         vbat_por_m,
    input  wire         vbat_por_s,

    // Optional Fail-Closed Inverted-Polarity 64-Bit DIY EEPROM (gated by MODE_EEPROM!)
    output reg          ee_cfg_pulse_wr,
    output reg  [19:0]  ee_cfg_pulse_cycles,
    output reg          ee_op_start,
    output reg  [1:0]   ee_op_code,
    input  wire         ee_op_done,
    input  wire         ee_op_ok,
    input  wire         ee_op_err,
    input  wire [3:0]   ee_tries_avail,

    // Host SPI Frame Interface (56B max payload)
    input  wire         cmd_valid,
    input  wire [7:0]   cmd_code,
    input  wire [5:0]   cmd_len,
    input  wire [447:0] cmd_arg,
    output wire         cmd_ready,

    output reg          resp_valid,
    output reg  [7:0]   resp_status,
    output reg  [5:0]   resp_len,
    output wire [447:0] resp_data,

    // Status & Wipe Outputs
    output wire         paired_lock_out,
    output wire         mode_eeprom_out,
    output wire         mode_antifuse_out,
    output wire         puf_ok_out,
    output wire         provisioned,
    output wire         unlocked,
    output wire         locked,
    output wire         session_active,
    output wire         tamper_alarm,
    output wire         lockstep_fault_out,
    output wire [3:0]   attempts_left_out
`ifdef FORMAL_FI
    ,
    input  wire          fi_en,           // Symbolic Laser Fault Oracle enable
    input  wire [4:0]    fi_sel,          // Target rail selector (0..29 = 24 FF rails + 6 comb guards!)
    input  wire [15:0]   fi_mask,         // Arbitrary non-zero single-rail bit-blast mask
`ifdef FORMAL_FI2
    input  wire          fi2_en,          // 2nd Simultaneous Independent Laser Beam enable
    input  wire [4:0]    fi2_sel,         // 2nd Beam target rail selector (0..29)
    input  wire [15:0]   fi2_mask,        // 2nd Beam bit-blast mask
`endif
    output wire          fi_secrets_nz,
    output wire          fi_pub_recomb_nz,
    output wire [5:0]    fi_fsm_m,
    output wire          fi_pin_cmp_ok,
    output wire          fi_pub_unmask_ok,
    output wire          fi_rel_lock_m,
    output wire          fi_pin_match_true
`endif
`ifdef FORMAL_IFT
    ,
    input  wire [255:0]  ift_sym_a,
    input  wire [255:0]  ift_sym_b,
    input  wire [3:0]    ift_widx,
    output wire          ift_secrets_nz,
    output wire [5:0]    ift_fsm_m,
    output wire [5:0]    ift_fsm_s,
    output wire [7:0]    ift_resp_in_st,
    output wire          ift_unlk_m,
    output wire          ift_unlk_s,
    output wire          ift_prov_m,
    output wire          ift_prov_s,
    output wire          ift_lock_m,
    output wire          ift_lock_s,
    output wire          ift_sess_m,
    output wire          ift_sess_s,
    output wire          ift_pin_cmp_en_q,
    output wire          ift_eq_pin_m,
    output wire          ift_eq_pin_s,
    output wire [255:0]  ift_mkey_val,
    output wire [255:0]  ift_pinh_val,
    output wire [255:0]  ift_pin_guess_val,
    output wire [511:0]  ift_mkey_shares,
    output wire [511:0]  ift_pinh_shares,
    output wire [244:0]  ift_ctrl_vec,
    output wire [1055:0] ift_buf_vec,
    output wire [2303:0] ift_key_vec,
    output wire [168:0]  ift_hm_in
`endif
);

    // Opcodes & Status Codes (IronSE-03 Rev 3.2, magic="IRONSE03", rev=0x32)
    localparam [7:0] CMD_INFO         = 8'h01;
    localparam [7:0] CMD_RANDOM       = 8'h02;
    localparam [7:0] CMD_SESSION_INIT = 8'h03;
    localparam [7:0] CMD_FACTORY_CFG  = 8'h04;
    localparam [7:0] CMD_PAIR_ONCE    = 8'h05;
    localparam [7:0] CMD_LOAD_HELPER  = 8'h06;
    localparam [7:0] CMD_ENC_WRAP     = 8'h10;

    localparam [7:0] IN_PROVISION     = 8'h20;
    localparam [7:0] IN_RELEASE       = 8'h21;
    localparam [7:0] IN_HMAC_DERIVE   = 8'h22;
    localparam [7:0] IN_LOCK          = 8'h23;
    localparam [7:0] IN_WIPE          = 8'h24;
    localparam [7:0] IN_NVM_EXP0      = 8'h25;
    localparam [7:0] IN_NVM_EXP1      = 8'h26;
    localparam [7:0] IN_NVM_EXP2      = 8'h27;
    localparam [7:0] IN_NVM_IMP0      = 8'h28;
    localparam [7:0] IN_NVM_IMP1      = 8'h29;
    localparam [7:0] IN_NVM_IMP2      = 8'h2A;

    localparam [7:0] ST_OK            = 8'h00;
    localparam [7:0] ST_BAD_CMD       = 8'h01;
    localparam [7:0] ST_BAD_ARG       = 8'h02;
    localparam [7:0] ST_LOCKED        = 8'h03;
    localparam [7:0] ST_BAD_PIN       = 8'h04;
    localparam [7:0] ST_AUTH_FAIL     = 8'h05;
    localparam [7:0] ST_NO_SESSION    = 8'h06;
    localparam [7:0] ST_PUF_FAIL      = 8'h07;
    localparam [7:0] ST_EFUSE_ERR     = 8'h08;
    localparam [7:0] ST_TRNG_FAIL     = 8'h09;
    localparam [7:0] ST_NOT_READY     = 8'h0A;
    localparam [7:0] ST_TAMPERED      = 8'hFF;

    // Dual-Rail Lockstep FSM States
    localparam [5:0] S_BOOT_WAIT    = 6'd0;
    localparam [5:0] S_IDLE         = 6'd1;
    localparam [5:0] S_RAND_HM      = 6'd2;
    localparam [5:0] S_FACT_QA_WAIT = 6'd3;
    localparam [5:0] S_PUF_SCAN     = 6'd4;
    localparam [5:0] S_BCH_RUN      = 6'd5;
    localparam [5:0] S_HLP_HASH     = 6'd6;
    localparam [5:0] S_KPUF_HASH    = 6'd7;
    localparam [5:0] S_PAIRK_HM     = 6'd8;
    localparam [5:0] S_PAIR_BURN    = 6'd9;
    localparam [5:0] S_SI_CHK_HOST  = 6'd10;
    localparam [5:0] S_SI_NC        = 6'd11;
    localparam [5:0] S_SI_SENC      = 6'd12;
    localparam [5:0] S_SI_SMAC      = 6'd13;
    localparam [5:0] S_SI_DEVTAG    = 6'd14;
    localparam [5:0] S_AEAD_MAC     = 6'd15;
    localparam [5:0] S_AEAD_KS0     = 6'd16; // First 256b keystream ("SE03KS0\0")
    localparam [5:0] S_AEAD_KS1     = 6'd17; // Independent 32b tail ("SE03KS1\0", fixes P0-2!)
    localparam [5:0] S_AEAD_DISP    = 6'd18;
    localparam [5:0] S_AEAD_RKS0    = 6'd19; // First 256b response keystream ("SE03RKS0")
    localparam [5:0] S_AEAD_RKS1    = 6'd20; // Independent 32b response tail ("SE03RKS1")
    localparam [5:0] S_AEAD_RTAG    = 6'd21; // Response AEAD tag ("SE03RTG\0")
    localparam [5:0] S_PROV_BURN    = 6'd22; // P0-1 FIX: ALWAYS burn 1 PLFUSE before provisioning!
    localparam [5:0] S_PROV_PINH    = 6'd23;
    localparam [5:0] S_PROV_EE_RST  = 6'd24;
    localparam [5:0] S_REL_GATE     = 6'd25;
    localparam [5:0] S_REL_BURN     = 6'd26;
    localparam [5:0] S_REL_EE_SPEND = 6'd27;
    localparam [5:0] S_REL_VBAT_W   = 6'd28;
    localparam [5:0] S_REL_VBAT_CHK = 6'd29;
    localparam [5:0] S_REL_HMAC     = 6'd30;
    localparam [5:0] S_REL_VFY1     = 6'd31;
    localparam [5:0] S_REL_VFY2     = 6'd32;
    localparam [5:0] S_REL_EE_RST   = 6'd33;
    localparam [5:0] S_DRV_HMAC     = 6'd34;
    localparam [5:0] S_EXP_KS0      = 6'd35;
    localparam [5:0] S_EXP_KS1      = 6'd36;
    localparam [5:0] S_EXP_MAC1     = 6'd37;
    localparam [5:0] S_EXP_MAC2     = 6'd38;
    localparam [5:0] S_IMP_MAC1     = 6'd39;
    localparam [5:0] S_IMP_MAC2     = 6'd40;
    localparam [5:0] S_IMP_VBAT_W   = 6'd41; // P0-1 FIX: Force & verify VBAT DIRTY on import!
    localparam [5:0] S_IMP_VBAT_CHK = 6'd42;
    localparam [5:0] S_IMP_KS0      = 6'd43;
    localparam [5:0] S_IMP_KS1      = 6'd44;
    localparam [5:0] S_EXP_KS0_OUT  = 6'd45; // Registered 1-cycle share barrier before public CT!
    localparam [5:0] S_EXP_KS1_OUT  = 6'd46;
    localparam [5:0] S_PAIR_OUT     = 6'd47; // Registered 1-cycle barrier after verified PAIRED_LOCK!
    localparam [5:0] S_SI_PAIRK     = 6'd48; // Wave 6B: On-the-fly pair_key = HMAC(k_puf, "SE03PAIR") (-512 FFs!)
    localparam [5:0] S_TAMPER       = 6'd63;

    // ------------------------------------------------------------------------
    // Dual-Rail Lockstep Registers (Primary M + Inverted Shadow S = ~M)
    // ------------------------------------------------------------------------
    (* keep = "true", dont_touch = "true" *) reg [5:0]  fsm_m,  fsm_s;
    (* keep = "true", dont_touch = "true" *) reg        prov_m, prov_s;
    (* keep = "true", dont_touch = "true" *) reg        unlk_m, unlk_s;
    (* keep = "true", dont_touch = "true" *) reg        lock_m, lock_s;
    (* keep = "true", dont_touch = "true" *) reg        sess_m, sess_s;
    (* keep = "true", dont_touch = "true" *) reg        puf_ok_m, puf_ok_s;
    (* keep = "true", dont_touch = "true" *) reg [15:0] b_m, b_s;
    (* keep = "true", dont_touch = "true" *) reg        pin_ok_m, pin_ok_s;
    (* keep = "true", dont_touch = "true" *) reg        pin_cmp_en_q, pin_cmp_en_s; // IFT P0 FIX: Dual-rail fail-closed PIN compare enable!
    (* keep = "true", dont_touch = "true" *) reg        pub_unmask_en_q, pub_unmask_en_s; // Wave 10 FI FIX: Dual-rail public unmask enable!
    (* keep = "true", dont_touch = "true" *) reg        enroll_m, enroll_s;         // Wave 10 FI FIX: Dual-rail enroll mode (0-cycle fault if 1 after PAIRED_LOCK!)
    (* keep = "true", dont_touch = "true" *) reg [2:0]  stage_owner_m, stage_owner_s; // Wave 10 FI FIX: Dual-rail EXP/IMP staging owner!

    // Active Monotonic Counter Mux (Mode 00 = PLFUSE, Mode 10 = 64k Gate-Oxide Antifuse!)
    wire [15:0] active_F   = ef_mode_antifuse ? af_fuse_F          : ef_fuse_F;
    wire [15:0] active_rem = ef_mode_antifuse ? af_fuses_remaining : ef_fuses_remaining;
    wire        burn_done  = ef_mode_antifuse ? af_op_done         : ef_op_done;
    wire        burn_ok    = ef_mode_antifuse ? af_op_ok           : ef_op_ok;
    wire        burn_err   = ef_mode_antifuse ? af_op_err          : ef_op_err;
    wire        mode_conflict = ef_mode_eeprom & ef_mode_antifuse; // Fail-closed mutual exclusion!

    // Independent Primary-M & Shadow-S Lockout Guards (P0-7 FIX: separate cones!)
    (* keep = "true", dont_touch = "true" *) wire        f_ge_b_m      = (active_F >= b_m);
    (* keep = "true", dont_touch = "true" *) wire [15:0] delta_f_m     = f_ge_b_m ? (active_F - b_m) : 16'hFFFF;
    (* keep = "true", dont_touch = "true" *) wire        plfuse_alw_m  = f_ge_b_m && (vbat_dirty_m ? (delta_f_m < 16'd9) : (delta_f_m < 16'd10));
    (* keep = "true", dont_touch = "true" *) wire        rel_lock_m_raw = ef_mode_eeprom ? ((!prov_m) || lock_m || (ee_tries_avail == 4'd0))
                                                                                            : ((!prov_m) || lock_m || (!plfuse_alw_m));

    (* keep = "true", dont_touch = "true" *) wire [15:0] b_from_s      = ~b_s;
    (* keep = "true", dont_touch = "true" *) wire        f_ge_b_s      = (active_F >= b_from_s);
    (* keep = "true", dont_touch = "true" *) wire [15:0] delta_f_s     = f_ge_b_s ? (active_F - b_from_s) : 16'hFFFF;
    (* keep = "true", dont_touch = "true" *) wire        plfuse_alw_s  = f_ge_b_s && ((!vbat_dirty_s) ? (delta_f_s < 16'd9) : (delta_f_s < 16'd10));
    (* keep = "true", dont_touch = "true" *) wire        rel_lock_s_raw = ef_mode_eeprom ? (prov_s || (!lock_s) || (ee_tries_avail == 4'd0))
                                                                                            : (prov_s || (!lock_s) || (!plfuse_alw_s));
`ifdef FORMAL_FI
`ifdef FORMAL_FI2
    (* keep = "true", dont_touch = "true" *) wire        rel_lock_m    = rel_lock_m_raw ^ (fi_en && fi_sel == 5'd24) ^ (fi2_en && fi2_sel == 5'd24);
    (* keep = "true", dont_touch = "true" *) wire        rel_lock_s_n  = rel_lock_s_raw ^ (fi_en && fi_sel == 5'd25) ^ (fi2_en && fi2_sel == 5'd25);
`else
    (* keep = "true", dont_touch = "true" *) wire        rel_lock_m    = rel_lock_m_raw ^ (fi_en && fi_sel == 5'd24);
    (* keep = "true", dont_touch = "true" *) wire        rel_lock_s_n  = rel_lock_s_raw ^ (fi_en && fi_sel == 5'd25);
`endif
`else
    (* keep = "true", dont_touch = "true" *) wire        rel_lock_m    = rel_lock_m_raw;
    (* keep = "true", dont_touch = "true" *) wire        rel_lock_s_n  = rel_lock_s_raw;
`endif

    wire [16:0] plfuse_spent  = {1'b0, delta_f_m} + {16'd0, vbat_dirty_m};
    wire [3:0]  plfuse_left   = (!prov_m || lock_m || !f_ge_b_m || plfuse_spent >= 17'd10) ? 4'd0 : (4'd10 - plfuse_spent[3:0]);
    wire [3:0]  attempts_left = ef_mode_eeprom ? ((!prov_m || lock_m) ? 4'd0 : ee_tries_avail) : plfuse_left;
    assign attempts_left_out  = attempts_left;

    // Forward-declare dual-rail comparator outputs for lockstep_fault (Verilog-2001 order!)
    (* keep = "true", dont_touch = "true" *) wire eq_256_pin_m, eq_256_pin_s;
    (* keep = "true", dont_touch = "true" *) wire eq_hm_m,      eq_hm_s;

    wire lockstep_fault =
        (fsm_m        != ~fsm_s)        ||
        (prov_m       != ~prov_s)       ||
        (unlk_m       != ~unlk_s)       ||
        (lock_m       != ~lock_s)       ||
        (sess_m       != ~sess_s)       ||
        (puf_ok_m     != ~puf_ok_s)     ||
        (b_m          != ~b_s)          ||
        (pin_ok_m     != ~pin_ok_s)     ||
        (pin_cmp_en_q    != ~pin_cmp_en_s)    ||
        (pub_unmask_en_q != ~pub_unmask_en_s) ||
        (enroll_m        != ~enroll_s)        ||
        (enroll_m        && ef_paired_lock)   ||
        (stage_owner_m   != ~stage_owner_s)   ||
        (vbat_dirty_m    != ~vbat_dirty_s)    ||
        (vbat_por_m   != ~vbat_por_s)   ||
        (rel_lock_m   != rel_lock_s_n)  ||
        (eq_256_pin_m == eq_256_pin_s)  ||
        (eq_hm_m      == eq_hm_s);

    wire fault_trigger = tamper_any | shield_alarm | vbat_fault | lockstep_fault | mode_conflict;

    assign tamper_alarm       = (fsm_m == S_TAMPER) | fault_trigger;
    assign lockstep_fault_out = lockstep_fault;
    assign vbat_force_dirty   = tamper_alarm;
    assign paired_lock_out    = ef_paired_lock;
    assign mode_eeprom_out    = ef_mode_eeprom;
    assign mode_antifuse_out  = ef_mode_antifuse;
    assign puf_ok_out         = puf_ok_m & ~puf_ok_s;
    assign provisioned        = prov_m & ~prov_s;
    assign unlocked           = unlk_m & ~unlk_s;
    assign locked             = lock_m & ~lock_s;
    assign session_active     = sess_m & ~sess_s;
    assign cmd_ready          = (fsm_m == S_IDLE) || (fsm_m == S_TAMPER);

    // ------------------------------------------------------------------------
    // 2-Share Boolean-Masked Secret Key Storage + Compact Overlaid Staging
    // Rev 3.5 Wave 6A+6B (-2,164 FFs!):
    //   - pair_key_a/b (512 FFs) eliminated -> computed on-the-fly in S_PAIRK_HM / S_SI_PAIRK!
    //   - dark_mask[1023:0] (1,024 FFs) overlaid on {sess_enc_a/b, sess_mac_a/b} (disjoint: !sess_m)
    //   - hlp_hash_calc[255:0] & syn_b0..2 (628 FFs) overlaid on {mkey_a/b, pin_hash_a[115:0]} (disjoint: !prov_m)
    //   - ALL overlaid FFs are 1-cycle zeroized upon boot/pair completion & on any tamper!
    // ------------------------------------------------------------------------
    reg [255:0] k_puf_a,    k_puf_b;
    reg [255:0] sess_enc_a, sess_enc_b;
    reg [255:0] sess_mac_a, sess_mac_b;
    reg [255:0] mkey_a,     mkey_b;
    reg [255:0] pin_hash_a, pin_hash_b; // P0-3 FIX: PIN hash stored in 2 Boolean shares!
    reg [31:0]  sess_seq;
    reg [31:0]  rand_ctr;

    wire [1023:0] dark_mask     = {sess_enc_a, sess_enc_b, sess_mac_a, sess_mac_b};
    wire [255:0]  hlp_hash_calc = mkey_a;
    wire [123:0]  syn_b0        = mkey_b[255:132];
    wire [123:0]  syn_b1        = mkey_b[131:8];
    wire [123:0]  syn_b2        = {mkey_b[7:0], pin_hash_a[115:0]};
    reg [9:0]    puf_good_cnt;
    reg [1:0]    blk_idx;
    reg [1:0]    sha_step;
    reg [7:0]    total_bch_err;
    reg [15:0]   min_puf_margin;

    // Compact overlaid staging registers (Wave 7B: nh_reg/nc_reg on io_buf, aead_tag_in on stage2 = -384 FFs!)
    reg [7:0]    in_op_reg;
    reg [287:0]  io_buf;        // Shared: {nh_reg, nc_reg, 32'd0} (SESSION_INIT) / 36B AEAD CT/PT (ENC_WRAP)
    wire [127:0] nh_reg = io_buf[287:160];
    wire [127:0] nc_reg = io_buf[159:32];
    reg [7:0]    resp_in_st;
    reg [255:0]  stage0;        // Shared: puf_b0[254:0] / tag_in_reg / exp_ct_mkey / imp_ct_mkey
    reg [255:0]  stage1;        // Shared: puf_b1[254:0] / exp_ct_pinh / imp_ct_pinh / H1_a
    reg [255:0]  stage2;        // Shared: puf_b2[254:0] / {aead_tag_in,128'd0} / trng_snap / imp_mac_in / H1_b
    reg [15:0]   imp_B;
    reg [1:0]    pub_phase;     // Audit P0-2: 3-phase pre/post settling barrier for glitch-free pub_unmask_en_q!
    reg          hm_local_wipe; // Audit P1-5: 1-cycle local wipe of u_hmac after S_PAIR_OUT / S_SI_DEVTAG!

    // Rev 3.5 Wave 5A: Overlay puf_b0/1/2 (765 FFs!) onto stage0/1/2 (strictly disjoint lifetimes;
    // S_KPUF_HASH & tamper zeroize all 768b before returning to S_IDLE!)
    wire [254:0] puf_b0 = stage0[254:0];
    wire [254:0] puf_b1 = stage1[254:0];
    wire [254:0] puf_b2 = stage2[254:0];

    // Direct combinational BCH & PLFUSE helper feeds (Wave 11: cyclic-rotated stage0/syn_b0 -> ZERO 3:1 wide muxes!)
    assign bch_mode_decode   = ~enroll_m;
    assign bch_word_in       = puf_b0;
    assign bch_syn_in        = syn_b0;
    assign ef_helper_hash_in = hlp_hash_calc;

    // ------------------------------------------------------------------------
    // Shared 2-Share DOM-Masked HMAC + Raw SHA-256 (ZERO duplicate input FFs!)
    // Rev 3.5: Factored key_sel + domain_tag + payload_sel eliminates giant
    //          23-way 440b/256b $pmux trees (~25k+ pre-map gates saved!).
    // ------------------------------------------------------------------------
    reg         hm_start;
    reg         hm_raw_mode, hm_raw_init, hm_unmask_en;
    wire [3:0]  hm_raw_widx;
    reg  [31:0] hm_raw_wa, hm_raw_wb;
    reg [2:0]   hm_ksel;
    reg         hm_kxor_s2;
    reg [31:0]  hm_tag_lo;
    reg [2:0]   hm_msel;
    reg [5:0]   hm_len;
    wire [255:0] hm_out_a, hm_out_b, hm_out;
    wire        hm_done, hm_busy;

    function [31:0] sel_w16;
        input [511:0] v; input [3:0] w;
        begin
            case (w)
                4'd0:  sel_w16 = v[511:480]; 4'd1:  sel_w16 = v[479:448];
                4'd2:  sel_w16 = v[447:416]; 4'd3:  sel_w16 = v[415:384];
                4'd4:  sel_w16 = v[383:352]; 4'd5:  sel_w16 = v[351:320];
                4'd6:  sel_w16 = v[319:288]; 4'd7:  sel_w16 = v[287:256];
                4'd8:  sel_w16 = v[255:224]; 4'd9:  sel_w16 = v[223:192];
                4'd10: sel_w16 = v[191:160]; 4'd11: sel_w16 = v[159:128];
                4'd12: sel_w16 = v[127:96];  4'd13: sel_w16 = v[95:64];
                4'd14: sel_w16 = v[63:32];   default: sel_w16 = v[31:0];
            endcase
        end
    endfunction

    function [31:0] sel_w8;
        input [255:0] v; input [2:0] w;
        begin
            case (w)
                3'd0: sel_w8 = v[255:224]; 3'd1: sel_w8 = v[223:192];
                3'd2: sel_w8 = v[191:160]; 3'd3: sel_w8 = v[159:128];
                3'd4: sel_w8 = v[127:96];  3'd5: sel_w8 = v[95:64];
                3'd6: sel_w8 = v[63:32];   default: sel_w8 = v[31:0];
            endcase
        end
    endfunction

    // Wave 11: direct 32-bit PUF SHA word mux (eliminates 512-bit 2:1 mux + 8 constant arms -> -768 MUX2s!)
    reg [31:0] w_puf_sha;
    always @(*) begin
        case ({sha_step[0], hm_raw_widx})
            5'd0:  w_puf_sha = 32'h5345_3033;
            5'd1:  w_puf_sha = 32'h5055_4600;
            5'd2:  w_puf_sha = puf_b0[254:223];
            5'd3:  w_puf_sha = puf_b0[222:191];
            5'd4:  w_puf_sha = puf_b0[190:159];
            5'd5:  w_puf_sha = puf_b0[158:127];
            5'd6:  w_puf_sha = puf_b0[126:95];
            5'd7:  w_puf_sha = puf_b0[94:63];
            5'd8:  w_puf_sha = puf_b0[62:31];
            5'd9:  w_puf_sha = {puf_b0[30:0], puf_b1[254]};
            5'd10: w_puf_sha = puf_b1[253:222];
            5'd11: w_puf_sha = puf_b1[221:190];
            5'd12: w_puf_sha = puf_b1[189:158];
            5'd13: w_puf_sha = puf_b1[157:126];
            5'd14: w_puf_sha = puf_b1[125:94];
            5'd15: w_puf_sha = puf_b1[93:62];
            5'd16: w_puf_sha = puf_b1[61:30];
            5'd17: w_puf_sha = {puf_b1[29:0], puf_b2[254:253]};
            5'd18: w_puf_sha = puf_b2[252:221];
            5'd19: w_puf_sha = puf_b2[220:189];
            5'd20: w_puf_sha = puf_b2[188:157];
            5'd21: w_puf_sha = puf_b2[156:125];
            5'd22: w_puf_sha = puf_b2[124:93];
            5'd23: w_puf_sha = puf_b2[92:61];
            5'd24: w_puf_sha = puf_b2[60:29];
            5'd25: w_puf_sha = {puf_b2[28:0], 3'd0};
            5'd26: w_puf_sha = {8'h80, 24'd0};
            5'd31: w_puf_sha = 32'd832;
            default: w_puf_sha = 32'd0;
        endcase
    end
    wire [375:0] syn_flat   = {syn_b0, syn_b1, syn_b2, 4'd0};
    wire [2:0]   w3         = hm_raw_widx[2:0];
    wire [31:0]  trng_w8_lo = sel_w8(trng_pool, w3);
    wire [31:0]  trng_w8    = hm_raw_widx[3] ? ~trng_w8_lo : trng_w8_lo;
    wire [31:0]  kpuf_maskw = (sha_step == 2'd0) ? trng_w8 : ~trng_w8;

    // Wave 10C: Single shared 32-bit word-mux per 256-bit register (reused across
    // HMAC key, HMAC msg, AND raw HELPER_HASH -> eliminates 9 wide mux trees!)
    wire [2:0]   st0_widx = (hm_msel == 3'd5 && !hm_raw_mode) ? (w3 - 3'd3) : w3;
    wire [2:0]   st1_widx = (fsm_m == S_IMP_MAC2)             ? (w3 - 3'd2) : w3;
    wire [2:0]   io_widx  = (hm_msel == 3'd6) ? w3 :
                            (hm_msel == 3'd1) ? (w3 - 3'd3) : (w3 - 3'd2);

    wire [31:0]  w_kpuf_a = sel_w8(k_puf_a,       w3);
    wire [31:0]  w_kpuf_b = sel_w8(k_puf_b,       w3);
    wire [31:0]  w_senc_a = sel_w8(sess_enc_a,    w3);
    wire [31:0]  w_senc_b = sel_w8(sess_enc_b,    w3);
    wire [31:0]  w_smac_a = sel_w8(sess_mac_a,    w3);
    wire [31:0]  w_smac_b = sel_w8(sess_mac_b,    w3);
    wire [31:0]  w_mkey_a = sel_w8(mkey_a,        w3);
    wire [31:0]  w_mkey_b = sel_w8(mkey_b,        w3);
    wire [31:0]  w_st0    = sel_w8(stage0,        st0_widx);
    wire [31:0]  w_st1    = sel_w8(stage1,        st1_widx);
    wire [31:0]  w_st2    = sel_w8(stage2,        w3);
    wire [31:0]  w_io     = sel_w8(io_buf[287:32], io_widx);

    reg [31:0] hm_ka_base, hm_kb;
    always @(*) begin
        case (hm_ksel)
            3'd0:    begin hm_ka_base = w_kpuf_a; hm_kb = w_kpuf_b; end
            3'd1:    begin hm_ka_base = w_st0;    hm_kb = w_st1;    end
            3'd2:    begin hm_ka_base = w_senc_a; hm_kb = w_senc_b; end
            3'd3:    begin hm_ka_base = w_smac_a; hm_kb = w_smac_b; end
            3'd4:    begin hm_ka_base = w_mkey_a; hm_kb = w_mkey_b; end
            default: begin hm_ka_base = w_st1;    hm_kb = w_st2;    end
        endcase
    end
    wire [31:0] hm_ka = hm_kxor_s2 ? (w_st2 ^ hm_ka_base) : hm_ka_base;

    wire        hm_use_imp_b = (fsm_m == S_IMP_MAC1 || fsm_m == S_IMP_KS0 || fsm_m == S_IMP_KS1);
    wire [15:0] hm_bval      = hm_use_imp_b ? imp_B : b_m;
    wire [7:0]  hm_opb       = (fsm_m == S_AEAD_RTAG) ? resp_in_st : in_op_reg;

    // Compact byte-shifted AEAD payload word for hm_msel == 3'd3 (words 3..12)
    reg [31:0] w_aead_m3;
    always @(*) begin
        case (hm_raw_widx)
            4'd3:  w_aead_m3 = {hm_opb,          io_buf[287:264]};
            4'd4:  w_aead_m3 = io_buf[263:232];
            4'd5:  w_aead_m3 = io_buf[231:200];
            4'd6:  w_aead_m3 = io_buf[199:168];
            4'd7:  w_aead_m3 = io_buf[167:136];
            4'd8:  w_aead_m3 = io_buf[135:104];
            4'd9:  w_aead_m3 = io_buf[103:72];
            4'd10: w_aead_m3 = io_buf[71:40];
            4'd11: w_aead_m3 = io_buf[39:8];
            4'd12: w_aead_m3 = {io_buf[7:0], 24'd0};
            default: w_aead_m3 = 32'd0;
        endcase
    end

    // Compact HELPER_HASH raw block word (reuses w_senc_a/b, w_smac_a/b, w_mkey_b with ZERO extra wide muxes!)
    reg [31:0] w_hlp_tail;
    always @(*) begin
        case (w3)
            3'd0: w_hlp_tail = pin_hash_a[115:84];
            3'd1: w_hlp_tail = pin_hash_a[83:52];
            3'd2: w_hlp_tail = pin_hash_a[51:20];
            3'd3: w_hlp_tail = {pin_hash_a[19:0], 4'd0, 8'h80};
            3'd7: w_hlp_tail = 32'd1400;
            default: w_hlp_tail = 32'd0;
        endcase
    end
    wire [31:0] w_hlp_sha = (sha_step == 2'd0) ? (hm_raw_widx[3] ? w_senc_b : w_senc_a) :
                            (sha_step == 2'd1) ? (hm_raw_widx[3] ? w_smac_b : w_smac_a) :
                                                 (hm_raw_widx[3] ? w_hlp_tail : w_mkey_b);

    reg [31:0] hm_mwa;
    always @(*) begin
        hm_mwa = 32'd0;
        if (hm_msel == 3'd6) begin
            hm_mwa = hm_raw_widx[3] ? 32'd0 : w_io;
        end else if (hm_raw_widx == 4'd0) begin
            hm_mwa = 32'h5345_3033; // Constant "SE03" prefix across all 18 HMAC domain tags!
        end else if (hm_raw_widx == 4'd1) begin
            hm_mwa = hm_tag_lo;
        end else begin
            case (hm_msel)
                3'd0: hm_mwa = 32'd0;
                3'd1: hm_mwa = (hm_raw_widx == 4'd2) ? rand_ctr : (hm_raw_widx <= 4'd6) ? w_io : 32'd0;
                3'd2: hm_mwa = (hm_raw_widx <= 4'd9) ? w_io : 32'd0;
                3'd3: hm_mwa = (hm_raw_widx == 4'd2) ? sess_seq : w_aead_m3;
                3'd4: hm_mwa = (hm_raw_widx <= 4'd9) ? ((fsm_m == S_IMP_MAC2) ? w_st1 : w_io) : 32'd0;
                3'd5: hm_mwa = (hm_raw_widx == 4'd2) ? {hm_bval, 16'h010A} : (hm_raw_widx <= 4'd10) ? w_st0 : 32'd0;
                default: hm_mwa = 32'd0;
            endcase
        end
    end

    // Compact control decoder (drives only 3b key_sel + 64b tag + 3b msg_sel!)
    always @(*) begin
        hm_raw_mode  = 1'b0;
        hm_raw_init  = 1'b1;
        hm_unmask_en = 1'b0; // DEFAULT MASKED: only unmask for public wire tags/outputs!
        hm_raw_wa    = 32'd0;
        hm_raw_wb    = 32'd0;
        hm_ksel      = 3'd0;
        hm_kxor_s2   = 1'b0;
        hm_tag_lo    = 32'd0;
        hm_msel      = 3'd0;
        hm_len       = 6'd8;
        case (fsm_m)
            S_RAND_HM: begin
                hm_unmask_en = 1'b1; hm_ksel = 3'd0; hm_kxor_s2 = 1'b1;
                hm_tag_lo = 32'h524E_4400; hm_msel = 3'd1; hm_len = 6'd12;
            end
            S_HLP_HASH: begin
                hm_raw_mode  = 1'b1;
                hm_raw_init  = (sha_step == 2'd0);
                hm_unmask_en = (sha_step == 2'd2);
                hm_raw_wa    = w_hlp_sha;
            end
            S_KPUF_HASH: begin
                hm_raw_mode  = 1'b1;
                hm_raw_init  = (sha_step == 2'd0);
                hm_unmask_en = 1'b0;
                hm_raw_wa    = w_puf_sha ^ kpuf_maskw;
                hm_raw_wb    = kpuf_maskw;
            end
            S_PAIRK_HM, S_SI_PAIRK: begin
                hm_ksel = 3'd0; hm_tag_lo = 32'h5041_4952; hm_msel = 3'd0; hm_len = 6'd8;
            end
            S_SI_CHK_HOST: begin
                hm_unmask_en = 1'b1; hm_ksel = 3'd3; // Transient pair_key_a/b in sess_mac_a/b!
                hm_tag_lo = 32'h4155_5448; hm_msel = 3'd2; hm_len = 6'd24;
            end
            S_SI_NC: begin
                hm_unmask_en = 1'b1; hm_ksel = 3'd1; hm_kxor_s2 = 1'b1;
                hm_tag_lo = 32'h4E43_0000; hm_msel = 3'd1; hm_len = 6'd28;
            end
            S_SI_SENC: begin
                hm_ksel = 3'd1; hm_tag_lo = 32'h5345_4E43; hm_msel = 3'd2; hm_len = 6'd40;
            end
            S_SI_SMAC: begin
                hm_ksel = 3'd1; hm_tag_lo = 32'h534D_4143; hm_msel = 3'd2; hm_len = 6'd40;
            end
            S_SI_DEVTAG: begin
                hm_unmask_en = 1'b1; hm_ksel = 3'd1;
                hm_tag_lo = 32'h4445_5600; hm_msel = 3'd2; hm_len = 6'd40;
            end
            S_AEAD_MAC: begin
                hm_unmask_en = 1'b1; hm_ksel = 3'd3;
                hm_tag_lo = 32'h4354_0000; hm_msel = 3'd3; hm_len = 6'd49;
            end
            S_AEAD_KS0: begin
                hm_unmask_en = 1'b1; hm_ksel = 3'd2;
                hm_tag_lo = 32'h4B53_3000; hm_msel = 3'd3; hm_len = 6'd12;
            end
            S_AEAD_KS1: begin
                hm_unmask_en = 1'b1; hm_ksel = 3'd2;
                hm_tag_lo = 32'h4B53_3100; hm_msel = 3'd3; hm_len = 6'd12;
            end
            S_PROV_PINH, S_REL_HMAC: begin
                hm_ksel = 3'd0; hm_tag_lo = 32'h5049_4E00; hm_msel = 3'd4; hm_len = 6'd40;
            end
            S_DRV_HMAC: begin
                hm_unmask_en = 1'b1; hm_ksel = 3'd4; hm_msel = 3'd6; hm_len = 6'd32;
            end
            S_EXP_KS0, S_IMP_KS0: begin
                hm_ksel = 3'd0; hm_tag_lo = 32'h424C_4230; hm_msel = 3'd5; hm_len = 6'd12;
            end
            S_EXP_KS1, S_IMP_KS1: begin
                hm_ksel = 3'd0; hm_tag_lo = 32'h424C_4231; hm_msel = 3'd5; hm_len = 6'd12;
            end
            S_EXP_MAC1, S_IMP_MAC1: begin
                hm_ksel = 3'd0; hm_tag_lo = 32'h424D_3100; hm_msel = 3'd5; hm_len = 6'd44;
            end
            S_EXP_MAC2: begin
                hm_unmask_en = 1'b1; hm_ksel = 3'd5;
                hm_tag_lo = 32'h424D_3200; hm_msel = 3'd4; hm_len = 6'd40;
            end
            S_IMP_MAC2: begin
                hm_unmask_en = 1'b1; hm_ksel = 3'd4;
                hm_tag_lo = 32'h424D_3200; hm_msel = 3'd4; hm_len = 6'd40;
            end
            S_AEAD_RKS0: begin
                hm_unmask_en = 1'b1; hm_ksel = 3'd2;
                hm_tag_lo = 32'h524B_5330; hm_msel = 3'd3; hm_len = 6'd12;
            end
            S_AEAD_RKS1: begin
                hm_unmask_en = 1'b1; hm_ksel = 3'd2;
                hm_tag_lo = 32'h524B_5331; hm_msel = 3'd3; hm_len = 6'd12;
            end
            S_AEAD_RTAG: begin
                hm_unmask_en = 1'b1; hm_ksel = 3'd3;
                hm_tag_lo = 32'h5254_4700; hm_msel = 3'd3; hm_len = 6'd49;
            end
            default: ;
        endcase
    end

`ifdef FORMAL
`ifdef FORMAL_IFT
    wire [255:0] sym_crypto_a = ift_sym_a;
    wire [255:0] sym_crypto_b = ift_sym_b;
`else
    (* anyseq *) wire [255:0] sym_crypto_a;
    (* anyseq *) wire [255:0] sym_crypto_b;
`endif
    reg hm_done_f;
    reg [255:0] hm_fa, hm_fb, hm_fpub;
    always @(posedge clk) begin
        if (!rst_n || tamper_alarm) begin
            hm_done_f <= 1'b0; hm_fa <= 256'd0; hm_fb <= 256'd0; hm_fpub <= 256'd0;
        end else begin
            hm_done_f <= hm_start;
            if (hm_start) begin
                hm_fa   <= sym_crypto_a;
                hm_fb   <= sym_crypto_b;
                hm_fpub <= hm_unmask_en ? (sym_crypto_a ^ sym_crypto_b) : 256'd0;
            end
        end
    end
    assign hm_out_a    = hm_fa;
    assign hm_out_b    = hm_fb;
    assign hm_out      = hm_fpub;
    assign hm_done     = hm_done_f;
    assign hm_busy     = 1'b0;
`ifdef FORMAL_IFT
    assign hm_raw_widx = ift_widx;
`else
    assign hm_raw_widx = 4'd0;
`endif
`else
    ironse03_hmac_masked u_hmac (
        .clk          (clk),
        .rst_n        (rst_n),
        .wipe         (tamper_alarm | hm_local_wipe),
        .start        (hm_start),
        .raw_mode     (hm_raw_mode),
        .raw_init_iv  (hm_raw_init),
        .unmask_en    (hm_unmask_en),
        .word_idx     (hm_raw_widx),
        .raw_word_a   (hm_raw_wa),
        .raw_word_b   (hm_raw_wb),
        .key_word_a   (hm_ka),
        .key_word_b   (hm_kb),
        .msg_word_a   (hm_mwa),
        .msg_word_b   (32'd0),
        .msg_len      (hm_len),
        .trng_rand   (trng_pool[31:0] ^ trng_pool[159:128]),
        .jitter_bits (trng_pool[2:0]),
        .mac_a       (hm_out_a),
        .mac_b       (hm_out_b),
        .mac         (hm_out),
        .done        (hm_done),
        .busy        (hm_busy)
    );
`endif

    // Audit Wave 5C P0-1 + IFT P0 FIX: Strictly REGISTERED, DUAL-RAIL, FAIL-CLOSED PIN compare enable!
    //   - pin_cmp_en_q == 1 && pin_cmp_en_s == 0 ONLY during S_REL_VFY1 & S_REL_VFY2 (0 during HMAC!)
    //   - When disabled (OR if glitched 1->0 by laser!), eq_256_pin_m is FORCED 0 and eq_256_pin_s FORCED 1
    //     (closing the 0==0 fail-open bypass caught by Formal IFT!), AND mismatch trips lockstep_fault!
    (* keep = "true", dont_touch = "true" *) wire         pin_cmp_ok = pin_cmp_en_q & ~pin_cmp_en_s;
    (* keep = "true", dont_touch = "true" *) wire [255:0] pin_diff_a = (hm_out_a ^ pin_hash_a) & {256{pin_cmp_en_q}};
    (* keep = "true", dont_touch = "true" *) wire [255:0] pin_diff_b = (hm_out_b ^ pin_hash_b) & {256{~pin_cmp_en_s}};
`ifdef FORMAL_FI
`ifdef FORMAL_FI2
    assign eq_256_pin_m  = (pin_cmp_ok && (pin_diff_a == pin_diff_b)) ^ (fi_en && fi_sel == 5'd26) ^ (fi2_en && fi2_sel == 5'd26);
    assign eq_256_pin_s  = ((!pin_cmp_ok) || (pin_diff_a != pin_diff_b)) ^ (fi_en && fi_sel == 5'd27) ^ (fi2_en && fi2_sel == 5'd27);
`else
    assign eq_256_pin_m  = (pin_cmp_ok && (pin_diff_a == pin_diff_b)) ^ (fi_en && fi_sel == 5'd26);
    assign eq_256_pin_s  = ((!pin_cmp_ok) || (pin_diff_a != pin_diff_b)) ^ (fi_en && fi_sel == 5'd27);
`endif
`else
    assign eq_256_pin_m  = pin_cmp_ok && (pin_diff_a == pin_diff_b);
    assign eq_256_pin_s  = (!pin_cmp_ok) || (pin_diff_a != pin_diff_b);
`endif

    (* keep = "true", dont_touch = "true" *) wire pub_unmask_ok = pub_unmask_en_q & ~pub_unmask_en_s;
    wire [255:0] pub_src_a = (fsm_m == S_EXP_KS0_OUT) ? stage0 : stage1;
    wire [255:0] pub_src_b = stage2;
    (* keep = "true", dont_touch = "true" *) wire [255:0] pub_u_a = pub_src_a & {256{pub_unmask_ok}};
    (* keep = "true", dont_touch = "true" *) wire [255:0] pub_u_b = pub_src_b & {256{pub_unmask_ok}};
    (* keep = "true", dont_touch = "true" *) wire [255:0] pub_recomb = pub_u_a ^ pub_u_b;

    // Rev 3.5 Wave 2B+7B: Single shared complementary dual-rail 256-bit comparator (3-way mux!)
    wire [255:0] hm_cmp_lhs = (fsm_m == S_AEAD_MAC) ? {hm_out[255:128], 128'd0} : hm_out;
    wire [255:0] hm_cmp_rhs = (fsm_m == S_SI_CHK_HOST) ? stage0 :
                              (fsm_m == S_AEAD_MAC || fsm_m == S_IMP_MAC2) ? stage2 : ef_helper_hash;
`ifdef FORMAL_FI
`ifdef FORMAL_FI2
    assign eq_hm_m = (hm_cmp_lhs == hm_cmp_rhs) ^ (fi_en && fi_sel == 5'd28) ^ (fi2_en && fi2_sel == 5'd28);
    assign eq_hm_s = (hm_cmp_lhs != hm_cmp_rhs) ^ (fi_en && fi_sel == 5'd29) ^ (fi2_en && fi2_sel == 5'd29);
`else
    assign eq_hm_m = (hm_cmp_lhs == hm_cmp_rhs) ^ (fi_en && fi_sel == 5'd28);
    assign eq_hm_s = (hm_cmp_lhs != hm_cmp_rhs) ^ (fi_en && fi_sel == 5'd29);
`endif
`else
    assign eq_hm_m = (hm_cmp_lhs == hm_cmp_rhs);
    assign eq_hm_s = (hm_cmp_lhs != hm_cmp_rhs);
`endif
    // Dual-rail unlocked vault guard
    (* keep = "true", dont_touch = "true" *) wire vault_unlk_ok = (prov_m && !prov_s) && (unlk_m && !unlk_s) && (!lock_m && lock_s);

    // Async-reset VBAT control strobes (P0-4 FIX: immune to VDD POR race!)
    reg next_dirty_m, next_dirty_s, next_clean_m, next_clean_s;
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            vbat_dirty_req_m <= 1'b0; vbat_dirty_req_s <= 1'b1;
            vbat_clean_req_m <= 1'b0; vbat_clean_req_s <= 1'b1;
        end else if (fault_trigger || fsm_m == S_TAMPER) begin
            vbat_dirty_req_m <= 1'b0; vbat_dirty_req_s <= 1'b1;
            vbat_clean_req_m <= 1'b0; vbat_clean_req_s <= 1'b1;
        end else begin
            vbat_dirty_req_m <= next_dirty_m; vbat_dirty_req_s <= next_dirty_s;
            vbat_clean_req_m <= next_clean_m; vbat_clean_req_s <= next_clean_s;
        end
    end

    reg        qa_is_af;

    always @(*) begin
        next_dirty_m = 1'b0; next_dirty_s = 1'b1;
        next_clean_m = 1'b0; next_clean_s = 1'b1;
        if (fsm_m == S_PROV_PINH && hm_done && !ef_mode_eeprom) begin
            // Only reached AFTER S_PROV_BURN strictly blew 1 PLFUSE or Antifuse!
            next_clean_m = 1'b1; next_clean_s = 1'b0;
        end else if (fsm_m == S_REL_GATE && !rel_lock_m && !ef_mode_eeprom && !vbat_dirty_m) begin
            next_dirty_m = 1'b1; next_dirty_s = 1'b0;
        end else if (fsm_m == S_REL_BURN && burn_done && burn_ok && !burn_err) begin
            next_dirty_m = 1'b1; next_dirty_s = 1'b0;
        end else if (fsm_m == S_REL_VFY2 && eq_256_pin_m && !eq_256_pin_s && pin_ok_m && !pin_ok_s && !ef_mode_eeprom) begin
            next_clean_m = 1'b1; next_clean_s = 1'b0;
        end else if (fsm_m == S_IMP_MAC2 && hm_done && eq_hm_m && !eq_hm_s && !ef_mode_eeprom) begin
            // P0-1 FIX: Importing ANY blob in PLFUSE/ANTIFUSE mode forces VBAT DIRTY!
            next_dirty_m = 1'b1; next_dirty_s = 1'b0;
        end
    end

    task set_fsm;
        input [5:0] nxt;
        begin fsm_m <= nxt; fsm_s <= ~nxt; end
    endtask

    task set_owner;
        input [2:0] nxt;
        begin stage_owner_m <= nxt; stage_owner_s <= ~nxt; end
    endtask

    // 16-bit pulse width clamp helper (fixes P2-4 truncation!)
    wire [15:0] req_pls_16 = cmd_arg[439:424];
    wire [10:0] req_pls_11 = (req_pls_16 > 16'd1000) ? 11'd1000 : req_pls_16[10:0];

    // Audit P1-1 FIX: Strict EEPROM pulse bounds (10 us..100 ms @ 10 MHz in ASIC)
    localparam [19:0] EE_MIN_PLS =
`ifdef SIMULATION
        20'd1;
`elsif FORMAL
        20'd1;
`else
        20'd100;       // 10 us minimum @ 10 MHz
`endif
    localparam [19:0] EE_MAX_PLS =
`ifdef SIMULATION
        20'd1000;
`elsif FORMAL
        20'd1000;
`else
        20'd1000000;   // 100 ms maximum @ 10 MHz
`endif

    // Rev 3.5 Wave 3A+7D: Direct-capture response handshake (0 resp_data FFs -> -463 FFs,
    // captured straight into ironse03_spi_slave.t_buf on the exact same clock edge!)
    reg [383:0] hlp_chunk_w;
    always @(*) begin
        case (cmd_arg[433:432])
            2'd0: hlp_chunk_w = dark_mask[1023:640];
            2'd1: hlp_chunk_w = dark_mask[639:256];
            2'd2: hlp_chunk_w = {dark_mask[255:0], syn_flat[375:248]};
            2'd3: hlp_chunk_w = {syn_flat[247:0], 136'd0};
        endcase
    end
    wire [2:0] qa_resp_bits = qa_is_af ? {af_op_ok, af_qa_strict, af_qa_loose}
                                       : {ef_op_ok, ef_qa_strict, ef_qa_loose};

    reg [447:0] resp_payload_w;
    always @(*) begin
        resp_payload_w = 448'd0;
        case (fsm_m)
            S_IDLE: begin
                if (cmd_code == CMD_INFO) begin
                    resp_payload_w = {
                        64'h4952_4F4E_5345_3033, // "IRONSE03" (8B)
                        8'h35,                   // Rev 3.5 (1B)
                        {ef_paired_lock, puf_ok_m, prov_m, unlk_m, lock_m, sess_m, vbat_por_m, ef_mode_eeprom},
                        active_F,                // 16-bit active monotonic counter F (2B)
                        b_m,                     // 16-bit B (2B)
                        active_rem,              // 16-bit active fuses/antifuses remaining (2B)
                        {6'd0, ef_mode_antifuse, vbat_dirty_m},
                        {4'd0, attempts_left},
                        {4'd0, ee_tries_avail},
                        total_bch_err,
                        ef_helper_hash[255:192],
                        224'd0
                    };
                end else if (cmd_code == CMD_FACTORY_CFG && !ef_paired_lock && cmd_arg[447:440] == 8'h04) begin
                    resp_payload_w = {hlp_chunk_w, 64'd0};
                end
            end
            S_RAND_HM:      resp_payload_w = {hm_out, 192'd0};
            S_FACT_QA_WAIT: resp_payload_w = {5'd0, qa_resp_bits, 440'd0};
            S_KPUF_HASH:    resp_payload_w = {total_bch_err, hlp_hash_calc, 184'd0};
            S_PAIR_OUT:     resp_payload_w = {pub_recomb, 192'd0};
            S_SI_DEVTAG:    resp_payload_w = {nc_reg, hm_out, 64'd0};
            S_AEAD_RTAG:    resp_payload_w = {resp_in_st, io_buf, hm_out[255:128], 24'd0};
            default:        resp_payload_w = 448'd0;
        endcase
    end

    always @(*) begin
        resp_valid  = 1'b0;
        resp_status = ST_OK;
        resp_len    = 6'd0;
        if (!rst_n) begin
            resp_valid = 1'b0;
        end else if (fault_trigger || fsm_m == S_TAMPER) begin
            if (cmd_valid) begin
                resp_valid  = 1'b1;
                resp_status = ST_TAMPERED;
                resp_len    = 6'd0;
            end
        end else begin
            case (fsm_m)
                S_IDLE: if (cmd_valid) begin
                    case (cmd_code)
                        CMD_INFO: begin
                            resp_valid = 1'b1; resp_status = ST_OK; resp_len = 6'd28;
                        end
                        CMD_RANDOM: if (!trng_ready || !trng_health_ok) begin
                            resp_valid = 1'b1; resp_status = ST_TRNG_FAIL;
                        end
                        CMD_FACTORY_CFG: begin
                            if (ef_paired_lock) begin
                                resp_valid = 1'b1; resp_status = ST_LOCKED;
                            end else begin
                                case (cmd_arg[447:440])
                                    8'h01, 8'h06: begin resp_valid = 1'b1; resp_status = ST_OK; end
                                    8'h02, 8'h05: ;
                                    8'h03: if (puf_busy) begin resp_valid = 1'b1; resp_status = ST_NOT_READY; end
                                    8'h04: begin
                                        resp_valid = 1'b1; resp_status = ST_OK;
                                        resp_len   = (cmd_arg[433:432] == 2'd3) ? 6'd31 : 6'd48;
                                    end
                                    8'h07: begin
                                        resp_valid = 1'b1;
                                        if (cmd_len != 6'd4 || cmd_arg[439:436] != 4'd0 ||
                                            cmd_arg[435:416] < EE_MIN_PLS || cmd_arg[435:416] > EE_MAX_PLS)
                                            resp_status = ST_BAD_ARG;
                                        else
                                            resp_status = ST_OK;
                                    end
                                    default: begin resp_valid = 1'b1; resp_status = ST_BAD_ARG; end
                                endcase
                            end
                        end
                        CMD_PAIR_ONCE: begin
                            if (ef_paired_lock) begin
                                resp_valid = 1'b1; resp_status = ST_LOCKED;
                            end else if (!puf_ok_m) begin
                                resp_valid = 1'b1; resp_status = ST_NOT_READY;
                            end else if (cmd_len >= 6'd1 && cmd_arg[441:440] == 2'b11) begin
                                resp_valid = 1'b1; resp_status = ST_BAD_ARG;
                            end
                        end
                        CMD_LOAD_HELPER: begin
                            if (!ef_paired_lock) begin
                                resp_valid = 1'b1; resp_status = ST_NOT_READY;
                            end else if (puf_ok_m) begin
                                resp_valid = 1'b1; resp_status = ST_LOCKED;
                            end else if (cmd_arg[441:440] != 2'd3) begin
                                resp_valid = 1'b1; resp_status = ST_OK;
                            end
                        end
                        CMD_SESSION_INIT: begin
                            if (!puf_ok_m || !ef_paired_lock) begin
                                resp_valid = 1'b1; resp_status = ST_NOT_READY;
                            end else if (!trng_ready || !trng_health_ok) begin
                                resp_valid = 1'b1; resp_status = ST_TRNG_FAIL;
                            end else if (cmd_len != 6'd48) begin
                                resp_valid = 1'b1; resp_status = ST_BAD_ARG;
                            end
                        end
                        CMD_ENC_WRAP: begin
                            if (!sess_m || sess_s || sess_seq == 32'hFFFF_FFFE + 32'd1) begin
                                resp_valid = 1'b1; resp_status = ST_NO_SESSION;
                            end else if (cmd_len != 6'd53) begin
                                resp_valid = 1'b1; resp_status = ST_BAD_ARG;
                            end
                        end
                        default: begin
                            resp_valid = 1'b1; resp_status = ST_BAD_CMD;
                        end
                    endcase
                end
                S_RAND_HM: if (hm_done) begin
                    resp_valid = 1'b1; resp_status = ST_OK; resp_len = 6'd32;
                end
                S_FACT_QA_WAIT: if (qa_is_af ? af_op_done : ef_op_done) begin
                    resp_valid  = 1'b1;
                    resp_status = (qa_is_af ? af_op_ok : ef_op_ok) ? ST_OK : ST_EFUSE_ERR;
                    resp_len    = 6'd1;
                end
                S_PUF_SCAN: if (puf_done && (puf_good_cnt != PUF_GOOD_TARGET[9:0])) begin
                    resp_valid = 1'b1; resp_status = ST_PUF_FAIL;
                end
                S_BCH_RUN: if (bch_done && !enroll_m && bch_decode_fail) begin
                    resp_valid = 1'b1; resp_status = ST_PUF_FAIL;
                end
                S_HLP_HASH: if (hm_done && (sha_step >= 2'd2) && !enroll_m && (!eq_hm_m || eq_hm_s)) begin
                    resp_valid = 1'b1; resp_status = ST_AUTH_FAIL;
                end
                S_KPUF_HASH: if (hm_done && (sha_step != 2'd0)) begin
                    resp_valid = 1'b1; resp_status = ST_OK; resp_len = 6'd33;
                end
                S_PAIR_BURN: if (ef_op_done && !(ef_op_ok && ef_paired_lock)) begin
                    resp_valid = 1'b1; resp_status = ST_EFUSE_ERR;
                end
                S_PAIR_OUT: if (pub_phase == 2'd1) begin
                    resp_valid = 1'b1; resp_status = ST_OK; resp_len = 6'd32;
                end
                S_SI_CHK_HOST: if (hm_done && (!eq_hm_m || eq_hm_s)) begin
                    resp_valid = 1'b1; resp_status = ST_AUTH_FAIL;
                end
                S_SI_DEVTAG: if (hm_done) begin
                    resp_valid = 1'b1; resp_status = ST_OK; resp_len = 6'd48;
                end
                S_AEAD_MAC: if (hm_done && (!eq_hm_m || eq_hm_s)) begin
                    resp_valid = 1'b1; resp_status = ST_AUTH_FAIL;
                end
                S_AEAD_RTAG: if (hm_done) begin
                    resp_valid = 1'b1; resp_status = ST_OK; resp_len = 6'd53;
                end
                default: ;
            endcase
        end
    end

    assign resp_data = (resp_valid && rst_n && !fault_trigger && fsm_m != S_TAMPER) ? resp_payload_w : 448'd0;

    // Rev 3.5 Wave 4B+5A+7B: Factor wide-bus mux trees into single flat post-case muxes!
    reg [1:0]  puf_b_op; // 0=HOLD, 1=ZERO, 2=SHIFT, 3=BCH_LOAD
    reg [2:0]  dm_op;    // 0=HOLD, 1=ZERO, 2=SHIFT0, 3=SHIFT1, 4=ROT, 5=LD0, 6=LD1, 7=LD2
    reg [2:0]  s0_op;    // 0=HOLD, 1=CMD_TAG, 2=IO_HI, 3=MKEY_XOR, 4=PUB, 5=ZERO, 6=SMAC_A
    reg [2:0]  s1_op;    // 0=HOLD, 1=IO_HI, 2=PINH_XOR, 3=PUB, 4=HM_A, 5=ZERO, 6=SMAC_B
    reg [2:0]  s2_op;    // 0=HOLD, 1=ZERO, 2=TRNG, 3=IO_HI, 4=MKEYB_XOR, 5=PINHB_XOR, 6=HM_B, 7=AEAD_TAG
    reg [2:0]  mk_op;    // Wave 12A: flat post-case mkey_a/b write opcode (collapses 12-way $pmux!)
    reg [2:0]  ph_op;    // Wave 12A: flat post-case pin_hash_a/b + BCH rotate opcode (collapses 10-way $pmux!)
    reg [3:0]  io_op;
    reg [47:0] io_hdr48;
    localparam [3:0] IO_HOLD   = 4'd0;
    localparam [3:0] IO_ZERO   = 4'd1;
    localparam [3:0] IO_CMD    = 4'd2;
    localparam [3:0] IO_XOR_HI = 4'd3;
    localparam [3:0] IO_XOR_LO = 4'd4;
    localparam [3:0] IO_STAGE1 = 4'd5;
    localparam [3:0] IO_HM     = 4'd6;
    localparam [3:0] IO_PUB_B  = 4'd7;
    localparam [3:0] IO_PUB_Z  = 4'd8;
    localparam [3:0] IO_HDR48  = 4'd9;
    localparam [3:0] IO_SI_NH  = 4'd10;
    localparam [3:0] IO_SI_NC  = 4'd11;

    always @(posedge clk) begin
        if (!rst_n) begin
            fsm_m <= S_BOOT_WAIT; fsm_s <= ~S_BOOT_WAIT;
            prov_m <= 1'b0; prov_s <= 1'b1;
            unlk_m <= 1'b0; unlk_s <= 1'b1;
            lock_m <= 1'b0; lock_s <= 1'b1;
            sess_m <= 1'b0; sess_s <= 1'b1;
            puf_ok_m <= 1'b0; puf_ok_s <= 1'b1;
            b_m <= 16'd0; b_s <= ~16'd0;
            pin_ok_m <= 1'b0; pin_ok_s <= 1'b1;

            puf_start <= 1'b0; bch_start <= 1'b0;
            ef_cfg_pulse_wr <= 1'b0; ef_cfg_pulse_cycles <= 11'd200;
            ef_op_start <= 1'b0; ef_op_code <= 2'd0; ef_qa_bit_idx <= 5'd0;
            ef_req_mode_eeprom <= 1'b0; ef_req_mode_antifuse <= 1'b0;
            af_cfg_pulse_wr <= 1'b0; af_cfg_pulse_cycles <= 11'd100;
            af_op_start <= 1'b0; af_op_code <= 2'd0; af_qa_bit_idx <= 5'd0;
            qa_is_af <= 1'b0;
            ee_cfg_pulse_wr <= 1'b0; ee_cfg_pulse_cycles <= 20'd50000;
            ee_op_start <= 1'b0; ee_op_code <= 2'd0;
            hm_start <= 1'b0;

            k_puf_a <= 256'd0; k_puf_b <= 256'd0;
            sess_enc_a <= 256'd0; sess_enc_b <= 256'd0;
            sess_mac_a <= 256'd0; sess_mac_b <= 256'd0;
            mkey_a <= 256'd0; mkey_b <= 256'd0;
            pin_hash_a <= 256'd0; pin_hash_b <= 256'd0;
            sess_seq <= 32'd0; rand_ctr <= 32'd0;
            puf_good_cnt <= 10'd0; blk_idx <= 2'd0; sha_step <= 2'd0;
            enroll_m <= 1'b0; enroll_s <= 1'b1; total_bch_err <= 8'd0; min_puf_margin <= 16'd64;
            in_op_reg <= 8'd0;
            io_buf <= 288'd0; resp_in_st <= ST_OK;
            stage0 <= 256'd0; stage1 <= 256'd0; stage2 <= 256'd0; imp_B <= 16'd0;
            stage_owner_m <= 3'd0; stage_owner_s <= 3'd7; pin_cmp_en_q <= 1'b0; pin_cmp_en_s <= 1'b1; pub_unmask_en_q <= 1'b0; pub_unmask_en_s <= 1'b1;
            pub_phase <= 2'd0; hm_local_wipe <= 1'b0;
        end else if (fault_trigger || fsm_m == S_TAMPER) begin
            // 1-CYCLE COMPLETE SECRET & BUFFER ZEROIZATION (fixes P1-2!)
            fsm_m <= S_TAMPER; fsm_s <= ~S_TAMPER;
            prov_m <= 1'b0; prov_s <= 1'b1;
            unlk_m <= 1'b0; unlk_s <= 1'b1;
            lock_m <= 1'b1; lock_s <= 1'b0;
            sess_m <= 1'b0; sess_s <= 1'b1;
            puf_ok_m <= 1'b0; puf_ok_s <= 1'b1;
            pin_ok_m <= 1'b0; pin_ok_s <= 1'b1;
            enroll_m <= 1'b0; enroll_s <= 1'b1;
            pin_cmp_en_q <= 1'b0; pin_cmp_en_s <= 1'b1; pub_unmask_en_q <= 1'b0; pub_unmask_en_s <= 1'b1;
            stage_owner_m <= 3'd0; stage_owner_s <= 3'd7;
            pub_phase <= 2'd0; hm_local_wipe <= 1'b0;
            k_puf_a <= 256'd0; k_puf_b <= 256'd0;
            sess_enc_a <= 256'd0; sess_enc_b <= 256'd0;
            sess_mac_a <= 256'd0; sess_mac_b <= 256'd0;
            mkey_a <= 256'd0; mkey_b <= 256'd0;
            pin_hash_a <= 256'd0; pin_hash_b <= 256'd0;
            io_buf <= 288'd0; stage0 <= 256'd0; stage1 <= 256'd0; stage2 <= 256'd0; imp_B <= 16'd0;
            puf_start <= 1'b0; bch_start <= 1'b0; ef_op_start <= 1'b0;
            ef_cfg_pulse_wr <= 1'b0; af_op_start <= 1'b0; af_cfg_pulse_wr <= 1'b0;
            hm_start <= 1'b0; ee_op_start <= 1'b0; ee_cfg_pulse_wr <= 1'b0;
        end else begin
            puf_b_op        = 2'd0;
            dm_op           = 3'd0;
            s0_op           = 3'd0;
            s1_op           = 3'd0;
            s2_op           = 3'd0;
            mk_op           = 3'd0;
            ph_op           = 3'd0;
            io_op           = IO_HOLD;
            io_hdr48        = 48'd0;
            puf_start       <= 1'b0;
            bch_start       <= 1'b0;
            ef_op_start     <= 1'b0;
            ef_cfg_pulse_wr <= 1'b0;
            af_op_start     <= 1'b0;
            af_cfg_pulse_wr <= 1'b0;
            hm_start        <= 1'b0;
            hm_local_wipe   <= 1'b0;
            ee_cfg_pulse_wr <= 1'b0;
            ee_op_start     <= 1'b0;

            case (fsm_m)
                S_BOOT_WAIT: if (ef_boot_ready && af_boot_ready) set_fsm(S_IDLE);

                S_IDLE: if (cmd_valid) begin
                    case (cmd_code)
                        CMD_INFO: ;

                        CMD_RANDOM: begin
                            if (trng_ready && trng_health_ok) begin
                                s2_op     = 3'd2; // Latch stable TRNG snapshot before S_RAND_HM (P1-02)
                                rand_ctr <= rand_ctr + 32'd1;
                                hm_start <= 1'b1;
                                set_fsm(S_RAND_HM);
                            end
                        end

                        CMD_FACTORY_CFG: begin
                            if (!ef_paired_lock) begin
                                case (cmd_arg[447:440])
                                    8'h01: begin
                                        ef_cfg_pulse_cycles <= req_pls_11;
                                        ef_cfg_pulse_wr     <= 1'b1;
                                    end
                                    8'h02: begin
                                        qa_is_af      <= 1'b0;
                                        ef_qa_bit_idx <= cmd_arg[436:432];
                                        ef_op_code    <= 2'd2;
                                        ef_op_start   <= 1'b1;
                                        set_fsm(S_FACT_QA_WAIT);
                                    end
                                    8'h03: begin
                                        if (!puf_busy) begin
                                            puf_ok_m       <= 1'b0; puf_ok_s <= 1'b1; // Clear stale puf_ok (P2-1!)
                                            // Audit P1-4 FIX: Zero stale k_puf & overlaid helper regs before re-enrollment!
                                            k_puf_a        <= 256'd0; k_puf_b <= 256'd0;
                                            mk_op           = 3'd1; ph_op = 3'd1;
                                            min_puf_margin <= (cmd_len >= 6'd3) ? cmd_arg[439:424] : 16'd64;
                                            enroll_m       <= 1'b1; enroll_s <= 1'b0;
                                            dm_op           = 3'd1;
                                            puf_b_op        = 2'd1;
                                            puf_good_cnt   <= 10'd0;
                                            puf_start      <= 1'b1;
                                            set_fsm(S_PUF_SCAN);
                                        end
                                    end
                                    8'h04: ;
                                    8'h05: begin // Pre-lock Gate-Oxide Antifuse QA burn & strict/loose margin read
                                        qa_is_af      <= 1'b1;
                                        af_qa_bit_idx <= cmd_arg[436:432];
                                        af_op_code    <= 2'd2;
                                        af_op_start   <= 1'b1;
                                        set_fsm(S_FACT_QA_WAIT);
                                    end
                                    8'h06: begin // Pre-lock Gate-Oxide Antifuse V_HV_PROG pulse width calibration
                                        af_cfg_pulse_cycles <= req_pls_11;
                                        af_cfg_pulse_wr     <= 1'b1;
                                    end
                                    8'h07: begin // Pre-lock Single-Poly EEPROM Fowler-Nordheim tunneling pulse (20-bit, 10us..100ms)
                                        if (cmd_len == 6'd4 && cmd_arg[439:436] == 4'd0 &&
                                            cmd_arg[435:416] >= EE_MIN_PLS && cmd_arg[435:416] <= EE_MAX_PLS) begin
                                            ee_cfg_pulse_cycles <= cmd_arg[435:416];
                                            ee_cfg_pulse_wr     <= 1'b1;
                                        end
                                    end
                                    default: ;
                                endcase
                            end
                        end

                        CMD_PAIR_ONCE: begin
                            if (!ef_paired_lock && puf_ok_m && !(cmd_len >= 6'd1 && cmd_arg[441:440] == 2'b11)) begin
                                enroll_m             <= 1'b0; enroll_s <= 1'b1; // Clear enroll BEFORE ef_paired_lock rises!
                                ef_req_mode_eeprom   <= (cmd_len >= 6'd1) ? (cmd_arg[441:440] == 2'b01) : 1'b0;
                                ef_req_mode_antifuse <= (cmd_len >= 6'd1) ? (cmd_arg[441:440] == 2'b10) : 1'b0;
                                ef_op_code           <= 2'd3;
                                ef_op_start          <= 1'b1;
                                set_fsm(S_PAIR_BURN);
                            end
                        end

                        // P2-1 & Wave 6A: CMD_LOAD_HELPER requires ef_paired_lock == 1 && !puf_ok_m
                        // (strictly disjoint from active session/vault keys!)
                        CMD_LOAD_HELPER: begin
                            if (ef_paired_lock && !puf_ok_m) begin
                                case (cmd_arg[441:440])
                                    2'd0: dm_op = 3'd5;
                                    2'd1: dm_op = 3'd6;
                                    2'd2: begin
                                        dm_op = 3'd7;
                                        mk_op = 3'd6; // mkey_b[255:128] <= cmd_arg[183:56]
                                    end
                                    2'd3: begin
                                        mk_op = 3'd7; // mkey_b[127:0] <= cmd_arg[439:312]
                                        ph_op = 3'd5; // pin_hash_a[115:0] <= cmd_arg[311:196]
                                        enroll_m <= 1'b0; enroll_s <= 1'b1; sha_step <= 2'd0; hm_start <= 1'b1;
                                        set_fsm(S_HLP_HASH);
                                    end
                                endcase
                            end
                        end

                        CMD_SESSION_INIT: begin
                            if (puf_ok_m && ef_paired_lock && trng_ready && trng_health_ok && cmd_len == 6'd48) begin
                                sess_m     <= 1'b0; sess_s <= 1'b1;
                                // Audit P1-5 FIX: Zero prior session keys immediately on new session handshake (via shared dm_op)!
                                dm_op       = 3'd1;
                                io_op       = IO_SI_NH;
                                s0_op       = 3'd1; // host_tag
                                set_owner(3'd0);
                                hm_start   <= 1'b1;
                                set_fsm(S_SI_PAIRK);
                            end
                        end

                        CMD_ENC_WRAP: begin
                            if (sess_m && !sess_s && (sess_seq != 32'hFFFF_FFFE + 32'd1) && cmd_len == 6'd53) begin
                                in_op_reg <= cmd_arg[447:440];
                                io_op      = IO_CMD;
                                s2_op      = 3'd7; // Overlay aead_tag_in on stage2[255:128] (-128 FFs!)
                                hm_start  <= 1'b1;
                                set_fsm(S_AEAD_MAC);
                            end
                        end

                        default: ;
                    endcase
                end

                S_RAND_HM: if (hm_done) begin
                    s2_op = 3'd1; // Audit P2-2 FIX: Zero TRNG snapshot in stage2 upon return!
                    set_fsm(S_IDLE);
                end

                S_FACT_QA_WAIT: if (qa_is_af ? af_op_done : ef_op_done) begin
                    set_fsm(S_IDLE);
                end

                // Clean PUF scan: puf_done pulses 1 cycle AFTER final puf_bit_valid (fixes P0-4/P0-5/P1-1!)
                // Rev 3.5 Opt #1: Pure shift/rotate registers for dark_mask (1024b) & puf_b0..2 (765b)
                // since puf_pair_idx streams strictly 0..1023 -> eliminates ~180k dynamic mux/demux gates!
                S_PUF_SCAN: begin
                    if (puf_bit_valid) begin
                        if (enroll_m) begin
                            if (puf_bit_stable && puf_bit_margin >= min_puf_margin && puf_good_cnt < PUF_GOOD_TARGET[9:0]) begin
                                dm_op    = 3'd3;
                                puf_b_op = 2'd2;
                                puf_good_cnt <= puf_good_cnt + 10'd1;
                            end else begin
                                dm_op    = 3'd2;
                            end
                        end else begin
                            dm_op = 3'd4;
                            if (dark_mask[0] && puf_good_cnt < PUF_GOOD_TARGET[9:0]) begin
                                puf_b_op = 2'd2;
                                puf_good_cnt <= puf_good_cnt + 10'd1;
                            end
                        end
                    end
                    if (puf_done) begin
                        if (puf_good_cnt != PUF_GOOD_TARGET[9:0]) begin
                            // Audit P1-4 FIX: Zero all overlaid helper buffers on scan failure!
                            puf_b_op = 2'd1; dm_op = 3'd1; mk_op = 3'd1; ph_op = 3'd1;
                            set_fsm(S_IDLE);
                        end else begin
                            blk_idx <= 2'd0; total_bch_err <= 8'd0; bch_start <= 1'b1;
                            set_fsm(S_BCH_RUN);
                        end
                    end
                end

                S_BCH_RUN: if (bch_done) begin
                    if (!enroll_m && bch_decode_fail) begin
                        // Audit P1-4 FIX: Zero all overlaid helper buffers on BCH failure!
                        puf_b_op = 2'd1; dm_op = 3'd1; mk_op = 3'd1; ph_op = 3'd1;
                        set_fsm(S_IDLE);
                    end else begin
                        // Wave 11: cyclic-rotate 3 BCH word blocks + 3 syndrome blocks on every bch_done
                        // (after 3 passes blk_idx=0,1,2 every block lands back in its exact original register!)
                        puf_b_op = 2'd3;
                        ph_op    = 3'd6;
                        if (!enroll_m) begin
                            total_bch_err <= total_bch_err + {3'd0, bch_err_count};
                        end
                        if (blk_idx == 2'd2) begin
                            sha_step <= 2'd0; hm_start <= 1'b1;
                            set_fsm(enroll_m ? S_HLP_HASH : S_KPUF_HASH);
                        end else begin
                            blk_idx <= blk_idx + 2'd1; bch_start <= 1'b1;
                        end
                    end
                end

                S_HLP_HASH: if (hm_done) begin
                    if (sha_step < 2'd2) begin
                        sha_step <= sha_step + 2'd1; hm_start <= 1'b1;
                    end else begin
                        mk_op = 3'd2; // hlp_hash_calc
                        if (enroll_m) begin
                            sha_step <= 2'd0; hm_start <= 1'b1;
                            set_fsm(S_KPUF_HASH);
                        end else if (!eq_hm_m || eq_hm_s) begin
                            // Audit P1-4 FIX: Zero overlaid dark_mask & syndromes on helper auth failure!
                            dm_op = 3'd1; mk_op = 3'd1; ph_op = 3'd1;
                            set_fsm(S_IDLE);
                        end else begin
                            puf_b_op = 2'd1;
                            puf_good_cnt <= 10'd0; puf_start <= 1'b1;
                            set_fsm(S_PUF_SCAN);
                        end
                    end
                end

                S_KPUF_HASH: if (hm_done) begin
                    if (sha_step == 2'd0) begin
                        sha_step <= 2'd1; hm_start <= 1'b1;
                    end else begin
                        k_puf_a  <= hm_out_a; k_puf_b <= hm_out_b;
                        puf_b_op  = 2'd1;
                        puf_ok_m <= 1'b1; puf_ok_s <= 1'b0;
                        // On boot (!enroll_m), 1-cycle zeroize all overlaid helper regs immediately!
                        if (!enroll_m) begin
                            dm_op = 3'd1; mk_op = 3'd1; ph_op = 3'd1;
                        end
                        set_fsm(S_IDLE);
                    end
                end

                S_PAIR_BURN: if (ef_op_done) begin
                    if (ef_op_ok && ef_paired_lock) begin
                        hm_start <= 1'b1;
                        set_fsm(S_PAIRK_HM);
                    end else begin
                        // Audit P1-3/P1-4 FIX: Scrub k_puf, overlaid enrollment buffers & stale puf_ok if burn failed!
                        k_puf_a <= 256'd0; k_puf_b <= 256'd0;
                        dm_op = 3'd1; mk_op = 3'd1; ph_op = 3'd1;
                        puf_ok_m <= 1'b0; puf_ok_s <= 1'b1;
                        set_fsm(S_IDLE);
                    end
                end

                S_PAIRK_HM: if (hm_done) begin
                    // Audit P0-2 FIX: Load stage1/stage2 with pub_unmask_en_q=0 first (1-cycle settling barrier!)
                    s1_op = 3'd4; // stage1 <= pair_key_a
                    s2_op = 3'd6; // stage2 <= pair_key_b
                    pub_unmask_en_q <= 1'b0; pub_unmask_en_s <= 1'b1;
                    pub_phase       <= 2'd0;
                    set_fsm(S_PAIR_OUT);
                end

                S_PAIR_OUT: begin
                    if (pub_phase == 2'd0) begin
                        // Cycle 0: stage1/stage2 stationary -> raise pub_unmask_en_q cleanly!
                        pub_unmask_en_q <= 1'b1; pub_unmask_en_s <= 1'b0;
                        pub_phase       <= 2'd1;
                    end else if (pub_phase == 2'd1) begin
                        // Cycle 1: resp_valid captures glitch-free pub_recomb; lower enable BEFORE touching stage1/2!
                        pub_unmask_en_q <= 1'b0; pub_unmask_en_s <= 1'b1;
                        pub_phase       <= 2'd2;
                    end else begin
                        // Cycle 2: pub_unmask_en_q==0 -> safely zeroize shares, enrollment overlays & u_hmac (P1-5)!
                        s1_op = 3'd5; s2_op = 3'd1; dm_op = 3'd1; mk_op = 3'd1; ph_op = 3'd1;
                        hm_local_wipe <= 1'b1;
                        pub_phase     <= 2'd0;
                        set_fsm(S_IDLE);
                    end
                end

                S_SI_PAIRK: if (hm_done) begin
                    sess_mac_a <= hm_out_a; sess_mac_b <= hm_out_b;
                    hm_start   <= 1'b1;
                    set_fsm(S_SI_CHK_HOST);
                end

                S_SI_CHK_HOST: if (hm_done) begin
                    if (!eq_hm_m || eq_hm_s) begin
                        sess_m <= 1'b0; sess_s <= 1'b1;
                        dm_op = 3'd1;
                        s0_op = 3'd5; io_op = IO_ZERO;
                        hm_local_wipe <= 1'b1;
                        set_fsm(S_IDLE);
                    end else begin
                        s0_op     = 3'd6; // stage0 <= pair_key_a (from sess_mac_a)
                        s1_op     = 3'd6; // stage1 <= pair_key_b (from sess_mac_b)
                        s2_op     = 3'd2; // Latch stable TRNG snapshot before S_SI_NC (P1-02)
                        rand_ctr <= rand_ctr + 32'd1; hm_start <= 1'b1;
                        set_fsm(S_SI_NC);
                    end
                end

                S_SI_NC: if (hm_done) begin
                    io_op = IO_SI_NC; hm_start <= 1'b1;
                    set_fsm(S_SI_SENC);
                end

                S_SI_SENC: if (hm_done) begin
                    sess_enc_a <= hm_out_a; sess_enc_b <= hm_out_b; hm_start <= 1'b1;
                    set_fsm(S_SI_SMAC);
                end

                S_SI_SMAC: if (hm_done) begin
                    sess_mac_a <= hm_out_a; sess_mac_b <= hm_out_b; hm_start <= 1'b1;
                    set_fsm(S_SI_DEVTAG);
                end

                S_SI_DEVTAG: if (hm_done) begin
                    s0_op = 3'd5; s1_op = 3'd5; s2_op = 3'd1; io_op = IO_ZERO;
                    hm_local_wipe <= 1'b1; // Audit P1-5 FIX: Scrub residual pair_key shares in u_hmac!
                    sess_m <= 1'b1; sess_s <= 1'b0; sess_seq <= 32'd0;
                    set_fsm(S_IDLE);
                end

                // AEAD Unwrap: MAC -> KS0 (256b) -> KS1 (independent 32b tail! fixes P0-2!)
                S_AEAD_MAC: if (hm_done) begin
                    s2_op = 3'd1; // Zeroize overlaid aead_tag_in in stage2 immediately!
                    if (!eq_hm_m || eq_hm_s) begin
                        set_fsm(S_IDLE);
                    end else begin
                        hm_start <= 1'b1; set_fsm(S_AEAD_KS0);
                    end
                end

                S_AEAD_KS0: if (hm_done) begin
                    io_op = IO_XOR_HI;
                    hm_start <= 1'b1; set_fsm(S_AEAD_KS1);
                end

                S_AEAD_KS1: if (hm_done) begin
                    io_op = IO_XOR_LO;
                    // Round-2 P2-1 FIX: Close session cleanly at 0xFFFF_FFFE (zero RKS reuse!)
                    if (sess_seq >= 32'hFFFF_FFFE) begin sess_m <= 1'b0; sess_s <= 1'b1; end
                    sess_seq <= sess_seq + 32'd1;
                    set_fsm(S_AEAD_DISP);
                end

                S_AEAD_DISP: begin
                    case (in_op_reg)
                        // P0-1 FIX: IN_PROVISION ALWAYS burns 1 active counter fuse/antifuse FIRST!
                        // Invalidates EVERY older blob across ALL 3 modes (PLFUSE, EEPROM, ANTIFUSE)!
                        IN_PROVISION: begin
                            if (!trng_ready || !trng_health_ok) begin
                                resp_in_st <= ST_TRNG_FAIL; io_op = IO_ZERO;
                                hm_start <= 1'b1; set_fsm(S_AEAD_RKS0);
                            end else begin
                                if (ef_mode_antifuse) begin
                                    af_op_code  <= 2'd1; // OP_BURN_CTR (strict <1kOhm breakdown verify!)
                                    af_op_start <= 1'b1;
                                end else begin
                                    ef_op_code  <= 2'd1; // OP_BURN_CTR (strict >50kOhm verify!)
                                    ef_op_start <= 1'b1;
                                end
                                set_fsm(S_PROV_BURN);
                            end
                        end

                        IN_RELEASE: set_fsm(S_REL_GATE);

                        IN_HMAC_DERIVE: begin
                            if (!vault_unlk_ok) begin
                                resp_in_st <= ST_LOCKED; io_op = IO_ZERO;
                                hm_start <= 1'b1; set_fsm(S_AEAD_RKS0);
                            end else begin
                                hm_start <= 1'b1; set_fsm(S_DRV_HMAC);
                            end
                        end

                        IN_LOCK: begin
                            unlk_m <= 1'b0; unlk_s <= 1'b1;
                            // Audit P1-1 FIX: Clear stage_owner & staging buffers so stale-epoch CT cannot be MACed!
                            set_owner(3'd0); s0_op = 3'd5; s1_op = 3'd5;
                            resp_in_st <= ST_OK; io_op = IO_ZERO;
                            hm_start <= 1'b1; set_fsm(S_AEAD_RKS0);
                        end

                        IN_WIPE: begin
                            mk_op = 3'd1; ph_op = 3'd2;
                            prov_m <= 1'b0; prov_s <= 1'b1;
                            unlk_m <= 1'b0; unlk_s <= 1'b1;
                            lock_m <= 1'b0; lock_s <= 1'b1;
                            set_owner(3'd0); imp_B <= 16'd0;
                            puf_b_op = 2'd1; // Audit P1-3 FIX: Zero stage0/1/2 cleanly on IN_WIPE!
                            resp_in_st <= ST_OK; io_op = IO_ZERO;
                            hm_start <= 1'b1; set_fsm(S_AEAD_RKS0);
                        end

                        IN_NVM_EXP0: begin
                            if (!vault_unlk_ok) begin
                                resp_in_st <= ST_LOCKED; io_op = IO_ZERO; hm_start <= 1'b1; set_fsm(S_AEAD_RKS0);
                            end else begin hm_start <= 1'b1; set_fsm(S_EXP_KS0); end
                        end

                        IN_NVM_EXP1: begin
                            if (!vault_unlk_ok || stage_owner_m != 3'd1 || stage_owner_s != ~3'd1) begin
                                resp_in_st <= ST_LOCKED; io_op = IO_ZERO; hm_start <= 1'b1; set_fsm(S_AEAD_RKS0);
                            end else begin hm_start <= 1'b1; set_fsm(S_EXP_KS1); end
                        end

                        IN_NVM_EXP2: begin
                            if (!vault_unlk_ok || stage_owner_m != 3'd2 || stage_owner_s != ~3'd2) begin
                                resp_in_st <= ST_LOCKED; io_op = IO_ZERO; hm_start <= 1'b1; set_fsm(S_AEAD_RKS0);
                            end else begin
                                io_op = IO_STAGE1; // Hold exp_ct_pinh cleanly for S_EXP_MAC2
                                hm_start <= 1'b1; set_fsm(S_EXP_MAC1);
                            end
                        end

                        IN_NVM_IMP0: begin
                            s0_op = 3'd2; imp_B <= io_buf[31:16];
                            set_owner(3'd3); // Audit P1-7: Mark IMP0 staged!
                            resp_in_st <= ST_OK; io_op = IO_ZERO;
                            hm_start <= 1'b1; set_fsm(S_AEAD_RKS0);
                        end

                        IN_NVM_IMP1: begin
                            if (stage_owner_m != 3'd3 || stage_owner_s != ~3'd3) begin
                                resp_in_st <= ST_BAD_ARG; io_op = IO_ZERO;
                                hm_start <= 1'b1; set_fsm(S_AEAD_RKS0);
                            end else begin
                                s1_op = 3'd1;
                                set_owner(3'd4); // Audit P1-7: Mark IMP1 staged!
                                resp_in_st <= ST_OK; io_op = IO_ZERO;
                                hm_start <= 1'b1; set_fsm(S_AEAD_RKS0);
                            end
                        end

                        IN_NVM_IMP2: begin
                            // Audit P1-7: Require strict IMP0->IMP1->IMP2 sequence & P0-1 EEPROM epoch match!
                            if (stage_owner_m != 3'd4 || stage_owner_s != ~3'd4) begin
                                resp_in_st <= ST_BAD_ARG; io_op = IO_ZERO;
                                hm_start <= 1'b1; set_fsm(S_AEAD_RKS0);
                            end else if (ef_mode_eeprom && (imp_B != ef_fuse_F)) begin
                                set_owner(3'd0);
                                resp_in_st <= ST_LOCKED; io_op = IO_ZERO;
                                hm_start <= 1'b1; set_fsm(S_AEAD_RKS0);
                            end else begin
                                set_owner(3'd0);
                                s2_op = 3'd3;
                                // Audit P1-3 FIX: Zero prior pin_hash_a/b immediately alongside prov_m <= 0!
                                ph_op = 3'd2;
                                prov_m <= 1'b0; prov_s <= 1'b1; unlk_m <= 1'b0; unlk_s <= 1'b1;
                                hm_start <= 1'b1; set_fsm(S_IMP_MAC1);
                            end
                        end

                        default: begin
                            resp_in_st <= ST_BAD_CMD; io_op = IO_ZERO;
                            hm_start <= 1'b1; set_fsm(S_AEAD_RKS0);
                        end
                    endcase
                end

                // P0-1 FIX: Only proceed to PROVISION after 1 counter fuse/antifuse strictly verified!
                S_PROV_BURN: if (burn_done) begin
                    if (!burn_ok || burn_err) begin
                        resp_in_st <= ST_EFUSE_ERR; io_op = IO_ZERO;
                        hm_start <= 1'b1; set_fsm(S_AEAD_RKS0);
                    end else begin
                        mk_op = 3'd4;
                        hm_start <= 1'b1;
                        set_fsm(S_PROV_PINH);
                    end
                end

                S_PROV_PINH: if (hm_done) begin
                    ph_op       = 3'd3;
                    b_m         <= active_F; b_s <= ~active_F;
                    set_owner(3'd0); // Audit P1-7 FIX: Clear prior export/import staging on new epoch!
                    if (ef_mode_eeprom) begin
                        ee_op_code <= 2'd2; ee_op_start <= 1'b1;
                        set_fsm(S_PROV_EE_RST);
                    end else begin
                        prov_m <= 1'b1; prov_s <= 1'b0;
                        unlk_m <= 1'b1; unlk_s <= 1'b0;
                        lock_m <= 1'b0; lock_s <= 1'b1;
                        resp_in_st <= ST_OK;
                        io_op       = IO_HDR48;
                        io_hdr48    = {active_F, 16'h010A, 16'd0};
                        hm_start <= 1'b1; set_fsm(S_AEAD_RKS0);
                    end
                end

                S_PROV_EE_RST: if (ee_op_done) begin
                    if (ee_op_ok && !ee_op_err) begin
                        prov_m <= 1'b1; prov_s <= 1'b0;
                        unlk_m <= 1'b1; unlk_s <= 1'b0;
                        lock_m <= 1'b0; lock_s <= 1'b1;
                        resp_in_st <= ST_OK;
                        io_op       = IO_HDR48;
                        io_hdr48    = {ef_fuse_F, 16'h010A, 16'd0};
                    end else begin
                        resp_in_st <= ST_EFUSE_ERR; io_op = IO_ZERO;
                    end
                    hm_start <= 1'b1; set_fsm(S_AEAD_RKS0);
                end

                // ============================================================
                // IN_RELEASE: Exact K=1, MAX=10 (PLFUSE / ANTIFUSE / EEPROM)
                // ============================================================
                S_REL_GATE: begin
                    if (rel_lock_m || rel_lock_s_n) begin
                        lock_m <= 1'b1; lock_s <= 1'b0;
                        unlk_m <= 1'b0; unlk_s <= 1'b1;
                        resp_in_st <= ST_LOCKED;
                        io_op       = IO_HDR48;
                        io_hdr48    = {active_F, b_m, 16'd0};
                        hm_start <= 1'b1; set_fsm(S_AEAD_RKS0);
                    end else if (ef_mode_eeprom) begin
                        ee_op_code <= 2'd1; ee_op_start <= 1'b1;
                        set_fsm(S_REL_EE_SPEND);
                    end else if (vbat_dirty_m || !vbat_dirty_s) begin
                        if (ef_mode_antifuse) begin
                            af_op_code <= 2'd1; af_op_start <= 1'b1;
                        end else begin
                            ef_op_code <= 2'd1; ef_op_start <= 1'b1;
                        end
                        set_fsm(S_REL_BURN);
                    end else begin
                        set_fsm(S_REL_VBAT_W);
                    end
                end

                S_REL_BURN: if (burn_done) begin
                    if (!burn_ok || burn_err) begin
                        resp_in_st <= ST_EFUSE_ERR; io_op = IO_ZERO;
                        hm_start <= 1'b1; set_fsm(S_AEAD_RKS0);
                    end else begin
                        set_fsm(S_REL_VBAT_W);
                    end
                end

                S_REL_EE_SPEND: if (ee_op_done) begin
                    if (!ee_op_ok || ee_op_err) begin
                        resp_in_st <= ST_EFUSE_ERR; io_op = IO_ZERO;
                        hm_start <= 1'b1; set_fsm(S_AEAD_RKS0);
                    end else begin
                        hm_start <= 1'b1; set_fsm(S_REL_HMAC);
                    end
                end

                S_REL_VBAT_W: set_fsm(S_REL_VBAT_CHK);

                S_REL_VBAT_CHK: begin
                    if (!vbat_dirty_m || vbat_dirty_s) begin
                        set_fsm(S_TAMPER);
                    end else begin
                        hm_start <= 1'b1; set_fsm(S_REL_HMAC);
                    end
                end

                S_REL_HMAC: if (hm_done) begin
                    pin_cmp_en_q <= 1'b1; pin_cmp_en_s <= 1'b0; // Dual-rail activate PIN comparator AFTER HMAC!
                    set_fsm(S_REL_VFY1);
                end

                S_REL_VFY1: begin
                    pin_ok_m <= eq_256_pin_m; pin_ok_s <= eq_256_pin_s;
                    set_fsm(S_REL_VFY2);
                end

                S_REL_VFY2: begin
                    pin_ok_m <= 1'b0; pin_ok_s <= 1'b1;
                    pin_cmp_en_q <= 1'b0; pin_cmp_en_s <= 1'b1;
                    // Audit P1-1 FIX: Clear stage_owner & staging buffers on PIN unlock so B_new never signs stale B_old CTs!
                    set_owner(3'd0); s0_op = 3'd5; s1_op = 3'd5;
                    if (eq_256_pin_m && !eq_256_pin_s && pin_ok_m && !pin_ok_s) begin
                        unlk_m <= 1'b1; unlk_s <= 1'b0;
                        b_m    <= active_F; b_s <= ~active_F;
                        if (ef_mode_eeprom) begin
                            ee_op_code <= 2'd2; ee_op_start <= 1'b1;
                            set_fsm(S_REL_EE_RST);
                        end else begin
                            resp_in_st <= ST_OK;
                            io_op       = IO_HDR48;
                            io_hdr48    = {active_F, active_F, 8'd10, 8'd0};
                            hm_start <= 1'b1; set_fsm(S_AEAD_RKS0);
                        end
                    end else begin
                        unlk_m <= 1'b0; unlk_s <= 1'b1;
                        io_op = IO_HDR48;
                        if ((ef_mode_eeprom && ee_tries_avail == 4'd0) ||
                            (!ef_mode_eeprom && (delta_f_m >= 16'd9 || delta_f_s >= 16'd9))) begin
                            lock_m <= 1'b1; lock_s <= 1'b0;
                            resp_in_st <= ST_LOCKED;
                            io_hdr48    = {active_F, b_m, 16'd0};
                        end else begin
                            resp_in_st <= ST_BAD_PIN;
                            io_hdr48    = {active_F, b_m, 4'd0, attempts_left, 7'd0, vbat_dirty_m};
                        end
                        hm_start <= 1'b1; set_fsm(S_AEAD_RKS0);
                    end
                end

                S_REL_EE_RST: if (ee_op_done) begin
                    // Check ee_op_ok/err cleanly (fixes P2-4!)
                    resp_in_st <= (ee_op_ok && !ee_op_err) ? ST_OK : ST_EFUSE_ERR;
                    io_op       = IO_HDR48;
                    io_hdr48    = {ef_fuse_F, b_m, 4'd0, ee_tries_avail, 8'd0};
                    hm_start <= 1'b1; set_fsm(S_AEAD_RKS0);
                end

                S_DRV_HMAC: if (hm_done) begin
                    resp_in_st <= ST_OK; io_op = IO_HM;
                    hm_start <= 1'b1; set_fsm(S_AEAD_RKS0);
                end

                // Export / Import (Audit P0-2 FIX: 3-phase settling barrier -> ZERO same-edge enable+operand glitches!)
                S_EXP_KS0: if (hm_done) begin
                    s0_op = 3'd3; s2_op = 3'd4;
                    pub_unmask_en_q <= 1'b0; pub_unmask_en_s <= 1'b1;
                    pub_phase       <= 2'd0;
                    set_fsm(S_EXP_KS0_OUT);
                end

                S_EXP_KS0_OUT: begin
                    if (pub_phase == 2'd0) begin
                        pub_unmask_en_q <= 1'b1; pub_unmask_en_s <= 1'b0;
                        pub_phase       <= 2'd1;
                    end else if (pub_phase == 2'd1) begin
                        io_op            = IO_PUB_B;
                        pub_unmask_en_q <= 1'b0; pub_unmask_en_s <= 1'b1;
                        pub_phase       <= 2'd2;
                    end else begin
                        s0_op = 3'd2; s2_op = 3'd1; // Copy public CT from io_buf[287:32] & zero stage2 while enable==0!
                        set_owner(3'd1);
                        resp_in_st  <= ST_OK;
                        pub_phase   <= 2'd0;
                        hm_start    <= 1'b1; set_fsm(S_AEAD_RKS0);
                    end
                end

                S_EXP_KS1: if (hm_done) begin
                    s1_op = 3'd2; s2_op = 3'd5;
                    pub_unmask_en_q <= 1'b0; pub_unmask_en_s <= 1'b1;
                    pub_phase       <= 2'd0;
                    set_fsm(S_EXP_KS1_OUT);
                end

                S_EXP_KS1_OUT: begin
                    if (pub_phase == 2'd0) begin
                        pub_unmask_en_q <= 1'b1; pub_unmask_en_s <= 1'b0;
                        pub_phase       <= 2'd1;
                    end else if (pub_phase == 2'd1) begin
                        io_op            = IO_PUB_Z;
                        pub_unmask_en_q <= 1'b0; pub_unmask_en_s <= 1'b1;
                        pub_phase       <= 2'd2;
                    end else begin
                        s1_op = 3'd1; s2_op = 3'd1; // Copy public CT from io_buf[287:32] & zero stage2 while enable==0!
                        set_owner(3'd2);
                        resp_in_st  <= ST_OK;
                        pub_phase   <= 2'd0;
                        hm_start    <= 1'b1; set_fsm(S_AEAD_RKS0);
                    end
                end

                S_EXP_MAC1: if (hm_done) begin
                    s1_op = 3'd4; s2_op = 3'd6;
                    hm_start <= 1'b1; set_fsm(S_EXP_MAC2);
                end

                S_EXP_MAC2: if (hm_done) begin
                    s1_op = 3'd5; s2_op = 3'd1; // Zeroize H1_a/b shares immediately on completion!
                    set_owner(3'd0);
                    resp_in_st <= ST_OK; io_op = IO_HM;
                    hm_start <= 1'b1; set_fsm(S_AEAD_RKS0);
                end

                S_IMP_MAC1: if (hm_done) begin
                    mk_op = 3'd3; // Hold H1_a/b safely across MAC2
                    hm_start <= 1'b1; set_fsm(S_IMP_MAC2);
                end

                S_IMP_MAC2: if (hm_done) begin
                    mk_op = 3'd1;
                    if (!eq_hm_m || eq_hm_s) begin
                        resp_in_st <= ST_AUTH_FAIL; io_op = IO_ZERO;
                        hm_start <= 1'b1; set_fsm(S_AEAD_RKS0);
                    end else if (!ef_mode_eeprom) begin
                        // P0-1 FIX: Force VBAT DIRTY and verify readback before decrypting blob!
                        set_fsm(S_IMP_VBAT_W);
                    end else begin
                        hm_start <= 1'b1; set_fsm(S_IMP_KS0);
                    end
                end

                S_IMP_VBAT_W: set_fsm(S_IMP_VBAT_CHK);

                S_IMP_VBAT_CHK: begin
                    if (!vbat_dirty_m || vbat_dirty_s) set_fsm(S_TAMPER);
                    else begin hm_start <= 1'b1; set_fsm(S_IMP_KS0); end
                end

                S_IMP_KS0: if (hm_done) begin
                    // P0-3 FIX: Decrypt mkey strictly into 2 Boolean shares without recombining!
                    mk_op = 3'd5;
                    hm_start <= 1'b1; set_fsm(S_IMP_KS1);
                end

                S_IMP_KS1: if (hm_done) begin
                    ph_op = 3'd4;
                    b_m <= imp_B; b_s <= ~imp_B;
                    prov_m <= 1'b1; prov_s <= 1'b0;
                    unlk_m <= 1'b0; unlk_s <= 1'b1;
                    lock_m <= 1'b0; lock_s <= 1'b1;
                    resp_in_st <= ST_OK;
                    io_op       = IO_HDR48;
                    io_hdr48    = {active_F, imp_B, 16'd0};
                    hm_start <= 1'b1; set_fsm(S_AEAD_RKS0);
                end

                // AEAD Response Wrap: RKS0 (256b) -> RKS1 (independent 32b tail!) -> RTAG!
                S_AEAD_RKS0: if (hm_done) begin
                    io_op = IO_XOR_HI;
                    hm_start <= 1'b1; set_fsm(S_AEAD_RKS1);
                end

                S_AEAD_RKS1: if (hm_done) begin
                    io_op = IO_XOR_LO;
                    hm_start <= 1'b1; set_fsm(S_AEAD_RTAG);
                end

                S_AEAD_RTAG: if (hm_done) begin
                    // Audit P1-3/P1-5 FIX: Scrub session keys & u_hmac shares on sess_seq exhaustion (!sess_m)!
                    if (!sess_m) begin
                        dm_op = 3'd1;
                        hm_local_wipe <= 1'b1;
                    end
                    set_fsm(S_IDLE);
                end

                default: set_fsm(S_TAMPER);
            endcase

            // Flat post-case wide-bus updates (Wave 4B+5A+7B)
            if (puf_b_op != 2'd0) begin
                case (puf_b_op)
                    2'd1: begin stage0 <= 256'd0; stage1 <= 256'd0; stage2 <= 256'd0; end
                    2'd2: begin
                        stage2 <= {1'b0, puf_bit_val, stage2[254:1]};
                        stage1 <= {1'b0, stage2[0],   stage1[254:1]};
                        stage0 <= {1'b0, stage1[0],   stage0[254:1]};
                    end
                    default: begin
                        stage0 <= stage1;
                        stage1 <= stage2;
                        stage2 <= enroll_m ? stage0 : {1'b0, bch_word_out};
                    end
                endcase
            end else begin
                case (s0_op)
                    3'd1: stage0 <= cmd_arg[319:64];
                    3'd2: stage0 <= io_buf[287:32];
                    3'd3: stage0 <= mkey_a ^ hm_out_a;
                    3'd5: stage0 <= 256'd0;
                    3'd6: stage0 <= sess_mac_a;
                    default: ;
                endcase
                case (s1_op)
                    3'd1: stage1 <= io_buf[287:32];
                    3'd2: stage1 <= pin_hash_a ^ hm_out_a;
                    3'd4: stage1 <= hm_out_a;
                    3'd5: stage1 <= 256'd0;
                    3'd6: stage1 <= sess_mac_b;
                    default: ;
                endcase
                case (s2_op)
                    3'd1: stage2 <= 256'd0;
                    3'd2: stage2 <= trng_pool;
                    3'd3: stage2 <= io_buf[287:32];
                    3'd4: stage2 <= mkey_b ^ hm_out_b;
                    3'd5: stage2 <= pin_hash_b ^ hm_out_b;
                    3'd6: stage2 <= hm_out_b;
                    3'd7: stage2 <= {cmd_arg[151:24], 128'd0};
                    default: ;
                endcase
            end

            case (dm_op)
                3'd1: {sess_enc_a, sess_enc_b, sess_mac_a, sess_mac_b} <= 1024'd0;
                // Wave 11: collapse 3 identical 1024-bit right-shift arms into 1 shared arm (-2,046 MUX2s!)
                3'd2, 3'd3, 3'd4: {sess_enc_a, sess_enc_b, sess_mac_a, sess_mac_b} <= {
                    (dm_op == 3'd3) ? 1'b1 : (dm_op == 3'd4) ? dark_mask[0] : 1'b0,
                    dark_mask[1023:1]
                };
                3'd5: {sess_enc_a, sess_enc_b[255:128]}                <= cmd_arg[439:56];
                3'd6: {sess_enc_b[127:0], sess_mac_a}                  <= cmd_arg[439:56];
                3'd7: sess_mac_b                                       <= cmd_arg[439:184];
                default: ;
            endcase

            case (io_op)
                IO_ZERO:   io_buf <= 288'd0;
                IO_CMD:    io_buf <= cmd_arg[439:152];
                IO_XOR_HI: io_buf[287:32] <= io_buf[287:32] ^ hm_out;
                IO_XOR_LO: io_buf[31:0]   <= io_buf[31:0] ^ hm_out[255:224];
                IO_STAGE1: io_buf[287:32] <= stage1;
                IO_HM:     io_buf <= {hm_out, 32'd0};
                IO_PUB_B:  io_buf <= {pub_recomb, b_m, 16'h010A};
                IO_PUB_Z:  io_buf <= {pub_recomb, 32'd0};
                IO_HDR48:  io_buf <= {io_hdr48, 240'd0};
                IO_SI_NH:  io_buf <= {cmd_arg[447:320], 160'd0};
                IO_SI_NC:  io_buf[159:32] <= hm_out[255:128];
                default: ;
            endcase

            // Wave 12A: Flat post-case mkey_a/b & pin_hash_a/b write muxes (collapses 12-way/10-way $pmux!)
            if (ph_op == 3'd6) begin
                {mkey_b, pin_hash_a[115:0]} <= {syn_b1, syn_b2, enroll_m ? bch_syn_out : syn_b0};
            end else begin
                case (mk_op)
                    3'd1: begin mkey_a <= 256'd0; mkey_b <= 256'd0; end
                    3'd2: mkey_a <= hm_out;
                    3'd3: begin mkey_a <= hm_out_a; mkey_b <= hm_out_b; end
                    3'd4: begin mkey_a <= trng_pool ^ k_puf_a; mkey_b <= k_puf_b ^ {8{sess_seq}}; end
                    3'd5: begin mkey_a <= (stage0 ^ hm_out_a) ^ trng_pool; mkey_b <= hm_out_b ^ trng_pool; end
                    3'd6: mkey_b[255:128] <= cmd_arg[183:56];
                    3'd7: mkey_b[127:0]   <= cmd_arg[439:312];
                    default: ;
                endcase
                case (ph_op)
                    3'd1: pin_hash_a <= 256'd0;
                    3'd2: begin pin_hash_a <= 256'd0; pin_hash_b <= 256'd0; end
                    3'd3: begin pin_hash_a <= hm_out_a; pin_hash_b <= hm_out_b; end
                    3'd4: begin pin_hash_a <= (stage1 ^ hm_out_a) ^ trng_pool; pin_hash_b <= hm_out_b ^ trng_pool; end
                    3'd5: pin_hash_a[115:0] <= cmd_arg[311:196];
                    default: ;
                endcase
            end
`ifdef FORMAL_FI
            // Symbolic Laser/EMFI Single-Rail Blast Oracle (0..23 = all 24 dual-rail security FF rails!)
            if (fi_en) begin
                case (fi_sel)
                    5'd0:  fsm_m           <= fsm_m           ^ fi_mask[5:0];
                    5'd1:  fsm_s           <= fsm_s           ^ fi_mask[5:0];
                    5'd2:  prov_m          <= prov_m          ^ 1'b1;
                    5'd3:  prov_s          <= prov_s          ^ 1'b1;
                    5'd4:  unlk_m          <= unlk_m          ^ 1'b1;
                    5'd5:  unlk_s          <= unlk_s          ^ 1'b1;
                    5'd6:  lock_m          <= lock_m          ^ 1'b1;
                    5'd7:  lock_s          <= lock_s          ^ 1'b1;
                    5'd8:  sess_m          <= sess_m          ^ 1'b1;
                    5'd9:  sess_s          <= sess_s          ^ 1'b1;
                    5'd10: puf_ok_m        <= puf_ok_m        ^ 1'b1;
                    5'd11: puf_ok_s        <= puf_ok_s        ^ 1'b1;
                    5'd12: b_m             <= b_m             ^ fi_mask;
                    5'd13: b_s             <= b_s             ^ fi_mask;
                    5'd14: pin_ok_m        <= pin_ok_m        ^ 1'b1;
                    5'd15: pin_ok_s        <= pin_ok_s        ^ 1'b1;
                    5'd16: pin_cmp_en_q    <= pin_cmp_en_q    ^ 1'b1;
                    5'd17: pin_cmp_en_s    <= pin_cmp_en_s    ^ 1'b1;
                    5'd18: pub_unmask_en_q <= pub_unmask_en_q ^ 1'b1;
                    5'd19: pub_unmask_en_s <= pub_unmask_en_s ^ 1'b1;
                    5'd20: enroll_m        <= enroll_m        ^ 1'b1;
                    5'd21: enroll_s        <= enroll_s        ^ 1'b1;
                    5'd22: stage_owner_m   <= stage_owner_m   ^ fi_mask[2:0];
                    5'd23: stage_owner_s   <= stage_owner_s   ^ fi_mask[2:0];
                    default: ;
                endcase
            end
`ifdef FORMAL_FI2
            // 2nd Simultaneous Independent Laser Beam Oracle (cross-subsystem 2-spot FI!)
            if (fi2_en) begin
                case (fi2_sel)
                    5'd0:  fsm_m           <= fsm_m           ^ fi2_mask[5:0];
                    5'd1:  fsm_s           <= fsm_s           ^ fi2_mask[5:0];
                    5'd2:  prov_m          <= prov_m          ^ 1'b1;
                    5'd3:  prov_s          <= prov_s          ^ 1'b1;
                    5'd4:  unlk_m          <= unlk_m          ^ 1'b1;
                    5'd5:  unlk_s          <= unlk_s          ^ 1'b1;
                    5'd6:  lock_m          <= lock_m          ^ 1'b1;
                    5'd7:  lock_s          <= lock_s          ^ 1'b1;
                    5'd8:  sess_m          <= sess_m          ^ 1'b1;
                    5'd9:  sess_s          <= sess_s          ^ 1'b1;
                    5'd10: puf_ok_m        <= puf_ok_m        ^ 1'b1;
                    5'd11: puf_ok_s        <= puf_ok_s        ^ 1'b1;
                    5'd12: b_m             <= b_m             ^ fi2_mask;
                    5'd13: b_s             <= b_s             ^ fi2_mask;
                    5'd14: pin_ok_m        <= pin_ok_m        ^ 1'b1;
                    5'd15: pin_ok_s        <= pin_ok_s        ^ 1'b1;
                    5'd16: pin_cmp_en_q    <= pin_cmp_en_q    ^ 1'b1;
                    5'd17: pin_cmp_en_s    <= pin_cmp_en_s    ^ 1'b1;
                    5'd18: pub_unmask_en_q <= pub_unmask_en_q ^ 1'b1;
                    5'd19: pub_unmask_en_s <= pub_unmask_en_s ^ 1'b1;
                    5'd20: enroll_m        <= enroll_m        ^ 1'b1;
                    5'd21: enroll_s        <= enroll_s        ^ 1'b1;
                    5'd22: stage_owner_m   <= stage_owner_m   ^ fi2_mask[2:0];
                    5'd23: stage_owner_s   <= stage_owner_s   ^ fi2_mask[2:0];
                    default: ;
                endcase
            end
`endif
`endif
        end
    end

`ifdef FORMAL_FI
    assign fi_secrets_nz =
        (|k_puf_a) | (|k_puf_b) | (|mkey_a) | (|mkey_b) |
        (|pin_hash_a) | (|pin_hash_b) | (|sess_enc_a) | (|sess_enc_b) |
        (|sess_mac_a) | (|sess_mac_b) | (|stage0) | (|stage1) | (|stage2) |
        (|io_buf) | (|imp_B) | (|hm_fa) | (|hm_fb) | (|hm_fpub);
    assign fi_pub_recomb_nz  = |pub_recomb;
    assign fi_fsm_m          = fsm_m;
    assign fi_pin_cmp_ok     = pin_cmp_ok;
    assign fi_pub_unmask_ok  = pub_unmask_ok;
    assign fi_rel_lock_m     = rel_lock_m_raw;
    assign fi_pin_match_true = ((hm_out_a ^ hm_out_b) == (pin_hash_a ^ pin_hash_b));
`endif

`ifdef FORMAL_IFT
    assign ift_secrets_nz =
        (|k_puf_a) | (|k_puf_b) | (|mkey_a) | (|mkey_b) |
        (|pin_hash_a) | (|pin_hash_b) | (|sess_enc_a) | (|sess_enc_b) |
        (|sess_mac_a) | (|sess_mac_b) | (|stage0) | (|stage1) | (|stage2) |
        (|io_buf) | (|imp_B) | (|hm_fa) | (|hm_fb) | (|hm_fpub);
    assign ift_fsm_m         = fsm_m;
    assign ift_fsm_s         = fsm_s;
    assign ift_resp_in_st    = resp_in_st;
    assign ift_unlk_m        = unlk_m;
    assign ift_unlk_s        = unlk_s;
    assign ift_prov_m        = prov_m;
    assign ift_prov_s        = prov_s;
    assign ift_lock_m        = lock_m;
    assign ift_lock_s        = lock_s;
    assign ift_sess_m        = sess_m;
    assign ift_sess_s        = sess_s;
    assign ift_pin_cmp_en_q  = pin_cmp_en_q;
    assign ift_eq_pin_m      = eq_256_pin_m;
    assign ift_eq_pin_s      = eq_256_pin_s;
    assign ift_mkey_val      = mkey_a ^ mkey_b;
    assign ift_pinh_val      = pin_hash_a ^ pin_hash_b;
    assign ift_pin_guess_val = hm_out_a ^ hm_out_b;
    assign ift_mkey_shares   = {mkey_a, mkey_b};
    assign ift_pinh_shares   = {pin_hash_a, pin_hash_b};
    assign ift_ctrl_vec = {
        fsm_m, fsm_s, prov_m, prov_s, unlk_m, unlk_s, lock_m, lock_s,
        sess_m, sess_s, puf_ok_m, puf_ok_s, pin_ok_m, pin_ok_s, b_m, b_s,
        puf_good_cnt, blk_idx, sha_step, enroll_m, enroll_s, total_bch_err, min_puf_margin,
        in_op_reg, resp_in_st, imp_B, stage_owner_m, stage_owner_s, pub_phase, hm_local_wipe, qa_is_af,
        pub_unmask_en_q, pub_unmask_en_s, pin_cmp_en_q, pin_cmp_en_s, hm_start, hm_done_f,
        sess_seq, rand_ctr,
        ef_op_start, ef_op_code, ef_qa_bit_idx, ef_req_mode_eeprom, ef_req_mode_antifuse,
        af_op_start, af_op_code, ee_op_start, ee_op_code,
        vbat_dirty_req_m, vbat_dirty_req_s, vbat_clean_req_m, vbat_clean_req_s,
        puf_start, bch_start, resp_valid, resp_status, resp_len
    };
    assign ift_buf_vec = {stage0, stage1, stage2, io_buf};
    assign ift_key_vec = {k_puf_a, k_puf_b, sess_enc_a, sess_enc_b, sess_mac_a, sess_mac_b, hm_fa, hm_fb, hm_fpub};
    assign ift_hm_in   = {hm_raw_mode, hm_raw_init, hm_unmask_en, hm_len, hm_ka, hm_kb, hm_mwa, hm_raw_wa, hm_raw_wb};
`endif

`ifdef FORMAL
`ifndef FORMAL_IFT
`ifndef FORMAL_FI
    // ========================================================================
    // SymbiYosys + Bitwuzla Unbounded k-Induction + Non-Vacuity Cover Suite
    // ========================================================================
    reg f_past_valid = 1'b0;
    always @(posedge clk) f_past_valid <= 1'b1;

`ifndef FORMAL_COMPOSED
    always @(posedge clk) begin
        if (!f_past_valid) begin
            assume(!rst_n);
        end else if (rst_n && $past(rst_n)) begin
            assume(ef_fuse_F >= $past(ef_fuse_F));
            assume(af_fuse_F >= $past(af_fuse_F));
            assume(ef_paired_lock >= $past(ef_paired_lock));
            if ($past(ef_paired_lock)) begin
                assume(ef_mode_eeprom   == $past(ef_mode_eeprom));
                assume(ef_mode_antifuse == $past(ef_mode_antifuse));
            end
            if ((fsm_m == S_REL_BURN || fsm_m == S_PROV_BURN) &&
                burn_done && burn_ok && !burn_err &&
                $past(active_F) < 16'hFFFF) begin
                assume(active_F >= $past(active_F) + 16'd1);
            end
        end
    end
`endif

    // Invariant 1 (Anti-DoS & Exact 10-Guess Pre-Burn Guard): ZERO burns & ZERO PIN checks when locked!
    always @(posedge clk) begin
        if (f_past_valid && rst_n && $past(rst_n)) begin
            if ($past(fsm_m) == S_REL_GATE && ($past(rel_lock_m) || $past(rel_lock_s_n))) begin
                assert(!ef_op_start);
                assert(!af_op_start);
                assert(!ee_op_start);
                assert(fsm_m != S_REL_VBAT_W && fsm_m != S_REL_VBAT_CHK && fsm_m != S_REL_HMAC);
            end
        end
    end

    // Invariant 2 (Fail-Closed PLFUSE, ANTIFUSE & EEPROM): Failed burn / discharge NEVER checks PIN or provisions!
    always @(posedge clk) begin
        if (f_past_valid && rst_n && $past(rst_n)) begin
            if ($past(fsm_m) == S_REL_BURN && $past(burn_done) && (!$past(burn_ok) || $past(burn_err)))
                assert(fsm_m != S_REL_VBAT_W && fsm_m != S_REL_VBAT_CHK && fsm_m != S_REL_HMAC);
            if ($past(fsm_m) == S_PROV_BURN && $past(burn_done) && (!$past(burn_ok) || $past(burn_err)))
                assert(fsm_m != S_PROV_PINH && !vbat_clean_req_m);
            if ($past(fsm_m) == S_REL_EE_SPEND && $past(ee_op_done) && (!$past(ee_op_ok) || $past(ee_op_err)))
                assert(fsm_m != S_REL_HMAC);
        end
    end

    // Invariant 3 (P0-1 Closed!): IN_PROVISION NEVER reaches S_PROV_PINH without S_PROV_BURN;
    //   and IN_NVM_IMP2 NEVER sets prov_m=1 without forcing VBAT DIRTY (PLFUSE/ANTIFUSE) or checking imp_B==F (EEPROM)!
    always @(posedge clk) begin
        if (f_past_valid && rst_n && $past(rst_n)) begin
            if ($past(fsm_m) == S_AEAD_DISP && $past(in_op_reg) == IN_PROVISION)
                assert(fsm_m != S_PROV_PINH && !vbat_clean_req_m);
            if ($past(fsm_m) == S_IMP_VBAT_CHK && (!$past(vbat_dirty_m) || $past(vbat_dirty_s)))
                assert(fsm_m == S_TAMPER);
            if ($past(fsm_m) == S_AEAD_DISP && $past(in_op_reg) == IN_NVM_IMP2 &&
                $past(ef_mode_eeprom) && ($past(imp_B) != $past(ef_fuse_F)))
                assert(fsm_m != S_IMP_MAC1);
        end
    end

    // Invariant 4 (Hardware PAIRED_LOCK Gate): Once paired_lock==1, factory/QA/mode-select blocked forever!
    always @(posedge clk) begin
        if (f_past_valid && rst_n && $past(rst_n)) begin
            if ($past(ef_paired_lock)) begin
                assert(!ef_cfg_pulse_wr);
                assert(!af_cfg_pulse_wr);
                assert(!ee_cfg_pulse_wr);
                if (ef_op_start) assert(ef_op_code != 2'd2 && ef_op_code != 2'd3);
                if (af_op_start) assert(af_op_code != 2'd2);
                if ($past(fsm_m) == S_IDLE) assert(fsm_m != S_FACT_QA_WAIT && fsm_m != S_PAIR_BURN);
            end
        end
    end

    // Invariant 5 (Dual-Rail VBAT Readback Gate): NEVER enter PIN HMAC unless BOTH rails confirm DIRTY!
    always @(posedge clk) begin
        if (f_past_valid && rst_n && $past(rst_n)) begin
            if ($past(fsm_m) == S_REL_VBAT_CHK && (!$past(vbat_dirty_m) || $past(vbat_dirty_s)))
                assert(fsm_m == S_TAMPER);
        end
    end

    // Invariant 6 (1-Cycle Complete Tamper Zeroization — ALL secrets & buffers!)
    always @(posedge clk) begin
        if (f_past_valid && rst_n && $past(rst_n)) begin
            if ($past(fault_trigger)) begin
                assert(fsm_m == S_TAMPER);
                assert(k_puf_a == 256'd0 && k_puf_b == 256'd0);
                assert(sess_enc_a == 256'd0 && sess_enc_b == 256'd0);
                assert(sess_mac_a == 256'd0 && sess_mac_b == 256'd0);
                assert(mkey_a == 256'd0 && mkey_b == 256'd0);
                assert(pin_hash_a == 256'd0 && pin_hash_b == 256'd0);
                assert(io_buf == 288'd0 && stage0 == 256'd0 && stage1 == 256'd0 && stage2 == 256'd0);
                assert(!unlk_m && unlk_s);
            end
        end
    end

    // Invariant 7 (Dual-Rail Strobe Complementarity)
    always @(posedge clk) begin
        if (rst_n) begin
            assert(vbat_dirty_req_m == ~vbat_dirty_req_s);
            assert(vbat_clean_req_m == ~vbat_clean_req_s);
        end
    end

    // Invariant 8 (Audit P1-8 + P0-2: Wave 6A Overlay Disjointness, Helper-Hash Stability & Glitch-Free Unmask Barrier!)
    always @(posedge clk) begin
        if (f_past_valid && rst_n && $past(rst_n)) begin
            // Inductive strengthening: post-pairing states & session/vault keys require PUF + PAIRED_LOCK!
            if (fsm_m == S_PAIR_BURN) assert(puf_ok_m);
            if ((fsm_m == S_PAIRK_HM || fsm_m >= S_SI_CHK_HOST) && fsm_m != S_TAMPER) assert(puf_ok_m && ef_paired_lock);
            if (sess_m) assert(puf_ok_m && ef_paired_lock);
            if (prov_m) assert(puf_ok_m && ef_paired_lock);
            // Wave 6A: Active session or provisioned vault NEVER overlaps with helper-load/enrollment states!
            if (sess_m) assert(fsm_m != S_PUF_SCAN && fsm_m != S_BCH_RUN && fsm_m != S_HLP_HASH && fsm_m != S_PAIR_BURN);
            if (prov_m) assert(fsm_m != S_PUF_SCAN && fsm_m != S_BCH_RUN && fsm_m != S_HLP_HASH && fsm_m != S_PAIR_BURN);
            // Wave 6C: ef_helper_hash_in (mkey_a) stays strictly stable throughout S_PAIR_BURN!
            if (fsm_m == S_PAIR_BURN && $past(fsm_m) == S_PAIR_BURN)
                assert($stable(ef_helper_hash_in));
            // Audit P0-2 & P2-2: pub_unmask_en_q is 1 ONLY during phase-1 stationary states, and stage0/1/2 + fsm_m stay stationary on edges!
            if (pub_unmask_en_q)
                assert((fsm_m == S_PAIR_OUT || fsm_m == S_EXP_KS0_OUT || fsm_m == S_EXP_KS1_OUT) && pub_phase == 2'd1);
            if (($rose(pub_unmask_en_q) || $fell(pub_unmask_en_q)) && !$past(fault_trigger) && $past(fsm_m) != S_TAMPER)
                assert($stable(stage0) && $stable(stage1) && $stable(stage2) && $stable(fsm_m));
        end
    end

`ifndef FORMAL_COMPOSED
    // Non-Vacuity Cover Statements (proves critical states are actually reachable in standalone vault!)
    always @(posedge clk) if (rst_n) begin
        cover(fsm_m == S_REL_BURN);
        cover(fsm_m == S_REL_HMAC);
        cover(fsm_m == S_PROV_BURN);
        cover(fsm_m == S_TAMPER);
    end
`endif
`endif
`endif
`endif
endmodule
