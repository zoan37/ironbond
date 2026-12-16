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
    parameter integer PUF_GOOD_TARGET = 765,
    parameter [2:0]   SH_LAST         = 3'd7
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
    localparam [5:0] S_GET_HLP      = 6'd49; // Wave 12B: 12-cycle pre-lock GET_HELPER via w_hlp_sha (-1,152 MUX2s!)
    localparam [5:0] S_LOAD_HLP     = 6'd50; // Wave 12B: 1-bit shift-in CMD_LOAD_HELPER (-1,024 MUX2s!)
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
`ifdef FPGA_TARGET
    // Wave 14H: k_puf_a/b (2x SDPX9B) & dark_mask/sess_enc/sess_mac (4x SDPX9B) live in Gowin BSRAM!
    wire [31:0] w_kpuf_a, w_kpuf_b;
    wire [31:0] w_senc_a, w_senc_b, w_smac_a, w_smac_b;
    wire        dm_msb_w;
    wire        kp_nz_a, kp_nz_b, dm_nz_w;
`else
    reg [255:0] k_puf_a,    k_puf_b;
    reg [255:0] sess_enc_a, sess_enc_b;
    reg [255:0] sess_mac_a, sess_mac_b;
    wire [1023:0] dark_mask     = {sess_enc_a, sess_enc_b, sess_mac_a, sess_mac_b};
    wire          dm_msb_w      = dark_mask[1023];
`endif
    reg [255:0] mkey_a,     mkey_b;
    reg [255:0] pin_hash_a, pin_hash_b; // P0-3 FIX: PIN hash stored in 2 Boolean shares!
    reg [31:0]  sess_seq;
    reg [31:0]  rand_ctr;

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

    wire [375:0] syn_flat   = {syn_b0, syn_b1, syn_b2, 4'd0};
    // Wave 12B-2B: Unified 32-bit word-serial shift counter (reuses idle puf_good_cnt[4:0] -> 0 new FFs!)
    wire         in_puf_hlp = (fsm_m == S_PUF_SCAN || fsm_m == S_GET_HLP || fsm_m == S_LOAD_HLP);
    wire         sh_act     = !in_puf_hlp && puf_good_cnt[3];
    wire [2:0]   sh_idx     = puf_good_cnt[2:0];
    wire         sh_end     = sh_act && (sh_idx == SH_LAST);
    wire         sh_pass2   = puf_good_cnt[4];
    wire [3:0]   raw_widx   = (fsm_m == S_GET_HLP) ? puf_good_cnt[3:0] :
                              sh_act               ? {1'b0, sh_idx}    : hm_raw_widx;
    wire [1:0]   hlp_step   = (fsm_m == S_GET_HLP) ? puf_good_cnt[5:4] : sha_step;
    wire [2:0]   w3         = raw_widx[2:0];
    wire [2:0]   w3_m2      = w3 - 3'd2;
    wire [2:0]   w3_m3      = w3 - 3'd3;
    // Wave 14C: Live RO-TRNG stream needs zero 8:1 barrel mux (-224 MUX2s!)
    wire [31:0]  trng_w8_lo = trng_pool[31:0] ^ trng_pool[159:128];
    wire [31:0]  trng_w8    = raw_widx[3] ? ~trng_w8_lo : trng_w8_lo;
    wire [31:0]  kpuf_maskw = (sha_step == 2'd0) ? trng_w8 : ~trng_w8;

    // Wave 10C+12B: Single shared 32-bit word-mux per 256-bit register (reused across
    // HMAC key, HMAC msg, HELPER_HASH, w_puf_sha, w_aead_m3, AND 32-bit internal datapath!)
    wire [2:0]   st0_widx = sh_act ? sh_idx : (hm_raw_mode ? w3_m2 : (hm_msel == 3'd5) ? w3_m3 : w3);
    wire [2:0]   st1_widx = sh_act ? sh_idx : ((hm_raw_mode || fsm_m == S_IMP_MAC2) ? w3_m2 : w3);
    wire [2:0]   st2_widx = sh_act ? sh_idx : (hm_raw_mode ? w3_m2 : w3);
    wire [2:0]   io_widx  = sh_act ? sh_idx : ((hm_msel == 3'd6) ? w3 :
                            (hm_msel == 3'd1 || hm_msel == 3'd3) ? w3_m3 : w3_m2);

`ifndef FPGA_TARGET
    // Wave 14: Cyclic 32-bit shift-register heads for k_puf_a/b & mkey_a/b (-896 sel_w8 + -512 load MUX2s!)
    wire [31:0]  w_kpuf_a = k_puf_a[255:224];
    wire [31:0]  w_kpuf_b = k_puf_b[255:224];
    wire [31:0]  w_senc_a = sel_w8(sess_enc_a,    w3);
    wire [31:0]  w_senc_b = sel_w8(sess_enc_b,    w3);
    wire [31:0]  w_smac_a = sel_w8(sess_mac_a,    w3);
    wire [31:0]  w_smac_b = sel_w8(sess_mac_b,    w3);
`endif
    wire [31:0]  w_mkey_a = mkey_a[255:224];
    wire [31:0]  w_mkey_b = mkey_b[255:224];
    wire [31:0]  w_st0    = sel_w8(stage0,        st0_widx);
    wire [31:0]  w_st1    = sel_w8(stage1,        st1_widx);
    wire [31:0]  w_st2    = sel_w8(stage2,        st2_widx);
    wire [31:0]  w_io     = sel_w8(io_buf[287:32], io_widx);
    wire [31:0]  w_hm_a, w_hm_b, w_hm;
    wire [31:0]  w_efh    = sel_w8(ef_helper_hash, sh_idx);
    localparam [9:0] DM_SH_CNT = (SH_LAST == 3'd0) ? 10'd1 : 10'd256;

    // Wave 12B: w_puf_sha reuses w_st0/1/2 + tiny 1/2/3-bit boundary mux (-590 MUX2s!)
    wire [4:0] puf_idx5 = {sha_step[0], hm_raw_widx};
    reg        puf_b0_nb;
    reg  [1:0] puf_b1_nb;
    reg  [2:0] puf_b2_nb;
    always @(*) begin
        case (w3_m2)
            3'd0: begin puf_b0_nb = puf_b0[223]; puf_b1_nb = puf_b1[223:222]; puf_b2_nb = puf_b2[223:221]; end
            3'd1: begin puf_b0_nb = puf_b0[191]; puf_b1_nb = puf_b1[191:190]; puf_b2_nb = puf_b2[191:189]; end
            3'd2: begin puf_b0_nb = puf_b0[159]; puf_b1_nb = puf_b1[159:158]; puf_b2_nb = puf_b2[159:157]; end
            3'd3: begin puf_b0_nb = puf_b0[127]; puf_b1_nb = puf_b1[127:126]; puf_b2_nb = puf_b2[127:125]; end
            3'd4: begin puf_b0_nb = puf_b0[95];  puf_b1_nb = puf_b1[95:94];   puf_b2_nb = puf_b2[95:93];   end
            3'd5: begin puf_b0_nb = puf_b0[63];  puf_b1_nb = puf_b1[63:62];   puf_b2_nb = puf_b2[63:61];   end
            3'd6: begin puf_b0_nb = puf_b0[31];  puf_b1_nb = puf_b1[31:30];   puf_b2_nb = puf_b2[31:29];   end
            default: begin puf_b0_nb = puf_b1[254]; puf_b1_nb = puf_b2[254:253]; puf_b2_nb = 3'd0; end
        endcase
    end
    reg [31:0] w_puf_sha;
    always @(*) begin
        if (puf_idx5 == 5'd0)                          w_puf_sha = 32'h5345_3033;
        else if (puf_idx5 == 5'd1)                     w_puf_sha = 32'h5055_4600;
        else if (puf_idx5 <= 5'd9)                     w_puf_sha = {w_st0[30:0], puf_b0_nb};
        else if (puf_idx5 <= 5'd17)                    w_puf_sha = {w_st1[29:0], puf_b1_nb};
        else if (puf_idx5 <= 5'd25)                    w_puf_sha = {w_st2[28:0], puf_b2_nb};
        else if (puf_idx5 == 5'd26)                    w_puf_sha = {8'h80, 24'd0};
        else if (puf_idx5 == 5'd31)                    w_puf_sha = 32'd832;
        else                                           w_puf_sha = 32'd0;
    end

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

    // Wave 12B: w_aead_m3 reuses w_io[31:8] + 8-bit prev_byte mux (-170 MUX2s!)
    reg [7:0] aead_pb;
    always @(*) begin
        case (w3_m3)
            3'd0: aead_pb = hm_opb;
            3'd1: aead_pb = io_buf[263:256];
            3'd2: aead_pb = io_buf[231:224];
            3'd3: aead_pb = io_buf[199:192];
            3'd4: aead_pb = io_buf[167:160];
            3'd5: aead_pb = io_buf[135:128];
            3'd6: aead_pb = io_buf[103:96];
            default: aead_pb = io_buf[71:64];
        endcase
    end
    wire [31:0] w_aead_m3 = (hm_raw_widx >= 4'd3 && hm_raw_widx <= 4'd10) ? {aead_pb, w_io[31:8]} :
                            (hm_raw_widx == 4'd11)                        ? io_buf[39:8] :
                            (hm_raw_widx == 4'd12)                        ? {io_buf[7:0], 24'd0} : 32'd0;

    // Compact HELPER_HASH raw block word (reuses w_senc_a/b, w_smac_a/b, w_mkey_b with ZERO extra wide muxes!)
    reg [31:0] w_hlp_tail;
    always @(*) begin
        case (w3)
            3'd0: w_hlp_tail = pin_hash_a[115:84];
            3'd1: w_hlp_tail = pin_hash_a[83:52];
            3'd2: w_hlp_tail = pin_hash_a[51:20];
            3'd3: w_hlp_tail = {pin_hash_a[19:0], 4'd0, (fsm_m == S_HLP_HASH) ? 8'h80 : 8'h00};
            3'd7: w_hlp_tail = 32'd1400;
            default: w_hlp_tail = 32'd0;
        endcase
    end
    wire [31:0] w_hlp_sha = (hlp_step == 2'd0) ? (raw_widx[3] ? w_senc_b : w_senc_a) :
                            (hlp_step == 2'd1) ? (raw_widx[3] ? w_smac_b : w_smac_a) :
                                                 (raw_widx[3] ? w_hlp_tail : w_mkey_b);
    wire [31:0] w_hlp_cur = (puf_good_cnt[5:0] < 6'd44) ? w_hlp_sha : 32'd0;

    reg [31:0] hm_mwa;
`ifdef FPGA_TARGET
    // Wave 14G: 1 SPX9 BSRAM ROM for all 22 HMAC domain tags (stable >400 cycles before S_MSG word 1 -> ~-350 LUT4s!)
    (* ram_style = "block" *) reg [31:0] hm_tag_rom [0:63];
    integer ti;
    initial begin
        for (ti = 0; ti < 64; ti = ti + 1) hm_tag_rom[ti] = 32'd0;
        hm_tag_rom[S_RAND_HM]     = 32'h524E_4400;
        hm_tag_rom[S_PAIRK_HM]    = 32'h5041_4952;
        hm_tag_rom[S_SI_PAIRK]    = 32'h5041_4952;
        hm_tag_rom[S_SI_CHK_HOST] = 32'h4155_5448;
        hm_tag_rom[S_SI_NC]       = 32'h4E43_0000;
        hm_tag_rom[S_SI_SENC]     = 32'h5345_4E43;
        hm_tag_rom[S_SI_SMAC]     = 32'h534D_4143;
        hm_tag_rom[S_SI_DEVTAG]   = 32'h4445_5600;
        hm_tag_rom[S_AEAD_MAC]    = 32'h4354_0000;
        hm_tag_rom[S_AEAD_KS0]    = 32'h4B53_3000;
        hm_tag_rom[S_AEAD_KS1]    = 32'h4B53_3100;
        hm_tag_rom[S_AEAD_RKS0]   = 32'h524B_5330;
        hm_tag_rom[S_AEAD_RKS1]   = 32'h524B_5331;
        hm_tag_rom[S_AEAD_RTAG]   = 32'h5254_4700;
        hm_tag_rom[S_PROV_PINH]   = 32'h5049_4E00;
        hm_tag_rom[S_REL_HMAC]    = 32'h5049_4E00;
        hm_tag_rom[S_EXP_KS0]     = 32'h424C_4230;
        hm_tag_rom[S_IMP_KS0]     = 32'h424C_4230;
        hm_tag_rom[S_EXP_KS1]     = 32'h424C_4231;
        hm_tag_rom[S_IMP_KS1]     = 32'h424C_4231;
        hm_tag_rom[S_EXP_MAC1]    = 32'h424D_3100;
        hm_tag_rom[S_IMP_MAC1]    = 32'h424D_3100;
        hm_tag_rom[S_EXP_MAC2]    = 32'h424D_3200;
        hm_tag_rom[S_IMP_MAC2]    = 32'h424D_3200;
    end
    reg [31:0] hm_tag_lo_q;
    always @(posedge clk) hm_tag_lo_q <= hm_tag_rom[fsm_m];
    wire [31:0] hm_tag_lo_use = hm_tag_lo_q;
`else
    wire [31:0] hm_tag_lo_use = hm_tag_lo;
`endif
    always @(*) begin
        hm_mwa = 32'd0;
        if (hm_msel == 3'd6) begin
            hm_mwa = hm_raw_widx[3] ? 32'd0 : w_io;
        end else if (hm_raw_widx == 4'd0) begin
            hm_mwa = 32'h5345_3033; // Constant "SE03" prefix across all 18 HMAC domain tags!
        end else if (hm_raw_widx == 4'd1) begin
            hm_mwa = hm_tag_lo_use;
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
    wire [2:0] hm_sh_idx = (fsm_m == S_SI_NC) ? {1'b0, sh_idx[1:0]} : sh_idx;
    assign w_hm_a      = sel_w8(hm_fa,   sh_idx);
    assign w_hm_b      = sel_w8(hm_fb,   sh_idx);
    assign w_hm        = (fsm_m == S_AEAD_KS1 || fsm_m == S_AEAD_RKS1) ? hm_fpub[255:224] : sel_w8(hm_fpub, hm_sh_idx);
    wire hm_key_shift = 1'b0;
    wire hm_raw_shift = 1'b0;
`ifdef FORMAL_IFT
    assign hm_raw_widx = ift_widx;
`else
    assign hm_raw_widx = 4'd0;
`endif
`else
    wire hm_key_shift, hm_raw_shift;
    // Wave 13D+14: Combinational shift strobe whenever vault consumes a 32-bit word from u_hmac.inner_a/b/c!
    wire hm_out_shift =
        (fsm_m == S_RAND_HM     && sha_step == 2'd2) ||
        (fsm_m == S_HLP_HASH    && sh_act) ||
        (fsm_m == S_KPUF_HASH   && sha_step == 2'd2) ||
        (fsm_m == S_PAIRK_HM    && sh_act) ||
        ((fsm_m == S_SI_PAIRK || fsm_m == S_SI_SENC || fsm_m == S_SI_SMAC) && sha_step == 2'd1) ||
        (fsm_m == S_SI_CHK_HOST && sh_act && !sh_pass2) ||
        (fsm_m == S_SI_NC       && sh_act && sh_idx[2]) ||
        (fsm_m == S_SI_DEVTAG   && sha_step == 2'd1) ||
        (fsm_m == S_AEAD_MAC    && sh_act) ||
        (fsm_m == S_AEAD_KS0    && sh_act) ||
        (fsm_m == S_PROV_PINH   && sh_act) ||
`ifdef FPGA_TARGET
        (fsm_m == S_REL_VFY1    && sh_act) ||
`endif
        (fsm_m == S_DRV_HMAC    && sh_act) ||
        (fsm_m == S_EXP_KS0     && sh_act) ||
        (fsm_m == S_EXP_KS1     && sh_act) ||
        (fsm_m == S_EXP_MAC1    && sh_act) ||
        (fsm_m == S_EXP_MAC2    && sh_act) ||
        (fsm_m == S_IMP_MAC1    && sh_act) ||
        (fsm_m == S_IMP_MAC2    && sh_act) ||
        (fsm_m == S_IMP_KS0     && sh_act) ||
        (fsm_m == S_IMP_KS1     && sh_act) ||
        (fsm_m == S_AEAD_RKS0   && sh_act) ||
        (fsm_m == S_AEAD_RTAG   && sha_step == 2'd1);

    ironse03_hmac_masked #(
        .UNMASK_256   (0)
    ) u_hmac (
        .clk          (clk),
        .rst_n        (rst_n),
        .wipe         (tamper_alarm | hm_local_wipe),
        .start        (hm_start),
        .raw_mode     (hm_raw_mode),
        .raw_init_iv  (hm_raw_init),
        .unmask_en    (hm_unmask_en),
        .out_shift    (hm_out_shift),
        .key_shift    (hm_key_shift),
        .raw_shift    (hm_raw_shift),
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
        .mac_w_a     (w_hm_a),
        .mac_w_b     (w_hm_b),
        .mac_w       (w_hm),
        .done        (hm_done),
        .busy        (hm_busy)
    );
`endif

    // Audit Wave 5C P0-1 + IFT P0 FIX: Strictly REGISTERED, DUAL-RAIL, FAIL-CLOSED PIN compare enable!
    //   - pin_cmp_en_q == 1 && pin_cmp_en_s == 0 ONLY during S_REL_VFY1 & S_REL_VFY2 (0 during HMAC!)
    //   - When disabled (OR if glitched 1->0 by laser!), eq_256_pin_m is FORCED 0 and eq_256_pin_s FORCED 1
    //     (closing the 0==0 fail-open bypass caught by Formal IFT!), AND mismatch trips lockstep_fault!
    (* keep = "true", dont_touch = "true" *) wire         pin_cmp_ok = pin_cmp_en_q & ~pin_cmp_en_s;
`ifdef FPGA_TARGET
    // Wave 14I: 32-bit constant-time 8-cycle masked dual-rail PIN compare on GW2A-18C (-1,150 LUTs, 0 early exit!)
    (* keep = "true", dont_touch = "true" *) wire [31:0] pin_diff_a = (w_hm_a ^ pin_hash_a[255:224]) & {32{pin_cmp_en_q}};
    (* keep = "true", dont_touch = "true" *) wire [31:0] pin_diff_b = (w_hm_b ^ pin_hash_b[255:224]) & {32{~pin_cmp_en_s}};
    assign eq_256_pin_m  = pin_cmp_ok && (pin_diff_a == pin_diff_b);
    assign eq_256_pin_s  = (!pin_cmp_ok) || (pin_diff_a != pin_diff_b);
`else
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
`endif

    // Wave 12B Hardening + 32-Bit Word-Serial Public Unmask (-1,024 dont_touch/MUX2 cells!):
    //   - Gate pub_unmask_ok with ~fault_trigger AND exact output-state predicate (0-cycle kill!)
    //   - Recombine 32 bits/cycle over 8 cycles during pub_phase==1 while stage0/1/2 stay stationary!
    wire in_pub_out = (fsm_m == S_PAIR_OUT || fsm_m == S_EXP_KS0_OUT || fsm_m == S_EXP_KS1_OUT);
    (* keep = "true", dont_touch = "true" *) wire        pub_unmask_ok = pub_unmask_en_q & ~pub_unmask_en_s & ~fault_trigger & in_pub_out;
    wire [31:0] pub_src_a = (fsm_m == S_EXP_KS0_OUT) ? w_st0 : w_st1;
    wire [31:0] pub_src_b = w_st2;
    (* keep = "true", dont_touch = "true" *) wire [31:0] pub_u_a = pub_src_a & {32{pub_unmask_ok}};
    (* keep = "true", dont_touch = "true" *) wire [31:0] pub_u_b = pub_src_b & {32{pub_unmask_ok}};
    (* keep = "true", dont_touch = "true" *) wire [31:0] pub_recomb = pub_u_a ^ pub_u_b;

    // Wave 12B-2B: 32-bit word-serial dual-rail public MAC/hash comparator (-800 cells!)
    //   - eq_256_pin_m/s remains strictly 256-bit single-cycle parallel for IFT-4 constant-time PIN!
    //   - Public MAC/hash compares (HLP_HASH, SI_CHK_HOST, AEAD_MAC, IMP_MAC2) accumulate across
    //     8 words into dual-rail pin_ok_m/s (0 new FFs, full FI dual-rail check every cycle!)
    wire [31:0] hm_cmp_lhs32 = (fsm_m == S_AEAD_MAC && sh_idx[2]) ? 32'd0 : w_hm;
    wire [31:0] hm_cmp_rhs32 = (fsm_m == S_SI_CHK_HOST) ? w_st0 :
                               (fsm_m == S_AEAD_MAC || fsm_m == S_IMP_MAC2) ? w_st2 : w_efh;
`ifdef FORMAL_FI
`ifdef FORMAL_FI2
    assign eq_hm_m = (hm_cmp_lhs32 == hm_cmp_rhs32) ^ (fi_en && fi_sel == 5'd28) ^ (fi2_en && fi2_sel == 5'd28);
    assign eq_hm_s = (hm_cmp_lhs32 != hm_cmp_rhs32) ^ (fi_en && fi_sel == 5'd29) ^ (fi2_en && fi2_sel == 5'd29);
`else
    assign eq_hm_m = (hm_cmp_lhs32 == hm_cmp_rhs32) ^ (fi_en && fi_sel == 5'd28);
    assign eq_hm_s = (hm_cmp_lhs32 != hm_cmp_rhs32) ^ (fi_en && fi_sel == 5'd29);
`endif
`else
    assign eq_hm_m = (hm_cmp_lhs32 == hm_cmp_rhs32);
    assign eq_hm_s = (hm_cmp_lhs32 != hm_cmp_rhs32);
`endif
    wire hm_all_ok_m = pin_ok_m & eq_hm_m;
    wire hm_all_ok_s = pin_ok_s | eq_hm_s;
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
        if (fsm_m == S_PROV_PINH && sh_end && !ef_mode_eeprom) begin
            // Only reached AFTER S_PROV_BURN strictly blew 1 PLFUSE or Antifuse!
            next_clean_m = 1'b1; next_clean_s = 1'b0;
        end else if (fsm_m == S_REL_GATE && !rel_lock_m && !ef_mode_eeprom && !vbat_dirty_m) begin
            next_dirty_m = 1'b1; next_dirty_s = 1'b0;
        end else if (fsm_m == S_REL_BURN && burn_done && burn_ok && !burn_err) begin
            next_dirty_m = 1'b1; next_dirty_s = 1'b0;
        end else if (fsm_m == S_REL_VFY2 && eq_256_pin_m && !eq_256_pin_s && pin_ok_m && !pin_ok_s && !ef_mode_eeprom) begin
            next_clean_m = 1'b1; next_clean_s = 1'b0;
        end else if (fsm_m == S_IMP_MAC2 && sh_end && hm_all_ok_m && !hm_all_ok_s && !ef_mode_eeprom) begin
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

    // Rev 3.5 Wave 3A+7D+12B: Direct-capture response handshake (0 resp_data FFs & 0 hlp_chunk_w 384b mux!)
    wire [2:0] qa_resp_bits = qa_is_af ? {af_op_ok, af_qa_strict, af_qa_loose}
                                       : {ef_op_ok, ef_qa_strict, ef_qa_loose};

    reg [447:0] resp_payload_w;
    always @(*) begin
        resp_payload_w = 448'd0;
        case (fsm_m)
            S_IDLE: begin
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
            end
            S_GET_HLP, S_SI_DEVTAG, S_PAIR_OUT, S_RAND_HM, S_FACT_QA_WAIT:
                resp_payload_w = {io_buf, ((fsm_m == S_GET_HLP || fsm_m == S_SI_DEVTAG) ? stage0[95:0] : 96'd0), 64'd0};
            S_AEAD_RTAG, S_KPUF_HASH: resp_payload_w = {
                (fsm_m == S_KPUF_HASH) ? total_bch_err : resp_in_st,
                io_buf,
                stage2[127:0], // Already zeroed in S_KPUF_HASH sha_step==1!
                24'd0
            };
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
                                    8'h02, 8'h04, 8'h05: ;
                                    8'h03: if (puf_busy) begin resp_valid = 1'b1; resp_status = ST_NOT_READY; end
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
                S_RAND_HM: if (sha_step == 2'd3) begin
                    resp_valid = 1'b1; resp_status = ST_OK; resp_len = 6'd32;
                end
                S_FACT_QA_WAIT: if (sha_step == 2'd1) begin
                    resp_valid  = 1'b1;
                    resp_status = (qa_is_af ? af_op_ok : ef_op_ok) ? ST_OK : ST_EFUSE_ERR;
                    resp_len    = 6'd1;
                end
                S_PUF_SCAN: if (puf_done && (puf_good_cnt != PUF_GOOD_TARGET[9:0])) begin
                    resp_valid = 1'b1; resp_status = ST_PUF_FAIL;
                end
                S_BCH_RUN: if (!sh_act && bch_done && !enroll_m && bch_decode_fail) begin
                    resp_valid = 1'b1; resp_status = ST_PUF_FAIL;
                end
                S_HLP_HASH: if (sh_end && (sha_step >= 2'd2) && !enroll_m && (!hm_all_ok_m || hm_all_ok_s)) begin
                    resp_valid = 1'b1; resp_status = ST_AUTH_FAIL;
                end
                S_KPUF_HASH: if (sha_step == 2'd3) begin
                    resp_valid = 1'b1; resp_status = ST_OK; resp_len = 6'd33;
                end
                S_PAIR_BURN: if (ef_op_done && !(ef_op_ok && ef_paired_lock)) begin
                    resp_valid = 1'b1; resp_status = ST_EFUSE_ERR;
                end
                S_PAIR_OUT: if (pub_phase == 2'd2) begin
                    resp_valid = 1'b1; resp_status = ST_OK; resp_len = 6'd32;
                end
                S_SI_CHK_HOST: if (sh_end && !sh_pass2 && (!hm_all_ok_m || hm_all_ok_s)) begin
                    resp_valid = 1'b1; resp_status = ST_AUTH_FAIL;
                end
                S_SI_DEVTAG: if (sha_step == 2'd2) begin
                    resp_valid = 1'b1; resp_status = ST_OK; resp_len = 6'd48;
                end
                S_AEAD_MAC: if (sh_end && (!hm_all_ok_m || hm_all_ok_s)) begin
                    resp_valid = 1'b1; resp_status = ST_AUTH_FAIL;
                end
                S_AEAD_RTAG: if (sha_step == 2'd2) begin
                    resp_valid = 1'b1; resp_status = ST_OK; resp_len = 6'd53;
                end
                S_GET_HLP: if (!ef_paired_lock && puf_good_cnt[5:0] == 6'd48) begin
                    resp_valid = 1'b1; resp_status = ST_OK;
                    resp_len   = (puf_good_cnt[9:8] == 2'd3) ? 6'd31 : 6'd48;
                end
                S_LOAD_HLP: if (ef_paired_lock && !puf_ok_m && puf_good_cnt == 10'd0 && (sha_step == 2'd0 || sha_step == 2'd3)) begin
                    resp_valid = 1'b1; resp_status = ST_OK; resp_len = 6'd0;
                end
                default: ;
            endcase
        end
    end

    assign resp_data = (resp_valid && rst_n && !fault_trigger && fsm_m != S_TAMPER) ? resp_payload_w : 448'd0;

    // Wave 12B-2B: Unified 32-bit word-serial internal vault datapath (collapses 9-12x 256b mux trees
    // and 3,072 parallel XOR2s down to 1 single 32-bit left-shift arm per 256-bit register!)
    reg [1:0]  kp_op;    // 0=HOLD, 1=ZERO, 2=SH_AB (Wave 14 cyclic 32-bit shift/rotate!)
    reg [31:0] bus_kpa, bus_kpb;
    reg [2:0]  dm_op;    // 0=HOLD, 1=ZERO, 2=SHIFT0, 3=SHIFT1, 4=ROT, 5=SH_IO, 6=SH_S2
    reg [2:0]  s0_op;    // 0=HOLD, 1=ZERO, 2=SH_L1, 3=CMD_TAG, 4=BCH_OUT, 5=SH_L32
    reg [1:0]  s1_op;    // 0=HOLD, 1=ZERO, 2=SH_L1, 3=SH_L32
    reg [2:0]  s2_op;    // 0=HOLD, 1=ZERO, 2=CMD_128, 3=SH_L32, 4=SH_L1
    reg [1:0]  mk_op;    // 0=HOLD, 1=ZERO, 2=SH_A, 3=SH_AB
    reg [2:0]  ph_op;    // 0=HOLD, 1=ZERO_A, 2=ZERO_AB, 3=SH_AB, 4=ROT_SYN
    reg [2:0]  io_op;    // 0=HOLD, 1=ZERO, 2=CMD, 3=XOR_LO, 4=HDR48, 5=SI_NH, 6=SHL1, 7=SH_L32
    reg [1:0]  io_lo_op; // 0=HOLD, 1=ZERO, 2=EXP_B, 3=LD_BUS (for io_buf[31:0])
    reg [47:0] io_hdr48;
    reg [31:0] bus_s0, bus_s1, bus_s2, bus_io, bus_mka, bus_mkb, bus_pha, bus_phb;

    localparam [2:0] S0_HOLD    = 3'd0;
    localparam [2:0] S0_ZERO    = 3'd1;
    localparam [2:0] S0_SH_L1   = 3'd2;
    localparam [2:0] S0_CMD_TAG = 3'd3;
    localparam [2:0] S0_BCH_OUT = 3'd4;
    localparam [2:0] S0_SH_L32  = 3'd5;

    localparam [1:0] S1_HOLD    = 2'd0;
    localparam [1:0] S1_ZERO    = 2'd1;
    localparam [1:0] S1_SH_L1   = 2'd2;
    localparam [1:0] S1_SH_L32  = 2'd3;

    localparam [2:0] S2_HOLD    = 3'd0;
    localparam [2:0] S2_ZERO    = 3'd1;
    localparam [2:0] S2_CMD_128 = 3'd2;
    localparam [2:0] S2_SH_L32  = 3'd3;
    localparam [2:0] S2_SH_L1   = 3'd4;

    localparam [1:0] MK_HOLD    = 2'd0;
    localparam [1:0] MK_ZERO    = 2'd1;
    localparam [1:0] MK_SH_A    = 2'd2;
    localparam [1:0] MK_SH_AB   = 2'd3;

    localparam [2:0] PH_HOLD    = 3'd0;
    localparam [2:0] PH_ZERO_A  = 3'd1;
    localparam [2:0] PH_ZERO_AB = 3'd2;
    localparam [2:0] PH_SH_AB   = 3'd3;
    localparam [2:0] PH_ROT_SYN = 3'd4;

    localparam [2:0] IO_HOLD    = 3'd0;
    localparam [2:0] IO_ZERO    = 3'd1;
    localparam [2:0] IO_CMD     = 3'd2;
    localparam [2:0] IO_XOR_LO  = 3'd3;
    localparam [2:0] IO_HDR48   = 3'd4;
    localparam [2:0] IO_SI_NH   = 3'd5;
    localparam [2:0] IO_SHL1    = 3'd6;
    localparam [2:0] IO_SH_L32  = 3'd7;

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

`ifndef FPGA_TARGET
            k_puf_a <= 256'd0; k_puf_b <= 256'd0;
            sess_enc_a <= 256'd0; sess_enc_b <= 256'd0;
            sess_mac_a <= 256'd0; sess_mac_b <= 256'd0;
`endif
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
            puf_good_cnt <= 10'd0;
            pub_phase <= 2'd0; hm_local_wipe <= 1'b0;
`ifndef FPGA_TARGET
            k_puf_a <= 256'd0; k_puf_b <= 256'd0;
            sess_enc_a <= 256'd0; sess_enc_b <= 256'd0;
            sess_mac_a <= 256'd0; sess_mac_b <= 256'd0;
`endif
            mkey_a <= 256'd0; mkey_b <= 256'd0;
            pin_hash_a <= 256'd0; pin_hash_b <= 256'd0;
            io_buf <= 288'd0; stage0 <= 256'd0; stage1 <= 256'd0; stage2 <= 256'd0; imp_B <= 16'd0;
            puf_start <= 1'b0; bch_start <= 1'b0; ef_op_start <= 1'b0;
            ef_cfg_pulse_wr <= 1'b0; af_op_start <= 1'b0; af_cfg_pulse_wr <= 1'b0;
            hm_start <= 1'b0; ee_op_start <= 1'b0; ee_cfg_pulse_wr <= 1'b0;
        end else begin
            kp_op           = 2'd0;
            bus_kpa         = 32'd0;
            bus_kpb         = 32'd0;
            dm_op           = 3'd0;
            s0_op           = S0_HOLD;
            s1_op           = S1_HOLD;
            s2_op           = S2_HOLD;
            mk_op           = MK_HOLD;
            ph_op           = PH_HOLD;
            io_op           = IO_HOLD;
            io_lo_op        = 2'd0;
            io_hdr48        = 48'd0;
            bus_s0          = 32'd0;
            bus_s1          = 32'd0;
            bus_s2          = 32'd0;
            bus_io          = 32'd0;
            bus_mka         = 32'd0;
            bus_mkb         = 32'd0;
            bus_pha         = 32'd0;
            bus_phb         = 32'd0;
            // Wave 14: Cyclic 32-bit rotate for k_puf_a/b & mkey_a/b during HMAC key load (exact 8 cycles in IPAD & OPAD!)
            if (hm_key_shift) begin
                if (hm_ksel == 3'd0) begin
                    kp_op = 2'd2; bus_kpa = w_kpuf_a; bus_kpb = w_kpuf_b;
                end else if (hm_ksel == 3'd4) begin
                    mk_op = MK_SH_AB; bus_mka = mkey_a[255:224]; bus_mkb = mkey_b[255:224];
                end
            end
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
                                sha_step     <= 2'd0;
                                puf_good_cnt <= 10'd8; // 8-cycle shift of TRNG snapshot into stage2 (P1-02)
                                rand_ctr     <= rand_ctr + 32'd1;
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
                                        sha_step      <= 2'd0;
                                        ef_qa_bit_idx <= cmd_arg[436:432];
                                        ef_op_code    <= 2'd2;
                                        ef_op_start   <= 1'b1;
                                        set_fsm(S_FACT_QA_WAIT);
                                    end
                                    8'h03: begin
                                        if (!puf_busy) begin
                                            puf_ok_m       <= 1'b0; puf_ok_s <= 1'b1; // Clear stale puf_ok (P2-1!)
                                            // Audit P1-4 FIX: Zero stale k_puf & overlaid helper regs before re-enrollment!
                                            kp_op           = 2'd1;
                                            mk_op           = MK_ZERO; ph_op = PH_ZERO_A;
                                            min_puf_margin <= (cmd_len >= 6'd3) ? cmd_arg[439:424] : 16'd64;
                                            enroll_m       <= 1'b1; enroll_s <= 1'b0;
                                            dm_op           = 3'd1;
                                            s0_op           = S0_ZERO; s1_op = S1_ZERO; s2_op = S2_ZERO;
                                            puf_good_cnt   <= 10'd0;
                                            puf_start      <= 1'b1;
                                            set_fsm(S_PUF_SCAN);
                                        end
                                    end
                                    8'h04: begin
                                        // Wave 14: 48-cycle S_GET_HLP streams chunk c into {io_buf, stage0[95:0]} & rotates mkey_b 8x!
                                        puf_good_cnt <= {cmd_arg[433:432], 8'd0};
                                        io_op         = IO_ZERO;
                                        s0_op         = S0_ZERO;
                                        set_fsm(S_GET_HLP);
                                    end
                                    8'h05: begin // Pre-lock Gate-Oxide Antifuse QA burn & strict/loose margin read
                                        qa_is_af      <= 1'b1;
                                        sha_step      <= 2'd0;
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

                        // Wave 6A+12B+13: CMD_LOAD_HELPER streams ALL 4 chunks via S_LOAD_HLP (zero MK_LD/PH_LD muxes!)
                        CMD_LOAD_HELPER: begin
                            if (ef_paired_lock && !puf_ok_m) begin
                                case (cmd_arg[441:440])
                                    2'd0: begin
                                        dm_op = 3'd1; io_op = IO_CMD; s2_op = S2_CMD_128;
                                        puf_good_cnt <= 10'd384; sha_step <= 2'd0;
                                        set_fsm(S_LOAD_HLP);
                                    end
                                    2'd1: begin
                                        io_op = IO_CMD; s2_op = S2_CMD_128;
                                        puf_good_cnt <= 10'd384; sha_step <= 2'd0;
                                        set_fsm(S_LOAD_HLP);
                                    end
                                    2'd2: begin
                                        io_op = IO_CMD; s2_op = S2_CMD_128;
                                        puf_good_cnt <= 10'd256; sha_step <= 2'd1;
                                        set_fsm(S_LOAD_HLP);
                                    end
                                    2'd3: begin
                                        io_op = IO_CMD; s2_op = S2_ZERO;
                                        puf_good_cnt <= 10'd8; sha_step <= 2'd2;
                                        set_fsm(S_LOAD_HLP);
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
                                s0_op       = S0_CMD_TAG; // host_tag
                                set_owner(3'd0);
                                sha_step   <= 2'd0; blk_idx <= 2'd0; puf_good_cnt <= 10'd0;
                                hm_start   <= 1'b1;
                                set_fsm(S_SI_PAIRK);
                            end
                        end

                        CMD_ENC_WRAP: begin
                            if (sess_m && !sess_s && (sess_seq != 32'hFFFF_FFFE + 32'd1) && cmd_len == 6'd53) begin
                                in_op_reg <= cmd_arg[447:440];
                                io_op      = IO_CMD;
                                s2_op      = S2_CMD_128; // Overlay aead_tag_in on stage2[255:128] (-128 FFs!)
                                hm_start  <= 1'b1;
                                set_fsm(S_AEAD_MAC);
                            end
                        end

                        default: ;
                    endcase
                end

                S_RAND_HM: begin
                    if (sha_step == 2'd0) begin
                        s2_op = S2_SH_L32; bus_s2 = trng_w8_lo;
                        if (sh_end) begin puf_good_cnt <= 10'd0; hm_start <= 1'b1; sha_step <= 2'd1; end
                        else puf_good_cnt <= puf_good_cnt + 10'd1;
                    end else if (sha_step == 2'd1) begin
                        if (hm_done) begin s2_op = S2_ZERO; puf_good_cnt <= 10'd8; sha_step <= 2'd2; end
                    end else if (sha_step == 2'd2) begin
                        io_op = IO_SH_L32; bus_io = w_hm; io_lo_op = 2'd1;
                        if (sh_end) begin puf_good_cnt <= 10'd0; sha_step <= 2'd3; end
                        else puf_good_cnt <= puf_good_cnt + 10'd1;
                    end else begin
                        io_op = IO_ZERO; sha_step <= 2'd0; set_fsm(S_IDLE);
                    end
                end

                S_FACT_QA_WAIT: begin
                    if (sha_step == 2'd0) begin
                        if (qa_is_af ? af_op_done : ef_op_done) begin
                            io_op    = IO_HDR48;
                            io_hdr48 = {5'd0, qa_resp_bits, 40'd0};
                            sha_step <= 2'd1;
                        end
                    end else begin
                        io_op = IO_ZERO; sha_step <= 2'd0; set_fsm(S_IDLE);
                    end
                end

                // Clean PUF scan: puf_done pulses 1 cycle AFTER final puf_bit_valid (fixes P0-4/P0-5/P1-1!)
                // Rev 3.5 Opt #1: Pure shift/rotate registers for dark_mask (1024b) & puf_b0..2 (765b)
                // since puf_pair_idx streams strictly 0..1023 -> eliminates ~180k dynamic mux/demux gates!
                S_PUF_SCAN: begin
                    if (puf_bit_valid) begin
                        if (enroll_m) begin
                            if (puf_bit_stable && puf_bit_margin >= min_puf_margin && puf_good_cnt < PUF_GOOD_TARGET[9:0]) begin
                                dm_op    = 3'd3;
                                s0_op    = S0_SH_L1; s1_op = S1_SH_L1; s2_op = S2_SH_L1;
                                puf_good_cnt <= puf_good_cnt + 10'd1;
                            end else begin
                                dm_op    = 3'd2;
                            end
                        end else begin
                            dm_op = 3'd4;
                            if (dm_msb_w && puf_good_cnt < PUF_GOOD_TARGET[9:0]) begin
                                s0_op = S0_SH_L1; s1_op = S1_SH_L1; s2_op = S2_SH_L1;
                                puf_good_cnt <= puf_good_cnt + 10'd1;
                            end
                        end
                    end
                    if (puf_done) begin
                        puf_good_cnt <= 10'd0;
                        if (puf_good_cnt != PUF_GOOD_TARGET[9:0]) begin
                            // Audit P1-4 FIX: Zero all overlaid helper buffers on scan failure!
                            s0_op = S0_ZERO; s1_op = S1_ZERO; s2_op = S2_ZERO;
                            dm_op = 3'd1; mk_op = MK_ZERO; ph_op = PH_ZERO_A;
                            set_fsm(S_IDLE);
                        end else begin
                            blk_idx <= 2'd0; total_bch_err <= 8'd0; bch_start <= 1'b1;
                            set_fsm(S_BCH_RUN);
                        end
                    end
                end

                S_BCH_RUN: begin
                    if (!sh_act) begin
                        if (bch_done) begin
                            if (!enroll_m && bch_decode_fail) begin
                                // Audit P1-4 FIX: Zero all overlaid helper buffers on BCH failure!
                                s0_op = S0_ZERO; s1_op = S1_ZERO; s2_op = S2_ZERO;
                                dm_op = 3'd1; mk_op = MK_ZERO; ph_op = PH_ZERO_A;
                                set_fsm(S_IDLE);
                            end else begin
                                // Capture 1-cycle bch_word_out into stage0 (when !enroll_m), rotate syndromes, then
                                // 8-cycle 32-bit cyclic rotate stage0<-stage1<-stage2<-stage0!
                                if (!enroll_m) s0_op = S0_BCH_OUT;
                                ph_op = PH_ROT_SYN;
                                if (!enroll_m) total_bch_err <= total_bch_err + {3'd0, bch_err_count};
                                puf_good_cnt <= 10'd8;
                            end
                        end
                    end else begin
                        s0_op = S0_SH_L32; bus_s0 = stage1[255:224];
                        s1_op = S1_SH_L32; bus_s1 = stage2[255:224];
                        s2_op = S2_SH_L32; bus_s2 = stage0[255:224];
                        if (sh_end) begin
                            puf_good_cnt <= 10'd0;
                            if (blk_idx == 2'd2) begin
                                sha_step <= 2'd0; hm_start <= 1'b1;
                                set_fsm(enroll_m ? S_HLP_HASH : S_KPUF_HASH);
                            end else begin
                                blk_idx <= blk_idx + 2'd1; bch_start <= 1'b1;
                            end
                        end else begin
                            puf_good_cnt <= puf_good_cnt + 10'd1;
                        end
                    end
                end

                S_HLP_HASH: begin
                    if (!sh_act) begin
                        if (sha_step == 2'd2 && hm_raw_shift && !raw_widx[3]) begin
                            mk_op = MK_SH_AB; bus_mka = mkey_a[255:224]; bus_mkb = mkey_b[255:224];
                        end
                        if (hm_done) begin
                            if (sha_step < 2'd2) begin
                                sha_step <= sha_step + 2'd1; hm_start <= 1'b1;
                            end else begin
                                pin_ok_m <= 1'b1; pin_ok_s <= 1'b0;
                                puf_good_cnt <= 10'd8;
                            end
                        end
                    end else begin
                        mk_op = MK_SH_A; bus_mka = w_hm; // Stream hlp_hash_calc into mkey_a
                        if (!sh_end) begin
                            pin_ok_m <= pin_ok_m & eq_hm_m;
                            pin_ok_s <= pin_ok_s | eq_hm_s;
                            puf_good_cnt <= puf_good_cnt + 10'd1;
                        end else begin
                            puf_good_cnt <= 10'd0;
                            pin_ok_m <= 1'b0; pin_ok_s <= 1'b1;
                            if (enroll_m) begin
                                sha_step <= 2'd0; hm_start <= 1'b1;
                                set_fsm(S_KPUF_HASH);
                            end else if (!hm_all_ok_m || hm_all_ok_s) begin
                                // Audit P1-4 FIX: Zero overlaid dark_mask & syndromes on helper auth failure!
                                dm_op = 3'd1; mk_op = MK_ZERO; ph_op = PH_ZERO_A;
                                set_fsm(S_IDLE);
                            end else begin
                                s0_op = S0_ZERO; s1_op = S1_ZERO; s2_op = S2_ZERO;
                                puf_start <= 1'b1;
                                set_fsm(S_PUF_SCAN);
                            end
                        end
                    end
                end

                S_KPUF_HASH: begin
                    if (sha_step == 2'd0) begin
                        if (hm_done) begin sha_step <= 2'd1; hm_start <= 1'b1; end
                    end else if (sha_step == 2'd1) begin
                        if (hm_done) begin
                            s0_op = S0_ZERO; s1_op = S1_ZERO; s2_op = S2_ZERO;
                            puf_good_cnt <= 10'd8; sha_step <= 2'd2;
                        end
                    end else if (sha_step == 2'd2) begin
                        kp_op = 2'd2; bus_kpa = w_hm_a; bus_kpb = w_hm_b;
                        mk_op = MK_SH_A; bus_mka = mkey_a[255:224];
                        io_op = IO_SH_L32; bus_io = w_mkey_a; io_lo_op = 2'd1;
                        if (sh_end) begin puf_good_cnt <= 10'd0; sha_step <= 2'd3; end
                        else puf_good_cnt <= puf_good_cnt + 10'd1;
                    end else begin
                        io_op = IO_ZERO; sha_step <= 2'd0;
                        puf_ok_m <= 1'b1; puf_ok_s <= 1'b0;
                        // On boot (!enroll_m), 1-cycle zeroize all overlaid helper regs immediately!
                        if (!enroll_m) begin
                            dm_op = 3'd1; mk_op = MK_ZERO; ph_op = PH_ZERO_A;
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
                        kp_op = 2'd1;
                        dm_op = 3'd1; mk_op = MK_ZERO; ph_op = PH_ZERO_A;
                        puf_ok_m <= 1'b0; puf_ok_s <= 1'b1;
                        set_fsm(S_IDLE);
                    end
                end

                S_PAIRK_HM: begin
                    if (!sh_act) begin
                        if (hm_done) puf_good_cnt <= 10'd8;
                    end else begin
                        s1_op = S1_SH_L32; bus_s1 = w_hm_a;
                        s2_op = S2_SH_L32; bus_s2 = w_hm_b;
                        if (sh_end) begin
                            // Audit P0-2 FIX: stage1/stage2 settled with pub_unmask_en_q=0 first!
                            puf_good_cnt    <= 10'd0;
                            pub_unmask_en_q <= 1'b0; pub_unmask_en_s <= 1'b1;
                            pub_phase       <= 2'd0;
                            set_fsm(S_PAIR_OUT);
                        end else begin
                            puf_good_cnt <= puf_good_cnt + 10'd1;
                        end
                    end
                end

                S_PAIR_OUT: begin
                    if (pub_phase == 2'd0) begin
                        // Phase 0: stage1/stage2 stationary -> raise pub_unmask_en_q cleanly!
                        pub_unmask_en_q <= 1'b1; pub_unmask_en_s <= 1'b0;
                        puf_good_cnt    <= 10'd8;
                        pub_phase       <= 2'd1;
                    end else if (pub_phase == 2'd1) begin
                        // Phase 1: stream 8x32b pub_recomb into io_buf[287:32] while stage1/2 stay stationary!
                        io_op = IO_SH_L32; bus_io = pub_recomb; io_lo_op = 2'd1;
                        if (sh_end) begin
                            puf_good_cnt    <= 10'd0;
                            pub_unmask_en_q <= 1'b0; pub_unmask_en_s <= 1'b1;
                            pub_phase       <= 2'd2;
                        end else begin
                            puf_good_cnt <= puf_good_cnt + 10'd1;
                        end
                    end else begin
                        // Phase 2: resp_valid captures io_buf[287:32], then zeroize all shares & buffers (P1-5)!
                        s1_op = S1_ZERO; s2_op = S2_ZERO; dm_op = 3'd1;
                        mk_op = MK_ZERO; ph_op = PH_ZERO_A; io_op = IO_ZERO;
                        pub_unmask_en_q <= 1'b0; pub_unmask_en_s <= 1'b1;
                        hm_local_wipe <= 1'b1;
                        pub_phase     <= 2'd0;
                        set_fsm(S_IDLE);
                    end
                end

                // Wave 13: Stream session/pair key shares into dark_mask via stage2 + dm_op=6
                // Eliminates ALL 1,024-FF parallel-load muxes on {sess_enc_a/b, sess_mac_a/b} (-1,600+ cells!)
                S_SI_PAIRK, S_SI_SENC, S_SI_SMAC: begin
                    if (sha_step == 2'd0) begin
                        if (hm_done) begin sha_step <= 2'd1; blk_idx <= 2'd0; puf_good_cnt <= 10'd8; end
                    end else if (sha_step == 2'd1) begin
                        s2_op = S2_SH_L32; bus_s2 = blk_idx[0] ? w_hm_b : w_hm_a;
                        if (sh_end) begin sha_step <= 2'd2; puf_good_cnt <= DM_SH_CNT; end
                        else puf_good_cnt <= puf_good_cnt + 10'd1;
                    end else begin
                        if (puf_good_cnt > 10'd0) begin
                            dm_op = 3'd6; s2_op = S2_SH_L1; puf_good_cnt <= puf_good_cnt - 10'd1;
                        end else if (!blk_idx[0]) begin
                            blk_idx <= 2'd1; sha_step <= 2'd1; puf_good_cnt <= 10'd8;
                        end else begin
                            sha_step <= 2'd0; blk_idx <= 2'd0; puf_good_cnt <= 10'd0; hm_start <= 1'b1;
                            if (fsm_m == S_SI_PAIRK)     set_fsm(S_SI_CHK_HOST);
                            else if (fsm_m == S_SI_SENC) set_fsm(S_SI_SMAC);
                            else                         set_fsm(S_SI_DEVTAG);
                        end
                    end
                end

                S_SI_CHK_HOST: begin
                    if (!sh_act) begin
                        if (hm_done) begin
                            pin_ok_m <= 1'b1; pin_ok_s <= 1'b0;
                            puf_good_cnt <= 10'd8;
                        end
                    end else if (!sh_pass2) begin
                        if (!sh_end) begin
                            pin_ok_m <= pin_ok_m & eq_hm_m;
                            pin_ok_s <= pin_ok_s | eq_hm_s;
                            puf_good_cnt <= puf_good_cnt + 10'd1;
                        end else begin
                            pin_ok_m <= 1'b0; pin_ok_s <= 1'b1;
                            if (!hm_all_ok_m || hm_all_ok_s) begin
                                puf_good_cnt <= 10'd0;
                                sess_m <= 1'b0; sess_s <= 1'b1;
                                dm_op = 3'd1; s0_op = S0_ZERO; io_op = IO_ZERO;
                                hm_local_wipe <= 1'b1;
                                set_fsm(S_IDLE);
                            end else begin
                                puf_good_cnt <= 10'd24; // Pass 2: stream sess_mac_a/b & TRNG into stage0/1/2
                            end
                        end
                    end else begin
                        s0_op = S0_SH_L32; bus_s0 = w_smac_a;
                        s1_op = S1_SH_L32; bus_s1 = w_smac_b;
                        s2_op = S2_SH_L32; bus_s2 = trng_w8_lo;
                        if (sh_end) begin
                            puf_good_cnt <= 10'd0;
                            rand_ctr <= rand_ctr + 32'd1; hm_start <= 1'b1;
                            set_fsm(S_SI_NC);
                        end else begin
                            puf_good_cnt <= puf_good_cnt + 10'd1;
                        end
                    end
                end

                S_SI_NC: begin
                    if (!sh_act) begin
                        if (hm_done) puf_good_cnt <= 10'd8;
                    end else begin
                        io_op = IO_SH_L32; bus_io = sh_idx[2] ? w_hm : io_buf[287:256];
                        if (sh_end) begin puf_good_cnt <= 10'd0; sha_step <= 2'd0; blk_idx <= 2'd0; hm_start <= 1'b1; set_fsm(S_SI_SENC); end
                        else puf_good_cnt <= puf_good_cnt + 10'd1;
                    end
                end

                S_SI_DEVTAG: begin
                    if (sha_step == 2'd0) begin
                        if (hm_done) begin puf_good_cnt <= 10'd8; sha_step <= 2'd1; end
                    end else if (sha_step == 2'd1) begin
                        // Stream {nc_reg, hm_out[255:96]} into io_buf & hm_out[95:0] into stage0[95:0] (unified resp!)
                        if (!sh_idx[2]) begin
                            io_op = IO_SH_L32; bus_io = w_hm; io_lo_op = 2'd0;
                        end else if (sh_idx == 3'd4) begin
                            bus_io = w_hm; io_lo_op = 2'd3;
                        end else begin
                            s0_op = S0_SH_L32; bus_s0 = w_hm;
                        end
                        if (sh_end) begin puf_good_cnt <= 10'd0; sha_step <= 2'd2; end
                        else puf_good_cnt <= puf_good_cnt + 10'd1;
                    end else begin
                        s0_op = S0_ZERO; s1_op = S1_ZERO; s2_op = S2_ZERO; io_op = IO_ZERO;
                        hm_local_wipe <= 1'b1; // Audit P1-5 FIX: Scrub residual pair_key shares in u_hmac!
                        sha_step <= 2'd0; sess_m <= 1'b1; sess_s <= 1'b0; sess_seq <= 32'd0;
                        set_fsm(S_IDLE);
                    end
                end

                // AEAD Unwrap: MAC -> KS0 (256b) -> KS1 (independent 32b tail! fixes P0-2!)
                S_AEAD_MAC: begin
                    if (!sh_act) begin
                        if (hm_done) begin
                            pin_ok_m <= 1'b1; pin_ok_s <= 1'b0;
                            puf_good_cnt <= 10'd8;
                        end
                    end else if (!sh_end) begin
                        pin_ok_m <= pin_ok_m & eq_hm_m;
                        pin_ok_s <= pin_ok_s | eq_hm_s;
                        puf_good_cnt <= puf_good_cnt + 10'd1;
                    end else begin
                        puf_good_cnt <= 10'd0;
                        pin_ok_m <= 1'b0; pin_ok_s <= 1'b1;
                        s2_op = S2_ZERO; // Zeroize overlaid aead_tag_in in stage2 immediately!
                        if (!hm_all_ok_m || hm_all_ok_s) begin
                            set_fsm(S_IDLE);
                        end else begin
                            hm_start <= 1'b1; set_fsm(S_AEAD_KS0);
                        end
                    end
                end

                S_AEAD_KS0: begin
                    if (!sh_act) begin
                        if (hm_done) puf_good_cnt <= 10'd8;
                    end else begin
                        io_op = IO_SH_L32; bus_io = io_buf[287:256] ^ w_hm;
                        if (sh_end) begin puf_good_cnt <= 10'd0; hm_start <= 1'b1; set_fsm(S_AEAD_KS1); end
                        else puf_good_cnt <= puf_good_cnt + 10'd1;
                    end
                end

                S_AEAD_KS1: if (hm_done) begin
                    io_op = IO_XOR_LO;
                    // Round-2 P2-1 FIX: Close session cleanly at 0xFFFF_FFFE (zero RKS reuse!)
                    if (sess_seq >= 32'hFFFF_FFFE) begin sess_m <= 1'b0; sess_s <= 1'b1; end
                    sess_seq <= sess_seq + 32'd1;
                    set_fsm(S_AEAD_DISP);
                end

                S_AEAD_DISP: begin
                    if (sh_act) begin
                        case (in_op_reg)
                            IN_NVM_EXP2: begin
                                if (!vault_unlk_ok || stage_owner_m != 3'd2 || stage_owner_s != ~3'd2) begin
                                    puf_good_cnt <= 10'd0; resp_in_st <= ST_LOCKED; io_op = IO_ZERO;
                                    hm_start <= 1'b1; set_fsm(S_AEAD_RKS0);
                                end else begin
                                    io_op = IO_SH_L32; bus_io = w_st1;
                                    if (sh_end) begin puf_good_cnt <= 10'd0; hm_start <= 1'b1; set_fsm(S_EXP_MAC1); end
                                    else puf_good_cnt <= puf_good_cnt + 10'd1;
                                end
                            end
                            IN_NVM_IMP0: begin
                                s0_op = S0_SH_L32; bus_s0 = w_io;
                                if (sh_end) begin
                                    puf_good_cnt <= 10'd0; set_owner(3'd3);
                                    resp_in_st <= ST_OK; io_op = IO_ZERO;
                                    hm_start <= 1'b1; set_fsm(S_AEAD_RKS0);
                                end else puf_good_cnt <= puf_good_cnt + 10'd1;
                            end
                            IN_NVM_IMP1: begin
                                s1_op = S1_SH_L32; bus_s1 = w_io;
                                if (sh_end) begin
                                    puf_good_cnt <= 10'd0; set_owner(3'd4);
                                    resp_in_st <= ST_OK; io_op = IO_ZERO;
                                    hm_start <= 1'b1; set_fsm(S_AEAD_RKS0);
                                end else puf_good_cnt <= puf_good_cnt + 10'd1;
                            end
                            IN_NVM_IMP2: begin
                                if (ef_mode_eeprom && (imp_B != ef_fuse_F)) begin
                                    puf_good_cnt <= 10'd0; resp_in_st <= ST_LOCKED; io_op = IO_ZERO;
                                    hm_start <= 1'b1; set_fsm(S_AEAD_RKS0);
                                end else begin
                                    s2_op = S2_SH_L32; bus_s2 = w_io;
                                    if (sh_end) begin puf_good_cnt <= 10'd0; hm_start <= 1'b1; set_fsm(S_IMP_MAC1); end
                                    else puf_good_cnt <= puf_good_cnt + 10'd1;
                                end
                            end
                            default: puf_good_cnt <= 10'd0;
                        endcase
                    end else case (in_op_reg)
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
                            set_owner(3'd0); s0_op = S0_ZERO; s1_op = S1_ZERO;
                            resp_in_st <= ST_OK; io_op = IO_ZERO;
                            hm_start <= 1'b1; set_fsm(S_AEAD_RKS0);
                        end

                        IN_WIPE: begin
                            mk_op = MK_ZERO; ph_op = PH_ZERO_AB;
                            prov_m <= 1'b0; prov_s <= 1'b1;
                            unlk_m <= 1'b0; unlk_s <= 1'b1;
                            lock_m <= 1'b0; lock_s <= 1'b1;
                            set_owner(3'd0); imp_B <= 16'd0;
                            s0_op = S0_ZERO; s1_op = S1_ZERO; s2_op = S2_ZERO; // Audit P1-3 FIX: Zero stage0/1/2 cleanly on IN_WIPE!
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
                                puf_good_cnt <= 10'd8; // 8-cycle shift of stage1 -> io_buf[287:32]
                            end
                        end

                        IN_NVM_IMP0: begin
                            imp_B <= io_buf[31:16];
                            puf_good_cnt <= 10'd8; // 8-cycle shift of io_buf[287:32] -> stage0
                        end

                        IN_NVM_IMP1: begin
                            if (stage_owner_m != 3'd3 || stage_owner_s != ~3'd3) begin
                                resp_in_st <= ST_BAD_ARG; io_op = IO_ZERO;
                                hm_start <= 1'b1; set_fsm(S_AEAD_RKS0);
                            end else begin
                                puf_good_cnt <= 10'd8; // 8-cycle shift of io_buf[287:32] -> stage1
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
                                // Audit P1-3 FIX: Zero prior pin_hash_a/b immediately alongside prov_m <= 0!
                                ph_op = PH_ZERO_AB;
                                prov_m <= 1'b0; prov_s <= 1'b1; unlk_m <= 1'b0; unlk_s <= 1'b1;
                                puf_good_cnt <= 10'd8; // 8-cycle shift of io_buf[287:32] -> stage2
                            end
                        end

                        default: begin
                            resp_in_st <= ST_BAD_CMD; io_op = IO_ZERO;
                            hm_start <= 1'b1; set_fsm(S_AEAD_RKS0);
                        end
                    endcase
                end

                // P0-1 FIX: Only proceed to PROVISION after 1 counter fuse/antifuse strictly verified!
                S_PROV_BURN: begin
                    if (burn_done && (!burn_ok || burn_err)) begin
                        puf_good_cnt <= 10'd0; resp_in_st <= ST_EFUSE_ERR; io_op = IO_ZERO;
                        hm_start <= 1'b1; set_fsm(S_AEAD_RKS0);
                    end else if (!sh_act) begin
                        if (burn_done) begin
                            mk_op = MK_ZERO; // 1-cycle zeroize old mkey before 8-cycle load!
                            puf_good_cnt <= 10'd8;
                        end
                    end else begin
                        kp_op = 2'd2; bus_kpa = w_kpuf_a; bus_kpb = w_kpuf_b;
                        mk_op = MK_SH_AB; bus_mka = trng_w8_lo ^ w_kpuf_a; bus_mkb = w_kpuf_b ^ sess_seq;
                        if (sh_end) begin puf_good_cnt <= 10'd0; hm_start <= 1'b1; set_fsm(S_PROV_PINH); end
                        else puf_good_cnt <= puf_good_cnt + 10'd1;
                    end
                end

                S_PROV_PINH: begin
                    if (!sh_act) begin
                        if (hm_done) begin
                            ph_op = PH_ZERO_AB; // 1-cycle zeroize old pin_hash before 8-cycle load!
                            puf_good_cnt <= 10'd8;
                        end
                    end else begin
                        ph_op = PH_SH_AB; bus_pha = w_hm_a; bus_phb = w_hm_b;
                        if (sh_end) begin
                            puf_good_cnt <= 10'd0;
                            b_m <= active_F; b_s <= ~active_F;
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
                        end else begin
                            puf_good_cnt <= puf_good_cnt + 10'd1;
                        end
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
`ifdef FPGA_TARGET
                    pin_ok_m     <= 1'b1; pin_ok_s     <= 1'b0;
                    puf_good_cnt <= 10'd8; // Constant-time 8-cycle 32-bit masked word scan (0 early exit!)
`endif
                    set_fsm(S_REL_VFY1);
                end

                S_REL_VFY1: begin
`ifdef FPGA_TARGET
                    ph_op    = PH_SH_AB; bus_pha = pin_hash_a[255:224]; bus_phb = pin_hash_b[255:224];
                    pin_ok_m <= pin_ok_m & eq_256_pin_m;
                    pin_ok_s <= pin_ok_s | eq_256_pin_s;
                    if (sh_end) begin
                        puf_good_cnt <= 10'd0;
                        set_fsm(S_REL_VFY2);
                    end else begin
                        puf_good_cnt <= puf_good_cnt + 10'd1;
                    end
`else
                    pin_ok_m <= eq_256_pin_m; pin_ok_s <= eq_256_pin_s;
                    set_fsm(S_REL_VFY2);
`endif
                end

                S_REL_VFY2: begin
                    pin_ok_m <= 1'b0; pin_ok_s <= 1'b1;
                    pin_cmp_en_q <= 1'b0; pin_cmp_en_s <= 1'b1;
                    // Audit P1-1 FIX: Clear stage_owner & staging buffers on PIN unlock so B_new never signs stale B_old CTs!
                    set_owner(3'd0); s0_op = S0_ZERO; s1_op = S1_ZERO;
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

                S_DRV_HMAC: begin
                    if (!sh_act) begin
                        if (hm_done) puf_good_cnt <= 10'd8;
                    end else begin
                        io_op = IO_SH_L32; bus_io = w_hm; io_lo_op = 2'd1;
                        if (sh_end) begin
                            puf_good_cnt <= 10'd0; resp_in_st <= ST_OK;
                            hm_start <= 1'b1; set_fsm(S_AEAD_RKS0);
                        end else puf_good_cnt <= puf_good_cnt + 10'd1;
                    end
                end

                // Export / Import (Audit P0-2 FIX: 3-phase settling barrier -> ZERO same-edge enable+operand glitches!)
                S_EXP_KS0: begin
                    if (!sh_act) begin
                        if (hm_done) puf_good_cnt <= 10'd8;
                    end else begin
                        mk_op = MK_SH_AB; bus_mka = mkey_a[255:224]; bus_mkb = mkey_b[255:224];
                        s0_op = S0_SH_L32; bus_s0 = w_mkey_a ^ w_hm_a;
                        s2_op = S2_SH_L32; bus_s2 = w_mkey_b ^ w_hm_b;
                        if (sh_end) begin
                            puf_good_cnt    <= 10'd0;
                            pub_unmask_en_q <= 1'b0; pub_unmask_en_s <= 1'b1;
                            pub_phase       <= 2'd0;
                            set_fsm(S_EXP_KS0_OUT);
                        end else puf_good_cnt <= puf_good_cnt + 10'd1;
                    end
                end

                S_EXP_KS0_OUT: begin
                    if (pub_phase == 2'd0) begin
                        pub_unmask_en_q <= 1'b1; pub_unmask_en_s <= 1'b0;
                        puf_good_cnt    <= 10'd8;
                        pub_phase       <= 2'd1;
                    end else if (pub_phase == 2'd1) begin
                        io_op = IO_SH_L32; bus_io = pub_recomb; io_lo_op = 2'd2;
                        if (sh_end) begin
                            puf_good_cnt    <= 10'd0;
                            pub_unmask_en_q <= 1'b0; pub_unmask_en_s <= 1'b1;
                            pub_phase       <= 2'd2;
                        end else puf_good_cnt <= puf_good_cnt + 10'd1;
                    end else begin
                        if (!sh_act) begin
                            s2_op = S2_ZERO; puf_good_cnt <= 10'd8;
                        end else begin
                            s0_op = S0_SH_L32; bus_s0 = w_io;
                            if (sh_end) begin
                                puf_good_cnt <= 10'd0;
                                set_owner(3'd1);
                                resp_in_st <= ST_OK;
                                pub_phase  <= 2'd0;
                                hm_start   <= 1'b1; set_fsm(S_AEAD_RKS0);
                            end else puf_good_cnt <= puf_good_cnt + 10'd1;
                        end
                    end
                end

                S_EXP_KS1: begin
                    if (!sh_act) begin
                        if (hm_done) puf_good_cnt <= 10'd8;
                    end else begin
                        // Wave 13: Cyclic left-rotate pin_hash_a/b via PH_SH_AB (eliminates w_ph_a/b = -448 MUX2s!)
                        ph_op = PH_SH_AB;  bus_pha = pin_hash_a[255:224]; bus_phb = pin_hash_b[255:224];
                        s1_op = S1_SH_L32; bus_s1  = pin_hash_a[255:224] ^ w_hm_a;
                        s2_op = S2_SH_L32; bus_s2  = pin_hash_b[255:224] ^ w_hm_b;
                        if (sh_end) begin
                            puf_good_cnt    <= 10'd0;
                            pub_unmask_en_q <= 1'b0; pub_unmask_en_s <= 1'b1;
                            pub_phase       <= 2'd0;
                            set_fsm(S_EXP_KS1_OUT);
                        end else puf_good_cnt <= puf_good_cnt + 10'd1;
                    end
                end

                S_EXP_KS1_OUT: begin
                    if (pub_phase == 2'd0) begin
                        pub_unmask_en_q <= 1'b1; pub_unmask_en_s <= 1'b0;
                        puf_good_cnt    <= 10'd8;
                        pub_phase       <= 2'd1;
                    end else if (pub_phase == 2'd1) begin
                        io_op = IO_SH_L32; bus_io = pub_recomb; io_lo_op = 2'd1;
                        if (sh_end) begin
                            puf_good_cnt    <= 10'd0;
                            pub_unmask_en_q <= 1'b0; pub_unmask_en_s <= 1'b1;
                            pub_phase       <= 2'd2;
                        end else puf_good_cnt <= puf_good_cnt + 10'd1;
                    end else begin
                        if (!sh_act) begin
                            s2_op = S2_ZERO; puf_good_cnt <= 10'd8;
                        end else begin
                            s1_op = S1_SH_L32; bus_s1 = w_io;
                            if (sh_end) begin
                                puf_good_cnt <= 10'd0;
                                set_owner(3'd2);
                                resp_in_st <= ST_OK;
                                pub_phase  <= 2'd0;
                                hm_start   <= 1'b1; set_fsm(S_AEAD_RKS0);
                            end else puf_good_cnt <= puf_good_cnt + 10'd1;
                        end
                    end
                end

                S_EXP_MAC1: begin
                    if (!sh_act) begin
                        if (hm_done) puf_good_cnt <= 10'd8;
                    end else begin
                        s1_op = S1_SH_L32; bus_s1 = w_hm_a;
                        s2_op = S2_SH_L32; bus_s2 = w_hm_b;
                        if (sh_end) begin puf_good_cnt <= 10'd0; hm_start <= 1'b1; set_fsm(S_EXP_MAC2); end
                        else puf_good_cnt <= puf_good_cnt + 10'd1;
                    end
                end

                S_EXP_MAC2: begin
                    if (!sh_act) begin
                        if (hm_done) puf_good_cnt <= 10'd8;
                    end else begin
                        io_op = IO_SH_L32; bus_io = w_hm; io_lo_op = 2'd1;
                        if (sh_end) begin
                            puf_good_cnt <= 10'd0;
                            s1_op = S1_ZERO; s2_op = S2_ZERO; // Zeroize H1_a/b shares immediately on completion!
                            set_owner(3'd0);
                            resp_in_st <= ST_OK;
                            hm_start <= 1'b1; set_fsm(S_AEAD_RKS0);
                        end else puf_good_cnt <= puf_good_cnt + 10'd1;
                    end
                end

                S_IMP_MAC1: begin
                    if (!sh_act) begin
                        if (hm_done) begin mk_op = MK_ZERO; puf_good_cnt <= 10'd8; end
                    end else begin
                        mk_op = MK_SH_AB; bus_mka = w_hm_a; bus_mkb = w_hm_b; // Hold H1_a/b safely across MAC2
                        if (sh_end) begin puf_good_cnt <= 10'd0; hm_start <= 1'b1; set_fsm(S_IMP_MAC2); end
                        else puf_good_cnt <= puf_good_cnt + 10'd1;
                    end
                end

                S_IMP_MAC2: begin
                    if (!sh_act) begin
                        if (hm_done) begin
                            pin_ok_m <= 1'b1; pin_ok_s <= 1'b0;
                            puf_good_cnt <= 10'd8;
                        end
                    end else if (!sh_end) begin
                        pin_ok_m <= pin_ok_m & eq_hm_m;
                        pin_ok_s <= pin_ok_s | eq_hm_s;
                        puf_good_cnt <= puf_good_cnt + 10'd1;
                    end else begin
                        puf_good_cnt <= 10'd0;
                        pin_ok_m <= 1'b0; pin_ok_s <= 1'b1;
                        mk_op = MK_ZERO;
                        if (!hm_all_ok_m || hm_all_ok_s) begin
                            resp_in_st <= ST_AUTH_FAIL; io_op = IO_ZERO;
                            hm_start <= 1'b1; set_fsm(S_AEAD_RKS0);
                        end else if (!ef_mode_eeprom) begin
                            // P0-1 FIX: Force VBAT DIRTY and verify readback before decrypting blob!
                            set_fsm(S_IMP_VBAT_W);
                        end else begin
                            hm_start <= 1'b1; set_fsm(S_IMP_KS0);
                        end
                    end
                end

                S_IMP_VBAT_W: set_fsm(S_IMP_VBAT_CHK);

                S_IMP_VBAT_CHK: begin
                    if (!vbat_dirty_m || vbat_dirty_s) set_fsm(S_TAMPER);
                    else begin mk_op = MK_ZERO; puf_good_cnt <= 10'd0; hm_start <= 1'b1; set_fsm(S_IMP_KS0); end
                end

                S_IMP_KS0: begin
                    if (!sh_act) begin
                        if (hm_done) begin mk_op = MK_ZERO; puf_good_cnt <= 10'd8; end
                    end else begin
                        // P0-3 FIX: Decrypt mkey strictly into 2 Boolean shares (same-edge trng_w8_lo!)
                        mk_op = MK_SH_AB; bus_mka = (w_st0 ^ w_hm_a) ^ trng_w8_lo; bus_mkb = w_hm_b ^ trng_w8_lo;
                        if (sh_end) begin puf_good_cnt <= 10'd0; hm_start <= 1'b1; set_fsm(S_IMP_KS1); end
                        else puf_good_cnt <= puf_good_cnt + 10'd1;
                    end
                end

                S_IMP_KS1: begin
                    if (!sh_act) begin
                        if (hm_done) begin ph_op = PH_ZERO_AB; puf_good_cnt <= 10'd8; end
                    end else begin
                        ph_op = PH_SH_AB; bus_pha = (w_st1 ^ w_hm_a) ^ trng_w8_lo; bus_phb = w_hm_b ^ trng_w8_lo;
                        if (sh_end) begin
                            puf_good_cnt <= 10'd0;
                            b_m <= imp_B; b_s <= ~imp_B;
                            prov_m <= 1'b1; prov_s <= 1'b0;
                            unlk_m <= 1'b0; unlk_s <= 1'b1;
                            lock_m <= 1'b0; lock_s <= 1'b1;
                            resp_in_st <= ST_OK;
                            io_op       = IO_HDR48;
                            io_hdr48    = {active_F, imp_B, 16'd0};
                            hm_start <= 1'b1; set_fsm(S_AEAD_RKS0);
                        end else puf_good_cnt <= puf_good_cnt + 10'd1;
                    end
                end

                // AEAD Response Wrap: RKS0 (256b) -> RKS1 (independent 32b tail!) -> RTAG!
                S_AEAD_RKS0: begin
                    if (!sh_act) begin
                        if (hm_done) puf_good_cnt <= 10'd8;
                    end else begin
                        io_op = IO_SH_L32; bus_io = io_buf[287:256] ^ w_hm;
                        if (sh_end) begin puf_good_cnt <= 10'd0; hm_start <= 1'b1; set_fsm(S_AEAD_RKS1); end
                        else puf_good_cnt <= puf_good_cnt + 10'd1;
                    end
                end

                S_AEAD_RKS1: if (hm_done) begin
                    io_op = IO_XOR_LO;
                    sha_step <= 2'd0; hm_start <= 1'b1; set_fsm(S_AEAD_RTAG);
                end

                S_AEAD_RTAG: begin
                    if (sha_step == 2'd0) begin
                        if (hm_done) begin puf_good_cnt <= 10'd8; sha_step <= 2'd1; end
                    end else if (sha_step == 2'd1) begin
                        s2_op = S2_SH_L32; bus_s2 = w_hm;
                        if (sh_idx == 3'd3 || sh_end) begin puf_good_cnt <= 10'd0; sha_step <= 2'd2; end
                        else puf_good_cnt <= puf_good_cnt + 10'd1;
                    end else begin
                        s2_op = S2_ZERO; sha_step <= 2'd0;
                        // Audit P1-3/P1-5 FIX: Scrub session keys & u_hmac shares on sess_seq exhaustion (!sess_m)!
                        if (!sess_m) begin
                            dm_op = 3'd1;
                            hm_local_wipe <= 1'b1;
                        end
                        set_fsm(S_IDLE);
                    end
                end

                S_GET_HLP: begin
                    if (ef_paired_lock) begin
                        io_op = IO_ZERO; s0_op = S0_ZERO; puf_good_cnt <= 10'd0;
                        set_fsm(S_TAMPER);
                    end else if (puf_good_cnt[5:0] < 6'd48) begin
                        if (puf_good_cnt[5:0] >= 6'd32 && puf_good_cnt[5:0] < 6'd40) begin
                            mk_op = MK_SH_AB; bus_mka = mkey_a[255:224]; bus_mkb = mkey_b[255:224];
                        end
                        if (puf_good_cnt[5:0] >= ({1'b0, puf_good_cnt[9:8], 3'd0} + {2'd0, puf_good_cnt[9:8], 2'd0}) &&
                            puf_good_cnt[5:0] <  ({1'b0, puf_good_cnt[9:8], 3'd0} + {2'd0, puf_good_cnt[9:8], 2'd0} + 6'd12)) begin
                            if (puf_good_cnt[5:0] < ({1'b0, puf_good_cnt[9:8], 3'd0} + {2'd0, puf_good_cnt[9:8], 2'd0} + 6'd8)) begin
                                io_op = IO_SH_L32; bus_io = w_hlp_cur; io_lo_op = 2'd0;
                            end else if (puf_good_cnt[5:0] == ({1'b0, puf_good_cnt[9:8], 3'd0} + {2'd0, puf_good_cnt[9:8], 2'd0} + 6'd8)) begin
                                bus_io = w_hlp_cur; io_lo_op = 2'd3;
                            end else begin
                                s0_op = S0_SH_L32; bus_s0 = w_hlp_cur;
                            end
                        end
                        puf_good_cnt <= {puf_good_cnt[9:6], puf_good_cnt[5:0] + 6'd1};
                    end else begin
                        io_op = IO_ZERO; s0_op = S0_ZERO; puf_good_cnt <= 10'd0;
                        set_fsm(S_IDLE);
                    end
                end

                S_LOAD_HLP: begin
                    if (puf_ok_m || !ef_paired_lock) begin
                        io_op = IO_ZERO; s2_op = S2_ZERO; puf_good_cnt <= 10'd0; sha_step <= 2'd0;
                        set_fsm(S_TAMPER);
                    end else if (sha_step == 2'd0 || sha_step == 2'd1) begin
                        if (puf_good_cnt > 10'd0) begin
                            dm_op = 3'd5; io_op = IO_SHL1; s2_op = S2_SH_L1;
                            puf_good_cnt <= puf_good_cnt - 10'd1;
                        end else if (sha_step == 2'd1) begin
                            sha_step <= 2'd3; puf_good_cnt <= 10'd4;
                        end else begin
                            io_op = IO_ZERO; s2_op = S2_ZERO;
                            set_fsm(S_IDLE);
                        end
                    end else if (sha_step == 2'd3) begin
                        if (puf_good_cnt > 10'd0) begin
                            mk_op = MK_SH_AB; bus_mkb = io_buf[287:256]; io_op = IO_SH_L32;
                            puf_good_cnt <= puf_good_cnt - 10'd1;
                        end else begin
                            io_op = IO_ZERO; s2_op = S2_ZERO; sha_step <= 2'd0;
                            set_fsm(S_IDLE);
                        end
                    end else begin // sha_step == 2'd2 (Chunk 3: 128b -> mkey_b, 116b -> pin_hash_a[115:0])
                        if (puf_good_cnt > 10'd4) begin
                            mk_op = MK_SH_AB; bus_mkb = io_buf[287:256]; io_op = IO_SH_L32;
                            puf_good_cnt <= puf_good_cnt - 10'd1;
                        end else if (puf_good_cnt == 10'd4) begin
                            ph_op = PH_SH_AB; bus_pha = {12'd0, io_buf[287:268]};
                            puf_good_cnt <= 10'd3;
                        end else if (puf_good_cnt > 10'd0) begin
                            ph_op = PH_SH_AB; bus_pha = io_buf[267:236]; io_op = IO_SH_L32;
                            puf_good_cnt <= puf_good_cnt - 10'd1;
                        end else begin
                            io_op = IO_ZERO; s2_op = S2_ZERO;
                            enroll_m <= 1'b0; enroll_s <= 1'b1; sha_step <= 2'd0; hm_start <= 1'b1;
                            set_fsm(S_HLP_HASH);
                        end
                    end
                end

                default: set_fsm(S_TAMPER);
            endcase

            // Wave 12B+13B: Ultra-compact factored register updates (zero S=6/S=5/S=3 bloat!)
`ifndef FPGA_TARGET
            if (kp_op == 2'd1) begin
                k_puf_a <= 256'd0; k_puf_b <= 256'd0;
            end else if (kp_op == 2'd2) begin
                k_puf_a <= {k_puf_a[223:0], bus_kpa};
                k_puf_b <= {k_puf_b[223:0], bus_kpb};
            end
`endif
            // Wave 14D: Explicit ZERO-first -> DFFRE hardware R+CE inference (saves ~1,500+ FPGA LUTs, 0 behavioral change!)
            if (s0_op == S0_ZERO)
                stage0 <= 256'd0;
            else if (s0_op != S0_HOLD) begin
                case (s0_op)
                    S0_SH_L1:   stage0 <= {1'b0, stage0[253:0], stage1[254]};
                    S0_CMD_TAG: stage0 <= cmd_arg[319:64];
                    S0_BCH_OUT: stage0 <= {1'b0, bch_word_out};
                    default:    stage0 <= {stage0[223:0], bus_s0};
                endcase
            end

            if (s1_op == S1_ZERO)
                stage1 <= 256'd0;
            else if (s1_op != S1_HOLD)
                stage1 <= (s1_op == S1_SH_L1) ? {1'b0, stage1[253:0], stage2[254]} : {stage1[223:0], bus_s1};

            if (s2_op == S2_ZERO)
                stage2 <= 256'd0;
            else if (s2_op != S2_HOLD) begin
                case (s2_op)
                    S2_CMD_128: stage2 <= {cmd_arg[151:24], 128'd0};
                    S2_SH_L32:  stage2 <= {stage2[223:0], bus_s2};
                    default:    stage2 <= {(fsm_m == S_PUF_SCAN) ? 1'b0 : stage2[254], stage2[253:0], (fsm_m == S_PUF_SCAN) ? puf_bit_val : 1'b0};
                endcase
            end

`ifndef FPGA_TARGET
            if (dm_op == 3'd1)
                {sess_enc_a, sess_enc_b, sess_mac_a, sess_mac_b} <= 1024'd0;
            else if (dm_op != 3'd0)
                {sess_enc_a, sess_enc_b, sess_mac_a, sess_mac_b} <= {
                    dark_mask[1022:0],
                    (dm_op == 3'd3) ? 1'b1 : (dm_op == 3'd4) ? dark_mask[1023] : (dm_op == 3'd5) ? io_buf[287] : (dm_op == 3'd6) ? stage2[255] : 1'b0
                };
`endif

            // Wave 13B+14D: Split zero-cleared lower slices of io_buf with explicit ZERO-first DFFRE R+CE!
            if (io_op == IO_ZERO)
                io_buf[287:240] <= 48'd0;
            else if (io_op != IO_HOLD && io_op != IO_XOR_LO) begin
                case (io_op)
                    IO_CMD:    io_buf[287:240] <= cmd_arg[439:392];
                    IO_HDR48:  io_buf[287:240] <= io_hdr48;
                    IO_SI_NH:  io_buf[287:240] <= cmd_arg[447:400];
                    IO_SHL1:   io_buf[287:240] <= io_buf[286:239];
                    default:   io_buf[287:240] <= io_buf[255:208];
                endcase
            end
            if (io_op == IO_ZERO || io_op == IO_HDR48)
                io_buf[239:160] <= 80'd0;
            else if (io_op != IO_HOLD && io_op != IO_XOR_LO) begin
                case (io_op)
                    IO_CMD:   io_buf[239:160] <= cmd_arg[391:312];
                    IO_SI_NH: io_buf[239:160] <= cmd_arg[399:320];
                    IO_SHL1:  io_buf[239:160] <= io_buf[238:159];
                    default:  io_buf[239:160] <= io_buf[207:128];
                endcase
            end
            if (io_op == IO_ZERO || io_op == IO_HDR48 || io_op == IO_SI_NH)
                io_buf[159:32] <= 128'd0;
            else if (io_op != IO_HOLD && io_op != IO_XOR_LO) begin
                case (io_op)
                    IO_CMD:  io_buf[159:32] <= cmd_arg[311:184];
                    IO_SHL1: io_buf[159:32] <= io_buf[158:31];
                    default: io_buf[159:32] <= {io_buf[127:32], bus_io};
                endcase
            end
            if (io_op == IO_ZERO || io_op == IO_HDR48 || io_op == IO_SI_NH || (io_op == IO_SH_L32 && io_lo_op == 2'd1))
                io_buf[31:0] <= 32'd0;
            else if (io_op == IO_CMD)
                io_buf[31:0] <= cmd_arg[183:152];
            else if (io_op == IO_XOR_LO)
                io_buf[31:0] <= io_buf[31:0] ^ w_hm;
            else if (io_op == IO_SHL1)
                io_buf[31:0] <= {io_buf[30:0], stage2[255]};
            else if (io_op == IO_SH_L32 && io_lo_op == 2'd2)
                io_buf[31:0] <= {b_m, 16'h010A};
            else if (io_lo_op == 2'd3)
                io_buf[31:0] <= bus_io;

            // Wave 14C: Decouple mkey_a, pin_hash_b, pin_hash_a[255:116] from PH_ROT_SYN
            // so all 652 FFs infer pure 0-LUT shift-enable registers (just like k_puf_a/b)!
            if (mk_op == MK_ZERO)
                mkey_a <= 256'd0;
            else if (mk_op == MK_SH_A || mk_op == MK_SH_AB)
                mkey_a <= {mkey_a[223:0], bus_mka};

            if (ph_op == PH_ZERO_AB)
                pin_hash_b <= 256'd0;
            else if (ph_op == PH_SH_AB)
                pin_hash_b <= {pin_hash_b[223:0], bus_phb};

            if (ph_op == PH_ZERO_A || ph_op == PH_ZERO_AB)
                pin_hash_a[255:116] <= 140'd0;
            else if (ph_op == PH_SH_AB)
                pin_hash_a[255:116] <= pin_hash_a[223:84];

            if (ph_op == PH_ROT_SYN) begin
                {mkey_b, pin_hash_a[115:0]} <= {syn_b1, syn_b2, enroll_m ? bch_syn_out : syn_b0};
            end else begin
                if (mk_op == MK_ZERO)
                    mkey_b <= 256'd0;
                else if (mk_op == MK_SH_AB)
                    mkey_b <= {mkey_b[223:0], bus_mkb};

                if (ph_op == PH_ZERO_A || ph_op == PH_ZERO_AB)
                    pin_hash_a[115:0] <= 116'd0;
                else if (ph_op == PH_SH_AB)
                    pin_hash_a[115:0] <= {pin_hash_a[83:0], bus_pha};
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

`ifdef FPGA_TARGET
    // ------------------------------------------------------------------------
    // Wave 14H: Gowin SDPX9B BSRAM Engines for k_puf_a/b (2) & dark_mask (4)
    // ------------------------------------------------------------------------
    wire kp_zero_c =
        fault_trigger || (fsm_m == S_TAMPER) ||
        (fsm_m == S_IDLE && cmd_valid && cmd_code == CMD_FACTORY_CFG && !ef_paired_lock && cmd_arg[447:440] == 8'h03 && !puf_busy) ||
        (fsm_m == S_PAIR_BURN && ef_op_done && !(ef_op_ok && ef_paired_lock));

    wire kp_sh_c = !kp_zero_c && (
        (hm_key_shift && hm_ksel == 3'd0) ||
        (fsm_m == S_KPUF_HASH && sha_step == 2'd2) ||
        (fsm_m == S_PROV_BURN && !(burn_done && (!burn_ok || burn_err)) && sh_act)
    );
    wire [31:0] kp_din_a_c = (fsm_m == S_KPUF_HASH && sha_step == 2'd2) ? w_hm_a : w_kpuf_a;
    wire [31:0] kp_din_b_c = (fsm_m == S_KPUF_HASH && sha_step == 2'd2) ? w_hm_b : w_kpuf_b;

    fpga_srl32 #(.DEPTH(8), .AB(3), .USE_VALID(1)) u_kpuf_a_srl (
        .clk(clk), .rst_n(rst_n), .zero(kp_zero_c), .sh_en(kp_sh_c),
        .din(kp_din_a_c), .head_out(w_kpuf_a), .any_valid(kp_nz_a)
    );
    fpga_srl32 #(.DEPTH(8), .AB(3), .USE_VALID(1)) u_kpuf_b_srl (
        .clk(clk), .rst_n(rst_n), .zero(kp_zero_c), .sh_en(kp_sh_c),
        .din(kp_din_b_c), .head_out(w_kpuf_b), .any_valid(kp_nz_b)
    );

    wire dm_zero_c =
        fault_trigger || (fsm_m == S_TAMPER) ||
        (fsm_m == S_IDLE && cmd_valid && (
            (cmd_code == CMD_FACTORY_CFG && !ef_paired_lock && cmd_arg[447:440] == 8'h03 && !puf_busy) ||
            (cmd_code == CMD_LOAD_HELPER && ef_paired_lock && !puf_ok_m && cmd_arg[441:440] == 2'd0) ||
            (cmd_code == CMD_SESSION_INIT && puf_ok_m && ef_paired_lock && trng_ready && trng_health_ok && cmd_len == 6'd48)
        )) ||
        (fsm_m == S_PUF_SCAN && puf_done && puf_good_cnt != PUF_GOOD_TARGET[9:0]) ||
        (fsm_m == S_BCH_RUN && !sh_act && bch_done && !enroll_m && bch_decode_fail) ||
        (fsm_m == S_HLP_HASH && sh_act && sh_end && !enroll_m && (!hm_all_ok_m || hm_all_ok_s)) ||
        (fsm_m == S_KPUF_HASH && sha_step == 2'd3 && !enroll_m) ||
        (fsm_m == S_PAIR_BURN && ef_op_done && !(ef_op_ok && ef_paired_lock)) ||
        (fsm_m == S_PAIR_OUT && pub_phase == 2'd2) ||
        (fsm_m == S_SI_CHK_HOST && sh_act && !sh_pass2 && sh_end && (!hm_all_ok_m || hm_all_ok_s)) ||
        (fsm_m == S_AEAD_RTAG && sha_step == 2'd2 && !sess_m);

    wire dm_puf_sh  = (fsm_m == S_PUF_SCAN && puf_bit_valid);
    wire dm_puf_one = dm_puf_sh && enroll_m && puf_bit_stable && (puf_bit_margin >= min_puf_margin) && (puf_good_cnt < PUF_GOOD_TARGET[9:0]);
    wire dm_puf_rot = dm_puf_sh && !enroll_m;
    wire dm_si_sh   = ((fsm_m == S_SI_PAIRK || fsm_m == S_SI_SENC || fsm_m == S_SI_SMAC) && sha_step == 2'd2 && puf_good_cnt > 10'd0);
    wire dm_ld_sh   = (fsm_m == S_LOAD_HLP && !(puf_ok_m || !ef_paired_lock) && (sha_step == 2'd0 || sha_step == 2'd1) && puf_good_cnt > 10'd0);

    wire dm_sh_c  = !dm_zero_c && (dm_puf_sh || dm_si_sh || dm_ld_sh);
    wire dm_din_c = dm_puf_one ? 1'b1 :
                    dm_puf_rot ? dm_msb_w :
                    dm_ld_sh   ? io_buf[287] :
                    dm_si_sh   ? stage2[255] : 1'b0;

    wire dm_w3_adv =
        (fsm_m == S_GET_HLP && !ef_paired_lock && puf_good_cnt[5:0] < 6'd48) ||
        (fsm_m == S_SI_CHK_HOST && sh_act && (sh_pass2 || sh_end)) ||
        (hm_key_shift && (hm_ksel == 3'd2 || hm_ksel == 3'd3)) ||
        (hm_raw_shift && (fsm_m == S_HLP_HASH));
    wire [2:0] dm_rd_w3 = dm_w3_adv ? (w3 + 3'd1) : w3;

    fpga_dm1024 u_dm1024 (
        .clk(clk), .rst_n(rst_n), .zero(dm_zero_c), .sh_en(dm_sh_c),
        .din_bit(dm_din_c), .rd_w3(dm_rd_w3),
        .dm_msb(dm_msb_w),
        .w_senc_a(w_senc_a), .w_senc_b(w_senc_b),
        .w_smac_a(w_smac_a), .w_smac_b(w_smac_b),
        .any_valid(dm_nz_w)
    );
`endif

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
            if ((fsm_m == S_PAIRK_HM || fsm_m >= S_SI_CHK_HOST) && fsm_m != S_TAMPER && fsm_m != S_GET_HLP && fsm_m != S_LOAD_HLP) assert(puf_ok_m && ef_paired_lock);
            if (fsm_m == S_GET_HLP)  assert(!sess_m && !prov_m);
            if (fsm_m == S_LOAD_HLP) assert(!puf_ok_m && !sess_m && !prov_m);
            if (sess_m) assert(puf_ok_m && ef_paired_lock);
            if (prov_m) assert(puf_ok_m && ef_paired_lock);
            // Wave 6A: Active session or provisioned vault NEVER overlaps with helper-load/enrollment states!
            if (sess_m) assert(fsm_m != S_PUF_SCAN && fsm_m != S_BCH_RUN && fsm_m != S_HLP_HASH && fsm_m != S_PAIR_BURN && fsm_m != S_GET_HLP && fsm_m != S_LOAD_HLP);
            if (prov_m) assert(fsm_m != S_PUF_SCAN && fsm_m != S_BCH_RUN && fsm_m != S_HLP_HASH && fsm_m != S_PAIR_BURN && fsm_m != S_GET_HLP && fsm_m != S_LOAD_HLP);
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
`ifndef FORMAL_COVER_SPLIT
        cover(fsm_m == S_REL_BURN);
        cover(fsm_m == S_REL_HMAC);
        cover(fsm_m == S_PROV_BURN);
        cover(fsm_m == S_TAMPER);
`else
`ifdef FORMAL_COVER_REL_BURN
        cover(fsm_m == S_REL_BURN);
`endif
`ifdef FORMAL_COVER_REL_HMAC
        cover(fsm_m == S_REL_HMAC);
`endif
`ifdef FORMAL_COVER_PROV_BURN
        cover(fsm_m == S_PROV_BURN);
`endif
`ifdef FORMAL_COVER_TAMPER
        cover(fsm_m == S_TAMPER);
`endif
`endif
    end
`endif
`endif
`endif
`endif
endmodule
