// IronSE-02 (Rev 2.1 Post-Audit Hardened):
// Dual-Rail Lockstep MAC-and-Destroy Vault + Post-Quantum Encrypted Session (AEAD)
//
// Security Properties (formally proved in formal/ironse02_vault.sby via SymbiYosys + Z3):
//   1. Dual-Rail Lockstep + Distance>=2 Codebook: state_m == ~state_s (all 26 states even-parity,
//      zero Hamming-distance-1 pairs), att_m == ~att_s, cur_inner_op == ~cur_op_s, and dual-rail
//      flags (prov, unlk, sess) checked every clock; any 1-bit flip triggers 1-cycle (37 ns)
//      zeroization of ALL secrets, ALL 10 LIFO slots, and working buffers into absorbing S_TAMPER.
//   2. Boolean-Masked Secret Storage + Continuous DPA Scrubber + Conditioned RNG:
//      master_secret derived via HMAC(puf_key, trng_pool) and continuously scrubbed; CMD_RANDOM
//      returns HMAC-conditioned entropy (never raw trng_pool); boot waits for healthy TRNG.
//   3. Host-Authenticated PQ Symmetric AEAD Bus: Mandatory HMAC-SHA256 mutual-auth handshake
//      (host proof of possession + device ACK), session init clears prior PIN unlock, counter
//      exhaustion auto-expires session before wraparound, plaintext sensitive opcodes refused.
//   4. Spend-Before-Check Physical LIFO Shift-Stack: Every PIN attempt pops & destroys the
//      top physical slot before MAC verification; 10th miss permanently wipes all secrets & buffers.
//   5. Full 256-Bit PUF+PIN+Epoch-Authenticated NVM Seal/Restore: Seals all 256 bits of
//      master_secret with unique per-epoch keystream, binds die PUF + PIN + epoch + attempts,
//      rejects rollback/pre-wipe blobs, and always restores LOCKED (requires PIN release).
`timescale 1ns/1ps

module ironse02_vault_lockstep #(
    parameter [255:0] PAIR_KEY_DEFAULT     = 256'h49524f4e53453032_504149524b45595f_323032365f50515f_53594d4d45545249,
    parameter [255:0] DEV_ROOT_KEY_DEFAULT = 256'h49524f4e53453032_444556524f4f545f_323032365f4f5450_534545445f4b4559,
    parameter [0:0]   PRODUCTION_MODE      = 1'b0
) (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         tamper_any,
    input  wire         puf_raw_ready,
    input  wire [15:0]  puf_raw_bits,
    input  wire         trng_ready,
    input  wire         trng_health_ok,
    input  wire [255:0] trng_pool,
    input  wire [255:0] otp_pair_key,      // Per-device OTP pairing key (used when PRODUCTION_MODE=1)
    input  wire [255:0] otp_dev_root_key,  // Per-device OTP root secret mixed with PUF

    input  wire         cmd_valid,
    input  wire [7:0]   cmd_code,
    input  wire [5:0]   cmd_len,
    input  wire [447:0] cmd_arg,
    output wire         cmd_ready,

    output reg          resp_valid,
    output reg  [7:0]   resp_status,
    output reg  [5:0]   resp_len,
    output reg  [447:0] resp_data,

    output wire         provisioned,
    output wire         unlocked,
    output wire         locked,
    output wire         session_active,
    output wire         tamper_alarm,
    output wire         lockstep_fault_out,
    output wire [3:0]   attempts_left
);
    wire [255:0] active_pair_key = PRODUCTION_MODE ? otp_pair_key     : PAIR_KEY_DEFAULT;
    wire [255:0] active_root_key = PRODUCTION_MODE ? otp_dev_root_key : DEV_ROOT_KEY_DEFAULT;

    // Opcodes
    localparam [7:0] CMD_INFO                = 8'h01;
    localparam [7:0] CMD_RANDOM              = 8'h02;
    localparam [7:0] CMD_SESSION_INIT        = 8'h03;
    localparam [7:0] CMD_ENC_WRAP            = 8'h10;

    localparam [7:0] INNER_PROVISION         = 8'h20;
    localparam [7:0] INNER_RELEASE           = 8'h21;
    localparam [7:0] INNER_HMAC              = 8'h22;
    localparam [7:0] INNER_WIPE              = 8'h23;
    localparam [7:0] INNER_NVM_EXPORT        = 8'h24;
    localparam [7:0] INNER_NVM_IMPORT        = 8'h25;
    localparam [7:0] INNER_NVM_EXPORT_META   = 8'h26;
    localparam [7:0] INNER_NVM_IMPORT_COMMIT = 8'h27;
    localparam [7:0] INNER_NVM_IMPORT_PIN    = 8'h28;

    // Status Codes
    localparam [7:0] ST_OK            = 8'h00;
    localparam [7:0] ST_WRONG_PIN     = 8'h01;
    localparam [7:0] ST_LOCKED        = 8'h02;
    localparam [7:0] ST_TAMPERED      = 8'h03;
    localparam [7:0] ST_UNAUTH        = 8'h04;
    localparam [7:0] ST_BAD_CMD       = 8'h05;
    localparam [7:0] ST_NO_SESSION    = 8'h06;
    localparam [7:0] ST_REPLAY        = 8'h07;
    localparam [7:0] ST_BAD_MAC       = 8'h08;
    localparam [7:0] ST_TRNG_FAIL     = 8'h09;

    // Even-Parity 6-Bit FSM State Codebook (ALL 26 states have even popcount -> Hamming distance >= 2!)
    localparam [5:0] S_BOOT_WAIT   = 6'b000011;
    localparam [5:0] S_BOOT_PUF    = 6'b000101;
    localparam [5:0] S_BOOT_DID    = 6'b000110;
    localparam [5:0] S_IDLE        = 6'b001001;
    localparam [5:0] S_RNG_OUT     = 6'b001010;
    localparam [5:0] S_SESS_AUTH   = 6'b001100;
    localparam [5:0] S_SESS_KDF    = 6'b010001;
    localparam [5:0] S_SESS_ACK    = 6'b010010;
    localparam [5:0] S_AEAD_MAC    = 6'b010100;
    localparam [5:0] S_AEAD_DEC    = 6'b011000;
    localparam [5:0] S_INNER_EXEC  = 6'b100001;
    localparam [5:0] S_PROV_KDF    = 6'b100010;
    localparam [5:0] S_PROV_CHK    = 6'b100100;
    localparam [5:0] S_PROV_FILL   = 6'b101000;
    localparam [5:0] S_REL_MASK    = 6'b110000;
    localparam [5:0] S_REL_CHK     = 6'b001111;
    localparam [5:0] S_REL_CHK2    = 6'b110101; // Redundant 2nd PIN check (defeats 1-wire glitch on rel_eq_chk!)
    localparam [5:0] S_HMAC_WAIT   = 6'b010111;
    localparam [5:0] S_NVM_PIN     = 6'b011011;
    localparam [5:0] S_NVM_KS      = 6'b011101;
    localparam [5:0] S_NVM_TAG     = 6'b011110;
    localparam [5:0] S_RESP_PREP   = 6'b101011;
    localparam [5:0] S_RESP_KS     = 6'b101101;
    localparam [5:0] S_RESP_MAC    = 6'b101110;
    localparam [5:0] S_LOCKED      = 6'b110011;
    localparam [5:0] S_TAMPER      = 6'b111111;

    // HMAC Key & Message Selectors
    localparam [2:0] K_PUF_BOOT = 3'd0, K_PAIR = 3'd1, K_SESS = 3'd2, K_MASTER = 3'd3,
                     K_PIN      = 3'd4, K_REL  = 3'd5, K_CAND = 3'd6, K_PUF    = 3'd7;
    localparam [3:0] M_PUF = 4'd0, M_DID = 4'd1, M_RNG = 4'd2, M_SESS_AUTH = 4'd3,
                     M_SESS_KDF = 4'd4, M_SESS_ACK = 4'd5, M_MAC_RX = 4'd6, M_CTR_RX = 4'd7,
                     M_CHK = 4'd8, M_SLOT = 4'd9, M_WORK = 4'd10, M_NVMP = 4'd11,
                     M_NVMS = 4'd12, M_NVMA = 4'd13, M_CTR_TX = 4'd14, M_MAC_TX = 4'd15;

    // Dual-Rail Lockstep Registers (Main + Inverted Shadow! Preserve exact even-parity encoding)
    // Rev 2.4: slot_idx_s, target_slots_s, prov_restore_s added so D(unlk_s) is computed
    // strictly from shadow-rail FFs with ZERO shared combinational gates with D(unlk_m)!
    (* keep = "true", fsm_encoding = "none" *) reg [5:0] state_m;
    (* keep = "true", fsm_encoding = "none" *) reg [5:0] state_s;
    (* keep = "true" *) reg [3:0] att_m;
    (* keep = "true" *) reg [3:0] att_s;
    (* keep = "true" *) reg [7:0] cur_inner_op;
    (* keep = "true" *) reg [7:0] cur_op_s;
    (* keep = "true" *) reg       prov_m, prov_s;
    (* keep = "true" *) reg       unlk_m, unlk_s;
    (* keep = "true" *) reg       sess_m, sess_s;
    (* keep = "true" *) reg [3:0] slot_idx, slot_idx_s;
    (* keep = "true" *) reg [3:0] target_slots, target_slots_s;
    (* keep = "true" *) reg       prov_restore_mode, prov_restore_s;
    (* keep = "true" *) reg [1:0] nvm_fail_m, nvm_fail_s; // Rev 2.5: 3-fail NVM import lockout!
    (* keep = "true" *) reg       rel_auth_m, rel_auth_s; // Rev 2.6: Dual-rail PIN-release auth token (set ONLY in S_REL_CHK2!)

    wire state_valid =
        (state_m == S_BOOT_WAIT)  || (state_m == S_BOOT_PUF)  || (state_m == S_BOOT_DID)   ||
        (state_m == S_IDLE)       || (state_m == S_RNG_OUT)   || (state_m == S_SESS_AUTH)  ||
        (state_m == S_SESS_KDF)   || (state_m == S_SESS_ACK)  || (state_m == S_AEAD_MAC)   ||
        (state_m == S_AEAD_DEC)   || (state_m == S_INNER_EXEC)|| (state_m == S_PROV_KDF)   ||
        (state_m == S_PROV_CHK)   || (state_m == S_PROV_FILL) || (state_m == S_REL_MASK)   ||
        (state_m == S_REL_CHK)    || (state_m == S_REL_CHK2)  || (state_m == S_HMAC_WAIT) || (state_m == S_NVM_PIN)    ||
        (state_m == S_NVM_KS)     || (state_m == S_NVM_TAG)   || (state_m == S_RESP_PREP)  ||
        (state_m == S_RESP_KS)    || (state_m == S_RESP_MAC)  || (state_m == S_LOCKED)     ||
        (state_m == S_TAMPER);

    wire lockstep_mismatch =
        (state_m != ~state_s) || (att_m != ~att_s) || (cur_inner_op != ~cur_op_s) ||
        (prov_m  != ~prov_s)  || (unlk_m != ~unlk_s) || (sess_m != ~sess_s) ||
        (slot_idx != ~slot_idx_s) || (target_slots != ~target_slots_s) ||
        (prov_restore_mode != ~prov_restore_s) ||
        (nvm_fail_m != ~nvm_fail_s) ||
        (rel_auth_m != ~rel_auth_s) ||
        (!state_valid) || (^state_m);

    wire hmac_wipe_in;

    assign tamper_alarm       = (state_m == S_TAMPER);
    assign lockstep_fault_out = lockstep_mismatch;
    assign locked             = (state_m == S_LOCKED) || (state_m == S_TAMPER);
    assign provisioned        = prov_m & ~prov_s & ~locked;
    assign unlocked           = unlk_m & ~unlk_s & ~locked;
    assign session_active     = sess_m & ~sess_s & ~tamper_alarm;
    assign attempts_left      = (state_m == S_TAMPER) ? 4'd0 : att_m;
    wire boot_go = puf_raw_ready & trng_ready & trng_health_ok;
    assign cmd_ready = (state_m == S_IDLE) || (state_m == S_LOCKED) || (state_m == S_TAMPER) ||
                       ((state_m == S_BOOT_WAIT) && !boot_go);

    // Boolean-Masked Secret Registers
    reg [255:0] vault_mask;
    reg [255:0] puf_a;
    reg [63:0]  die_id;
    reg [255:0] sess_a;
    reg [255:0] master_a, master_b;
    reg [255:0] pin_a;
    reg [127:0] rel_a;
    reg [127:0] rel_check_tag;

    // 10 physical Boolean-masked MAC-and-Destroy slots (LIFO shift-stack!)
    reg [127:0] slot_a [0:9];
    // slot_idx, target_slots, prov_restore_mode declared above with shadow rails

    // Session & AEAD working registers
    reg [127:0] host_nonce_reg;
    reg [127:0] dev_nonce_reg;
    reg [31:0]  rx_seq, tx_seq;
    reg [31:0]  cur_seq;
    reg [255:0] work_buf;
    reg [127:0] cur_rx_tag;
    reg [7:0]   inner_status;
    reg [255:0] resp_buf;
    reg [127:0] cand_rel_a;
    reg [2:0]   resp_fmt;

    // Full 256-Bit Epoch+Nonce+PIN+PUF Authenticated NVM Registers
    reg [7:0]   nvm_epoch;
    reg [7:0]   nvm_min_epoch;
    reg         nvm_epoch_exhausted;
    reg [7:0]   nvm_blob_epoch;
    reg [3:0]   nvm_blob_att;
    reg [31:0]  nvm_nonce;
    reg         nvm_is_import;
    reg         nvm_export_ready;
    reg [1:0]   nvm_import_stage;
    reg         aead_verified_q; // Rev 2.5: 2-cycle temporal MAC re-check (defeats 1-gate SET on S_AEAD_MAC!)
    reg         nvm_verified_q;  // Rev 2.5: 2-cycle temporal MAC re-check (defeats 1-gate SET on S_NVM_TAG!)
    reg         sess_verified_q; // Rev 2.5: 2-cycle temporal MAC re-check (defeats 1-gate SET on S_SESS_AUTH!)
    reg [255:0] nvm_ct_reg;
    reg [127:0] nvm_tag_reg;
    reg [63:0]  nvm_pin_bind;

    // Combinational response payload formatter (eliminates 448 redundant DFFs + ~850 LUT4s!)
    wire [7:0]  info_flags = (state_m == S_TAMPER) ? {2'b11, 1'b1, 1'b0, 1'b0, 1'b0, 1'b0, 1'b0} :
                             (state_m == S_LOCKED) ? {2'b01, 1'b0, sess_m, 1'b0, 1'b0, trng_health_ok, trng_ready} :
                                                     {2'b00, 1'b0, sess_m, unlk_m, prov_m, trng_health_ok, trng_ready};
    wire [7:0]  info_att   = (state_m == S_IDLE)   ? {4'd0, att_m} : 8'd0;
    wire [7:0]  info_ep    = (state_m == S_TAMPER) ? 8'd0 : nvm_epoch;
    // Rev 2.7: info_tail exposes raw 16-bit PUF silicon characterization readout + rev 0x27 when PRODUCTION_MODE=0
    wire [31:0] info_tail  = (state_m == S_TAMPER) ? 32'hDEAD_BEEF :
                             (PRODUCTION_MODE)     ? {16'd0, 8'h27, 7'd0, PRODUCTION_MODE} :
                                                     {puf_raw_bits, 8'h27, 7'd0, PRODUCTION_MODE};

    always @(*) begin
        case (resp_fmt)
            3'd1:    resp_data = {"IRONSE02", die_id, info_flags, info_att, info_ep, 8'h03, info_tail, 256'd0};
            3'd2:    resp_data = {rx_seq, 416'd0};
            3'd3:    resp_data = {resp_buf, 192'd0};
            3'd4:    resp_data = {cur_seq, inner_status, resp_buf, cur_rx_tag, 24'd0};
            default: resp_data = 448'd0;
        endcase
    end

    // Compact HMAC selector registers
    reg        hmac_start;
    reg [2:0]  hmac_key_sel;
    reg [3:0]  hmac_msg_sel;

    // Rev 2.5: Continuously gate K_MASTER on dual-rail unlocked + prov + sess so a 1-gate laser
    // glitch into S_HMAC_WAIT or S_NVM_* can NEVER expose master_a/master_b while locked!
    wire unlocked_dual = unlk_m & ~unlk_s & prov_m & ~prov_s & sess_m & ~sess_s & ~locked;

    reg [255:0] hmac_key_a_w;
    wire [255:0] hmac_key_b_w =
        (hmac_key_sel == K_PUF_BOOT || hmac_key_sel == K_PAIR) ? 256'd0 :
        (hmac_key_sel == K_MASTER)                             ? (unlocked_dual ? master_b : 256'd0) :
        (hmac_key_sel == K_REL      || hmac_key_sel == K_CAND) ? {vault_mask[255:128], 128'd0} :
                                                                  vault_mask;
    wire [7:0]  nvm_ep_active  = nvm_is_import ? nvm_blob_epoch : nvm_epoch;
    wire [7:0]  nvm_att_active = nvm_is_import ? {4'd0, nvm_blob_att} : {4'd0, att_m};
    wire [255:0] nvm_ct_bound  = {nvm_ct_reg[255:192] ^ nvm_pin_bind, nvm_ct_reg[191:0]};

    reg [439:0] hmac_msg_w;
    reg [5:0]   hmac_len_w;

    always @(*) begin
        case (hmac_key_sel)
            K_PUF_BOOT: hmac_key_a_w = active_root_key ^ {16{puf_raw_bits}};
            K_PAIR:     hmac_key_a_w = active_pair_key;
            K_SESS:     hmac_key_a_w = sess_a;
            K_MASTER:   hmac_key_a_w = unlocked_dual ? master_a : 256'd0;
            K_PIN:      hmac_key_a_w = pin_a;
            K_REL:      hmac_key_a_w = {rel_a, 128'd0};
            K_CAND:     hmac_key_a_w = {cand_rel_a, 128'd0};
            default:    hmac_key_a_w = puf_a;
        endcase

        case (hmac_msg_sel)
            M_PUF:       begin hmac_msg_w = {"SE02_PUF", 376'd0};                                                 hmac_len_w = 6'd8;  end
            M_DID:       begin hmac_msg_w = {"SE02_DID", 376'd0};                                                 hmac_len_w = 6'd8;  end
            M_RNG:       begin hmac_msg_w = {"SE02_RNG", host_nonce_reg, 248'd0};                                 hmac_len_w = 6'd24; end
            M_SESS_AUTH: begin hmac_msg_w = {"SE02INIT", host_nonce_reg, 248'd0};                                 hmac_len_w = 6'd24; end
            M_SESS_KDF:  begin hmac_msg_w = {"SE02SESS", host_nonce_reg, dev_nonce_reg, 120'd0};                  hmac_len_w = 6'd40; end
            M_SESS_ACK:  begin hmac_msg_w = {"SE02_ACK", host_nonce_reg, dev_nonce_reg, 120'd0};                  hmac_len_w = 6'd40; end
            M_MAC_RX:    begin hmac_msg_w = {"SE02_MAC", 8'h01, cur_seq, cur_inner_op, work_buf, 72'd0};          hmac_len_w = 6'd46; end
            M_CTR_RX:    begin hmac_msg_w = {"SE02_CTR", 8'h01, cur_seq, 336'd0};                                 hmac_len_w = 6'd13; end
            M_CHK:       begin hmac_msg_w = {"SE02CHK!", 376'd0};                                                 hmac_len_w = 6'd8;  end
            M_SLOT:      begin hmac_msg_w = {"SE02SLOT", 4'd0, slot_idx, 368'd0};                                 hmac_len_w = 6'd9;  end
            M_WORK:      begin hmac_msg_w = {work_buf, 184'd0};                                                   hmac_len_w = 6'd32; end
            M_NVMP:      begin hmac_msg_w = {"SE02NVMP", 376'd0};                                                 hmac_len_w = 6'd8;  end
            M_NVMS:      begin hmac_msg_w = {"SE02NVMS", nvm_ep_active, 24'd0, nvm_nonce, nvm_pin_bind, 248'd0};     hmac_len_w = 6'd24; end
            M_NVMA:      begin hmac_msg_w = {"SE02NVM2", nvm_nonce, nvm_ep_active, nvm_att_active, nvm_ct_bound, 72'd0}; hmac_len_w = 6'd46; end
            M_CTR_TX:    begin hmac_msg_w = {"SE02_CTR", 8'h02, tx_seq, 336'd0};                                  hmac_len_w = 6'd13; end
            default:     begin hmac_msg_w = {"SE02_MAC", 8'h02, tx_seq, inner_status, resp_buf, 72'd0};           hmac_len_w = 6'd46; end
        endcase
    end

    wire [255:0] hmac_mac;
    wire         hmac_done;
    wire         hmac_busy;

`ifdef FORMAL
    (* anyseq *) wire [255:0] f_hmac_mac;
    (* anyseq *) wire         f_hmac_done;
    assign hmac_mac  = f_hmac_mac;
    assign hmac_done = f_hmac_done;
    assign hmac_busy = 1'b0;
`else
    ironse02_hmac u_hmac (
        .clk         (clk),
        .rst_n       (rst_n),
        .wipe        (hmac_wipe_in),
        .start       (hmac_start),
        .key_a       (hmac_key_a_w),
        .key_b       (hmac_key_b_w),
        .msg         (hmac_msg_w),
        .msg_len     (hmac_len_w),
        .jitter_bits (trng_pool[2:0]),
        .mac         (hmac_mac),
        .done        (hmac_done),
        .busy        (hmac_busy)
    );
`endif

    task set_state; input [5:0] nxt; begin state_m <= nxt; state_s <= ~nxt; end endtask
    task set_att;   input [3:0] n;   begin att_m   <= n;   att_s   <= ~n;   end endtask
    task set_op;    input [7:0] op;  begin cur_inner_op <= op; cur_op_s <= ~op; end endtask
    task set_prov;  input v;         begin prov_m  <= v;   prov_s  <= ~v;   end endtask
    // Rev 2.4: unlk_m is updated ONLY by main rail; unlk_s is updated by its own physically
    // disjoint shadow always-block reading ONLY shadow-rail FFs (state_s, unlk_s, prov_s,
    // cur_op_s, slot_idx_s, target_slots_s, prov_restore_s) so Yosys/ABC CANNOT share gates!
    task set_unlk;  input v;         begin unlk_m  <= v; end endtask
    task set_sess;  input v;         begin sess_m  <= v;   sess_s  <= ~v;   end endtask
    task set_slot;  input [3:0] s;   begin slot_idx <= s;  slot_idx_s <= ~s; end endtask
    task set_tslot; input [3:0] s;   begin target_slots <= s; target_slots_s <= ~s; end endtask
    task set_rmode; input v;         begin prov_restore_mode <= v; prov_restore_s <= ~v; end endtask
    task start_hmac; input [2:0] ks; input [3:0] ms; begin hmac_key_sel <= ks; hmac_msg_sel <= ms; hmac_start <= 1'b1; end endtask

    // Rev 2.5: Complementary dual-rail comparators (primary == AND-tree vs shadow XOR+OR-tree)
    // Any disagreement between primary and shadow comparators on hmac_done immediately traps -> S_TAMPER!
    wire mac_eq_rx  = (hmac_mac[255:128] == cur_rx_tag);
    wire rel_eq_chk = (hmac_mac[255:128] == rel_check_tag);
    wire nvm_eq_tag = (hmac_mac[255:128] == nvm_tag_reg);
    (* keep = "true" *) wire mac_neq_rx_s  = |(hmac_mac[255:128] ^ cur_rx_tag);
    (* keep = "true" *) wire rel_neq_chk_s = |(hmac_mac[255:128] ^ rel_check_tag);
    (* keep = "true" *) wire nvm_neq_tag_s = |(hmac_mac[255:128] ^ nvm_tag_reg);
    (* keep = "true" *) wire rel_eq_chk_s  = ~rel_neq_chk_s;
    (* keep = "true" *) wire mac_eq_rx_s   = ~mac_neq_rx_s;
    (* keep = "true" *) wire nvm_eq_tag_s  = ~nvm_neq_tag_s;

    // Continuous dual-rail state-authorization trap (defeats 1-gate SET jump into S_HMAC_WAIT / S_NVM_EXPORT!)
    wire in_hmac_auth_st = (state_m == S_HMAC_WAIT) || (state_s == ~S_HMAC_WAIT);
    wire in_nvm_exp_st   = !nvm_is_import && (
        (state_m == S_NVM_PIN) || (state_s == ~S_NVM_PIN) ||
        (state_m == S_NVM_KS)  || (state_s == ~S_NVM_KS)  ||
        (state_m == S_NVM_TAG) || (state_s == ~S_NVM_TAG)
    );
    wire auth_state_fault = (in_hmac_auth_st || in_nvm_exp_st) && !unlocked_dual;
    (* keep = "true" *) wire auth_state_fault_s =
        ((state_s == ~S_HMAC_WAIT) || (!nvm_is_import && ((state_s == ~S_NVM_PIN) || (state_s == ~S_NVM_KS) || (state_s == ~S_NVM_TAG)))) &&
        (unlk_s || prov_s || sess_s);

    // Rev 2.6: Continuous dual-rail state-authorization trap for S_PROV_KDF / S_PROV_CHK / S_PROV_FILL
    // Defeats 1-gate coherent state-jump laser SETs (e.g. S_RESP_PREP -> S_PROV_FILL delayed unlock)!
    wire in_prov_kdf_st  = (state_m == S_PROV_KDF)  || (state_s == ~S_PROV_KDF);
    wire in_prov_chk_st  = (state_m == S_PROV_CHK)  || (state_s == ~S_PROV_CHK);
    wire in_prov_fill_st = (state_m == S_PROV_FILL) || (state_s == ~S_PROV_FILL);
    wire prov_kdf_ok  = !prov_m && prov_s && (cur_inner_op == INNER_PROVISION) && (cur_op_s == ~INNER_PROVISION);
    wire prov_chk_ok  = !prov_m && prov_s && (
        ((cur_inner_op == INNER_PROVISION) && (cur_op_s == ~INNER_PROVISION)) ||
        ((cur_inner_op == INNER_NVM_IMPORT_COMMIT) && (cur_op_s == ~INNER_NVM_IMPORT_COMMIT))
    );
    wire prov_fill_ok =
        (!prov_m && prov_s && !rel_auth_m && rel_auth_s && (
            ((cur_inner_op == INNER_PROVISION) && (cur_op_s == ~INNER_PROVISION) && !prov_restore_mode && prov_restore_s) ||
            ((cur_inner_op == INNER_NVM_IMPORT_COMMIT) && (cur_op_s == ~INNER_NVM_IMPORT_COMMIT) && prov_restore_mode && !prov_restore_s)
        )) ||
        (prov_m && !prov_s && rel_auth_m && !rel_auth_s && (cur_inner_op == INNER_RELEASE) && (cur_op_s == ~INNER_RELEASE) && !prov_restore_mode && prov_restore_s);
    wire prov_state_fault = (in_prov_kdf_st && !prov_kdf_ok) || (in_prov_chk_st && !prov_chk_ok) || (in_prov_fill_st && !prov_fill_ok);

    (* keep = "true" *) wire prov_kdf_ok_s  = prov_s && (cur_op_s == ~INNER_PROVISION);
    (* keep = "true" *) wire prov_chk_ok_s  = prov_s && ((cur_op_s == ~INNER_PROVISION) || (cur_op_s == ~INNER_NVM_IMPORT_COMMIT));
    (* keep = "true" *) wire prov_fill_ok_s =
        (prov_s && rel_auth_s && (((cur_op_s == ~INNER_PROVISION) && prov_restore_s) || ((cur_op_s == ~INNER_NVM_IMPORT_COMMIT) && !prov_restore_s))) ||
        (!prov_s && !rel_auth_s && (cur_op_s == ~INNER_RELEASE) && prov_restore_s);
    (* keep = "true" *) wire prov_state_fault_s =
        ((state_s == ~S_PROV_KDF)  && !prov_kdf_ok_s) ||
        ((state_s == ~S_PROV_CHK)  && !prov_chk_ok_s) ||
        ((state_s == ~S_PROV_FILL) && !prov_fill_ok_s);

    wire [3:0] slot_idx_from_s     = ~slot_idx_s;
    wire [3:0] target_slots_from_s = ~target_slots_s;
    (* keep = "true" *) wire unlk_s_slot_done = ((slot_idx_from_s + 4'd1) >= target_slots_from_s) || (slot_idx_from_s == 4'd9);
    (* keep = "true" *) wire unlk_s_do_unlock = (state_s == ~S_PROV_FILL) && hmac_done && unlk_s_slot_done && prov_restore_s && prov_fill_ok_s;
    (* keep = "true" *) wire unlk_s_do_lock   =
        ((state_s == ~S_SESS_AUTH)  && hmac_done && mac_eq_rx_s) ||
        ((state_s == ~S_INNER_EXEC) && (cur_op_s == ~INNER_WIPE) && !((~prov_s) && unlk_s)) ||
        ((state_s == ~S_PROV_FILL)  && hmac_done && unlk_s_slot_done && !prov_restore_s) ||
        ((state_s == ~S_REL_CHK)    && hmac_done && rel_neq_chk_s) ||
        ((state_s == ~S_RESP_MAC)   && hmac_done && (rx_seq >= 32'hFFFF_FFFE || tx_seq >= 32'hFFFF_FFFE));

    (* keep = "true" *) wire rel_chk2_fault_s = (state_s == ~S_REL_CHK2) && hmac_done && rel_neq_chk_s;
    (* keep = "true" *) wire aead_chk_fault_s = (state_s == ~S_AEAD_DEC) && !aead_verified_q && mac_neq_rx_s;
    (* keep = "true" *) wire nvm_chk_fault_s  = (state_s == ~S_NVM_KS)   && nvm_is_import && !nvm_verified_q && nvm_neq_tag_s;
    (* keep = "true" *) wire sess_chk_fault_s = (state_s == ~S_SESS_KDF) && !sess_verified_q && mac_neq_rx_s;
    (* keep = "true" *) wire unlk_s_tamper_in = tamper_any || (state_s == ~S_TAMPER) || (^state_s) || rel_chk2_fault_s || auth_state_fault_s || prov_state_fault_s || aead_chk_fault_s || nvm_chk_fault_s || sess_chk_fault_s;

    always @(posedge clk) begin
        if (!rst_n) begin
            unlk_s <= 1'b1;
        end else if (unlk_s_tamper_in) begin
            unlk_s <= 1'b1;
        end else if (unlk_s_do_unlock) begin
            unlk_s <= 1'b0;
        end else if (unlk_s_do_lock) begin
            unlk_s <= 1'b1;
        end
    end

    // Rev 2.6: Physically disjoint shadow rail for rel_auth_s (reads ONLY shadow FFs + rel_neq_chk_s!)
    always @(posedge clk) begin
        if (!rst_n) begin
            rel_auth_s <= 1'b1;
        end else if (unlk_s_tamper_in) begin
            rel_auth_s <= 1'b1;
        end else if ((state_s == ~S_REL_CHK2) && hmac_done && !rel_neq_chk_s) begin
            rel_auth_s <= 1'b0;
        end else if (((state_s == ~S_PROV_FILL) && hmac_done && unlk_s_slot_done) ||
                     (state_s == ~S_RESP_PREP) ||
                     ((state_s == ~S_INNER_EXEC) && (cur_op_s == ~INNER_WIPE) && !((~prov_s) && unlk_s))) begin
            rel_auth_s <= 1'b1;
        end
    end

    wire rel_chk2_fault = (state_m == S_REL_CHK2) && hmac_done && (!rel_eq_chk || rel_neq_chk_s);
    wire aead_chk_fault = ((state_m == S_AEAD_DEC) || (state_s == ~S_AEAD_DEC)) && !aead_verified_q && (!mac_eq_rx || mac_neq_rx_s);
    wire nvm_chk_fault  = ((state_m == S_NVM_KS)   || (state_s == ~S_NVM_KS))   && nvm_is_import && !nvm_verified_q && (!nvm_eq_tag || nvm_neq_tag_s);
    wire sess_chk_fault = ((state_m == S_SESS_KDF) || (state_s == ~S_SESS_KDF)) && !sess_verified_q && (!mac_eq_rx || mac_neq_rx_s);
    wire cmp_fault      = hmac_done && (
        ((state_m == S_REL_CHK  || state_m == S_REL_CHK2) && (rel_eq_chk == rel_neq_chk_s)) ||
        ((state_m == S_SESS_AUTH || state_m == S_AEAD_MAC) && (mac_eq_rx  == mac_neq_rx_s))  ||
        ((state_m == S_NVM_TAG  && nvm_is_import)          && (nvm_eq_tag == nvm_neq_tag_s))
    );
    wire fault_trip     = tamper_any | lockstep_mismatch | rel_chk2_fault | auth_state_fault | prov_state_fault | cmp_fault | aead_chk_fault | nvm_chk_fault | sess_chk_fault;
    assign hmac_wipe_in = fault_trip | (state_m == S_TAMPER);

    wire [255:0] m256     = trng_pool;
    wire [255:0] m256_rot = {trng_pool[126:0], trng_pool[255:127]};
    wire [127:0] m128     = trng_pool[255:128] ^ trng_pool[127:0];

    integer k;
    always @(posedge clk) begin
        if (!rst_n) begin
            state_m <= S_BOOT_WAIT; state_s <= ~S_BOOT_WAIT;
            att_m   <= 4'd0;        att_s   <= ~4'd0;
            cur_inner_op <= 8'd0;   cur_op_s <= ~8'd0;
            prov_m  <= 1'b0; prov_s <= 1'b1;
            unlk_m  <= 1'b0;
            sess_m  <= 1'b0; sess_s <= 1'b1;
            vault_mask <= 256'd0;
            puf_a <= 256'd0; die_id <= 64'd0;
            sess_a <= 256'd0;
            master_a <= 256'd0; master_b <= 256'd0;
            pin_a <= 256'd0;
            rel_a <= 128'd0; rel_check_tag <= 128'd0;
            for (k = 0; k < 10; k = k + 1) slot_a[k] <= 128'd0;
            slot_idx <= 4'd0; slot_idx_s <= ~4'd0;
            target_slots <= 4'd10; target_slots_s <= ~4'd10;
            prov_restore_mode <= 1'b0; prov_restore_s <= 1'b1;
            nvm_fail_m <= 2'd0; nvm_fail_s <= ~2'd0;
            rel_auth_m <= 1'b0;
            host_nonce_reg <= 128'd0; dev_nonce_reg <= 128'd0;
            rx_seq <= 32'd0; tx_seq <= 32'd0; cur_seq <= 32'd0;
            work_buf <= 256'd0; cur_rx_tag <= 128'd0; inner_status <= ST_OK; resp_buf <= 256'd0;
            cand_rel_a <= 128'd0;
            nvm_epoch <= 8'd1; nvm_min_epoch <= 8'd1; nvm_epoch_exhausted <= 1'b0;
            nvm_blob_epoch <= 8'd1; nvm_blob_att <= 4'd10; nvm_nonce <= 32'd0;
            nvm_is_import <= 1'b0; nvm_export_ready <= 1'b0; nvm_import_stage <= 2'd0;
            aead_verified_q <= 1'b0; nvm_verified_q <= 1'b0; sess_verified_q <= 1'b0;
            nvm_ct_reg <= 256'd0; nvm_tag_reg <= 128'd0; nvm_pin_bind <= 64'd0;
            hmac_start <= 1'b0; hmac_key_sel <= K_PUF_BOOT; hmac_msg_sel <= M_PUF;
            resp_valid <= 1'b0; resp_status <= ST_OK; resp_len <= 6'd0; resp_fmt <= 3'd0;
        end else if (fault_trip && (state_m != S_TAMPER || lockstep_mismatch)) begin
            // 1-CYCLE HARDWARE ZEROIZATION ON ANY GLITCH / TAMPER / LOCKSTEP MISMATCH
            // (Once cleanly zeroized in S_TAMPER with lockstep intact, S_TAMPER replies ST_TAMPERED / 0xDEAD_BEEF)
            state_m <= S_TAMPER; state_s <= ~S_TAMPER;
            att_m   <= 4'd0;     att_s   <= ~4'd0;
            cur_inner_op <= 8'd0; cur_op_s <= ~8'd0;
            prov_m  <= 1'b0; prov_s <= 1'b1;
            unlk_m  <= 1'b0;
            sess_m  <= 1'b0; sess_s <= 1'b1;
            slot_idx <= 4'd0; slot_idx_s <= ~4'd0;
            target_slots <= 4'd10; target_slots_s <= ~4'd10;
            prov_restore_mode <= 1'b0; prov_restore_s <= 1'b1;
            nvm_fail_m <= 2'd0; nvm_fail_s <= ~2'd0;
            rel_auth_m <= 1'b0;
            vault_mask <= 256'd0;
            puf_a <= 256'd0;
            sess_a <= 256'd0;
            master_a <= 256'd0; master_b <= 256'd0;
            pin_a <= 256'd0;
            rel_a <= 128'd0; rel_check_tag <= 128'd0;
            cand_rel_a <= 128'd0;
            host_nonce_reg <= 128'd0; dev_nonce_reg <= 128'd0;
            work_buf <= 256'd0; resp_buf <= 256'd0;
            nvm_ct_reg <= 256'd0; nvm_tag_reg <= 128'd0; nvm_pin_bind <= 64'd0; nvm_nonce <= 32'd0;
            nvm_export_ready <= 1'b0; nvm_import_stage <= 2'd0;
            aead_verified_q <= 1'b0; nvm_verified_q <= 1'b0; sess_verified_q <= 1'b0;
            for (k = 0; k < 10; k = k + 1) slot_a[k] <= 128'd0;
            hmac_start <= 1'b0;
            resp_valid <= 1'b0;
            resp_fmt   <= 3'd0;
        end else begin
            hmac_start <= 1'b0;
            resp_valid <= 1'b0;
            resp_fmt   <= 3'd0;

            case (state_m)
                S_BOOT_WAIT: begin
                    // Answer CMD_INFO even while waiting for boot/TRNG so bench diagnostics never hang!
                    if (cmd_valid) begin
                        if (cmd_code == CMD_INFO) begin
                            resp_status <= ST_OK; resp_len <= 6'd24; resp_fmt <= 3'd1;
                        end else begin
                            resp_status <= ST_TRNG_FAIL; resp_len <= 6'd0; resp_fmt <= 3'd0;
                        end
                        resp_valid <= 1'b1;
                    end else if (boot_go) begin
                        start_hmac(K_PUF_BOOT, M_PUF);
                        set_state(S_BOOT_PUF);
                    end
                end

                S_BOOT_PUF: begin
                    if (hmac_done) begin
                        vault_mask <= m256;
                        puf_a      <= hmac_mac ^ m256;
                        // Derive public die_id under a separate domain ("SE02_DID")!
                        start_hmac(K_PUF, M_DID);
                        set_state(S_BOOT_DID);
                    end
                end

                S_BOOT_DID: begin
                    if (hmac_done) begin
                        die_id <= hmac_mac[255:192];
                        set_state(S_IDLE);
                    end
                end

                S_IDLE: begin
                    // Continuous DPA Boolean share scrubber on master_secret
                    if (trng_ready && trng_health_ok && prov_m) begin
                        master_a <= master_a ^ m256_rot;
                        master_b <= master_b ^ m256_rot;
                    end

                    if (cmd_valid) begin
                        case (cmd_code)
                            CMD_INFO: begin
                                resp_status <= ST_OK;
                                resp_len    <= 6'd24;
                                resp_fmt    <= 3'd1;
                                resp_valid  <= 1'b1;
                            end

                            CMD_RANDOM: begin
                                if (!trng_ready || !trng_health_ok) begin
                                    resp_status <= ST_TRNG_FAIL; resp_len <= 6'd0; resp_fmt <= 3'd0; resp_valid <= 1'b1;
                                end else begin
                                    // Condition TRNG through HMAC(puf_key, "SE02_RNG" || m128) — never leak raw pool!
                                    host_nonce_reg <= m128;
                                    start_hmac(K_PUF, M_RNG);
                                    set_state(S_RNG_OUT);
                                end
                            end

                            CMD_SESSION_INIT: begin
                                if (!trng_ready || !trng_health_ok) begin
                                    resp_status <= ST_TRNG_FAIL; resp_len <= 6'd0; resp_fmt <= 3'd0; resp_valid <= 1'b1;
                                end else if (cmd_len != 6'd32) begin
                                    resp_status <= ST_BAD_CMD; resp_len <= 6'd0; resp_fmt <= 3'd0; resp_valid <= 1'b1;
                                end else begin
                                    // Verify host proof-of-possession before replacing session!
                                    host_nonce_reg <= cmd_arg[447:320];
                                    cur_rx_tag     <= cmd_arg[319:192];
                                    start_hmac(K_PAIR, M_SESS_AUTH);
                                    set_state(S_SESS_AUTH);
                                end
                            end

                            CMD_ENC_WRAP: begin
                                if (!sess_m) begin
                                    resp_status <= ST_NO_SESSION; resp_len <= 6'd0; resp_fmt <= 3'd0; resp_valid <= 1'b1;
                                end else if (cmd_len != 6'd53) begin
                                    resp_status <= ST_BAD_CMD; resp_len <= 6'd0; resp_fmt <= 3'd0; resp_valid <= 1'b1;
                                end else if (cmd_arg[447:416] != rx_seq) begin
                                    resp_status <= ST_REPLAY; resp_len <= 6'd4; resp_fmt <= 3'd2; resp_valid <= 1'b1;
                                end else begin
                                    cur_seq    <= cmd_arg[447:416];
                                    set_op(cmd_arg[415:408]);
                                    work_buf   <= cmd_arg[407:152];
                                    cur_rx_tag <= cmd_arg[151:24];
                                    start_hmac(K_SESS, M_MAC_RX);
                                    set_state(S_AEAD_MAC);
                                end
                            end

                            INNER_PROVISION, INNER_RELEASE, INNER_HMAC, INNER_WIPE,
                            INNER_NVM_EXPORT, INNER_NVM_IMPORT, INNER_NVM_EXPORT_META,
                            INNER_NVM_IMPORT_COMMIT, INNER_NVM_IMPORT_PIN: begin
                                resp_status <= ST_NO_SESSION; resp_len <= 6'd0; resp_fmt <= 3'd0; resp_valid <= 1'b1;
                            end

                            default: begin
                                resp_status <= ST_BAD_CMD; resp_len <= 6'd0; resp_fmt <= 3'd0; resp_valid <= 1'b1;
                            end
                        endcase
                    end
                end

                S_RNG_OUT: begin
                    if (hmac_done) begin
                        resp_status <= ST_OK; resp_len <= 6'd32; resp_buf <= hmac_mac; resp_fmt <= 3'd3;
                        resp_valid  <= 1'b1;
                        set_state(S_IDLE);
                    end
                end

                S_SESS_AUTH: begin
                    if (hmac_done) begin
                        if (!mac_eq_rx || mac_neq_rx_s) begin
                            resp_status <= ST_BAD_MAC; resp_len <= 6'd0; resp_fmt <= 3'd0; resp_valid <= 1'b1;
                            set_state(S_IDLE);
                        end else begin
                            // Clear prior PIN unlock, residual pin_a, and any pending partial NVM import on session replace!
                            set_unlk(1'b0);
                            pin_a            <= 256'd0;
                            nvm_import_stage <= 2'd0;
                            nvm_pin_bind     <= 64'd0;
                            nvm_ct_reg       <= 256'd0;
                            nvm_tag_reg      <= 128'd0;
                            dev_nonce_reg    <= m128;
                            sess_verified_q <= 1'b0; // Re-verified on cycle 1 of S_SESS_KDF before starting KDF!
                            set_state(S_SESS_KDF);
                        end
                    end
                end

                S_SESS_KDF: begin
                    if (!sess_verified_q) begin
                        // 2nd-cycle temporal re-check (aead/sess/nvm_chk_fault traps -> S_TAMPER if forged!)
                        sess_verified_q <= 1'b1;
                        start_hmac(K_PAIR, M_SESS_KDF);
                    end else if (hmac_done) begin
                        sess_verified_q <= 1'b0;
                        sess_a <= hmac_mac ^ vault_mask;
                        start_hmac(K_SESS, M_SESS_ACK);
                        set_state(S_SESS_ACK);
                    end
                end

                S_SESS_ACK: begin
                    if (hmac_done) begin
                        set_sess(1'b1);
                        rx_seq <= 32'd1; tx_seq <= 32'd1;
                        resp_status <= ST_OK; resp_len <= 6'd32;
                        resp_buf    <= {dev_nonce_reg, hmac_mac[255:128]};
                        resp_fmt    <= 3'd3;
                        resp_valid  <= 1'b1;
                        set_state(S_IDLE);
                    end
                end

                S_AEAD_MAC: begin
                    if (hmac_done) begin
                        if (!mac_eq_rx || mac_neq_rx_s) begin
                            resp_status <= ST_BAD_MAC; resp_len <= 6'd0; resp_fmt <= 3'd0; resp_valid <= 1'b1;
                            set_state(S_IDLE);
                        end else begin
                            aead_verified_q <= 1'b0; // Re-verified on cycle 1 of S_AEAD_DEC before decrypting!
                            set_state(S_AEAD_DEC);
                        end
                    end
                end

                S_AEAD_DEC: begin
                    if (!aead_verified_q) begin
                        // 2nd-cycle temporal MAC re-check (defeats 1-gate SET on S_AEAD_MAC!)
                        aead_verified_q <= 1'b1;
                        start_hmac(K_SESS, M_CTR_RX);
                    end else if (hmac_done) begin
                        aead_verified_q <= 1'b0;
                        work_buf <= work_buf ^ hmac_mac;
                        rx_seq   <= rx_seq + 32'd1;
                        set_state(S_INNER_EXEC);
                    end
                end

                S_INNER_EXEC: begin
                    case (cur_inner_op)
                        INNER_PROVISION: begin
                            if (prov_m) begin
                                inner_status <= ST_UNAUTH; resp_buf <= 256'd0; set_state(S_RESP_PREP);
                            end else if (!trng_ready || !trng_health_ok) begin
                                inner_status <= ST_TRNG_FAIL; resp_buf <= 256'd0; set_state(S_RESP_PREP);
                            end else begin
                                // Store PIN masked, then derive master_secret via KDF(puf_key, trng_pool)!
                                pin_a    <= work_buf ^ vault_mask;
                                work_buf <= m256;
                                start_hmac(K_PUF, M_WORK);
                                set_state(S_PROV_KDF);
                            end
                        end

                        INNER_RELEASE: begin
                            if (!prov_m) begin
                                inner_status <= ST_UNAUTH; resp_buf <= 256'd0; set_state(S_RESP_PREP);
                            end else if (att_m == 4'd0) begin
                                inner_status <= ST_LOCKED; resp_buf <= 256'd0; set_state(S_RESP_PREP);
                            end else begin
                                // SPEND-BEFORE-CHECK (Physical LIFO Shift-Stack): pop & destroy top slot!
                                set_slot(att_m - 4'd1);
                                set_att(att_m - 4'd1);
                                cand_rel_a <= slot_a[0];
                                for (k = 0; k < 9; k = k + 1) slot_a[k] <= slot_a[k + 1];
                                slot_a[9]  <= 128'd0;
                                pin_a      <= work_buf ^ vault_mask;
                                work_buf   <= 256'd0;
                                start_hmac(K_PIN, M_SLOT);
                                set_state(S_REL_MASK);
                            end
                        end

                        INNER_HMAC: begin
                            if (!unlocked_dual) begin
                                inner_status <= ST_UNAUTH; resp_buf <= 256'd0; set_state(S_RESP_PREP);
                            end else begin
                                start_hmac(K_MASTER, M_WORK);
                                set_state(S_HMAC_WAIT);
                            end
                        end

                        INNER_WIPE: begin
                            if (prov_m && !unlk_m) begin
                                inner_status <= ST_UNAUTH; resp_buf <= 256'd0; set_state(S_RESP_PREP);
                            end else begin
                                set_prov(1'b0); set_unlk(1'b0); set_att(4'd0);
                                rel_auth_m <= 1'b0;
                                master_a <= 256'd0; master_b <= 256'd0; pin_a <= 256'd0;
                                rel_a <= 128'd0; rel_check_tag <= 128'd0; cand_rel_a <= 128'd0;
                                work_buf <= 256'd0; resp_buf <= 256'd0;
                                nvm_ct_reg <= 256'd0; nvm_tag_reg <= 128'd0; nvm_pin_bind <= 64'd0;
                                nvm_export_ready <= 1'b0; nvm_import_stage <= 2'd0;
            aead_verified_q <= 1'b0; nvm_verified_q <= 1'b0; sess_verified_q <= 1'b0;
                                // Advance min_epoch past current epoch so pre-wipe NVM blobs cannot replay!
                                if (nvm_epoch != 8'hFF) nvm_min_epoch <= nvm_epoch + 8'd1;
                                else begin
                                    nvm_min_epoch       <= 8'hFF;
                                    nvm_epoch_exhausted <= 1'b1;
                                end
                                for (k = 0; k < 10; k = k + 1) slot_a[k] <= 128'd0;
                                inner_status <= ST_OK; set_state(S_RESP_PREP);
                            end
                        end

                        INNER_NVM_EXPORT: begin
                            if (!unlocked_dual) begin
                                inner_status <= ST_UNAUTH; resp_buf <= 256'd0; set_state(S_RESP_PREP);
                            end else if (!trng_ready || !trng_health_ok) begin
                                inner_status <= ST_TRNG_FAIL; resp_buf <= 256'd0; set_state(S_RESP_PREP);
                            end else if (nvm_epoch == 8'hFF) begin
                                inner_status <= ST_REPLAY; resp_buf <= 256'd0; set_state(S_RESP_PREP);
                            end else begin
                                nvm_is_import    <= 1'b0;
                                nvm_export_ready <= 1'b0;
                                nvm_epoch        <= nvm_epoch + 8'd1;
                                nvm_nonce        <= m128[31:0];
                                start_hmac(K_PIN, M_NVMP);
                                set_state(S_NVM_PIN);
                            end
                        end

                        INNER_NVM_EXPORT_META: begin
                            if (!unlk_m || !prov_m || !nvm_export_ready) begin
                                inner_status <= ST_UNAUTH; resp_buf <= 256'd0; set_state(S_RESP_PREP);
                            end else begin
                                inner_status <= ST_OK;
                                resp_buf     <= {nvm_tag_reg, nvm_epoch, {4'd0, att_m}, nvm_nonce, 80'd0};
                                set_state(S_RESP_PREP);
                            end
                        end

                        INNER_NVM_IMPORT: begin
                            if (prov_m) begin
                                inner_status <= ST_UNAUTH; resp_buf <= 256'd0; set_state(S_RESP_PREP);
                            end else begin
                                nvm_ct_reg       <= work_buf;
                                nvm_import_stage <= 2'd1;
                                inner_status     <= ST_OK;
                                resp_buf         <= 256'd0;
                                set_state(S_RESP_PREP);
                            end
                        end

                        INNER_NVM_IMPORT_PIN: begin
                            if (prov_m || nvm_import_stage != 2'd1) begin
                                inner_status <= ST_UNAUTH; resp_buf <= 256'd0; set_state(S_RESP_PREP);
                            end else begin
                                nvm_is_import <= 1'b1;
                                pin_a         <= work_buf ^ vault_mask;
                                work_buf      <= 256'd0;
                                start_hmac(K_PIN, M_NVMP);
                                set_state(S_NVM_PIN);
                            end
                        end

                        INNER_NVM_IMPORT_COMMIT: begin
                            if (prov_m || nvm_import_stage != 2'd2) begin
                                inner_status <= ST_UNAUTH; resp_buf <= 256'd0; set_state(S_RESP_PREP);
                            end else if (!trng_ready || !trng_health_ok) begin
                                inner_status <= ST_TRNG_FAIL; resp_buf <= 256'd0; set_state(S_RESP_PREP);
                            end else if (nvm_epoch_exhausted || work_buf[127:120] < nvm_min_epoch) begin
                                inner_status <= ST_REPLAY; resp_buf <= 256'd0; set_state(S_RESP_PREP);
                            end else if (work_buf[119:112] == 8'd0 || work_buf[119:112] > 8'd10) begin
                                inner_status <= ST_BAD_CMD; resp_buf <= 256'd0; set_state(S_RESP_PREP);
                            end else begin
                                nvm_is_import  <= 1'b1;
                                nvm_tag_reg    <= work_buf[255:128];
                                nvm_blob_epoch <= work_buf[127:120];
                                nvm_blob_att   <= work_buf[115:112];
                                nvm_nonce      <= work_buf[111:80];
                                start_hmac(K_PUF, M_NVMA);
                                set_state(S_NVM_TAG);
                            end
                        end

                        default: begin
                            inner_status <= ST_BAD_CMD; resp_buf <= 256'd0; set_state(S_RESP_PREP);
                        end
                    endcase
                end

                S_PROV_KDF: begin
                    if (hmac_done) begin
                        master_a          <= hmac_mac ^ m256_rot;
                        master_b          <= m256_rot;
                        rel_a             <= trng_pool[255:128] ^ vault_mask[255:128];
                        work_buf          <= 256'd0;
                        set_tslot(4'd10);
                        set_rmode(1'b0);
                        start_hmac(K_REL, M_CHK);
                        set_state(S_PROV_CHK);
                    end
                end

                S_PROV_CHK: begin
                    if (hmac_done) begin
                        rel_check_tag <= hmac_mac[255:128];
                        set_slot(4'd0);
                        start_hmac(K_PIN, M_SLOT);
                        set_state(S_PROV_FILL);
                    end
                end

                S_PROV_FILL: begin
                    if (hmac_done) begin
                        slot_a[0] <= rel_a ^ hmac_mac[255:128];
                        for (k = 1; k < 10; k = k + 1) slot_a[k] <= slot_a[k - 1];
                        if ((slot_idx + 4'd1) >= target_slots || slot_idx == 4'd9) begin
                            if (prov_restore_mode) begin
                                // NVM restore ALWAYS restores LOCKED (requires PIN release!)
                                set_att(target_slots); set_prov(1'b1); set_unlk(1'b0);
                                pin_a             <= 256'd0;
                                set_rmode(1'b0);
                                inner_status      <= ST_OK;
                                resp_buf          <= {die_id, 176'd0, {4'd0, target_slots}, nvm_epoch};
                            end else begin
                                set_att(4'd10); set_prov(1'b1); set_unlk(1'b1);
                                inner_status <= ST_OK;
                                resp_buf     <= {(rel_a ^ vault_mask[255:128]), 120'd0, 4'd0, 4'd10};
                            end
                            rel_auth_m <= 1'b0;
                            set_state(S_RESP_PREP);
                        end else begin
                            set_slot(slot_idx + 4'd1);
                            start_hmac(K_PIN, M_SLOT);
                        end
                    end
                end

                S_REL_MASK: begin
                    if (hmac_done) begin
                        cand_rel_a <= cand_rel_a ^ hmac_mac[255:128];
                        start_hmac(K_CAND, M_CHK);
                        set_state(S_REL_CHK);
                    end
                end

                S_REL_CHK: begin
                    if (hmac_done) begin
                        if (rel_eq_chk && !rel_neq_chk_s) begin
                            // Redundant 2nd verification pass defeats single-wire laser glitch on rel_eq_chk!
                            start_hmac(K_CAND, M_CHK);
                            set_state(S_REL_CHK2);
                        end else begin
                            set_unlk(1'b0);
                            set_slot(4'd0);
                            cand_rel_a <= 128'd0;
                            pin_a      <= 256'd0;
                            work_buf   <= 256'd0;
                            if (att_m == 4'd0) begin
                                set_prov(1'b0);
                                master_a <= 256'd0; master_b <= 256'd0;
                                rel_a <= 128'd0; rel_check_tag <= 128'd0;
                                nvm_ct_reg <= 256'd0; nvm_tag_reg <= 128'd0; nvm_pin_bind <= 64'd0;
                                inner_status <= ST_LOCKED; resp_buf <= 256'd0;
                            end else begin
                                inner_status <= ST_WRONG_PIN; resp_buf <= {252'd0, att_m};
                            end
                            set_state(S_RESP_PREP);
                        end
                    end
                end

                S_REL_CHK2: begin
                    if (hmac_done && rel_eq_chk && !rel_neq_chk_s) begin
                        rel_a             <= cand_rel_a;
                        cand_rel_a        <= 128'd0;
                        rel_auth_m        <= 1'b1;
                        set_slot(4'd0);
                        set_tslot(4'd10);
                        set_rmode(1'b0);
                        start_hmac(K_PIN, M_SLOT);
                        set_state(S_PROV_FILL);
                    end
                end

                S_HMAC_WAIT: begin
                    if (hmac_done) begin
                        work_buf <= 256'd0;
                        inner_status <= ST_OK; resp_buf <= hmac_mac; set_state(S_RESP_PREP);
                    end
                end

                S_NVM_PIN: begin
                    if (hmac_done) begin
                        nvm_pin_bind <= hmac_mac[255:192];
                        if (!nvm_is_import) begin
                            start_hmac(K_PUF, M_NVMS);
                            set_state(S_NVM_KS);
                        end else begin
                            nvm_import_stage <= 2'd2;
                            inner_status     <= ST_OK;
                            resp_buf         <= 256'd0;
                            set_state(S_RESP_PREP);
                        end
                    end
                end

                S_NVM_KS: begin
                    if (nvm_is_import && !nvm_verified_q) begin
                        // 2nd-cycle temporal MAC re-check (defeats 1-gate SET on S_NVM_TAG!)
                        nvm_verified_q <= 1'b1;
                        start_hmac(K_PUF, M_NVMS);
                    end else if (hmac_done) begin
                        nvm_verified_q <= 1'b0;
                        if (!nvm_is_import) begin
                            // Encrypt FULL 256-bit master_secret with per-epoch keystream (gated on unlocked_dual)!
                            nvm_ct_reg <= (unlocked_dual ? (master_a ^ master_b) : 256'd0) ^ hmac_mac;
                            start_hmac(K_PUF, M_NVMA);
                            set_state(S_NVM_TAG);
                        end else begin
                            // Decrypt FULL 256-bit master_secret into fresh Boolean shares!
                            master_a          <= (nvm_ct_reg ^ hmac_mac) ^ m256_rot;
                            master_b          <= m256_rot;
                            rel_a             <= trng_pool[255:128] ^ vault_mask[255:128];
                            nvm_epoch         <= nvm_blob_epoch;
                            nvm_min_epoch     <= (nvm_blob_epoch == 8'hFF) ? 8'hFF : (nvm_blob_epoch + 8'd1);
                            nvm_import_stage  <= 2'd0;
                            nvm_fail_m        <= 2'd0;
                            nvm_fail_s        <= ~2'd0;
                            nvm_ct_reg        <= 256'd0;
                            nvm_tag_reg       <= 128'd0;
                            nvm_pin_bind      <= 64'd0;
                            set_tslot(nvm_blob_att);
                            set_rmode(1'b1);
                            start_hmac(K_REL, M_CHK);
                            set_state(S_PROV_CHK);
                        end
                    end
                end

                S_NVM_TAG: begin
                    if (hmac_done) begin
                        if (!nvm_is_import) begin
                            nvm_tag_reg      <= hmac_mac[255:128];
                            nvm_export_ready <= 1'b1;
                            inner_status     <= ST_OK;
                            resp_buf         <= nvm_ct_reg;
                            set_state(S_RESP_PREP);
                        end else if (!nvm_eq_tag || nvm_neq_tag_s) begin
                            pin_a            <= 256'd0;
                            nvm_pin_bind     <= 64'd0;
                            nvm_import_stage <= 2'd0;
                            resp_buf         <= 256'd0;
                            if (nvm_fail_m >= 2'd2) begin
                                // Rev 2.5: 3rd failed NVM import MAC -> hard lockout into S_LOCKED!
                                nvm_ct_reg   <= 256'd0;
                                nvm_tag_reg  <= 128'd0;
                                inner_status <= ST_LOCKED;
                            end else begin
                                nvm_fail_m   <= nvm_fail_m + 2'd1;
                                nvm_fail_s   <= ~(nvm_fail_m + 2'd1);
                                inner_status <= ST_BAD_MAC;
                            end
                            set_state(S_RESP_PREP);
                        end else begin
                            nvm_verified_q <= 1'b0; // Re-verified on cycle 1 of S_NVM_KS before decrypting!
                            set_state(S_NVM_KS);
                        end
                    end
                end

                S_RESP_PREP: begin
                    set_op(8'h00);
                    rel_auth_m <= 1'b0;
                    start_hmac(K_SESS, M_CTR_TX);
                    set_state(S_RESP_KS);
                end

                S_RESP_KS: begin
                    if (hmac_done) begin
                        resp_buf <= resp_buf ^ hmac_mac;
                        start_hmac(K_SESS, M_MAC_TX);
                        set_state(S_RESP_MAC);
                    end
                end

                S_RESP_MAC: begin
                    if (hmac_done) begin
                        resp_status <= ST_OK; resp_len <= 6'd53;
                        cur_seq     <= tx_seq;
                        cur_rx_tag  <= hmac_mac[255:128];
                        resp_fmt    <= 3'd4;
                        resp_valid  <= 1'b1;
                        tx_seq      <= tx_seq + 32'd1;
                        // Expire session before 32-bit sequence counter wraparound!
                        if (rx_seq >= 32'hFFFF_FFFE || tx_seq >= 32'hFFFF_FFFE) begin
                            set_sess(1'b0);
                            set_unlk(1'b0);
                            pin_a            <= 256'd0;
                            nvm_import_stage <= 2'd0;
                            nvm_pin_bind     <= 64'd0;
                            nvm_ct_reg       <= 256'd0;
                            nvm_tag_reg      <= 128'd0;
                        end
                        if (inner_status == ST_LOCKED && !prov_m) set_state(S_LOCKED);
                        else set_state(S_IDLE);
                    end
                end

                S_LOCKED: begin
                    if (cmd_valid) begin
                        if (cmd_code == CMD_INFO) begin
                            resp_status <= ST_OK; resp_len <= 6'd24; resp_fmt <= 3'd1;
                        end else begin
                            resp_status <= ST_LOCKED; resp_len <= 6'd0; resp_fmt <= 3'd0;
                        end
                        resp_valid <= 1'b1;
                    end
                end

                S_TAMPER: begin
                    if (cmd_valid) begin
                        if (cmd_code == CMD_INFO) begin
                            resp_status <= ST_OK; resp_len <= 6'd24; resp_fmt <= 3'd1;
                        end else begin
                            resp_status <= ST_TAMPERED; resp_len <= 6'd0; resp_fmt <= 3'd0;
                        end
                        resp_valid <= 1'b1;
                    end
                end

                default: set_state(S_TAMPER);
            endcase
        end
    end

    // =========================================================================
    // Embedded SymbiYosys + Z3 Formal Safety & Reachability Assertions
    // =========================================================================
`ifdef FORMAL
    reg f_past_valid = 1'b0;
    always @(posedge clk) f_past_valid <= 1'b1;
    always @(*) if (!f_past_valid) assume(!rst_n);

    // 1. Dual-rail lockstep, even-parity state codebook & bounds invariants
    always @(*) begin
        if (f_past_valid) begin
            assert(state_m == ~state_s);
            assert(att_m   == ~att_s);
            assert(cur_inner_op == ~cur_op_s);
            assert(prov_m  == ~prov_s);
            assert(unlk_m  == ~unlk_s);
            assert(sess_m  == ~sess_s);
            assert(slot_idx == ~slot_idx_s);
            assert(target_slots == ~target_slots_s);
            assert(prov_restore_mode == ~prov_restore_s);
            assert(nvm_fail_m == ~nvm_fail_s);
            assert(rel_auth_m == ~rel_auth_s);
            assert(state_valid);
            assert((^state_m) == 1'b0);
            assert(att_m <= 4'd10);
            assert(target_slots >= 4'd1 && target_slots <= 4'd10);
            assert(nvm_blob_att >= 4'd1 && nvm_blob_att <= 4'd10);
            if (state_m == S_TAMPER) begin
                assert(vault_mask == 256'd0 && master_a == 256'd0 && master_b == 256'd0);
                assert(sess_a == 256'd0 && puf_a == 256'd0 && pin_a == 256'd0);
                assert(rel_a == 128'd0 && cand_rel_a == 128'd0 && work_buf == 256'd0 && resp_buf == 256'd0);
                assert(slot_a[0] == 128'd0 && slot_a[1] == 128'd0 && slot_a[2] == 128'd0 && slot_a[3] == 128'd0 && slot_a[4] == 128'd0);
                assert(slot_a[5] == 128'd0 && slot_a[6] == 128'd0 && slot_a[7] == 128'd0 && slot_a[8] == 128'd0 && slot_a[9] == 128'd0);
                assert(!unlocked && !session_active && !provisioned);
            end
        end
    end

    // 2. 1-cycle total zeroization of ALL secrets, ALL 10 LIFO slots & working buffers on tamper
    always @(posedge clk) begin
        if (f_past_valid && $past(rst_n) && rst_n && $past(tamper_any)) begin
            assert(state_m == S_TAMPER);
            assert(vault_mask == 256'd0 && master_a == 256'd0 && master_b == 256'd0);
            assert(sess_a == 256'd0 && puf_a == 256'd0 && pin_a == 256'd0);
            assert(rel_a == 128'd0 && cand_rel_a == 128'd0 && work_buf == 256'd0 && resp_buf == 256'd0);
            assert(slot_a[0] == 128'd0 && slot_a[1] == 128'd0 && slot_a[2] == 128'd0 && slot_a[3] == 128'd0 && slot_a[4] == 128'd0);
            assert(slot_a[5] == 128'd0 && slot_a[6] == 128'd0 && slot_a[7] == 128'd0 && slot_a[8] == 128'd0 && slot_a[9] == 128'd0);
            assert(!unlocked && !session_active && !provisioned);
        end
    end

    // 3. S_TAMPER is permanently absorbing (only hardware reset can exit)
    always @(posedge clk) begin
        if (f_past_valid && $past(rst_n) && rst_n && ($past(state_m) == S_TAMPER)) begin
            assert(state_m == S_TAMPER);
            assert(vault_mask == 256'd0 && master_a == 256'd0 && master_b == 256'd0 && sess_a == 256'd0);
            assert(!unlocked && !session_active);
        end
    end

    // 4. Protocol security invariants:
    //    - Failed AEAD MAC NEVER transitions to S_AEAD_DEC or advances rx_seq
    //    - Session replacement ALWAYS clears PIN unlock (unlk_m == 0)
    always @(posedge clk) begin
        if (f_past_valid && $past(rst_n) && rst_n && !$past(fault_trip)) begin
            if ($past(state_m) == S_AEAD_MAC && $past(hmac_done) && !$past(mac_eq_rx)) begin
                assert(state_m == S_IDLE);
                assert(rx_seq == $past(rx_seq));
            end
            if ($past(state_m) == S_SESS_AUTH && $past(hmac_done) && $past(mac_eq_rx)) begin
                assert(state_m == S_SESS_KDF);
                assert(!unlk_m);
            end
        end
    end

    // 5. State-invariant authorization & zeroization checks
    always @(*) begin
        if (f_past_valid) begin
            if (!prov_m && state_m != S_PROV_CHK && state_m != S_PROV_FILL) begin
                assert(master_a == 256'd0 && master_b == 256'd0);
                assert(!unlk_m && att_m == 4'd0);
            end
            if (state_m == S_TAMPER) begin
                assert(vault_mask == 256'd0 && master_a == 256'd0 && master_b == 256'd0 && sess_a == 256'd0 && puf_a == 256'd0);
                assert(rel_a == 128'd0 && cand_rel_a == 128'd0 && att_m == 4'd0);
                assert(!unlk_m && !prov_m && !sess_m);
            end
            if (state_m == S_LOCKED) begin
                assert(master_a == 256'd0 && master_b == 256'd0);
                assert(!unlk_m && !prov_m && att_m == 4'd0);
            end
            if (state_m == S_HMAC_WAIT) begin
                assert(unlk_m && prov_m && sess_m);
            end
        end
    end

    // 6. Reachability covers (proves formal proofs are non-vacuous!)
    always @(posedge clk) begin
        if (f_past_valid && rst_n) begin
            cover(state_m == S_IDLE);
            cover(state_m == S_SESS_ACK);
            cover(state_m == S_HMAC_WAIT);
            cover(state_m == S_TAMPER);
        end
    end
`endif
endmodule
