// ============================================================================
// IronSE-05N Production Post-Quantum Encrypted-SPI Vault (`ironse05n_vault_ca3`)
// ============================================================================
// Upgrades Gold-Master `IronSE-05` with **`IronNoise-CA`**: a 256-bit
// Post-Quantum Duplex-AEAD Encrypted & Authenticated SPI Bus built directly
// on our existing 16-round zero-global-wire `IronCA-640 v3` Sponge!
//   - Closes the PCB SPI wire-sniffing gap to match TROPIC01 (Noise SPI),
//     OPTIGA Trust M (Shielded I2C), and ATECC608 (Encrypted Read/Write):
//       * ZERO plaintext `proof`, `secret`, or `K_pair` EVER touches SPI!
//       * `proof` stays 4-share masked inside silicon during decryption & auth!
//       * `secret` is XOR-encrypted with ephemeral 4-share response keystream
//         BEFORE passing through `sky130_fd_sc_hd__and2_1` unmask barriers!
//       * Single-use 128-bit 8-RO TRNG `R_chip` challenge kills SPI replay!
//       * Dual-rail MAC check (`S_MAC_CHECK`) + Spend-First ReRAM Caterpillar
//         (10 tries + 16-cell Monotonic Wipe-Epoch) + Hamming(7,4) HD>=3 FSM!
//   - 100% drop-in for Ironbond's 3-SE chain (`STM32U585 + IronSE-05N +
//     TROPIC01 + OPTIGA Trust M`) — zero single-SE-vendor SPOF!
// ============================================================================
`timescale 1ns/1ps

module ironse05n_vault_ca3 (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         tamper_alarm,
    input  wire         factory_birth_en,
    input  wire [31:0]  rand_a,
    input  wire [31:0]  rand_b,

    // 5-Wire SPI Slave interface (56-byte = 448-bit command/response frames)
    input  wire         cmd_valid,
    input  wire [7:0]   cmd_code,
    input  wire [5:0]   cmd_len,
    input  wire [447:0] cmd_arg,
    output wire         cmd_ready,

    output reg          resp_valid,
    output reg  [7:0]   resp_status,
    output reg  [5:0]   resp_len,
    output reg  [447:0] resp_data,
    input  wire         resp_ready,

    // RO-PUF interface
    output reg          puf_start,
    input  wire         puf_done,
    input  wire         puf_bit_valid,
    input  wire [7:0]   puf_pair_idx,
    input  wire         puf_bit_val,

    // BCH(255,131,18) interface
    output reg          bch_start,
    output reg          bch_mode_decode,
    output wire [254:0] bch_word_in,
    output wire [123:0] bch_syn_in,
    input  wire         bch_done,
    input  wire         bch_decode_fail,
    input  wire [4:0]   bch_err_count,
    input  wire [123:0] bch_syn_out,
    input  wire [254:0] bch_word_out,

    // Compact 128-Bit Masked Rate Interface to `ironse05_ca640_v3_d3_ed`
    output wire         ca_cmd_init,
    output wire         ca_cmd_absorb,
    output wire         ca_cmd_start,
    output wire [4:0]   ca_num_rounds,
    output wire [127:0] ca_rate_in_s0,
    output wire [127:0] ca_rate_in_s1,
    output wire [127:0] ca_rate_in_s2,
    output wire [127:0] ca_rate_in_s3,
    input  wire         ca_busy,
    input  wire         ca_done,
    input  wire [127:0] ca_rate_out_s0,
    input  wire [127:0] ca_rate_out_s1,
    input  wire [127:0] ca_rate_out_s2,
    input  wire [127:0] ca_rate_out_s3,

    // Fail-Closed Caterpillar 1T1R ReRAM PIN Counter + Monotonic Wipe-Epoch
    output reg          rr_cmd_birth,
    output reg          rr_cmd_provision,
    output reg          rr_cmd_spend,
    output reg          rr_cmd_replenish,
    output reg          rr_pin_ok_m,
    output reg          rr_pin_ok_s_n,
    input  wire         rr_ready,
    input  wire         rr_busy,
    input  wire         rr_locked,
    input  wire         rr_pin_grant,
    input  wire         rr_nvm_err,
    input  wire         rr_tamper_fault,
    input  wire [3:0]   rr_tries_avail,
    input  wire [4:0]   rr_wipe_epoch,
    input  wire [7:0]   rr_head_ptr,

    output wire         wipe_o,
    output wire         busy_o,
    output wire         locked_o,
    output wire         tamper_o
);
    // Strict Encrypted-Bus Command Set ("IS5N")
    localparam [7:0] CMD_INFO          = 8'h01,
                     CMD_ENROLL_PUF    = 8'h02,
                     CMD_LOAD_HELPER   = 8'h03,
                     CMD_LOAD_BLOB     = 8'h05, // Loads public {vault_salt(16B), pin_tag(32B)}
                     CMD_ZEROIZE       = 8'h07,
                     CMD_BIRTH_INIT    = 8'h08,
                     CMD_GET_TRNG      = 8'h09,
                     CMD_PAIR_INIT     = 8'h0A, // Factory birth ONLY (factory_birth_en==1): derives & exports K_pair once!
                     CMD_CHALLENGE     = 8'h0B, // Generates fresh 128-bit single-use TRNG R_chip
                     CMD_UNLOCK_ENC    = 8'h0C, // IronNoise-CA AEAD Unlock ({R_host, ct_proof, mac_req} -> {ct_sec, mac_resp, tries})
                     CMD_PROVISION_ENC = 8'h0D, // IronNoise-CA AEAD Provision ({R_host, ct_proof, mac_req} -> {vault_salt, pin_tag})
                     CMD_LOAD_PAIR     = 8'h0E, // Normal boot: re-derives 4-share K_pair from K_dev + pair_salt (never unmasked!)
                     CMD_SET_RESET_ENC = 8'h0F, // IronNoise-CA AEAD Bind recovery-word reset_key -> returns 32B reset_tag
                     CMD_LOAD_RESET    = 8'h10, // Normal boot: loads public 32B reset_tag (enables anti-thief wipe lock!)
                     CMD_AUTH_RESET_ENC= 8'h11; // IronNoise-CA AEAD Authenticate recovery-word reset_key to allow re-provision!

    localparam [7:0] ST_OK           = 8'h00,
                     ST_ERR_STATE    = 8'hE0,
                     ST_ERR_LOCKED   = 8'hE1,
                     ST_ERR_BAD_PIN  = 8'hE2,
                     ST_ERR_BCH      = 8'hE3,
                     ST_ERR_TAMPER   = 8'hE4,
                     ST_ERR_BAD_CMD  = 8'hE5,
                     ST_ERR_BAD_MAC  = 8'hE6;

    // 128-bit domain separation IVs for IronSE-05N (`IronCA-640 v3` 16R)
    localparam [127:0] IV_KDEV     = 128'h4952_4F4E_354E_5633_4B44_4556_0001_0001; // "IRON5NV3KDEV...."
    localparam [127:0] IV_PAIR     = 128'h4952_4F4E_354E_5633_5041_4952_0002_0002; // "IRON5NV3PAIR...."
    localparam [127:0] IV_PINT     = 128'h4952_4F4E_354E_5633_5049_4E54_0003_0003; // "IRON5NV3PINT...."
    localparam [127:0] IV_SESS     = 128'h4952_4F4E_354E_5633_5345_4352_0004_0004; // "IRON5NV3SECR...."
    localparam [127:0] IV_BUS_REQ  = 128'h4952_4F4E_354E_5633_4252_4551_0005_0005; // "IRON5NV3BREQ...."
    localparam [127:0] IV_BUS_RESP = 128'h4952_4F4E_354E_5633_4252_5350_0006_0006; // "IRON5NV3BRSP...."
    localparam [127:0] IV_RSET     = 128'h4952_4F4E_354E_5633_5253_4554_0007_0007; // "IRON5NV3RSET...."

    // Exact 7-bit Hamming(7,4) HD>=3 Vault FSM Codebook (all 16 codewords HD >= 3!)
    localparam [6:0] S_BOOT_WAIT   = 7'b0000_000, // 0
                     S_IDLE        = 7'b0001_011, // 1
                     S_PUF_SCAN    = 7'b0010_101, // 2
                     S_BCH_RUN     = 7'b0011_110, // 3
                     S_RR_BIRTH    = 7'b0100_110, // 4
                     S_RR_PROV     = 7'b0101_101, // 5
                     S_SP_INIT     = 7'b0110_011, // 6
                     S_SP_ABSORB   = 7'b0111_000, // 7
                     S_SP_PERM     = 7'b1000_111, // 8
                     S_SP_SQUEEZE  = 7'b1001_100, // 9
                     S_RR_SPEND    = 7'b1010_010, // 10
                     S_PIN_CHECK   = 7'b1011_001, // 11
                     S_RR_REPL     = 7'b1100_001, // 12
                     S_TRNG_GATHER = 7'b1101_010, // 13
                     S_MAC_CHECK   = 7'b1110_100, // 14 (IronNoise-CA dual-rail AEAD MAC gate!)
                     S_TAMPER      = 7'b1111_111; // 15

    // Exact 6-bit [6,3,3] HD>=3 Job Codebook (all 8 codewords HD >= 3!)
    localparam [5:0] JOB_KDEV      = 6'b000000,
                     JOB_PAIR      = 6'b001011,
                     JOB_BUS_REQ   = 6'b010101,
                     JOB_PROV      = 6'b100110,
                     JOB_AUTH      = 6'b011110,
                     JOB_SESS      = 6'b101101,
                     JOB_BUS_RESP  = 6'b110011,
                     JOB_RSET      = 6'b111000; // Recovery-word reset_key tag/verify (8th exact [6,3,3] codeword!)

    (* keep = "true" *) reg [6:0] st, st_inv;
    (* keep = "true" *) reg [5:0] job_q, job_inv;
    (* keep = "true" *) reg       kdev_ready_q, kdev_ready_inv;
    (* keep = "true" *) reg       pair_ready_q, pair_ready_inv;
    (* keep = "true" *) reg       prov_ready_q, prov_ready_inv;
    (* keep = "true" *) reg       chal_armed_m, chal_armed_s_n;
    (* keep = "true" *) reg       mac_ok_m,     mac_ok_s_n;
    (* keep = "true" *) reg       pin_verified_m, pin_verified_s_n;
    (* keep = "true" *) reg       reset_bound_q, reset_bound_inv;
    (* keep = "true" *) reg       reset_ok_m,    reset_ok_s_n;
    reg tamper_latched_q, enroll_mode_q, pair_export_q, trng_is_chal_q;
    reg [1:0] enc_mode_q; // 0=UNLOCK_ENC, 1=PROVISION_ENC, 2=SET_RESET_ENC, 3=AUTH_RESET_ENC

    // 4-share (d=3) Silicon Root Key K_dev, Bus Pairing Key K_pair, Masked Proof, & Secret!
    reg [255:0] kdev_s0,  kdev_s1,  kdev_s2,  kdev_s3;
    reg [255:0] kpair_s0, kpair_s1, kpair_s2, kpair_s3;
    reg [255:0] proof_s0, proof_s1, proof_s2, proof_s3; // Decrypted INSIDE 4-share domain!
    reg [255:0] sq_s0,    sq_s1,    sq_s2,    sq_s3;    // Scratch / 4-share secret / keystream

    reg [254:0] puf_word_q;
    reg [123:0] helper_syn_q;
    reg [4:0]   bch_errs_q;
    reg [127:0] pair_salt_q;
    reg [127:0] vault_salt_q;
    reg [255:0] pin_tag_q;
    reg [255:0] reset_tag_q;   // Recovery-word anti-thief re-provision lock tag!
    reg [127:0] chal_q;        // Single-use 128-bit chip TRNG challenge R_chip
    reg [63:0]  rhost_q;       // Host 64-bit nonce R_host
    reg [7:0]   enc_cmd_q;     // Bound command opcode (0x0C or 0x0D)
    reg [255:0] ct_buf_q;      // Incoming ct_proof OR outgoing ct_secret (ALWAYS ciphertext!)
    reg [127:0] mac_req_q;     // Incoming 128-bit request MAC

    reg [3:0]   blk_idx;       // Duplex absorb/squeeze sub-step counter
    reg [2:0]   trng_cnt;
    reg [1:0]   mask_cyc;
    reg [127:0] m1_q, m2_q, m3_q;

    assign ca_num_rounds = 5'd16;
    assign bch_word_in   = puf_word_q;
    assign bch_syn_in    = helper_syn_q;

    wire st_valid = (st == S_BOOT_WAIT) || (st == S_IDLE)      || (st == S_PUF_SCAN)    ||
                    (st == S_BCH_RUN)   || (st == S_RR_BIRTH)  || (st == S_RR_PROV)     ||
                    (st == S_SP_INIT)   || (st == S_SP_ABSORB) || (st == S_SP_PERM)     ||
                    (st == S_SP_SQUEEZE)|| (st == S_RR_SPEND)  || (st == S_PIN_CHECK)   ||
                    (st == S_RR_REPL)   || (st == S_TRNG_GATHER)|| (st == S_MAC_CHECK)  ||
                    (st == S_TAMPER);
    wire job_valid = (job_q == JOB_KDEV)    || (job_q == JOB_PAIR) || (job_q == JOB_BUS_REQ) ||
                     (job_q == JOB_PROV)    || (job_q == JOB_AUTH) || (job_q == JOB_SESS)    ||
                     (job_q == JOB_BUS_RESP)|| (job_q == JOB_RSET);

    wire vault_fsm_fault = (st != ~st_inv) || (job_q != ~job_inv) ||
                           (kdev_ready_q != ~kdev_ready_inv) ||
                           (pair_ready_q != ~pair_ready_inv) ||
                           (prov_ready_q != ~prov_ready_inv) ||
                           (reset_bound_q != ~reset_bound_inv) ||
                           (chal_armed_m == chal_armed_s_n)  ||
                           (mac_ok_m == mac_ok_s_n)          ||
                           (pin_verified_m == pin_verified_s_n) ||
                           (reset_ok_m == reset_ok_s_n)      ||
                           !st_valid || !job_valid;

    wire any_tamper  = tamper_alarm | rr_tamper_fault | vault_fsm_fault;
    reg  wipe_q;
    assign tamper_o  = tamper_latched_q | any_tamper;
    // R3-H1 FIX (Codex + Claude Code): Drive `wipe_o` from a glitch-free single-FF
    // registered `wipe_q` so `ca_fault_alarm` cannot combinationally async-reset
    // `u_ca640_v3` before `posedge clk` latches `tamper_latched_q <= 1`, and FSM
    // state-bit transition skew on `st != ~st_inv` can never glitch async resets!
    assign wipe_o    = wipe_q;
    assign busy_o    = (st != S_IDLE) && (st != S_TAMPER);
    // C2 FIX: All 16 provisioned epochs (1..16) are usable vaults! Only re-provisioning #17 (epoch>=16) is blocked.
    assign locked_o  = rr_locked | tamper_o;
    // M3 FIX: Keep cmd_ready active in S_TAMPER so host gets crisp ST_ERR_TAMPER (0xE4) instead of hanging!
    assign cmd_ready = (((st == S_IDLE) && !any_tamper) || (st == S_TAMPER)) && !resp_ready;

    wire [127:0] iv_pint_ep  = IV_PINT     ^ {123'd0, rr_wipe_epoch};
    wire [127:0] iv_sess_ep  = IV_SESS     ^ {123'd0, rr_wipe_epoch};
    wire [127:0] iv_breq_ep  = IV_BUS_REQ  ^ {123'd0, rr_wipe_epoch};
    wire [127:0] iv_brsp_ep  = IV_BUS_RESP ^ {123'd0, rr_wipe_epoch};

    // Combinational Sponge Input Block Mux (100% 4-share masked for ALL secrets!)
    //   JOB_KDEV:     blks 0..2 -> squeeze hi, lo -> kdev_s0..s3
    //   JOB_PAIR:     blks 0..3 (IV_PAIR, K_dev_hi, K_dev_lo, pair_salt) -> squeeze hi, lo -> kpair_s0..s3
    //   JOB_BUS_REQ:  blks 0..4 (IV_BREQ^ep, K_pair_hi, K_pair_lo, R_chip, {R_host,cmd})
    //                   -> squeeze ks_hi (at blk 4 done), start -> squeeze ks_lo (at blk 5 done)
    //                   -> absorb ct_proof_hi (blk 6), ct_proof_lo (blk 7) -> mac_exp in rate_out!
    //   JOB_PROV/AUTH/SESS: blks 0..5 (IV^ep, K_dev_hi, K_dev_lo, proof_hi(4sh), proof_lo(4sh), vault_salt)
    //                   -> squeeze hi, lo
    //   JOB_BUS_RESP: blks 0..4 (IV_BRSP^ep, K_pair_hi, K_pair_lo, R_chip, {R_host,48'd0,tries,cmd})
    //                   -> squeeze ks_resp_hi (at blk 4 done -> encrypts sq[255:128] into ct_buf[255:128]!)
    //                   -> start -> squeeze ks_resp_lo (at blk 5 done -> encrypts sq[127:0] into ct_buf[127:0]!)
    //                   -> absorb ct_sec_hi (blk 6), ct_sec_lo (blk 7) -> mac_resp in rate_out!
    reg         cur_is_4sh;
    reg [127:0] cur_pub_blk;
    reg [127:0] cur_s0, cur_s1, cur_s2, cur_s3;

    always @(*) begin
        cur_is_4sh = 1'b0; cur_pub_blk = 128'd0;
        cur_s0 = 128'd0; cur_s1 = 128'd0; cur_s2 = 128'd0; cur_s3 = 128'd0;
        case (job_q)
            JOB_KDEV: begin
                case (blk_idx)
                    4'd0: cur_pub_blk = IV_KDEV;
                    4'd1: cur_pub_blk = puf_word_q[254:127];
                    default: cur_pub_blk = {puf_word_q[126:0], 1'b1};
                endcase
            end
            JOB_PAIR: begin
                case (blk_idx)
                    4'd0: cur_pub_blk = IV_PAIR;
                    4'd1: begin cur_is_4sh = 1'b1; cur_s0 = kdev_s0[255:128]; cur_s1 = kdev_s1[255:128]; cur_s2 = kdev_s2[255:128]; cur_s3 = kdev_s3[255:128]; end
                    4'd2: begin cur_is_4sh = 1'b1; cur_s0 = kdev_s0[127:0];   cur_s1 = kdev_s1[127:0];   cur_s2 = kdev_s2[127:0];   cur_s3 = kdev_s3[127:0];   end
                    default: cur_pub_blk = pair_salt_q;
                endcase
            end
            JOB_BUS_REQ, JOB_BUS_RESP: begin
                case (blk_idx)
                    4'd0: cur_pub_blk = (job_q == JOB_BUS_REQ) ? iv_breq_ep : iv_brsp_ep;
                    4'd1: begin cur_is_4sh = 1'b1; cur_s0 = kpair_s0[255:128]; cur_s1 = kpair_s1[255:128]; cur_s2 = kpair_s2[255:128]; cur_s3 = kpair_s3[255:128]; end
                    4'd2: begin cur_is_4sh = 1'b1; cur_s0 = kpair_s0[127:0];   cur_s1 = kpair_s1[127:0];   cur_s2 = kpair_s2[127:0];   cur_s3 = kpair_s3[127:0];   end
                    4'd3: cur_pub_blk = chal_q;
                    4'd4: cur_pub_blk = (job_q == JOB_BUS_RESP)
                                        ? {rhost_q, 48'd0, 4'd0, rr_tries_avail, enc_cmd_q}
                                        : {rhost_q, 56'd0, enc_cmd_q};
                    4'd6: cur_pub_blk = ct_buf_q[255:128];
                    default: cur_pub_blk = ct_buf_q[127:0]; // blk 7
                endcase
            end
            default: begin // JOB_PROV, JOB_AUTH, JOB_SESS, JOB_RSET
                case (blk_idx)
                    4'd0: cur_pub_blk = (job_q == JOB_SESS) ? iv_sess_ep :
                                        (job_q == JOB_RSET) ? IV_RSET    : iv_pint_ep;
                    4'd1: begin cur_is_4sh = 1'b1; cur_s0 = kdev_s0[255:128];  cur_s1 = kdev_s1[255:128];  cur_s2 = kdev_s2[255:128];  cur_s3 = kdev_s3[255:128];  end
                    4'd2: begin cur_is_4sh = 1'b1; cur_s0 = kdev_s0[127:0];    cur_s1 = kdev_s1[127:0];    cur_s2 = kdev_s2[127:0];    cur_s3 = kdev_s3[127:0];    end
                    4'd3: begin cur_is_4sh = 1'b1; cur_s0 = proof_s0[255:128]; cur_s1 = proof_s1[255:128]; cur_s2 = proof_s2[255:128]; cur_s3 = proof_s3[255:128]; end
                    4'd4: begin cur_is_4sh = 1'b1; cur_s0 = proof_s0[127:0];   cur_s1 = proof_s1[127:0];   cur_s2 = proof_s2[127:0];   cur_s3 = proof_s3[127:0];   end
                    default: cur_pub_blk = (job_q == JOB_RSET) ? pair_salt_q : vault_salt_q;
                endcase
            end
        endcase
    end

    wire is_duplex_job = (job_q == JOB_BUS_REQ) || (job_q == JOB_BUS_RESP);
    wire [3:0] std_last_abs = (job_q == JOB_KDEV) ? 4'd2 :
                              (job_q == JOB_PAIR) ? 4'd3 : 4'd5;

    wire [127:0] m3_abs_w = {rand_a, m3_q[127:32]};
    assign ca_cmd_init   = (st == S_SP_INIT)   && !any_tamper;
    assign ca_cmd_absorb = (st == S_SP_ABSORB) && (mask_cyc == 2'd2) && !(is_duplex_job && blk_idx == 4'd5) && !any_tamper;
    assign ca_cmd_start  = (((st == S_SP_ABSORB) && (mask_cyc == 2'd2) && is_duplex_job && (blk_idx == 4'd5)) ||
                            ((st == S_SP_PERM)   && ca_done && !is_duplex_job && (blk_idx == std_last_abs))) && !any_tamper;

    assign ca_rate_in_s0 = cur_is_4sh ? cur_s0 : (cur_pub_blk ^ m1_q ^ m2_q ^ m3_abs_w);
    assign ca_rate_in_s1 = cur_is_4sh ? cur_s1 : m1_q;
    assign ca_rate_in_s2 = cur_is_4sh ? cur_s2 : m2_q;
    assign ca_rate_in_s3 = cur_is_4sh ? cur_s3 : m3_abs_w;

    // ------------------------------------------------------------------------
    // HARD-CELL Transistor-Level `sky130_fd_sc_hd__and2_1` Unmask Barriers!
    //   1. `ct_sec` barrier: ONLY unmasks `sec_s0..s3 ^ ks_resp_s0..s3` (CIPHERTEXT!)
    //      during `JOB_BUS_RESP` when `pin_verified_m && !pin_verified_s_n && mac_ok_m && !mac_ok_s_n`!
    //   2. `pub_out` barrier: ONLY unmasks public `pin_tag`, `mac_resp`, or one-time
    //      factory-birth `K_pair` (`factory_birth_en == 1`)!
    //   3. `cmp` barrier: ONLY unmasks inside `S_PIN_CHECK` or `S_MAC_CHECK`!
    // ------------------------------------------------------------------------
    wire ct_hi_en = (st == S_SP_PERM) && ca_done && !any_tamper &&
                    (job_q == JOB_BUS_RESP) && (blk_idx == 4'd4) &&
                    pin_verified_m && !pin_verified_s_n && mac_ok_m && !mac_ok_s_n;
    wire ct_lo_en = (st == S_SP_PERM) && ca_done && !any_tamper &&
                    (job_q == JOB_BUS_RESP) && (blk_idx == 4'd5) &&
                    pin_verified_m && !pin_verified_s_n && mac_ok_m && !mac_ok_s_n;
    wire ct_en    = ct_hi_en || ct_lo_en;

    // In-domain 4-share encryption: sec_half ^ ks_resp_half BEFORE AND-clamp!
    wire [127:0] enc_in_s0 = (ct_hi_en ? sq_s0[255:128] : sq_s0[127:0]) ^ ca_rate_out_s0;
    wire [127:0] enc_in_s1 = (ct_hi_en ? sq_s1[255:128] : sq_s1[127:0]) ^ ca_rate_out_s1;
    wire [127:0] enc_in_s2 = (ct_hi_en ? sq_s2[255:128] : sq_s2[127:0]) ^ ca_rate_out_s2;
    wire [127:0] enc_in_s3 = (ct_hi_en ? sq_s3[255:128] : sq_s3[127:0]) ^ ca_rate_out_s3;

    wire [127:0] ct_cl_s0, ct_cl_s1, ct_cl_s2, ct_cl_s3;
    genvar gct;
    generate
        for (gct = 0; gct < 128; gct = gct + 1) begin : gen_ct_clamp
`ifdef SKY130_ASIC
            (* keep = "true", dont_touch = "true" *) sky130_fd_sc_hd__and2_1 u_ct0 (.A(enc_in_s0[gct]), .B(ct_en), .X(ct_cl_s0[gct]));
            (* keep = "true", dont_touch = "true" *) sky130_fd_sc_hd__and2_1 u_ct1 (.A(enc_in_s1[gct]), .B(ct_en), .X(ct_cl_s1[gct]));
            (* keep = "true", dont_touch = "true" *) sky130_fd_sc_hd__and2_1 u_ct2 (.A(enc_in_s2[gct]), .B(ct_en), .X(ct_cl_s2[gct]));
            (* keep = "true", dont_touch = "true" *) sky130_fd_sc_hd__and2_1 u_ct3 (.A(enc_in_s3[gct]), .B(ct_en), .X(ct_cl_s3[gct]));
`else
            assign ct_cl_s0[gct] = enc_in_s0[gct] & ct_en;
            assign ct_cl_s1[gct] = enc_in_s1[gct] & ct_en;
            assign ct_cl_s2[gct] = enc_in_s2[gct] & ct_en;
            assign ct_cl_s3[gct] = enc_in_s3[gct] & ct_en;
`endif
        end
    endgenerate
    wire [127:0] ct_half_pub = ct_cl_s0 ^ ct_cl_s1 ^ ct_cl_s2 ^ ct_cl_s3;

    // Public Tag / Factory-Birth Export Barrier
    wire pub_unmask_en = !any_tamper && ca_done && (
        ((st == S_SP_SQUEEZE) && (job_q == JOB_PROV)) ||
        ((st == S_SP_SQUEEZE) && (job_q == JOB_RSET) && (enc_mode_q == 2'd2)) ||
        ((st == S_SP_SQUEEZE) && (job_q == JOB_PAIR) && pair_export_q && factory_birth_en) ||
        ((st == S_SP_PERM)    && (job_q == JOB_BUS_RESP) && (blk_idx == 4'd7) &&
         pin_verified_m && !pin_verified_s_n && mac_ok_m && !mac_ok_s_n)
    );
    wire [127:0] exp_hi_s0, exp_hi_s1, exp_hi_s2, exp_hi_s3;
    wire [127:0] exp_lo_s0, exp_lo_s1, exp_lo_s2, exp_lo_s3;
    genvar ge;
    generate
        for (ge = 0; ge < 128; ge = ge + 1) begin : gen_exp_clamp
`ifdef SKY130_ASIC
            (* keep = "true", dont_touch = "true" *) sky130_fd_sc_hd__and2_1 u_eh0 (.A(sq_s0[128+ge]),     .B(pub_unmask_en), .X(exp_hi_s0[ge]));
            (* keep = "true", dont_touch = "true" *) sky130_fd_sc_hd__and2_1 u_eh1 (.A(sq_s1[128+ge]),     .B(pub_unmask_en), .X(exp_hi_s1[ge]));
            (* keep = "true", dont_touch = "true" *) sky130_fd_sc_hd__and2_1 u_eh2 (.A(sq_s2[128+ge]),     .B(pub_unmask_en), .X(exp_hi_s2[ge]));
            (* keep = "true", dont_touch = "true" *) sky130_fd_sc_hd__and2_1 u_eh3 (.A(sq_s3[128+ge]),     .B(pub_unmask_en), .X(exp_hi_s3[ge]));
            (* keep = "true", dont_touch = "true" *) sky130_fd_sc_hd__and2_1 u_el0 (.A(ca_rate_out_s0[ge]),.B(pub_unmask_en), .X(exp_lo_s0[ge]));
            (* keep = "true", dont_touch = "true" *) sky130_fd_sc_hd__and2_1 u_el1 (.A(ca_rate_out_s1[ge]),.B(pub_unmask_en), .X(exp_lo_s1[ge]));
            (* keep = "true", dont_touch = "true" *) sky130_fd_sc_hd__and2_1 u_el2 (.A(ca_rate_out_s2[ge]),.B(pub_unmask_en), .X(exp_lo_s2[ge]));
            (* keep = "true", dont_touch = "true" *) sky130_fd_sc_hd__and2_1 u_el3 (.A(ca_rate_out_s3[ge]),.B(pub_unmask_en), .X(exp_lo_s3[ge]));
`else
            assign exp_hi_s0[ge] = sq_s0[128+ge] & pub_unmask_en;
            assign exp_hi_s1[ge] = sq_s1[128+ge] & pub_unmask_en;
            assign exp_hi_s2[ge] = sq_s2[128+ge] & pub_unmask_en;
            assign exp_hi_s3[ge] = sq_s3[128+ge] & pub_unmask_en;
            assign exp_lo_s0[ge] = ca_rate_out_s0[ge] & pub_unmask_en;
            assign exp_lo_s1[ge] = ca_rate_out_s1[ge] & pub_unmask_en;
            assign exp_lo_s2[ge] = ca_rate_out_s2[ge] & pub_unmask_en;
            assign exp_lo_s3[ge] = ca_rate_out_s3[ge] & pub_unmask_en;
`endif
        end
    endgenerate
    wire [127:0] exp_hi_pub = exp_hi_s0 ^ exp_hi_s1 ^ exp_hi_s2 ^ exp_hi_s3;
    wire [127:0] exp_lo_pub = exp_lo_s0 ^ exp_lo_s1 ^ exp_lo_s2 ^ exp_lo_s3;

    // Shared Hard-Cell AND-Clamp Barrier for Dual-Rail PIN/Reset Compare (`S_PIN_CHECK`) & MAC Compare (`S_MAC_CHECK`)!
    wire pin_cmp_en  = (st == S_PIN_CHECK) && (job_q == JOB_AUTH)    && !any_tamper;
    wire rset_cmp_en = (st == S_PIN_CHECK) && (job_q == JOB_RSET)    && !any_tamper;
    wire mac_cmp_en  = (st == S_MAC_CHECK) && (job_q == JOB_BUS_REQ) && !any_tamper;
    wire cmp_en      = pin_cmp_en || rset_cmp_en || mac_cmp_en;
    wire [255:0] cmp_s0, cmp_s1, cmp_s2, cmp_s3;
    genvar gc;
    generate
        for (gc = 0; gc < 256; gc = gc + 1) begin : gen_cmp_clamp
`ifdef SKY130_ASIC
            (* keep = "true", dont_touch = "true" *) sky130_fd_sc_hd__and2_1 u_cm0 (.A(sq_s0[gc]), .B(cmp_en), .X(cmp_s0[gc]));
            (* keep = "true", dont_touch = "true" *) sky130_fd_sc_hd__and2_1 u_cm1 (.A(sq_s1[gc]), .B(cmp_en), .X(cmp_s1[gc]));
            (* keep = "true", dont_touch = "true" *) sky130_fd_sc_hd__and2_1 u_cm2 (.A(sq_s2[gc]), .B(cmp_en), .X(cmp_s2[gc]));
            (* keep = "true", dont_touch = "true" *) sky130_fd_sc_hd__and2_1 u_cm3 (.A(sq_s3[gc]), .B(cmp_en), .X(cmp_s3[gc]));
`else
            assign cmp_s0[gc] = sq_s0[gc] & cmp_en;
            assign cmp_s1[gc] = sq_s1[gc] & cmp_en;
            assign cmp_s2[gc] = sq_s2[gc] & cmp_en;
            assign cmp_s3[gc] = sq_s3[gc] & cmp_en;
`endif
        end
    endgenerate
    wire [255:0] cmp_ref_tag = rset_cmp_en ? reset_tag_q : pin_tag_q;
    wire [255:0] diff_pin_p  = (cmp_s0 ^ cmp_ref_tag) ^ cmp_s1 ^ cmp_s2 ^ cmp_s3;
    wire [255:0] diff_pin_n  = ~(cmp_s0 ^ cmp_s1 ^ cmp_s2 ^ cmp_s3) ^ (~cmp_ref_tag);
    wire         pin_eq_pos   = pin_cmp_en  & (diff_pin_p == 256'd0) & prov_ready_q  & kdev_ready_q & mac_ok_m & !mac_ok_s_n & !tamper_latched_q;
    wire         pin_eq_neg_n = ~(pin_cmp_en  & (diff_pin_n == 256'd0) & prov_ready_q  & kdev_ready_q & mac_ok_m & !mac_ok_s_n & !tamper_latched_q);
    wire         rset_eq_pos   = rset_cmp_en & (diff_pin_p == 256'd0) & reset_bound_q & kdev_ready_q & mac_ok_m & !mac_ok_s_n & !tamper_latched_q;
    wire         rset_eq_neg_n = ~(rset_cmp_en & (diff_pin_n == 256'd0) & reset_bound_q & kdev_ready_q & mac_ok_m & !mac_ok_s_n & !tamper_latched_q);

    wire [127:0] diff_mac_p = (cmp_s0[127:0] ^ mac_req_q) ^ cmp_s1[127:0] ^ cmp_s2[127:0] ^ cmp_s3[127:0];
    wire [127:0] diff_mac_n = ~(cmp_s0[127:0] ^ cmp_s1[127:0] ^ cmp_s2[127:0] ^ cmp_s3[127:0]) ^ (~mac_req_q);
    wire         mac_eq_pos   = mac_cmp_en & (diff_mac_p == 128'd0) & pair_ready_q & kdev_ready_q & !tamper_latched_q;
    wire         mac_eq_neg_n = ~(mac_cmp_en & (diff_mac_n == 128'd0) & pair_ready_q & kdev_ready_q & !tamper_latched_q);

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            st <= S_BOOT_WAIT; st_inv <= ~S_BOOT_WAIT;
            job_q <= JOB_KDEV; job_inv <= ~JOB_KDEV;
            kdev_ready_q <= 0; kdev_ready_inv <= 1;
            pair_ready_q <= 0; pair_ready_inv <= 1;
            prov_ready_q <= 0; prov_ready_inv <= 1;
            chal_armed_m <= 0; chal_armed_s_n <= 1;
            mac_ok_m <= 0;     mac_ok_s_n <= 1;
            pin_verified_m <= 0; pin_verified_s_n <= 1;
            reset_bound_q <= 0; reset_bound_inv <= 1;
            reset_ok_m <= 0;   reset_ok_s_n <= 1;
            tamper_latched_q <= 0; wipe_q <= 0; enroll_mode_q <= 0; pair_export_q <= 0; enc_mode_q <= 2'd0; trng_is_chal_q <= 0;
            kdev_s0 <= 0; kdev_s1 <= 0; kdev_s2 <= 0; kdev_s3 <= 0;
            kpair_s0 <= 0; kpair_s1 <= 0; kpair_s2 <= 0; kpair_s3 <= 0;
            proof_s0 <= 0; proof_s1 <= 0; proof_s2 <= 0; proof_s3 <= 0;
            sq_s0 <= 0; sq_s1 <= 0; sq_s2 <= 0; sq_s3 <= 0;
            puf_word_q <= 0; helper_syn_q <= 0; bch_errs_q <= 0;
            pair_salt_q <= 0; vault_salt_q <= 0; pin_tag_q <= 0; reset_tag_q <= 0;
            chal_q <= 0; rhost_q <= 0; enc_cmd_q <= 0; ct_buf_q <= 0; mac_req_q <= 0;
            blk_idx <= 0; trng_cnt <= 0; mask_cyc <= 0; m1_q <= 0; m2_q <= 0; m3_q <= 0;
            resp_valid <= 0; resp_status <= 0; resp_len <= 0; resp_data <= 0;
            puf_start <= 0; bch_start <= 0; bch_mode_decode <= 0;
            rr_cmd_birth <= 0; rr_cmd_provision <= 0; rr_cmd_spend <= 0; rr_cmd_replenish <= 0;
            rr_pin_ok_m <= 0; rr_pin_ok_s_n <= 1;
        end else begin
            resp_valid <= 0; puf_start <= 0; bch_start <= 0;
            rr_cmd_birth <= 0; rr_cmd_provision <= 0; rr_cmd_spend <= 0; rr_cmd_replenish <= 0;

            if (any_tamper && st != S_TAMPER) begin
                tamper_latched_q <= 1;
                wipe_q           <= 1;
                kdev_ready_q <= 0; kdev_ready_inv <= 1;
                pair_ready_q <= 0; pair_ready_inv <= 1;
                prov_ready_q <= 0; prov_ready_inv <= 1;
                chal_armed_m <= 0; chal_armed_s_n <= 1;
                mac_ok_m <= 0;     mac_ok_s_n <= 1;
                pin_verified_m <= 0; pin_verified_s_n <= 1;
                reset_bound_q <= 0; reset_bound_inv <= 1;
                reset_ok_m <= 0;   reset_ok_s_n <= 1;
                kdev_s0 <= 0; kdev_s1 <= 0; kdev_s2 <= 0; kdev_s3 <= 0;
                kpair_s0 <= 0; kpair_s1 <= 0; kpair_s2 <= 0; kpair_s3 <= 0;
                proof_s0 <= 0; proof_s1 <= 0; proof_s2 <= 0; proof_s3 <= 0;
                sq_s0 <= 0; sq_s1 <= 0; sq_s2 <= 0; sq_s3 <= 0;
                puf_word_q <= 0; pin_tag_q <= 0; vault_salt_q <= 0; chal_q <= 0; ct_buf_q <= 0;
                rr_pin_ok_m <= 0; rr_pin_ok_s_n <= 1;
                st <= S_TAMPER; st_inv <= ~S_TAMPER;
            end else begin
                case (st)
                    S_BOOT_WAIT: if (rr_ready) begin st <= S_IDLE; st_inv <= ~S_IDLE; end

                    S_IDLE: begin
                        rr_pin_ok_m <= 0; rr_pin_ok_s_n <= 1;
                        pin_verified_m <= 0; pin_verified_s_n <= 1;
                        mac_ok_m <= 0; mac_ok_s_n <= 1;
                        if (cmd_valid) begin
                            case (cmd_code)
                                CMD_INFO: begin
                                    if (cmd_len != 6'd0) begin
                                        resp_valid <= 1; resp_status <= ST_ERR_BAD_CMD; resp_len <= 0;
                                    end else begin
                                        resp_valid  <= 1;
                                        resp_status <= ST_OK;
                                        resp_len    <= 6'd9;
                                        resp_data   <= {
                                            32'h4953_354E, // "IS5N" (IronSE-05N IronNoise-CA!)
                                            {2'd0, chal_armed_m, pair_ready_q, tamper_latched_q, rr_locked, prov_ready_q, kdev_ready_q},
                                            {4'd0, rr_tries_avail},
                                            {3'd0, rr_wipe_epoch},
                                            rr_head_ptr,
                                            {3'd0, bch_errs_q},
                                            376'd0
                                        };
                                    end
                                end
                                CMD_BIRTH_INIT: begin
                                    if (!factory_birth_en) begin
                                        resp_valid <= 1; resp_status <= ST_ERR_LOCKED; resp_len <= 0;
                                    end else if (cmd_len != 6'd0) begin
                                        resp_valid <= 1; resp_status <= ST_ERR_BAD_CMD; resp_len <= 0;
                                    end else begin
                                        rr_cmd_birth <= 1;
                                        st <= S_RR_BIRTH; st_inv <= ~S_RR_BIRTH;
                                    end
                                end
                                CMD_ENROLL_PUF: begin
                                    if (cmd_len != 6'd0) begin
                                        resp_valid <= 1; resp_status <= ST_ERR_BAD_CMD; resp_len <= 0;
                                    end else begin
                                        enroll_mode_q <= 1; puf_word_q <= 0; puf_start <= 1;
                                        st <= S_PUF_SCAN; st_inv <= ~S_PUF_SCAN;
                                    end
                                end
                                CMD_LOAD_HELPER: begin
                                    if (cmd_len != 6'd16) begin
                                        resp_valid <= 1; resp_status <= ST_ERR_BAD_CMD; resp_len <= 0;
                                    end else begin
                                        enroll_mode_q <= 0; helper_syn_q <= cmd_arg[443:320];
                                        puf_word_q <= 0; puf_start <= 1;
                                        st <= S_PUF_SCAN; st_inv <= ~S_PUF_SCAN;
                                    end
                                end
                                CMD_PAIR_INIT: begin
                                    // Factory birth ONLY! Derives 4-share K_pair & returns it ONCE for STM32 DHUK wrap!
                                    if (!factory_birth_en) begin
                                        resp_valid <= 1; resp_status <= ST_ERR_LOCKED; resp_len <= 0;
                                    end else if (!kdev_ready_q || cmd_len != 6'd16) begin
                                        resp_valid <= 1; resp_status <= ST_ERR_STATE; resp_len <= 0;
                                    end else begin
                                        pair_salt_q <= cmd_arg[447:320];
                                        pair_export_q <= 1'b1;
                                        job_q <= JOB_PAIR; job_inv <= ~JOB_PAIR;
                                        st <= S_SP_INIT; st_inv <= ~S_SP_INIT;
                                    end
                                end
                                CMD_LOAD_PAIR: begin
                                    // Normal boot: re-derives 4-share K_pair internally (NEVER unmasked!)
                                    if (!kdev_ready_q || cmd_len != 6'd16) begin
                                        resp_valid <= 1; resp_status <= ST_ERR_STATE; resp_len <= 0;
                                    end else begin
                                        pair_salt_q <= cmd_arg[447:320];
                                        pair_export_q <= 1'b0;
                                        job_q <= JOB_PAIR; job_inv <= ~JOB_PAIR;
                                        st <= S_SP_INIT; st_inv <= ~S_SP_INIT;
                                    end
                                end
                                CMD_LOAD_BLOB: begin
                                    if (!kdev_ready_q || cmd_len != 6'd48) begin
                                        resp_valid <= 1; resp_status <= ST_ERR_STATE; resp_len <= 0;
                                    end else begin
                                        vault_salt_q <= cmd_arg[447:320]; pin_tag_q <= cmd_arg[319:64];
                                        prov_ready_q <= 1; prov_ready_inv <= 0;
                                        resp_valid <= 1; resp_status <= ST_OK; resp_len <= 0;
                                    end
                                end
                                CMD_CHALLENGE: begin
                                    if (!pair_ready_q || cmd_len != 6'd0) begin
                                        resp_valid <= 1; resp_status <= (cmd_len != 6'd0) ? ST_ERR_BAD_CMD : ST_ERR_STATE; resp_len <= 0;
                                    end else begin
                                        trng_cnt <= 3'd0; trng_is_chal_q <= 1'b1;
                                        resp_data <= 448'd0;
                                        st <= S_TRNG_GATHER; st_inv <= ~S_TRNG_GATHER;
                                    end
                                end
                                CMD_GET_TRNG: begin
                                    if (cmd_len != 6'd0) begin
                                        resp_valid <= 1; resp_status <= ST_ERR_BAD_CMD; resp_len <= 0;
                                    end else begin
                                        trng_cnt <= 3'd0; trng_is_chal_q <= 1'b0;
                                        resp_data <= 448'd0;
                                        st <= S_TRNG_GATHER; st_inv <= ~S_TRNG_GATHER;
                                    end
                                end
                                CMD_PROVISION_ENC: begin
                                    // 56B = {R_host(8B), ct_proof(32B), mac_req(16B)}
                                    // Anti-thief recovery-word gate: if already provisioned (epoch>=1) & reset_bound,
                                    // MUST have armed dual-rail `reset_ok_m && !reset_ok_s_n` via CMD_AUTH_RESET_ENC!
                                    if (!kdev_ready_q || !pair_ready_q || !chal_armed_m || chal_armed_s_n || cmd_len != 6'd56) begin
                                        chal_armed_m <= 0; chal_armed_s_n <= 1;
                                        resp_valid <= 1; resp_status <= ST_ERR_STATE; resp_len <= 0;
                                    end else if (rr_wipe_epoch >= 5'd16 || ((rr_wipe_epoch >= 5'd1) && reset_bound_q && (!reset_ok_m || reset_ok_s_n))) begin
                                        chal_armed_m <= 0; chal_armed_s_n <= 1;
                                        resp_valid <= 1; resp_status <= ST_ERR_LOCKED; resp_len <= 0;
                                    end else begin
                                        chal_armed_m <= 0; chal_armed_s_n <= 1;
                                        rhost_q   <= cmd_arg[447:384];
                                        ct_buf_q  <= cmd_arg[383:128];
                                        mac_req_q <= cmd_arg[127:0];
                                        enc_cmd_q <= CMD_PROVISION_ENC;
                                        enc_mode_q <= 2'd1;
                                        job_q <= JOB_BUS_REQ; job_inv <= ~JOB_BUS_REQ;
                                        st <= S_SP_INIT; st_inv <= ~S_SP_INIT;
                                    end
                                end
                                CMD_SET_RESET_ENC: begin
                                    // Bind recovery-word reset_key (allowed when !reset_bound_q OR after CMD_AUTH_RESET_ENC!)
                                    if (!kdev_ready_q || !pair_ready_q || !chal_armed_m || chal_armed_s_n || cmd_len != 6'd56) begin
                                        chal_armed_m <= 0; chal_armed_s_n <= 1;
                                        resp_valid <= 1; resp_status <= ST_ERR_STATE; resp_len <= 0;
                                    end else if (reset_bound_q && (!reset_ok_m || reset_ok_s_n)) begin
                                        chal_armed_m <= 0; chal_armed_s_n <= 1;
                                        resp_valid <= 1; resp_status <= ST_ERR_LOCKED; resp_len <= 0;
                                    end else begin
                                        chal_armed_m <= 0; chal_armed_s_n <= 1;
                                        rhost_q   <= cmd_arg[447:384];
                                        ct_buf_q  <= cmd_arg[383:128];
                                        mac_req_q <= cmd_arg[127:0];
                                        enc_cmd_q <= CMD_SET_RESET_ENC;
                                        enc_mode_q <= 2'd2;
                                        job_q <= JOB_BUS_REQ; job_inv <= ~JOB_BUS_REQ;
                                        st <= S_SP_INIT; st_inv <= ~S_SP_INIT;
                                    end
                                end
                                CMD_LOAD_RESET: begin
                                    if (!kdev_ready_q || cmd_len != 6'd32) begin
                                        resp_valid <= 1; resp_status <= ST_ERR_STATE; resp_len <= 0;
                                    end else begin
                                        reset_tag_q <= cmd_arg[447:192];
                                        reset_bound_q <= 1; reset_bound_inv <= 0;
                                        reset_ok_m <= 0; reset_ok_s_n <= 1;
                                        resp_valid <= 1; resp_status <= ST_OK; resp_len <= 0;
                                    end
                                end
                                CMD_AUTH_RESET_ENC: begin
                                    if (!kdev_ready_q || !pair_ready_q || !reset_bound_q || !chal_armed_m || chal_armed_s_n || cmd_len != 6'd56) begin
                                        chal_armed_m <= 0; chal_armed_s_n <= 1;
                                        resp_valid <= 1; resp_status <= ST_ERR_STATE; resp_len <= 0;
                                    end else begin
                                        chal_armed_m <= 0; chal_armed_s_n <= 1;
                                        rhost_q   <= cmd_arg[447:384];
                                        ct_buf_q  <= cmd_arg[383:128];
                                        mac_req_q <= cmd_arg[127:0];
                                        enc_cmd_q <= CMD_AUTH_RESET_ENC;
                                        enc_mode_q <= 2'd3;
                                        job_q <= JOB_BUS_REQ; job_inv <= ~JOB_BUS_REQ;
                                        st <= S_SP_INIT; st_inv <= ~S_SP_INIT;
                                    end
                                end
                                CMD_UNLOCK_ENC: begin
                                    // 56B = {R_host(8B), ct_proof(32B), mac_req(16B)}
                                    // C2 FIX: Epochs 1..16 are ALL unlockable; only rr_locked or tries==0 blocks unlock!
                                    if (!kdev_ready_q || !pair_ready_q || !prov_ready_q || !chal_armed_m || chal_armed_s_n || cmd_len != 6'd56) begin
                                        chal_armed_m <= 0; chal_armed_s_n <= 1;
                                        resp_valid <= 1; resp_status <= ST_ERR_STATE; resp_len <= 0;
                                    end else if (rr_locked || rr_tries_avail == 4'd0) begin
                                        chal_armed_m <= 0; chal_armed_s_n <= 1;
                                        resp_valid <= 1; resp_status <= ST_ERR_LOCKED; resp_len <= 6'd1;
                                        resp_data <= {4'd0, rr_tries_avail, 440'd0};
                                    end else begin
                                        chal_armed_m <= 0; chal_armed_s_n <= 1; // Single-use challenge consumed!
                                        rhost_q   <= cmd_arg[447:384];
                                        ct_buf_q  <= cmd_arg[383:128];
                                        mac_req_q <= cmd_arg[127:0];
                                        enc_cmd_q <= CMD_UNLOCK_ENC;
                                        enc_mode_q <= 2'd0;
                                        job_q <= JOB_BUS_REQ; job_inv <= ~JOB_BUS_REQ;
                                        st <= S_SP_INIT; st_inv <= ~S_SP_INIT;
                                    end
                                end
                                CMD_ZEROIZE: begin
                                    if (cmd_len != 6'd0) begin
                                        resp_valid <= 1; resp_status <= ST_ERR_BAD_CMD; resp_len <= 0;
                                    end else begin
                                        tamper_latched_q <= 1;
                                        wipe_q           <= 1;
                                        kdev_ready_q <= 0; kdev_ready_inv <= 1;
                                        pair_ready_q <= 0; pair_ready_inv <= 1;
                                        prov_ready_q <= 0; prov_ready_inv <= 1;
                                        chal_armed_m <= 0; chal_armed_s_n <= 1;
                                        mac_ok_m <= 0;     mac_ok_s_n <= 1;
                                        pin_verified_m <= 0; pin_verified_s_n <= 1;
                                        reset_bound_q <= 0; reset_bound_inv <= 1;
                                        reset_ok_m <= 0;   reset_ok_s_n <= 1;
                                        kdev_s0 <= 0; kdev_s1 <= 0; kdev_s2 <= 0; kdev_s3 <= 0;
                                        kpair_s0 <= 0; kpair_s1 <= 0; kpair_s2 <= 0; kpair_s3 <= 0;
                                        proof_s0 <= 0; proof_s1 <= 0; proof_s2 <= 0; proof_s3 <= 0;
                                        sq_s0 <= 0; sq_s1 <= 0; sq_s2 <= 0; sq_s3 <= 0;
                                        puf_word_q <= 0; pin_tag_q <= 0; vault_salt_q <= 0; reset_tag_q <= 0;
                                        ct_buf_q <= 256'd0; mac_req_q <= 128'd0; chal_q <= 128'd0;
                                        rr_pin_ok_m <= 0; rr_pin_ok_s_n <= 1;
                                        resp_valid <= 1; resp_status <= ST_OK; resp_len <= 0;
                                        st <= S_TAMPER; st_inv <= ~S_TAMPER;
                                    end
                                end
                                default: begin
                                    resp_valid <= 1; resp_status <= ST_ERR_BAD_CMD; resp_len <= 0;
                                end
                            endcase
                        end
                    end

                    S_TRNG_GATHER: begin
                        if (trng_is_chal_q) begin
                            chal_q <= {chal_q[63:0], rand_a, rand_b};
                            if (trng_cnt == 3'd1) begin
                                chal_armed_m <= 1'b1; chal_armed_s_n <= 1'b0;
                                resp_valid  <= 1'b1; resp_status <= ST_OK; resp_len <= 6'd16;
                                resp_data   <= {{chal_q[63:0], rand_a, rand_b}, 320'd0};
                                st <= S_IDLE; st_inv <= ~S_IDLE;
                            end else trng_cnt <= trng_cnt + 3'd1;
                        end else begin
                            resp_data[447:192] <= {resp_data[383:192], rand_a, rand_b};
                            if (trng_cnt == 3'd3) begin
                                resp_valid <= 1; resp_status <= ST_OK; resp_len <= 6'd32;
                                st <= S_IDLE; st_inv <= ~S_IDLE;
                            end else trng_cnt <= trng_cnt + 3'd1;
                        end
                    end

                    S_RR_BIRTH: begin
                        if (!rr_busy && rr_ready && !rr_cmd_birth) begin
                            resp_valid <= 1; resp_status <= rr_nvm_err ? ST_ERR_LOCKED : ST_OK;
                            resp_len <= 6'd1; resp_data <= {3'd0, rr_wipe_epoch, 440'd0};
                            st <= S_IDLE; st_inv <= ~S_IDLE;
                        end
                    end

                    S_RR_PROV: begin
                        if (!rr_busy && rr_ready && !rr_cmd_provision) begin
                            if (rr_nvm_err || rr_locked) begin
                                proof_s0 <= 0; proof_s1 <= 0; proof_s2 <= 0; proof_s3 <= 0;
                                resp_valid <= 1; resp_status <= ST_ERR_LOCKED; resp_len <= 0;
                                st <= S_IDLE; st_inv <= ~S_IDLE;
                            end else begin
                                vault_salt_q <= vault_salt_q ^ {rand_b, rand_a, rand_b ^ 32'h6A09_E667, rand_a ^ 32'hBB67_AE85};
                                job_q <= JOB_PROV; job_inv <= ~JOB_PROV;
                                st <= S_SP_INIT; st_inv <= ~S_SP_INIT;
                            end
                        end
                    end

                    S_PUF_SCAN: begin
                        if (puf_bit_valid && puf_pair_idx < 8'd255)
                            puf_word_q <= {puf_bit_val, puf_word_q[254:1]};
                        if (puf_done) begin
                            bch_mode_decode <= ~enroll_mode_q; bch_start <= 1;
                            st <= S_BCH_RUN; st_inv <= ~S_BCH_RUN;
                        end
                    end

                    S_BCH_RUN: begin
                        if (bch_done) begin
                            if (!enroll_mode_q && bch_decode_fail) begin
                                puf_word_q <= 0; resp_valid <= 1; resp_status <= ST_ERR_BCH; resp_len <= 0;
                                st <= S_IDLE; st_inv <= ~S_IDLE;
                            end else begin
                                if (enroll_mode_q) begin helper_syn_q <= bch_syn_out; bch_errs_q <= 0; end
                                else begin puf_word_q <= bch_word_out; bch_errs_q <= bch_err_count; end
                                job_q <= JOB_KDEV; job_inv <= ~JOB_KDEV;
                                st <= S_SP_INIT; st_inv <= ~S_SP_INIT;
                            end
                        end
                    end

                    S_SP_INIT: begin
                        blk_idx <= 4'd0; mask_cyc <= 2'd0;
                        st <= S_SP_ABSORB; st_inv <= ~S_SP_ABSORB;
                    end

                    S_SP_ABSORB: begin
                        if (mask_cyc == 2'd0) begin
                            m1_q <= {rand_a, m1_q[127:32]}; mask_cyc <= 2'd1;
                        end else if (mask_cyc == 2'd1) begin
                            m2_q <= {rand_b, m2_q[127:32]}; mask_cyc <= 2'd2;
                        end else begin
                            m3_q <= m3_abs_w; mask_cyc <= 2'd0;
                            st <= S_SP_PERM; st_inv <= ~S_SP_PERM;
                        end
                    end

                    S_SP_PERM: begin
                        if (ca_done) begin
                            if (job_q == JOB_BUS_REQ) begin
                                if (blk_idx == 4'd4) begin
                                    // 4-share in-domain decryption of upper 128 bits of proof!
                                    proof_s0[255:128] <= ca_rate_out_s0 ^ ct_buf_q[255:128];
                                    proof_s1[255:128] <= ca_rate_out_s1;
                                    proof_s2[255:128] <= ca_rate_out_s2;
                                    proof_s3[255:128] <= ca_rate_out_s3;
                                    blk_idx <= 4'd5; st <= S_SP_ABSORB; st_inv <= ~S_SP_ABSORB;
                                end else if (blk_idx == 4'd5) begin
                                    // 4-share in-domain decryption of lower 128 bits of proof!
                                    proof_s0[127:0] <= ca_rate_out_s0 ^ ct_buf_q[127:0];
                                    proof_s1[127:0] <= ca_rate_out_s1;
                                    proof_s2[127:0] <= ca_rate_out_s2;
                                    proof_s3[127:0] <= ca_rate_out_s3;
                                    blk_idx <= 4'd6; st <= S_SP_ABSORB; st_inv <= ~S_SP_ABSORB;
                                end else if (blk_idx == 4'd7) begin
                                    // 128-bit expected request MAC captured in sq[127:0] -> go to S_MAC_CHECK!
                                    sq_s0[127:0] <= ca_rate_out_s0; sq_s1[127:0] <= ca_rate_out_s1;
                                    sq_s2[127:0] <= ca_rate_out_s2; sq_s3[127:0] <= ca_rate_out_s3;
                                    st <= S_MAC_CHECK; st_inv <= ~S_MAC_CHECK;
                                end else begin
                                    blk_idx <= blk_idx + 4'd1; st <= S_SP_ABSORB; st_inv <= ~S_SP_ABSORB;
                                end
                            end else if (job_q == JOB_BUS_RESP) begin
                                if (blk_idx == 4'd4) begin
                                    // Encrypt upper 128b of secret INSIDE 4-share domain -> store ciphertext in ct_buf_q!
                                    ct_buf_q[255:128] <= ct_half_pub;
                                    blk_idx <= 4'd5; st <= S_SP_ABSORB; st_inv <= ~S_SP_ABSORB;
                                end else if (blk_idx == 4'd5) begin
                                    // Encrypt lower 128b of secret INSIDE 4-share domain -> store ciphertext in ct_buf_q!
                                    ct_buf_q[127:0] <= ct_half_pub;
                                    blk_idx <= 4'd6; st <= S_SP_ABSORB; st_inv <= ~S_SP_ABSORB;
                                end else if (blk_idx == 4'd7) begin
                                    // Response MAC ready in exp_lo_pub! Return {ct_secret(32B), mac_resp(16B), tries(1B)}!
                                    if (pin_verified_m && !pin_verified_s_n && mac_ok_m && !mac_ok_s_n) begin
                                        resp_valid  <= 1'b1; resp_status <= ST_OK; resp_len <= 6'd49;
                                        resp_data   <= {ct_buf_q, exp_lo_pub, 4'd0, rr_tries_avail, 56'd0};
                                        proof_s0 <= 0; proof_s1 <= 0; proof_s2 <= 0; proof_s3 <= 0;
                                        sq_s0 <= 0; sq_s1 <= 0; sq_s2 <= 0; sq_s3 <= 0;
                                        pin_verified_m <= 0; pin_verified_s_n <= 1;
                                        mac_ok_m <= 0; mac_ok_s_n <= 1;
                                        st <= S_IDLE; st_inv <= ~S_IDLE;
                                    end else begin
                                        tamper_latched_q <= 1;
                                        st <= S_TAMPER; st_inv <= ~S_TAMPER;
                                    end
                                end else begin
                                    blk_idx <= blk_idx + 4'd1; st <= S_SP_ABSORB; st_inv <= ~S_SP_ABSORB;
                                end
                            end else begin
                                if (blk_idx < std_last_abs) begin
                                    blk_idx <= blk_idx + 4'd1;
                                    st <= S_SP_ABSORB; st_inv <= ~S_SP_ABSORB;
                                end else begin
                                    sq_s0[255:128] <= ca_rate_out_s0; sq_s1[255:128] <= ca_rate_out_s1;
                                    sq_s2[255:128] <= ca_rate_out_s2; sq_s3[255:128] <= ca_rate_out_s3;
                                    st <= S_SP_SQUEEZE; st_inv <= ~S_SP_SQUEEZE;
                                end
                            end
                        end
                    end

                    S_SP_SQUEEZE: begin
                        if (ca_done) begin
                            sq_s0[127:0] <= ca_rate_out_s0; sq_s1[127:0] <= ca_rate_out_s1;
                            sq_s2[127:0] <= ca_rate_out_s2; sq_s3[127:0] <= ca_rate_out_s3;
                            if (job_q == JOB_KDEV) begin
                                kdev_s0 <= {sq_s0[255:128], ca_rate_out_s0};
                                kdev_s1 <= {sq_s1[255:128], ca_rate_out_s1};
                                kdev_s2 <= {sq_s2[255:128], ca_rate_out_s2};
                                kdev_s3 <= {sq_s3[255:128], ca_rate_out_s3};
                                kdev_ready_q <= 1; kdev_ready_inv <= 0; puf_word_q <= 0;
                                resp_valid <= 1; resp_status <= ST_OK;
                                if (enroll_mode_q) begin resp_len <= 6'd16; resp_data <= {4'd0, helper_syn_q, 320'd0}; end
                                else begin resp_len <= 6'd4; resp_data <= {27'd0, bch_errs_q, 416'd0}; end
                                st <= S_IDLE; st_inv <= ~S_IDLE;
                            end else if (job_q == JOB_PAIR) begin
                                kpair_s0 <= {sq_s0[255:128], ca_rate_out_s0};
                                kpair_s1 <= {sq_s1[255:128], ca_rate_out_s1};
                                kpair_s2 <= {sq_s2[255:128], ca_rate_out_s2};
                                kpair_s3 <= {sq_s3[255:128], ca_rate_out_s3};
                                pair_ready_q <= 1; pair_ready_inv <= 0;
                                resp_valid <= 1; resp_status <= ST_OK;
                                if (pair_export_q && factory_birth_en) begin
                                    resp_len <= 6'd32; resp_data <= {exp_hi_pub, exp_lo_pub, 192'd0};
                                end else begin
                                    resp_len <= 6'd0; resp_data <= 448'd0;
                                end
                                st <= S_IDLE; st_inv <= ~S_IDLE;
                            end else if (job_q == JOB_PROV) begin
                                pin_tag_q <= {exp_hi_pub, exp_lo_pub};
                                prov_ready_q <= 1; prov_ready_inv <= 0;
                                reset_ok_m <= 0; reset_ok_s_n <= 1; // Single-use reset auth consumed!
                                resp_valid <= 1; resp_status <= ST_OK; resp_len <= 6'd48;
                                resp_data <= {vault_salt_q, exp_hi_pub, exp_lo_pub, 64'd0};
                                proof_s0 <= 0; proof_s1 <= 0; proof_s2 <= 0; proof_s3 <= 0;
                                mac_ok_m <= 0; mac_ok_s_n <= 1;
                                st <= S_IDLE; st_inv <= ~S_IDLE;
                            end else if (job_q == JOB_RSET) begin
                                if (enc_mode_q == 2'd2) begin
                                    reset_tag_q <= {exp_hi_pub, exp_lo_pub};
                                    reset_bound_q <= 1; reset_bound_inv <= 0;
                                    reset_ok_m <= 0; reset_ok_s_n <= 1;
                                    resp_valid <= 1; resp_status <= ST_OK; resp_len <= 6'd32;
                                    resp_data <= {exp_hi_pub, exp_lo_pub, 192'd0};
                                    proof_s0 <= 0; proof_s1 <= 0; proof_s2 <= 0; proof_s3 <= 0;
                                    mac_ok_m <= 0; mac_ok_s_n <= 1;
                                    st <= S_IDLE; st_inv <= ~S_IDLE;
                                end else begin
                                    st <= S_PIN_CHECK; st_inv <= ~S_PIN_CHECK;
                                end
                            end else if (job_q == JOB_AUTH) begin
                                st <= S_PIN_CHECK; st_inv <= ~S_PIN_CHECK;
                            end else if (job_q == JOB_SESS) begin
                                // Secret stays 4-share masked in sq_s0..s3 -> immediately encrypt via JOB_BUS_RESP!
                                if (pin_verified_m && !pin_verified_s_n && mac_ok_m && !mac_ok_s_n) begin
                                    job_q <= JOB_BUS_RESP; job_inv <= ~JOB_BUS_RESP;
                                    st <= S_SP_INIT; st_inv <= ~S_SP_INIT;
                                end else begin
                                    tamper_latched_q <= 1; st <= S_TAMPER; st_inv <= ~S_TAMPER;
                                end
                            end
                        end
                    end

                    S_MAC_CHECK: begin
                        if (mac_eq_pos && !mac_eq_neg_n) begin
                            mac_ok_m <= 1'b1; mac_ok_s_n <= 1'b0;
                            if (enc_mode_q == 2'd1) begin
                                vault_salt_q <= {rand_a, rand_b, rand_a ^ 32'h9E37_79B9, rand_b ^ 32'h517C_C1B7};
                                prov_ready_q <= 0; prov_ready_inv <= 1;
                                rr_cmd_provision <= 1'b1;
                                st <= S_RR_PROV; st_inv <= ~S_RR_PROV;
                            end else if (enc_mode_q == 2'd2 || enc_mode_q == 2'd3) begin
                                job_q <= JOB_RSET; job_inv <= ~JOB_RSET;
                                st <= S_SP_INIT; st_inv <= ~S_SP_INIT;
                            end else begin
                                // Spend-First ReRAM burn BEFORE checking PIN!
                                rr_cmd_spend <= 1'b1;
                                st <= S_RR_SPEND; st_inv <= ~S_RR_SPEND;
                            end
                        end else begin
                            // Bad bus MAC -> wipe decrypted proof shares & reject!
                            proof_s0 <= 0; proof_s1 <= 0; proof_s2 <= 0; proof_s3 <= 0;
                            sq_s0 <= 0; sq_s1 <= 0; sq_s2 <= 0; sq_s3 <= 0;
                            resp_valid <= 1; resp_status <= ST_ERR_BAD_MAC; resp_len <= 0;
                            st <= S_IDLE; st_inv <= ~S_IDLE;
                        end
                    end

                    S_RR_SPEND: begin
                        if (rr_pin_grant) begin
                            job_q <= JOB_AUTH; job_inv <= ~JOB_AUTH;
                            st <= S_SP_INIT; st_inv <= ~S_SP_INIT;
                        end else if (!rr_busy && rr_ready && !rr_cmd_spend) begin
                            proof_s0 <= 0; proof_s1 <= 0; proof_s2 <= 0; proof_s3 <= 0;
                            resp_valid <= 1; resp_status <= ST_ERR_LOCKED;
                            resp_len <= 6'd1; resp_data <= {4'd0, rr_tries_avail, 440'd0};
                            st <= S_IDLE; st_inv <= ~S_IDLE;
                        end
                    end

                    S_PIN_CHECK: begin
                        if (job_q == JOB_RSET) begin
                            if (rset_eq_pos && !rset_eq_neg_n) begin
                                reset_ok_m <= 1'b1; reset_ok_s_n <= 1'b0;
                                resp_valid <= 1; resp_status <= ST_OK; resp_len <= 0;
                            end else begin
                                reset_ok_m <= 1'b0; reset_ok_s_n <= 1'b1;
                                resp_valid <= 1; resp_status <= ST_ERR_BAD_PIN; resp_len <= 0;
                            end
                            proof_s0 <= 0; proof_s1 <= 0; proof_s2 <= 0; proof_s3 <= 0;
                            mac_ok_m <= 0; mac_ok_s_n <= 1;
                            st <= S_IDLE; st_inv <= ~S_IDLE;
                        end else if (pin_eq_pos && !pin_eq_neg_n) begin
                            pin_verified_m <= 1; pin_verified_s_n <= 0;
                            rr_pin_ok_m <= 1; rr_pin_ok_s_n <= 0; rr_cmd_replenish <= 1;
                            st <= S_RR_REPL; st_inv <= ~S_RR_REPL;
                        end else begin
                            proof_s0 <= 0; proof_s1 <= 0; proof_s2 <= 0; proof_s3 <= 0;
                            resp_valid <= 1; resp_status <= ST_ERR_BAD_PIN;
                            resp_len <= 6'd1; resp_data <= {4'd0, rr_tries_avail, 440'd0};
                            st <= S_IDLE; st_inv <= ~S_IDLE;
                        end
                    end

                    S_RR_REPL: begin
                        if (!rr_busy && rr_ready && !rr_cmd_replenish) begin
                            rr_pin_ok_m <= 0; rr_pin_ok_s_n <= 1;
                            if (rr_nvm_err || rr_locked) begin
                                proof_s0 <= 0; proof_s1 <= 0; proof_s2 <= 0; proof_s3 <= 0;
                                pin_verified_m <= 0; pin_verified_s_n <= 1;
                                resp_valid <= 1; resp_status <= ST_ERR_LOCKED; resp_len <= 0;
                                st <= S_IDLE; st_inv <= ~S_IDLE;
                            end else begin
                                job_q <= JOB_SESS; job_inv <= ~JOB_SESS;
                                st <= S_SP_INIT; st_inv <= ~S_SP_INIT;
                            end
                        end
                    end

                    default: begin
                        if (cmd_valid && !resp_ready) begin
                            resp_valid <= 1; resp_status <= ST_ERR_TAMPER; resp_len <= 0;
                        end
                    end
                endcase
            end
        end
    end

`ifdef FORMAL
    reg f_past_valid = 1'b0;
    always @(posedge clk) begin
        f_past_valid <= 1'b1;
        if (!f_past_valid) assume(!rst_n);

        if (f_past_valid && rst_n && $past(rst_n)) begin
            // P1: Dual-rail & Hamming(7,4) FSM invariants hold for ALL reachable states!
            assert(st == ~st_inv);
            assert(st_valid);
            assert(job_q == ~job_inv);
            assert(job_valid);
            assert(chal_armed_m != chal_armed_s_n);
            assert(mac_ok_m != mac_ok_s_n);
            assert(pin_verified_m != pin_verified_s_n);

            // P2: Factory pairing K_pair NEVER unmasks when factory_birth_en == 0!
            if (!factory_birth_en && job_q == JOB_PAIR) begin
                assert(!pub_unmask_en);
            end

            // P3: Encrypted secret ciphertext NEVER unmasks without BOTH verified MAC AND verified PIN!
            if (ct_en) begin
                assert(mac_ok_m && !mac_ok_s_n);
                assert(pin_verified_m && !pin_verified_s_n);
                assert(job_q == JOB_BUS_RESP);
                assert(!any_tamper);
            end

            // P4: Single-use R_chip challenge is IMMEDIATELY disarmed when ANY of the 4 encrypted commands starts!
            if ($past(st) == S_IDLE && $past(cmd_valid) && !$past(any_tamper) &&
                ($past(cmd_code) == CMD_UNLOCK_ENC || $past(cmd_code) == CMD_PROVISION_ENC ||
                 $past(cmd_code) == CMD_SET_RESET_ENC || $past(cmd_code) == CMD_AUTH_RESET_ENC)) begin
                assert(!chal_armed_m && chal_armed_s_n);
            end

            // P5: Sticky fail-closed tamper alarm wipes all secrets & stays in S_TAMPER!
            if ($past(st) == S_TAMPER) begin
                assert(st == S_TAMPER);
                assert(!ct_en && !pub_unmask_en && !cmp_en);
            end

            // P6: Valid CMD_ZEROIZE routes through registered system-wide wipe_o & enters S_TAMPER!
            if ($past(st) == S_IDLE && $past(cmd_valid) && !$past(any_tamper) &&
                $past(cmd_code) == CMD_ZEROIZE && $past(cmd_len) == 6'd0) begin
                assert(wipe_o == 1'b1);
                assert(st == S_TAMPER);
                assert(kdev_s0 == 256'd0 && kpair_s0 == 256'd0 && proof_s0 == 256'd0 && sq_s0 == 256'd0);
            end

            // P7: JOB_BUS_RESP block 4 binds rr_tries_avail into cur_pub_blk[15:8] (authenticated inside mac_resp)!
            if (job_q == JOB_BUS_RESP && blk_idx == 4'd4) begin
                assert(cur_pub_blk[15:8] == {4'd0, rr_tries_avail});
            end
        end
    end
`endif
endmodule
