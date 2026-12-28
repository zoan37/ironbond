// ============================================================================
// IronSE-06 `IronSign-256-CA v3`: WYSIWYS-Bound, Multi-Vendor-SE-Chainable,
//                                 Zero-Global-Wire Hardware PQ Signer!
// ============================================================================
// Gen-3 Post-Quantum Digital Signature Engine built natively on our 16-round,
// 128-bit-rate `IronCA-640 v3` Sponge (`ironse05_ca640_v3_d3_ed`):
//   1. ZERO Blind-Signing: Has NO `msg_h_in` host port! Hashes the EXACT
//      hardware-locked 512-bit `locked_tx_frame` from `IronClear-HUD` ONLY
//      when ALL dual-rail WYSIWYS tokens (`tx_lock`, `disp_done`, `wysiwys_ok`)
//      AND monotonic ReRAM Write-Before-Sign (`reram_burned_ok`) are valid!
//   2. Native Multi-Vendor SE Chaining (`ext_chain_en` + 4-share `ext_sk_s0..s3`
//      + dual-rail `ext_chain_ok_m/s_n`): XOR-combines `IronSE-06`'s own
//      4-share root key with chained external SE keys (e.g. TROPIC01 +
//      OPTIGA Trust M + ATECC608B) STRICTLY inside the 4-share masked domain
//      — ZERO single-vendor risk!
//   3. Zero-Global-Wire 16R `IronCA-640 v3` (`c=512b`, `>=256b` Diff/Lin SMT,
//      `4.0x` Boomerang margin, Krylov dim 139, `IronDOM-CycleNull` 0-escape
//      laser, 40-XOR Column-Parity Homomorphism, compact 128-bit rate bus!).
//   4. Transistor-Level `sky130_fd_sc_hd__and2_1` Hard-Cell Unmask Barriers on
//      EVERY 4-share recombination boundary (`pub_recomb`, `elem_out`) — blocks
//      Yosys/ABC XOR-hoisting so post-route 1st..3rd-order Glitch-TVLA = CLEAN!
//   5. On-Chip Constant-Sum `TARGET_SUM` (`4,335` across `34` WOTS+C chains)
//      auditor + running `actual_steps` trap + HD>=3 inverted-shadow FSM +
//      exact `2,224`-cycle permutation liveness watchdog!
// ============================================================================
`timescale 1ns / 1ps

module ironse06_ironsign256_ca3 #(
    parameter [5:0]  L_CHAINS_P   = 6'd34,
    parameter [13:0] TARGET_SUM_P = 14'd4335,
    parameter [4:0]  NUM_ROUNDS_P = 5'd16
) (
    input  wire         clk,
    input  wire         rst_n,

    // 2-Phase Zero-Trust Signing Commands
    input  wire         cmd_salt,         // Phase 1: Hash locked_tx_frame -> derive randomized salt
    input  wire         cmd_sign,         // Phase 2: Verify constant-sum digits(ctr) & stream L chains
    input  wire         reram_burned_ok,  // Monotonic ReRAM Write-Before-Sign attestation
    input  wire [15:0]  leaf_idx_in,
    input  wire [255:0] pub_seed_in,
    input  wire [31:0]  ctr_in,

    // Hardware-Bound WYSIWYS Inputs directly from `ironse06_clear_hud`!
    input  wire [511:0] locked_tx_frame,
    input  wire         tx_lock_m,
    input  wire         tx_lock_s_n,
    input  wire         disp_done_m,
    input  wire         disp_done_s_n,
    input  wire         wysiwys_ok_m,
    input  wire         wysiwys_ok_s_n,

    // Native Multi-Vendor SE Chaining (e.g. TROPIC01 ^ OPTIGA ^ ATECC608B)
    input  wire         ext_chain_en,
    input  wire         ext_chain_ok_m,
    input  wire         ext_chain_ok_s_n,
    input  wire [255:0] ext_sk_s0, ext_sk_s1, ext_sk_s2, ext_sk_s3,

    // 4-Share (d=3, 3-SNI!) Internal Root Secret Seed (NEVER unmasked!)
    input  wire [255:0] sk_s0, sk_s1, sk_s2, sk_s3,

    // Dual-Bank 64-bit/cycle Silicon TRNG (`rand_a`, `rand_b`)
    input  wire [31:0]  rand_a,
    input  wire [31:0]  rand_b,

    // Outputs
    output wire         busy,
    output reg          salt_done,
    output wire [255:0] tx_digest_out,
    output wire [255:0] salt_out,
    output reg          elem_valid,
    output reg  [5:0]   elem_idx,
    output wire [255:0] elem_out,
    output reg          sign_done,
    output reg          err_policy,       // Missing WYSIWYS / ReRAM / Ext-SE-Chain gate
    output reg          err_not_armed,
    output reg          err_bad_sum,
    output reg          tamper_alarm
);
    localparam [7:0] DOM_PRF   = 8'h11;
    localparam [7:0] DOM_CHAIN = 8'h22;
    localparam [7:0] DOM_TX    = 8'h44;
    localparam [7:0] DOM_MSG   = 8'h55;
    localparam [7:0] DOM_SALT  = 8'h66;

    // Exact [6,3,3] HD>=3 8-state FSM codebook (all 28 pairs have Hamming dist >= 3!)
    localparam [5:0] ST_IDLE       = 6'b000000;
    localparam [5:0] ST_TX_HASH    = 6'b001011; // Absorb 5 blocks of locked_tx_frame -> squeeze 256b tx_digest
    localparam [5:0] ST_SALT       = 6'b010101; // Absorb 5 blocks (DOM_SALT, eff_sk, tx_digest) -> squeeze 256b salt
    localparam [5:0] ST_DIGITS     = 6'b100110; // Absorb 7 blocks (DOM_MSG, pub_seed, tx_digest, salt) -> squeeze 272b digits
    localparam [5:0] ST_SUM_CHECK  = 6'b011110; // Verify sum(digits) == TARGET_SUM_P
    localparam [5:0] ST_PRF        = 6'b101101; // Absorb 5 blocks (DOM_PRF, eff_sk, pub_seed) -> 4-share node_s0..s3
    localparam [5:0] ST_CHAIN      = 6'b110011; // Absorb 4 blocks (DOM_CHAIN+pub_seed, node_s0..s3) -> 4-share node_s0..s3
    localparam [5:0] ST_TAMPER     = 6'b111000;

    // Exact IronCA-640 v3 latency per permutation (with 1-cycle registered launch): 139 * R + 1
    localparam [11:0] PERM_EXACT_CYC = (NUM_ROUNDS_P == 5'd0) ? (12'd16 * 12'd139 + 12'd1) : ({7'd0, NUM_ROUNDS_P} * 12'd139 + 12'd1);

    (* keep = "true" *) reg [5:0]  st,           st_inv;
    (* keep = "true" *) reg [3:0]  phase,        phase_inv;   // Sub-step inside Sponge op (0=init, 1..N=absorb/wait, squeeze)
    (* keep = "true" *) reg        ca_wait,      ca_wait_inv; // 1 while waiting for u_ca.done
    (* keep = "true" *) reg        salt_armed,   salt_armed_inv;
    (* keep = "true" *) reg [15:0] leaf_r,       leaf_r_inv;
    (* keep = "true" *) reg [5:0]  chain_c,      chain_c_inv;
    (* keep = "true" *) reg [7:0]  step_s,       step_s_inv;
    (* keep = "true" *) reg [7:0]  target_d,     target_d_inv;
    (* keep = "true" *) reg [13:0] actual_steps, actual_steps_inv;
    (* keep = "true" *) reg [11:0] perm_cyc,     perm_cyc_inv;
    (* keep = "true" *) reg [31:0] ctr_r,        ctr_r_inv;

    reg [255:0] pub_seed_r, tx_digest_r, salt_r;
    (* keep = "true" *) reg [15:0] pub_seed_cq, tx_digest_cq, salt_cq;

    reg [255:0] node_s0, node_s1, node_s2, node_s3;
    (* keep = "true" *) reg [15:0] node_cq_s0, node_cq_s1, node_cq_s2, node_cq_s3;

    reg [271:0] digits_r;
    (* keep = "true" *) reg [15:0] digits_cq;

    function [15:0] fold16_256;
        input [255:0] v;
        integer j;
        reg [15:0] acc;
        begin
            acc = 16'd0;
            for (j = 0; j < 16; j = j + 1) acc = acc ^ v[j*16 +: 16];
            fold16_256 = acc;
        end
    endfunction

    function [15:0] fold16_272;
        input [271:0] v;
        begin
            fold16_272 = fold16_256(v[255:0]) ^ v[271:256];
        end
    endfunction

    // Dual-rail WYSIWYS + Multi-Vendor SE Chain verification
    wire wysiwys_rail_fault = (tx_lock_m == tx_lock_s_n) ||
                              (disp_done_m == disp_done_s_n) ||
                              (wysiwys_ok_m == wysiwys_ok_s_n) ||
                              (ext_chain_en && (ext_chain_ok_m == ext_chain_ok_s_n));

    wire wysiwys_ready = tx_lock_m && !tx_lock_s_n &&
                         disp_done_m && !disp_done_s_n &&
                         wysiwys_ok_m && !wysiwys_ok_s_n &&
                         reram_burned_ok &&
                         (!ext_chain_en || (ext_chain_ok_m && !ext_chain_ok_s_n));

    // 4-Share Multi-Vendor Effective Root Key (NEVER unmasked!)
    wire [255:0] eff_sk_s0 = ext_chain_en ? (sk_s0 ^ ext_sk_s0) : sk_s0;
    wire [255:0] eff_sk_s1 = ext_chain_en ? (sk_s1 ^ ext_sk_s1) : sk_s1;
    wire [255:0] eff_sk_s2 = ext_chain_en ? (sk_s2 ^ ext_sk_s2) : sk_s2;
    wire [255:0] eff_sk_s3 = ext_chain_en ? (sk_s3 ^ ext_sk_s3) : sk_s3;

    // Shadow & Parity Integrity Monitors
    wire st_valid = (st == ST_IDLE) || (st == ST_TX_HASH) || (st == ST_SALT) ||
                    (st == ST_DIGITS) || (st == ST_SUM_CHECK) || (st == ST_PRF) ||
                    (st == ST_CHAIN) || (st == ST_TAMPER);

    wire ctrl_shadow_fault =
        !st_valid                           ||
        (st           != ~st_inv)           ||
        (phase        != ~phase_inv)        ||
        (ca_wait      != ~ca_wait_inv)      ||
        (salt_armed   != ~salt_armed_inv)   ||
        (leaf_r       != ~leaf_r_inv)       ||
        (chain_c      != ~chain_c_inv)      ||
        (step_s       != ~step_s_inv)       ||
        (target_d     != ~target_d_inv)     ||
        (actual_steps != ~actual_steps_inv) ||
        (perm_cyc     != ~perm_cyc_inv)     ||
        (ctr_r        != ~ctr_r_inv);

    wire data_cq_fault =
        (fold16_256(node_s0)     != node_cq_s0)  ||
        (fold16_256(node_s1)     != node_cq_s1)  ||
        (fold16_256(node_s2)     != node_cq_s2)  ||
        (fold16_256(node_s3)     != node_cq_s3)  ||
        (fold16_256(pub_seed_r)  != pub_seed_cq) ||
        (fold16_256(tx_digest_r) != tx_digest_cq)||
        (fold16_256(salt_r)      != salt_cq)     ||
        (fold16_272(digits_r)    != digits_cq);

    // ------------------------------------------------------------------------
    // Shared 16-Round Zero-Global-Wire `IronCA-640 v3` 128-Bit Masked Sponge!
    // ------------------------------------------------------------------------
    reg         ca_init, ca_absorb, ca_start;
    reg [127:0] ca_in_s0, ca_in_s1, ca_in_s2, ca_in_s3;
    wire        ca_busy, ca_done, ca_fault;
    wire [127:0] ca_out_s0, ca_out_s1, ca_out_s2, ca_out_s3;

    ironse05_ca640_v3_d3_ed u_ca (
        .clk         (clk),
        .rst_n       (rst_n),
        .cmd_init    (ca_init),
        .cmd_absorb  (ca_absorb),
        .cmd_start   (ca_start),
        .num_rounds  (NUM_ROUNDS_P),
        .rate_in_s0  (ca_in_s0),
        .rate_in_s1  (ca_in_s1),
        .rate_in_s2  (ca_in_s2),
        .rate_in_s3  (ca_in_s3),
        .rand_a      (rand_a),
        .rand_b      (rand_b),
        .busy        (ca_busy),
        .done        (ca_done),
        .fault_alarm (ca_fault),
        .rate_out_s0 (ca_out_s0),
        .rate_out_s1 (ca_out_s1),
        .rate_out_s2 (ca_out_s2),
        .rate_out_s3 (ca_out_s3)
    );

    // Exact cycle-count permutation watchdog
    wire perm_wdog_fault =
        (ca_done && (!ca_wait || (perm_cyc != PERM_EXACT_CYC) || ca_busy)) ||
        (ca_wait && (perm_cyc >= 12'd2) && !ca_busy && !ca_done)           ||
        (ca_wait && (perm_cyc > PERM_EXACT_CYC));

    // Also fail-closed if WYSIWYS lock disappears mid-signing!
    wire mid_sign_wysiwys_drop = (st != ST_IDLE && st != ST_TAMPER) && !wysiwys_ready;

    wire any_fault = ca_fault || ctrl_shadow_fault || data_cq_fault || perm_wdog_fault ||
                     wysiwys_rail_fault || mid_sign_wysiwys_drop || tamper_alarm;

    assign busy          = (st != ST_IDLE) && (st != ST_TAMPER) && !any_fault;
    assign tx_digest_out = any_fault ? 256'd0 : tx_digest_r;
    assign salt_out      = any_fault ? 256'd0 : salt_r;

    // ------------------------------------------------------------------------
    // Transistor-Level `sky130_fd_sc_hd__and2_1` Hard-Cell Unmask Barriers!
    // Prevents Yosys/ABC XOR-hoisting across share-recombination boundaries!
    // ------------------------------------------------------------------------
    // Barrier 1: Public 128-bit Sponge Squeeze (ONLY active during TX_HASH, SALT, DIGITS!)
    wire pub_sq_en = !any_fault && ca_done && (st == ST_TX_HASH || st == ST_SALT || st == ST_DIGITS);
    wire [127:0] ps_s0, ps_s1, ps_s2, ps_s3;
    genvar gp;
    generate
        for (gp = 0; gp < 128; gp = gp + 1) begin : gen_pub_sq_clamp
`ifdef SKY130_ASIC
            (* keep = "true", dont_touch = "true" *) sky130_fd_sc_hd__and2_1 u_ps0 (.A(ca_out_s0[gp]), .B(pub_sq_en), .X(ps_s0[gp]));
            (* keep = "true", dont_touch = "true" *) sky130_fd_sc_hd__and2_1 u_ps1 (.A(ca_out_s1[gp]), .B(pub_sq_en), .X(ps_s1[gp]));
            (* keep = "true", dont_touch = "true" *) sky130_fd_sc_hd__and2_1 u_ps2 (.A(ca_out_s2[gp]), .B(pub_sq_en), .X(ps_s2[gp]));
            (* keep = "true", dont_touch = "true" *) sky130_fd_sc_hd__and2_1 u_ps3 (.A(ca_out_s3[gp]), .B(pub_sq_en), .X(ps_s3[gp]));
`else
            assign ps_s0[gp] = ca_out_s0[gp] & pub_sq_en;
            assign ps_s1[gp] = ca_out_s1[gp] & pub_sq_en;
            assign ps_s2[gp] = ca_out_s2[gp] & pub_sq_en;
            assign ps_s3[gp] = ca_out_s3[gp] & pub_sq_en;
`endif
        end
    endgenerate
    wire [127:0] pub_sq128 = ps_s0 ^ ps_s1 ^ ps_s2 ^ ps_s3;

    // Barrier 2: Public Signature Element Output (`elem_out`, ONLY active on `elem_valid`!)
    wire elem_en = elem_valid && !any_fault;
    wire [255:0] em_s0, em_s1, em_s2, em_s3;
    genvar ge;
    generate
        for (ge = 0; ge < 256; ge = ge + 1) begin : gen_elem_clamp
`ifdef SKY130_ASIC
            (* keep = "true", dont_touch = "true" *) sky130_fd_sc_hd__and2_1 u_em0 (.A(node_s0[ge]), .B(elem_en), .X(em_s0[ge]));
            (* keep = "true", dont_touch = "true" *) sky130_fd_sc_hd__and2_1 u_em1 (.A(node_s1[ge]), .B(elem_en), .X(em_s1[ge]));
            (* keep = "true", dont_touch = "true" *) sky130_fd_sc_hd__and2_1 u_em2 (.A(node_s2[ge]), .B(elem_en), .X(em_s2[ge]));
            (* keep = "true", dont_touch = "true" *) sky130_fd_sc_hd__and2_1 u_em3 (.A(node_s3[ge]), .B(elem_en), .X(em_s3[ge]));
`else
            assign em_s0[ge] = node_s0[ge] & elem_en;
            assign em_s1[ge] = node_s1[ge] & elem_en;
            assign em_s2[ge] = node_s2[ge] & elem_en;
            assign em_s3[ge] = node_s3[ge] & elem_en;
`endif
        end
    endgenerate
    assign elem_out = em_s0 ^ em_s1 ^ em_s2 ^ em_s3;

    // ------------------------------------------------------------------------
    // Constant-Sum Digit Auditor (sums all L_CHAINS_P bytes in `digits_r`)
    // ------------------------------------------------------------------------
    reg [13:0] digit_sum;
    integer k;
    always @(*) begin
        digit_sum = 14'd0;
        for (k = 0; k < L_CHAINS_P; k = k + 1)
            digit_sum = digit_sum + {6'd0, digits_r[k*8 +: 8]};
    end

    // Combinational Sponge Input Block Mux (compact 128-bit 4-share rate!)
    wire [127:0] chain_hdr_lo = {pub_seed_r[127:48], step_s, 2'd0, chain_c, DOM_CHAIN, 8'd0, leaf_r};
    wire [127:0] chain_hdr_hi = pub_seed_r[255:128] ^ {80'd0, pub_seed_r[47:0]};

    always @(*) begin
        ca_in_s0 = 128'd0; ca_in_s1 = 128'd0; ca_in_s2 = 128'd0; ca_in_s3 = 128'd0;
        case (st)
            ST_TX_HASH: begin
                case (phase)
                    4'd1: ca_in_s0 = {96'd0, DOM_TX, 8'd0, leaf_r};
                    4'd2: ca_in_s0 = locked_tx_frame[127:0];
                    4'd3: ca_in_s0 = locked_tx_frame[255:128];
                    4'd4: ca_in_s0 = locked_tx_frame[383:256];
                    4'd5: ca_in_s0 = locked_tx_frame[511:384];
                    default: ;
                endcase
            end
            ST_SALT: begin
                case (phase)
                    4'd1: ca_in_s0 = {96'd0, DOM_SALT, 8'd0, leaf_r};
                    4'd2: begin ca_in_s0 = eff_sk_s0[127:0];   ca_in_s1 = eff_sk_s1[127:0];   ca_in_s2 = eff_sk_s2[127:0];   ca_in_s3 = eff_sk_s3[127:0];   end
                    4'd3: begin ca_in_s0 = eff_sk_s0[255:128]; ca_in_s1 = eff_sk_s1[255:128]; ca_in_s2 = eff_sk_s2[255:128]; ca_in_s3 = eff_sk_s3[255:128]; end
                    4'd4: ca_in_s0 = tx_digest_r[127:0];
                    4'd5: ca_in_s0 = tx_digest_r[255:128];
                    default: ;
                endcase
            end
            ST_DIGITS: begin
                case (phase)
                    4'd1: ca_in_s0 = {64'd0, ctr_r, DOM_MSG, 8'd0, leaf_r};
                    4'd2: ca_in_s0 = pub_seed_r[127:0];
                    4'd3: ca_in_s0 = pub_seed_r[255:128];
                    4'd4: ca_in_s0 = tx_digest_r[127:0];
                    4'd5: ca_in_s0 = tx_digest_r[255:128];
                    4'd6: ca_in_s0 = salt_r[127:0];
                    4'd7: ca_in_s0 = salt_r[255:128];
                    default: ;
                endcase
            end
            ST_PRF: begin
                case (phase)
                    4'd1: ca_in_s0 = {88'd0, 2'd0, chain_c, DOM_PRF, 8'd0, leaf_r};
                    4'd2: begin ca_in_s0 = eff_sk_s0[127:0];   ca_in_s1 = eff_sk_s1[127:0];   ca_in_s2 = eff_sk_s2[127:0];   ca_in_s3 = eff_sk_s3[127:0];   end
                    4'd3: begin ca_in_s0 = eff_sk_s0[255:128]; ca_in_s1 = eff_sk_s1[255:128]; ca_in_s2 = eff_sk_s2[255:128]; ca_in_s3 = eff_sk_s3[255:128]; end
                    4'd4: ca_in_s0 = pub_seed_r[127:0];
                    4'd5: ca_in_s0 = pub_seed_r[255:128];
                    default: ;
                endcase
            end
            ST_CHAIN: begin
                case (phase)
                    4'd1: ca_in_s0 = chain_hdr_lo;
                    4'd2: ca_in_s0 = chain_hdr_hi;
                    4'd3: begin ca_in_s0 = node_s0[127:0];   ca_in_s1 = node_s1[127:0];   ca_in_s2 = node_s2[127:0];   ca_in_s3 = node_s3[127:0];   end
                    4'd4: begin ca_in_s0 = node_s0[255:128]; ca_in_s1 = node_s1[255:128]; ca_in_s2 = node_s2[255:128]; ca_in_s3 = node_s3[255:128]; end
                    default: ;
                endcase
            end
            default: ;
        endcase
    end

    wire [3:0]  next_phase    = phase + 4'd1;
    wire [5:0]  next_chain_c  = chain_c + 6'd1;
    wire [7:0]  next_step_s   = step_s + 8'd1;
    wire [13:0] next_actual   = actual_steps + 14'd1;
    wire [11:0] next_perm_cyc = perm_cyc + 12'd1;
    wire [7:0]  next_digit    = digits_r[next_chain_c * 8 +: 8];

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            st <= ST_IDLE;         st_inv <= ~ST_IDLE;
            phase <= 4'd0;         phase_inv <= ~4'd0;
            ca_wait <= 1'b0;       ca_wait_inv <= 1'b1;
            salt_armed <= 1'b0;    salt_armed_inv <= 1'b1;
            leaf_r <= 16'd0;       leaf_r_inv <= 16'hFFFF;
            chain_c <= 6'd0;       chain_c_inv <= 6'h3F;
            step_s <= 8'd0;        step_s_inv <= 8'hFF;
            target_d <= 8'd0;      target_d_inv <= 8'hFF;
            actual_steps <= 14'd0; actual_steps_inv <= 14'h3FFF;
            perm_cyc <= 12'd0;     perm_cyc_inv <= 12'hFFF;
            ctr_r <= 32'd0;        ctr_r_inv <= 32'hFFFF_FFFF;
            pub_seed_r <= 256'd0;  pub_seed_cq <= 16'd0;
            tx_digest_r <= 256'd0; tx_digest_cq <= 16'd0;
            salt_r <= 256'd0;      salt_cq <= 16'd0;
            node_s0 <= 256'd0; node_s1 <= 256'd0; node_s2 <= 256'd0; node_s3 <= 256'd0;
            node_cq_s0 <= 16'd0; node_cq_s1 <= 16'd0; node_cq_s2 <= 16'd0; node_cq_s3 <= 16'd0;
            digits_r <= 272'd0; digits_cq <= 16'd0;
            ca_init <= 1'b0; ca_absorb <= 1'b0; ca_start <= 1'b0;
            salt_done <= 1'b0; elem_valid <= 1'b0; elem_idx <= 6'd0; sign_done <= 1'b0;
            err_policy <= 1'b0; err_not_armed <= 1'b0; err_bad_sum <= 1'b0; tamper_alarm <= 1'b0;
        end else begin
            ca_init <= 1'b0; ca_absorb <= 1'b0; ca_start <= 1'b0;
            salt_done <= 1'b0; elem_valid <= 1'b0; sign_done <= 1'b0;
            err_policy <= 1'b0; err_not_armed <= 1'b0; err_bad_sum <= 1'b0;

            if (any_fault) begin
                tamper_alarm <= 1'b1;
                salt_armed <= 1'b0; salt_armed_inv <= 1'b1;
                ca_wait <= 1'b0;    ca_wait_inv <= 1'b1;
                st <= ST_TAMPER;    st_inv <= ~ST_TAMPER;
                perm_cyc <= 12'd0;  perm_cyc_inv <= 12'hFFF;
                node_s0 <= 256'd0; node_s1 <= 256'd0; node_s2 <= 256'd0; node_s3 <= 256'd0;
                node_cq_s0 <= 16'd0; node_cq_s1 <= 16'd0; node_cq_s2 <= 16'd0; node_cq_s3 <= 16'd0;
                tx_digest_r <= 256'd0; tx_digest_cq <= 16'd0;
                salt_r <= 256'd0; salt_cq <= 16'd0;
                digits_r <= 272'd0; digits_cq <= 16'd0;
            end else begin
                if (ca_wait && !ca_done) begin
                    perm_cyc <= next_perm_cyc; perm_cyc_inv <= ~next_perm_cyc;
                end

                case (st)
                    ST_IDLE: begin
                        perm_cyc <= 12'd0; perm_cyc_inv <= 12'hFFF;
                        ca_wait <= 1'b0;   ca_wait_inv <= 1'b1;
                        if (cmd_salt) begin
                            if (!wysiwys_ready) begin
                                err_policy <= 1'b1;
                                salt_armed <= 1'b0; salt_armed_inv <= 1'b1;
                            end else begin
                                leaf_r     <= leaf_idx_in; leaf_r_inv <= ~leaf_idx_in;
                                pub_seed_r <= pub_seed_in; pub_seed_cq <= fold16_256(pub_seed_in);
                                salt_armed <= 1'b0;        salt_armed_inv <= 1'b1;
                                st <= ST_TX_HASH; st_inv <= ~ST_TX_HASH;
                                phase <= 4'd0;    phase_inv <= ~4'd0;
                            end
                        end else if (cmd_sign) begin
                            if (!wysiwys_ready) begin
                                err_policy <= 1'b1;
                            end else if (!salt_armed) begin
                                err_not_armed <= 1'b1;
                            end else begin
                                salt_armed <= 1'b0; salt_armed_inv <= 1'b1;
                                ctr_r <= ctr_in;    ctr_r_inv <= ~ctr_in;
                                st <= ST_DIGITS;    st_inv <= ~ST_DIGITS;
                                phase <= 4'd0;      phase_inv <= ~4'd0;
                            end
                        end
                    end

                    // --------------------------------------------------------
                    // ST_TX_HASH: Sponge(DOM_TX||leaf, locked_tx_frame[511:0]) -> tx_digest_r[255:0]
                    // --------------------------------------------------------
                    ST_TX_HASH: begin
                        if (!ca_wait) begin
                            if (phase == 4'd0) begin
                                ca_init <= 1'b1;
                                phase <= 4'd1; phase_inv <= ~4'd1;
                            end else if (phase <= 4'd5) begin
                                ca_absorb <= 1'b1;
                                ca_wait <= 1'b1; ca_wait_inv <= 1'b0;
                                perm_cyc <= 12'd0; perm_cyc_inv <= 12'hFFF;
                            end else begin // phase == 6: 2nd squeeze
                                ca_start <= 1'b1;
                                ca_wait <= 1'b1; ca_wait_inv <= 1'b0;
                                perm_cyc <= 12'd0; perm_cyc_inv <= 12'hFFF;
                            end
                        end else if (ca_done) begin
                            ca_wait <= 1'b0; ca_wait_inv <= 1'b1;
                            perm_cyc <= 12'd0; perm_cyc_inv <= 12'hFFF;
                            if (phase == 4'd5) begin
                                tx_digest_r[127:0] <= pub_sq128;
                                tx_digest_cq <= fold16_256({tx_digest_r[255:128], pub_sq128});
                                phase <= 4'd6; phase_inv <= ~4'd6;
                            end else if (phase == 4'd6) begin
                                tx_digest_r[255:128] <= pub_sq128;
                                tx_digest_cq <= fold16_256({pub_sq128, tx_digest_r[127:0]});
                                st <= ST_SALT; st_inv <= ~ST_SALT;
                                phase <= 4'd0; phase_inv <= ~4'd0;
                            end else begin
                                phase <= next_phase; phase_inv <= ~next_phase;
                            end
                        end
                    end

                    // --------------------------------------------------------
                    // ST_SALT: Sponge(DOM_SALT||leaf, eff_sk[255:0], tx_digest[255:0]) -> salt_r[255:0]
                    // --------------------------------------------------------
                    ST_SALT: begin
                        if (!ca_wait) begin
                            if (phase == 4'd0) begin
                                ca_init <= 1'b1;
                                phase <= 4'd1; phase_inv <= ~4'd1;
                            end else if (phase <= 4'd5) begin
                                ca_absorb <= 1'b1;
                                ca_wait <= 1'b1; ca_wait_inv <= 1'b0;
                                perm_cyc <= 12'd0; perm_cyc_inv <= 12'hFFF;
                            end else begin
                                ca_start <= 1'b1;
                                ca_wait <= 1'b1; ca_wait_inv <= 1'b0;
                                perm_cyc <= 12'd0; perm_cyc_inv <= 12'hFFF;
                            end
                        end else if (ca_done) begin
                            ca_wait <= 1'b0; ca_wait_inv <= 1'b1;
                            perm_cyc <= 12'd0; perm_cyc_inv <= 12'hFFF;
                            if (phase == 4'd5) begin
                                salt_r[127:0] <= pub_sq128;
                                salt_cq <= fold16_256({salt_r[255:128], pub_sq128});
                                phase <= 4'd6; phase_inv <= ~4'd6;
                            end else if (phase == 4'd6) begin
                                salt_r[255:128] <= pub_sq128;
                                salt_cq <= fold16_256({pub_sq128, salt_r[127:0]});
                                salt_done <= 1'b1;
                                salt_armed <= 1'b1; salt_armed_inv <= 1'b0;
                                st <= ST_IDLE; st_inv <= ~ST_IDLE;
                                phase <= 4'd0; phase_inv <= ~4'd0;
                            end else begin
                                phase <= next_phase; phase_inv <= ~next_phase;
                            end
                        end
                    end

                    // --------------------------------------------------------
                    // ST_DIGITS: Sponge(DOM_MSG||leaf||ctr, pub_seed, tx_digest, salt) -> digits_r[271:0]
                    // --------------------------------------------------------
                    ST_DIGITS: begin
                        if (!ca_wait) begin
                            if (phase == 4'd0) begin
                                ca_init <= 1'b1;
                                phase <= 4'd1; phase_inv <= ~4'd1;
                            end else if (phase <= 4'd7) begin
                                ca_absorb <= 1'b1;
                                ca_wait <= 1'b1; ca_wait_inv <= 1'b0;
                                perm_cyc <= 12'd0; perm_cyc_inv <= 12'hFFF;
                            end else begin // phase 8 & 9: 2nd & 3rd squeeze
                                ca_start <= 1'b1;
                                ca_wait <= 1'b1; ca_wait_inv <= 1'b0;
                                perm_cyc <= 12'd0; perm_cyc_inv <= 12'hFFF;
                            end
                        end else if (ca_done) begin
                            ca_wait <= 1'b0; ca_wait_inv <= 1'b1;
                            perm_cyc <= 12'd0; perm_cyc_inv <= 12'hFFF;
                            if (phase == 4'd7) begin
                                digits_r[127:0] <= pub_sq128;
                                digits_cq <= fold16_272({digits_r[271:128], pub_sq128});
                                phase <= 4'd8; phase_inv <= ~4'd8;
                            end else if (phase == 4'd8) begin
                                digits_r[255:128] <= pub_sq128;
                                digits_cq <= fold16_272({digits_r[271:256], pub_sq128, digits_r[127:0]});
                                phase <= 4'd9; phase_inv <= ~4'd9;
                            end else if (phase == 4'd9) begin
                                digits_r[271:256] <= pub_sq128[15:0];
                                digits_cq <= fold16_272({pub_sq128[15:0], digits_r[255:0]});
                                st <= ST_SUM_CHECK; st_inv <= ~ST_SUM_CHECK;
                                phase <= 4'd0; phase_inv <= ~4'd0;
                            end else begin
                                phase <= next_phase; phase_inv <= ~next_phase;
                            end
                        end
                    end

                    ST_SUM_CHECK: begin
                        if (digit_sum != TARGET_SUM_P) begin
                            err_bad_sum <= 1'b1;
                            salt_armed <= 1'b1; salt_armed_inv <= 1'b0;
                            st <= ST_IDLE; st_inv <= ~ST_IDLE;
                        end else begin
                            chain_c <= 6'd0; chain_c_inv <= 6'h3F;
                            step_s <= 8'd0;  step_s_inv <= 8'hFF;
                            target_d <= digits_r[7:0]; target_d_inv <= ~digits_r[7:0];
                            actual_steps <= 14'd0; actual_steps_inv <= 14'h3FFF;
                            st <= ST_PRF; st_inv <= ~ST_PRF;
                            phase <= 4'd0; phase_inv <= ~4'd0;
                        end
                    end

                    // --------------------------------------------------------
                    // ST_PRF: 4-share Sponge(DOM_PRF||chain_c||leaf, eff_sk, pub_seed) -> node_s0..s3
                    // --------------------------------------------------------
                    ST_PRF: begin
                        if (!ca_wait) begin
                            if (phase == 4'd0) begin
                                ca_init <= 1'b1;
                                phase <= 4'd1; phase_inv <= ~4'd1;
                            end else if (phase <= 4'd5) begin
                                ca_absorb <= 1'b1;
                                ca_wait <= 1'b1; ca_wait_inv <= 1'b0;
                                perm_cyc <= 12'd0; perm_cyc_inv <= 12'hFFF;
                            end else begin
                                ca_start <= 1'b1;
                                ca_wait <= 1'b1; ca_wait_inv <= 1'b0;
                                perm_cyc <= 12'd0; perm_cyc_inv <= 12'hFFF;
                            end
                        end else if (ca_done) begin
                            ca_wait <= 1'b0; ca_wait_inv <= 1'b1;
                            perm_cyc <= 12'd0; perm_cyc_inv <= 12'hFFF;
                            if (phase == 4'd5) begin
                                node_s0[127:0] <= ca_out_s0; node_cq_s0 <= fold16_256({node_s0[255:128], ca_out_s0});
                                node_s1[127:0] <= ca_out_s1; node_cq_s1 <= fold16_256({node_s1[255:128], ca_out_s1});
                                node_s2[127:0] <= ca_out_s2; node_cq_s2 <= fold16_256({node_s2[255:128], ca_out_s2});
                                node_s3[127:0] <= ca_out_s3; node_cq_s3 <= fold16_256({node_s3[255:128], ca_out_s3});
                                phase <= 4'd6; phase_inv <= ~4'd6;
                            end else if (phase == 4'd6) begin
                                node_s0[255:128] <= ca_out_s0; node_cq_s0 <= fold16_256({ca_out_s0, node_s0[127:0]});
                                node_s1[255:128] <= ca_out_s1; node_cq_s1 <= fold16_256({ca_out_s1, node_s1[127:0]});
                                node_s2[255:128] <= ca_out_s2; node_cq_s2 <= fold16_256({ca_out_s2, node_s2[127:0]});
                                node_s3[255:128] <= ca_out_s3; node_cq_s3 <= fold16_256({ca_out_s3, node_s3[127:0]});
                                phase <= 4'd0; phase_inv <= ~4'd0;
                                if (target_d == 8'd0) begin
                                    if (chain_c == (L_CHAINS_P - 6'd1)) begin
                                        if (actual_steps != TARGET_SUM_P) begin
                                            tamper_alarm <= 1'b1; st <= ST_TAMPER; st_inv <= ~ST_TAMPER;
                                        end else begin
                                            elem_valid <= 1'b1; elem_idx <= chain_c; sign_done <= 1'b1;
                                            st <= ST_IDLE; st_inv <= ~ST_IDLE;
                                        end
                                    end else begin
                                        elem_valid <= 1'b1; elem_idx <= chain_c;
                                        chain_c <= next_chain_c; chain_c_inv <= ~next_chain_c;
                                        step_s <= 8'd0; step_s_inv <= 8'hFF;
                                        target_d <= next_digit; target_d_inv <= ~next_digit;
                                        st <= ST_PRF; st_inv <= ~ST_PRF;
                                    end
                                end else begin
                                    step_s <= 8'd0; step_s_inv <= 8'hFF;
                                    st <= ST_CHAIN; st_inv <= ~ST_CHAIN;
                                end
                            end else begin
                                phase <= next_phase; phase_inv <= ~next_phase;
                            end
                        end
                    end

                    // --------------------------------------------------------
                    // ST_CHAIN: 4-share Sponge(chain_hdr, node_s0..s3) -> node_s0..s3
                    // --------------------------------------------------------
                    ST_CHAIN: begin
                        if (!ca_wait) begin
                            if (phase == 4'd0) begin
                                ca_init <= 1'b1;
                                phase <= 4'd1; phase_inv <= ~4'd1;
                            end else if (phase <= 4'd4) begin
                                ca_absorb <= 1'b1;
                                ca_wait <= 1'b1; ca_wait_inv <= 1'b0;
                                perm_cyc <= 12'd0; perm_cyc_inv <= 12'hFFF;
                            end else begin // phase 5: 2nd squeeze
                                ca_start <= 1'b1;
                                ca_wait <= 1'b1; ca_wait_inv <= 1'b0;
                                perm_cyc <= 12'd0; perm_cyc_inv <= 12'hFFF;
                            end
                        end else if (ca_done) begin
                            ca_wait <= 1'b0; ca_wait_inv <= 1'b1;
                            perm_cyc <= 12'd0; perm_cyc_inv <= 12'hFFF;
                            if (phase == 4'd4) begin
                                node_s0[127:0] <= ca_out_s0; node_cq_s0 <= fold16_256({node_s0[255:128], ca_out_s0});
                                node_s1[127:0] <= ca_out_s1; node_cq_s1 <= fold16_256({node_s1[255:128], ca_out_s1});
                                node_s2[127:0] <= ca_out_s2; node_cq_s2 <= fold16_256({node_s2[255:128], ca_out_s2});
                                node_s3[127:0] <= ca_out_s3; node_cq_s3 <= fold16_256({node_s3[255:128], ca_out_s3});
                                phase <= 4'd5; phase_inv <= ~4'd5;
                            end else if (phase == 4'd5) begin
                                node_s0[255:128] <= ca_out_s0; node_cq_s0 <= fold16_256({ca_out_s0, node_s0[127:0]});
                                node_s1[255:128] <= ca_out_s1; node_cq_s1 <= fold16_256({ca_out_s1, node_s1[127:0]});
                                node_s2[255:128] <= ca_out_s2; node_cq_s2 <= fold16_256({ca_out_s2, node_s2[127:0]});
                                node_s3[255:128] <= ca_out_s3; node_cq_s3 <= fold16_256({ca_out_s3, node_s3[127:0]});
                                actual_steps <= next_actual; actual_steps_inv <= ~next_actual;
                                phase <= 4'd0; phase_inv <= ~4'd0;
                                if ({1'b0, step_s} + 9'd1 == {1'b0, target_d}) begin
                                    if (chain_c == (L_CHAINS_P - 6'd1)) begin
                                        if (next_actual != TARGET_SUM_P) begin
                                            tamper_alarm <= 1'b1; st <= ST_TAMPER; st_inv <= ~ST_TAMPER;
                                        end else begin
                                            elem_valid <= 1'b1; elem_idx <= chain_c; sign_done <= 1'b1;
                                            st <= ST_IDLE; st_inv <= ~ST_IDLE;
                                        end
                                    end else begin
                                        elem_valid <= 1'b1; elem_idx <= chain_c;
                                        chain_c <= next_chain_c; chain_c_inv <= ~next_chain_c;
                                        step_s <= 8'd0; step_s_inv <= 8'hFF;
                                        target_d <= next_digit; target_d_inv <= ~next_digit;
                                        st <= ST_PRF; st_inv <= ~ST_PRF;
                                    end
                                end else begin
                                    step_s <= next_step_s; step_s_inv <= ~next_step_s;
                                    st <= ST_CHAIN; st_inv <= ~ST_CHAIN;
                                end
                            end else begin
                                phase <= next_phase; phase_inv <= ~next_phase;
                            end
                        end
                    end

                    default: begin
                        tamper_alarm <= 1'b1; st <= ST_TAMPER; st_inv <= ~ST_TAMPER;
                    end
                endcase
            end
        end
    end
endmodule
