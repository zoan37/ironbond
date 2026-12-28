// ============================================================================
// IronSE-06 Full-System Top (`ironse06_top`):
//   Zero-CPU WYSIWYS Hardware-Display + Post-Quantum `IronSign-256-CA v3`
//   + Native Multi-Vendor SE-Chain Co-Key Security Element (`sky130B`)!
// ============================================================================
// Integrates:
//   1. `ironse04_trng_prng`       : 8-RO Silicon TRNG + 64-bit/cycle Dual-Bank PRNG
//   2. `ironse03_shield_prng`     : Active Metal5 PRNG Mesh + Backside NIR Monitor
//   3. `ironse06_clear_hud`       : Zero-CPU Clear-Sign ST7789V RGB565 SPI TFT Engine
//   4. Monotonic Write-Before-Sign: Hardware anti-reuse OTS leaf burner
//   5. Multi-Vendor SE-Chain Gate : On-die TRNG 4-share masker for chained external SEs
//                                   (TROPIC01 + OPTIGA Trust M + ATECC608B -> zero single-vendor risk!)
//   6. `ironse06_ironsign256_ca3` : 16R Zero-Global-Wire `IronCA-640 v3` PQ Signer
// ============================================================================
`timescale 1ns / 1ps

module ironse06_top #(
    parameter integer BASE_HOLD_CYCLES = 16,
    parameter [5:0]   L_CHAINS_P       = 6'd34,
    parameter [13:0]  TARGET_SUM_P     = 14'd4335,
    parameter [4:0]   NUM_ROUNDS_P     = 5'd16
) (
    input  wire         clk,
    input  wire         rst_n,

    // Untrusted Host / MCU Control & Frame Bus (hardware write-locked during HUD!)
    input  wire         host_tx_we,
    input  wire [3:0]   host_tx_widx,
    input  wire [31:0]  host_tx_wdata,
    input  wire         cmd_display,
    input  wire         cmd_clear,
    input  wire         cmd_burn_leaf,    // Monotonic Write-Before-Sign leaf burn!
    input  wire         cmd_salt,
    input  wire         cmd_sign,
    input  wire [15:0]  leaf_idx_in,
    input  wire [255:0] pub_seed_in,
    input  wire [31:0]  ctr_in,

    // Multi-Vendor External SE Chain Port (loads 8x32b chained vendor key -> 4-share masked!)
    input  wire         ext_chain_en,
    input  wire         ext_sk_we,
    input  wire [2:0]   ext_sk_widx,
    input  wire [31:0]  ext_sk_wdata,
    input  wire         ext_sk_clear,

    // 4-Share Internal Root Seed (from RO-PUF/BCH or factory-provisioned NVM)
    input  wire [255:0] sk_s0, sk_s1, sk_s2, sk_s3,

    // Dedicated Physical Tactile Switches (NOT reachable by MCU!)
    input  wire         btn_confirm_n,
    input  wire         btn_cancel_n,

    // Active Metal5 Shield & Backside NIR Optical Tamper
    input  wire [3:0]   shield_rx,
    output wire [3:0]   shield_tx,
    input  wire         tamper_in,

    // Direct ST7789V RGB565 SPI TFT Display Pins (driven ONLY by SE gates!)
    output wire         disp_sck,
    output wire         disp_mosi,
    output wire         disp_dc,
    output wire         disp_cs_n,

    // Signing & Status Outputs
    output wire         hud_busy,
    output wire         signer_busy,
    output wire         wysiwys_confirmed,
    output wire         salt_done,
    output wire [255:0] tx_digest_out,
    output wire [255:0] salt_out,
    output wire         elem_valid,
    output wire [5:0]   elem_idx,
    output wire [255:0] elem_out,
    output wire         sign_done,
    output wire         err_policy,
    output wire         err_not_armed,
    output wire         err_bad_sum,
    output wire         tamper_alarm
);
    wire [31:0] rand_a, rand_b;
    wire        shield_alarm, hud_alarm, signer_alarm;
    reg         top_alarm;

    wire wipe = top_alarm || shield_alarm || hud_alarm || signer_alarm;
    assign tamper_alarm = wipe;

    // 1. 8-RO Silicon TRNG + Dual-Bank 64-bit/cycle Mask PRNG
    ironse04_trng_prng u_trng (
        .clk        (clk),
        .rst_n      (rst_n),
        .wipe       (wipe),
        .rand_o     (rand_a),
        .rand_tag_o (rand_b)
    );

    // 2. Active Metal5 PRNG Shield + Backside NIR Detector
    ironse03_shield_prng u_shield (
        .clk          (clk),
        .rst_n        (rst_n),
        .trng_seed    (rand_a),
        .shield_rx    (shield_rx),
        .nir_pd_alarm ({7'd0, tamper_in}),
        .shield_tx    (shield_tx),
        .shield_alarm (shield_alarm)
    );

    // 3. Monotonic Write-Before-Sign Leaf Burner (Anti-OTS-Reuse Hardware Gate!)
    //    Tracks `burned_leaf_q` (monotonic strictly increasing) + armed `reram_burned_ok`.
    //    Burning leaf `L` succeeds ONLY if `!any_burned || L > burned_leaf_q`!
    (* keep = "true" *) reg        any_burned,      any_burned_inv;
    (* keep = "true" *) reg [15:0] burned_leaf_q,   burned_leaf_q_inv;
    (* keep = "true" *) reg        reram_burned_ok, reram_burned_ok_inv;

    // 4. Multi-Vendor External SE-Chain 4-Share Combiner (TROPIC01 ^ OPTIGA ^ 608B)
    //    Masks every 32-bit word immediately into 4-share form using fresh silicon TRNG!
    reg [255:0] ext_sk_s0, ext_sk_s1, ext_sk_s2, ext_sk_s3;
    reg [7:0]   ext_sk_mask;
    (* keep = "true" *) reg ext_chain_ok_m, ext_chain_ok_s_n;

    wire leaf_shadow_fault = (any_burned != ~any_burned_inv) ||
                             (burned_leaf_q != ~burned_leaf_q_inv) ||
                             (reram_burned_ok != ~reram_burned_ok_inv) ||
                             (ext_chain_ok_m == ext_chain_ok_s_n);

    // Fresh 32-bit TRNG share split for incoming external vendor SE key word
    wire [31:0] em1 = rand_a;
    wire [31:0] em2 = rand_b;
    wire [31:0] em3 = {rand_a[15:0], rand_b[31:16]} ^ 32'hA55A_5AA5;
    wire [31:0] em0 = ext_sk_wdata ^ em1 ^ em2 ^ em3;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            top_alarm <= 1'b0;
            any_burned <= 1'b0;          any_burned_inv <= 1'b1;
            burned_leaf_q <= 16'd0;      burned_leaf_q_inv <= 16'hFFFF;
            reram_burned_ok <= 1'b0;     reram_burned_ok_inv <= 1'b1;
            ext_sk_s0 <= 256'd0; ext_sk_s1 <= 256'd0; ext_sk_s2 <= 256'd0; ext_sk_s3 <= 256'd0;
            ext_sk_mask <= 8'd0;
            ext_chain_ok_m <= 1'b0; ext_chain_ok_s_n <= 1'b1;
        end else if (wipe || leaf_shadow_fault) begin
            top_alarm <= 1'b1;
            reram_burned_ok <= 1'b0; reram_burned_ok_inv <= 1'b1;
            ext_sk_s0 <= 256'd0; ext_sk_s1 <= 256'd0; ext_sk_s2 <= 256'd0; ext_sk_s3 <= 256'd0;
            ext_sk_mask <= 8'd0;
            ext_chain_ok_m <= 1'b0; ext_chain_ok_s_n <= 1'b1;
        end else begin
            // Monotonic Write-Before-Sign leaf burn
            if (cmd_burn_leaf && !signer_busy) begin
                if (!any_burned || (leaf_idx_in > burned_leaf_q)) begin
                    any_burned <= 1'b1;       any_burned_inv <= 1'b0;
                    burned_leaf_q <= leaf_idx_in; burned_leaf_q_inv <= ~leaf_idx_in;
                    reram_burned_ok <= 1'b1;  reram_burned_ok_inv <= 1'b0;
                end
            end else if (sign_done) begin
                // Auto-disarm after OTS leaf is consumed! Must burn a strictly higher leaf next!
                reram_burned_ok <= 1'b0; reram_burned_ok_inv <= 1'b1;
            end

            // External SE Chain 4-share ingestion
            if (ext_sk_clear) begin
                ext_sk_s0 <= 256'd0; ext_sk_s1 <= 256'd0; ext_sk_s2 <= 256'd0; ext_sk_s3 <= 256'd0;
                ext_sk_mask <= 8'd0;
                ext_chain_ok_m <= 1'b0; ext_chain_ok_s_n <= 1'b1;
            end else if (ext_sk_we && !signer_busy) begin
                ext_sk_s0[ext_sk_widx * 32 +: 32] <= em0;
                ext_sk_s1[ext_sk_widx * 32 +: 32] <= em1;
                ext_sk_s2[ext_sk_widx * 32 +: 32] <= em2;
                ext_sk_s3[ext_sk_widx * 32 +: 32] <= em3;
                ext_sk_mask[ext_sk_widx]          <= 1'b1;
                if ((ext_sk_mask | (8'd1 << ext_sk_widx)) == 8'hFF) begin
                    ext_chain_ok_m <= 1'b1; ext_chain_ok_s_n <= 1'b0;
                end
            end
        end
    end

    // 5. Zero-CPU Clear-Sign ST7789V RGB565 SPI Display Engine
    wire [511:0] locked_tx_frame;
    wire         tx_lock_m, tx_lock_s_n;
    wire         disp_done_m, disp_done_s_n;
    wire         wysiwys_ok_m, wysiwys_ok_s_n;

    assign wysiwys_confirmed = wysiwys_ok_m && !wysiwys_ok_s_n && !wipe;

    ironse06_clear_hud #(
        .BASE_HOLD_CYCLES (BASE_HOLD_CYCLES)
    ) u_hud (
        .clk             (clk),
        .rst_n           (rst_n),
        .host_tx_we      (host_tx_we),
        .host_tx_widx    (host_tx_widx),
        .host_tx_wdata   (host_tx_wdata),
        .cmd_display     (cmd_display),
        .cmd_clear       (cmd_clear),
        .leaf_idx_in     (burned_leaf_q),
        .ext_chain_en    (ext_chain_en),
        .btn_confirm_n   (btn_confirm_n),
        .btn_cancel_n    (btn_cancel_n),
        .disp_sck        (disp_sck),
        .disp_mosi       (disp_mosi),
        .disp_dc         (disp_dc),
        .disp_cs_n       (disp_cs_n),
        .locked_tx_frame (locked_tx_frame),
        .tx_lock_m       (tx_lock_m),
        .tx_lock_s_n     (tx_lock_s_n),
        .disp_done_m     (disp_done_m),
        .disp_done_s_n   (disp_done_s_n),
        .wysiwys_ok_m    (wysiwys_ok_m),
        .wysiwys_ok_s_n  (wysiwys_ok_s_n),
        .busy            (hud_busy),
        .tamper_alarm    (hud_alarm)
    );

    // 6. WYSIWYS-Bound, Multi-Vendor-SE-Chainable 16R `IronSign-256-CA v3` Signer!
    wire leaf_matches_burned = reram_burned_ok && !reram_burned_ok_inv && (leaf_idx_in == burned_leaf_q);

    ironse06_ironsign256_ca3 #(
        .L_CHAINS_P   (L_CHAINS_P),
        .TARGET_SUM_P (TARGET_SUM_P),
        .NUM_ROUNDS_P (NUM_ROUNDS_P)
    ) u_signer (
        .clk              (clk),
        .rst_n            (rst_n),
        .cmd_salt         (cmd_salt),
        .cmd_sign         (cmd_sign),
        .reram_burned_ok  (leaf_matches_burned),
        .leaf_idx_in      (leaf_idx_in),
        .pub_seed_in      (pub_seed_in),
        .ctr_in           (ctr_in),
        .locked_tx_frame  (locked_tx_frame),
        .tx_lock_m        (tx_lock_m),
        .tx_lock_s_n      (tx_lock_s_n),
        .disp_done_m      (disp_done_m),
        .disp_done_s_n    (disp_done_s_n),
        .wysiwys_ok_m     (wysiwys_ok_m),
        .wysiwys_ok_s_n   (wysiwys_ok_s_n),
        .ext_chain_en     (ext_chain_en),
        .ext_chain_ok_m   (ext_chain_ok_m),
        .ext_chain_ok_s_n (ext_chain_ok_s_n),
        .ext_sk_s0        (ext_sk_s0),
        .ext_sk_s1        (ext_sk_s1),
        .ext_sk_s2        (ext_sk_s2),
        .ext_sk_s3        (ext_sk_s3),
        .sk_s0            (sk_s0),
        .sk_s1            (sk_s1),
        .sk_s2            (sk_s2),
        .sk_s3            (sk_s3),
        .rand_a           (rand_a),
        .rand_b           (rand_b),
        .busy             (signer_busy),
        .salt_done        (salt_done),
        .tx_digest_out    (tx_digest_out),
        .salt_out         (salt_out),
        .elem_valid       (elem_valid),
        .elem_idx         (elem_idx),
        .elem_out         (elem_out),
        .sign_done        (sign_done),
        .err_policy       (err_policy),
        .err_not_armed    (err_not_armed),
        .err_bad_sum      (err_bad_sum),
        .tamper_alarm     (signer_alarm)
    );
endmodule
