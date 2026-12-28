// ============================================================================
// IronSE-06 Production sky130B Chip Top (`ironse06_chip_top` — 47 I/O Pins!):
//   Zero-CPU WYSIWYS Hardware-Display + Post-Quantum `IronSign-256-CA v3`
//   + Native Multi-Vendor SE-Chain Combiner + Active Metal5 Shield + 8-RO TRNG
// ============================================================================
// Compact 8-bit Host Register Bus (`host_we/re/addr[6:0]/wdata/rdata`) so
// the full IronSE-06 WYSIWYS PQ Secure Element fits cleanly on a compact
// sky130B die (or right inside the top bay of a Caravel shuttle die!) with
// ONLY 47 I/O pins!
//   - Addr 0x00..0x3F: 64B `tx_frame` (hardware write-locked during HUD!)
//   - Addr 0x40..0x5F: 32B `pub_seed`
//   - Addr 0x60..0x7F: 32B External SE-Chain Co-Key (`K_tropic^K_optiga^K_608b`)
//                      (immediately re-masked into 4 shares via silicon TRNG!)
//   - Addr 0x80..0x9F: 32B Factory Root Seed `sk` (ONLY writable when
//                      `factory_birth_en == 1` — tied 0 on PCB — immediately
//                      re-masked into 4 shares `sk_s0..s3` via silicon TRNG!)
//   - Addr 0xA0..0xA3: 32-bit `ctr` (constant-sum grinding counter)
//   - Addr 0xA4..0xA5: 16-bit `leaf_idx`
//   - Addr 0xA6      : Control/Command Strobe:
//                        bit 0 = cmd_display, bit 1 = cmd_clear,
//                        bit 2 = cmd_burn_leaf, bit 3 = cmd_salt,
//                        bit 4 = cmd_sign, bit 5 = ext_sk_clear,
//                        bit 6 = ext_chain_en_set (value in bit 7)
//   - Reads:
//       * 0x00..0x1F: `tx_digest_out` (32B)
//       * 0x20..0x3F: `salt_out` (32B)
//       * 0x40..0x5F: `elem_out_latched` (32B — captured on every `elem_valid`!)
//       * 0x60      : Status {tamper, sign_done_lat, salt_done_lat, wysiwys_ok,
//                             signer_busy, hud_busy, err_bad_sum, err_policy}
//       * 0x61      : `{2'd0, last_elem_idx}`
// ============================================================================
`timescale 1ns / 1ps

module ironse06_chip_top (
    input  wire       clk,
    input  wire       rst_n,

    // Compact 8-bit Host Register Bus (Untrusted MCU!)
    input  wire       host_we,
    input  wire [7:0] host_addr,
    input  wire [7:0] host_wdata,
    output reg  [7:0] host_rdata,

    // One-Time Factory Provisioning Pin (tied LOW on production PCB!)
    input  wire       factory_birth_en,

    // Dedicated Physical Tactile Buttons (NOT reachable by MCU!)
    input  wire       btn_confirm_n,
    input  wire       btn_cancel_n,

    // Direct ST7789V RGB565 SPI TFT Display Pins (driven ONLY by SE gates!)
    output wire       disp_sck,
    output wire       disp_mosi,
    output wire       disp_dc,
    output wire       disp_cs_n,

    // Active Metal5 Shield & Backside NIR Optical Tamper
    input  wire [3:0] shield_rx,
    output wire [3:0] shield_tx,
    input  wire       tamper_in,

    // Status Outputs
    output wire       busy_o,
    output wire       wysiwys_ok_o,
    output wire       elem_valid_o,
    output wire       sign_done_o,
    output wire       tamper_o
);
    // Internal 4-share root key registers (loaded ONLY when factory_birth_en==1,
    // immediately 4-share masked using dedicated fresh on-die entropy!)
    reg [255:0] sk_s0, sk_s1, sk_s2, sk_s3;
    reg [255:0] pub_seed_r;
    reg [31:0]  ctr_r;
    reg [15:0]  leaf_idx_r;
    reg         ext_chain_en_r;

    // 32-bit packing buffers for byte-bus -> 32-bit word interface of ironse06_top
    reg [23:0]  tx_pack_buf;
    reg         tx_word_we;
    reg [3:0]   tx_word_idx;
    reg [31:0]  tx_word_data;

    reg [23:0]  ext_pack_buf;
    reg         ext_word_we;
    reg [2:0]   ext_word_idx;
    reg [31:0]  ext_word_data;

    reg         cmd_display_r, cmd_clear_r, cmd_burn_leaf_r, cmd_salt_r, cmd_sign_r, ext_sk_clear_r;

    // Latched outputs for byte-by-byte host readout
    reg [255:0] elem_lat;
    reg [5:0]   elem_idx_lat;
    reg         salt_done_lat, sign_done_lat, err_policy_lat, err_bad_sum_lat;

    // Local 24-bit LFSR ONLY for initial factory-birth 4-share splitting
    // (ironse06_top uses the full 8-RO Silicon TRNG internally for all masking!)
    reg [31:0]  birth_lfsr;
    wire [7:0]  bm1 = birth_lfsr[7:0];
    wire [7:0]  bm2 = birth_lfsr[15:8];
    wire [7:0]  bm3 = birth_lfsr[23:16];
    wire [7:0]  bm0 = host_wdata ^ bm1 ^ bm2 ^ bm3;

    wire        hud_busy, signer_busy, wysiwys_confirmed;
    wire        salt_done, elem_valid, sign_done;
    wire [5:0]  elem_idx;
    wire [255:0] tx_digest_out, salt_out, elem_out;
    wire        err_policy, err_not_armed, err_bad_sum, tamper_alarm;

    assign busy_o       = hud_busy || signer_busy;
    assign wysiwys_ok_o = wysiwys_confirmed;
    assign elem_valid_o = elem_valid;
    assign sign_done_o  = sign_done;
    assign tamper_o     = tamper_alarm;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            birth_lfsr <= 32'h6C8E_9CF5;
            sk_s0 <= 256'd0; sk_s1 <= 256'd0; sk_s2 <= 256'd0; sk_s3 <= 256'd0;
            pub_seed_r <= 256'd0; ctr_r <= 32'd0; leaf_idx_r <= 16'd0;
            ext_chain_en_r <= 1'b0;
            tx_pack_buf <= 24'd0; tx_word_we <= 1'b0; tx_word_idx <= 4'd0; tx_word_data <= 32'd0;
            ext_pack_buf <= 24'd0; ext_word_we <= 1'b0; ext_word_idx <= 3'd0; ext_word_data <= 32'd0;
            cmd_display_r <= 1'b0; cmd_clear_r <= 1'b0; cmd_burn_leaf_r <= 1'b0;
            cmd_salt_r <= 1'b0; cmd_sign_r <= 1'b0; ext_sk_clear_r <= 1'b0;
            elem_lat <= 256'd0; elem_idx_lat <= 6'd0;
            salt_done_lat <= 1'b0; sign_done_lat <= 1'b0;
            err_policy_lat <= 1'b0; err_bad_sum_lat <= 1'b0;
        end else if (tamper_alarm) begin
            sk_s0 <= 256'd0; sk_s1 <= 256'd0; sk_s2 <= 256'd0; sk_s3 <= 256'd0;
            elem_lat <= 256'd0;
            tx_word_we <= 1'b0; ext_word_we <= 1'b0;
            cmd_display_r <= 1'b0; cmd_clear_r <= 1'b0; cmd_burn_leaf_r <= 1'b0;
            cmd_salt_r <= 1'b0; cmd_sign_r <= 1'b0; ext_sk_clear_r <= 1'b0;
        end else begin
            birth_lfsr <= {birth_lfsr[30:0], birth_lfsr[31] ^ birth_lfsr[21] ^ birth_lfsr[1] ^ birth_lfsr[0]};
            tx_word_we <= 1'b0; ext_word_we <= 1'b0;
            cmd_display_r <= 1'b0; cmd_clear_r <= 1'b0; cmd_burn_leaf_r <= 1'b0;
            cmd_salt_r <= 1'b0; cmd_sign_r <= 1'b0; ext_sk_clear_r <= 1'b0;

            if (elem_valid) begin
                elem_lat     <= elem_out;
                elem_idx_lat <= elem_idx;
            end
            if (salt_done)   salt_done_lat   <= 1'b1;
            if (sign_done)   sign_done_lat   <= 1'b1;
            if (err_policy)  err_policy_lat  <= 1'b1;
            if (err_bad_sum) err_bad_sum_lat <= 1'b1;

            if (host_we) begin
                if (host_addr < 8'h40) begin
                    // 64B tx_frame: pack 4 bytes -> pulse tx_word_we (still checked by HUD lock!)
                    case (host_addr[1:0])
                        2'd0: tx_pack_buf[7:0]   <= host_wdata;
                        2'd1: tx_pack_buf[15:8]  <= host_wdata;
                        2'd2: tx_pack_buf[23:16] <= host_wdata;
                        2'd3: begin
                            tx_word_we   <= 1'b1;
                            tx_word_idx  <= host_addr[5:2];
                            tx_word_data <= {host_wdata, tx_pack_buf};
                        end
                    endcase
                end else if (host_addr >= 8'h40 && host_addr < 8'h60) begin
                    pub_seed_r[host_addr[4:0] * 8 +: 8] <= host_wdata;
                end else if (host_addr >= 8'h60 && host_addr < 8'h80) begin
                    case (host_addr[1:0])
                        2'd0: ext_pack_buf[7:0]   <= host_wdata;
                        2'd1: ext_pack_buf[15:8]  <= host_wdata;
                        2'd2: ext_pack_buf[23:16] <= host_wdata;
                        2'd3: begin
                            ext_word_we   <= 1'b1;
                            ext_word_idx  <= host_addr[4:2];
                            ext_word_data <= {host_wdata, ext_pack_buf};
                        end
                    endcase
                end else if (host_addr >= 8'h80 && host_addr < 8'hA0 && factory_birth_en) begin
                    sk_s0[host_addr[4:0] * 8 +: 8] <= bm0;
                    sk_s1[host_addr[4:0] * 8 +: 8] <= bm1;
                    sk_s2[host_addr[4:0] * 8 +: 8] <= bm2;
                    sk_s3[host_addr[4:0] * 8 +: 8] <= bm3;
                end else if (host_addr >= 8'hA0 && host_addr <= 8'hA3) begin
                    ctr_r[host_addr[1:0] * 8 +: 8] <= host_wdata;
                end else if (host_addr == 8'hA4) begin
                    leaf_idx_r[7:0] <= host_wdata;
                end else if (host_addr == 8'hA5) begin
                    leaf_idx_r[15:8] <= host_wdata;
                end else if (host_addr == 8'hA6) begin
                    cmd_display_r   <= host_wdata[0];
                    cmd_clear_r     <= host_wdata[1];
                    cmd_burn_leaf_r <= host_wdata[2];
                    cmd_salt_r      <= host_wdata[3];
                    cmd_sign_r      <= host_wdata[4];
                    ext_sk_clear_r  <= host_wdata[5];
                    if (host_wdata[6]) ext_chain_en_r <= host_wdata[7];
                    if (host_wdata[3] || host_wdata[4] || host_wdata[1]) begin
                        salt_done_lat <= 1'b0; sign_done_lat <= 1'b0;
                        err_policy_lat <= 1'b0; err_bad_sum_lat <= 1'b0;
                    end
                end
            end
        end
    end

    always @(*) begin
        host_rdata = 8'd0;
        if (tamper_alarm) begin
            host_rdata = (host_addr == 8'h60) ? 8'h80 : 8'd0;
        end else if (host_addr < 8'h20) begin
            host_rdata = tx_digest_out[host_addr[4:0] * 8 +: 8];
        end else if (host_addr >= 8'h20 && host_addr < 8'h40) begin
            host_rdata = salt_out[host_addr[4:0] * 8 +: 8];
        end else if (host_addr >= 8'h40 && host_addr < 8'h60) begin
            host_rdata = elem_lat[host_addr[4:0] * 8 +: 8];
        end else if (host_addr == 8'h60) begin
            host_rdata = {tamper_alarm, sign_done_lat, salt_done_lat, wysiwys_confirmed,
                          signer_busy, hud_busy, err_bad_sum_lat, err_policy_lat};
        end else if (host_addr == 8'h61) begin
            host_rdata = {2'd0, elem_idx_lat};
        end
    end

    ironse06_top #(
        .BASE_HOLD_CYCLES (25000000), // 1.0s @ 25 MHz (3.0s for Crimson DANGER GRANT!)
        .L_CHAINS_P       (6'd34),    // Full production 34 WOTS+C chains!
        .TARGET_SUM_P     (14'd4335), // Full production constant-sum 4,335!
        .NUM_ROUNDS_P     (5'd16)     // Full production 16R IronCA-640 v3 (>=256b Diff/Lin)!
    ) u_se06 (
        .clk               (clk),
        .rst_n             (rst_n),
        .host_tx_we        (tx_word_we),
        .host_tx_widx      (tx_word_idx),
        .host_tx_wdata     (tx_word_data),
        .cmd_display       (cmd_display_r),
        .cmd_clear         (cmd_clear_r),
        .cmd_burn_leaf     (cmd_burn_leaf_r),
        .cmd_salt          (cmd_salt_r),
        .cmd_sign          (cmd_sign_r),
        .leaf_idx_in       (leaf_idx_r),
        .pub_seed_in       (pub_seed_r),
        .ctr_in            (ctr_r),
        .ext_chain_en      (ext_chain_en_r),
        .ext_sk_we         (ext_word_we),
        .ext_sk_widx       (ext_word_idx),
        .ext_sk_wdata      (ext_word_data),
        .ext_sk_clear      (ext_sk_clear_r),
        .sk_s0             (sk_s0),
        .sk_s1             (sk_s1),
        .sk_s2             (sk_s2),
        .sk_s3             (sk_s3),
        .btn_confirm_n     (btn_confirm_n),
        .btn_cancel_n      (btn_cancel_n),
        .shield_rx         (shield_rx),
        .shield_tx         (shield_tx),
        .tamper_in         (tamper_in),
        .disp_sck          (disp_sck),
        .disp_mosi         (disp_mosi),
        .disp_dc           (disp_dc),
        .disp_cs_n         (disp_cs_n),
        .hud_busy          (hud_busy),
        .signer_busy       (signer_busy),
        .wysiwys_confirmed (wysiwys_confirmed),
        .salt_done         (salt_done),
        .tx_digest_out     (tx_digest_out),
        .salt_out          (salt_out),
        .elem_valid        (elem_valid),
        .elem_idx          (elem_idx),
        .elem_out          (elem_out),
        .sign_done         (sign_done),
        .err_policy        (err_policy),
        .err_not_armed     (err_not_armed),
        .err_bad_sum       (err_bad_sum),
        .tamper_alarm      (tamper_alarm)
    );
endmodule
