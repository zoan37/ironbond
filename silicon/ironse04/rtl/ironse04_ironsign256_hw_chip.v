// ============================================================================
// IronSign-256-HW-ED4 Bondable Chip Top (32-Bit MMIO Wrapper, 79 Pins!)
// ============================================================================
// Wraps the full 5-share (d=4!) + Fano PG(2,2) 38b + 0-escape laser-proof
// `ironse04_ironsign256_hw` PQ digital signature engine + dual on-chip
// `ironse04_trng_prng` entropy generators behind a standard 32-bit word-
// addressed MMIO interface (79 pins vs 2,451 raw parallel share pins!).
//
// Write Address Map (`wr_en`, `mmio_addr[6:0]`):
//   0x00..0x07 : msg_h_in[255:0]    (8 x 32b)
//   0x08..0x0F : pub_seed_in[255:0] (8 x 32b)
//   0x10..0x17 : sk_s0[255:0]       (8 x 32b)
//   0x18..0x1F : sk_s1[255:0]       (8 x 32b)
//   0x20..0x27 : sk_s2[255:0]       (8 x 32b)
//   0x28..0x2F : sk_s3[255:0]       (8 x 32b)
//   0x30..0x37 : sk_s4[255:0]       (8 x 32b)
//   0x38       : ctr_in[31:0]
//   0x39       : {12'd0, alpha_key[3:0], leaf_idx_in[15:0]}
//
// Read Address Map (`mmio_addr[6:0]`):
//   0x00..0x07 : salt_out[255:0]
//   0x08..0x0F : elem_out_latched[255:0] (latched on elem_valid!)
//   0x10       : status {17'd0, tamper_alarm, err_bad_sum, err_not_armed,
//                        err_reram, sign_done, elem_idx_latched[5:0],
//                        elem_valid_sticky, salt_done_sticky, busy}
// ============================================================================
`timescale 1ns / 1ps

module ironse04_ironsign256_hw_chip (
    input  wire        clk,
    input  wire        rst_n,
    input  wire        wr_en,
    input  wire [6:0]  mmio_addr,
    input  wire [31:0] wr_data,
    input  wire        cmd_salt,
    input  wire        cmd_sign,
    input  wire        reram_burned_ok,
    output wire        busy,
    output wire        salt_done,
    output wire        elem_valid,
    output wire        sign_done,
    output wire        tamper_alarm,
    output wire [31:0] rd_data
);

    reg [31:0] msg_w [0:7];
    reg [31:0] pub_w [0:7];
    reg [31:0] s0_w  [0:7];
    reg [31:0] s1_w  [0:7];
    reg [31:0] s2_w  [0:7];
    reg [31:0] s3_w  [0:7];
    reg [31:0] s4_w  [0:7];
    reg [31:0] ctr_r;
    reg [15:0] leaf_r;
    reg [3:0]  alpha_r;

    wire [255:0] msg_bus, pub_bus, s0_bus, s1_bus, s2_bus, s3_bus, s4_bus;
    genvar gw;
    generate
        for (gw = 0; gw < 8; gw = gw + 1) begin : g_pack
            assign msg_bus[gw*32 +: 32] = msg_w[gw];
            assign pub_bus[gw*32 +: 32] = pub_w[gw];
            assign s0_bus [gw*32 +: 32] = s0_w[gw];
            assign s1_bus [gw*32 +: 32] = s1_w[gw];
            assign s2_bus [gw*32 +: 32] = s2_w[gw];
            assign s3_bus [gw*32 +: 32] = s3_w[gw];
            assign s4_bus [gw*32 +: 32] = s4_w[gw];
        end
    endgenerate

    // Dual on-chip TRNG/PRNG supplying 64b fresh data + 64b fresh tag randomness every cycle
    wire [31:0] r_a0, r_a1, r_b0, r_b1;
    ironse04_trng_prng u_trng_a (
        .clk(clk), .rst_n(rst_n), .wipe(tamper_alarm),
        .rand_o(r_a0), .rand_tag_o(r_a1)
    );
    ironse04_trng_prng u_trng_b (
        .clk(clk), .rst_n(rst_n), .wipe(tamper_alarm),
        .rand_o(r_b0), .rand_tag_o(r_b1)
    );
    wire [37:0] rnd_38b     = {r_b0[5:0], r_a0};
    wire [37:0] rnd_tag_38b = {r_b1[5:0], r_a1};

    wire [255:0] salt_out_w;
    wire [255:0] elem_out_w;
    wire [5:0]   elem_idx_w;
    wire         err_reram_w, err_not_armed_w, err_bad_sum_w;

    ironse04_ironsign256_hw u_signer (
        .clk             (clk),
        .rst_n           (rst_n),
        .cmd_salt        (cmd_salt),
        .cmd_sign        (cmd_sign),
        .reram_burned_ok (reram_burned_ok),
        .leaf_idx_in     (leaf_r),
        .msg_h_in        (msg_bus),
        .pub_seed_in     (pub_bus),
        .ctr_in          (ctr_r),
        .sk_s0           (s0_bus),
        .sk_s1           (s1_bus),
        .sk_s2           (s2_bus),
        .sk_s3           (s3_bus),
        .sk_s4           (s4_bus),
        .rnd_38b         (rnd_38b),
        .rnd_tag_38b     (rnd_tag_38b),
        .alpha_key       (alpha_r),
        .busy            (busy),
        .salt_done       (salt_done),
        .salt_out        (salt_out_w),
        .elem_valid      (elem_valid),
        .elem_idx        (elem_idx_w),
        .elem_out        (elem_out_w),
        .sign_done       (sign_done),
        .err_reram       (err_reram_w),
        .err_not_armed   (err_not_armed_w),
        .err_bad_sum     (err_bad_sum_w),
        .tamper_alarm    (tamper_alarm)
    );

    reg [255:0] elem_latched;
    reg [5:0]   elem_idx_latched;
    reg         salt_done_sticky, elem_valid_sticky;

    integer i;
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            for (i = 0; i < 8; i = i + 1) begin
                msg_w[i] <= 32'd0; pub_w[i] <= 32'd0;
                s0_w[i]  <= 32'd0; s1_w[i]  <= 32'd0;
                s2_w[i]  <= 32'd0; s3_w[i]  <= 32'd0; s4_w[i] <= 32'd0;
            end
            ctr_r <= 32'd0; leaf_r <= 16'd0; alpha_r <= 4'hA;
            elem_latched <= 256'd0; elem_idx_latched <= 6'd0;
            salt_done_sticky <= 1'b0; elem_valid_sticky <= 1'b0;
        end else begin
            if (tamper_alarm) begin
                for (i = 0; i < 8; i = i + 1) begin
                    s0_w[i] <= 32'd0; s1_w[i] <= 32'd0;
                    s2_w[i] <= 32'd0; s3_w[i] <= 32'd0; s4_w[i] <= 32'd0;
                end
                elem_latched <= 256'd0;
            end else if (wr_en) begin
                case (mmio_addr[6:3])
                    4'h0: msg_w[mmio_addr[2:0]] <= wr_data;
                    4'h1: pub_w[mmio_addr[2:0]] <= wr_data;
                    4'h2: s0_w [mmio_addr[2:0]] <= wr_data;
                    4'h3: s1_w [mmio_addr[2:0]] <= wr_data;
                    4'h4: s2_w [mmio_addr[2:0]] <= wr_data;
                    4'h5: s3_w [mmio_addr[2:0]] <= wr_data;
                    4'h6: s4_w [mmio_addr[2:0]] <= wr_data;
                    4'h7: begin
                        if (mmio_addr[2:0] == 3'd0) ctr_r <= wr_data;
                        else if (mmio_addr[2:0] == 3'd1) begin
                            leaf_r  <= wr_data[15:0];
                            alpha_r <= wr_data[19:16];
                        end
                    end
                    default: ;
                endcase
            end
            if (cmd_salt) salt_done_sticky <= 1'b0;
            else if (salt_done) salt_done_sticky <= 1'b1;
            if (cmd_sign) elem_valid_sticky <= 1'b0;
            else if (elem_valid) begin
                elem_latched      <= elem_out_w;
                elem_idx_latched  <= elem_idx_w;
                elem_valid_sticky <= 1'b1;
            end
        end
    end

    wire [31:0] status_word = {
        17'd0, tamper_alarm, err_bad_sum_w, err_not_armed_w, err_reram_w,
        sign_done, elem_idx_latched, elem_valid_sticky, salt_done_sticky, busy
    };

    assign rd_data = (mmio_addr[6:3] == 4'h0) ? salt_out_w  [mmio_addr[2:0]*32 +: 32] :
                     (mmio_addr[6:3] == 4'h1) ? elem_latched[mmio_addr[2:0]*32 +: 32] :
                     (mmio_addr == 7'h10)     ? status_word : 32'd0;

endmodule
