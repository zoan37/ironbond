// ============================================================================
// IronSign-256-CA Bondable Chip Top (79 Pins, 32-Bit MMIO + Single TRNG!)
// ============================================================================
// Wraps the Gen-2 Zero-Global-Wire `IronSE-05`-powered `ironse05_ironsign256_ca`
// hardware PQ signer + 1 single on-chip `ironse04_trng_prng` (24b/cyc fresh
// randomness for 3D-Cube d=3 DOM — 3.17x less TRNG than Gen-1's 76b/cyc!)
// behind a clean 32-bit word-addressed MMIO interface (79 pins!).
// ============================================================================
`timescale 1ns / 1ps

module ironse05_ironsign256_ca_chip (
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
    reg [31:0] ctr_r;
    reg [15:0] leaf_r;

    wire [255:0] msg_bus, pub_bus, s0_bus, s1_bus, s2_bus, s3_bus;
    genvar gw;
    generate
        for (gw = 0; gw < 8; gw = gw + 1) begin : g_pack
            assign msg_bus[gw*32 +: 32] = msg_w[gw];
            assign pub_bus[gw*32 +: 32] = pub_w[gw];
            assign s0_bus [gw*32 +: 32] = s0_w[gw];
            assign s1_bus [gw*32 +: 32] = s1_w[gw];
            assign s2_bus [gw*32 +: 32] = s2_w[gw];
            assign s3_bus [gw*32 +: 32] = s3_w[gw];
        end
    endgenerate

    wire [31:0] trng_a, trng_b;
    ironse04_trng_prng u_trng (
        .clk(clk), .rst_n(rst_n), .wipe(tamper_alarm),
        .rand_o(trng_a), .rand_tag_o(trng_b)
    );
    wire [23:0] rnd_24b = trng_a[23:0] ^ trng_b[31:8];

    wire [255:0] salt_out_w, elem_out_w;
    wire [5:0]   elem_idx_w;
    wire         err_reram_w, err_not_armed_w, err_bad_sum_w;

    ironse05_ironsign256_ca u_signer (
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
        .rnd_24b         (rnd_24b),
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

    integer iw;
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            for (iw = 0; iw < 8; iw = iw + 1) begin
                msg_w[iw] <= 32'd0; pub_w[iw] <= 32'd0;
                s0_w[iw]  <= 32'd0; s1_w[iw]  <= 32'd0; s2_w[iw] <= 32'd0; s3_w[iw] <= 32'd0;
            end
            ctr_r <= 32'd0; leaf_r <= 16'd0;
            elem_latched <= 256'd0; elem_idx_latched <= 6'd0;
            salt_done_sticky <= 1'b0; elem_valid_sticky <= 1'b0;
        end else if (tamper_alarm) begin
            for (iw = 0; iw < 8; iw = iw + 1) begin
                s0_w[iw] <= 32'd0; s1_w[iw] <= 32'd0; s2_w[iw] <= 32'd0; s3_w[iw] <= 32'd0;
            end
            elem_latched <= 256'd0;
        end else begin
            if (salt_done)  salt_done_sticky  <= 1'b1;
            if (elem_valid) begin
                elem_valid_sticky <= 1'b1;
                elem_latched      <= elem_out_w;
                elem_idx_latched  <= elem_idx_w;
            end
            if (wr_en) begin
                if      (mmio_addr < 7'h08) msg_w[mmio_addr[2:0]] <= wr_data;
                else if (mmio_addr < 7'h10) pub_w[mmio_addr[2:0]] <= wr_data;
                else if (mmio_addr < 7'h18) s0_w [mmio_addr[2:0]] <= wr_data;
                else if (mmio_addr < 7'h20) s1_w [mmio_addr[2:0]] <= wr_data;
                else if (mmio_addr < 7'h28) s2_w [mmio_addr[2:0]] <= wr_data;
                else if (mmio_addr < 7'h30) s3_w [mmio_addr[2:0]] <= wr_data;
                else if (mmio_addr == 7'h30) ctr_r  <= wr_data;
                else if (mmio_addr == 7'h31) leaf_r <= wr_data[15:0];
            end
        end
    end

    reg [31:0] rd_mux;
    always @(*) begin
        if (tamper_alarm)            rd_mux = 32'd0;
        else if (mmio_addr < 7'h08)  rd_mux = salt_out_w[mmio_addr[2:0]*32 +: 32];
        else if (mmio_addr < 7'h10)  rd_mux = elem_latched[mmio_addr[2:0]*32 +: 32];
        else if (mmio_addr == 7'h10) rd_mux = {17'd0, tamper_alarm, err_bad_sum_w, err_not_armed_w,
                                               err_reram_w, sign_done, elem_idx_latched,
                                               elem_valid_sticky, salt_done_sticky, busy};
        else                         rd_mux = 32'd0;
    end
    assign rd_data = rd_mux;
endmodule
