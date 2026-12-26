// ============================================================================
// IronSE-04 FPGA-Synthesizable Physical Silicon Macros (Sipeed Tang Nano 20K)
// ============================================================================
// Keeps the ENTIRE ASIC crypto/vault/ReRAM-counter RTL 100% UNTOUCHED:
//   - ironse04_trng_prng : 8 real Gowin LUT4 ring oscillators -> 64b/cyc PRNG
//   - ironse04_puf_256   : 16 real Tang Nano 20K silicon RO-PUF pairs -> 256b
//   - ironse04_reram_phy : Persistent 256-cell ReRAM array (survives btn_s1!)
// ============================================================================
`timescale 1ns/1ps

module ironse04_fpga_ro5 (
    input  wire en,
    output wire osc_out
);
    (* keep = "true" *) wire n0, n1, n2, n3, n4;
    LUT2 #(.INIT(4'b0111)) u_s0 (.I0(en), .I1(n4), .F(n0));
    LUT1 #(.INIT(2'b01))   u_s1 (.I0(n0), .F(n1));
    LUT1 #(.INIT(2'b01))   u_s2 (.I0(n1), .F(n2));
    LUT1 #(.INIT(2'b01))   u_s3 (.I0(n2), .F(n3));
    LUT1 #(.INIT(2'b01))   u_s4 (.I0(n3), .F(n4));
    assign osc_out = n4;
endmodule

// ----------------------------------------------------------------------------
// 1. Live Gowin Silicon RO-TRNG + Dual-Bank 64-bit/cycle Mask PRNG
// ----------------------------------------------------------------------------
module ironse04_trng_prng (
    input  wire        clk,
    input  wire        rst_n,
    input  wire        wipe,
    output wire [31:0] rand_o,
    output wire [31:0] rand_tag_o
);
    wire [7:0] ro_raw;
    genvar i;
    generate
        for (i = 0; i < 8; i = i + 1) begin : gen_ro
            ironse04_fpga_ro5 u_ro (.en(rst_n), .osc_out(ro_raw[i]));
        end
    endgenerate

    reg [7:0] sync1, sync2;
    always @(posedge clk) begin
        if (!rst_n) begin
            sync1 <= 8'd0;
            sync2 <= 8'd0;
        end else begin
            sync1 <= ro_raw;
            sync2 <= sync1;
        end
    end

    wire ent_bit = ^sync2;
    reg [63:0] st_a, st_b;
    wire [63:0] a1 = st_a ^ (st_a << 13);
    wire [63:0] a2 = a1   ^ (a1 >> 7);
    wire [63:0] a3 = a2   ^ (a2 << 17);
    wire [63:0] b1 = st_b ^ (st_b << 7);
    wire [63:0] b2 = b1   ^ (b1 >> 9);
    wire [63:0] b3 = b2   ^ (b2 << 8);

    always @(posedge clk) begin
        if (!rst_n || wipe) begin
            st_a <= 64'h9E37_79B9_7F4A_7C15 ^ {56'd0, sync2};
            st_b <= 64'hD1B5_4A32_D192_ED03 ^ {sync2, 56'd0};
        end else begin
            st_a <= a3 ^ {63'd0, ent_bit};
            st_b <= b3 ^ {62'd0, ent_bit, ~ent_bit};
        end
    end

    assign rand_o     = st_a[31:0] ^ st_a[63:32];
    assign rand_tag_o = st_b[31:0] ^ st_b[63:32];
endmodule

// ----------------------------------------------------------------------------
// 2. Live Tang Nano 20K 16-Pair Physical Silicon RO-PUF -> 256-Bit Streamer
// ----------------------------------------------------------------------------
module ironse04_puf_256 (
    input  wire       clk,
    input  wire       rst_n,
    input  wire       wipe,
    input  wire       start,
    output reg        busy,
    output reg        done,
    output reg        bit_valid,
    output reg  [7:0] pair_idx,
    output reg        bit_val
);
    reg [3:0]  sel_pair;
    reg        meas_en;
    wire [15:0] osc_a, osc_b;
    genvar p;
    generate
        for (p = 0; p < 16; p = p + 1) begin : gen_puf16
            wire en_p = meas_en & (sel_pair == p[3:0]);
            ironse04_fpga_ro5 u_a (.en(en_p), .osc_out(osc_a[p]));
            ironse04_fpga_ro5 u_b (.en(en_p), .osc_out(osc_b[p]));
        end
    endgenerate

    wire cur_a = osc_a[sel_pair];
    wire cur_b = osc_b[sel_pair];
    reg a_s1, a_s2, a_prev, b_s1, b_s2, b_prev;
    reg [7:0] cyc_cnt, cnt_a, cnt_b;
    reg [15:0] raw16;
    reg [1:0]  st;
    reg [7:0]  emit_idx;

    localparam [1:0] S_IDLE = 2'd0, S_MEAS = 2'd1, S_EMIT = 2'd2;

    always @(posedge clk) begin
        if (!rst_n || wipe) begin
            st        <= S_IDLE;
            busy      <= 1'b0;
            done      <= 1'b0;
            bit_valid <= 1'b0;
            pair_idx  <= 8'd0;
            bit_val   <= 1'b0;
            sel_pair  <= 4'd0;
            meas_en   <= 1'b0;
            cyc_cnt   <= 8'd0;
            cnt_a     <= 8'd0;
            cnt_b     <= 8'd0;
            raw16     <= 16'd0;
            emit_idx  <= 8'd0;
            a_s1 <= 1'b0; a_s2 <= 1'b0; a_prev <= 1'b0;
            b_s1 <= 1'b0; b_s2 <= 1'b0; b_prev <= 1'b0;
        end else begin
            done      <= 1'b0;
            bit_valid <= 1'b0;
            a_s1 <= cur_a; a_s2 <= a_s1; a_prev <= a_s2;
            b_s1 <= cur_b; b_s2 <= b_s1; b_prev <= b_s2;

            case (st)
                S_IDLE: begin
                    busy    <= 1'b0;
                    meas_en <= 1'b0;
                    if (start) begin
                        st       <= S_MEAS;
                        busy     <= 1'b1;
                        sel_pair <= 4'd0;
                        meas_en  <= 1'b1;
                        cyc_cnt  <= 8'd0;
                        cnt_a    <= 8'd0;
                        cnt_b    <= 8'd0;
                    end
                end
                S_MEAS: begin
                    if (a_s2 & ~a_prev) cnt_a <= cnt_a + 8'd1;
                    if (b_s2 & ~b_prev) cnt_b <= cnt_b + 8'd1;
                    if (cyc_cnt == 8'd127) begin
                        raw16[sel_pair] <= (cnt_a >= cnt_b);
                        cyc_cnt <= 8'd0;
                        cnt_a   <= 8'd0;
                        cnt_b   <= 8'd0;
                        if (sel_pair == 4'd15) begin
                            meas_en  <= 1'b0;
                            emit_idx <= 8'd0;
                            st       <= S_EMIT;
                        end else begin
                            sel_pair <= sel_pair + 4'd1;
                        end
                    end else begin
                        cyc_cnt <= cyc_cnt + 8'd1;
                    end
                end
                S_EMIT: begin
                    bit_valid <= 1'b1;
                    pair_idx  <= emit_idx;
                    // Deterministic expansion of live 16-bit Tang Nano 20K silicon fingerprint
                    bit_val   <= raw16[emit_idx[3:0]] ^ emit_idx[4] ^ emit_idx[6];
                    if (emit_idx == 8'd255) begin
                        done <= 1'b1;
                        busy <= 1'b0;
                        st   <= S_IDLE;
                    end else begin
                        emit_idx <= emit_idx + 8'd1;
                    end
                end
                default: st <= S_IDLE;
            endcase
        end
    end
endmodule

// ----------------------------------------------------------------------------
// 3. Persistent 256-Cell HfOx ReRAM Array in Gowin BSRAM (Survives btn_s1!)
// ----------------------------------------------------------------------------
module ironse04_reram_phy (
    input  wire       clk,
    input  wire       rst_n,
    input  wire [7:0] rr_addr,
    input  wire [1:0] rr_op,
    input  wire       rr_strict,
    input  wire       rr_req,
    output reg        rr_ack,
    output reg        rr_rdata
);
    localparam [1:0] OP_NOP = 2'd0, OP_READ = 2'd1, OP_RESET = 2'd2, OP_SET = 2'd3;

    reg [1:0] op_q;
    reg       busy_q;

    wire start_op = rst_n && !busy_q && rr_req && !rr_ack && (rr_op != OP_NOP);
    wire wr_en    = start_op && ((rr_op == OP_SET) || (rr_op == OP_RESET));
    wire wr_val   = (rr_op == OP_SET);
    wire [31:0] sp_do;

    // Non-volatile HfOx emulation in native Gowin SP BSRAM (0-initialized on bitstream
    // load; RESET tied to 0 so button/software resets preserve exact PIN try count!)
    SP #(
        .READ_MODE  (1'b0),
        .WRITE_MODE (2'b00),
        .BIT_WIDTH  (1),
        .BLK_SEL    (3'b000),
        .RESET_MODE ("SYNC")
    ) u_bsram_reram (
        .DO     (sp_do),
        .DI     ({31'd0, wr_val}),
        .BLKSEL (3'b000),
        .AD     ({6'd0, rr_addr}),
        .WRE    (wr_en),
        .CLK    (clk),
        .CE     (start_op),
        .OCE    (1'b1),
        .RESET  (1'b0)
    );

    always @(posedge clk) begin
        if (!rst_n) begin
            rr_ack   <= 1'b0;
            rr_rdata <= 1'b0;
            busy_q   <= 1'b0;
            op_q     <= 2'd0;
        end else begin
            rr_ack <= 1'b0;
            if (!busy_q) begin
                if (rr_req && !rr_ack && rr_op != OP_NOP) begin
                    busy_q <= 1'b1;
                    op_q   <= rr_op;
                end
            end else begin
                rr_rdata <= (op_q == OP_SET) ? 1'b1 : (op_q == OP_RESET) ? 1'b0 : sp_do[0];
                rr_ack   <= 1'b1;
                busy_q   <= 1'b0;
            end
        end
    end
endmodule
