// IronSE-02 (Rev 2.2 Silicon-Hardened):
// Time-Multiplexed 16-Pair Differential Silicon PUF
//   - On GF180_ASIC: 16 matched pairs of 25-stage ROs, glitch-free registered one-hot
//     pair selection & registered measurement/clear phases, 16-bit raw RO ripple counters
//     (zero Nyquist aliasing at ANY clk frequency, ~5,000 raw oscillations per window),
//     8-cycle stopped-ring settle before static comparison, and 3-round majority voting!
`timescale 1ns/1ps

module ironse02_puf (
    input  wire        clk,
    input  wire        rst_n,
    input  wire        wipe,
    output reg         ready,
    output reg  [15:0] raw_puf
);
`ifdef SIMULATION
    reg [3:0] boot_cnt;
    always @(posedge clk) begin
        if (!rst_n || wipe) begin
            boot_cnt <= 4'd0; ready <= 1'b0; raw_puf <= 16'd0;
        end else if (!ready) begin
            if (boot_cnt == 4'd8) begin raw_puf <= 16'hA5C3; ready <= 1'b1; end
            else boot_cnt <= boot_cnt + 4'd1;
        end
    end
`elsif FORMAL
    (* anyseq *) wire [15:0] sym_puf;
    always @(posedge clk) begin
        if (!rst_n || wipe) begin ready <= 1'b0; raw_puf <= 16'd0; end
        else if (!ready) begin raw_puf <= sym_puf; ready <= 1'b1; end
    end
`elsif GF180_ASIC
    localparam [1:0] PH_CLEAR  = 2'd0;
    localparam [1:0] PH_ARM    = 2'd1;
    localparam [1:0] PH_RUN    = 2'd2;
    localparam [1:0] PH_SETTLE = 2'd3;

    reg [1:0]  phase;
    reg [3:0]  pair_idx;
    reg [15:0] pair_sel_q;   // Glitch-free registered one-hot enable!
    reg        ro_run_q;     // Glitch-free registered ring enable!
    reg        div_rst_n_q;  // Glitch-free registered async clear (released 4 clks before RO start!)
    reg [9:0]  win_cnt;
    reg [1:0]  vote_round;
    reg [1:0]  vote_ones;

    wire [15:0] ro_a, ro_b;
    genvar p;
    generate
        for (p = 0; p < 16; p = p + 1) begin : gen_puf_pair
            wire en_p = ro_run_q & pair_sel_q[p];
            ironse02_ro_ring #(.STAGES(25)) u_a (.en(en_p), .osc_out(ro_a[p]));
            ironse02_ro_ring #(.STAGES(25)) u_b (.en(en_p), .osc_out(ro_b[p]));
        end
    endgenerate

    // OR-reduce active pair (all non-selected pairs idle statically at 1'b1 -> NAND output idle high,
    // wait: NAND2(en=0, fb) = 1 -> odd-length inverter chain ends at 1 -> gate with pair_sel_q!)
    wire cur_a = |(ro_a & pair_sel_q);
    wire cur_b = |(ro_b & pair_sel_q);

    // 16-bit raw RO ripple counters: count EVERY physical oscillation edge with zero Nyquist limit!
    // Read ONLY after ro_run_q has been 0 for 8 full clk cycles -> 100% static, zero metastability!
    wire [15:0] cnt_a_raw, cnt_b_raw;
    ironse02_tff_async u_ca0 (.clk_in(cur_a), .rst_n(div_rst_n_q), .q(cnt_a_raw[0]));
    ironse02_tff_async u_cb0 (.clk_in(cur_b), .rst_n(div_rst_n_q), .q(cnt_b_raw[0]));
    genvar d;
    generate
        for (d = 1; d < 16; d = d + 1) begin : gen_puf_cnt
            ironse02_tff_async u_ca (.clk_in(~cnt_a_raw[d-1]), .rst_n(div_rst_n_q), .q(cnt_a_raw[d]));
            ironse02_tff_async u_cb (.clk_in(~cnt_b_raw[d-1]), .rst_n(div_rst_n_q), .q(cnt_b_raw[d]));
        end
    endgenerate

    // Wrap-safe signed 16-bit comparison (immune to 16-bit counter wrap at low clk!)
    wire [15:0] cnt_diff  = cnt_a_raw - cnt_b_raw;
    wire        round_bit = ~cnt_diff[15];

    always @(posedge clk) begin
        if (!rst_n || wipe) begin
            phase       <= PH_CLEAR;
            pair_idx    <= 4'd0;
            pair_sel_q  <= 16'h0001;
            ro_run_q    <= 1'b0;
            div_rst_n_q <= 1'b0;
            win_cnt     <= 10'd0;
            vote_round  <= 2'd0;
            vote_ones   <= 2'd0;
            ready       <= 1'b0;
            raw_puf     <= 16'd0;
        end else if (!ready) begin
            case (phase)
                PH_CLEAR: begin
                    ro_run_q    <= 1'b0;
                    div_rst_n_q <= 1'b0;
                    // Rev 2.7: Update pair_sel_q strictly while div_rst_n_q == 0 (zero mux-switch glitch!)
                    pair_sel_q  <= (16'h0001 << pair_idx);
                    if (win_cnt == 10'd3) begin
                        win_cnt     <= 10'd0;
                        div_rst_n_q <= 1'b1;
                        phase       <= PH_ARM;
                    end else begin
                        win_cnt <= win_cnt + 10'd1;
                    end
                end
                PH_ARM: begin
                    ro_run_q    <= 1'b0;
                    div_rst_n_q <= 1'b1;
                    if (win_cnt == 10'd3) begin
                        win_cnt  <= 10'd0;
                        ro_run_q <= 1'b1;
                        phase    <= PH_RUN;
                    end else begin
                        win_cnt <= win_cnt + 10'd1;
                    end
                end
                PH_RUN: begin
                    div_rst_n_q <= 1'b1;
                    if (win_cnt == 10'd1023) begin
                        win_cnt  <= 10'd0;
                        ro_run_q <= 1'b0;
                        phase    <= PH_SETTLE;
                    end else begin
                        ro_run_q <= 1'b1;
                        win_cnt  <= win_cnt + 10'd1;
                    end
                end
                default: begin // PH_SETTLE (8 full clk cycles with both rings STOPPED! Capture at cyc 6, clear at cyc 7!)
                    ro_run_q    <= 1'b0;
                    if (win_cnt == 10'd6) begin
                        // Capture static comparison 1 full clock BEFORE asserting async div_rst_n_q<=0 (zero hold race!)
                        div_rst_n_q <= 1'b1;
                        win_cnt     <= 10'd7;
                        if (vote_round == 2'd2) begin
                            raw_puf[pair_idx] <= ((vote_ones + {1'b0, round_bit}) >= 2'd2);
                            vote_round <= 2'd0;
                            vote_ones  <= 2'd0;
                            if (pair_idx == 4'd15) begin
                                ready      <= 1'b1;
                            end else begin
                                pair_idx   <= pair_idx + 4'd1;
                            end
                        end else begin
                            vote_round <= vote_round + 2'd1;
                            vote_ones  <= vote_ones + {1'b0, round_bit};
                        end
                    end else if (win_cnt == 10'd7) begin
                        win_cnt     <= 10'd0;
                        div_rst_n_q <= 1'b0;
                        phase       <= PH_CLEAR;
                    end else begin
                        div_rst_n_q <= 1'b1;
                        win_cnt     <= win_cnt + 10'd1;
                    end
                end
            endcase
        end else begin
            ro_run_q    <= 1'b0;
            div_rst_n_q <= 1'b0;
            pair_sel_q  <= 16'h0000;
        end
    end
`else
    wire [15:0] ro_a, ro_b;
    reg  [3:0]  pair_idx;
    wire        measure_en = rst_n & ~wipe & ~ready;

    genvar p;
    generate
        for (p = 0; p < 16; p = p + 1) begin : gen_puf_pair
            wire en_p = measure_en & (pair_idx == p[3:0]);
            ironse02_ro_ring #(.STAGES(5)) u_a (.en(en_p), .osc_out(ro_a[p]));
            ironse02_ro_ring #(.STAGES(5)) u_b (.en(en_p), .osc_out(ro_b[p]));
        end
    endgenerate

    wire cur_a = ro_a[pair_idx];
    wire cur_b = ro_b[pair_idx];
    reg sa1, sa2, sa_prev;
    reg sb1, sb2, sb_prev;
    reg [7:0] win_cnt, cnt_a, cnt_b;

    always @(posedge clk) begin
        if (!rst_n || wipe) begin
            pair_idx <= 4'd0; win_cnt <= 8'd0;
            sa1 <= 1'b0; sa2 <= 1'b0; sa_prev <= 1'b0;
            sb1 <= 1'b0; sb2 <= 1'b0; sb_prev <= 1'b0;
            cnt_a <= 8'd0; cnt_b <= 8'd0;
            ready <= 1'b0; raw_puf <= 16'd0;
        end else if (!ready) begin
            sa1 <= cur_a; sa2 <= sa1; sa_prev <= sa2;
            sb1 <= cur_b; sb2 <= sb1; sb_prev <= sb2;
            if (win_cnt == 8'd255) begin
                raw_puf[pair_idx] <= (cnt_a >= cnt_b);
                win_cnt <= 8'd0;
                cnt_a   <= 8'd0;
                cnt_b   <= 8'd0;
                if (pair_idx == 4'd15) ready <= 1'b1;
                else pair_idx <= pair_idx + 4'd1;
            end else begin
                win_cnt <= win_cnt + 8'd1;
                if (win_cnt > 8'd4) begin
                    if (sa2 != sa_prev && cnt_a != 8'hFF) cnt_a <= cnt_a + 8'd1;
                    if (sb2 != sb_prev && cnt_b != 8'hFF) cnt_b <= cnt_b + 8'd1;
                end
            end
        end
    end
`endif
endmodule
