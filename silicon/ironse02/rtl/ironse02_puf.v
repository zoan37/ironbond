// IronSE-02: Ultra-Compact Time-Multiplexed 16-Pair Differential Silicon PUF
// Measures 16 matched RO pairs sequentially with ONE shared pair of counters (~120 LUT4s total!).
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
