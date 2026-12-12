// IronSE-01: Compact Differential Ring-Oscillator Silicon PUF
// Measures frequency differences between 16 matched pairs of on-die ring oscillators
// over MEASURE_CYCLES system clocks to extract silicon manufacturing variations unique
// to this physical FPGA/ASIC die. Stretched to 256-bit `puf_key` and 64-bit `die_id`
// inside `ironse_vault` using the single shared hardware HMAC-SHA256 engine!
`timescale 1ns/1ps

module ironse_puf #(
    parameter integer MEASURE_CYCLES = 2048
) (
    input  wire        clk,
    input  wire        rst_n,
    output reg         ready,
    output reg  [15:0] raw_puf
);
`ifdef FORMAL
    (* anyconst *) wire [15:0] sym_raw_puf;
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            ready   <= 1'b0;
            raw_puf <= 16'd0;
        end else begin
            ready   <= 1'b1;
            raw_puf <= sym_raw_puf;
        end
    end
`else
    wire [15:0] ro_a, ro_b;
    reg  [3:0]  pair_idx;
    reg  [11:0] win_cnt;
    reg a_s1, a_s2, a_prev;
    reg b_s1, b_s2, b_prev;
    reg [15:0] cnt_a, cnt_b;

    genvar g;
    generate
        for (g = 0; g < 16; g = g + 1) begin : gen_puf_pair
            wire pair_en = !ready && (pair_idx == g[3:0]);
            ironse_ro_ring #(.STAGES(5)) u_a (.en(pair_en), .osc_out(ro_a[g]));
            ironse_ro_ring #(.STAGES(5)) u_b (.en(pair_en), .osc_out(ro_b[g]));
        end
    endgenerate

    wire sel_a = ro_a[pair_idx];
    wire sel_b = ro_b[pair_idx];

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            ready    <= 1'b0;
            raw_puf  <= 16'd0;
            pair_idx <= 4'd0;
            win_cnt  <= 12'd0;
            a_s1 <= 1'b0; a_s2 <= 1'b0; a_prev <= 1'b0;
            b_s1 <= 1'b0; b_s2 <= 1'b0; b_prev <= 1'b0;
            cnt_a    <= 16'd0;
            cnt_b    <= 16'd0;
        end else if (!ready) begin
            a_s1 <= sel_a; a_s2 <= a_s1; a_prev <= a_s2;
            b_s1 <= sel_b; b_s2 <= b_s1; b_prev <= b_s2;
            if (win_cnt < MEASURE_CYCLES[11:0]) begin
                win_cnt <= win_cnt + 12'd1;
                if (a_s2 && !a_prev) cnt_a <= cnt_a + 16'd1;
                if (b_s2 && !b_prev) cnt_b <= cnt_b + 16'd1;
            end else begin
                raw_puf[pair_idx] <= (cnt_a >= cnt_b);
                win_cnt <= 12'd0;
                cnt_a   <= 16'd0;
                cnt_b   <= 16'd0;
                if (pair_idx == 4'd15)
                    ready <= 1'b1;
                else
                    pair_idx <= pair_idx + 4'd1;
            end
        end
    end
`endif
endmodule
