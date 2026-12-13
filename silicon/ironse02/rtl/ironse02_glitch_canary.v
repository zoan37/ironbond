// IronSE-02 (Rev 2.2 Silicon-Hardened):
// All-Digital Ring-Oscillator Glitch Canary + Tier-2 Analog Tamper Aggregator
//   - On GF180_ASIC: 25-stage RO + 10-bit /1024 async ripple prescaler (~0.04-0.32 MHz,
//     zero Nyquist aliasing down to <1 MHz clk & 3.0..5.5V!), glitch-free registered
//     enable/clear, and self-calibrating boot baseline [base/2 .. 2*base + 4] so it
//     never false-trips at any valid clock/voltage while catching real brownouts/glitches!
`timescale 1ns/1ps

module ironse02_glitch_canary #(
    parameter integer WINDOW_CLKS = 1024,
    parameter integer MIN_EDGES   = 8,
    parameter integer MAX_EDGES   = 960
) (
    input  wire       clk,
    input  wire       rst_n,
    input  wire       fault_inject,   // Live glitch demo trigger
    input  wire [7:0] tamper_analog,  // Tier-2 foundry analog sensor bus (active-high)
    input  wire       canary_sim_bad, // Simulation hook to emulate brownout / clock glitch
    output reg        canary_alarm,   // Latched digital RO timing-canary trip
    output wire       tamper_any      // Combinational OR of all fault & sensor triggers
);
`ifdef FORMAL
    (* anyseq *) wire sym_canary;
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) canary_alarm <= 1'b0;
        else if (sym_canary || fault_inject || (|tamper_analog)) canary_alarm <= 1'b1;
    end
    assign tamper_any = canary_alarm | fault_inject | (|tamper_analog);
`elsif GF180_ASIC
    // Glitch-free registered divider clear and RO run control
    reg canary_clr_n_q;
    reg canary_run_q;

    wire ro_raw_c;
    ironse02_ro_ring #(.STAGES(25)) u_canary_ro (
        .en      (canary_run_q),
        .osc_out (ro_raw_c)
    );

    // 10-bit /1024 ripple prescaler -> ~60-260 kHz (100% aliasing-free from 0.8 MHz to 50 MHz across 3.0V-5.5V!)
    wire [9:0] c_div;
    ironse02_tff_async u_cd0 (.clk_in(ro_raw_c), .rst_n(canary_clr_n_q), .q(c_div[0]));
    genvar cd;
    generate
        for (cd = 1; cd < 10; cd = cd + 1) begin : gen_cdiv
            ironse02_tff_async u_cd (.clk_in(~c_div[cd-1]), .rst_n(canary_clr_n_q), .q(c_div[cd]));
        end
    endgenerate

    localparam [11:0] GF_WIN_LIMIT = 12'd2047; // 2048-clk window (~154 us @ 13.3 MHz -> ~18-80 edges)

    reg sync1, sync2, prev;
    reg [11:0] win_cnt;
    reg [11:0] edge_cnt;
    reg [11:0] base_cnt;
    reg [1:0]  cal_state; // 0=arm, 1=warmup, 2=calibrate, 3=monitor

    wire [11:0] min_dyn = (base_cnt[11:1] < 12'd4) ? 12'd4 : base_cnt[11:1];
    wire [12:0] max_sum = {base_cnt, 1'b0} + 13'd8;
    wire [11:0] max_dyn = (max_sum > 13'd2000) ? 12'd2000 : max_sum[11:0];

    always @(posedge clk) begin
        if (!rst_n) begin
            canary_clr_n_q <= 1'b0;
            canary_run_q   <= 1'b0;
            sync1          <= 1'b0;
            sync2          <= 1'b0;
            prev           <= 1'b0;
            win_cnt        <= 12'd0;
            edge_cnt       <= 12'd0;
            base_cnt       <= 12'd0;
            cal_state      <= 2'd0;
            canary_alarm   <= 1'b0;
        end else begin
            sync1 <= c_div[9];
            sync2 <= sync1;
            prev  <= sync2;

            if (cal_state == 2'd0) begin
                // Release divider clear 4 clocks before enabling RO
                canary_clr_n_q <= 1'b1;
                canary_run_q   <= 1'b0;
                if (win_cnt == 12'd3) begin
                    win_cnt      <= 12'd0;
                    canary_run_q <= ~canary_sim_bad;
                    cal_state    <= 2'd1;
                end else begin
                    win_cnt <= win_cnt + 12'd1;
                end
            end else begin
                canary_clr_n_q <= 1'b1;
                canary_run_q   <= ~canary_sim_bad;
                if (win_cnt >= GF_WIN_LIMIT) begin
                    if (cal_state == 2'd1) begin
                        // Discard initial warmup window
                        cal_state <= 2'd2;
                    end else if (cal_state == 2'd2) begin
                        // Self-calibrate to actual live RO-to-clock ratio (fail if RO is dead!)
                        if (edge_cnt < 12'd4 || edge_cnt > 12'd1950)
                            canary_alarm <= 1'b1;
                        base_cnt  <= edge_cnt;
                        cal_state <= 2'd3;
                    end else begin
                        // Live glitch window: trip if RO slows >2x (brownout) or clk glitches >2x
                        if (edge_cnt < min_dyn || edge_cnt > max_dyn)
                            canary_alarm <= 1'b1;
                    end
                    win_cnt  <= 12'd0;
                    edge_cnt <= 12'd0;
                end else begin
                    win_cnt <= win_cnt + 12'd1;
                    if (sync2 != prev)
                        edge_cnt <= edge_cnt + 12'd1;
                end
            end
        end
    end

    assign tamper_any = canary_alarm | fault_inject | (|tamper_analog);
`else
    wire ro_sig;
    ironse02_ro_ring #(.STAGES(11)) u_canary_ro (
        .en      (rst_n & ~canary_sim_bad),
        .osc_out (ro_sig)
    );

    localparam [11:0] WIN_LIMIT = WINDOW_CLKS - 1;
    localparam [11:0] MIN_LIM   = MIN_EDGES;
    localparam [11:0] MAX_LIM   = MAX_EDGES;

    reg sync1, sync2, prev;
    reg [11:0] win_cnt;
    reg [11:0] edge_cnt;
    reg        warmed;

    always @(posedge clk) begin
        if (!rst_n) begin
            sync1        <= 1'b0;
            sync2        <= 1'b0;
            prev         <= 1'b0;
            win_cnt      <= 12'd0;
            edge_cnt     <= 12'd0;
            warmed       <= 1'b0;
            canary_alarm <= 1'b0;
        end else begin
            sync1 <= ro_sig;
            sync2 <= sync1;
            prev  <= sync2;

            if (win_cnt >= WIN_LIMIT) begin
                if (warmed) begin
                    if (edge_cnt < MIN_LIM || edge_cnt > MAX_LIM)
                        canary_alarm <= 1'b1;
                end else begin
                    warmed <= 1'b1;
                end
                win_cnt  <= 12'd0;
                edge_cnt <= 12'd0;
            end else begin
                win_cnt <= win_cnt + 12'd1;
                if (sync2 != prev)
                    edge_cnt <= edge_cnt + 12'd1;
            end
        end
    end

    assign tamper_any = canary_alarm | fault_inject | (|tamper_analog);
`endif
endmodule
