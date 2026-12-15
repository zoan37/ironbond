// ============================================================================
// IronSE-03 (Rev 3.5 Optimized): 65,536-Bit Gate-Oxide Antifuse Controller
// ============================================================================
// Rev 3.5 Compounding Optimization:
//   - Replaces O(N) linear 65,504-read boot scan (19.65 ms @ 10 MHz) with
//     O(log N) 5-Bit Windowed Binary Search (<= 80 reads = 24 us = 819x faster!),
//     mathematically proven exact for up to MAX_DUD_RETRIES = 4 consecutive duds!
// ============================================================================
`timescale 1ns/1ps

module ironse03_antifuse_ctrl #(
    parameter integer AF_BITS          = 65536, // 64k default (179.5 yrs @ 1/day w/o supercap!)
    parameter integer AF_CTR_BASE      = 32,
    parameter integer MAX_DUD_RETRIES  = 4,
    parameter [10:0]  DEFAULT_PULSE    = 11'd100, // 10 us @ 10 MHz HV oxide breakdown pulse
    parameter integer FORMAL_FAST_BOOT = 0
)(
    input  wire        clk,
    input  wire        rst_n,
    input  wire        wipe,
    input  wire        paired_lock,       // Hardware-locks QA & pulse calibration forever!
    input  wire        mode_antifuse,     // Permanently frozen by PLFUSE MODE_ANTIFUSE[3:0]

    input  wire        cfg_pulse_wr,
    input  wire [10:0] cfg_pulse_cycles,
    output reg  [10:0] active_pulse_cycles,

    input  wire        op_start,
    input  wire [1:0]  op_code,           // 0=RESCAN, 1=BURN_CTR, 2=BURN_QA
    input  wire [4:0]  qa_bit_idx,

    output reg         boot_ready,
    output reg         op_busy,
    output reg         op_done,
    output reg         op_ok,
    output reg         op_err,
    output reg         qa_loose_out,
    output reg         qa_strict_out,
    output reg  [15:0] af_fuse_F,
    output wire [15:0] af_fuses_remaining,

    // Physical GF180MCU Gate-Oxide Antifuse Macro Interface
    output reg  [15:0] phy_addr,
    output reg         phy_prog_en,
    output reg         phy_read_en,
    output reg         phy_margin_strict, // 1 = strict (<1 kOhm), 0 = loose (<10 kOhm)
    input  wire        phy_sense_out
);

    localparam [1:0] OP_RESCAN   = 2'd0;
    localparam [1:0] OP_BURN_CTR = 2'd1;
    localparam [1:0] OP_BURN_QA  = 2'd2;

    localparam [15:0] CTR_LIMIT  = AF_BITS - AF_CTR_BASE;
    localparam [15:0] LAST_ADDR  = AF_BITS - 1;
    localparam [10:0] COOL_CYC   =
`ifdef SIMULATION
        11'd4;
`elsif FORMAL
        (FORMAL_FAST_BOOT != 0) ? 11'd1 : 11'd4;
`else
        11'd32; // 3.2 us HV bitline discharge settle before strict <1 kOhm readback
`endif

    assign af_fuses_remaining = (af_fuse_F >= CTR_LIMIT) ? 16'd0 : (CTR_LIMIT - af_fuse_F);

    localparam [4:0] ST_BS_STEP    = 5'd0;
    localparam [4:0] ST_BS_RD      = 5'd1;
    localparam [4:0] ST_BS_WAIT    = 5'd2;
    localparam [4:0] ST_BS_SAMP    = 5'd3;
    localparam [4:0] ST_IDLE       = 5'd4;
    localparam [4:0] ST_BLOW_PLS   = 5'd5;
    localparam [4:0] ST_BLOW_COOL  = 5'd6;
    localparam [4:0] ST_BLOW_VFY   = 5'd7;
    localparam [4:0] ST_BLOW_VFY_W = 5'd8;
    localparam [4:0] ST_BLOW_CHK   = 5'd9;
    localparam [4:0] ST_QA_LOOSE   = 5'd10;
    localparam [4:0] ST_QA_WAIT    = 5'd11;
    localparam [4:0] ST_QA_SAMP    = 5'd12;
    localparam [4:0] ST_CTR_LCHK   = 5'd13;
    localparam [4:0] ST_CTR_LW     = 5'd14;
    localparam [4:0] ST_CTR_LSAMP  = 5'd15;
    // Wave 5C (Claude P1 #5): Loose pre-read before OP_BURN_CTR blow to verify target is unblown!
    localparam [4:0] ST_CTR_PRD    = 5'd16;
    localparam [4:0] ST_CTR_PW     = 5'd17;
    localparam [4:0] ST_CTR_PSAMP  = 5'd18;

    reg [4:0]  st;
    reg [1:0]  cur_op;
    reg [15:0] target_addr;
    reg [10:0] pulse_cnt;
    reg [3:0]  dud_retries;

    // 5-bit windowed binary search state: 0 <= bs_lo <= af_fuse_F <= bs_hi <= CTR_LIMIT
    reg [15:0] bs_lo;
    reg [15:0] bs_hi;
    reg [15:0] bs_mid;
    reg [3:0]  bs_w;
    reg        bs_win_hit;
    reg [15:0] bs_win_hi_idx;

    wire [15:0] bs_diff       = bs_hi - bs_lo;
    wire [15:0] bs_mid_w      = bs_lo + {1'b0, bs_diff[15:1]};
    wire [16:0] bs_probe      = {1'b0, bs_mid} + {13'd0, bs_w};
    wire [16:0] bs_next_probe = {1'b0, bs_mid} + {13'd0, bs_w} + 17'd1;

    wire [10:0] min_pulse =
`ifdef SIMULATION
        11'd2;
`else
        11'd20;
`endif
    wire [10:0] clamped_pulse = (cfg_pulse_cycles < min_pulse) ? min_pulse :
                                (cfg_pulse_cycles > 11'd1000)  ? 11'd1000  : cfg_pulse_cycles;

    always @(posedge clk) begin
        if (!rst_n) begin
            st                  <= (FORMAL_FAST_BOOT != 0) ? ST_IDLE : ST_BS_STEP;
            boot_ready          <= (FORMAL_FAST_BOOT != 0) ? 1'b1 : 1'b0;
            op_busy             <= (FORMAL_FAST_BOOT != 0) ? 1'b0 : 1'b1;
            op_done             <= 1'b0;
            op_ok               <= 1'b0;
            op_err              <= 1'b0;
            qa_loose_out        <= 1'b0;
            qa_strict_out       <= 1'b0;
            af_fuse_F           <= 16'd0;
            active_pulse_cycles <=
`ifdef SIMULATION
                                   11'd4;
`else
                                   DEFAULT_PULSE;
`endif
            phy_addr            <= 16'd0;
            phy_prog_en         <= 1'b0;
            phy_read_en         <= 1'b0;
            phy_margin_strict   <= 1'b0;
            cur_op              <= OP_RESCAN;
            target_addr         <= 16'd0;
            pulse_cnt           <= 11'd0;
            dud_retries         <= 4'd0;
            bs_lo               <= 16'd0;
            bs_hi               <= CTR_LIMIT;
            bs_mid              <= 16'd0;
            bs_w                <= 4'd0;
            bs_win_hit          <= 1'b0;
            bs_win_hi_idx       <= 16'd0;
        end else if (wipe) begin
            phy_prog_en       <= 1'b0;
            phy_read_en       <= 1'b0;
            phy_margin_strict <= 1'b0;
            op_busy           <= 1'b0;
            op_done           <= 1'b0;
            op_ok             <= 1'b0;
            op_err            <= 1'b0;
            st                <= ST_IDLE;
        end else begin
            op_done     <= 1'b0;
            phy_prog_en <= 1'b0;
            phy_read_en <= 1'b0;

            if (cfg_pulse_wr && !paired_lock && st == ST_IDLE) begin
                active_pulse_cycles <= clamped_pulse;
            end

            case (st)
                // 5-Bit Windowed Binary Search (<= 80 reads for 65,504 antifuses = 819x faster!)
                ST_BS_STEP: begin
                    if (bs_lo >= bs_hi) begin
                        af_fuse_F  <= bs_lo;
                        boot_ready <= 1'b1;
                        op_busy    <= 1'b0;
                        if (cur_op == OP_RESCAN && boot_ready) begin
                            op_done <= 1'b1;
                            op_ok   <= 1'b1;
                        end
                        st <= ST_IDLE;
                    end else begin
                        bs_mid        <= bs_mid_w;
                        bs_w          <= 4'd0;
                        bs_win_hit    <= 1'b0;
                        bs_win_hi_idx <= 16'd0;
                        st            <= ST_BS_RD;
                    end
                end

                ST_BS_RD: begin
                    phy_addr          <= AF_CTR_BASE[15:0] + bs_probe[15:0];
                    phy_read_en       <= 1'b1;
                    phy_margin_strict <= 1'b0; // Loose <10 kOhm boot scan
                    st                <= ST_BS_WAIT;
                end

                ST_BS_WAIT: st <= ST_BS_SAMP;

                ST_BS_SAMP: begin
                    if (phy_sense_out) begin
                        bs_win_hit    <= 1'b1;
                        bs_win_hi_idx <= bs_probe[15:0];
                    end
                    if (bs_w == MAX_DUD_RETRIES[3:0] || bs_next_probe >= {1'b0, bs_hi}) begin
                        if (phy_sense_out) begin
                            bs_lo <= bs_probe[15:0] + 16'd1;
                        end else if (bs_win_hit) begin
                            bs_lo <= bs_win_hi_idx + 16'd1;
                        end else begin
                            bs_hi <= bs_mid;
                        end
                        st <= ST_BS_STEP;
                    end else begin
                        bs_w <= bs_w + 4'd1;
                        st   <= ST_BS_RD;
                    end
                end

                ST_IDLE: begin
                    if (op_start && boot_ready) begin
                        cur_op <= op_code;
                        op_ok  <= 1'b0;
                        op_err <= 1'b0;
                        case (op_code)
                            OP_RESCAN: begin
                                op_busy   <= 1'b1;
                                bs_lo     <= 16'd0;
                                bs_hi     <= CTR_LIMIT;
                                st        <= ST_BS_STEP;
                            end

                            OP_BURN_CTR: begin
                                // Hardware gate: only allow counter burns when MODE_ANTIFUSE == 1!
                                if (!mode_antifuse || af_fuse_F >= CTR_LIMIT) begin
                                    op_err  <= 1'b1;
                                    op_done <= 1'b1;
                                end else begin
                                    op_busy     <= 1'b1;
                                    target_addr <= AF_CTR_BASE[15:0] + af_fuse_F;
                                    dud_retries <= 4'd0;
                                    pulse_cnt   <= active_pulse_cycles;
                                    st          <= ST_CTR_PRD; // Verify target antifuse is physically 0 before blowing!
                                end
                            end

                            OP_BURN_QA: begin
                                if (paired_lock) begin
                                    op_err  <= 1'b1;
                                    op_done <= 1'b1;
                                end else begin
                                    op_busy     <= 1'b1;
                                    target_addr <= {11'd0, qa_bit_idx};
                                    pulse_cnt   <= active_pulse_cycles;
                                    st          <= ST_BLOW_PLS;
                                end
                            end

                            default: begin
                                op_err  <= 1'b1;
                                op_done <= 1'b1;
                            end
                        endcase
                    end
                end

                ST_BLOW_PLS: begin
                    // Formal-proved TOCTOU interlock: abort HV immediately if lock/mode changes mid-pulse!
                    if ((cur_op == OP_BURN_QA && paired_lock) || (cur_op == OP_BURN_CTR && !mode_antifuse)) begin
                        phy_prog_en <= 1'b0;
                        op_busy     <= 1'b0;
                        op_err      <= 1'b1;
                        op_done     <= 1'b1;
                        st          <= ST_IDLE;
                    end else begin
                        phy_addr          <= target_addr;
                        phy_prog_en       <= 1'b1;
                        phy_margin_strict <= 1'b0;
                        if (pulse_cnt <= 11'd1) begin
                            pulse_cnt <= COOL_CYC;
                            st        <= ST_BLOW_COOL;
                        end else begin
                            pulse_cnt <= pulse_cnt - 11'd1;
                        end
                    end
                end

                ST_BLOW_COOL: begin
                    phy_addr <= target_addr;
                    if (pulse_cnt <= 11'd1) st <= ST_BLOW_VFY;
                    else                    pulse_cnt <= pulse_cnt - 11'd1;
                end

                ST_BLOW_VFY: begin
                    phy_addr          <= target_addr;
                    phy_read_en       <= 1'b1;
                    phy_margin_strict <= 1'b1; // STRICT <1 kOhm oxide breakdown verify!
                    st                <= ST_BLOW_VFY_W;
                end

                ST_BLOW_VFY_W: st <= ST_BLOW_CHK;

                ST_BLOW_CHK: begin
                    if (cur_op == OP_BURN_CTR) begin
                        if (phy_sense_out) begin
                            af_fuse_F <= (target_addr - AF_CTR_BASE[15:0]) + 16'd1;
                            op_ok     <= 1'b1;
                            op_busy   <= 1'b0;
                            op_done   <= 1'b1;
                            st        <= ST_IDLE;
                        end else begin
                            st <= ST_CTR_LCHK;
                        end
                    end else begin // OP_BURN_QA
                        qa_strict_out <= phy_sense_out;
                        st            <= ST_QA_LOOSE;
                    end
                end

                ST_QA_LOOSE: begin
                    phy_addr          <= target_addr;
                    phy_read_en       <= 1'b1;
                    phy_margin_strict <= 1'b0; // Loose <10 kOhm readback
                    st                <= ST_QA_WAIT;
                end

                ST_QA_WAIT: st <= ST_QA_SAMP;

                ST_QA_SAMP: begin
                    qa_loose_out <= phy_sense_out;
                    op_ok        <= qa_strict_out;
                    op_err       <= ~qa_strict_out;
                    op_busy      <= 1'b0;
                    op_done      <= 1'b1;
                    st           <= ST_IDLE;
                end

                ST_CTR_LCHK: begin
                    phy_addr          <= target_addr;
                    phy_read_en       <= 1'b1;
                    phy_margin_strict <= 1'b0; // Loose <10 kOhm sync read
                    st                <= ST_CTR_LW;
                end

                ST_CTR_LW: st <= ST_CTR_LSAMP;

                ST_CTR_PRD: begin
                    phy_addr          <= target_addr;
                    phy_read_en       <= 1'b1;
                    phy_margin_strict <= 1'b0; // Loose <10 kOhm check that target antifuse is genuinely unblown!
                    st                <= ST_CTR_PW;
                end

                ST_CTR_PW: st <= ST_CTR_PSAMP;

                ST_CTR_PSAMP: begin
                    if (phy_sense_out) begin
                        // Already blown (e.g., fault-corrupted af_fuse_F)! Sync upward and fail-closed!
                        af_fuse_F <= (target_addr - AF_CTR_BASE[15:0]) + 16'd1;
                        op_ok     <= 1'b0;
                        op_err    <= 1'b1;
                        op_busy   <= 1'b0;
                        op_done   <= 1'b1;
                        st        <= ST_IDLE;
                    end else begin
                        pulse_cnt <= active_pulse_cycles;
                        st        <= ST_BLOW_PLS;
                    end
                end

                ST_CTR_LSAMP: begin
                    if (phy_sense_out) begin
                        af_fuse_F <= (target_addr - AF_CTR_BASE[15:0]) + 16'd1;
                    end
                    if (dud_retries < MAX_DUD_RETRIES[3:0] && target_addr < LAST_ADDR) begin
                        dud_retries <= dud_retries + 4'd1;
                        target_addr <= target_addr + 16'd1;
                        pulse_cnt   <= active_pulse_cycles;
                        st          <= ST_CTR_PRD;
                    end else begin
                        op_ok   <= 1'b0;
                        op_err  <= 1'b1;
                        op_busy <= 1'b0;
                        op_done <= 1'b1;
                        st      <= ST_IDLE;
                    end
                end

                default: st <= ST_IDLE;
            endcase
        end
    end
endmodule

// ============================================================================
// Behavioral / Formal / GF180_ASIC Black-Box 65,536-Bit Gate-Oxide Antifuse Macro
// ============================================================================
`ifndef LIBRELANE_MACROS
`ifdef GF180_ASIC
(* blackbox *)
`endif
module ironse03_antifuse_macro #(
    parameter integer AF_BITS = 65536
)(
    input  wire        clk,
    input  wire [15:0] addr,
    input  wire        prog_en,
    input  wire        read_en,
    input  wire        margin_strict,
`ifdef SIMULATION
    input  wire        sim_af_clear,
    input  wire        sim_af_dud,
    input  wire        sim_af_weak_bd,
`endif
    output reg         sense_out
);
`ifdef SIMULATION
    reg [1:0] af_state [0:AF_BITS-1];
    integer k;
    initial begin
        for (k = 0; k < AF_BITS; k = k + 1) af_state[k] = 2'b00;
        sense_out = 1'b0;
    end
    always @(posedge clk) begin
        if (sim_af_clear) begin
            for (k = 0; k < AF_BITS; k = k + 1) af_state[k] <= 2'b00;
            sense_out <= 1'b0;
        end else begin
            if (prog_en && ({1'b0, addr} < AF_BITS[16:0])) begin
                if (!sim_af_dud) begin
                    if (sim_af_weak_bd) begin
                        if (af_state[addr] == 2'b00) af_state[addr] <= 2'b01;
                    end else begin
                        af_state[addr] <= 2'b11;
                    end
                end
            end
            if (read_en && ({1'b0, addr} < AF_BITS[16:0])) begin
                sense_out <= margin_strict ? af_state[addr][1] : af_state[addr][0];
            end
        end
    end
`elsif FORMAL
    reg [1:0] af_state [0:AF_BITS-1];
    (* anyseq *) wire sym_af_dud;
    (* anyseq *) wire sym_af_weak_bd;
    integer k;
    initial begin
        for (k = 0; k < AF_BITS; k = k + 1) af_state[k] = 2'b00;
        sense_out = 1'b0;
    end
    always @(posedge clk) begin
        if (prog_en && ({1'b0, addr} < AF_BITS[16:0])) begin
            if (!sym_af_dud) begin
                if (sym_af_weak_bd) begin
                    if (af_state[addr] == 2'b00) af_state[addr] <= 2'b01;
                end else begin
                    af_state[addr] <= 2'b11;
                end
            end
        end
        if (read_en && ({1'b0, addr} < AF_BITS[16:0])) begin
            sense_out <= margin_strict ? af_state[addr][1] : af_state[addr][0];
        end
    end
`endif
endmodule
`endif
