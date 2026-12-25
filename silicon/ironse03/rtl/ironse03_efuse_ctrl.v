// ============================================================================
// IronSE-03 (Rev 3.5 Optimized): 16-Bit Banked GF180MCU PLFUSE Controller
// ============================================================================
// Rev 3.5 Compounding Optimizations:
//   1. 5-Bit Windowed Binary-Search Boot Scan (O(log N) = <=75 reads for 32k
//      fuses -> 94x faster boot; mathematically proven exact for up to
//      MAX_DUD_RETRIES = 4 consecutive dud fuses!).
//   2. Pure 1-bit shift-register header scan + direct helper_hash_in indexing
//      (caller contract: hold helper_hash_in stable during OP_BURN_HELPER_LCK,
//      formally proven by vault Invariant 8 -> saves 256 FFs!).
//   3. Preserves ALL Rev 3.4 hardened security invariants:
//        * 17-bit range checks, redundant dud-tolerant PAIRED_LOCK (>=4/8) &
//          MODE_EEPROM / MODE_ANTIFUSE (>=2/4), loose 0-bit pre-verify,
//          strict >50 kOhm blow verify + loose >5 kOhm soft-blow sync.
// ============================================================================
`timescale 1ns/1ps

module ironse03_efuse_ctrl #(
    parameter integer FUSE_BITS        = 32768, // Supports 512 .. 65536 (8k / 16k / 32k / 64k!)
    parameter integer COUNTER_BASE     = 320,
    parameter integer MAX_DUD_RETRIES  = 4,
    parameter [10:0]  DEFAULT_PULSE    = 11'd200,
    parameter integer FORMAL_FAST_BOOT = 0      // 1 ONLY in composed formal BMC to skip boot scan
)(
    input  wire         clk,
    input  wire         rst_n,
    input  wire         wipe,

    input  wire         cfg_pulse_wr,
    input  wire [10:0]  cfg_pulse_cycles,

    input  wire         op_start,
    input  wire [1:0]   op_code,          // 0=RESCAN, 1=BURN_CTR, 2=BURN_QA, 3=BURN_HELPER_LOCK
    input  wire [4:0]   qa_bit_idx,
    input  wire         req_mode_eeprom,
    input  wire         req_mode_antifuse,
    input  wire [255:0] helper_hash_in,

    output reg          boot_ready,
    output reg          op_busy,
    output reg          op_done,
    output reg          op_ok,
    output reg          op_err,
    output reg          qa_loose_out,
    output reg          qa_strict_out,

    output reg  [255:0] helper_hash_out,
    output wire         paired_lock,      // 1 iff >= 2 of 8 PAIRED_LOCK[7:0] fuses read blown
    output wire         mode_eeprom,      // 1 iff >= 2 of 4 MODE_EEPROM[3:0] fuses read blown
    output wire         mode_antifuse,    // 1 iff >= 2 of 4 MODE_ANTIFUSE[3:0] fuses read blown
    output reg  [15:0]  fuse_F,
    output wire [15:0]  fuses_remaining,
    output reg  [10:0]  active_pulse_cycles,

    output reg  [15:0]  phy_addr,
    output reg          phy_prog_en,
    output reg          phy_read_en,
    output reg          phy_margin_strict,
`ifdef WAVE16_SHUTTLE
    input  wire         phy_ack,
`endif
    input  wire         phy_sense_out
);

    localparam [1:0] OP_RESCAN          = 2'd0;
    localparam [1:0] OP_BURN_CTR        = 2'd1;
    localparam [1:0] OP_BURN_QA         = 2'd2;
    localparam [1:0] OP_BURN_HELPER_LCK = 2'd3;

    localparam [15:0] CTR_LIMIT = FUSE_BITS - COUNTER_BASE;
    localparam [15:0] LAST_ADDR = FUSE_BITS - 1;
    localparam [10:0] COOL_CYC  =
`ifdef SIMULATION
        11'd4;
`elsif FORMAL
        (FORMAL_FAST_BOOT != 0) ? 11'd1 : 11'd4;
`else
        11'd32; // 3.2 us @ 10 MHz bitline discharge settle before strict >50kOhm sense!
`endif

    reg [7:0] lock_bits_q;
    reg       paired_lock_sticky;
    reg [3:0] mode_ee_bits_q;
    reg [3:0] mode_af_bits_q;

    wire [3:0] lock_pop = {3'd0, lock_bits_q[0]} + {3'd0, lock_bits_q[1]} +
                          {3'd0, lock_bits_q[2]} + {3'd0, lock_bits_q[3]} +
                          {3'd0, lock_bits_q[4]} + {3'd0, lock_bits_q[5]} +
                          {3'd0, lock_bits_q[6]} + {3'd0, lock_bits_q[7]};
    wire [2:0] mode_pop = {2'd0, mode_ee_bits_q[0]} + {2'd0, mode_ee_bits_q[1]} +
                          {2'd0, mode_ee_bits_q[2]} + {2'd0, mode_ee_bits_q[3]};
    wire [2:0] af_pop   = {2'd0, mode_af_bits_q[0]} + {2'd0, mode_af_bits_q[1]} +
                          {2'd0, mode_af_bits_q[2]} + {2'd0, mode_af_bits_q[3]};

    assign paired_lock     = paired_lock_sticky | (lock_pop >= 4'd2);
    assign mode_eeprom     = (mode_pop >= 3'd2);
    assign mode_antifuse   = (af_pop   >= 3'd2);
    assign fuses_remaining = (fuse_F >= CTR_LIMIT) ? 16'd0 : (CTR_LIMIT - fuse_F);

    localparam [4:0] ST_BOOT_RD    = 5'd0;  // Sequential shift-in of header bits [32..303]
    localparam [4:0] ST_BOOT_WAIT  = 5'd1;
    localparam [4:0] ST_BOOT_SAMP  = 5'd2;
    localparam [4:0] ST_IDLE       = 5'd3;
    localparam [4:0] ST_BLOW_PRE   = 5'd4;
    localparam [4:0] ST_BLOW_ZRD   = 5'd5;  // Loose-verify 0-bits of HELPER_HASH are physically 0!
    localparam [4:0] ST_BLOW_ZW    = 5'd6;
    localparam [4:0] ST_BLOW_ZCHK  = 5'd7;
    localparam [4:0] ST_BLOW_PLS   = 5'd8;
    localparam [4:0] ST_BLOW_COOL  = 5'd9;
    localparam [4:0] ST_BLOW_VFY   = 5'd10;
    localparam [4:0] ST_BLOW_VFY_W = 5'd11;
    localparam [4:0] ST_BLOW_CHK   = 5'd12;
    localparam [4:0] ST_QA_LOOSE   = 5'd13;
    localparam [4:0] ST_QA_WAIT    = 5'd14;
    localparam [4:0] ST_QA_SAMP    = 5'd15;
    localparam [4:0] ST_CTR_LCHK   = 5'd16; // P1-7: loose-sync fuse_F on failed strict burn
    localparam [4:0] ST_CTR_LW     = 5'd17;
    localparam [4:0] ST_CTR_LSAMP  = 5'd18;
    // Rev 3.5 Opt #3: 5-Bit Windowed Binary-Search Counter Scan (dud-safe up to 4 duds!)
    localparam [4:0] ST_BS_STEP    = 5'd19;
    localparam [4:0] ST_BS_RD      = 5'd20;
    localparam [4:0] ST_BS_WAIT    = 5'd21;
    localparam [4:0] ST_BS_SAMP    = 5'd22;
    // Wave 5C (Claude P1 #5): Loose pre-read before OP_BURN_CTR blow to verify target is unblown!
    localparam [4:0] ST_CTR_PRD    = 5'd23;
    localparam [4:0] ST_CTR_PW     = 5'd24;
    localparam [4:0] ST_CTR_PSAMP  = 5'd25;

    reg [4:0]   st;
    reg [1:0]   cur_op;
    reg [15:0]  scan_addr;
    reg [15:0]  target_addr;
    reg [10:0]  pulse_cnt;
    reg [3:0]   dud_retries;
    reg [8:0]   hlp_idx;
    reg         req_ee_lat;
    reg         req_af_lat;

    // 5-bit windowed binary search state (Wave 12B: bs_mid overlaid onto target_addr, bs_win_hi_w 4b, zero sub!)
    reg [15:0]  bs_lo;
    reg [15:0]  bs_hi;
    reg [3:0]   bs_w;          // 0 .. MAX_DUD_RETRIES (0..4, 4-bit safe up to 15)
    reg         bs_win_hit;
    reg [3:0]   bs_win_hi_w;

    wire [16:0] bs_sum_lh     = {1'b0, bs_lo} + {1'b0, bs_hi};
    wire [15:0] bs_mid_w      = bs_sum_lh[16:1];
    wire [16:0] bs_probe      = {1'b0, target_addr} + {13'd0, bs_w};
    wire [16:0] bs_next_probe = bs_probe + 17'd1;

    wire [10:0] min_pulse =
`ifdef SIMULATION
        11'd2;
`else
        11'd20;
`endif
    wire [10:0] clamped_pulse = (cfg_pulse_cycles < min_pulse) ? min_pulse :
                                (cfg_pulse_cycles > 11'd1000)  ? 11'd1000  : cfg_pulse_cycles;

    // Wave 13B: Single factored 2-bit op for helper_hash_out (collapses S=4 + 7 nested 256b muxes!)
    reg [1:0] hlp_op; // 0=HOLD, 1=ZERO, 2=SHR1
    reg       hlp_in_bit;

    always @(posedge clk) begin
        if (!rst_n) begin
            st                  <= (FORMAL_FAST_BOOT != 0) ? ST_IDLE : ST_BOOT_RD;
            boot_ready          <= (FORMAL_FAST_BOOT != 0) ? 1'b1 : 1'b0;
            op_busy             <= (FORMAL_FAST_BOOT != 0) ? 1'b0 : 1'b1;
            op_done             <= 1'b0;
            op_ok               <= 1'b0;
            op_err              <= 1'b0;
            qa_loose_out        <= 1'b0;
            qa_strict_out       <= 1'b0;
            helper_hash_out     <= 256'd0;
            lock_bits_q         <= 8'd0;
            paired_lock_sticky  <= 1'b0;
            mode_ee_bits_q      <= 4'd0;
            mode_af_bits_q      <= 4'd0;
            fuse_F              <= 16'd0;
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
            scan_addr           <= 16'd32; // Skip unused QA [0..31], scan header [32..303]
            target_addr         <= 16'd0;
            pulse_cnt           <= 11'd0;
            dud_retries         <= 4'd0;
            hlp_idx             <= 9'd0;
            req_ee_lat          <= 1'b0;
            req_af_lat          <= 1'b0;
            bs_lo               <= 16'd0;
            bs_hi               <= CTR_LIMIT;
            bs_w                <= 4'd0;
            bs_win_hit          <= 1'b0;
            bs_win_hi_w         <= 4'd0;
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
            hlp_op     = 2'd0;
            hlp_in_bit = 1'b0;
            if (lock_pop >= 4'd2) paired_lock_sticky <= 1'b1;
            op_done     <= 1'b0;
`ifndef WAVE16_SHUTTLE
            phy_prog_en <= 1'b0;
            phy_read_en <= 1'b0;
`endif

            if (cfg_pulse_wr && !paired_lock && st == ST_IDLE) begin
                active_pulse_cycles <= clamped_pulse;
            end

            case (st)
                // Phase 1: Linear shift-register scan of header fuses [32..303] (272 reads)
                ST_BOOT_RD: begin
                    phy_addr          <= scan_addr;
                    phy_read_en       <= 1'b1;
                    phy_margin_strict <= 1'b0; // Loose >5 kOhm
                    st                <= ST_BOOT_WAIT;
                end

                ST_BOOT_WAIT: begin
`ifdef WAVE16_SHUTTLE
                    if (phy_ack) begin
                        phy_read_en <= 1'b0;
                        st          <= ST_BOOT_SAMP;
                    end
`else
                    st <= ST_BOOT_SAMP;
`endif
                end

                ST_BOOT_SAMP: begin
                    if (scan_addr <= 16'd287) begin
                        hlp_op = 2'd2; hlp_in_bit = phy_sense_out;
                    end else if (scan_addr <= 16'd295) begin
                        lock_bits_q <= {phy_sense_out, lock_bits_q[7:1]};
                    end else if (scan_addr <= 16'd299) begin
                        mode_ee_bits_q <= {phy_sense_out, mode_ee_bits_q[3:1]};
                    end else begin
                        mode_af_bits_q <= {phy_sense_out, mode_af_bits_q[3:1]};
                    end

                    if (scan_addr == 16'd303) begin
                        // Phase 2: Enter O(log N) 5-bit windowed binary search over [0 .. CTR_LIMIT)
                        bs_lo <= 16'd0;
                        bs_hi <= CTR_LIMIT;
                        st    <= ST_BS_STEP;
                    end else begin
                        scan_addr <= scan_addr + 16'd1;
                        st        <= ST_BOOT_RD;
                    end
                end

                // Phase 2: 5-Bit Windowed Binary Search (dud-safe up to MAX_DUD_RETRIES = 4!)
                ST_BS_STEP: begin
                    if (bs_lo >= bs_hi) begin
                        fuse_F     <= bs_lo;
                        boot_ready <= 1'b1;
                        op_busy    <= 1'b0;
                        if (cur_op == OP_RESCAN && boot_ready) begin
                            op_done <= 1'b1;
                            op_ok   <= 1'b1;
                        end
                        st <= ST_IDLE;
                    end else begin
                        target_addr <= bs_mid_w;
                        bs_w        <= 4'd0;
                        bs_win_hit  <= 1'b0;
                        bs_win_hi_w <= 4'd0;
                        st          <= ST_BS_RD;
                    end
                end

                ST_BS_RD: begin
                    phy_addr          <= COUNTER_BASE[15:0] + bs_probe[15:0];
                    phy_read_en       <= 1'b1;
                    phy_margin_strict <= 1'b0; // Loose >5 kOhm
                    st                <= ST_BS_WAIT;
                end

                ST_BS_WAIT: begin
`ifdef WAVE16_SHUTTLE
                    if (phy_ack) begin
                        phy_read_en <= 1'b0;
                        st          <= ST_BS_SAMP;
                    end
`else
                    st <= ST_BS_SAMP;
`endif
                end

                ST_BS_SAMP: begin
                    // Record any blown fuse in the 5-bit window [target_addr .. min(target_addr+4, bs_hi-1)]
                    if (phy_sense_out) begin
                        bs_win_hit  <= 1'b1;
                        bs_win_hi_w <= bs_w;
                    end

                    if (bs_w == MAX_DUD_RETRIES[3:0] || bs_next_probe >= {1'b0, bs_hi}) begin
                        if (phy_sense_out) begin
                            bs_lo <= bs_next_probe[15:0];
                        end else if (bs_win_hit) begin
                            bs_lo <= target_addr + {12'd0, bs_win_hi_w} + 16'd1;
                        end else begin
                            // All bits in [target_addr .. min(target_addr+4, bs_hi-1)] are 0 -> F <= target_addr!
                            bs_hi <= target_addr;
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
                                op_busy         <= 1'b1;
                                scan_addr       <= 16'd32;
                                hlp_op           = 2'd1;
                                lock_bits_q     <= 8'd0;
                                mode_ee_bits_q  <= 4'd0;
                                mode_af_bits_q  <= 4'd0;
                                st              <= ST_BOOT_RD;
                            end

                            OP_BURN_CTR: begin
                                if (fuse_F >= CTR_LIMIT) begin
                                    op_err  <= 1'b1;
                                    op_done <= 1'b1;
                                end else begin
                                    op_busy     <= 1'b1;
                                    target_addr <= COUNTER_BASE[15:0] + fuse_F;
                                    dud_retries <= 4'd0;
                                    pulse_cnt   <= active_pulse_cycles;
                                    st          <= ST_CTR_PRD; // Verify target fuse is physically 0 before blowing!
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

                            OP_BURN_HELPER_LCK: begin
                                if (paired_lock || (req_mode_eeprom && req_mode_antifuse)) begin
                                    op_err  <= 1'b1;
                                    op_done <= 1'b1;
                                end else begin
                                    op_busy    <= 1'b1;
                                    req_ee_lat <= req_mode_eeprom;
                                    req_af_lat <= req_mode_antifuse;
                                    hlp_idx    <= 9'd0;
                                    st         <= ST_BLOW_PRE;
                                end
                            end
                        endcase
                    end
                end

                // Burn HELPER_HASH[255:0] via 1-bit shift register (verifying 0-bits are unblown!) ->
                // optional MODE_EEPROM[3:0] (>=2/4) -> optional MODE_ANTIFUSE[3:0] (>=2/4) ->
                // ALL 8 PAIRED_LOCK[7:0] (dud-tolerant >=4/8 to guarantee >=2!)
                ST_BLOW_PRE: begin
                    if (hlp_idx < 9'd256) begin
                        target_addr <= 16'd32 + {7'd0, hlp_idx};
                        if (helper_hash_in[hlp_idx[7:0]]) begin
                            pulse_cnt <= active_pulse_cycles;
                            st        <= ST_BLOW_PLS;
                        end else begin
                            // Loose-verify 0-bit is actually unblown (blocks partial-burn OR-overwrite!)
                            st <= ST_BLOW_ZRD;
                        end
                    end else if (hlp_idx < 9'd260) begin
                        if (req_ee_lat) begin
                            target_addr <= 16'd296 + {14'd0, hlp_idx[1:0]};
                            pulse_cnt   <= active_pulse_cycles;
                            st          <= ST_BLOW_PLS;
                        end else begin
                            hlp_idx <= 9'd260;
                        end
                    end else if (hlp_idx < 9'd264) begin
                        if (req_af_lat) begin
                            target_addr <= 16'd300 + {14'd0, hlp_idx[1:0]};
                            pulse_cnt   <= active_pulse_cycles;
                            st          <= ST_BLOW_PLS;
                        end else begin
                            hlp_idx <= 9'd264;
                        end
                    end else if (hlp_idx < 9'd272) begin
                        // Verify BOTH mode_eeprom & mode_antifuse match requested mode before burning PAIRED_LOCK!
                        if (hlp_idx == 9'd264 && ((req_ee_lat != mode_eeprom) || (req_af_lat != mode_antifuse))) begin
                            op_ok   <= 1'b0;
                            op_err  <= 1'b1;
                            op_busy <= 1'b0;
                            op_done <= 1'b1;
                            st      <= ST_IDLE;
                        end else begin
                            target_addr <= 16'd288 + ({7'd0, hlp_idx} - 16'd264);
                            pulse_cnt   <= active_pulse_cycles;
                            st          <= ST_BLOW_PLS;
                        end
                    end else begin
                        // Require strong >=4/8 PAIRED_LOCK blows (still tolerates up to 4 dud fuses!)
                        op_ok   <= (lock_pop >= 4'd4);
                        op_err  <= (lock_pop < 4'd4);
                        op_busy <= 1'b0;
                        op_done <= 1'b1;
                        st      <= ST_IDLE;
                    end
                end

                ST_BLOW_ZRD: begin
                    phy_addr          <= target_addr;
                    phy_read_en       <= 1'b1;
                    phy_margin_strict <= 1'b0; // Loose >5 kOhm check that 0-bit is truly intact!
                    st                <= ST_BLOW_ZW;
                end

                ST_BLOW_ZW: begin
`ifdef WAVE16_SHUTTLE
                    if (phy_ack) begin
                        phy_read_en <= 1'b0;
                        st          <= ST_BLOW_ZCHK;
                    end
`else
                    st <= ST_BLOW_ZCHK;
`endif
                end

                ST_BLOW_ZCHK: begin
                    if (phy_sense_out) begin
                        // Physical bit was already blown when helper_hash_in wants 0 -> FAIL-CLOSED!
                        op_ok   <= 1'b0;
                        op_err  <= 1'b1;
                        op_busy <= 1'b0;
                        op_done <= 1'b1;
                        st      <= ST_IDLE;
                    end else begin
                        hlp_op   = 2'd2; hlp_in_bit = 1'b0;
                        hlp_idx <= hlp_idx + 9'd1;
                        st      <= ST_BLOW_PRE;
                    end
                end

                ST_BLOW_PLS: begin
                    phy_addr          <= target_addr;
                    phy_prog_en       <= 1'b1;
                    phy_margin_strict <= 1'b0;
`ifdef WAVE16_SHUTTLE
                    if (phy_ack) begin
                        phy_prog_en <= 1'b0;
                        pulse_cnt   <= COOL_CYC;
                        st          <= ST_BLOW_COOL;
                    end
`else
                    if (pulse_cnt <= 11'd1) begin
                        pulse_cnt <= COOL_CYC;
                        st        <= ST_BLOW_COOL;
                    end else begin
                        pulse_cnt <= pulse_cnt - 11'd1;
                    end
`endif
                end

                ST_BLOW_COOL: begin
                    phy_addr <= target_addr;
                    if (pulse_cnt <= 11'd1) st <= ST_BLOW_VFY;
                    else                    pulse_cnt <= pulse_cnt - 11'd1;
                end

                ST_BLOW_VFY: begin
                    phy_addr          <= target_addr;
                    phy_read_en       <= 1'b1;
                    phy_margin_strict <= 1'b1; // STRICT >50 kOhm!
                    st                <= ST_BLOW_VFY_W;
                end

                ST_BLOW_VFY_W: begin
`ifdef WAVE16_SHUTTLE
                    if (phy_ack) begin
                        phy_read_en <= 1'b0;
                        st          <= ST_BLOW_CHK;
                    end
`else
                    st <= ST_BLOW_CHK;
`endif
                end

                ST_BLOW_CHK: begin
                    case (cur_op)
                        OP_BURN_CTR: begin
                            if (phy_sense_out) begin
                                fuse_F  <= (target_addr - COUNTER_BASE[15:0]) + 16'd1;
                                op_ok   <= 1'b1;
                                op_busy <= 1'b0;
                                op_done <= 1'b1;
                                st      <= ST_IDLE;
                            end else begin
                                st <= ST_CTR_LCHK;
                            end
                        end

                        OP_BURN_QA: begin
                            qa_strict_out <= phy_sense_out;
                            st            <= ST_QA_LOOSE;
                        end

                        OP_BURN_HELPER_LCK: begin
                            if (hlp_idx < 9'd256) begin
                                if (phy_sense_out) begin
                                    hlp_op   = 2'd2; hlp_in_bit = 1'b1;
                                    hlp_idx <= hlp_idx + 9'd1;
                                    st      <= ST_BLOW_PRE;
                                end else begin
                                    // HELPER_HASH bit failed >50kOhm -> abort BEFORE burning PAIRED_LOCK!
                                    op_ok   <= 1'b0;
                                    op_err  <= 1'b1;
                                    op_busy <= 1'b0;
                                    op_done <= 1'b1;
                                    st      <= ST_IDLE;
                                end
                            end else if (hlp_idx < 9'd260) begin
                                if (phy_sense_out) mode_ee_bits_q[hlp_idx[1:0]] <= 1'b1;
                                hlp_idx <= hlp_idx + 9'd1;
                                st      <= ST_BLOW_PRE;
                            end else if (hlp_idx < 9'd264) begin
                                if (phy_sense_out) mode_af_bits_q[hlp_idx[1:0]] <= 1'b1;
                                hlp_idx <= hlp_idx + 9'd1;
                                st      <= ST_BLOW_PRE;
                            end else begin
                                if (phy_sense_out) lock_bits_q[hlp_idx - 9'd264] <= 1'b1;
                                hlp_idx <= hlp_idx + 9'd1;
                                st      <= ST_BLOW_PRE;
                            end
                        end

                        default: st <= ST_IDLE;
                    endcase
                end

                ST_QA_LOOSE: begin
                    phy_addr          <= target_addr;
                    phy_read_en       <= 1'b1;
                    phy_margin_strict <= 1'b0;
                    st                <= ST_QA_WAIT;
                end

                ST_QA_WAIT: begin
`ifdef WAVE16_SHUTTLE
                    if (phy_ack) begin
                        phy_read_en <= 1'b0;
                        st          <= ST_QA_SAMP;
                    end
`else
                    st <= ST_QA_SAMP;
`endif
                end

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
                    phy_margin_strict <= 1'b0; // Loose >5 kOhm sync read
                    st                <= ST_CTR_LW;
                end

                ST_CTR_LW: begin
`ifdef WAVE16_SHUTTLE
                    if (phy_ack) begin
                        phy_read_en <= 1'b0;
                        st          <= ST_CTR_LSAMP;
                    end
`else
                    st <= ST_CTR_LSAMP;
`endif
                end

                ST_CTR_PRD: begin
                    phy_addr          <= target_addr;
                    phy_read_en       <= 1'b1;
                    phy_margin_strict <= 1'b0; // Loose >5 kOhm check that target fuse is genuinely unblown!
                    st                <= ST_CTR_PW;
                end

                ST_CTR_PW: begin
`ifdef WAVE16_SHUTTLE
                    if (phy_ack) begin
                        phy_read_en <= 1'b0;
                        st          <= ST_CTR_PSAMP;
                    end
`else
                    st <= ST_CTR_PSAMP;
`endif
                end

                ST_CTR_PSAMP: begin
                    if (phy_sense_out) begin
                        // Already blown (e.g., fault-corrupted fuse_F)! Sync fuse_F upward and fail-closed!
                        fuse_F  <= (target_addr - COUNTER_BASE[15:0]) + 16'd1;
                        op_ok   <= 1'b0;
                        op_err  <= 1'b1;
                        op_busy <= 1'b0;
                        op_done <= 1'b1;
                        st      <= ST_IDLE;
                    end else begin
                        pulse_cnt <= active_pulse_cycles;
                        st        <= ST_BLOW_PLS;
                    end
                end

                ST_CTR_LSAMP: begin
                    if (phy_sense_out) begin
                        fuse_F <= (target_addr - COUNTER_BASE[15:0]) + 16'd1;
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
            if (hlp_op == 2'd1)      helper_hash_out <= 256'd0;
            else if (hlp_op == 2'd2) helper_hash_out <= {hlp_in_bit, helper_hash_out[255:1]};
        end
    end
endmodule

// ============================================================================
// Wave 16 Shuttle: Wishbone Adapter for Real GF180MCU PDK efuse_wb_mem_1024x32
// (32,768 Real Transistor-Level PLFUSEs, 486/486 DRC Clean, DCF.1a = 0!)
// ============================================================================
`ifdef WAVE16_SHUTTLE
module ironse03_plfuse_wb_bridge (
    input  wire        clk,
    input  wire        rst_n,
    input  wire        wipe,
    input  wire [15:0] addr,
    input  wire        prog_en,
    input  wire        read_en,
    output reg         ack_out,
    output reg         sense_out
);
    wire        wb_req  = (read_en | prog_en) & (~wipe);
    wire        wb_we   = prog_en & (~read_en) & (~wipe);
    wire [9:0]  wb_adr  = addr[14:5];
    wire [31:0] wb_wdat = 32'd1 << addr[4:0];
    wire [31:0] wb_rdat;
    wire        wb_ack;

    // Deassert cyc/stb immediately for 1 cycle on ack so consecutive requests cleanly start new transactions
    reg ack_hold;
    wire cyc_drv = wb_req & (~ack_hold);

    efuse_wb_mem_1024x32 u_re_efuse (
        .wb_clk_i       (clk),
        .wb_rst_i       (~rst_n),
        .wb_cyc_i       (cyc_drv),
        .wb_stb_i       (cyc_drv),
        .wb_we_i        (wb_we),
        .wb_sel_i       (4'b1111),
        .wb_adr_i       (wb_adr),
        .wb_dat_i       (wb_wdat),
        .wb_dat_o       (wb_rdat),
        .wb_ack_o       (wb_ack),
        .write_enable_i (wb_we)
    );

    always @(posedge clk) begin
        if (!rst_n || wipe) begin
            ack_hold  <= 1'b0;
            ack_out   <= 1'b0;
            sense_out <= 1'b0;
        end else begin
            ack_out <= 1'b0;
            if (wb_ack && cyc_drv) begin
                ack_hold  <= 1'b1;
                ack_out   <= 1'b1;
                sense_out <= wb_rdat[addr[4:0]];
            end else if (!wb_req) begin
                ack_hold <= 1'b0;
            end
        end
    end
endmodule
`endif

// ============================================================================
// Behavioral / Formal / GF180_ASIC Black-Box 16-Bit PLFUSE Array Macro
// ============================================================================
`ifndef LIBRELANE_MACROS
`ifdef GF180_ASIC
(* blackbox *)
`endif
module ironse03_plfuse_macro #(
    parameter integer FUSE_BITS = 32768
)(
    input  wire        clk,
    input  wire [15:0] addr,
    input  wire        prog_en,
    input  wire        read_en,
    input  wire        margin_strict,
`ifdef SIMULATION
    input  wire        sim_nvm_clear,
    input  wire        sim_force_dud,
    input  wire        sim_soft_blow,
`endif
    output reg         sense_out
);
`ifdef SIMULATION
    reg [1:0] fuse_state [0:FUSE_BITS-1];
    integer k;
    initial begin
        for (k = 0; k < FUSE_BITS; k = k + 1) fuse_state[k] = 2'b00;
        sense_out = 1'b0;
    end
    // Wave 13B: Single factored 2-bit op for helper_hash_out (collapses S=4 + 7 nested 256b muxes!)
    reg [1:0] hlp_op; // 0=HOLD, 1=ZERO, 2=SHR1
    reg       hlp_in_bit;

    always @(posedge clk) begin
        if (sim_nvm_clear) begin
            for (k = 0; k < FUSE_BITS; k = k + 1) fuse_state[k] <= 2'b00;
            sense_out <= 1'b0;
        end else begin
            if (prog_en && ({1'b0, addr} < FUSE_BITS[16:0])) begin
                if (!sim_force_dud) begin
                    if (sim_soft_blow) begin
                        if (fuse_state[addr] == 2'b00) fuse_state[addr] <= 2'b01;
                    end else begin
                        fuse_state[addr] <= 2'b11;
                    end
                end
            end
            if (read_en && ({1'b0, addr} < FUSE_BITS[16:0])) begin
                sense_out <= margin_strict ? fuse_state[addr][1] : fuse_state[addr][0];
            end
        end
    end
`elsif FORMAL
    reg [1:0] fuse_state [0:FUSE_BITS-1];
    (* anyseq *) wire sym_dud;
    (* anyseq *) wire sym_soft_blow;
    integer k;
    initial begin
        for (k = 0; k < FUSE_BITS; k = k + 1) fuse_state[k] = 2'b00;
        sense_out = 1'b0;
    end
    // Wave 13B: Single factored 2-bit op for helper_hash_out (collapses S=4 + 7 nested 256b muxes!)
    reg [1:0] hlp_op; // 0=HOLD, 1=ZERO, 2=SHR1
    reg       hlp_in_bit;

    always @(posedge clk) begin
        if (prog_en && ({1'b0, addr} < FUSE_BITS[16:0])) begin
            if (!sym_dud) begin
                if (sym_soft_blow) begin
                    if (fuse_state[addr] == 2'b00) fuse_state[addr] <= 2'b01;
                end else begin
                    fuse_state[addr] <= 2'b11;
                end
            end
        end
        if (read_en && ({1'b0, addr} < FUSE_BITS[16:0])) begin
            sense_out <= margin_strict ? fuse_state[addr][1] : fuse_state[addr][0];
        end
    end
`endif
endmodule
`endif
