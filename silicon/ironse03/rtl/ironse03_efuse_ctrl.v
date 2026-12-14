// ============================================================================
// IronSE-03 (Rev 3.2 Hardened): 16-Bit Banked GF180MCU PLFUSE Controller
// ============================================================================
// Default: 32,768-bit banked PLFUSE (16 x 64x32 on wafer.space 1x1; supports
// 512 .. 65,536 via FUSE_BITS parameter!).
// Audit Fixes (P0-5, P1-4, P1-7):
//   1. Full 17-bit range check ({1'b0, addr} < FUSE_BITS[16:0]) fixes truncation.
//   2. Redundant dud-tolerant OP_BURN_HELPER_LCK:
//        * First loose-verifies all 0-bits of HELPER_HASH are physically unblown
//          (blocks partial-burn OR-overwrite!).
//        * Attempts ALL 4 MODE_EEPROM[3:0] and ALL 8 PAIRED_LOCK[7:0] fuses
//          even if individual cells are duds (succeeds iff mode_pop >= 2 when
//          requested AND lock_pop >= 4!) -> 1 dud lock fuse NEVER bricks a die!
//   3. Post-failure loose sync (ST_CTR_LCHK) keeps RAM fuse_F synced with NVM
//      on soft-blow retries while STILL failing strict >50 kOhm verify!
//   4. GF180_ASIC macro marked (* blackbox *) so Yosys NEVER optimizes away
//      PLFUSE-driven security logic!
// ============================================================================
`timescale 1ns/1ps

module ironse03_efuse_ctrl #(
    parameter integer FUSE_BITS        = 32768, // Supports 512 .. 65536 (8k / 16k / 32k / 64k!)
    parameter integer COUNTER_BASE     = 320,
    parameter integer MAX_DUD_RETRIES  = 4,
    parameter [10:0]  DEFAULT_PULSE    = 11'd200,
    parameter integer FORMAL_FAST_BOOT = 0      // 1 ONLY in composed formal BMC to skip 1056-cyc boot scan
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

    assign paired_lock     = (lock_pop >= 4'd2);
    assign mode_eeprom     = (mode_pop >= 3'd2);
    assign mode_antifuse   = (af_pop   >= 3'd2);
    assign fuses_remaining = (fuse_F >= CTR_LIMIT) ? 16'd0 : (CTR_LIMIT - fuse_F);

    localparam [4:0] ST_BOOT_RD    = 5'd0;
    localparam [4:0] ST_BOOT_WAIT  = 5'd1;
    localparam [4:0] ST_BOOT_SAMP  = 5'd2;
    localparam [4:0] ST_IDLE       = 5'd3;
    localparam [4:0] ST_BLOW_PRE   = 5'd4;
    localparam [4:0] ST_BLOW_ZRD   = 5'd5; // Loose-verify 0-bits of HELPER_HASH are physically 0!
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
    localparam [4:0] ST_CTR_LCHK   = 5'd16; // P1-7: loose-sync fuse_F on failed strict burn (no RAM/NVM lag!)
    localparam [4:0] ST_CTR_LW     = 5'd17;
    localparam [4:0] ST_CTR_LSAMP  = 5'd18;

    reg [4:0]   st;
    reg [1:0]   cur_op;
    reg [15:0]  scan_addr;
    reg [15:0]  target_addr;
    reg [10:0]  pulse_cnt;
    reg [2:0]   dud_retries;
    reg [8:0]   hlp_idx;
    reg [255:0] hlp_lat;
    reg         req_ee_lat;
    reg         req_af_lat;

    wire [10:0] min_pulse =
`ifdef SIMULATION
        11'd2;
`else
        11'd20;
`endif
    wire [10:0] clamped_pulse = (cfg_pulse_cycles < min_pulse) ? min_pulse :
                                (cfg_pulse_cycles > 11'd1000)  ? 11'd1000  : cfg_pulse_cycles;
    wire [15:0] ctr_offset = scan_addr - COUNTER_BASE[15:0];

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
            scan_addr           <= 16'd0;
            target_addr         <= 16'd0;
            pulse_cnt           <= 11'd0;
            dud_retries         <= 3'd0;
            hlp_idx             <= 9'd0;
            hlp_lat             <= 256'd0;
            req_ee_lat          <= 1'b0;
        end else if (wipe) begin
            phy_prog_en       <= 1'b0;
            phy_read_en       <= 1'b0;
            phy_margin_strict <= 1'b0;
            op_busy           <= 1'b0;
            op_done           <= 1'b0;
            op_ok             <= 1'b0;
            op_err            <= 1'b0;
            hlp_lat           <= 256'd0;
            st                <= ST_IDLE;
        end else begin
            op_done     <= 1'b0;
            phy_prog_en <= 1'b0;
            phy_read_en <= 1'b0;

            if (cfg_pulse_wr && !paired_lock && st == ST_IDLE) begin
                active_pulse_cycles <= clamped_pulse;
            end

            case (st)
                ST_BOOT_RD: begin
                    phy_addr          <= scan_addr;
                    phy_read_en       <= 1'b1;
                    phy_margin_strict <= 1'b0; // Loose >5 kOhm
                    st                <= ST_BOOT_WAIT;
                end

                ST_BOOT_WAIT: st <= ST_BOOT_SAMP;

                ST_BOOT_SAMP: begin
                    if (scan_addr >= 16'd32 && scan_addr <= 16'd287) begin
                        helper_hash_out[scan_addr - 16'd32] <= phy_sense_out;
                    end else if (scan_addr >= 16'd288 && scan_addr <= 16'd295) begin
                        lock_bits_q[scan_addr - 16'd288] <= phy_sense_out;
                    end else if (scan_addr >= 16'd296 && scan_addr <= 16'd299) begin
                        mode_ee_bits_q[scan_addr - 16'd296] <= phy_sense_out;
                    end else if (scan_addr >= 16'd300 && scan_addr <= 16'd303) begin
                        mode_af_bits_q[scan_addr - 16'd300] <= phy_sense_out;
                    end else if (scan_addr >= COUNTER_BASE[15:0]) begin
                        if (phy_sense_out) fuse_F <= ctr_offset + 16'd1;
                    end

                    if (scan_addr == LAST_ADDR) begin
                        boot_ready <= 1'b1;
                        op_busy    <= 1'b0;
                        if (cur_op == OP_RESCAN && boot_ready) begin
                            op_done <= 1'b1;
                            op_ok   <= 1'b1;
                        end
                        st <= ST_IDLE;
                    end else begin
                        scan_addr <= scan_addr + 16'd1;
                        st        <= ST_BOOT_RD;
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
                                scan_addr       <= 16'd0;
                                fuse_F          <= 16'd0;
                                helper_hash_out <= 256'd0;
                                st              <= ST_BOOT_RD;
                            end

                            OP_BURN_CTR: begin
                                if (fuse_F >= CTR_LIMIT) begin
                                    op_err  <= 1'b1;
                                    op_done <= 1'b1;
                                end else begin
                                    op_busy     <= 1'b1;
                                    target_addr <= COUNTER_BASE[15:0] + fuse_F;
                                    dud_retries <= 3'd0;
                                    pulse_cnt   <= active_pulse_cycles;
                                    st          <= ST_BLOW_PLS;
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
                                    hlp_lat    <= helper_hash_in;
                                    req_ee_lat <= req_mode_eeprom;
                                    req_af_lat <= req_mode_antifuse;
                                    hlp_idx    <= 9'd0;
                                    st         <= ST_BLOW_PRE;
                                end
                            end
                        endcase
                    end
                end

                // Burn HELPER_HASH[255:0] (verifying 0-bits are unblown!) ->
                // optional MODE_EEPROM[3:0] (dud-tolerant >=2/4) ->
                // ALL 8 PAIRED_LOCK[7:0] (dud-tolerant >=4/8 to guarantee >=2!)
                ST_BLOW_PRE: begin
                    if (hlp_idx < 9'd256) begin
                        target_addr <= 16'd32 + {7'd0, hlp_idx};
                        if (hlp_lat[hlp_idx[7:0]]) begin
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

                ST_BLOW_ZW: st <= ST_BLOW_ZCHK;

                ST_BLOW_ZCHK: begin
                    if (phy_sense_out) begin
                        // Physical bit was already blown when hlp_lat wants 0 -> FAIL-CLOSED!
                        op_ok   <= 1'b0;
                        op_err  <= 1'b1;
                        op_busy <= 1'b0;
                        op_done <= 1'b1;
                        st      <= ST_IDLE;
                    end else begin
                        helper_hash_out[hlp_idx[7:0]] <= 1'b0;
                        hlp_idx <= hlp_idx + 9'd1;
                        st      <= ST_BLOW_PRE;
                    end
                end

                ST_BLOW_PLS: begin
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

                ST_BLOW_VFY_W: st <= ST_BLOW_CHK;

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
                                // P1-7 FIX: Strict >50kOhm failed; run loose >5kOhm check to keep
                                // RAM fuse_F synchronized with any soft-blown NVM bit while STILL
                                // treating this fuse as FAILED (retry next or fail closed)!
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
                                    helper_hash_out[hlp_idx[7:0]] <= 1'b1;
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
                                // Redundant MODE_EEPROM[3:0]: record blow & continue even on single dud!
                                if (phy_sense_out) mode_ee_bits_q[hlp_idx[1:0]] <= 1'b1;
                                hlp_idx <= hlp_idx + 9'd1;
                                st      <= ST_BLOW_PRE;
                            end else if (hlp_idx < 9'd264) begin
                                // Redundant MODE_ANTIFUSE[3:0]: record blow & continue even on single dud!
                                if (phy_sense_out) mode_af_bits_q[hlp_idx[1:0]] <= 1'b1;
                                hlp_idx <= hlp_idx + 9'd1;
                                st      <= ST_BLOW_PRE;
                            end else begin
                                // Redundant PAIRED_LOCK[7:0]: attempt ALL 8 fuses even if 1 is a dud!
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
                    phy_margin_strict <= 1'b0; // Loose >5 kOhm sync read
                    st                <= ST_CTR_LW;
                end

                ST_CTR_LW: st <= ST_CTR_LSAMP;

                ST_CTR_LSAMP: begin
                    if (phy_sense_out) begin
                        // Soft-blown fuse (>5 kOhm, <50 kOhm): advance RAM fuse_F so it matches
                        // reboot loose-scan (punishes VPROG starvation!) while STILL failing strict!
                        fuse_F <= (target_addr - COUNTER_BASE[15:0]) + 16'd1;
                    end
                    if (dud_retries < MAX_DUD_RETRIES[2:0] && target_addr < LAST_ADDR) begin
                        dud_retries <= dud_retries + 3'd1;
                        target_addr <= target_addr + 16'd1;
                        pulse_cnt   <= active_pulse_cycles;
                        st          <= ST_BLOW_PLS;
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
    // Exact monotonic 2-bit physical PLFUSE model for composed formal proofs:
    //   00 = unblown (~100 Ohm), 01 = soft-blown (5..50 kOhm), 11 = cleanly blown (>50 kOhm).
    //   Physics: fuse resistance is strictly non-decreasing (00 -> 01 or 11; 01 -> 11; never 1->0!).
    reg [1:0] fuse_state [0:FUSE_BITS-1];
    (* anyseq *) wire sym_dud;
    (* anyseq *) wire sym_soft_blow;
    integer k;
    initial begin
        for (k = 0; k < FUSE_BITS; k = k + 1) fuse_state[k] = 2'b00;
        sense_out = 1'b0;
    end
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
