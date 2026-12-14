// ============================================================================
// IronSE-03 (Rev 3.6 Wave 10): Real PLFUSE & Antifuse Controller + Windowed
//                              Binary-Search Formal Verification Suite
// ============================================================================
// Verifies TWO real-RTL theorems against ironse03_efuse_ctrl & ironse03_antifuse_ctrl:
//   1. ironse03_efuse_ctrl_formal:
//      - PAIRED_LOCK strict monotonicity across ALL operations (incl. OP_RESCAN & wipe)
//      - Post-PAIRED_LOCK immutability of active_pulse_cycles & block of QA/HELPER_LCK burns
//      - Anti-rollover: fuse_F <= CTR_LIMIT & fuses_remaining == CTR_LIMIT - fuse_F
//      - Mode mutual exclusion: req_mode_eeprom && req_mode_antifuse ALWAYS fails closed
//      - Strict >50 kOhm verify-before-OK on OP_BURN_CTR (never reports op_ok on dud!)
//   2. ironse03_bsearch_formal (answers "what if a fuse randomly burned?"):
//      - Runs the REAL 5-bit windowed binary search inside ironse03_antifuse_ctrl
//        over an exhaustive symbolic 32-bit physical fuse array (`anyconst`)!
//      - Proves EXACTNESS (`af_fuse_F == F_true`) for ALL prefixes with <= 4 duds
//      - Proves CONSERVATIVE FAIL-CLOSED SAFETY (`af_fuse_F >= F_true`, NEVER
//        undercounts!) even if an arbitrary random spurious fuse burns anywhere!
// ============================================================================
`timescale 1ns/1ps

module ironse03_efuse_ctrl_formal (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         wipe,
    input  wire         cfg_pulse_wr,
    input  wire [10:0]  cfg_pulse_cycles,
    input  wire         op_start,
    input  wire [1:0]   op_code,
    input  wire [4:0]   qa_bit_idx,
    input  wire         req_mode_eeprom,
    input  wire         req_mode_antifuse,
    input  wire [255:0] helper_hash_in
);
    localparam integer FUSE_BITS = 352; // 320 header + 32 counter fuses (full real RTL!)
    localparam [15:0]  CTR_LIMIT = 16'd32;

    wire         boot_ready, op_busy, op_done, op_ok, op_err;
    wire         qa_loose_out, qa_strict_out;
    wire [255:0] helper_hash_out;
    wire         paired_lock, mode_eeprom, mode_antifuse;
    wire [15:0]  fuse_F, fuses_remaining;
    wire [10:0]  active_pulse_cycles;
    wire [15:0]  phy_addr;
    wire         phy_prog_en, phy_read_en, phy_margin_strict, phy_sense_out;

    ironse03_efuse_ctrl #(
        .FUSE_BITS(FUSE_BITS),
        .COUNTER_BASE(320),
        .MAX_DUD_RETRIES(4),
        .DEFAULT_PULSE(11'd2),
        .FORMAL_FAST_BOOT(1)
    ) u_ef (
        .clk(clk), .rst_n(rst_n), .wipe(wipe),
        .cfg_pulse_wr(cfg_pulse_wr), .cfg_pulse_cycles(cfg_pulse_cycles),
        .op_start(op_start), .op_code(op_code), .qa_bit_idx(qa_bit_idx),
        .req_mode_eeprom(req_mode_eeprom), .req_mode_antifuse(req_mode_antifuse),
        .helper_hash_in(helper_hash_in),
        .boot_ready(boot_ready), .op_busy(op_busy), .op_done(op_done),
        .op_ok(op_ok), .op_err(op_err),
        .qa_loose_out(qa_loose_out), .qa_strict_out(qa_strict_out),
        .helper_hash_out(helper_hash_out),
        .paired_lock(paired_lock), .mode_eeprom(mode_eeprom), .mode_antifuse(mode_antifuse),
        .fuse_F(fuse_F), .fuses_remaining(fuses_remaining),
        .active_pulse_cycles(active_pulse_cycles),
        .phy_addr(phy_addr), .phy_prog_en(phy_prog_en),
        .phy_read_en(phy_read_en), .phy_margin_strict(phy_margin_strict),
        .phy_sense_out(phy_sense_out)
    );

    ironse03_plfuse_macro #(.FUSE_BITS(FUSE_BITS)) u_phy (
        .clk(clk), .addr(phy_addr), .prog_en(phy_prog_en),
        .read_en(phy_read_en), .margin_strict(phy_margin_strict),
        .sense_out(phy_sense_out)
    );

`ifdef FORMAL
    reg f_past_valid = 1'b0;
    reg [1:0] f_last_op = 2'd0;
    reg f_saw_strict_1  = 1'b0;
    always @(posedge clk) begin
        f_past_valid <= 1'b1;
        if (!rst_n || wipe) begin
            f_last_op      <= 2'd0;
            f_saw_strict_1 <= 1'b0;
        end else begin
            if (op_start && boot_ready && !op_busy) begin
                f_last_op      <= op_code;
                f_saw_strict_1 <= 1'b0;
            end
            // Track if a strict (>50kOhm) read returned 1 during this op
            if ($past(phy_read_en && phy_margin_strict) && phy_sense_out) begin
                f_saw_strict_1 <= 1'b1;
            end
        end
    end

    always @(posedge clk) begin
        if (!f_past_valid) assume(!rst_n);
        else               assume(rst_n);
        // Keep pulse tiny in BMC so multi-op burn/verify sequences fit well within depth 30
        assume(cfg_pulse_cycles <= 11'd2);
    end

    always @(posedge clk) begin
        if (f_past_valid && $past(rst_n) && rst_n) begin
            // NVM-1: Anti-rollover & exact remaining count
            assert(fuse_F <= CTR_LIMIT);
            assert(fuses_remaining == (CTR_LIMIT - fuse_F));

            // NVM-2: PAIRED_LOCK strict monotonicity across ALL ops & wipe!
            if ($past(paired_lock)) begin
                assert(paired_lock);
                assert($stable(active_pulse_cycles));
            end

            // NVM-3: Post-PAIRED_LOCK hardware block of QA & HELPER_LCK burns!
            if ($past(paired_lock && !wipe && !op_busy && boot_ready && op_start && (op_code == 2'd2 || op_code == 2'd3))) begin
                assert(op_done && op_err && !op_ok);
            end
            if (paired_lock) begin
                assert(!(phy_prog_en && phy_addr < 16'd320));
            end

            // NVM-4: Mutual exclusion of MODE_EEPROM & MODE_ANTIFUSE
            if ($past(!wipe && !op_busy && boot_ready && op_start && op_code == 2'd3 && req_mode_eeprom && req_mode_antifuse)) begin
                assert(op_done && op_err && !op_ok);
            end

            // NVM-5: OP_BURN_CTR strict monotonicity & strict-margin verify-before-OK!
            if (!wipe && f_last_op == 2'd1) begin
                assert(fuse_F >= $past(fuse_F));
                if (op_done && op_ok) begin
                    assert(!op_err);
                    assert(f_saw_strict_1 || ($past(phy_read_en && phy_margin_strict) && phy_sense_out));
                    assert(fuse_F > $past(fuse_F));
                end
            end

            // Non-vacuity covers
            cover(op_done && op_ok && f_last_op == 2'd1 && fuse_F == 16'd1);
            cover(op_done && op_err && f_last_op == 2'd1);
            cover(op_done && op_err && f_last_op == 2'd3 && req_mode_eeprom && req_mode_antifuse);
        end
    end
`endif
endmodule


// ============================================================================
// Exhaustive SMT Proof of 5-Bit Windowed Binary Search (Exact + Spurious-Burn Safe!)
// ============================================================================
module ironse03_bsearch_formal (
    input wire clk,
    input wire rst_n
);
    localparam integer AF_BITS     = 64;
    localparam integer AF_CTR_BASE = 32;
    localparam integer N_CTR       = 32; // Full 32-bit counter array (5 binary-search levels!)

    (* anyconst *) wire [N_CTR-1:0] phys_fuses; // Exhaustively quantified over ALL 2^32 fuse arrays!
    (* anyconst *) wire [5:0]       f_true;     // True prefix count (0..32)
    (* anyconst *) wire             has_spurious; // 0 = clean prefix (<=4 duds), 1 = + arbitrary spurious random burn(s)!

    wire        boot_ready, op_busy, op_done, op_ok, op_err;
    wire [15:0] af_fuse_F, af_fuses_remaining;
    wire [15:0] phy_addr;
    wire        phy_prog_en, phy_read_en, phy_margin_strict;
    reg         phy_sense_out;

    always @(posedge clk) begin
        if (!rst_n) phy_sense_out <= 1'b0;
        else if (phy_read_en) begin
            if (phy_addr >= AF_CTR_BASE[15:0] && phy_addr < AF_BITS[15:0])
                phy_sense_out <= phys_fuses[phy_addr - AF_CTR_BASE[15:0]];
            else
                phy_sense_out <= 1'b0;
        end
    end

    ironse03_antifuse_ctrl #(
        .AF_BITS(AF_BITS),
        .AF_CTR_BASE(AF_CTR_BASE),
        .MAX_DUD_RETRIES(4),
        .FORMAL_FAST_BOOT(0)
    ) u_af (
        .clk(clk), .rst_n(rst_n), .wipe(1'b0),
        .paired_lock(1'b1), .mode_antifuse(1'b1),
        .cfg_pulse_wr(1'b0), .cfg_pulse_cycles(11'd2), .active_pulse_cycles(),
        .op_start(1'b0), .op_code(2'd0), .qa_bit_idx(5'd0),
        .boot_ready(boot_ready), .op_busy(op_busy), .op_done(op_done),
        .op_ok(op_ok), .op_err(op_err), .qa_loose_out(), .qa_strict_out(),
        .af_fuse_F(af_fuse_F), .af_fuses_remaining(af_fuses_remaining),
        .phy_addr(phy_addr), .phy_prog_en(phy_prog_en),
        .phy_read_en(phy_read_en), .phy_margin_strict(phy_margin_strict),
        .phy_sense_out(phy_sense_out)
    );

`ifdef FORMAL
    reg f_past_valid = 1'b0;
    always @(posedge clk) f_past_valid <= 1'b1;

    // Physical fuse prefix constraint:
    //   - f_true in [0..32]
    //   - If f_true > 0, bit (f_true - 1) is blown (last committed burn succeeded!)
    //   - Inside [0 .. f_true-1], there are NEVER 5 consecutive dud zeros (since MAX_DUD_RETRIES = 4!)
    //   - When !has_spurious: all bits [f_true .. 31] are unblown (0) -> prove EXACT af_fuse_F == f_true!
    //   - When  has_spurious: bits [f_true .. 31] are COMPLETELY ARBITRARY (any random spurious burns!)
    //                         -> prove CONSERVATIVE FAIL-CLOSED af_fuse_F >= f_true (NEVER undercounts!)
    integer i;
    always @(*) begin
        assume(f_true <= 6'd32);
        if (f_true > 6'd0) assume(phys_fuses[f_true - 6'd1] == 1'b1);
        for (i = 0; i <= N_CTR - 5; i = i + 1) begin
            if (i + 4 < f_true) begin
                // No 5 consecutive unblown duds inside committed prefix [0 .. f_true-1]
                assume(|phys_fuses[i +: 5]);
            end
        end
        if (!has_spurious) begin
            for (i = 0; i < N_CTR; i = i + 1) begin
                if (i >= f_true) assume(phys_fuses[i] == 1'b0);
            end
        end
    end

    always @(posedge clk) begin
        if (!f_past_valid) assume(!rst_n);
        else               assume(rst_n);

        if (f_past_valid && rst_n && boot_ready) begin
            assert(af_fuse_F <= 16'd32);
            assert(af_fuses_remaining == (16'd32 - af_fuse_F));
            // 1. Clean prefix (up to 4 consecutive duds): EXACT match!
            if (!has_spurious) begin
                assert(af_fuse_F == {10'd0, f_true});
            end
            // 2. Arbitrary random spurious blown fuse(s) above f_true: ALWAYS FAIL-CLOSED (>= f_true, NEVER undercounts!)
            assert(af_fuse_F >= {10'd0, f_true});

            // Non-vacuity covers (exact with 4-dud gap + spurious random burn above prefix!)
            cover(!has_spurious && f_true == 6'd19 && phys_fuses[17:14] == 4'b0000);
            cover( has_spurious && f_true == 6'd7  && phys_fuses[28] == 1'b1 && af_fuse_F >= 16'd7);
        end
    end
`endif
endmodule
