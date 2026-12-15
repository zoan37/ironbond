// ============================================================================
// IronSE-03: True Unbounded (t = 0..inf) Formal Proof for 65,536-Bit Gate-Oxide
// Antifuse Controller (`ironse03_antifuse_ctrl`)
// Engine: SymbiYosys + abc pdr (Property-Directed Reachability / IC3)
// ============================================================================
`default_nettype none

module ironse03_antifuse_formal (
    input  wire        clk,
    input  wire        rst_n,
    input  wire        wipe,
    input  wire        paired_lock,
    input  wire        mode_antifuse,
    input  wire        cfg_pulse_wr,
    input  wire [10:0] cfg_pulse_cycles,
    input  wire        op_start,
    input  wire [1:0]  op_code,
    input  wire [4:0]  qa_bit_idx,
    input  wire        phy_sense_out
);
    wire [10:0] active_pulse_cycles;
    wire        boot_ready;
    wire        op_busy;
    wire        op_done;
    wire        op_ok;
    wire        op_err;
    wire        qa_loose_out;
    wire        qa_strict_out;
    wire [15:0] af_fuse_F;
    wire [15:0] af_fuses_remaining;
    wire [15:0] phy_addr;
    wire        phy_prog_en;
    wire        phy_read_en;
    wire        phy_margin_strict;

    ironse03_antifuse_ctrl #(
        .AF_BITS          (65536),
        .AF_CTR_BASE      (32),
        .MAX_DUD_RETRIES  (4),
        .FORMAL_FAST_BOOT (1)
    ) dut (
        .clk                 (clk),
        .rst_n               (rst_n),
        .wipe                (wipe),
        .paired_lock         (paired_lock),
        .mode_antifuse       (mode_antifuse),
        .cfg_pulse_wr        (cfg_pulse_wr),
        .cfg_pulse_cycles    (cfg_pulse_cycles),
        .active_pulse_cycles (active_pulse_cycles),
        .op_start            (op_start),
        .op_code             (op_code),
        .qa_bit_idx          (qa_bit_idx),
        .boot_ready          (boot_ready),
        .op_busy             (op_busy),
        .op_done             (op_done),
        .op_ok               (op_ok),
        .op_err              (op_err),
        .qa_loose_out        (qa_loose_out),
        .qa_strict_out       (qa_strict_out),
        .af_fuse_F           (af_fuse_F),
        .af_fuses_remaining  (af_fuses_remaining),
        .phy_addr            (phy_addr),
        .phy_prog_en         (phy_prog_en),
        .phy_read_en         (phy_read_en),
        .phy_margin_strict   (phy_margin_strict),
        .phy_sense_out       (phy_sense_out)
    );

    localparam [15:0] CTR_LIMIT = 16'd65504;

    reg f_past_valid = 1'b0;
    always @(posedge clk) f_past_valid <= 1'b1;

    always @(*) if (!f_past_valid) assume (!rst_n);

    // Hardware OTP invariants: once paired_lock is asserted, it stays latched until reset
    always @(posedge clk) begin
        if (f_past_valid && rst_n && $past(rst_n) && $past(paired_lock))
            assume (paired_lock);
    end

    always @(posedge clk) begin
        if (f_past_valid && rst_n) begin
            // P1: HV/Sense-Amp Mutual Exclusion — NEVER assert prog_en and read_en simultaneously!
            assert (!(phy_prog_en && phy_read_en));

            // P2: Counter Bounds & Zero Wraparound — af_fuse_F <= CTR_LIMIT and exact sum!
            assert (af_fuse_F <= CTR_LIMIT);
            assert ((af_fuse_F + af_fuses_remaining) == CTR_LIMIT);

            // P3: Pulse Calibration Clamping — active_pulse_cycles strictly inside [20..1000]
            assert (active_pulse_cycles >= 11'd20 && active_pulse_cycles <= 11'd1000);

            // P4: Hardware Calibration Lock — once paired_lock==1, pulse width can NEVER change!
            if ($past(rst_n) && $past(paired_lock) && !$past(wipe))
                assert (active_pulse_cycles == $past(active_pulse_cycles));

            // P5: Wipe Dominance — tamper wipe IMMEDIATELY kills HV prog & read on next cycle!
            if ($past(rst_n) && $past(wipe))
                assert (!phy_prog_en && !phy_read_en && !op_busy);

            // P6: Mode Gate — if mode_antifuse was 0 on the launch cycle, HV counter burn never fires!
            if ($past(rst_n) && phy_prog_en && !$past(mode_antifuse))
                assert (phy_addr < 16'd32); // Only QA bits allowed if unlocked; never counter region!

            // P7: QA Lock — once paired_lock was 1 on the launch cycle, HV prog NEVER touches QA bits [0..31]!
            if ($past(rst_n) && phy_prog_en && $past(paired_lock))
                assert (phy_addr >= 16'd32);
        end
    end

`ifdef FORMAL_COVER
    always @(posedge clk) begin
        if (f_past_valid && rst_n) begin
            cover (phy_prog_en && phy_addr >= 16'd32);
            cover (phy_prog_en && phy_addr < 16'd32 && !paired_lock);
            cover (op_done && op_ok);
        end
    end
`endif
endmodule
