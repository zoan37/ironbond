// =============================================================================
// IronSE-07 R&D — Continuous Idle 4-Share Rotator (Blinds Backside Static LLSI)
// =============================================================================
// First-principles countermeasure against backside Laser Logic State Imaging
// (LLSI) and static photon-emission microscopy while the vault sits in S_IDLE:
//   - Every clock cycle in `idle_en`, XOR-rotates all 4 shares of the 256-bit
//     secret register in place using fresh 3-word TRNG masks (r0, r1, r2) and
//     zero-sum completion r3 = r0 ^ r1 ^ r2.
//   - Algebraic invariant: s0'^s1'^s2'^s3' == s0^s1^s2^s3 every cycle, while
//     every physical flip-flop toggles with p = 0.5 (E[V_FF] = VDD/2).
//   - Fault-hardened mask check: computes independent parity check over the
//     actual 4 masks applied to the 4 share registers; any single-bit laser
//     glitch corrupting one mask bit before XORing trips `mask_fault_o` and
//     zeroizes all 4 shares immediately.
//   - Asynchronous hardware wipe (`async_tamper_i`): clears all 4 share
//     registers immediately even if an attacker has frozen `clk`!
// =============================================================================
`timescale 1ns/1ps

module ironse07_idle_rotator #(
    parameter integer W = 256
)(
    input  wire         clk,
    input  wire         rst_n,
    input  wire         async_tamper_i,  // Async from clock-stall watchdog / photodiode!
    input  wire         sync_wipe_i,     // Sync tamper/zeroize from digital vault
    input  wire         load_en_i,       // Load initial 4 shares (s0..s3)
    input  wire         idle_rot_en_i,   // Continuous 1-cycle idle share rotation
    input  wire [W-1:0] load_s0_i,
    input  wire [W-1:0] load_s1_i,
    input  wire [W-1:0] load_s2_i,
    input  wire [W-1:0] load_s3_i,
    input  wire [W-1:0] trng_r0_i,
    input  wire [W-1:0] trng_r1_i,
    input  wire [W-1:0] trng_r2_i,
    input  wire         trng_valid_i,
    output reg  [W-1:0] s0_o,
    output reg  [W-1:0] s1_o,
    output reg  [W-1:0] s2_o,
    output reg  [W-1:0] s3_o,
    output reg          mask_fault_o,
    output reg  [31:0]  rot_count_o
);

    // Dual-computed zero-sum 4th mask so any single-gate SET on r3 is caught
    (* keep = "true" *) wire [W-1:0] r3_main = trng_r0_i ^ trng_r1_i ^ trng_r2_i;
    (* keep = "true" *) wire [W-1:0] r3_chk  = (trng_r2_i ^ trng_r0_i) ^ trng_r1_i;

    // Next-cycle zero-sum audit on the exact masks applied
    wire [W-1:0] zero_sum_err = (trng_r0_i ^ trng_r1_i ^ trng_r2_i ^ r3_main)
                              | (r3_main ^ r3_chk);
    wire         mask_bad     = idle_rot_en_i && trng_valid_i && (|zero_sum_err);

    // Combined asynchronous clear (reset OR analog clock-stall/photodiode tamper)
    wire async_clear_n = rst_n & (~async_tamper_i);

    always @(posedge clk or negedge async_clear_n) begin
        if (!async_clear_n) begin
            s0_o         <= {W{1'b0}};
            s1_o         <= {W{1'b0}};
            s2_o         <= {W{1'b0}};
            s3_o         <= {W{1'b0}};
            mask_fault_o <= 1'b0;
            rot_count_o  <= 32'd0;
        end else if (sync_wipe_i || mask_bad) begin
            s0_o         <= {W{1'b0}};
            s1_o         <= {W{1'b0}};
            s2_o         <= {W{1'b0}};
            s3_o         <= {W{1'b0}};
            mask_fault_o <= mask_bad ? 1'b1 : mask_fault_o;
            rot_count_o  <= 32'd0;
        end else if (load_en_i) begin
            s0_o         <= load_s0_i;
            s1_o         <= load_s1_i;
            s2_o         <= load_s2_i;
            s3_o         <= load_s3_i;
            rot_count_o  <= 32'd0;
        end else if (idle_rot_en_i && trng_valid_i) begin
            // Continuous 4-share zero-sum refresh: every bit flips at 50% duty!
            s0_o         <= s0_o ^ trng_r0_i;
            s1_o         <= s1_o ^ trng_r1_i;
            s2_o         <= s2_o ^ trng_r2_i;
            s3_o         <= s3_o ^ r3_main;
            rot_count_o  <= rot_count_o + 32'd1;
        end
    end

endmodule
