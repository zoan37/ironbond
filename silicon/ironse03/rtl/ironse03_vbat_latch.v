// ============================================================================
// IronSE-03 (Rev 3.2 Hardened): Isolated 1-Bit Dual-Rail Supercap VBAT Island
// ============================================================================
// Physical Domain: Separate low-leakage N-well/DNWELL island powered by an
// external $0.50 SMD supercapacitor on VBAT_PAD (<50 nA standby) with VDD-off
// input clamps + conservative POR_VBAT defaulting strictly to DIRTY!
//
// Audit Fixes (P0-4):
//   1. `vdd_rst_n` gate blocks ALL writes during VDD power-up/reset so no
//      spurious strobe or VDD-off clamp can ever flip DIRTY -> CLEAN or wipe
//      CLEAN -> DIRTY across warm USB unplug/replug cycles!
//   2. Duplicated, physically separated dual-rail storage (`clean_dr_m` and
//      `clean_dr_s`) with INDEPENDENT decoders driving `vbat_dirty_m` and
//      `vbat_dirty_s` -> NO single-gate laser hit can spoof both rails!
//   3. Invalid-codeword scrubbing + `vbat_fault` alarm: any 1-bit laser flip
//      into `2'b00`/`2'b11` (or M/S mismatch) immediately scrubs to ST_DIRTY
//      and raises `vbat_fault` -> blocks 2-step laser walk (01 -> 00 -> 10)!
// ============================================================================
`timescale 1ns/1ps

module ironse03_vbat_latch (
    input  wire clk,            // Gated main clock (inactive when VDD=0)
    input  wire vdd_rst_n,      // Main VDD reset_n (0 while VDD off or in reset -> clamps writes!)
    input  wire vbat_rst_n,     // Conservative POR_VBAT (drops ONLY on supercap drain/rip)

    // Dual-rail complementary strobes across VDD -> VBAT isolation boundary
    input  wire set_dirty_m,    // Lockstep rail M: mark DIRTY & clear vbat_por
    input  wire set_dirty_s,    // Lockstep rail S: complementary (~set_dirty_m)
    input  wire clean_req_m,    // Lockstep rail M: PIN_OK reset -> CLEAN & clear vbat_por
    input  wire clean_req_s,    // Lockstep rail S: complementary (~clean_req_m)
    input  wire force_dirty,    // Immediate fail-closed DIRTY (tamper/glitch)

    // Independent dual-rail decoded outputs back to lockstep rails M & S
    output wire vbat_dirty_m,   // 1 = DIRTY, 0 = CLEAN (decoded from clean_dr_m ONLY)
    output wire vbat_dirty_s,   // ~vbat_dirty_m        (decoded from clean_dr_s ONLY)
    output wire vbat_por_m,     // 1 = cold VBAT POR    (decoded from por_dr_m ONLY)
    output wire vbat_por_s,     // ~vbat_por_m          (decoded from por_dr_s ONLY)
    output wire vbat_fault      // 1 = codeword corruption / rail mismatch detected!
);

    localparam [1:0] ST_CLEAN = 2'b10;
    localparam [1:0] ST_DIRTY = 2'b01;
    localparam [1:0] POR_COLD = 2'b10;
    localparam [1:0] POR_WARM = 2'b01;

`ifdef WAVE16_SHUTTLE
    // Wave 16 Real Mixed-Signal Silicon: Instantiate LVS/DRC/PEX-verified 32T
    // fail-closed POR-skewed + VDD_OK-isolated ironse03_vbat_macro_top on its
    // own brk5-isolated VBAT supercap power domain!
    wire qm_clean, qbm_clean, qs_clean, qbs_clean;
    wire qm_por,   qbm_por,   qs_por,   qbs_por;

    reg set_clean_m_q, set_dirty_m_q, set_clean_s_q, set_dirty_s_q;
    reg clr_por_m_q,   set_por_m_q,   clr_por_s_q,   set_por_s_q;

    // Physical polarity verified in ngspice Zero-.ic PEX:
    //   Cold POR / DIRTY: QM_CLEAN=1, QBM_CLEAN=0 -> clean_dr = {QBM, QM} = 2'b01 (ST_DIRTY)
    //   CLEAN:            QM_CLEAN=0, QBM_CLEAN=1 -> clean_dr = {QBM, QM} = 2'b10 (ST_CLEAN)
    //   Cold POR:         QM_POR=1,   QBM_POR=0   -> por_dr   = {QM, QBM} = 2'b10 (POR_COLD)
    //   WARM:             QM_POR=0,   QBM_POR=1   -> por_dr   = {QM, QBM} = 2'b01 (POR_WARM)
    wire [1:0] clean_dr_m = {qbm_clean, qm_clean};
    wire [1:0] clean_dr_s = {qbs_clean, qs_clean};
    wire [1:0] por_dr_m   = {qm_por,    qbm_por};
    wire [1:0] por_dr_s   = {qs_por,    qbs_por};

    (* keep = "true", dont_touch = "true" *) ironse03_vbat_macro_top u_vbat_phy (
        .VDD_OK      (vdd_rst_n),
        .QM_CLEAN    (qm_clean),
        .QBM_CLEAN   (qbm_clean),
        .SET_CLEAN_M (set_clean_m_q),
        .SET_DIRTY_M (set_dirty_m_q),
        .QS_CLEAN    (qs_clean),
        .QBS_CLEAN   (qbs_clean),
        .SET_CLEAN_S (set_clean_s_q),
        .SET_DIRTY_S (set_dirty_s_q),
        .QM_POR      (qm_por),
        .QBM_POR     (qbm_por),
        .CLR_POR_M   (clr_por_m_q),
        .SET_POR_M   (set_por_m_q),
        .QS_POR      (qs_por),
        .QBS_POR     (qbs_por),
        .CLR_POR_S   (clr_por_s_q),
        .SET_POR_S   (set_por_s_q)
    );

    (* keep = "true", dont_touch = "true" *) wire dirty_m_raw = (clean_dr_m != ST_CLEAN);
    (* keep = "true", dont_touch = "true" *) wire dirty_s_raw = (clean_dr_s == ST_CLEAN);
    (* keep = "true", dont_touch = "true" *) wire por_m_raw   = (por_dr_m   != POR_WARM);
    (* keep = "true", dont_touch = "true" *) wire por_s_raw   = (por_dr_s   == POR_WARM);

    assign vbat_dirty_m = dirty_m_raw;
    assign vbat_dirty_s = dirty_s_raw;
    assign vbat_por_m   = por_m_raw;
    assign vbat_por_s   = por_s_raw;

    wire cw_invalid_m = (clean_dr_m == 2'b00) || (clean_dr_m == 2'b11) || (por_dr_m == 2'b00) || (por_dr_m == 2'b11);
    wire cw_invalid_s = (clean_dr_s == 2'b00) || (clean_dr_s == 2'b11) || (por_dr_s == 2'b00) || (por_dr_s == 2'b11);
    wire rail_diff    = (clean_dr_m != clean_dr_s) || (por_dr_m != por_dr_s);
    assign vbat_fault = cw_invalid_m | cw_invalid_s | rail_diff;

    wire dirty_ok     = set_dirty_m & (~set_dirty_s);
    wire clean_ok     = clean_req_m & (~clean_req_s);
    wire strobe_fault = (set_dirty_m == set_dirty_s) || (clean_req_m == clean_req_s);

    always @(posedge clk or negedge vdd_rst_n) begin
        if (!vdd_rst_n) begin
            set_clean_m_q <= 1'b0; set_dirty_m_q <= 1'b0;
            set_clean_s_q <= 1'b0; set_dirty_s_q <= 1'b0;
            clr_por_m_q   <= 1'b0; set_por_m_q   <= 1'b0;
            clr_por_s_q   <= 1'b0; set_por_s_q   <= 1'b0;
        end else begin
            set_clean_m_q <= 1'b0; set_dirty_m_q <= 1'b0;
            set_clean_s_q <= 1'b0; set_dirty_s_q <= 1'b0;
            clr_por_m_q   <= 1'b0; set_por_m_q   <= 1'b0;
            clr_por_s_q   <= 1'b0; set_por_s_q   <= 1'b0;
            if (!vbat_rst_n) begin
                set_dirty_m_q <= 1'b1; set_dirty_s_q <= 1'b1;
                set_por_m_q   <= 1'b1; set_por_s_q   <= 1'b1;
            end else if (force_dirty || strobe_fault || vbat_fault) begin
                set_dirty_m_q <= 1'b1; set_dirty_s_q <= 1'b1;
                if (cw_invalid_m || cw_invalid_s) begin
                    set_por_m_q <= 1'b1; set_por_s_q <= 1'b1;
                end
            end else if (clean_ok && !dirty_ok) begin
                set_clean_m_q <= 1'b1; set_clean_s_q <= 1'b1;
                clr_por_m_q   <= 1'b1; clr_por_s_q   <= 1'b1;
            end else if (dirty_ok && !clean_ok) begin
                set_dirty_m_q <= 1'b1; set_dirty_s_q <= 1'b1;
                clr_por_m_q   <= 1'b1; clr_por_s_q   <= 1'b1;
            end
        end
    end
`else
    (* keep = "true", dont_touch = "true" *) reg [1:0] clean_dr_m, clean_dr_s;
    (* keep = "true", dont_touch = "true" *) reg [1:0] por_dr_m,   por_dr_s;

    // Independent M and S decoders (NO shared single-gate bottleneck!)
    (* keep = "true", dont_touch = "true" *) wire dirty_m_raw = (clean_dr_m != ST_CLEAN);
    (* keep = "true", dont_touch = "true" *) wire dirty_s_raw = (clean_dr_s == ST_CLEAN); // active-low (~dirty)
    (* keep = "true", dont_touch = "true" *) wire por_m_raw   = (por_dr_m   != POR_WARM);
    (* keep = "true", dont_touch = "true" *) wire por_s_raw   = (por_dr_s   == POR_WARM); // active-low (~por)

    assign vbat_dirty_m = dirty_m_raw;
    assign vbat_dirty_s = dirty_s_raw;
    assign vbat_por_m   = por_m_raw;
    assign vbat_por_s   = por_s_raw;

    wire cw_invalid_m = (clean_dr_m == 2'b00) || (clean_dr_m == 2'b11) || (por_dr_m == 2'b00) || (por_dr_m == 2'b11);
    wire cw_invalid_s = (clean_dr_s == 2'b00) || (clean_dr_s == 2'b11) || (por_dr_s == 2'b00) || (por_dr_s == 2'b11);
    wire rail_diff    = (clean_dr_m != clean_dr_s) || (por_dr_m != por_dr_s);
    assign vbat_fault = cw_invalid_m | cw_invalid_s | rail_diff;

    wire dirty_ok     = set_dirty_m & (~set_dirty_s);
    wire clean_ok     = clean_req_m & (~clean_req_s);
    wire strobe_fault = (set_dirty_m == set_dirty_s) || (clean_req_m == clean_req_s);

    always @(posedge clk or negedge vbat_rst_n) begin
        if (!vbat_rst_n) begin
            clean_dr_m <= ST_DIRTY; clean_dr_s <= ST_DIRTY;
            por_dr_m   <= POR_COLD; por_dr_s   <= POR_COLD;
        end else if (vdd_rst_n) begin
            // Writes strictly gated on vdd_rst_n == 1 (immune to VDD-off clamps & POR race!)
            if (force_dirty || strobe_fault || vbat_fault) begin
                clean_dr_m <= ST_DIRTY; clean_dr_s <= ST_DIRTY;
                if (cw_invalid_m || cw_invalid_s) begin
                    por_dr_m <= POR_COLD; por_dr_s <= POR_COLD;
                end
            end else if (clean_ok && !dirty_ok) begin
                clean_dr_m <= ST_CLEAN; clean_dr_s <= ST_CLEAN;
                por_dr_m   <= POR_WARM; por_dr_s   <= POR_WARM;
            end else if (dirty_ok && !clean_ok) begin
                clean_dr_m <= ST_DIRTY; clean_dr_s <= ST_DIRTY;
                por_dr_m   <= POR_WARM; por_dr_s   <= POR_WARM;
            end
        end
    end
`endif
endmodule
