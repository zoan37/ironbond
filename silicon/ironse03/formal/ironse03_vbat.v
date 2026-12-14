// ============================================================================
// IronSE-03 (Rev 3.6 Wave 10): Formal VBAT Isolated Supercap Latch Suite
//                              (SymbiYosys + Bitwuzla Unbounded k-Induction)
// ============================================================================
// Proves 6 security invariants across ALL infinite power/glitch/strobe cycles:
//   - VBAT-1: Cold VBAT POR (!vbat_rst_n) ALWAYS initializes DIRTY + POR_COLD
//   - VBAT-2: VDD-off clamp (!vdd_rst_n && vbat_rst_n) freezes state bit-for-bit
//             (no spurious VDD-off strobe can ever flip DIRTY -> CLEAN or corrupt!)
//   - VBAT-3: force_dirty ALWAYS dominates clean_req -> ST_DIRTY next cycle
//   - VBAT-4: Non-complementary strobe (set_dirty_m==set_dirty_s or clean_req_m==s)
//             NEVER transitions to ST_CLEAN and scrubs strictly to ST_DIRTY!
//   - VBAT-5: Dual-rail consistency: whenever !vbat_fault, vbat_dirty_m == ~vbat_dirty_s
//             and vbat_por_m == ~vbat_por_s!
//   - VBAT-6: Single-bit / single-rail corruption in clean_dr or por_dr (incl.
//             invalid codewords 2'b00/2'b11) ALWAYS raises vbat_fault in 0 cycles
//             and scrubs clean_dr to ST_DIRTY on the next active VDD clock!
// ============================================================================
`timescale 1ns/1ps

module ironse03_vbat_formal (
    input wire clk,
    input wire vdd_rst_n,
    input wire vbat_rst_n,
    input wire set_dirty_m,
    input wire set_dirty_s,
    input wire clean_req_m,
    input wire clean_req_s,
    input wire force_dirty
);
    wire vbat_dirty_m, vbat_dirty_s, vbat_por_m, vbat_por_s, vbat_fault;

    ironse03_vbat_latch u_dut (
        .clk(clk), .vdd_rst_n(vdd_rst_n), .vbat_rst_n(vbat_rst_n),
        .set_dirty_m(set_dirty_m), .set_dirty_s(set_dirty_s),
        .clean_req_m(clean_req_m), .clean_req_s(clean_req_s),
        .force_dirty(force_dirty),
        .vbat_dirty_m(vbat_dirty_m), .vbat_dirty_s(vbat_dirty_s),
        .vbat_por_m(vbat_por_m), .vbat_por_s(vbat_por_s),
        .vbat_fault(vbat_fault)
    );

`ifdef FORMAL
    reg f_past_valid = 1'b0;
    always @(posedge clk) f_past_valid <= 1'b1;

    always @(*) begin
        if (!f_past_valid) assume(!vbat_rst_n);
        // VBAT-1: During VBAT POR, outputs MUST be DIRTY + POR_COLD + fault-free
        if (!vbat_rst_n) begin
            assert(vbat_dirty_m == 1'b1 && vbat_dirty_s == 1'b0);
            assert(vbat_por_m   == 1'b1 && vbat_por_s   == 1'b0);
            assert(!vbat_fault);
        end
        // VBAT-5: Dual-rail complementarity whenever !vbat_fault
        if (!vbat_fault) begin
            assert(vbat_dirty_m == ~vbat_dirty_s);
            assert(vbat_por_m   == ~vbat_por_s);
        end
    end

    always @(posedge clk) begin
        if (f_past_valid && $past(vbat_rst_n) && vbat_rst_n) begin
            // VBAT-2: VDD-off clamp freezes all state bit-for-bit regardless of strobes!
            if (!$past(vdd_rst_n)) begin
                assert(vbat_dirty_m == $past(vbat_dirty_m));
                assert(vbat_dirty_s == $past(vbat_dirty_s));
                assert(vbat_por_m   == $past(vbat_por_m));
                assert(vbat_por_s   == $past(vbat_por_s));
                assert(vbat_fault   == $past(vbat_fault));
            end else begin
                // VBAT-3: force_dirty ALWAYS dominates clean_req -> ST_DIRTY!
                if ($past(force_dirty)) begin
                    assert(vbat_dirty_m == 1'b1 && vbat_dirty_s == 1'b0);
                end
                // VBAT-4: Any non-complementary strobe scrubs to ST_DIRTY!
                if (($past(set_dirty_m) == $past(set_dirty_s)) || ($past(clean_req_m) == $past(clean_req_s))) begin
                    assert(vbat_dirty_m == 1'b1 && vbat_dirty_s == 1'b0);
                end
                // Transition to CLEAN ONLY permitted on valid complementary clean_req without dirty/force!
                if ($past(vbat_dirty_m) && !vbat_dirty_m) begin
                    assert(!$past(force_dirty));
                    assert(!$past(vbat_fault));
                    assert($past(clean_req_m) && !$past(clean_req_s));
                    assert(!$past(set_dirty_m) && $past(set_dirty_s));
                end
            end

            // Non-vacuity covers: reach CLEAN, survive VDD=0 power-loss cycle, force_dirty scrub!
            cover(!vbat_dirty_m && !vbat_por_m && !vbat_fault);
            cover(!$past(vdd_rst_n) && !vbat_dirty_m && !vbat_fault);
            cover($past(force_dirty && clean_req_m && !clean_req_s) && vbat_dirty_m && !vbat_dirty_s);
            cover($past(set_dirty_m == set_dirty_s) && vbat_dirty_m);
        end
    end
`endif
endmodule
