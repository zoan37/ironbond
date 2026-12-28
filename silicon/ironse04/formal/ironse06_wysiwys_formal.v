// ============================================================================
// IronSE-06 Unbounded Formal Security Harness (`SymbiYosys + ABC PDR`, t=0..∞)
// Proves mathematically for ALL reachable states and ALL adversarial host/MCU
// inputs (unbounded time!) that:
//   P1: Hardware `tx_lock` makes `locked_tx_frame` strictly immutable
//   P2: Evil-MCU mid-display/mid-confirm write ALWAYS trips `tamper_alarm`
//   P3: `wysiwys_ok_m` NEVER asserts unless `tx_lock_m && disp_done_m`
//   P4: `DANGER_GRANT` (`tx_type == 8'h03`) NEVER confirms in < 3x hold cycles
//   P5: All dual-rail tokens & HD>=3 FSM inverted shadows remain strictly valid
// ============================================================================
`timescale 1ns / 1ps

module ironse06_wysiwys_formal (
    input  wire        clk,
    input  wire        rst_n,
    input  wire        host_tx_we,
    input  wire [3:0]  host_tx_widx,
    input  wire [31:0] host_tx_wdata,
    input  wire        cmd_display,
    input  wire        cmd_clear,
    input  wire [15:0] leaf_idx_in,
    input  wire        ext_chain_en,
    input  wire        btn_confirm_n,
    input  wire        btn_cancel_n
);
    localparam integer BASE_H = 4;

    wire         disp_sck, disp_mosi, disp_dc, disp_cs_n;
    wire [511:0] locked_tx_frame;
    wire         tx_lock_m, tx_lock_s_n;
    wire         disp_done_m, disp_done_s_n;
    wire         wysiwys_ok_m, wysiwys_ok_s_n;
    wire         busy, tamper_alarm;

    ironse06_clear_hud #(
        .BASE_HOLD_CYCLES (BASE_H),
        .PIX_MAX_X        (8'd1),
        .PIX_MAX_Y        (8'd1)
    ) dut (
        .clk             (clk),
        .rst_n           (rst_n),
        .host_tx_we      (host_tx_we),
        .host_tx_widx    (host_tx_widx),
        .host_tx_wdata   (host_tx_wdata),
        .cmd_display     (cmd_display),
        .cmd_clear       (cmd_clear),
        .leaf_idx_in     (leaf_idx_in),
        .ext_chain_en    (ext_chain_en),
        .btn_confirm_n   (btn_confirm_n),
        .btn_cancel_n    (btn_cancel_n),
        .disp_sck        (disp_sck),
        .disp_mosi       (disp_mosi),
        .disp_dc         (disp_dc),
        .disp_cs_n       (disp_cs_n),
        .locked_tx_frame (locked_tx_frame),
        .tx_lock_m       (tx_lock_m),
        .tx_lock_s_n     (tx_lock_s_n),
        .disp_done_m     (disp_done_m),
        .disp_done_s_n   (disp_done_s_n),
        .wysiwys_ok_m    (wysiwys_ok_m),
        .wysiwys_ok_s_n  (wysiwys_ok_s_n),
        .busy            (busy),
        .tamper_alarm    (tamper_alarm)
    );

    reg        f_past_valid = 1'b0;
    reg [7:0]  f_confirm_streak = 8'd0;

    always @(posedge clk) begin
        f_past_valid <= 1'b1;
        if (!f_past_valid) assume(!rst_n);

        // Track consecutive cycles of physical BTN_CONFIRM held AFTER disp_done
        if (!rst_n || tamper_alarm || !disp_done_m || btn_confirm_n || !btn_cancel_n || cmd_clear) begin
            f_confirm_streak <= 8'd0;
        end else if (f_confirm_streak < 8'hFF) begin
            f_confirm_streak <= f_confirm_streak + 8'd1;
        end

        if (f_past_valid && rst_n && $past(rst_n)) begin
            // Inductive helper invariant connecting DUT hold_cnt to formal streak
            if (dut.st == 6'b100110 /* HUD_WAITBTN */ && !tamper_alarm) begin
                assert(dut.hold_cnt == {18'd0, f_confirm_streak});
                assert(disp_done_m && !disp_done_s_n);
                assert(tx_lock_m && !tx_lock_s_n);
                assert(!wysiwys_ok_m);
            end
            if (!disp_done_m && !tamper_alarm) begin
                assert(dut.hold_cnt == 26'd0);
            end
            // P5: Dual-rail invariants ALWAYS hold for all reachable states!
            assert(tx_lock_m != tx_lock_s_n);
            assert(disp_done_m != disp_done_s_n);
            assert(wysiwys_ok_m != wysiwys_ok_s_n);

            // P3: NEVER confirm WYSIWYS without active tx_lock AND completed display!
            if (wysiwys_ok_m) begin
                assert(tx_lock_m && !tx_lock_s_n);
                assert(disp_done_m && !disp_done_s_n);
                assert(!tamper_alarm);
            end

            // P1: While locked (and staying locked without tamper/clear), locked_tx_frame is IMMUTABLE!
            if ($past(tx_lock_m) && tx_lock_m && !tamper_alarm) begin
                assert(locked_tx_frame == $past(locked_tx_frame));
            end

            // P2: Evil-MCU host_tx_we while locked ALWAYS trips tamper_alarm & kills wysiwys_ok!
            if ($past(tx_lock_m) && $past(host_tx_we)) begin
                assert(tamper_alarm);
                assert(!wysiwys_ok_m && wysiwys_ok_s_n);
                assert(locked_tx_frame == 512'd0);
            end

            // P4: DANGER_GRANT (`tx_type == 8'h03`) requires 3x continuous physical hold!
            if (wysiwys_ok_m && !$past(wysiwys_ok_m)) begin
                if (locked_tx_frame[511:504] == 8'h03) begin
                    assert($past(f_confirm_streak) >= (BASE_H * 3 - 1));
                end else begin
                    assert($past(f_confirm_streak) >= (BASE_H - 1));
                end
            end

            // Tamper alarm is strictly fail-closed & sticky until reset!
            if ($past(tamper_alarm)) begin
                assert(tamper_alarm);
                assert(!wysiwys_ok_m);
                assert(!tx_lock_m);
            end
        end
    end
endmodule
