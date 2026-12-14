// ============================================================================
// IronSE-03 (Rev 3.1 Hardened): Physical Sensor & Corner R&D Analog Macros
// ============================================================================
// Audit Fix (P1-4):
//   - GF180_ASIC analog macros marked (* blackbox *) so Yosys NEVER optimizes
//     away NIR photodiode alarms or physical EEPROM/antifuse cells!
//   - ee_test_en / bench probe path strictly gated by `~paired_lock`!
// ============================================================================
`timescale 1ns/1ps

`ifndef LIBRELANE_MACROS
`ifdef GF180_ASIC
(* blackbox *)
`endif
module ironse03_nir_photodiode_array (
    input  wire       clk,
    input  wire       rst_n,
`ifdef SIMULATION
    input  wire [7:0] sim_laser_hit,
`endif
    output reg  [7:0] pd_alarm_out
);
`ifdef SIMULATION
    always @(posedge clk) begin
        if (!rst_n) pd_alarm_out <= 8'd0;
        else        pd_alarm_out <= pd_alarm_out | sim_laser_hit;
    end
`elsif FORMAL
    (* anyseq *) wire [7:0] sym_laser;
    always @(posedge clk) begin
        if (!rst_n) pd_alarm_out <= 8'd0;
        else        pd_alarm_out <= pd_alarm_out | sym_laser;
    end
`endif
endmodule

// ============================================================================
// Physical 64-Bit Single-Poly Floating-Gate EEPROM Array Macro (* blackbox *)
// ============================================================================
// Under GF180_ASIC this is preserved as an analog blackbox (NEVER synthesized
// into volatile standard-cell flip-flops!).
// Inverted fail-closed polarity: 1 = charged (available), 0 = discharged (spent).
// ============================================================================
`ifdef GF180_ASIC
(* blackbox *)
`endif
module ironse03_sp_eeprom_phy64 (
    input  wire       clk,
    input  wire       discharge_en,
    input  wire [3:0] discharge_bit,
    input  wire       recharge_all_en,
    output reg  [9:0] cells_out
`ifdef SIMULATION
    ,input  wire      sim_ee_clear
    ,input  wire      sim_ee_leak_all
    ,input  wire      sim_ee_stuck_1
`endif
);
`ifdef SIMULATION
    initial cells_out = 10'd0;
    always @(posedge clk) begin
        if (sim_ee_clear || sim_ee_leak_all) begin
            cells_out <= 10'd0;
        end else if (recharge_all_en) begin
            cells_out <= 10'b11_1111_1111;
        end else if (discharge_en && discharge_bit < 4'd10) begin
            if (!sim_ee_stuck_1) cells_out[discharge_bit] <= 1'b0;
        end
    end
`elsif FORMAL
    (* anyseq *) wire       sym_discharge_ok;
    (* anyseq *) wire       sym_recharge_ok;
    (* anyseq *) wire [9:0] sym_leak_mask; // Modeling arbitrary charge leakage (1->0 only!)
    initial cells_out = 10'd0;
    always @(posedge clk) begin
        if (recharge_all_en) begin
            if (sym_recharge_ok) cells_out <= 10'b11_1111_1111;
        end else if (discharge_en && discharge_bit < 4'd10) begin
            if (sym_discharge_ok) cells_out[discharge_bit] <= 1'b0;
        end else begin
            // Physics: floating gates can only leak 1->0, NEVER spontaneously charge 0->1!
            cells_out <= cells_out & ~sym_leak_mask;
        end
    end
`endif
endmodule
`endif

// ============================================================================
// Fail-Closed Inverted-Polarity 64-Bit Single-Poly EEPROM Controller + Tile
// ============================================================================
// Active ONLY when `mode_eeprom == 1` (permanently frozen by PAIRED_LOCK!).
// Charged (1) = Try AVAILABLE; Discharged (0) = Try SPENT / LOCKED!
// Test/bench probe port strictly disabled forever once `paired_lock == 1`!
// ============================================================================
module ironse03_eeprom_tile64 (
    input  wire        clk,
    input  wire        rst_n,
    input  wire        wipe,
    input  wire        paired_lock,      // Permanently disables external test probe & pulse cfg once 1!
    input  wire        mode_eeprom,      // Permanently gated by PLFUSE MODE_EEPROM!
    input  wire        cfg_pulse_wr,     // Pre-lock Fowler-Nordheim tunneling pulse width cfg
    input  wire [19:0] cfg_pulse_cycles, // 10 us..100 ms @ 10 MHz (default 5 ms = 50,000 cycles)

    input  wire        ee_op_start,
    input  wire [1:0]  ee_op_code,       // 1 = SPEND_ONE (1->0 + verify), 2 = RECHARGE_ALL (0->1)
    output reg         ee_op_busy,
    output reg         ee_op_done,
    output reg         ee_op_ok,
    output reg         ee_op_err,
    output wire [3:0]  ee_tries_avail,

    input  wire        ee_test_en,
    input  wire [5:0]  ee_test_addr,
    output wire        ee_test_sense

`ifdef SIMULATION
    ,input  wire       sim_ee_clear
    ,input  wire       sim_ee_leak_all
    ,input  wire       sim_ee_stuck_1
`endif
);
    wire [9:0] ee_cells;
    reg        phy_discharge_en;
    reg        phy_recharge_all_en;
    localparam [19:0] EE_PULSE_DEFAULT =
`ifdef SIMULATION
        20'd4;
`elsif FORMAL
        20'd1;
`else
        20'd50000; // 5.0 ms Fowler-Nordheim tunneling pulse @ 10 MHz (tunable 10 us..100 ms pre-lock!)
`endif
    localparam [19:0] EE_PULSE_MIN =
`ifdef SIMULATION
        20'd1;
`elsif FORMAL
        20'd1;
`else
        20'd100;     // 10 us min @ 10 MHz
`endif
    localparam [19:0] EE_PULSE_MAX =
`ifdef SIMULATION
        20'd1000;
`elsif FORMAL
        20'd1000;
`else
        20'd1000000; // 100 ms max @ 10 MHz
`endif
    // Audit P1-2 FIX: Mandatory HV settle / cool-down before sense-amp verification!
    localparam [6:0] EE_COOL_CYC =
`ifdef SIMULATION
        7'd2;
`elsif FORMAL
        7'd1;
`else
        7'd64;       // 6.4 us HV line discharge & sense-amp recovery @ 10 MHz
`endif

    reg [19:0] active_pulse_cycles;
    reg [19:0] pulse_cnt;
    reg  [6:0] cool_cnt;
    reg  [3:0] target_bit;
    reg  [1:0] cur_op;
    reg  [1:0] st;

    localparam [1:0] ST_IDLE   = 2'd0;
    localparam [1:0] ST_PULSE  = 2'd1;
    localparam [1:0] ST_COOL   = 2'd2;
    localparam [1:0] ST_VERIFY = 2'd3;

    ironse03_sp_eeprom_phy64 u_ee_phy (
        .clk             (clk),
        .discharge_en    (phy_discharge_en),
        .discharge_bit   (target_bit),
        .recharge_all_en (phy_recharge_all_en),
        .cells_out       (ee_cells)
`ifdef SIMULATION
        ,.sim_ee_clear   (sim_ee_clear)
        ,.sim_ee_leak_all(sim_ee_leak_all)
        ,.sim_ee_stuck_1 (sim_ee_stuck_1)
`endif
    );

    assign ee_tries_avail = {3'd0, ee_cells[0]} + {3'd0, ee_cells[1]} +
                            {3'd0, ee_cells[2]} + {3'd0, ee_cells[3]} +
                            {3'd0, ee_cells[4]} + {3'd0, ee_cells[5]} +
                            {3'd0, ee_cells[6]} + {3'd0, ee_cells[7]} +
                            {3'd0, ee_cells[8]} + {3'd0, ee_cells[9]};

    // Hardware gate: test probe strictly blocked once paired_lock == 1!
    assign ee_test_sense = (ee_test_en && !paired_lock)
                           ? ((ee_test_addr < 6'd10) ? ee_cells[ee_test_addr[3:0]] : 1'b0) : 1'b0;

    reg [3:0] hi_one;
    reg       has_one;
    integer i;
    always @(*) begin
        hi_one  = 4'd0;
        has_one = 1'b0;
        for (i = 0; i < 10; i = i + 1) begin
            if (ee_cells[i]) begin
                hi_one  = i[3:0];
                has_one = 1'b1;
            end
        end
    end

    always @(posedge clk) begin
        if (!rst_n) begin
            st <= ST_IDLE; ee_op_busy <= 1'b0; ee_op_done <= 1'b0;
            ee_op_ok <= 1'b0; ee_op_err <= 1'b0;
            phy_discharge_en <= 1'b0; phy_recharge_all_en <= 1'b0;
            active_pulse_cycles <= EE_PULSE_DEFAULT;
            pulse_cnt <= 20'd0; cool_cnt <= 7'd0; target_bit <= 4'd0; cur_op <= 2'd0;
        end else if (wipe) begin
            st <= ST_IDLE; ee_op_busy <= 1'b0; ee_op_done <= 1'b0;
            ee_op_ok <= 1'b0; ee_op_err <= 1'b0;
            phy_discharge_en <= 1'b0; phy_recharge_all_en <= 1'b0;
        end else begin
            ee_op_done          <= 1'b0;
            phy_discharge_en    <= 1'b0;
            phy_recharge_all_en <= 1'b0;
            // Pre-lock Fowler-Nordheim pulse calibration (hardware-clamped & permanently frozen once paired_lock == 1!)
            if (cfg_pulse_wr && !paired_lock && st == ST_IDLE) begin
                if (cfg_pulse_cycles < EE_PULSE_MIN)      active_pulse_cycles <= EE_PULSE_MIN;
                else if (cfg_pulse_cycles > EE_PULSE_MAX) active_pulse_cycles <= EE_PULSE_MAX;
                else                                      active_pulse_cycles <= cfg_pulse_cycles;
            end
            if (!mode_eeprom) begin
                st <= ST_IDLE; ee_op_busy <= 1'b0;
                ee_op_ok <= 1'b0; ee_op_err <= 1'b0;
            end else case (st)
                ST_IDLE: if (ee_op_start) begin
                    cur_op <= ee_op_code; ee_op_ok <= 1'b0; ee_op_err <= 1'b0;
                    if (ee_op_code == 2'd1) begin
                        if (!has_one) begin ee_op_err <= 1'b1; ee_op_done <= 1'b1; end
                        else begin target_bit <= hi_one; pulse_cnt <= active_pulse_cycles; ee_op_busy <= 1'b1; st <= ST_PULSE; end
                    end else if (ee_op_code == 2'd2) begin
                        pulse_cnt <= active_pulse_cycles; ee_op_busy <= 1'b1; st <= ST_PULSE;
                    end else begin ee_op_err <= 1'b1; ee_op_done <= 1'b1; end
                end

                ST_PULSE: begin
                    // Hold phy_discharge_en/phy_recharge_all_en high for the full programmable
                    // Fowler-Nordheim tunneling window (up to 100 ms @ 10 MHz) before ST_COOL!
                    if (cur_op == 2'd1) phy_discharge_en    <= 1'b1;
                    else                phy_recharge_all_en <= 1'b1;
                    if (pulse_cnt <= 20'd1) begin
                        cool_cnt <= EE_COOL_CYC;
                        st       <= ST_COOL;
                    end else begin
                        pulse_cnt <= pulse_cnt - 20'd1;
                    end
                end

                ST_COOL: begin
                    // Mandatory HV line discharge & sense-amp settle window (phy_*_en held low!)
                    if (cool_cnt <= 7'd1) st <= ST_VERIFY;
                    else                  cool_cnt <= cool_cnt - 7'd1;
                end

                ST_VERIFY: begin
                    if (cur_op == 2'd1) begin
                        ee_op_ok  <= (ee_cells[target_bit] == 1'b0);
                        ee_op_err <= (ee_cells[target_bit] != 1'b0);
                    end else begin
                        ee_op_ok  <= (ee_cells == 10'b11_1111_1111);
                        ee_op_err <= (ee_cells != 10'b11_1111_1111);
                    end
                    ee_op_busy <= 1'b0; ee_op_done <= 1'b1; st <= ST_IDLE;
                end

                default: st <= ST_IDLE;
            endcase
        end
    end

`ifdef FORMAL
    reg f_ee_init = 1'b0;
    always @(posedge clk) f_ee_init <= 1'b1;
    always @(posedge clk) begin
        if (f_ee_init && rst_n && $past(rst_n) && $past(paired_lock))
            assert($stable(active_pulse_cycles));
    end
`endif
endmodule
