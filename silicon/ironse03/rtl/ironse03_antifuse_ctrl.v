// ============================================================================
// IronSE-03 (Rev 3.3): 65,536-Bit Gate-Oxide Antifuse Controller + Blackbox
// ============================================================================
// Mode 2 (`MODE_ANTIFUSE = 1`, permanently frozen by PLFUSE PAIRED_LOCK!):
//   - 3.3V thin gate-oxide antifuse cells (~4-8 um^2/cell -> ~0.65 mm^2 total
//     for 65,536 bits = 65,504 usable counter bits = 179.5 years @ 1/day or
//     44.9 years @ 4/day with ZERO supercap, <1 mA blow current, SEM-invisible!).
//   - Shares external V_HV_PROG (~7-9V) supply pad with optional MODE_EEPROM.
//
// Fail-Closed Dual-Threshold Margin Sensing (exact mirror of PLFUSE safety!):
//   - Unprogrammed (`2'b00`): >10 MOhm intact gate oxide -> reads 0 (both modes)
//   - Weak breakdown (`2'b01`, 1..10 kOhm): reads 1 loose (<10 kOhm), 0 strict (<1 kOhm)
//       -> FAILS strict write-verify (0 PIN checks!) AND advances RAM `af_F` via
//          loose sync (`ST_CTR_LCHK`) to punish V_HV_PROG starvation!
//   - Clean breakdown (`2'b11`, <1 kOhm): reads 1 in BOTH strict & loose modes!
//
// Bit Map:
//   [0  .. 31]        : 32 factory QA breakdown/margin test antifuses (~paired_lock)
//   [32 .. AF_BITS-1] : Monotonic unary PIN-epoch counter `af_F` (65,504 usable @ 64k)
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

    localparam [3:0] ST_BOOT_RD    = 4'd0;
    localparam [3:0] ST_BOOT_WAIT  = 4'd1;
    localparam [3:0] ST_BOOT_SAMP  = 4'd2;
    localparam [3:0] ST_IDLE       = 4'd3;
    localparam [3:0] ST_BLOW_PLS   = 4'd4;
    localparam [3:0] ST_BLOW_COOL  = 4'd5;
    localparam [3:0] ST_BLOW_VFY   = 4'd6;
    localparam [3:0] ST_BLOW_VFY_W = 4'd7;
    localparam [3:0] ST_BLOW_CHK   = 4'd8;
    localparam [3:0] ST_QA_LOOSE   = 4'd9;
    localparam [3:0] ST_QA_WAIT    = 4'd10;
    localparam [3:0] ST_QA_SAMP    = 4'd11;
    localparam [3:0] ST_CTR_LCHK   = 4'd12;
    localparam [3:0] ST_CTR_LW     = 4'd13;
    localparam [3:0] ST_CTR_LSAMP  = 4'd14;

    reg [3:0]  st;
    reg [1:0]  cur_op;
    reg [15:0] scan_addr;
    reg [15:0] target_addr;
    reg [10:0] pulse_cnt;
    reg [2:0]  dud_retries;

    wire [10:0] min_pulse =
`ifdef SIMULATION
        11'd2;
`else
        11'd20;
`endif
    wire [10:0] clamped_pulse = (cfg_pulse_cycles < min_pulse) ? min_pulse :
                                (cfg_pulse_cycles > 11'd1000)  ? 11'd1000  : cfg_pulse_cycles;
    wire [15:0] ctr_offset = scan_addr - AF_CTR_BASE[15:0];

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
            scan_addr           <= AF_CTR_BASE[15:0];
            target_addr         <= 16'd0;
            pulse_cnt           <= 11'd0;
            dud_retries         <= 3'd0;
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
                ST_BOOT_RD: begin
                    phy_addr          <= scan_addr;
                    phy_read_en       <= 1'b1;
                    phy_margin_strict <= 1'b0; // Loose <10 kOhm boot scan
                    st                <= ST_BOOT_WAIT;
                end

                ST_BOOT_WAIT: st <= ST_BOOT_SAMP;

                ST_BOOT_SAMP: begin
                    if (scan_addr >= AF_CTR_BASE[15:0] && phy_sense_out) begin
                        af_fuse_F <= ctr_offset + 16'd1;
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
                                op_busy   <= 1'b1;
                                scan_addr <= AF_CTR_BASE[15:0];
                                af_fuse_F <= 16'd0;
                                st        <= ST_BOOT_RD;
                            end

                            OP_BURN_CTR: begin
                                // Hardware gate: only allow counter burns when MODE_ANTIFUSE == 1!
                                if (!mode_antifuse || af_fuse_F >= CTR_LIMIT) begin
                                    op_err  <= 1'b1;
                                    op_done <= 1'b1;
                                end else begin
                                    op_busy     <= 1'b1;
                                    target_addr <= AF_CTR_BASE[15:0] + af_fuse_F;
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

                            default: begin
                                op_err  <= 1'b1;
                                op_done <= 1'b1;
                            end
                        endcase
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

                ST_CTR_LSAMP: begin
                    if (phy_sense_out) begin
                        // Weak breakdown (1..10 kOhm): advance RAM af_F to match reboot loose-scan
                        // while STILL treating this antifuse as FAILED strict!
                        af_fuse_F <= (target_addr - AF_CTR_BASE[15:0]) + 16'd1;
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
    // 2'b00 = intact (>10 MOhm), 2'b01 = weak breakdown (1..10 kOhm), 2'b11 = hard pinhole (<1 kOhm)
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
    // Exact monotonic 2-bit physical oxide-breakdown model: 00 -> 01 or 11; 01 -> 11; NEVER heals!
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
