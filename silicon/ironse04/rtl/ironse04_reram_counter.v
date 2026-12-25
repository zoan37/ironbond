// ============================================================================
// IronSE-04 — Fail-Closed Wear-Leveled Caterpillar 1T1R ReRAM PIN Counter
// ============================================================================
// First-Principles Redesign Eliminating BOTH 32k eFuses AND VBAT Supercap!
//
// Physics (SkyWater sky130B HfO_x 1T1R ReRAM):
//   - LRS (1, conductive filament intact, R < 20 kOhm)  = TRY AVAILABLE
//   - HRS (0, filament ruptured/unformed, R > 200 kOhm) = TRY SPENT / LOCKED
//   - Thermal retention loss (200C bake) dissolves filaments LRS -> HRS = FAIL-CLOSED!
//
// Wear-Leveled Caterpillar Ring (N_CELLS = 256, MAX_TRIES = 10):
//   - On PROVISION: RESET all N_CELLS -> HRS(0), strict-verify, then SET 10
//     contiguous cells [0..9] -> LRS(1).
//   - On EVERY PIN ATTEMPT (BEFORE any PIN bit is checked!):
//       1. Require !locked && (tries_avail >= 1) && (tries_avail <= 10).
//       2. RESET the trailing active LRS cell (tail of caterpillar) -> HRS(0)
//          with STRICT HRS margin verify. If RESET fails -> FAIL-CLOSED (0 PIN checks!).
//       3. Decrement tries_avail. Only THEN assert `pin_check_grant`!
//   - On PIN_WRONG:
//       - Leave ReRAM untouched (tries_avail stays decremented; 0 => permanent lock!).
//   - On PIN_RIGHT (requires dual-rail pin_ok_m == 1 && pin_ok_s == 0!):
//       - Advance caterpillar HEAD forward round-robin around [0..N_CELLS-1],
//         SETting fresh HRS(0) cells -> LRS(1) (skipping any dead stuck-0 cells!)
//         until tries_avail == 10!
//   - Endurance @ 20 unlocks/day:
//       256 cells * 100,000 cycles/cell = 25,600,000 unlocks = 3,506 YEARS!
//       (Even @ conservative 10,000 cycles/cell = 350 YEARS @ 20 unlocks/day!)
// ============================================================================
`timescale 1ns / 1ps

module ironse04_reram_counter #(
    parameter integer N_CELLS   = 256,
    parameter integer ADDR_W    = 8,
    parameter integer MAX_TRIES = 10
) (
    input  wire              clk,
    input  wire              rst_n,

    // Commands from Vault FSM
    input  wire              cmd_provision,  // Initialize/reset 10-try caterpillar
    input  wire              cmd_spend,      // MUST succeed BEFORE checking PIN!
    input  wire              cmd_replenish,  // ONLY after dual-rail PIN_OK!
    input  wire              pin_ok_m,       // Dual-rail PIN_OK (active-high)
    input  wire              pin_ok_s_n,     // Dual-rail PIN_OK complement (active-low)

    // Status outputs
    output reg               ready,
    output reg               busy,
    output reg               locked,         // 1 if 0 tries left or tamper/over-count!
    output reg               pin_grant,      // 1-cycle grant AFTER verified HRS spend!
    output reg               nvm_err,        // Fail-closed error (stuck-LRS or worn-out!)
    output reg               tamper_fault,   // Over-count (>10 LRS) or dual-rail mismatch!
    output reg [3:0]         tries_avail,    // 0 .. 10
    output reg [ADDR_W-1:0]  head_ptr,       // Next cell to SET on replenish

    // Physical 1T1R ReRAM Array Interface (sky130_fd_pr_reram macro)
    output reg  [ADDR_W-1:0] rr_addr,
    output reg  [1:0]        rr_op,          // 00=NOP, 01=READ_LOOSE, 10=RESET_HRS(0), 11=SET_LRS(1)
    output reg               rr_strict,      // 1=strict verify threshold, 0=loose read
    output reg               rr_req,
    input  wire              rr_ack,
    input  wire              rr_rdata        // 1=LRS (available), 0=HRS (spent)
);
    localparam [1:0] OP_NOP   = 2'd0,
                     OP_READ  = 2'd1,
                     OP_RESET = 2'd2,
                     OP_SET   = 2'd3;

    localparam [3:0] ST_BOOT_SCAN  = 4'd0,
                     ST_IDLE       = 4'd1,
                     ST_PROV_CLR   = 4'd2,
                     ST_PROV_VCLR  = 4'd3,
                     ST_PROV_SET   = 4'd4,
                     ST_PROV_VSET  = 4'd5,
                     ST_SPEND_FIND = 4'd6,
                     ST_SPEND_RST  = 4'd7,
                     ST_SPEND_VRST = 4'd8,
                     ST_REPL_FIND  = 4'd9,
                     ST_REPL_SET   = 4'd10,
                     ST_REPL_VSET  = 4'd11;

    reg [3:0]        fsm;
    reg [ADDR_W-1:0] scan_idx;
    reg [ADDR_W-1:0] search_cnt;
    reg [ADDR_W:0]   boot_cnt;       // counts up to N_CELLS to detect >10 fault!
    reg              prev_was_one;
    reg              found_head;
    reg [ADDR_W-1:0] first_one_idx;
    reg              have_first_one;

    // Track tail_ptr (oldest active LRS cell to spend next) cleanly alongside head_ptr
    reg [ADDR_W-1:0] tail_ptr;
    reg              check_in_flight; // 1 ONLY after verified HRS spend; allows 10th-try right-PIN replenish!

    wire dual_rail_ok = (pin_ok_m == 1'b1) && (pin_ok_s_n == 1'b0);

    always @(posedge clk) begin
        if (!rst_n) begin
            fsm            <= ST_BOOT_SCAN;
            ready          <= 1'b0;
            busy           <= 1'b1;
            locked         <= 1'b1;   // Fail-closed until boot scan finishes!
            pin_grant      <= 1'b0;
            nvm_err        <= 1'b0;
            tamper_fault   <= 1'b0;
            tries_avail    <= 4'd0;
            head_ptr       <= {ADDR_W{1'b0}};
            tail_ptr       <= {ADDR_W{1'b0}};
            check_in_flight <= 1'b0;
            scan_idx       <= {ADDR_W{1'b0}};
            search_cnt     <= {ADDR_W{1'b0}};
            boot_cnt       <= {(ADDR_W+1){1'b0}};
            prev_was_one   <= 1'b0;
            found_head     <= 1'b0;
            first_one_idx  <= {ADDR_W{1'b0}};
            have_first_one <= 1'b0;
            rr_addr        <= {ADDR_W{1'b0}};
            rr_op          <= OP_NOP;
            rr_strict      <= 1'b0;
            rr_req         <= 1'b0;
        end else begin
            pin_grant <= 1'b0;

            case (fsm)
                // -------------------------------------------------------------
                // Cold-Boot Full-Ring Scan: count LRS cells & recover caterpillar!
                // If > MAX_TRIES LRS cells exist (tamper/fault!), LOCK & TAMPER!
                // -------------------------------------------------------------
                ST_BOOT_SCAN: begin
                    busy <= 1'b1;
                    if (!rr_req) begin
                        rr_addr   <= scan_idx;
                        rr_op     <= OP_READ;
                        rr_strict <= 1'b0; // loose read (borderline -> 0 = spent!)
                        rr_req    <= 1'b1;
                    end else if (rr_ack) begin
                        rr_req <= 1'b0;
                        if (rr_rdata) begin
                            boot_cnt <= boot_cnt + {{ADDR_W{1'b0}}, 1'b1};
                            if (!have_first_one) begin
                                first_one_idx  <= scan_idx;
                                have_first_one <= 1'b1;
                            end
                            // Detect start of caterpillar after a 0-gap -> tail_ptr!
                            if (!prev_was_one && scan_idx != {ADDR_W{1'b0}}) begin
                                tail_ptr <= scan_idx;
                            end
                            prev_was_one <= 1'b1;
                        end else begin
                            // First 0 right after a 1 -> head_ptr (next cell to SET!)
                            if (prev_was_one && !found_head) begin
                                head_ptr   <= scan_idx;
                                found_head <= 1'b1;
                            end
                            prev_was_one <= 1'b0;
                        end

                        if (scan_idx == (N_CELLS - 1)) begin
                            // Finalize boot count (including last cell just read!)
                            if ((boot_cnt + {{ADDR_W{1'b0}}, rr_rdata}) > MAX_TRIES) begin
                                tries_avail  <= 4'd0;
                                locked       <= 1'b1;
                                tamper_fault <= 1'b1;
                            end else if ((boot_cnt + {{ADDR_W{1'b0}}, rr_rdata}) == 0) begin
                                tries_avail  <= 4'd0;
                                locked       <= 1'b1;
                            end else begin
                                tries_avail  <= boot_cnt[3:0] + {3'd0, rr_rdata};
                                locked       <= 1'b0;
                                if (!found_head)
                                    head_ptr <= {ADDR_W{1'b0}};
                                if (have_first_one && !prev_was_one && tail_ptr == {ADDR_W{1'b0}})
                                    tail_ptr <= first_one_idx;
                            end
                            ready <= 1'b1;
                            busy  <= 1'b0;
                            fsm   <= ST_IDLE;
                        end else begin
                            scan_idx <= scan_idx + {{(ADDR_W-1){1'b0}}, 1'b1};
                        end
                    end
                end

                // -------------------------------------------------------------
                // IDLE
                // -------------------------------------------------------------
                ST_IDLE: begin
                    busy <= 1'b0;
                    if (cmd_provision) begin
                        busy            <= 1'b1;
                        locked          <= 1'b1;
                        nvm_err         <= 1'b0;
                        tamper_fault    <= 1'b0;
                        tries_avail     <= 4'd0;
                        check_in_flight <= 1'b0;
                        scan_idx        <= {ADDR_W{1'b0}};
                        head_ptr        <= {ADDR_W{1'b0}};
                        tail_ptr        <= {ADDR_W{1'b0}};
                        fsm             <= ST_PROV_CLR;
                    end else if (cmd_spend) begin
                        nvm_err         <= 1'b0;
                        check_in_flight <= 1'b0;
                        if (locked || tamper_fault || tries_avail == 4'd0 || tries_avail > MAX_TRIES) begin
                            locked    <= 1'b1;
                            pin_grant <= 1'b0; // Fail-closed: 0 PIN checks!
                        end else begin
                            busy       <= 1'b1;
                            scan_idx   <= tail_ptr;
                            search_cnt <= {ADDR_W{1'b0}};
                            fsm        <= ST_SPEND_FIND;
                        end
                    end else if (cmd_replenish) begin
                        nvm_err <= 1'b0;
                        if (!dual_rail_ok) begin
                            tamper_fault    <= 1'b1;
                            locked          <= 1'b1;
                            check_in_flight <= 1'b0;
                        end else if (check_in_flight && !tamper_fault && tries_avail < MAX_TRIES) begin
                            check_in_flight <= 1'b0;
                            busy            <= 1'b1;
                            scan_idx        <= head_ptr;
                            search_cnt      <= {ADDR_W{1'b0}};
                            fsm             <= ST_REPL_FIND;
                        end
                    end
                end

                // -------------------------------------------------------------
                // PROVISION: Clear all N_CELLS to HRS(0), strict-verify, SET 10!
                // -------------------------------------------------------------
                ST_PROV_CLR: begin
                    if (!rr_req) begin
                        rr_addr <= scan_idx; rr_op <= OP_RESET; rr_strict <= 1'b1; rr_req <= 1'b1;
                    end else if (rr_ack) begin
                        rr_req <= 1'b0;
                        fsm    <= ST_PROV_VCLR;
                    end
                end

                ST_PROV_VCLR: begin
                    if (!rr_req) begin
                        rr_addr <= scan_idx; rr_op <= OP_READ; rr_strict <= 1'b1; rr_req <= 1'b1;
                    end else if (rr_ack) begin
                        rr_req <= 1'b0;
                        if (rr_rdata != 1'b0) begin
                            // Stuck-LRS cell! Fail-closed!
                            nvm_err <= 1'b1; locked <= 1'b1; busy <= 1'b0; fsm <= ST_IDLE;
                        end else if (scan_idx == (N_CELLS - 1)) begin
                            scan_idx   <= {ADDR_W{1'b0}};
                            search_cnt <= {ADDR_W{1'b0}};
                            tail_ptr   <= {ADDR_W{1'b0}};
                            fsm        <= ST_PROV_SET;
                        end else begin
                            scan_idx <= scan_idx + {{(ADDR_W-1){1'b0}}, 1'b1};
                            fsm      <= ST_PROV_CLR;
                        end
                    end
                end

                ST_PROV_SET: begin
                    if (!rr_req) begin
                        rr_addr <= scan_idx; rr_op <= OP_SET; rr_strict <= 1'b1; rr_req <= 1'b1;
                    end else if (rr_ack) begin
                        rr_req <= 1'b0;
                        fsm    <= ST_PROV_VSET;
                    end
                end

                ST_PROV_VSET: begin
                    if (!rr_req) begin
                        rr_addr <= scan_idx; rr_op <= OP_READ; rr_strict <= 1'b1; rr_req <= 1'b1;
                    end else if (rr_ack) begin
                        rr_req <= 1'b0;
                        if (rr_rdata == 1'b1) begin
                            if (tries_avail + 4'd1 == MAX_TRIES) begin
                                tries_avail <= MAX_TRIES[3:0];
                                head_ptr    <= scan_idx + {{(ADDR_W-1){1'b0}}, 1'b1};
                                locked      <= 1'b0;
                                busy        <= 1'b0;
                                fsm         <= ST_IDLE;
                            end else begin
                                tries_avail <= tries_avail + 4'd1;
                                scan_idx    <= scan_idx + {{(ADDR_W-1){1'b0}}, 1'b1};
                                search_cnt  <= search_cnt + {{(ADDR_W-1){1'b0}}, 1'b1};
                                fsm         <= ST_PROV_SET;
                            end
                        end else begin
                            // Stuck-0 dead cell: skip automatically! Fail-closed if ring exhausted.
                            if (search_cnt == (N_CELLS - 1)) begin
                                nvm_err <= 1'b1; locked <= 1'b1; busy <= 1'b0; fsm <= ST_IDLE;
                            end else begin
                                scan_idx   <= scan_idx + {{(ADDR_W-1){1'b0}}, 1'b1};
                                search_cnt <= search_cnt + {{(ADDR_W-1){1'b0}}, 1'b1};
                                fsm        <= ST_PROV_SET;
                            end
                        end
                    end
                end

                // -------------------------------------------------------------
                // SPEND (BEFORE PIN CHECK!): Find next LRS(1), RESET->HRS(0), STRICT VERIFY!
                // -------------------------------------------------------------
                ST_SPEND_FIND: begin
                    if (!rr_req) begin
                        rr_addr <= scan_idx; rr_op <= OP_READ; rr_strict <= 1'b0; rr_req <= 1'b1;
                    end else if (rr_ack) begin
                        rr_req <= 1'b0;
                        if (rr_rdata == 1'b1) begin
                            fsm <= ST_SPEND_RST;
                        end else if (search_cnt == (N_CELLS - 1)) begin
                            // Physical ReRAM has 0 LRS cells left (e.g. thermal bake!) -> FAIL-CLOSED!
                            tries_avail <= 4'd0;
                            locked      <= 1'b1;
                            nvm_err     <= 1'b1;
                            busy        <= 1'b0;
                            fsm         <= ST_IDLE;
                        end else begin
                            scan_idx   <= scan_idx + {{(ADDR_W-1){1'b0}}, 1'b1};
                            search_cnt <= search_cnt + {{(ADDR_W-1){1'b0}}, 1'b1};
                        end
                    end
                end

                ST_SPEND_RST: begin
                    if (!rr_req) begin
                        rr_addr <= scan_idx; rr_op <= OP_RESET; rr_strict <= 1'b1; rr_req <= 1'b1;
                    end else if (rr_ack) begin
                        rr_req <= 1'b0;
                        fsm    <= ST_SPEND_VRST;
                    end
                end

                ST_SPEND_VRST: begin
                    if (!rr_req) begin
                        rr_addr <= scan_idx; rr_op <= OP_READ; rr_strict <= 1'b1; rr_req <= 1'b1;
                    end else if (rr_ack) begin
                        rr_req <= 1'b0;
                        if (rr_rdata != 1'b0) begin
                            // Glitched RESET or stuck-LRS! FAIL-CLOSED with 0 PIN checks!
                            nvm_err   <= 1'b1;
                            pin_grant <= 1'b0;
                            busy      <= 1'b0;
                            fsm       <= ST_IDLE;
                        end else begin
                            // Verified physical HRS(0) spend! Now grant 1 PIN check!
                            tail_ptr        <= scan_idx + {{(ADDR_W-1){1'b0}}, 1'b1};
                            tries_avail     <= tries_avail - 4'd1;
                            check_in_flight <= 1'b1;
                            if (tries_avail == 4'd1)
                                locked <= 1'b1; // 0 tries left! Only in-flight dual-rail PIN_OK can replenish!
                            pin_grant <= 1'b1;
                            busy      <= 1'b0;
                            fsm       <= ST_IDLE;
                        end
                    end
                end

                // -------------------------------------------------------------
                // REPLENISH (ONLY AFTER DUAL-RAIL PIN_OK!): Advance head & SET LRS(1) up to 10!
                // -------------------------------------------------------------
                ST_REPL_FIND: begin
                    if (!rr_req) begin
                        rr_addr <= scan_idx; rr_op <= OP_READ; rr_strict <= 1'b0; rr_req <= 1'b1;
                    end else if (rr_ack) begin
                        rr_req <= 1'b0;
                        if (rr_rdata == 1'b0) begin
                            fsm <= ST_REPL_SET;
                        end else if (search_cnt == (N_CELLS - 1)) begin
                            nvm_err <= 1'b1; busy <= 1'b0; fsm <= ST_IDLE;
                        end else begin
                            scan_idx   <= scan_idx + {{(ADDR_W-1){1'b0}}, 1'b1};
                            search_cnt <= search_cnt + {{(ADDR_W-1){1'b0}}, 1'b1};
                        end
                    end
                end

                ST_REPL_SET: begin
                    if (!rr_req) begin
                        rr_addr <= scan_idx; rr_op <= OP_SET; rr_strict <= 1'b1; rr_req <= 1'b1;
                    end else if (rr_ack) begin
                        rr_req <= 1'b0;
                        fsm    <= ST_REPL_VSET;
                    end
                end

                ST_REPL_VSET: begin
                    if (!rr_req) begin
                        rr_addr <= scan_idx; rr_op <= OP_READ; rr_strict <= 1'b1; rr_req <= 1'b1;
                    end else if (rr_ack) begin
                        rr_req <= 1'b0;
                        if (rr_rdata == 1'b1) begin
                            head_ptr    <= scan_idx + {{(ADDR_W-1){1'b0}}, 1'b1};
                            tries_avail <= tries_avail + 4'd1;
                            if (tries_avail + 4'd1 >= MAX_TRIES) begin
                                locked <= 1'b0;
                                busy   <= 1'b0;
                                fsm    <= ST_IDLE;
                            end else begin
                                scan_idx   <= scan_idx + {{(ADDR_W-1){1'b0}}, 1'b1};
                                search_cnt <= search_cnt + {{(ADDR_W-1){1'b0}}, 1'b1};
                                fsm        <= ST_REPL_FIND;
                            end
                        end else begin
                            // Worn-out stuck-0 cell: skip automatically!
                            if (search_cnt == (N_CELLS - 1)) begin
                                nvm_err <= 1'b1; busy <= 1'b0; fsm <= ST_IDLE;
                            end else begin
                                scan_idx   <= scan_idx + {{(ADDR_W-1){1'b0}}, 1'b1};
                                search_cnt <= search_cnt + {{(ADDR_W-1){1'b0}}, 1'b1};
                                fsm        <= ST_REPL_FIND;
                            end
                        end
                    end
                end

                default: fsm <= ST_IDLE;
            endcase
        end
    end
endmodule
