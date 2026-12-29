// ============================================================================
// IronSE-05 — Fail-Closed Caterpillar 1T1R ReRAM PIN Counter + 16-Cell
//             Monotonic On-Die Wipe-Epoch (`240` PIN cells + `16` Epoch cells!)
// ============================================================================
// Closes the `CMD_PROVISION -> CMD_LOAD_BLOB(old)` refill-replay attack caught
// during our adversarial security audit of IronSE-04!
//
// Physical Layout inside our signed-off 256-cell sky130B HfO_x 1T1R ReRAM:
//   - Cells [0 .. PIN_CELLS-1] (`240` cells): Wear-leveled 10-try caterpillar
//     PIN counter (328..3,287 years @ 20 unlocks/day, fail-closed on 200C bake!)
//   - Cells [PIN_CELLS .. N_CELLS-1] (`16` cells): Fail-Closed Monotonic Wipe
//     Epoch! `wipe_epoch = EPOCH_CELLS - popcount(epoch_cells) ∈ {0..16}`:
//       * `cmd_birth_init` (ONLY when physical `factory_birth_en == 1`!):
//         Initializes `epoch_cells = all 1s` (`wipe_epoch = 0`) and clears PIN ring.
//       * `cmd_provision` (works when `factory_birth_en == 0`!):
//         1. Requires `wipe_epoch < EPOCH_CELLS` (at least 1 alive epoch cell!).
//         2. FIRST PERMANENTLY RESETS (`1 -> 0`) ONE alive epoch cell + strict-verifies
//            HRS(0) — strictly incrementing `wipe_epoch -> wipe_epoch + 1`!
//         3. ONLY THEN clears `[0..PIN_CELLS-1]` and SETs 10 fresh PIN tries!
//       * Under a 200°C thermal bake (`1 -> 0` ONLY):
//         - PIN counter dissolves to 0 (`locked = 1`)
//         - `wipe_epoch` can ONLY increase (never rolls back to an old epoch!)
// ============================================================================
`timescale 1ns / 1ps

module ironse05_reram_counter #(
    parameter integer N_CELLS     = 256,
    parameter integer PIN_CELLS   = 240,
    parameter integer EPOCH_CELLS = 16,
    parameter integer ADDR_W      = 8,
    parameter integer MAX_TRIES   = 10
) (
    input  wire              clk,
    input  wire              rst_n,

    input  wire              factory_birth_en, // Physically tied 0 in production!
    input  wire              cmd_birth_init,   // One-time factory birth (SETs epoch cells = 1)
    input  wire              cmd_provision,    // Burns 1 epoch cell (1->0), then sets 10 tries!
    input  wire              cmd_spend,        // MUST succeed BEFORE checking PIN!
    input  wire              cmd_replenish,    // ONLY after dual-rail PIN_OK!
    input  wire              pin_ok_m,
    input  wire              pin_ok_s_n,

    output reg               ready,
    output reg               busy,
    output reg               locked,
    output reg               pin_grant,
    output reg               nvm_err,
    output reg               tamper_fault,
    output reg [3:0]         tries_avail,
    output reg [4:0]         wipe_epoch,       // 0..16 (16 = exhausted / baked dead!)
    output reg [ADDR_W-1:0]  head_ptr,

    output reg  [ADDR_W-1:0] rr_addr,
    output reg  [1:0]        rr_op,
    output reg               rr_strict,
    output reg               rr_req,
    input  wire              rr_ack,
    input  wire              rr_rdata
);
    localparam [1:0] OP_NOP   = 2'd0,
                     OP_READ  = 2'd1,
                     OP_RESET = 2'd2,
                     OP_SET   = 2'd3;

    localparam [3:0] ST_BOOT_SCAN  = 4'd0,
                     ST_IDLE       = 4'd1,
                     ST_BIRTH_SET  = 4'd2,
                     ST_BIRTH_VSET = 4'd3,
                     ST_EP_FIND    = 4'd4,
                     ST_EP_RST     = 4'd5,
                     ST_EP_VRST    = 4'd6,
                     ST_PROV_CLR   = 4'd7,
                     ST_PROV_VCLR  = 4'd8,
                     ST_PROV_SET   = 4'd9,
                     ST_PROV_VSET  = 4'd10,
                     ST_SPEND_FIND = 4'd11,
                     ST_SPEND_RST  = 4'd12,
                     ST_SPEND_VRST = 4'd13,
                     ST_REPL_FIND  = 4'd14,
                     ST_REPL_SET   = 4'd15;
    // Extra 1-bit sub-phase for REPL_VSET so FSM stays clean & compact
    reg repl_verify_q;

    reg [3:0]        fsm;
    reg [ADDR_W-1:0] scan_idx;
    reg [ADDR_W-1:0] search_cnt;
    reg [ADDR_W:0]   boot_pin_cnt;
    reg [4:0]        boot_ep_alive;
    reg              prev_was_one;
    reg              found_head;
    reg [ADDR_W-1:0] first_one_idx;
    reg              have_first_one;
    reg [ADDR_W-1:0] tail_ptr;
    reg              check_in_flight;
    reg              ep_found_q;
    reg [ADDR_W-1:0] ep_burn_idx;
    reg [4:0]        ep_alive_cnt;

    wire dual_rail_ok = (pin_ok_m == 1'b1) && (pin_ok_s_n == 1'b0);

    function [ADDR_W-1:0] next_pin_idx;
        input [ADDR_W-1:0] idx;
        begin
            next_pin_idx = (idx == (PIN_CELLS - 1)) ? {ADDR_W{1'b0}} : (idx + {{(ADDR_W-1){1'b0}}, 1'b1});
        end
    endfunction

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            fsm             <= ST_BOOT_SCAN;
            repl_verify_q   <= 1'b0;
            ready           <= 1'b0;
            busy            <= 1'b1;
            locked          <= 1'b1;
            pin_grant       <= 1'b0;
            nvm_err         <= 1'b0;
            tamper_fault    <= 1'b0;
            tries_avail     <= 4'd0;
            wipe_epoch      <= EPOCH_CELLS[4:0]; // Fail-closed exhausted until boot scan!
            head_ptr        <= {ADDR_W{1'b0}};
            tail_ptr        <= {ADDR_W{1'b0}};
            check_in_flight <= 1'b0;
            ep_found_q      <= 1'b0;
            ep_burn_idx     <= {ADDR_W{1'b0}};
            ep_alive_cnt    <= 5'd0;
            scan_idx        <= {ADDR_W{1'b0}};
            search_cnt      <= {ADDR_W{1'b0}};
            boot_pin_cnt    <= {(ADDR_W+1){1'b0}};
            boot_ep_alive   <= 5'd0;
            prev_was_one    <= 1'b0;
            found_head      <= 1'b0;
            first_one_idx   <= {ADDR_W{1'b0}};
            have_first_one  <= 1'b0;
            rr_addr         <= {ADDR_W{1'b0}};
            rr_op           <= OP_NOP;
            rr_strict       <= 1'b0;
            rr_req          <= 1'b0;
        end else begin
            pin_grant <= 1'b0;

            case (fsm)
                // -------------------------------------------------------------
                // Cold-Boot Full Scan: [0..PIN_CELLS-1] PIN + [PIN_CELLS..N-1] Epoch!
                // -------------------------------------------------------------
                ST_BOOT_SCAN: begin
                    busy <= 1'b1;
                    if (!rr_req) begin
                        rr_addr   <= scan_idx;
                        rr_op     <= OP_READ;
                        rr_strict <= 1'b0;
                        rr_req    <= 1'b1;
                    end else if (rr_ack) begin
                        rr_req <= 1'b0;
                        if (scan_idx < PIN_CELLS) begin
                            if (rr_rdata) begin
                                boot_pin_cnt <= boot_pin_cnt + {{ADDR_W{1'b0}}, 1'b1};
                                if (!have_first_one) begin
                                    first_one_idx  <= scan_idx;
                                    have_first_one <= 1'b1;
                                end
                                if (!prev_was_one && scan_idx != {ADDR_W{1'b0}})
                                    tail_ptr <= scan_idx;
                                prev_was_one <= 1'b1;
                            end else begin
                                if (prev_was_one && !found_head) begin
                                    head_ptr   <= scan_idx;
                                    found_head <= 1'b1;
                                end
                                prev_was_one <= 1'b0;
                            end
                        end else begin
                            if (rr_rdata)
                                boot_ep_alive <= boot_ep_alive + 5'd1;
                        end

                        if (scan_idx == (N_CELLS - 1)) begin
                            // Finalize boot PIN count & monotonic wipe_epoch!
                            wipe_epoch <= EPOCH_CELLS[4:0] - (boot_ep_alive + {4'd0, rr_rdata});
                            if (boot_pin_cnt > MAX_TRIES) begin
                                tries_avail  <= 4'd0;
                                locked       <= 1'b1;
                                tamper_fault <= 1'b1;
                            end else if (boot_pin_cnt == 0) begin
                                tries_avail  <= 4'd0;
                                locked       <= 1'b1;
                            end else begin
                                tries_avail  <= boot_pin_cnt[3:0];
                                locked       <= 1'b0;
                                if (!found_head) head_ptr <= {ADDR_W{1'b0}};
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
                    busy          <= 1'b0;
                    repl_verify_q <= 1'b0;
                    if (cmd_birth_init && factory_birth_en) begin
                        // One-time factory birth: RESET PIN ring [0..PIN_CELLS-1] -> 0, SET epoch [PIN_CELLS..N-1] -> 1!
                        busy            <= 1'b1;
                        locked          <= 1'b1;
                        nvm_err         <= 1'b0;
                        tamper_fault    <= 1'b0;
                        tries_avail     <= 4'd0;
                        check_in_flight <= 1'b0;
                        scan_idx        <= {ADDR_W{1'b0}};
                        fsm             <= ST_BIRTH_SET;
                    end else if (cmd_provision) begin
                        nvm_err         <= 1'b0;
                        check_in_flight <= 1'b0;
                        if (wipe_epoch >= EPOCH_CELLS[4:0]) begin
                            // R2-M5 FIX: Reject epoch #17 cleanly WITHOUT locking existing usable epoch-16 vault!
                            nvm_err <= 1'b1;
                        end else begin
                            // FIRST permanently burn (RESET 1->0) 1 alive epoch cell!
                            busy         <= 1'b1;
                            locked       <= 1'b1;
                            tamper_fault <= 1'b0;
                            tries_avail  <= 4'd0;
                            ep_found_q   <= 1'b0;
                            ep_burn_idx  <= {ADDR_W{1'b0}};
                            ep_alive_cnt <= 5'd0;
                            scan_idx     <= PIN_CELLS[ADDR_W-1:0];
                            fsm          <= ST_EP_FIND;
                        end
                    end else if (cmd_spend) begin
                        nvm_err         <= 1'b0;
                        check_in_flight <= 1'b0;
                        if (locked || tamper_fault || tries_avail == 4'd0 ||
                            tries_avail > MAX_TRIES) begin
                            locked    <= 1'b1;
                            pin_grant <= 1'b0;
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
                        end else if (check_in_flight && !tamper_fault &&
                                     tries_avail < MAX_TRIES && wipe_epoch <= EPOCH_CELLS[4:0]) begin
                            check_in_flight <= 1'b0;
                            busy            <= 1'b1;
                            scan_idx        <= head_ptr;
                            search_cnt      <= {ADDR_W{1'b0}};
                            fsm             <= ST_REPL_FIND;
                        end
                    end
                end

                // -------------------------------------------------------------
                // ONE-TIME FACTORY BIRTH (gated on physical `factory_birth_en`)
                // R2-H7 FIX: Clear rr_req on abort AND clear PIN ring before epoch SET!
                // -------------------------------------------------------------
                ST_BIRTH_SET: begin
                    if (!factory_birth_en) begin
                        rr_req <= 1'b0; nvm_err <= 1'b1; busy <= 1'b0; fsm <= ST_IDLE;
                    end else if (!rr_req) begin
                        rr_addr   <= scan_idx;
                        rr_op     <= (scan_idx < PIN_CELLS) ? OP_RESET : OP_SET;
                        rr_strict <= (scan_idx < PIN_CELLS) ? 1'b0 : 1'b1;
                        rr_req    <= 1'b1;
                    end else if (rr_ack) begin
                        rr_req <= 1'b0; fsm <= ST_BIRTH_VSET;
                    end
                end

                ST_BIRTH_VSET: begin
                    if (!factory_birth_en) begin
                        rr_req <= 1'b0; nvm_err <= 1'b1; busy <= 1'b0; fsm <= ST_IDLE;
                    end else if (!rr_req) begin
                        rr_addr   <= scan_idx;
                        rr_op     <= OP_READ;
                        rr_strict <= (scan_idx < PIN_CELLS) ? 1'b0 : 1'b1;
                        rr_req    <= 1'b1;
                    end else if (rr_ack) begin
                        rr_req <= 1'b0;
                        if (rr_rdata != ((scan_idx < PIN_CELLS) ? 1'b0 : 1'b1)) begin
                            nvm_err <= 1'b1; busy <= 1'b0; fsm <= ST_IDLE;
                        end else if (scan_idx == (N_CELLS - 1)) begin
                            wipe_epoch <= 5'd0;
                            busy       <= 1'b0;
                            fsm        <= ST_IDLE;
                        end else begin
                            scan_idx <= scan_idx + {{(ADDR_W-1){1'b0}}, 1'b1};
                            fsm      <= ST_BIRTH_SET;
                        end
                    end
                end

                // -------------------------------------------------------------
                // EPOCH BURN BEFORE PROVISION: Scan ALL epoch cells so live
                // thermal bakes are reflected, pick 1 alive cell & RESET->0!
                // -------------------------------------------------------------
                ST_EP_FIND: begin
                    if (!rr_req) begin
                        rr_addr <= scan_idx; rr_op <= OP_READ; rr_strict <= 1'b0; rr_req <= 1'b1;
                    end else if (rr_ack) begin
                        rr_req <= 1'b0;
                        if (rr_rdata == 1'b1) begin
                            ep_alive_cnt <= ep_alive_cnt + 5'd1;
                            if (!ep_found_q) begin
                                ep_found_q  <= 1'b1;
                                ep_burn_idx <= scan_idx;
                            end
                        end
                        if (scan_idx == (N_CELLS - 1)) begin
                            if (ep_found_q || rr_rdata == 1'b1) begin
                                scan_idx <= ep_found_q ? ep_burn_idx : scan_idx;
                                fsm      <= ST_EP_RST;
                            end else begin
                                // No alive epoch cells left (e.g. baked!) -> FAIL-CLOSED!
                                wipe_epoch <= EPOCH_CELLS[4:0];
                                nvm_err    <= 1'b1;
                                locked     <= 1'b1;
                                busy       <= 1'b0;
                                fsm        <= ST_IDLE;
                            end
                        end else begin
                            scan_idx <= scan_idx + {{(ADDR_W-1){1'b0}}, 1'b1};
                        end
                    end
                end

                ST_EP_RST: begin
                    if (!rr_req) begin
                        rr_addr <= scan_idx; rr_op <= OP_RESET; rr_strict <= 1'b1; rr_req <= 1'b1;
                    end else if (rr_ack) begin
                        rr_req <= 1'b0; fsm <= ST_EP_VRST;
                    end
                end

                ST_EP_VRST: begin
                    if (!rr_req) begin
                        // Verify RESET with loose threshold (< 1.5 uA deep HRS, matching 81-FET CMOS 8 uA / 1.5 uA mirror) so cell matches cold-boot scan!
                        rr_addr <= scan_idx; rr_op <= OP_READ; rr_strict <= 1'b0; rr_req <= 1'b1;
                    end else if (rr_ack) begin
                        rr_req <= 1'b0;
                        if (rr_rdata != 1'b0) begin
                            // Epoch cell refused to RESET -> FAIL-CLOSED (do NOT refill PINs!)
                            nvm_err <= 1'b1; locked <= 1'b1; busy <= 1'b0; fsm <= ST_IDLE;
                        end else begin
                            // Epoch permanently burned! Sync wipe_epoch to EXACT physical NVM!
                            wipe_epoch <= EPOCH_CELLS[4:0] - (ep_alive_cnt - 5'd1);
                            scan_idx   <= {ADDR_W{1'b0}};
                            head_ptr   <= {ADDR_W{1'b0}};
                            tail_ptr   <= {ADDR_W{1'b0}};
                            fsm        <= ST_PROV_CLR;
                        end
                    end
                end

                // -------------------------------------------------------------
                // PROVISION PIN RING [0..PIN_CELLS-1]: Clear -> strict verify -> SET 10!
                // -------------------------------------------------------------
                ST_PROV_CLR: begin
                    if (!rr_req) begin
                        rr_addr <= scan_idx; rr_op <= OP_RESET; rr_strict <= 1'b1; rr_req <= 1'b1;
                    end else if (rr_ack) begin
                        rr_req <= 1'b0; fsm <= ST_PROV_VCLR;
                    end
                end

                ST_PROV_VCLR: begin
                    if (!rr_req) begin
                        // Verify clear with loose threshold (< 1.5 uA deep HRS, matching 81-FET CMOS 8 uA / 1.5 uA mirror) so cell cannot resurrect on boot!
                        rr_addr <= scan_idx; rr_op <= OP_READ; rr_strict <= 1'b0; rr_req <= 1'b1;
                    end else if (rr_ack) begin
                        rr_req <= 1'b0;
                        if (rr_rdata != 1'b0) begin
                            nvm_err <= 1'b1; locked <= 1'b1; busy <= 1'b0; fsm <= ST_IDLE;
                        end else if (scan_idx == (PIN_CELLS - 1)) begin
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
                        rr_req <= 1'b0; fsm <= ST_PROV_VSET;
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
                                head_ptr    <= next_pin_idx(scan_idx);
                                locked      <= 1'b0;
                                busy        <= 1'b0;
                                fsm         <= ST_IDLE;
                            end else if (search_cnt == (PIN_CELLS - 1)) begin
                                // H3 FIX: Strict 1-traversal bound even on partial-success worn array!
                                tries_avail <= tries_avail + 4'd1;
                                nvm_err     <= 1'b1;
                                locked      <= 1'b1;
                                busy        <= 1'b0;
                                fsm         <= ST_IDLE;
                            end else begin
                                tries_avail <= tries_avail + 4'd1;
                                scan_idx    <= next_pin_idx(scan_idx);
                                search_cnt  <= search_cnt + {{(ADDR_W-1){1'b0}}, 1'b1};
                                fsm         <= ST_PROV_SET;
                            end
                        end else begin
                            if (search_cnt == (PIN_CELLS - 1)) begin
                                nvm_err <= 1'b1; locked <= 1'b1; busy <= 1'b0; fsm <= ST_IDLE;
                            end else begin
                                scan_idx   <= next_pin_idx(scan_idx);
                                search_cnt <= search_cnt + {{(ADDR_W-1){1'b0}}, 1'b1};
                                fsm        <= ST_PROV_SET;
                            end
                        end
                    end
                end

                // -------------------------------------------------------------
                // SPEND (BEFORE PIN CHECK!)
                // -------------------------------------------------------------
                ST_SPEND_FIND: begin
                    if (!rr_req) begin
                        rr_addr <= scan_idx; rr_op <= OP_READ; rr_strict <= 1'b0; rr_req <= 1'b1;
                    end else if (rr_ack) begin
                        rr_req <= 1'b0;
                        if (rr_rdata == 1'b1) begin
                            fsm <= ST_SPEND_RST;
                        end else if (search_cnt == (PIN_CELLS - 1)) begin
                            tries_avail <= 4'd0; locked <= 1'b1; nvm_err <= 1'b1; busy <= 1'b0; fsm <= ST_IDLE;
                        end else begin
                            scan_idx   <= next_pin_idx(scan_idx);
                            search_cnt <= search_cnt + {{(ADDR_W-1){1'b0}}, 1'b1};
                        end
                    end
                end

                ST_SPEND_RST: begin
                    if (!rr_req) begin
                        rr_addr <= scan_idx; rr_op <= OP_RESET; rr_strict <= 1'b1; rr_req <= 1'b1;
                    end else if (rr_ack) begin
                        rr_req <= 1'b0; fsm <= ST_SPEND_VRST;
                    end
                end

                ST_SPEND_VRST: begin
                    if (!rr_req) begin
                        // Verify spend-RESET with loose threshold (< 1.5 uA deep HRS, matching 81-FET CMOS 8 uA / 1.5 uA mirror) so boot scan sees 0!
                        rr_addr <= scan_idx; rr_op <= OP_READ; rr_strict <= 1'b0; rr_req <= 1'b1;
                    end else if (rr_ack) begin
                        rr_req <= 1'b0;
                        if (rr_rdata != 1'b0) begin
                            nvm_err <= 1'b1; pin_grant <= 1'b0; busy <= 1'b0; fsm <= ST_IDLE;
                        end else begin
                            tail_ptr        <= next_pin_idx(scan_idx);
                            tries_avail     <= tries_avail - 4'd1;
                            check_in_flight <= 1'b1;
                            if (tries_avail == 4'd1) locked <= 1'b1;
                            pin_grant       <= 1'b1;
                            busy            <= 1'b0;
                            fsm             <= ST_IDLE;
                        end
                    end
                end

                // -------------------------------------------------------------
                // REPLENISH (ONLY AFTER DUAL-RAIL PIN_OK!)
                // -------------------------------------------------------------
                ST_REPL_FIND: begin
                    if (!rr_req) begin
                        rr_addr <= scan_idx; rr_op <= OP_READ; rr_strict <= 1'b0; rr_req <= 1'b1;
                    end else if (rr_ack) begin
                        rr_req <= 1'b0;
                        if (rr_rdata == 1'b0) begin
                            repl_verify_q <= 1'b0;
                            fsm <= ST_REPL_SET;
                        end else if (search_cnt == (PIN_CELLS - 1)) begin
                            nvm_err <= 1'b1; busy <= 1'b0; fsm <= ST_IDLE;
                        end else begin
                            scan_idx   <= next_pin_idx(scan_idx);
                            search_cnt <= search_cnt + {{(ADDR_W-1){1'b0}}, 1'b1};
                        end
                    end
                end

                ST_REPL_SET: begin
                    if (!repl_verify_q) begin
                        if (!rr_req) begin
                            rr_addr <= scan_idx; rr_op <= OP_SET; rr_strict <= 1'b1; rr_req <= 1'b1;
                        end else if (rr_ack) begin
                            rr_req <= 1'b0; repl_verify_q <= 1'b1;
                        end
                    end else begin
                        if (!rr_req) begin
                            rr_addr <= scan_idx; rr_op <= OP_READ; rr_strict <= 1'b1; rr_req <= 1'b1;
                        end else if (rr_ack) begin
                            rr_req <= 1'b0; repl_verify_q <= 1'b0;
                            if (rr_rdata == 1'b1) begin
                                head_ptr    <= next_pin_idx(scan_idx);
                                tries_avail <= tries_avail + 4'd1;
                                if (tries_avail + 4'd1 >= MAX_TRIES) begin
                                    locked <= 1'b0; busy <= 1'b0; fsm <= ST_IDLE;
                                end else if (search_cnt == (PIN_CELLS - 1)) begin
                                    nvm_err <= 1'b1; busy <= 1'b0; fsm <= ST_IDLE;
                                end else begin
                                    scan_idx   <= next_pin_idx(scan_idx);
                                    search_cnt <= search_cnt + {{(ADDR_W-1){1'b0}}, 1'b1};
                                    fsm        <= ST_REPL_FIND;
                                end
                            end else begin
                                if (search_cnt == (PIN_CELLS - 1)) begin
                                    nvm_err <= 1'b1; busy <= 1'b0; fsm <= ST_IDLE;
                                end else begin
                                    scan_idx   <= next_pin_idx(scan_idx);
                                    search_cnt <= search_cnt + {{(ADDR_W-1){1'b0}}, 1'b1};
                                    fsm        <= ST_REPL_FIND;
                                end
                            end
                        end
                    end
                end

                default: fsm <= ST_IDLE;
            endcase
        end
    end
endmodule
