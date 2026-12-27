// ============================================================================
// Formal Proof Harness: IronSE-05 Fail-Closed Caterpillar ReRAM PIN Counter
//                       + Monotonic Wipe-Epoch (Unbounded ABC PDR t = 0..inf!)
// ============================================================================
// Proves under an ADVERSARIAL HOST (can send cmd_provision, cmd_spend,
// cmd_replenish, power-cuts rst_n=0, thermal bakes 1->0, and RESET glitches
// on ANY cycle, with factory_birth_en=0 and wrong PIN pin_ok_m=0/s_n=1):
//   1. `epoch_alive` NEVER increases (`wipe_epoch` NEVER rolls back!)
//   2. ZERO SET ops EVER target an epoch cell `[PIN_CELLS..N_CELLS-1]`!
//   3. Under the SAME epoch (`ep_alive == EPOCH_CELLS`), attacker CANNOT
//      refill PINs and total cumulative `pin_grant` across arbitrary power
//      cuts, bakes & RESET glitches is STRICTLY <= MAX_T!
//   4. Physical PIN ring NEVER holds > MAX_T active LRS tries!
// ============================================================================
`timescale 1ns / 1ps

module ironse05_reram_formal (
    input  wire       clk,
    input  wire       adv_rst_n,
    input  wire       adv_cmd_prov,
    input  wire       adv_cmd_spend,
    input  wire       adv_cmd_repl,
    input  wire       adv_glitch_rst,
    input  wire [2:0] adv_bake_idx,
    input  wire       adv_bake_en
);
    localparam integer N_CELLS     = 8;
    localparam integer PIN_CELLS   = 6;
    localparam integer EPOCH_CELLS = 2;
    localparam integer ADDR_W      = 3;
    localparam integer MAX_T       = 4;

    reg init_done = 1'b0;
    wire rst_n = init_done ? adv_rst_n : 1'b0;

    // Initial state: 2 alive epoch cells [6..7]=2'b11 (epoch=0), 4 PIN tries [0..3]=1!
    reg [N_CELLS-1:0] reram_nvm = 8'b11_00_1111;

    wire [ADDR_W-1:0] rr_addr;
    wire [1:0]        rr_op;
    wire              rr_strict, rr_req;
    reg               rr_ack = 1'b0, rr_rdata = 1'b0;

    wire              ready, busy, locked, pin_grant, nvm_err, tamper_fault;
    wire [3:0]        tries_avail;
    wire [4:0]        wipe_epoch;
    wire [ADDR_W-1:0] head_ptr;

    ironse05_reram_counter #(
        .N_CELLS(N_CELLS), .PIN_CELLS(PIN_CELLS), .EPOCH_CELLS(EPOCH_CELLS),
        .ADDR_W(ADDR_W), .MAX_TRIES(MAX_T)
    ) u_dut (
        .clk(clk), .rst_n(rst_n),
        .factory_birth_en(1'b0),
        .cmd_birth_init(1'b1), // Even if attacker pulses cmd_birth_init, must be ignored!
        .cmd_provision(adv_cmd_prov),
        .cmd_spend(adv_cmd_spend),
        .cmd_replenish(adv_cmd_repl),
        .pin_ok_m(1'b0),
        .pin_ok_s_n(1'b1),
        .ready(ready), .busy(busy), .locked(locked),
        .pin_grant(pin_grant), .nvm_err(nvm_err), .tamper_fault(tamper_fault),
        .tries_avail(tries_avail), .wipe_epoch(wipe_epoch), .head_ptr(head_ptr),
        .rr_addr(rr_addr), .rr_op(rr_op), .rr_strict(rr_strict),
        .rr_req(rr_req), .rr_ack(rr_ack), .rr_rdata(rr_rdata)
    );

    wire [2:0] pin_pop  = {2'd0, reram_nvm[0]} + {2'd0, reram_nvm[1]} + {2'd0, reram_nvm[2]} +
                          {2'd0, reram_nvm[3]} + {2'd0, reram_nvm[4]} + {2'd0, reram_nvm[5]};
    wire [1:0] ep_alive = {1'd0, reram_nvm[6]} + {1'd0, reram_nvm[7]};

    reg [1:0] prev_ep_alive = 2'd2;
    reg [3:0] ep0_grants    = 4'd0;

    always @(posedge clk) begin
        init_done     <= 1'b1;
        prev_ep_alive <= ep_alive;

        if (adv_bake_en)
            reram_nvm[adv_bake_idx] <= 1'b0;

        if (!rst_n) begin
            rr_ack   <= 1'b0;
            rr_rdata <= 1'b0;
        end else if (rr_req && !rr_ack) begin
            rr_ack <= 1'b1;
            case (rr_op)
                2'd1: rr_rdata <= reram_nvm[rr_addr];
                2'd2: begin
                    if (!adv_glitch_rst) reram_nvm[rr_addr] <= 1'b0;
                    rr_rdata <= 1'b0;
                end
                2'd3: begin
                    reram_nvm[rr_addr] <= 1'b1;
                    rr_rdata <= 1'b1;
                end
                default: rr_rdata <= 1'b0;
            endcase
        end else begin
            rr_ack <= 1'b0;
        end

        if (init_done && rst_n && pin_grant && ep_alive == 2'd2)
            ep0_grants <= ep0_grants + 4'd1;

        if (init_done) begin
            // 1. Epoch cells NEVER go 0 -> 1 (wipe_epoch NEVER rolls back!)
            assert(ep_alive <= prev_ep_alive);
            assert(!(rr_req && rr_op == 2'd3 && rr_addr >= PIN_CELLS));
            // 2. While in epoch 0 (ep_alive == 2), attacker CANNOT refill PINs & gets <= MAX_T grants TOTAL!
            assert(ep_alive != 2'd2 || (ep0_grants + {1'd0, pin_pop}) <= 4'd4);
            assert(ep0_grants <= 4'd4);
            // 3. Physical PIN ring NEVER holds > MAX_T active LRS tries!
            assert(pin_pop <= 3'd4);
        end
    end
endmodule
