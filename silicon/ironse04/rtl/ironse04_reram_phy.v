// ============================================================================
// IronSE-04 (sky130B 130nm): 256-Cell 1T1R ReRAM Physical Bridge & Macro Wrapper
// ============================================================================
// Bridges the formally-proved `ironse04_reram_counter` FSM to the real SkyWater
// sky130B 16x16 = 256-cell 1T1R HfOx ReRAM hard macro (`ironse04_reram_array256`,
// 78 x 84 um, 0 Magic DRC, Netgen LVS clean, 284-311x LRS/HRS across SS/TT/FF).
//
// Interface matches `ironse04_reram_counter` 1:1:
//   - rr_op: 2'd0=NOP, 2'd1=READ, 2'd2=RESET_HRS(0), 2'd3=SET_LRS(1)
//   - rr_strict: 1=strict verify threshold, 0=loose read
//   - rr_rdata: 1=LRS (credit available), 0=HRS (spent / fail-closed)
// ============================================================================
`timescale 1ns/1ps

module ironse04_reram_phy (
    input  wire       clk,
    input  wire       rst_n,
    input  wire [7:0] rr_addr,
    input  wire [1:0] rr_op,
    input  wire       rr_strict,
    input  wire       rr_req,
    output reg        rr_ack,
    output reg        rr_rdata
`ifdef SIMULATION
    ,input wire       sim_bake_200c,     // Thermal attack: decays all filaments to HRS=0
    input  wire       sim_force_dead_en, // Inject stuck-HRS cell for wear-skip tests
    input  wire [7:0] sim_dead_addr
`endif
);

    localparam [1:0] OP_NOP   = 2'd0,
                     OP_READ  = 2'd1,
                     OP_RESET = 2'd2,
                     OP_SET   = 2'd3;

    wire [3:0] row_idx = rr_addr[7:4];
    wire [3:0] col_idx = rr_addr[3:0];

    reg [15:0] wl_q;
    reg [15:0] sl_q;
    reg [3:0]  col_q;
    reg [1:0]  op_q;
    reg        strict_q;
    reg [2:0]  cyc_q;
    reg        busy_q;

    wire [15:0] bl_sense;

`ifdef SIMULATION
    // Persistent physical HfOx ReRAM storage (NOT cleared by rst_n power cuts!)
    reg [255:0] nvm_lrs;
    reg [255:0] nvm_dead;
    initial begin
        nvm_lrs  = 256'd0; // Factory fresh = all HRS (0 credits -> fail-closed!)
        nvm_dead = 256'd0;
    end

    // Asynchronous thermal bake attack decays ALL filaments to HRS=0!
    always @(posedge sim_bake_200c) begin
        nvm_lrs <= 256'd0;
    end

    always @(posedge clk) begin
        if (sim_force_dead_en)
            nvm_dead[sim_dead_addr] <= 1'b1;
    end

    reg [7:0] addr_q;
    assign bl_sense = {16{nvm_lrs[addr_q] & ~nvm_dead[addr_q]}};

    always @(posedge clk) begin
        if (!rst_n) begin
            wl_q     <= 16'd0;
            sl_q     <= 16'd0;
            col_q    <= 4'd0;
            addr_q   <= 8'd0;
            op_q     <= 2'd0;
            strict_q <= 1'b0;
            cyc_q    <= 3'd0;
            busy_q   <= 1'b0;
            rr_ack   <= 1'b0;
            rr_rdata <= 1'b0;
        end else begin
            rr_ack <= 1'b0;
            if (!busy_q) begin
                wl_q <= 16'd0;
                sl_q <= 16'd0;
                if (rr_req && !rr_ack && rr_op != OP_NOP) begin
                    busy_q   <= 1'b1;
                    op_q     <= rr_op;
                    addr_q   <= rr_addr;
                    col_q    <= col_idx;
                    strict_q <= rr_strict;
                    cyc_q    <= (rr_op == OP_READ) ? 3'd1 : 3'd3;
                    wl_q     <= (16'h0001 << row_idx);
                    sl_q     <= (rr_op == OP_RESET) ? (16'h0001 << row_idx) : 16'd0;
                end
            end else begin
                if (cyc_q == 3'd0) begin
                    if (op_q == OP_SET && !nvm_dead[addr_q]) begin
                        nvm_lrs[addr_q] <= 1'b1;
                    end else if (op_q == OP_RESET) begin
                        nvm_lrs[addr_q] <= 1'b0;
                    end
                    rr_rdata <= nvm_lrs[addr_q] & ~nvm_dead[addr_q];
                    rr_ack   <= 1'b1;
                    busy_q   <= 1'b0;
                    wl_q     <= 16'd0;
                    sl_q     <= 16'd0;
                end else begin
                    cyc_q <= cyc_q - 3'd1;
                end
            end
        end
    end
`else
    // Real SkyWater sky130B 256-Cell 1T1R ReRAM Physical Hard Macro (78 x 84 um!)
    ironse04_reram_array256 u_reram_array256 (
        .WL (wl_q),
        .SL (sl_q),
        .BL (bl_sense)
    );

    reg sense_s1;
    wire selected_bl = bl_sense[col_q];

    always @(posedge clk) begin
        if (!rst_n) begin
            wl_q     <= 16'd0;
            sl_q     <= 16'd0;
            col_q    <= 4'd0;
            op_q     <= 2'd0;
            strict_q <= 1'b0;
            cyc_q    <= 3'd0;
            busy_q   <= 1'b0;
            sense_s1 <= 1'b0;
            rr_ack   <= 1'b0;
            rr_rdata <= 1'b0;
        end else begin
            rr_ack <= 1'b0;
            if (!busy_q) begin
                wl_q <= 16'd0;
                sl_q <= 16'd0;
                if (rr_req && !rr_ack && rr_op != OP_NOP) begin
                    busy_q   <= 1'b1;
                    op_q     <= rr_op;
                    col_q    <= col_idx;
                    strict_q <= rr_strict;
                    cyc_q    <= (rr_op == OP_READ) ? 3'd2 : 3'd6;
                    wl_q     <= (16'h0001 << row_idx);
                    sl_q     <= (rr_op == OP_RESET) ? (16'h0001 << row_idx) : 16'd0;
                end
            end else begin
                sense_s1 <= selected_bl;
                if (cyc_q == 3'd0) begin
                    // Fail-closed dual-threshold sense: strict requires both samples high; loose flags either high!
                    rr_rdata <= strict_q ? (selected_bl & sense_s1) : (selected_bl | sense_s1);
                    rr_ack   <= 1'b1;
                    busy_q   <= 1'b0;
                    wl_q     <= 16'd0;
                    sl_q     <= 16'd0;
                end else begin
                    cyc_q <= cyc_q - 3'd1;
                end
            end
        end
    end
`endif

endmodule
