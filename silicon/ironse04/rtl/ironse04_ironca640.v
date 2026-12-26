// ============================================================================
// IronCA-640: Zero-Global-Wire Strictly Local 2D Torus Cellular Automaton Core
//             (Inspired by `collatz-lean` Modules #203-#205!)
// ============================================================================
// Synthesizable `sky130B` RTL implementing our 16-round zero-global-wire
// 8x16 2D Manhattan torus of 128 local 5-bit Gold APN/AB S-box cells where
// EVERY physical interconnect wire has Manhattan distance <= 1 cell!
//   - Zero global `Theta` parity broadcast bus!
//   - Zero long-range `Rho`/`Sigma` cross-chip diagonal wires!
//   - 1 round/cycle -> 16 cycles per full 640-bit permutation!
// ============================================================================
`timescale 1ns / 1ps

module ironse04_ironca640 (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         start,
    input  wire [639:0] state_in,   // Packed 128 cells x 5 bits: cell(r,c) at [(r*16+c)*5 +: 5]
    output reg          busy,
    output reg          done,
    output wire [639:0] state_out
);

    reg [4:0] cell_q [0:7][0:15];
    reg [3:0] rnd_q;

    // Pack output
    genvar gr, gc;
    generate
        for (gr = 0; gr < 8; gr = gr + 1) begin : g_pack_r
            for (gc = 0; gc < 16; gc = gc + 1) begin : g_pack_c
                assign state_out[((gr * 16 + gc) * 5) +: 5] = cell_q[gr][gc];
            end
        end
    endgenerate

    // Exact 7-AND Gold APN/AB S-box matching ironca640.h & IronCATheorems.lean!
    function [4:0] sbox5;
        input [4:0] x;
        reg c0, c1, c2, c3, c4, c02, c01, c13;
        reg a0, a1, a2, a3, a4, a5, a6;
        reg s0, s1, s2, s3, s4;
        begin
            c0 = x[0]; c1 = x[1]; c2 = x[2]; c3 = x[3]; c4 = x[4];
            c02 = c0 ^ c2; c01 = c0 ^ c1; c13 = c1 ^ c3;
            a0 = c0 & c1;
            a1 = c0 & c4;
            a2 = c02 & (c01 ^ c3);
            a3 = (c1 ^ c2) & c13;
            a4 = (c01 ^ c2) & (c01 ^ c3 ^ c4);
            a5 = c3 & (c0 ^ c4);
            a6 = (c02 ^ c3) & (c02 ^ c4);
            s0 = ~(c01 ^ a3 ^ a1);
            s1 = c2 ^ c3 ^ c4 ^ a0 ^ a5;
            s2 = ~(c4 ^ c2 ^ a2 ^ a6);
            s3 = c13 ^ c4 ^ c0 ^ a6 ^ a5;
            s4 = ~(c3 ^ c01 ^ a4 ^ a5);
            sbox5 = {s4, s3, s2, s1, s0};
        end
    endfunction

    function [4:0] rot5_1; input [4:0] v; begin rot5_1 = {v[3:0], v[4]}; end endfunction
    function [4:0] rot5_2; input [4:0] v; begin rot5_2 = {v[2:0], v[4:3]}; end endfunction
    function [4:0] rot5_3; input [4:0] v; begin rot5_3 = {v[1:0], v[4:2]}; end endfunction
    function [4:0] rot5_4; input [4:0] v; begin rot5_4 = {v[0], v[4:1]}; end endfunction

    function [4:0] cell_rc;
        input [3:0] rnd;
        input [2:0] r;
        input [3:0] c;
        reg [11:0] v;
        begin
            v = ({8'd0, rnd} + 12'd1) * 12'd29 + {9'd0, r} * 12'd11 + {8'd0, c} * 12'd7 + 12'd13;
            cell_rc = v[4:0] ^ v[9:5];
        end
    endfunction

    // Combinational 1-round strictly local radius-1 cellular automaton datapath!
    wire [4:0] sb   [0:7][0:15];
    wire [4:0] h_ev [0:7][0:15];
    wire [4:0] h_od [0:7][0:15];
    wire [4:0] v_ev [0:7][0:15];
    wire [4:0] v_od [0:7][0:15];
    wire [4:0] nxt  [0:7][0:15];

    generate
        for (gr = 0; gr < 8; gr = gr + 1) begin : g_r
            for (gc = 0; gc < 16; gc = gc + 1) begin : g_c
                // Step 1: Local Gold APN S-box + cell-unique round constant
                assign sb[gr][gc] = sbox5(cell_q[gr][gc] ^ cell_rc(rnd_q, gr[2:0], gc[3:0]));

                // Step 2a: Horizontal even-col Feistel shear (radius-1 East wire ONLY!)
                if ((gc % 2) == 0) begin : g_hev
                    assign h_ev[gr][gc] = sb[gr][gc] ^ rot5_1(sb[gr][(gc + 1) % 16]);
                end else begin : g_hodd_pass
                    assign h_ev[gr][gc] = sb[gr][gc];
                end

                // Step 2b: Horizontal odd-col Feistel shear (radius-1 East wire ONLY!)
                if ((gc % 2) == 1) begin : g_hod
                    assign h_od[gr][gc] = h_ev[gr][gc] ^ rot5_2(h_ev[gr][(gc + 1) % 16]);
                end else begin : g_hev_pass
                    assign h_od[gr][gc] = h_ev[gr][gc];
                end

                // Step 3a: Vertical even-row Feistel shear (radius-1 South wire ONLY!)
                if ((gr % 2) == 0) begin : g_vev
                    assign v_ev[gr][gc] = h_od[gr][gc] ^ rot5_3(h_od[(gr + 1) % 8][gc]);
                end else begin : g_vodd_pass
                    assign v_ev[gr][gc] = h_od[gr][gc];
                end

                // Step 3b: Vertical odd-row Feistel shear (radius-1 South wire ONLY!)
                if ((gr % 2) == 1) begin : g_vod
                    assign v_od[gr][gc] = v_ev[gr][gc] ^ rot5_4(v_ev[(gr + 1) % 8][gc]);
                end else begin : g_vev_pass
                    assign v_od[gr][gc] = v_ev[gr][gc];
                end

                // Step 4: Radius-1 4-Direction Manhattan Lane Hop
                assign nxt[gr][gc] = {
                    v_od[(gr + 1) % 8][gc][4],
                    v_od[gr][(gc + 1) % 16][3],
                    v_od[(gr + 7) % 8][gc][2],
                    v_od[gr][(gc + 15) % 16][1],
                    v_od[gr][gc][0]
                };
            end
        end
    endgenerate

    integer ir, ic;
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            busy  <= 1'b0;
            done  <= 1'b0;
            rnd_q <= 4'd0;
            for (ir = 0; ir < 8; ir = ir + 1)
                for (ic = 0; ic < 16; ic = ic + 1)
                    cell_q[ir][ic] <= 5'd0;
        end else begin
            done <= 1'b0;
            if (start && !busy) begin
                for (ir = 0; ir < 8; ir = ir + 1)
                    for (ic = 0; ic < 16; ic = ic + 1)
                        cell_q[ir][ic] <= state_in[((ir * 16 + ic) * 5) +: 5];
                rnd_q <= 4'd0;
                busy  <= 1'b1;
            end else if (busy) begin
                for (ir = 0; ir < 8; ir = ir + 1)
                    for (ic = 0; ic < 16; ic = ic + 1)
                        cell_q[ir][ic] <= nxt[ir][ic];
                if (rnd_q == 4'd15) begin
                    busy <= 1'b0;
                    done <= 1'b1;
                end else begin
                    rnd_q <= rnd_q + 4'd1;
                end
            end
        end
    end

endmodule
