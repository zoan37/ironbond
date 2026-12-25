// ============================================================================
// IronSE-04 Experiment — 3rd-Order (d=3, 4-Share) Glitch-Extended Ascon-p[320]
// ============================================================================
// Implements NIST SP 800-232 Ascon-p[320] (configurable 12 or 8 rounds)
// over 4 Boolean shares (s0^s1^s2^s3 = state) using ONLY FIVE d=3 DOM-Indep
// glitch-extended AND gadgets (bit-sliced 1 slice/cycle -> 30 random bits/cyc!).
//
// Security Properties:
//   - 3rd-order (d=3, 4-share) glitch-extended side-channel masking!
//   - ZERO modular addition / carry chains (nonlinear algebraic degree = 2, depth = 1!)
//   - Supports full 256-bit Post-Quantum Sponge (Ascon-Hash256 / Ascon-XOF256 /
//     Ascon-KMAC256 with c=256, r=64) -> >= 128-bit quantum security!
//   - Latency: 12 rounds * 66 cycles/round = 792 cycles (31.7 us @ 25 MHz!)
// ============================================================================
`timescale 1ns / 1ps

module ironse04_ascon_d3 (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         start,        // pulse to start permutation
    input  wire [3:0]   num_rounds,   // 4'd12 (p^12) or 4'd8 (p^8)
    input  wire         load_state,   // load 4-share 320-bit state
    input  wire [319:0] in_s0, in_s1, in_s2, in_s3,
    input  wire [29:0]  rnd_30b,      // 5 * 6 = 30 fresh random bits/cycle
    output wire         busy,
    output reg          done,
    output wire [319:0] out_s0, out_s1, out_s2, out_s3
);
    // 4-share 320-bit Ascon state: 5 x 64-bit words x 4 shares = 1,280 FFs!
    // Word layout: state[319:256]=x0, [255:192]=x1, [191:128]=x2, [127:64]=x3, [63:0]=x4
    reg [63:0] x0_s0, x1_s0, x2_s0, x3_s0, x4_s0;
    reg [63:0] x0_s1, x1_s1, x2_s1, x3_s1, x4_s1;
    reg [63:0] x0_s2, x1_s2, x2_s2, x3_s2, x4_s2;
    reg [63:0] x0_s3, x1_s3, x2_s3, x3_s3, x4_s3;

    assign out_s0 = {x0_s0, x1_s0, x2_s0, x3_s0, x4_s0};
    assign out_s1 = {x0_s1, x1_s1, x2_s1, x3_s1, x4_s1};
    assign out_s2 = {x0_s2, x1_s2, x2_s2, x3_s2, x4_s2};
    assign out_s3 = {x0_s3, x1_s3, x2_s3, x3_s3, x4_s3};

    // FSM: IDLE -> SBOX (65 cycles: 64 feeds + 1 drain) -> DIFF (1 cycle)
    localparam [1:0] ST_IDLE = 2'd0,
                     ST_SBOX = 2'd1,
                     ST_DIFF = 2'd2;

    reg [1:0] fsm;
    reg [3:0] rnd_idx;     // 0 .. num_rounds-1
    reg [3:0] rnd_total;
    reg [6:0] bit_cnt;     // 0 .. 64 (0..63 feed DOM, 1..64 write back!)

    assign busy = (fsm != ST_IDLE);

    // NIST SP 800-232 Ascon round constants: c_r = {4'(15-i), 4'(i)} for i = (12 - num_rounds) + rnd_idx
    wire [3:0] rc_step = (4'd12 - rnd_total) + rnd_idx;
    wire [7:0] rc_byte = {4'hF - rc_step, rc_step};

    // Current LSB bit slice (bit 0 of each 64-bit word; words rotate right by 1 each cycle!)
    // On bit_cnt < 8, XOR round constant bit into x2_s0[0] ONLY (share 0, domain-isolated!)
    wire rc_bit = (bit_cnt < 7'd8) ? rc_byte[bit_cnt[2:0]] : 1'b0;

    // Pre-XOR of Ascon S-box on LSB slice (purely linear, domain-isolated per share!)
    wire p0_s0 = x0_s0[0] ^ x4_s0[0];
    wire p1_s0 = x1_s0[0];
    wire p2_s0 = (x2_s0[0] ^ rc_bit) ^ x1_s0[0];
    wire p3_s0 = x3_s0[0];
    wire p4_s0 = x4_s0[0] ^ x3_s0[0];

    wire p0_s1 = x0_s1[0] ^ x4_s1[0];
    wire p1_s1 = x1_s1[0];
    wire p2_s1 = x2_s1[0] ^ x1_s1[0];
    wire p3_s1 = x3_s1[0];
    wire p4_s1 = x4_s1[0] ^ x3_s1[0];

    wire p0_s2 = x0_s2[0] ^ x4_s2[0];
    wire p1_s2 = x1_s2[0];
    wire p2_s2 = x2_s2[0] ^ x1_s2[0];
    wire p3_s2 = x3_s2[0];
    wire p4_s2 = x4_s2[0] ^ x3_s2[0];

    wire p0_s3 = x0_s3[0] ^ x4_s3[0];
    wire p1_s3 = x1_s3[0];
    wire p2_s3 = x2_s3[0] ^ x1_s3[0];
    wire p3_s3 = x3_s3[0];
    wire p4_s3 = x4_s3[0] ^ x3_s3[0];

    // 5 parallel d=3 DOM-Indep ANDs: t_i = (~p_i) & p_{(i+1)%5}
    // Note: inverting p_i flips ONLY share 0 (~p_i_s0); shares 1,2,3 stay untouched!
    wire dom_en = (fsm == ST_SBOX) && (bit_cnt < 7'd64);
    wire [4:0] a_s0 = {~p4_s0, ~p3_s0, ~p2_s0, ~p1_s0, ~p0_s0};
    wire [4:0] a_s1 = { p4_s1,  p3_s1,  p2_s1,  p1_s1,  p0_s1};
    wire [4:0] a_s2 = { p4_s2,  p3_s2,  p2_s2,  p1_s2,  p0_s2};
    wire [4:0] a_s3 = { p4_s3,  p3_s3,  p2_s3,  p1_s3,  p0_s3};

    wire [4:0] b_s0 = { p0_s0,  p4_s0,  p3_s0,  p2_s0,  p1_s0};
    wire [4:0] b_s1 = { p0_s1,  p4_s1,  p3_s1,  p2_s1,  p1_s1};
    wire [4:0] b_s2 = { p0_s2,  p4_s2,  p3_s2,  p2_s2,  p1_s2};
    wire [4:0] b_s3 = { p0_s3,  p4_s3,  p3_s3,  p2_s3,  p1_s3};

    wire [4:0] t_s0, t_s1, t_s2, t_s3;
    ironse04_dom_and_d3 #(.W(5)) u_dom_sbox (
        .clk(clk), .rst_n(rst_n), .en(dom_en),
        .a0(a_s0), .a1(a_s1), .a2(a_s2), .a3(a_s3),
        .b0(b_s0), .b1(b_s1), .b2(b_s2), .b3(b_s3),
        .rnd(rnd_30b),
        .c0(t_s0), .c1(t_s1), .c2(t_s2), .c3(t_s3)
    );

    // 1-cycle pipeline delay of pre-XOR bits (domain-isolated!) to align with DOM output
    reg [4:0] pd_s0, pd_s1, pd_s2, pd_s3;

    // Chi combine + Post-XOR (strictly domain-isolated per share!)
    // u_i = p_i ^ t_{(i+1)%5}
    wire [4:0] u_s0 = pd_s0 ^ {t_s0[0], t_s0[4:1]};
    wire [4:0] u_s1 = pd_s1 ^ {t_s1[0], t_s1[4:1]};
    wire [4:0] u_s2 = pd_s2 ^ {t_s2[0], t_s2[4:1]};
    wire [4:0] u_s3 = pd_s3 ^ {t_s3[0], t_s3[4:1]};

    // Post-XOR: y1^=y0, y0^=y4, y3^=y2, y2=~y2 (invert share 0 ONLY!)
    wire [4:0] y_s0 = {u_s0[4], u_s0[3] ^ u_s0[2], ~u_s0[2], u_s0[1] ^ u_s0[0], u_s0[0] ^ u_s0[4]};
    wire [4:0] y_s1 = {u_s1[4], u_s1[3] ^ u_s1[2],  u_s1[2], u_s1[1] ^ u_s1[0], u_s1[0] ^ u_s1[4]};
    wire [4:0] y_s2 = {u_s2[4], u_s2[3] ^ u_s2[2],  u_s2[2], u_s2[1] ^ u_s2[0], u_s2[0] ^ u_s2[4]};
    wire [4:0] y_s3 = {u_s3[4], u_s3[3] ^ u_s3[2],  u_s3[2], u_s3[1] ^ u_s3[0], u_s3[0] ^ u_s3[4]};

    // Rotate-right helper for 64-bit linear diffusion layer p_L
    function [63:0] ror64;
        input [63:0] v;
        input integer sh;
        begin
            ror64 = (v >> sh) | (v << (64 - sh));
        end
    endfunction

    always @(posedge clk) begin
        if (!rst_n) begin
            fsm <= ST_IDLE; done <= 1'b0; rnd_idx <= 4'd0; rnd_total <= 4'd12; bit_cnt <= 7'd0;
            pd_s0 <= 5'd0; pd_s1 <= 5'd0; pd_s2 <= 5'd0; pd_s3 <= 5'd0;
            x0_s0 <= 64'd0; x1_s0 <= 64'd0; x2_s0 <= 64'd0; x3_s0 <= 64'd0; x4_s0 <= 64'd0;
            x0_s1 <= 64'd0; x1_s1 <= 64'd0; x2_s1 <= 64'd0; x3_s1 <= 64'd0; x4_s1 <= 64'd0;
            x0_s2 <= 64'd0; x1_s2 <= 64'd0; x2_s2 <= 64'd0; x3_s2 <= 64'd0; x4_s2 <= 64'd0;
            x0_s3 <= 64'd0; x1_s3 <= 64'd0; x2_s3 <= 64'd0; x3_s3 <= 64'd0; x4_s3 <= 64'd0;
        end else begin
            done <= 1'b0;
            if (load_state && fsm == ST_IDLE) begin
                {x0_s0, x1_s0, x2_s0, x3_s0, x4_s0} <= in_s0;
                {x0_s1, x1_s1, x2_s1, x3_s1, x4_s1} <= in_s1;
                {x0_s2, x1_s2, x2_s2, x3_s2, x4_s2} <= in_s2;
                {x0_s3, x1_s3, x2_s3, x3_s3, x4_s3} <= in_s3;
            end
            case (fsm)
                ST_IDLE: begin
                    if (start) begin
                        rnd_idx   <= 4'd0;
                        rnd_total <= (num_rounds == 4'd0) ? 4'd12 : num_rounds;
                        bit_cnt   <= 7'd0;
                        fsm       <= ST_SBOX;
                    end
                end

                ST_SBOX: begin
                    // Stage 1: capture pre-XOR slice and shift state right by 1 (cycles 0..63)
                    if (bit_cnt < 7'd64) begin
                        pd_s0 <= {p4_s0, p3_s0, p2_s0, p1_s0, p0_s0};
                        pd_s1 <= {p4_s1, p3_s1, p2_s1, p1_s1, p0_s1};
                        pd_s2 <= {p4_s2, p3_s2, p2_s2, p1_s2, p0_s2};
                        pd_s3 <= {p4_s3, p3_s3, p2_s3, p1_s3, p0_s3};
                        // Shift right; on cycle 0 MSB gets dummy 0 (overwritten on cycle 64!)
                        // On cycles 1..63 MSB gets previous slice's y_s* result!
                        x0_s0 <= {(bit_cnt > 7'd0) ? y_s0[0] : 1'b0, x0_s0[63:1]};
                        x1_s0 <= {(bit_cnt > 7'd0) ? y_s0[1] : 1'b0, x1_s0[63:1]};
                        x2_s0 <= {(bit_cnt > 7'd0) ? y_s0[2] : 1'b0, x2_s0[63:1]};
                        x3_s0 <= {(bit_cnt > 7'd0) ? y_s0[3] : 1'b0, x3_s0[63:1]};
                        x4_s0 <= {(bit_cnt > 7'd0) ? y_s0[4] : 1'b0, x4_s0[63:1]};

                        x0_s1 <= {(bit_cnt > 7'd0) ? y_s1[0] : 1'b0, x0_s1[63:1]};
                        x1_s1 <= {(bit_cnt > 7'd0) ? y_s1[1] : 1'b0, x1_s1[63:1]};
                        x2_s1 <= {(bit_cnt > 7'd0) ? y_s1[2] : 1'b0, x2_s1[63:1]};
                        x3_s1 <= {(bit_cnt > 7'd0) ? y_s1[3] : 1'b0, x3_s1[63:1]};
                        x4_s1 <= {(bit_cnt > 7'd0) ? y_s1[4] : 1'b0, x4_s1[63:1]};

                        x0_s2 <= {(bit_cnt > 7'd0) ? y_s2[0] : 1'b0, x0_s2[63:1]};
                        x1_s2 <= {(bit_cnt > 7'd0) ? y_s2[1] : 1'b0, x1_s2[63:1]};
                        x2_s2 <= {(bit_cnt > 7'd0) ? y_s2[2] : 1'b0, x2_s2[63:1]};
                        x3_s2 <= {(bit_cnt > 7'd0) ? y_s2[3] : 1'b0, x3_s2[63:1]};
                        x4_s2 <= {(bit_cnt > 7'd0) ? y_s2[4] : 1'b0, x4_s2[63:1]};

                        x0_s3 <= {(bit_cnt > 7'd0) ? y_s3[0] : 1'b0, x0_s3[63:1]};
                        x1_s3 <= {(bit_cnt > 7'd0) ? y_s3[1] : 1'b0, x1_s3[63:1]};
                        x2_s3 <= {(bit_cnt > 7'd0) ? y_s3[2] : 1'b0, x2_s3[63:1]};
                        x3_s3 <= {(bit_cnt > 7'd0) ? y_s3[3] : 1'b0, x3_s3[63:1]};
                        x4_s3 <= {(bit_cnt > 7'd0) ? y_s3[4] : 1'b0, x4_s3[63:1]};
                        bit_cnt <= bit_cnt + 7'd1;
                    end else begin
                        // Cycle 64: drain final slice 63 into bit 63 (now bit 0..63 are exact!)
                        x0_s0 <= {y_s0[0], x0_s0[63:1]}; x1_s0 <= {y_s0[1], x1_s0[63:1]};
                        x2_s0 <= {y_s0[2], x2_s0[63:1]}; x3_s0 <= {y_s0[3], x3_s0[63:1]}; x4_s0 <= {y_s0[4], x4_s0[63:1]};

                        x0_s1 <= {y_s1[0], x0_s1[63:1]}; x1_s1 <= {y_s1[1], x1_s1[63:1]};
                        x2_s1 <= {y_s1[2], x2_s1[63:1]}; x3_s1 <= {y_s1[3], x3_s1[63:1]}; x4_s1 <= {y_s1[4], x4_s1[63:1]};

                        x0_s2 <= {y_s2[0], x0_s2[63:1]}; x1_s2 <= {y_s2[1], x1_s2[63:1]};
                        x2_s2 <= {y_s2[2], x2_s2[63:1]}; x3_s2 <= {y_s2[3], x3_s2[63:1]}; x4_s2 <= {y_s2[4], x4_s2[63:1]};

                        x0_s3 <= {y_s3[0], x0_s3[63:1]}; x1_s3 <= {y_s3[1], x1_s3[63:1]};
                        x2_s3 <= {y_s3[2], x2_s3[63:1]}; x3_s3 <= {y_s3[3], x3_s3[63:1]}; x4_s3 <= {y_s3[4], x4_s3[63:1]};
                        fsm <= ST_DIFF;
                    end
                end

                ST_DIFF: begin
                    // Purely linear, domain-isolated diffusion layer p_L on each share independently!
                    x0_s0 <= x0_s0 ^ ror64(x0_s0, 19) ^ ror64(x0_s0, 28);
                    x1_s0 <= x1_s0 ^ ror64(x1_s0, 61) ^ ror64(x1_s0, 39);
                    x2_s0 <= x2_s0 ^ ror64(x2_s0,  1) ^ ror64(x2_s0,  6);
                    x3_s0 <= x3_s0 ^ ror64(x3_s0, 10) ^ ror64(x3_s0, 17);
                    x4_s0 <= x4_s0 ^ ror64(x4_s0,  7) ^ ror64(x4_s0, 41);

                    x0_s1 <= x0_s1 ^ ror64(x0_s1, 19) ^ ror64(x0_s1, 28);
                    x1_s1 <= x1_s1 ^ ror64(x1_s1, 61) ^ ror64(x1_s1, 39);
                    x2_s1 <= x2_s1 ^ ror64(x2_s1,  1) ^ ror64(x2_s1,  6);
                    x3_s1 <= x3_s1 ^ ror64(x3_s1, 10) ^ ror64(x3_s1, 17);
                    x4_s1 <= x4_s1 ^ ror64(x4_s1,  7) ^ ror64(x4_s1, 41);

                    x0_s2 <= x0_s2 ^ ror64(x0_s2, 19) ^ ror64(x0_s2, 28);
                    x1_s2 <= x1_s2 ^ ror64(x1_s2, 61) ^ ror64(x1_s2, 39);
                    x2_s2 <= x2_s2 ^ ror64(x2_s2,  1) ^ ror64(x2_s2,  6);
                    x3_s2 <= x3_s2 ^ ror64(x3_s2, 10) ^ ror64(x3_s2, 17);
                    x4_s2 <= x4_s2 ^ ror64(x4_s2,  7) ^ ror64(x4_s2, 41);

                    x0_s3 <= x0_s3 ^ ror64(x0_s3, 19) ^ ror64(x0_s3, 28);
                    x1_s3 <= x1_s3 ^ ror64(x1_s3, 61) ^ ror64(x1_s3, 39);
                    x2_s3 <= x2_s3 ^ ror64(x2_s3,  1) ^ ror64(x2_s3,  6);
                    x3_s3 <= x3_s3 ^ ror64(x3_s3, 10) ^ ror64(x3_s3, 17);
                    x4_s3 <= x4_s3 ^ ror64(x4_s3,  7) ^ ror64(x4_s3, 41);

                    if (rnd_idx + 4'd1 >= rnd_total) begin
                        done <= 1'b1;
                        fsm  <= ST_IDLE;
                    end else begin
                        rnd_idx <= rnd_idx + 4'd1;
                        bit_cnt <= 7'd0;
                        fsm     <= ST_SBOX;
                    end
                end

                default: fsm <= ST_IDLE;
            endcase
        end
    end
endmodule
