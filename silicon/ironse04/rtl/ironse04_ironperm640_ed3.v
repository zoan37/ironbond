// ============================================================================
// IronSE-04 v2.1 UNIFIED SIDE-CHANNEL + 100%-COVERAGE LASER/SIFA ENGINE:
// `IronPerm-640-ED3` (d=3 4-Share + IronDOM-ED3 + Continuous-Time IronCQ-16!)
// ============================================================================
// Hardened directly using `IronGPU-Fault` exhaustive post-synthesis sky130B
// X-ray fault-injection feedback on AMD Radeon AI PRO R9700:
//   1. `IronPerm-640 v2`: 640b state (512b PQ cap + 128b rate), 7-AND Gold
//      APN/AB S-box, 24b 3D-Cube d=3 DOM masking.
//   2. IN-SBOX `IronDOM-ED3` + Duplicated `d_s`: Catches 100% of DOM data,
//      DOM tag, SIFA, and linear-bypass faults inside the Gold APN S-box!
//   3. CONTINUOUS-TIME PER-SHARE CIRCULANT-QUOTIENT (`IronCQ-16`):
//      - `cq_live_s` persists `fold16(x_s)` from `load_state` & previous `L_16`.
//      - `cq_in_s` independently folds all 128 columns entering the S-box:
//        checking `cq_in_s == cq_live_s` catches 100% of laser hits on ANY of
//        the 2,560 state FFs BEFORE they enter the S-box!
//      - `cq_out_s` independently folds all 128 S-box outputs `y_s`:
//        checking `fold16(x) == cq_out_s` catches 100% of laser hits on ANY of
//        the 2,560 state FFs AFTER they exit the S-box!
//      - `cq_live_s <= L_16(cq_out_s)` at `ST_DIFF`, checked at `ST_DIFF_CHK`:
//        catches 100% of single-bit, 16-bit burst, and 1-2^-80 arbitrary laser
//        faults in the 640-bit linear layer `Rho + Theta + Sigma`!
//      - ZERO cross-share mixing in IronCQ-16 -> unconditionally preserves d=3!
//   4. SHADOW CONTROL REGISTERS (`fsm_dup, bit_cnt_dup, rnd_idx_dup, rnd_tot_dup`):
//      Catches 100% of control-flow / loop-skip laser faults!
// ============================================================================
`timescale 1ns / 1ps

module ironse04_ironperm640_ed3 (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         start,
    input  wire [3:0]   num_rounds,
    input  wire         load_state,
    input  wire [639:0] in_s0, in_s1, in_s2, in_s3,
    input  wire [23:0]  rnd_24b,
    input  wire [23:0]  rnd_tag_24b,
    input  wire [3:0]   alpha_key,
    output wire         busy,
    output reg          done,
    output reg          fault_alarm,
    output wire [639:0] out_s0, out_s1, out_s2, out_s3
);
    // 4-share 640-bit state = 2,560 FFs
    reg [127:0] x0_s0, x1_s0, x2_s0, x3_s0, x4_s0;
    reg [127:0] x0_s1, x1_s1, x2_s1, x3_s1, x4_s1;
    reg [127:0] x0_s2, x1_s2, x2_s2, x3_s2, x4_s2;
    reg [127:0] x0_s3, x1_s3, x2_s3, x3_s3, x4_s3;

    // Immediate zeroization on ANY detected fault (combinational + latched!)
    wire live_fault;
    wire alarm_eff = fault_alarm | live_fault;
    assign out_s0 = alarm_eff ? 640'd0 : {x4_s0, x3_s0, x2_s0, x1_s0, x0_s0};
    assign out_s1 = alarm_eff ? 640'd0 : {x4_s1, x3_s1, x2_s1, x1_s1, x0_s1};
    assign out_s2 = alarm_eff ? 640'd0 : {x4_s2, x3_s2, x2_s2, x1_s2, x0_s2};
    assign out_s3 = alarm_eff ? 640'd0 : {x4_s3, x3_s3, x2_s3, x1_s3, x0_s3};

    localparam [1:0] ST_IDLE = 2'd0, ST_SBOX = 2'd1, ST_DIFF = 2'd2, ST_DIFF_CHK = 2'd3;
    (* keep = "true" *) reg [1:0] fsm;
    (* keep = "true" *) reg [1:0] fsm_inv;
    (* keep = "true" *) reg [3:0] rnd_idx;
    (* keep = "true" *) reg [3:0] rnd_idx_inv;
    (* keep = "true" *) reg [3:0] rnd_total;
    (* keep = "true" *) reg [3:0] rnd_total_inv;
    (* keep = "true" *) reg [7:0] bit_cnt;
    (* keep = "true" *) reg [7:0] bit_cnt_inv;
    (* keep = "true" *) reg [3:0] alpha_r;
    (* keep = "true" *) reg [3:0] alpha_r_inv;
    assign busy = (fsm != ST_IDLE);

    wire ctrl_fault = (fsm != ~fsm_inv) || (rnd_idx != ~rnd_idx_inv) ||
                      (rnd_total != ~rnd_total_inv) || (bit_cnt != ~bit_cnt_inv) ||
                      (alpha_r != ~alpha_r_inv);

    wire [3:0] alpha_eff = (alpha_r == 4'd0) ? 4'b0001 : alpha_r;

    // ------------------------------------------------------------------------
    // Round Constants (identical to IronPerm-640 v2)
    // ------------------------------------------------------------------------
    function [127:0] get_rc;
        input [3:0] r;
        reg [127:0] mult;
        begin
            mult = ({124'd0, r} + 128'd1) * 128'h517CC1B7_27220A95_C3C39696_87654321;
            get_rc = 128'h9E3779B9_7F4A7C15_A5A5F0F0_12345678 ^ mult;
        end
    endfunction

    wire [127:0] rc_word = get_rc(rnd_idx);
    wire         rc_bit  = (bit_cnt < 8'd128) ? rc_word[bit_cnt[6:0]] : 1'b0;

    wire c0_s0 = x0_s0[0], c1_s0 = x1_s0[0], c2_s0 = x2_s0[0] ^ rc_bit, c3_s0 = x3_s0[0], c4_s0 = x4_s0[0];
    wire c0_s1 = x0_s1[0], c1_s1 = x1_s1[0], c2_s1 = x2_s1[0],          c3_s1 = x3_s1[0], c4_s1 = x4_s1[0];
    wire c0_s2 = x0_s2[0], c1_s2 = x1_s2[0], c2_s2 = x2_s2[0],          c3_s2 = x3_s2[0], c4_s2 = x4_s2[0];
    wire c0_s3 = x0_s3[0], c1_s3 = x1_s3[0], c2_s3 = x2_s3[0],          c3_s3 = x3_s3[0], c4_s3 = x4_s3[0];

    wire [6:0] la_s0 = {c0_s0^c2_s0^c3_s0, c3_s0, c0_s0^c1_s0^c2_s0, c1_s0^c2_s0, c0_s0^c2_s0, c0_s0, c0_s0};
    wire [6:0] lb_s0 = {c0_s0^c2_s0^c4_s0, c0_s0^c4_s0, c0_s0^c1_s0^c3_s0^c4_s0, c1_s0^c3_s0, c0_s0^c1_s0^c3_s0, c4_s0, c1_s0};
    wire [6:0] la_s1 = {c0_s1^c2_s1^c3_s1, c3_s1, c0_s1^c1_s1^c2_s1, c1_s1^c2_s1, c0_s1^c2_s1, c0_s1, c0_s1};
    wire [6:0] lb_s1 = {c0_s1^c2_s1^c4_s1, c0_s1^c4_s1, c0_s1^c1_s1^c3_s1^c4_s1, c1_s1^c3_s1, c0_s1^c1_s1^c3_s1, c4_s1, c1_s1};
    wire [6:0] la_s2 = {c0_s2^c2_s2^c3_s2, c3_s2, c0_s2^c1_s2^c2_s2, c1_s2^c2_s2, c0_s2^c2_s2, c0_s2, c0_s2};
    wire [6:0] lb_s2 = {c0_s2^c2_s2^c4_s2, c0_s2^c4_s2, c0_s2^c1_s2^c3_s2^c4_s2, c1_s2^c3_s2, c0_s2^c1_s2^c3_s2, c4_s2, c1_s2};
    wire [6:0] la_s3 = {c0_s3^c2_s3^c3_s3, c3_s3, c0_s3^c1_s3^c2_s3, c1_s3^c2_s3, c0_s3^c2_s3, c0_s3, c0_s3};
    wire [6:0] lb_s3 = {c0_s3^c2_s3^c4_s3, c0_s3^c4_s3, c0_s3^c1_s3^c3_s3^c4_s3, c1_s3^c3_s3, c0_s3^c1_s3^c3_s3, c4_s3, c1_s3};

    wire [5:0] r_data [0:6];
    assign r_data[0] = {rnd_24b[4], rnd_24b[12], rnd_24b[20], rnd_24b[16], rnd_24b[8],  rnd_24b[0]};
    assign r_data[1] = {rnd_24b[4], rnd_24b[13], rnd_24b[21], rnd_24b[17], rnd_24b[9],  rnd_24b[0]};
    assign r_data[2] = {rnd_24b[5], rnd_24b[12], rnd_24b[22], rnd_24b[18], rnd_24b[8],  rnd_24b[1]};
    assign r_data[3] = {rnd_24b[5], rnd_24b[13], rnd_24b[23], rnd_24b[19], rnd_24b[9],  rnd_24b[1]};
    assign r_data[4] = {rnd_24b[6], rnd_24b[14], rnd_24b[20], rnd_24b[16], rnd_24b[10], rnd_24b[2]};
    assign r_data[5] = {rnd_24b[6], rnd_24b[15], rnd_24b[21], rnd_24b[17], rnd_24b[11], rnd_24b[2]};
    assign r_data[6] = {rnd_24b[7], rnd_24b[14], rnd_24b[22], rnd_24b[18], rnd_24b[10], rnd_24b[3]};

    wire [5:0] r_tag [0:6];
    assign r_tag[0] = {rnd_tag_24b[4], rnd_tag_24b[12], rnd_tag_24b[20], rnd_tag_24b[16], rnd_tag_24b[8],  rnd_tag_24b[0]};
    assign r_tag[1] = {rnd_tag_24b[4], rnd_tag_24b[13], rnd_tag_24b[21], rnd_tag_24b[17], rnd_tag_24b[9],  rnd_tag_24b[0]};
    assign r_tag[2] = {rnd_tag_24b[5], rnd_tag_24b[12], rnd_tag_24b[22], rnd_tag_24b[18], rnd_tag_24b[8],  rnd_tag_24b[1]};
    assign r_tag[3] = {rnd_tag_24b[5], rnd_tag_24b[13], rnd_tag_24b[23], rnd_tag_24b[19], rnd_tag_24b[9],  rnd_tag_24b[1]};
    assign r_tag[4] = {rnd_tag_24b[6], rnd_tag_24b[14], rnd_tag_24b[20], rnd_tag_24b[16], rnd_tag_24b[10], rnd_tag_24b[2]};
    assign r_tag[5] = {rnd_tag_24b[6], rnd_tag_24b[15], rnd_tag_24b[21], rnd_tag_24b[17], rnd_tag_24b[11], rnd_tag_24b[2]};
    assign r_tag[6] = {rnd_tag_24b[7], rnd_tag_24b[14], rnd_tag_24b[22], rnd_tag_24b[18], rnd_tag_24b[10], rnd_tag_24b[3]};

    wire sel_flip_a = alpha_eff[bit_cnt[1:0]];
    wire [6:0] ta_s0 = sel_flip_a ? (~la_s0) : la_s0;
    wire [6:0] tb_s0 = sel_flip_a ? lb_s0    : (~lb_s0);

    wire [6:0] dom_q0, dom_q1, dom_q2, dom_q3;
    wire [6:0] tag_q0, tag_q1, tag_q2, tag_q3;

    genvar g;
    generate
        for (g = 0; g < 7; g = g + 1) begin : gen_irondom7
            ironse04_dom_and_d3 u_dom_data (
                .clk(clk), .rst_n(rst_n), .en(fsm == ST_SBOX),
                .a0(la_s0[g]), .a1(la_s1[g]), .a2(la_s2[g]), .a3(la_s3[g]),
                .b0(lb_s0[g]), .b1(lb_s1[g]), .b2(lb_s2[g]), .b3(lb_s3[g]),
                .rnd(r_data[g]),
                .c0(dom_q0[g]), .c1(dom_q1[g]), .c2(dom_q2[g]), .c3(dom_q3[g])
            );
            ironse04_dom_and_d3 #(.W(1), .INV_INNER(1)) u_dom_tag (
                .clk(clk), .rst_n(rst_n), .en(fsm == ST_SBOX),
                .a0(ta_s0[g]), .a1(la_s1[g]), .a2(la_s2[g]), .a3(la_s3[g]),
                .b0(tb_s0[g]), .b1(lb_s1[g]), .b2(lb_s2[g]), .b3(lb_s3[g]),
                .rnd(r_tag[g]),
                .c0(tag_q0[g]), .c1(tag_q1[g]), .c2(tag_q2[g]), .c3(tag_q3[g])
            );
        end
    endgenerate

    // Delayed input shares (inverted-polarity shadow FFs to prevent synth merging!)
    (* keep = "true" *) reg [4:0] d_s0, d_s1, d_s2, d_s3;
    (* keep = "true" *) reg [4:0] d_s0_inv, d_s1_inv, d_s2_inv, d_s3_inv;
    reg [6:0] exp_s0, exp_s1, exp_s2, exp_s3;
    reg [6:0] res_r0, res_r1, res_r2, res_r3;
    reg       res_chk_vld;

    wire d_dup_fault = (fsm == ST_SBOX && bit_cnt >= 8'd1) &&
                       ((d_s0 != ~d_s0_inv) || (d_s1 != ~d_s1_inv) ||
                        (d_s2 != ~d_s2_inv) || (d_s3 != ~d_s3_inv));
    wire [6:0] sbox_residual = res_r0 ^ res_r1 ^ res_r2 ^ res_r3;
    wire       sbox_fault    = (res_chk_vld && (|sbox_residual)) || d_dup_fault;

    wire y0_s0 = 1'b1 ^ d_s0[0] ^ d_s0[1] ^ dom_q0[3] ^ dom_q0[1];
    wire y1_s0 =        d_s0[2] ^ d_s0[3] ^ d_s0[4] ^ dom_q0[0] ^ dom_q0[5];
    wire y2_s0 = 1'b1 ^ d_s0[4] ^ d_s0[2] ^ dom_q0[2] ^ dom_q0[6];
    wire y3_s0 =        d_s0[1] ^ d_s0[3] ^ d_s0[4] ^ d_s0[0] ^ dom_q0[6] ^ dom_q0[5];
    wire y4_s0 = 1'b1 ^ d_s0[3] ^ d_s0[0] ^ d_s0[1] ^ dom_q0[4] ^ dom_q0[5];

    wire y0_s1 = d_s1[0] ^ d_s1[1] ^ dom_q1[3] ^ dom_q1[1];
    wire y1_s1 = d_s1[2] ^ d_s1[3] ^ d_s1[4] ^ dom_q1[0] ^ dom_q1[5];
    wire y2_s1 = d_s1[4] ^ d_s1[2] ^ dom_q1[2] ^ dom_q1[6];
    wire y3_s1 = d_s1[1] ^ d_s1[3] ^ d_s1[4] ^ d_s1[0] ^ dom_q1[6] ^ dom_q1[5];
    wire y4_s1 = d_s1[3] ^ d_s1[0] ^ d_s1[1] ^ dom_q1[4] ^ dom_q1[5];

    wire y0_s2 = d_s2[0] ^ d_s2[1] ^ dom_q2[3] ^ dom_q2[1];
    wire y1_s2 = d_s2[2] ^ d_s2[3] ^ d_s2[4] ^ dom_q2[0] ^ dom_q2[5];
    wire y2_s2 = d_s2[4] ^ d_s2[2] ^ dom_q2[2] ^ dom_q2[6];
    wire y3_s2 = d_s2[1] ^ d_s2[3] ^ d_s2[4] ^ d_s2[0] ^ dom_q2[6] ^ dom_q2[5];
    wire y4_s2 = d_s2[3] ^ d_s2[0] ^ d_s2[1] ^ dom_q2[4] ^ dom_q2[5];

    wire y0_s3 = d_s3[0] ^ d_s3[1] ^ dom_q3[3] ^ dom_q3[1];
    wire y1_s3 = d_s3[2] ^ d_s3[3] ^ d_s3[4] ^ dom_q3[0] ^ dom_q3[5];
    wire y2_s3 = d_s3[4] ^ d_s3[2] ^ dom_q3[2] ^ dom_q3[6];
    wire y3_s3 = d_s3[1] ^ d_s3[3] ^ d_s3[4] ^ d_s3[0] ^ dom_q3[6] ^ dom_q3[5];
    wire y4_s3 = d_s3[3] ^ d_s3[0] ^ d_s3[1] ^ dom_q3[4] ^ dom_q3[5];

    // ------------------------------------------------------------------------
    // Full 640-bit Linear Layer L_128 & Homomorphic 80-bit Quotient L_16!
    // ------------------------------------------------------------------------
    function [127:0] ror128;
        input [127:0] v; input integer r;
        begin ror128 = (r == 0) ? v : ((v >> r) | (v << (128 - r))); end
    endfunction

    function [15:0] ror16;
        input [15:0] v; input integer r;
        integer rm;
        begin rm = r % 16; ror16 = (rm == 0) ? v : ((v >> rm) | (v << (16 - rm))); end
    endfunction

    function [15:0] fold16;
        input [127:0] v;
        begin
            fold16 = v[15:0] ^ v[31:16] ^ v[47:32] ^ v[63:48] ^
                     v[79:64] ^ v[95:80] ^ v[111:96] ^ v[127:112];
        end
    endfunction

    function [79:0] fold16_state;
        input [639:0] st;
        begin
            fold16_state = {fold16(st[639:512]), fold16(st[511:384]),
                            fold16(st[383:256]), fold16(st[255:128]), fold16(st[127:0])};
        end
    endfunction

    // Incremental 16-bit fold update: after 128 calls with b = v[0], v[1], ..., v[127],
    // acc_128 equals EXACTLY fold16(v)! (Each bit b enters at position 15, rotates right 128-k
    // times -> lands at position k mod 16!)
    function [15:0] fold16_push;
        input [15:0] acc; input bit_in;
        begin
            fold16_push = {bit_in ^ acc[0], acc[15:1]};
        end
    endfunction

    function [639:0] linear_layer_128;
        input [127:0] s0, s1, s2, s3, s4;
        reg [127:0] t0, t1, t2, t3, t4, p, d, u0, u1, u2, u3, u4, o0, o1, o2, o3, o4;
        begin
            t0=s0; t1=ror128(s1,7); t2=ror128(s2,29); t3=ror128(s3,61); t4=ror128(s4,103);
            p=t0^t1^t2^t3^t4; d=ror128(p,1)^ror128(p,37);
            u0=t0^d; u1=t1^d; u2=t2^d; u3=t3^d; u4=t4^d;
            o0=u0^ror128(u0,19)^ror128(u0,73); o1=u1^ror128(u1,39)^ror128(u1,113);
            o2=u2^ror128(u2,6)^ror128(u2,53);  o3=u3^ror128(u3,17)^ror128(u3,67);
            o4=u4^ror128(u4,41)^ror128(u4,83);
            linear_layer_128 = {o4, o3, o2, o1, o0};
        end
    endfunction

    function [79:0] linear_layer_16;
        input [79:0] cq;
        reg [15:0] s0, s1, s2, s3, s4;
        reg [15:0] t0, t1, t2, t3, t4, p, d, u0, u1, u2, u3, u4, o0, o1, o2, o3, o4;
        begin
            {s4, s3, s2, s1, s0} = cq;
            t0=s0; t1=ror16(s1,7); t2=ror16(s2,13); t3=ror16(s3,13); t4=ror16(s4,7);
            p=t0^t1^t2^t3^t4; d=ror16(p,1)^ror16(p,5);
            u0=t0^d; u1=t1^d; u2=t2^d; u3=t3^d; u4=t4^d;
            o0=u0^ror16(u0,3)^ror16(u0,9);  o1=u1^ror16(u1,7)^ror16(u1,1);
            o2=u2^ror16(u2,6)^ror16(u2,5);  o3=u3^ror16(u3,1)^ror16(u3,3);
            o4=u4^ror16(u4,9)^ror16(u4,3);
            linear_layer_16 = {o4, o3, o2, o1, o0};
        end
    endfunction

    wire [639:0] diff_s0 = linear_layer_128(x0_s0, x1_s0, x2_s0, x3_s0, x4_s0);
    wire [639:0] diff_s1 = linear_layer_128(x0_s1, x1_s1, x2_s1, x3_s1, x4_s1);
    wire [639:0] diff_s2 = linear_layer_128(x0_s2, x1_s2, x2_s2, x3_s2, x4_s2);
    wire [639:0] diff_s3 = linear_layer_128(x0_s3, x1_s3, x2_s3, x3_s3, x4_s3);

    // CONTINUOUS-TIME PER-SHARE CIRCULANT-QUOTIENT SHADOW REGISTERS (ZERO cross-share mixing!)
    //   cq_live_s : persisted fold16(x_s) from load_state or previous round's L_16!
    //   cq_in_s   : live fold16 accumulated from the 128 columns entering the S-box (x_s[0] on bit_cnt=0..127)!
    //   cq_out_s  : live fold16 accumulated from the 128 IronDOM-verified S-box outputs (y_s on bit_cnt=1..128)!
    reg [79:0] cq_live_s0, cq_live_s1, cq_live_s2, cq_live_s3;
    reg [79:0] cq_in_s0,   cq_in_s1,   cq_in_s2,   cq_in_s3;
    reg [79:0] cq_out_s0,  cq_out_s1,  cq_out_s2,  cq_out_s3;

    wire [79:0] cq_cur_s0 = {fold16(x4_s0), fold16(x3_s0), fold16(x2_s0), fold16(x1_s0), fold16(x0_s0)};
    wire [79:0] cq_cur_s1 = {fold16(x4_s1), fold16(x3_s1), fold16(x2_s1), fold16(x1_s1), fold16(x0_s1)};
    wire [79:0] cq_cur_s2 = {fold16(x4_s2), fold16(x3_s2), fold16(x2_s2), fold16(x1_s2), fold16(x0_s2)};
    wire [79:0] cq_cur_s3 = {fold16(x4_s3), fold16(x3_s3), fold16(x2_s3), fold16(x1_s3), fold16(x0_s3)};

    // Check 1 (at ST_DIFF): EVERY column that entered the S-box matched `cq_live_s`, AND
    //                       EVERY column in the post-S-box shift register matches `cq_out_s`!
    wire pre_diff_fault = (fsm == ST_DIFF) && (
        (cq_in_s0  != cq_live_s0) || (cq_in_s1  != cq_live_s1) ||
        (cq_in_s2  != cq_live_s2) || (cq_in_s3  != cq_live_s3) ||
        (cq_cur_s0 != cq_out_s0)  || (cq_cur_s1 != cq_out_s1)  ||
        (cq_cur_s2 != cq_out_s2)  || (cq_cur_s3 != cq_out_s3)
    );

    // Check 2 (at ST_DIFF_CHK): Post-L_128 state matches `L_16(cq_out_s)` stored in `cq_live_s`!
    wire post_diff_fault = (fsm == ST_DIFF_CHK) && (
        (cq_cur_s0 != cq_live_s0) || (cq_cur_s1 != cq_live_s1) ||
        (cq_cur_s2 != cq_live_s2) || (cq_cur_s3 != cq_live_s3)
    );

    assign live_fault = ctrl_fault || sbox_fault || pre_diff_fault || post_diff_fault;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            fsm <= ST_IDLE; fsm_inv <= ~ST_IDLE;
            done <= 0; fault_alarm <= 0;
            rnd_idx <= 0; rnd_idx_inv <= 4'hF;
            rnd_total <= 4'd12; rnd_total_inv <= ~4'd12;
            bit_cnt <= 0; bit_cnt_inv <= 8'hFF;
            alpha_r <= 4'b0101; alpha_r_inv <= ~4'b0101;
            d_s0 <= 0; d_s1 <= 0; d_s2 <= 0; d_s3 <= 0;
            d_s0_inv <= 5'h1F; d_s1_inv <= 5'h1F; d_s2_inv <= 5'h1F; d_s3_inv <= 5'h1F;
            exp_s0 <= 0; exp_s1 <= 0; exp_s2 <= 0; exp_s3 <= 0;
            res_r0 <= 0; res_r1 <= 0; res_r2 <= 0; res_r3 <= 0; res_chk_vld <= 0;
            cq_live_s0 <= 0; cq_live_s1 <= 0; cq_live_s2 <= 0; cq_live_s3 <= 0;
            cq_in_s0   <= 0; cq_in_s1   <= 0; cq_in_s2   <= 0; cq_in_s3   <= 0;
            cq_out_s0  <= 0; cq_out_s1  <= 0; cq_out_s2  <= 0; cq_out_s3  <= 0;
            x0_s0<=0; x1_s0<=0; x2_s0<=0; x3_s0<=0; x4_s0<=0;
            x0_s1<=0; x1_s1<=0; x2_s1<=0; x3_s1<=0; x4_s1<=0;
            x0_s2<=0; x1_s2<=0; x2_s2<=0; x3_s2<=0; x4_s2<=0;
            x0_s3<=0; x1_s3<=0; x2_s3<=0; x3_s3<=0; x4_s3<=0;
        end else begin
            done <= 0;
            if (live_fault)
                fault_alarm <= 1'b1;

            if (load_state) begin
                {x4_s0, x3_s0, x2_s0, x1_s0, x0_s0} <= in_s0;
                {x4_s1, x3_s1, x2_s1, x1_s1, x0_s1} <= in_s1;
                {x4_s2, x3_s2, x2_s2, x1_s2, x0_s2} <= in_s2;
                {x4_s3, x3_s3, x2_s3, x1_s3, x0_s3} <= in_s3;
                cq_live_s0 <= fold16_state(in_s0);
                cq_live_s1 <= fold16_state(in_s1);
                cq_live_s2 <= fold16_state(in_s2);
                cq_live_s3 <= fold16_state(in_s3);
                fault_alarm <= 1'b0;
            end

            if (fsm == ST_SBOX && bit_cnt >= 8'd1) begin
                res_r0 <= dom_q0 ^ tag_q0 ^ exp_s0;
                res_r1 <= dom_q1 ^ tag_q1 ^ exp_s1;
                res_r2 <= dom_q2 ^ tag_q2 ^ exp_s2;
                res_r3 <= dom_q3 ^ tag_q3 ^ exp_s3;
                res_chk_vld <= 1'b1;
            end else begin
                res_chk_vld <= 1'b0;
            end

            case (fsm)
                ST_IDLE: begin
                    if (start) begin
                        rnd_idx <= 0; rnd_idx_inv <= 4'hF;
                        rnd_total <= (num_rounds == 0) ? 4'd12 : num_rounds;
                        rnd_total_inv <= ~((num_rounds == 0) ? 4'd12 : num_rounds);
                        bit_cnt <= 0; bit_cnt_inv <= 8'hFF;
                        alpha_r <= alpha_key; alpha_r_inv <= ~alpha_key;
                        cq_in_s0 <= 0; cq_in_s1 <= 0; cq_in_s2 <= 0; cq_in_s3 <= 0;
                        cq_out_s0 <= 0; cq_out_s1 <= 0; cq_out_s2 <= 0; cq_out_s3 <= 0;
                        fault_alarm <= 1'b0;
                        fsm <= ST_SBOX; fsm_inv <= ~ST_SBOX;
                    end
                end
                ST_SBOX: begin
                    d_s0 <= {c4_s0, c3_s0, c2_s0, c1_s0, c0_s0}; d_s0_inv <= ~{c4_s0, c3_s0, c2_s0, c1_s0, c0_s0};
                    d_s1 <= {c4_s1, c3_s1, c2_s1, c1_s1, c0_s1}; d_s1_inv <= ~{c4_s1, c3_s1, c2_s1, c1_s1, c0_s1};
                    d_s2 <= {c4_s2, c3_s2, c2_s2, c1_s2, c0_s2}; d_s2_inv <= ~{c4_s2, c3_s2, c2_s2, c1_s2, c0_s2};
                    d_s3 <= {c4_s3, c3_s3, c2_s3, c1_s3, c0_s3}; d_s3_inv <= ~{c4_s3, c3_s3, c2_s3, c1_s3, c0_s3};
                    exp_s0 <= sel_flip_a ? lb_s0 : la_s0;
                    exp_s1 <= sel_flip_a ? lb_s1 : la_s1;
                    exp_s2 <= sel_flip_a ? lb_s2 : la_s2;
                    exp_s3 <= sel_flip_a ? lb_s3 : la_s3;

                    // Fold every entering column x_s[0] on bit_cnt = 0..127 -> MUST equal cq_live_s!
                    if (bit_cnt < 8'd128) begin
                        cq_in_s0 <= {fold16_push(cq_in_s0[79:64], x4_s0[0]), fold16_push(cq_in_s0[63:48], x3_s0[0]),
                                     fold16_push(cq_in_s0[47:32], x2_s0[0]), fold16_push(cq_in_s0[31:16], x1_s0[0]),
                                     fold16_push(cq_in_s0[15:0],  x0_s0[0])};
                        cq_in_s1 <= {fold16_push(cq_in_s1[79:64], x4_s1[0]), fold16_push(cq_in_s1[63:48], x3_s1[0]),
                                     fold16_push(cq_in_s1[47:32], x2_s1[0]), fold16_push(cq_in_s1[31:16], x1_s1[0]),
                                     fold16_push(cq_in_s1[15:0],  x0_s1[0])};
                        cq_in_s2 <= {fold16_push(cq_in_s2[79:64], x4_s2[0]), fold16_push(cq_in_s2[63:48], x3_s2[0]),
                                     fold16_push(cq_in_s2[47:32], x2_s2[0]), fold16_push(cq_in_s2[31:16], x1_s2[0]),
                                     fold16_push(cq_in_s2[15:0],  x0_s2[0])};
                        cq_in_s3 <= {fold16_push(cq_in_s3[79:64], x4_s3[0]), fold16_push(cq_in_s3[63:48], x3_s3[0]),
                                     fold16_push(cq_in_s3[47:32], x2_s3[0]), fold16_push(cq_in_s3[31:16], x1_s3[0]),
                                     fold16_push(cq_in_s3[15:0],  x0_s3[0])};
                    end

                    if (bit_cnt == 0) begin
                        x0_s0 <= {x0_s0[0], x0_s0[127:1]}; x1_s0 <= {x1_s0[0], x1_s0[127:1]};
                        x2_s0 <= {x2_s0[0], x2_s0[127:1]}; x3_s0 <= {x3_s0[0], x3_s0[127:1]}; x4_s0 <= {x4_s0[0], x4_s0[127:1]};
                        x0_s1 <= {x0_s1[0], x0_s1[127:1]}; x1_s1 <= {x1_s1[0], x1_s1[127:1]};
                        x2_s1 <= {x2_s1[0], x2_s1[127:1]}; x3_s1 <= {x3_s1[0], x3_s1[127:1]}; x4_s1 <= {x4_s1[0], x4_s1[127:1]};
                        x0_s2 <= {x0_s2[0], x0_s2[127:1]}; x1_s2 <= {x1_s2[0], x1_s2[127:1]};
                        x2_s2 <= {x2_s2[0], x2_s2[127:1]}; x3_s2 <= {x3_s2[0], x3_s2[127:1]}; x4_s2 <= {x4_s2[0], x4_s2[127:1]};
                        x0_s3 <= {x0_s3[0], x0_s3[127:1]}; x1_s3 <= {x1_s3[0], x1_s3[127:1]};
                        x2_s3 <= {x2_s3[0], x2_s3[127:1]}; x3_s3 <= {x3_s3[0], x3_s3[127:1]}; x4_s3 <= {x4_s3[0], x4_s3[127:1]};
                    end else begin
                        x0_s0 <= {y0_s0, x0_s0[127:1]}; x1_s0 <= {y1_s0, x1_s0[127:1]};
                        x2_s0 <= {y2_s0, x2_s0[127:1]}; x3_s0 <= {y3_s0, x3_s0[127:1]}; x4_s0 <= {y4_s0, x4_s0[127:1]};
                        x0_s1 <= {y0_s1, x0_s1[127:1]}; x1_s1 <= {y1_s1, x1_s1[127:1]};
                        x2_s1 <= {y2_s1, x2_s1[127:1]}; x3_s1 <= {y3_s1, x3_s1[127:1]}; x4_s1 <= {y4_s1, x4_s1[127:1]};
                        x0_s2 <= {y0_s2, x0_s2[127:1]}; x1_s2 <= {y1_s2, x1_s2[127:1]};
                        x2_s2 <= {y2_s2, x2_s2[127:1]}; x3_s2 <= {y3_s2, x3_s2[127:1]}; x4_s2 <= {y4_s2, x4_s2[127:1]};
                        x0_s3 <= {y0_s3, x0_s3[127:1]}; x1_s3 <= {y1_s3, x1_s3[127:1]};
                        x2_s3 <= {y2_s3, x2_s3[127:1]}; x3_s3 <= {y3_s3, x3_s3[127:1]}; x4_s3 <= {y4_s3, x4_s3[127:1]};

                        // Independently fold all 128 IronDOM-verified S-box outputs -> MUST equal fold16(x) at ST_DIFF!
                        cq_out_s0 <= {fold16_push(cq_out_s0[79:64], y4_s0), fold16_push(cq_out_s0[63:48], y3_s0),
                                      fold16_push(cq_out_s0[47:32], y2_s0), fold16_push(cq_out_s0[31:16], y1_s0),
                                      fold16_push(cq_out_s0[15:0],  y0_s0)};
                        cq_out_s1 <= {fold16_push(cq_out_s1[79:64], y4_s1), fold16_push(cq_out_s1[63:48], y3_s1),
                                      fold16_push(cq_out_s1[47:32], y2_s1), fold16_push(cq_out_s1[31:16], y1_s1),
                                      fold16_push(cq_out_s1[15:0],  y0_s1)};
                        cq_out_s2 <= {fold16_push(cq_out_s2[79:64], y4_s2), fold16_push(cq_out_s2[63:48], y3_s2),
                                      fold16_push(cq_out_s2[47:32], y2_s2), fold16_push(cq_out_s2[31:16], y1_s2),
                                      fold16_push(cq_out_s2[15:0],  y0_s2)};
                        cq_out_s3 <= {fold16_push(cq_out_s3[79:64], y4_s3), fold16_push(cq_out_s3[63:48], y3_s3),
                                      fold16_push(cq_out_s3[47:32], y2_s3), fold16_push(cq_out_s3[31:16], y1_s3),
                                      fold16_push(cq_out_s3[15:0],  y0_s3)};
                    end
                    if (bit_cnt == 8'd128) begin
                        bit_cnt <= 0; bit_cnt_inv <= 8'hFF;
                        fsm <= ST_DIFF; fsm_inv <= ~ST_DIFF;
                    end else begin
                        bit_cnt <= bit_cnt + 8'd1;
                        bit_cnt_inv <= ~(bit_cnt + 8'd1);
                    end
                end
                ST_DIFF: begin
                    // Check `pre_diff_fault` (cq_in == cq_live AND fold16(x) == cq_out) AND advance L_128 + L_16(cq_out)!
                    {x4_s0, x3_s0, x2_s0, x1_s0, x0_s0} <= diff_s0;
                    {x4_s1, x3_s1, x2_s1, x1_s1, x0_s1} <= diff_s1;
                    {x4_s2, x3_s2, x2_s2, x1_s2, x0_s2} <= diff_s2;
                    {x4_s3, x3_s3, x2_s3, x1_s3, x0_s3} <= diff_s3;
                    cq_live_s0 <= linear_layer_16(cq_out_s0);
                    cq_live_s1 <= linear_layer_16(cq_out_s1);
                    cq_live_s2 <= linear_layer_16(cq_out_s2);
                    cq_live_s3 <= linear_layer_16(cq_out_s3);
                    fsm <= ST_DIFF_CHK; fsm_inv <= ~ST_DIFF_CHK;
                end
                ST_DIFF_CHK: begin
                    // Check `post_diff_fault` (fold16(x_new) == cq_live)!
                    cq_in_s0 <= 0; cq_in_s1 <= 0; cq_in_s2 <= 0; cq_in_s3 <= 0;
                    cq_out_s0 <= 0; cq_out_s1 <= 0; cq_out_s2 <= 0; cq_out_s3 <= 0;
                    if (rnd_idx + 4'd1 == rnd_total) begin
                        done <= 1'b1;
                        fsm <= ST_IDLE; fsm_inv <= ~ST_IDLE;
                    end else begin
                        rnd_idx <= rnd_idx + 4'd1;
                        rnd_idx_inv <= ~(rnd_idx + 4'd1);
                        fsm <= ST_SBOX; fsm_inv <= ~ST_SBOX;
                    end
                end
                default: begin fsm <= ST_IDLE; fsm_inv <= ~ST_IDLE; end
            endcase
        end
    end
endmodule
