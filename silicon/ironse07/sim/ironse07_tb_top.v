`timescale 1ns/1ps
module ironse07_tb_top (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         async_tamper_i,
    input  wire         sync_wipe_i,
    input  wire         load_en_i,
    input  wire         idle_rot_en_i,
    input  wire [255:0] load_s0_i,
    input  wire [255:0] load_s1_i,
    input  wire [255:0] load_s2_i,
    input  wire [255:0] load_s3_i,
    input  wire [255:0] trng_r0_i,
    input  wire [255:0] trng_r1_i,
    input  wire [255:0] trng_r2_i,
    input  wire         trng_valid_i,
    output wire [255:0] s0_o,
    output wire [255:0] s1_o,
    output wire [255:0] s2_o,
    output wire [255:0] s3_o,
    output wire         mask_fault_o,
    output wire [31:0]  rot_count_o,
    input  wire         arm_i,
    input  wire [3:0]   test_inject_i,
    output wire         quad_alarm_o,
    output wire [3:0]   corner_flags_o
);
    ironse07_idle_rotator #(.W(256)) u_rot (
        .clk(clk), .rst_n(rst_n), .async_tamper_i(async_tamper_i),
        .sync_wipe_i(sync_wipe_i), .load_en_i(load_en_i), .idle_rot_en_i(idle_rot_en_i),
        .load_s0_i(load_s0_i), .load_s1_i(load_s1_i), .load_s2_i(load_s2_i), .load_s3_i(load_s3_i),
        .trng_r0_i(trng_r0_i), .trng_r1_i(trng_r1_i), .trng_r2_i(trng_r2_i),
        .trng_valid_i(trng_valid_i),
        .s0_o(s0_o), .s1_o(s1_o), .s2_o(s2_o), .s3_o(s3_o),
        .mask_fault_o(mask_fault_o), .rot_count_o(rot_count_o)
    );
    ironse07_quad_canary #(.N_STAGES(24)) u_quad (
        .clk(clk), .rst_n(rst_n), .arm_i(arm_i),
        .test_inject_i(test_inject_i), .quad_alarm_o(quad_alarm_o),
        .corner_flags_o(corner_flags_o)
    );
endmodule
