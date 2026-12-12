// IronSE-01 — Tiny Tapeout / OpenLane Sky130 130nm ASIC Top Wrapper
// Pinout follows the standard Tiny Tapeout (tt_um_*) interface:
//   ui_in[0]   = uart_rx (115200 8N1 framed host interface)
//   ui_in[1]   = tamper_ext_in (external active-high mesh / glitch sensor)
//   uo_out[0]  = uart_tx
//   uo_out[1]  = trng_health_ok
//   uo_out[2]  = puf_raw_ready
//   uo_out[3]  = provisioned
//   uo_out[4]  = unlocked
//   uo_out[5]  = tamper_alarm
//   uo_out[6]  = locked
//   uo_out[7]  = cmd_ready
//   uio_out[3:0] = attempts_left (live hardware counter)
`timescale 1ns/1ps

module tt_um_ironse01 #(
    parameter integer CLKS_PER_BIT = 217  // 25 MHz / 115200 baud
) (
    input  wire [7:0] ui_in,    // Dedicated inputs
    output wire [7:0] uo_out,   // Dedicated outputs
    input  wire [7:0] uio_in,   // IOs: Input path
    output wire [7:0] uio_out,  // IOs: Output path
    output wire [7:0] uio_oe,   // IOs: Enable path (1=output)
    input  wire       ena,      // Always 1 when design is powered
    input  wire       clk,      // System clock (25 MHz)
    input  wire       rst_n     // Active-low reset
);
    wire sys_rst_n    = rst_n & ena;
    wire uart_rx      = ui_in[0];
    wire fault_inject = ui_in[1];

    wire [255:0] trng_pool;
    wire         trng_ready;
    wire         trng_health_ok;

    wire [15:0]  puf_raw_bits;
    wire         puf_raw_ready;

    wire         cmd_valid, cmd_ready;
    wire [7:0]   cmd_code;
    wire [255:0] cmd_arg;
    wire         resp_valid;
    wire [7:0]   resp_status;
    wire [255:0] resp_data;
    wire         provisioned, unlocked, locked, tamper_alarm;
    wire [3:0]   attempts_left;

    ironse_ro_trng u_trng (
        .clk          (clk),
        .rst_n        (sys_rst_n),
        .wipe         (tamper_alarm),
        .entropy_pool (trng_pool),
        .ready        (trng_ready),
        .health_ok    (trng_health_ok)
    );

    ironse_puf u_puf (
        .clk     (clk),
        .rst_n   (sys_rst_n),
        .ready   (puf_raw_ready),
        .raw_puf (puf_raw_bits)
    );

    ironse_vault u_vault (
        .clk            (clk),
        .rst_n          (sys_rst_n),
        .fault_inject   (fault_inject),
        .puf_raw_ready  (puf_raw_ready),
        .puf_raw_bits   (puf_raw_bits),
        .trng_ready     (trng_ready),
        .trng_health_ok (trng_health_ok),
        .trng_pool      (trng_pool),
        .cmd_valid      (cmd_valid),
        .cmd_code       (cmd_code),
        .cmd_arg        (cmd_arg),
        .cmd_ready      (cmd_ready),
        .resp_valid     (resp_valid),
        .resp_status    (resp_status),
        .resp_data      (resp_data),
        .provisioned    (provisioned),
        .unlocked       (unlocked),
        .locked         (locked),
        .tamper_alarm   (tamper_alarm),
        .attempts_left  (attempts_left)
    );

    wire uart_tx;
    ironse_uart #(.CLKS_PER_BIT(CLKS_PER_BIT)) u_uart (
        .clk         (clk),
        .rst_n       (sys_rst_n),
        .rx          (uart_rx),
        .tx          (uart_tx),
        .cmd_valid   (cmd_valid),
        .cmd_code    (cmd_code),
        .cmd_arg     (cmd_arg),
        .cmd_ready   (cmd_ready),
        .resp_valid  (resp_valid),
        .resp_status (resp_status),
        .resp_data   (resp_data)
    );

    assign uo_out  = {cmd_ready, locked, tamper_alarm, unlocked, provisioned, puf_raw_ready, trng_health_ok, uart_tx};
    assign uio_out = {4'b0000, attempts_left};
    assign uio_oe  = 8'b0000_1111;
    wire _unused   = &{1'b0, ui_in[7:2], uio_in};
endmodule
