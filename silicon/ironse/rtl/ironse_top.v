// IronSE-01: Top-Level Module for Sipeed Tang Nano 20K (GW2AR-LV18QN88C8/I7)
// Pure zero-CPU hardware Secure Element prototype:
//   - 27 MHz clock (pin 4)
//   - USB-C UART @ 115200 8N1 (tx=pin 69, rx=pin 70)
//   - Button S1 (pin 88): clean hardware reset (active-high press)
//   - Button S2 (pin 87): live glitch-injection demo! (press to inject counter fault -> 1-cycle zeroize!)
//   - 6 Active-Low On-Board LEDs (pins 15..20):
//       LED[0]: Heartbeat (~1.6 Hz)
//       LED[1]: TRNG Health OK (NIST SP 800-90B RCT passing)
//       LED[2]: Vault Provisioned
//       LED[3]: Vault Unlocked
//       LED[4]: Vault Locked (10 wrong PINs or tamper)
//       LED[5]: Tamper / Glitch Alarm Latched (fast blink!)
`timescale 1ns/1ps

module ironse_top (
    input  wire       clk,
    input  wire       btn_rst,     // S1 (pin 88, active-high press on Tang Nano 20K)
    input  wire       btn_glitch,  // S2 (pin 87, active-high press -> live glitch demo!)
    input  wire       uart_rx,     // pin 70
    output wire       uart_tx,     // pin 69
    output wire [5:0] led          // pins 15..20 (active LOW)
);
    // Power-on reset + debounced S1 reset (active-low rst_n)
    reg [15:0] por_cnt = 16'd0;
    reg [1:0]  s1_sync, s2_sync;
    reg        s2_prev;
    wire       por_done = (por_cnt == 16'hFFFF);

    always @(posedge clk) begin
        if (!por_done)
            por_cnt <= por_cnt + 16'd1;
        s1_sync <= {s1_sync[0], btn_rst};
        s2_sync <= {s2_sync[0], btn_glitch};
        s2_prev <= s2_sync[1];
    end

    wire rst_n        = por_done && !s1_sync[1];
    wire fault_pulse  = por_done && s2_sync[1] && !s2_prev;  // rising edge of S2 press

    // Heartbeat counter (27 MHz -> bit 23 toggles ~1.6 Hz, bit 21 blinks fast ~6.4 Hz)
    reg [24:0] hb_cnt;
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n)
            hb_cnt <= 25'd0;
        else
            hb_cnt <= hb_cnt + 25'd1;
    end

    // Silicon PUF (raw differential RO measurements -> stretched inside vault)
    wire        puf_raw_ready;
    wire [15:0] puf_raw_bits;
    ironse_puf u_puf (
        .clk     (clk),
        .rst_n   (rst_n),
        .ready   (puf_raw_ready),
        .raw_puf (puf_raw_bits)
    );

    // Hardware Ring-Oscillator TRNG
    wire         trng_ready;
    wire         trng_health_ok;
    wire [255:0] trng_pool;
    ironse_ro_trng u_trng (
        .clk          (clk),
        .rst_n        (rst_n),
        .wipe         (tamper_alarm),
        .entropy_pool (trng_pool),
        .ready        (trng_ready),
        .health_ok    (trng_health_ok)
    );

    // Zero-CPU Hardware MAC-and-Destroy Vault
    wire         cmd_valid, cmd_ready;
    wire [7:0]   cmd_code;
    wire [255:0] cmd_arg;
    wire         resp_valid;
    wire [7:0]   resp_status;
    wire [255:0] resp_data;
    wire         provisioned, unlocked, locked, tamper_alarm;
    wire [3:0]   attempts_left;

    ironse_vault u_vault (
        .clk            (clk),
        .rst_n          (rst_n),
        .fault_inject   (fault_pulse),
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

    // 115200 8N1 Framed UART Bridge
    ironse_uart #(.CLKS_PER_BIT(234)) u_uart (
        .clk         (clk),
        .rst_n       (rst_n),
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

    // Tang Nano 20K LEDs are active LOW (0 = ON, 1 = OFF)
    assign led[0] = ~hb_cnt[23];
    assign led[1] = ~(trng_ready && trng_health_ok);
    assign led[2] = ~provisioned;
    assign led[3] = ~unlocked;
    assign led[4] = ~locked;
    assign led[5] = ~(tamper_alarm && hb_cnt[21]);
endmodule
