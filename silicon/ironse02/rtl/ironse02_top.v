// IronSE-02 Top-Level for Sipeed Tang Nano 20K (GW2AR-LV18QN88C8/I7)
// Features:
//   - Dual-Rail Lockstep MAC-and-Destroy Vault + Post-Quantum Encrypted AEAD Session
//   - All-Digital RO Glitch Canary + Button S2 Live Glitch Tamper Demo
//   - 8-RO TRNG (SP 800-90B RCT+APT) + 16-Pair Silicon PUF
//   - Dual Host Transport: USB-UART (/dev/ttyUSB1) AND 3.3V Hardware SPI Mode-0 Header!
`timescale 1ns/1ps

module ironse02_top (
    input  wire       clk,        // 27 MHz oscillator (Pin 4)
    input  wire       btn_s1,     // Hardware Reset (Pin 88, active-high when pressed)
    input  wire       btn_s2,     // Live Glitch Tamper Demo (Pin 87, active-high when pressed)
    input  wire       uart_rx,    // FT2232H UART RX (Pin 70)
    output wire       uart_tx,    // FT2232H UART TX (Pin 69)
    input  wire       spi_sck,    // 3.3V Header SPI SCK  (Pin 25)
    input  wire       spi_mosi,   // 3.3V Header SPI MOSI (Pin 26)
    output wire       spi_miso,   // 3.3V Header SPI MISO (Pin 27)
    input  wire       spi_cs_n,   // 3.3V Header SPI CS_N (Pin 28)
    output wire [5:0] led         // 6 active-low onboard LEDs (Pins 15..20)
);
    // Power-on reset + Button S1 reset
    reg [15:0] por_cnt = 16'd0;
    wire por_done = &por_cnt;
    always @(posedge clk) begin
        if (btn_s1)        por_cnt <= 16'd0;
        else if (!por_done) por_cnt <= por_cnt + 16'd1;
    end
    wire rst_n = por_done & ~btn_s1;

    // Debounce S2 fault-injection trigger
    reg [19:0] s2_cnt;
    reg        fault_pulse;
    always @(posedge clk) begin
        if (!rst_n) begin
            s2_cnt      <= 20'd0;
            fault_pulse <= 1'b0;
        end else if (btn_s2) begin
            if (&s2_cnt) fault_pulse <= 1'b1;
            else         s2_cnt <= s2_cnt + 20'd1;
        end else begin
            s2_cnt      <= 20'd0;
            fault_pulse <= 1'b0;
        end
    end

    // Heartbeat counter (~1.6 Hz @ 27 MHz)
    reg [24:0] hb_cnt;
    always @(posedge clk) begin
        if (!rst_n) hb_cnt <= 25'd0;
        else        hb_cnt <= hb_cnt + 25'd1;
    end

    // All-Digital RO Glitch Canary + Tamper Aggregator
    wire canary_alarm, tamper_any;
    ironse02_glitch_canary #(
        .WINDOW_CLKS(1024),
        .MIN_EDGES(4),
        .MAX_EDGES(1020)
    ) u_canary (
        .clk            (clk),
        .rst_n          (rst_n),
        .fault_inject   (fault_pulse),
        .tamper_analog  (8'd0),
        .canary_sim_bad (1'b0),
        .canary_alarm   (canary_alarm),
        .tamper_any     (tamper_any)
    );

    // 16-Pair Differential Silicon PUF
    wire        tamper_alarm;
    wire        puf_raw_ready;
    wire [15:0] puf_raw_bits;
    ironse02_puf u_puf (
        .clk     (clk),
        .rst_n   (rst_n),
        .wipe    (tamper_alarm),
        .ready   (puf_raw_ready),
        .raw_puf (puf_raw_bits)
    );

    // 8-RO TRNG + NIST SP 800-90B RCT & APT
    wire         trng_ready, trng_health_ok;
    wire [255:0] trng_pool;
    ironse02_ro_trng u_trng (
        .clk          (clk),
        .rst_n        (rst_n),
        .wipe         (tamper_alarm),
        .entropy_pool (trng_pool),
        .ready        (trng_ready),
        .health_ok    (trng_health_ok)
    );

    // Selectable Host Transport (USB-UART by default; define USE_SPI_HOST for 5-wire STM32 SPI2!)
    wire         v_cmd_valid, v_cmd_ready;
    wire [7:0]   v_cmd_code;
    wire [5:0]   v_cmd_len;
    wire [447:0] v_cmd_arg;

    wire         v_resp_valid;
    wire [7:0]   v_resp_status;
    wire [5:0]   v_resp_len;
    wire [447:0] v_resp_data;

`ifdef USE_SPI_HOST
    assign uart_tx = 1'b1;
    ironse02_spi_slave u_spi (
        .clk         (clk),
        .rst_n       (rst_n),
        .wipe        (tamper_alarm),
        .spi_sck     (spi_sck),
        .spi_mosi    (spi_mosi),
        .spi_miso    (spi_miso),
        .spi_cs_n    (spi_cs_n),
        .cmd_valid   (v_cmd_valid),
        .cmd_code    (v_cmd_code),
        .cmd_len     (v_cmd_len),
        .cmd_arg     (v_cmd_arg),
        .cmd_ready   (v_cmd_ready),
        .resp_valid  (v_resp_valid),
        .resp_status (v_resp_status),
        .resp_len    (v_resp_len),
        .resp_data   (v_resp_data),
        .resp_ready  ()
    );
`else
    assign spi_miso = 1'b0;
    ironse02_uart #(.CLKS_PER_BIT(234)) u_uart (
        .clk         (clk),
        .rst_n       (rst_n),
        .wipe        (tamper_alarm),
        .rx          (uart_rx),
        .tx          (uart_tx),
        .cmd_valid   (v_cmd_valid),
        .cmd_code    (v_cmd_code),
        .cmd_len     (v_cmd_len),
        .cmd_arg     (v_cmd_arg),
        .cmd_ready   (v_cmd_ready),
        .resp_valid  (v_resp_valid),
        .resp_status (v_resp_status),
        .resp_len    (v_resp_len),
        .resp_data   (v_resp_data)
    );
`endif

    // Dual-Rail Lockstep MAC-and-Destroy Vault + PQ AEAD Engine
    wire provisioned, unlocked, locked, session_active, lockstep_fault;
    wire [3:0] attempts_left;

    ironse02_vault_lockstep #(
        .PRODUCTION_MODE(1'b0)
    ) u_vault (
        .clk                (clk),
        .rst_n              (rst_n),
        .tamper_any         (tamper_any),
        .puf_raw_ready      (puf_raw_ready),
        .puf_raw_bits       (puf_raw_bits),
        .trng_ready         (trng_ready),
        .trng_health_ok     (trng_health_ok),
        .trng_pool          (trng_pool),
        .otp_pair_key       (256'd0),
        .otp_dev_root_key   (256'd0),
        .cmd_valid          (v_cmd_valid),
        .cmd_code           (v_cmd_code),
        .cmd_len            (v_cmd_len),
        .cmd_arg            (v_cmd_arg),
        .cmd_ready          (v_cmd_ready),
        .resp_valid         (v_resp_valid),
        .resp_status        (v_resp_status),
        .resp_len           (v_resp_len),
        .resp_data          (v_resp_data),
        .provisioned        (provisioned),
        .unlocked           (unlocked),
        .locked             (locked),
        .session_active     (session_active),
        .tamper_alarm       (tamper_alarm),
        .lockstep_fault_out (lockstep_fault),
        .attempts_left      (attempts_left)
    );

    // Active-low onboard LEDs:
    // LED0: Heartbeat | LED1: TRNG OK | LED2: Session Active | LED3: Provisioned | LED4: Unlocked | LED5: Tamper Alarm
    assign led[0] = ~hb_cnt[24];
    assign led[1] = ~trng_health_ok;
    assign led[2] = ~session_active;
    assign led[3] = ~provisioned;
    assign led[4] = ~unlocked;
    assign led[5] = ~(tamper_alarm ? hb_cnt[21] : 1'b0);
endmodule
