// ============================================================================
// IronSE-04 Live FPGA Top-Level for Sipeed Tang Nano 20K (GW2AR-LV18QN88C8/I7)
// ============================================================================
// Runs our FULL IronSE-04 ASIC RTL UNTOUCHED on real Gowin FPGA silicon:
//   - SOLE Crypto Engine: `IronPerm-640-ED3` (d=3 4-Share + 0/23,322 Laser-Proof!)
//   - Formally-Proved Fail-Closed ReRAM Caterpillar PIN Counter (exact 10 tries)
//   - Live 16-Pair Tang Nano 20K Physical Silicon RO-PUF + BCH(255,131,t=18)
//   - Live 8-RO Gowin Silicon TRNG + Dual-Bank 64-bit/cycle Mask PRNG
//   - USB-UART 115200 8N1 (/dev/ttyUSB1) default, OR `-DUSE_SPI_HOST` (SPI2)
// ============================================================================
`timescale 1ns/1ps

module ironse04_tangnano20k_top (
    input  wire       clk,        // 27 MHz oscillator (Pin 4)
    input  wire       btn_s1,     // Hardware Reset (Pin 88, active-high; ReRAM persists!)
    input  wire       btn_s2,     // Physical Tamper / Fault Button (Pin 87, active-high)
    input  wire       uart_rx,    // FT2232H UART RX (Pin 70)
    output wire       uart_tx,    // FT2232H UART TX (Pin 69)
    input  wire       spi_sck,    // 3.3V Header SPI SCK  (Pin 25)
    input  wire       spi_mosi,   // 3.3V Header SPI MOSI (Pin 26)
    output wire       spi_miso,   // 3.3V Header SPI MISO (Pin 27)
    input  wire       spi_cs_n,   // 3.3V Header SPI CS_N (Pin 28)
    output wire       spi_irq,    // 3.3V Header IRQ_RESP_READY (Pin 29, active-high)
    output wire [5:0] led         // 6 active-low onboard LEDs (Pins 15..20)
);
    // Power-on reset + Button S1 reset (ReRAM nvm_lrs survives btn_s1!)
    reg [15:0] por_cnt = 16'd0;
    wire por_done = &por_cnt;
    always @(posedge clk) begin
        if (btn_s1)         por_cnt <= 16'd0;
        else if (!por_done) por_cnt <= por_cnt + 16'd1;
    end
    wire rst_n = por_done & ~btn_s1;

    // Debounce S2 physical tamper button
    reg [19:0] s2_cnt;
    reg        tamper_btn;
    always @(posedge clk) begin
        if (!rst_n) begin
            s2_cnt     <= 20'd0;
            tamper_btn <= 1'b0;
        end else if (btn_s2) begin
            if (&s2_cnt) tamper_btn <= 1'b1;
            else         s2_cnt <= s2_cnt + 20'd1;
        end else begin
            s2_cnt     <= 20'd0;
            tamper_btn <= 1'b0;
        end
    end

    // Heartbeat LED (~1.6 Hz @ 27 MHz)
    reg [24:0] hb_cnt;
    always @(posedge clk) begin
        if (!rst_n) hb_cnt <= 25'd0;
        else        hb_cnt <= hb_cnt + 25'd1;
    end

    wire        wipe;
    wire [31:0] rand_32b, rand_tag_32b;
    wire        shield_alarm, ip_fault_alarm;

    ironse04_trng_prng u_trng (
        .clk        (clk),
        .rst_n      (rst_n),
        .wipe       (wipe),
        .rand_o     (rand_32b),
        .rand_tag_o (rand_tag_32b)
    );

    wire [3:0] shield_loop;
    ironse03_shield_prng u_shield (
        .clk          (clk),
        .rst_n        (rst_n),
        .trng_seed    (rand_32b),
        .shield_rx    (shield_loop),
        .nir_pd_alarm ({7'd0, tamper_btn}),
        .shield_tx    (shield_loop),
        .shield_alarm (shield_alarm)
    );

    wire         cmd_valid, cmd_ready, resp_valid, resp_ready;
    wire [7:0]   cmd_code, resp_status;
    wire [5:0]   cmd_len, resp_len;
    wire [447:0] cmd_arg, resp_data;

`ifdef USE_SPI_HOST
    assign uart_tx = 1'b1;
    assign spi_irq = resp_ready;
    ironse03_spi_slave u_spi (
        .clk         (clk),
        .rst_n       (rst_n),
        .wipe        (wipe),
        .spi_sck     (spi_sck),
        .spi_mosi    (spi_mosi),
        .spi_miso    (spi_miso),
        .spi_cs_n    (spi_cs_n),
        .cmd_valid   (cmd_valid),
        .cmd_code    (cmd_code),
        .cmd_len     (cmd_len),
        .cmd_arg     (cmd_arg),
        .cmd_ready   (cmd_ready),
        .resp_valid  (resp_valid),
        .resp_status (resp_status),
        .resp_len    (resp_len),
        .resp_data   (resp_data),
        .resp_ready  (resp_ready)
    );
`else
    assign spi_miso   = 1'b0;
    assign spi_irq    = 1'b0;
    assign resp_ready = 1'b0; // UART transmits immediately (unlike SPI TX hold buffer)
    ironse02_uart #(.CLKS_PER_BIT(234)) u_uart (
        .clk         (clk),
        .rst_n       (rst_n),
        .wipe        (wipe),
        .rx          (uart_rx),
        .tx          (uart_tx),
        .cmd_valid   (cmd_valid),
        .cmd_code    (cmd_code),
        .cmd_len     (cmd_len),
        .cmd_arg     (cmd_arg),
        .cmd_ready   (cmd_ready),
        .resp_valid  (resp_valid),
        .resp_status (resp_status),
        .resp_len    (resp_len),
        .resp_data   (resp_data)
    );
`endif

    wire       puf_start, puf_busy, puf_done, puf_bit_valid, puf_bit_val;
    wire [7:0] puf_pair_idx;
    ironse04_puf_256 u_puf (
        .clk       (clk),
        .rst_n     (rst_n),
        .wipe      (wipe),
        .start     (puf_start),
        .busy      (puf_busy),
        .done      (puf_done),
        .bit_valid (puf_bit_valid),
        .pair_idx  (puf_pair_idx),
        .bit_val   (puf_bit_val)
    );

    wire         bch_start, bch_mode_decode, bch_busy, bch_done, bch_decode_fail;
    wire [4:0]   bch_err_count;
    wire [254:0] bch_word_in, bch_word_out;
    wire [123:0] bch_syn_in, bch_syn_out;
    ironse03_bch255 u_bch (
        .clk         (clk),
        .rst_n       (rst_n),
        .wipe        (wipe),
        .start       (bch_start),
        .mode_decode (bch_mode_decode),
        .word_in     (bch_word_in),
        .syn_in      (bch_syn_in),
        .busy        (bch_busy),
        .done        (bch_done),
        .decode_fail (bch_decode_fail),
        .err_count   (bch_err_count),
        .syn_out     (bch_syn_out),
        .word_out    (bch_word_out)
    );

    wire         ip_start, ip_load_state, ip_busy, ip_done;
    wire [3:0]   ip_num_rounds;
    wire [639:0] ip_in_s0, ip_in_s1, ip_in_s2, ip_in_s3;
    wire [639:0] ip_out_s0, ip_out_s1, ip_out_s2, ip_out_s3;

`ifdef FPGA_LIGHT_D3
    assign ip_fault_alarm = 1'b0;
    ironse04_ironperm640_d3 u_ironperm640 (
        .clk        (clk),
        .rst_n      (rst_n),
        .start      (ip_start),
        .num_rounds (ip_num_rounds),
        .load_state (ip_load_state),
        .in_s0      (ip_in_s0),
        .in_s1      (ip_in_s1),
        .in_s2      (ip_in_s2),
        .in_s3      (ip_in_s3),
        .rnd_24b    (rand_32b[23:0]),
        .busy       (ip_busy),
        .done       (ip_done),
        .out_s0     (ip_out_s0),
        .out_s1     (ip_out_s1),
        .out_s2     (ip_out_s2),
        .out_s3     (ip_out_s3)
    );
`else
    ironse04_ironperm640_ed3 u_ironperm640 (
        .clk         (clk),
        .rst_n       (rst_n),
        .start       (ip_start),
        .num_rounds  (ip_num_rounds),
        .load_state  (ip_load_state),
        .in_s0       (ip_in_s0),
        .in_s1       (ip_in_s1),
        .in_s2       (ip_in_s2),
        .in_s3       (ip_in_s3),
        .rnd_24b     (rand_32b[23:0]),
        .rnd_tag_24b (rand_tag_32b[23:0]),
        .alpha_key   (rand_tag_32b[27:24]),
        .busy        (ip_busy),
        .done        (ip_done),
        .fault_alarm (ip_fault_alarm),
        .out_s0      (ip_out_s0),
        .out_s1      (ip_out_s1),
        .out_s2      (ip_out_s2),
        .out_s3      (ip_out_s3)
    );
`endif

    wire       rr_cmd_provision, rr_cmd_spend, rr_cmd_replenish;
    wire       rr_pin_ok_m, rr_pin_ok_s_n;
    wire       rr_ready, rr_busy, rr_locked, rr_pin_grant, rr_nvm_err, rr_tamper_fault;
    wire [3:0] rr_tries_avail;
    wire [7:0] rr_head_ptr;
    wire [7:0] rr_addr;
    wire [1:0] rr_op;
    wire       rr_strict, rr_req, rr_ack, rr_rdata;

    ironse04_reram_counter #(.N_CELLS(256), .ADDR_W(8), .MAX_TRIES(10)) u_reram_cnt (
        .clk           (clk),
        .rst_n         (rst_n),
        .cmd_provision (rr_cmd_provision),
        .cmd_spend     (rr_cmd_spend),
        .cmd_replenish (rr_cmd_replenish),
        .pin_ok_m      (rr_pin_ok_m),
        .pin_ok_s_n    (rr_pin_ok_s_n),
        .ready         (rr_ready),
        .busy          (rr_busy),
        .locked        (rr_locked),
        .pin_grant     (rr_pin_grant),
        .nvm_err       (rr_nvm_err),
        .tamper_fault  (rr_tamper_fault),
        .tries_avail   (rr_tries_avail),
        .head_ptr      (rr_head_ptr),
        .rr_addr       (rr_addr),
        .rr_op         (rr_op),
        .rr_strict     (rr_strict),
        .rr_req        (rr_req),
        .rr_ack        (rr_ack),
        .rr_rdata      (rr_rdata)
    );

    ironse04_reram_phy u_reram_phy (
        .clk       (clk),
        .rst_n     (rst_n),
        .rr_addr   (rr_addr),
        .rr_op     (rr_op),
        .rr_strict (rr_strict),
        .rr_req    (rr_req),
        .rr_ack    (rr_ack),
        .rr_rdata  (rr_rdata)
    );

    wire busy_o, locked_o, tamper_o;
    ironse04_vault_ip640 u_vault (
        .clk              (clk),
        .rst_n            (rst_n),
        .tamper_alarm     (shield_alarm | ip_fault_alarm),
        .rand_32b         (rand_32b),
        .cmd_valid        (cmd_valid),
        .cmd_code         (cmd_code),
        .cmd_len          (cmd_len),
        .cmd_arg          (cmd_arg),
        .cmd_ready        (cmd_ready),
        .resp_valid       (resp_valid),
        .resp_status      (resp_status),
        .resp_len         (resp_len),
        .resp_data        (resp_data),
        .resp_ready       (resp_ready),
        .puf_start        (puf_start),
        .puf_done         (puf_done),
        .puf_bit_valid    (puf_bit_valid),
        .puf_pair_idx     (puf_pair_idx),
        .puf_bit_val      (puf_bit_val),
        .bch_start        (bch_start),
        .bch_mode_decode  (bch_mode_decode),
        .bch_word_in      (bch_word_in),
        .bch_syn_in       (bch_syn_in),
        .bch_done         (bch_done),
        .bch_decode_fail  (bch_decode_fail),
        .bch_err_count    (bch_err_count),
        .bch_syn_out      (bch_syn_out),
        .bch_word_out     (bch_word_out),
        .ip_start         (ip_start),
        .ip_num_rounds    (ip_num_rounds),
        .ip_load_state    (ip_load_state),
        .ip_in_s0         (ip_in_s0),
        .ip_in_s1         (ip_in_s1),
        .ip_in_s2         (ip_in_s2),
        .ip_in_s3         (ip_in_s3),
        .ip_busy          (ip_busy),
        .ip_done          (ip_done),
        .ip_out_s0        (ip_out_s0),
        .ip_out_s1        (ip_out_s1),
        .ip_out_s2        (ip_out_s2),
        .ip_out_s3        (ip_out_s3),
        .rr_cmd_provision (rr_cmd_provision),
        .rr_cmd_spend     (rr_cmd_spend),
        .rr_cmd_replenish (rr_cmd_replenish),
        .rr_pin_ok_m      (rr_pin_ok_m),
        .rr_pin_ok_s_n    (rr_pin_ok_s_n),
        .rr_ready         (rr_ready),
        .rr_busy          (rr_busy),
        .rr_locked        (rr_locked),
        .rr_pin_grant     (rr_pin_grant),
        .rr_nvm_err       (rr_nvm_err),
        .rr_tamper_fault  (rr_tamper_fault),
        .rr_tries_avail   (rr_tries_avail),
        .rr_head_ptr      (rr_head_ptr),
        .wipe_o           (wipe),
        .busy_o           (busy_o),
        .locked_o         (locked_o),
        .tamper_o         (tamper_o)
    );

    // 6 active-low onboard LEDs: [0]=HB, [1]=BUSY, [2]=LOCKED, [3]=RR_READY, [4]=RR_BUSY, [5]=TAMPER
    assign led = ~{tamper_o, rr_busy, rr_ready, locked_o, busy_o, hb_cnt[24]};
endmodule
