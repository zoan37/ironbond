// ============================================================================
// IronSE-05N Production Drop-In Encrypted-SPI Vault (`ironse05n_top`, "IS5N")
// ============================================================================
// 100% Pin-for-Pin Drop-In Upgrade to Gold-Master `IronSE-05` adding
// `IronNoise-CA`: 256-bit Post-Quantum Duplex-AEAD Encrypted & Authenticated
// SPI Bus (closes PCB SPI wire-sniffing to match TROPIC01 Noise & OPTIGA
// Shielded I2C — zero plaintext proof, secret, or pairing key on SPI!).
// ============================================================================
`timescale 1ns/1ps

module ironse05n_top (
    input  wire       clk,
    input  wire       rst_n,

    // 5-Wire SPI Mode-0 Host Interface (STM32U585 — 100% IronNoise-CA Encrypted!)
    input  wire       spi_sck,
    input  wire       spi_mosi,
    output wire       spi_miso,
    input  wire       spi_cs_n,

    // Physical Active Shield, Tamper & One-Time Factory Birth Enable (tied 0 on PCB!)
    input  wire [3:0] shield_rx,
    output wire [3:0] shield_tx,
    input  wire       tamper_in,
    input  wire       factory_birth_en,

    // Status Outputs
    output wire        busy_o,
    output wire        locked_o,
    output wire        tamper_o
`ifdef SKY130_ASIC
    // Clean 1.8V digital control bus to Caravel 5V-HV ReRAM Subsystem Macros
    // (`u_reram_row_mux16` + `u_reram_col_mux16` + `u_reram_periph` + `u_reram_array256`)
    ,output wire [15:0] rr_row_en_o,
    output wire [15:0] rr_col_en_o,
    output wire        rr_en_rd_o,
    output wire        rr_en_set_o,
    output wire        rr_en_rst_o,
    input  wire        rr_dout_s_i,
    input  wire        rr_dout_l_i
`endif
`ifdef SIMULATION
    ,input wire [4:0] sim_puf_flips,
    input  wire       sim_bake_200c,
    input  wire       sim_force_dead_en,
    input  wire [7:0] sim_dead_addr,
    input  wire       sim_force_trng_stall,
    input  wire       sim_inject_glitch,
    input  wire       sim_inject_ca_fault
`endif
);
    wire        wipe;
    wire [31:0] rand_a, rand_b;
    wire        shield_alarm, ca_fault_alarm, trng_fault, glitch_alarm;

    // 2-FF Async-Assert / Sync-Deassert Reset Synchronizer + Async Input Synchronizers
    reg  [1:0]  rst_sync_q;
    wire        rst_sync_n = rst_sync_q[1];
    reg  [1:0]  tamper_sync_q;
    reg  [1:0]  birth_sync_q;
    wire        tamper_in_sync = tamper_sync_q[1];
    wire        birth_en_sync  = birth_sync_q[1];

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            rst_sync_q    <= 2'b00;
            tamper_sync_q <= 2'b00;
            birth_sync_q  <= 2'b00;
        end else begin
            rst_sync_q    <= {rst_sync_q[0], 1'b1};
            tamper_sync_q <= {tamper_sync_q[0], tamper_in};
            birth_sync_q  <= {birth_sync_q[0], factory_birth_en};
        end
    end

    ironse05n_trng_prng u_trng (
        .clk                  (clk),
        .rst_n                (rst_sync_n),
        .wipe                 (wipe),
        .rand_o               (rand_a),
        .rand_tag_o           (rand_b),
        .trng_fault_o         (trng_fault)
`ifdef SIMULATION
        ,.sim_force_trng_stall (sim_force_trng_stall)
`endif
    );

    ironse05n_glitch_canary #(
        .DELAY_STAGES (24)
    ) u_glitch_canary (
        .clk               (clk),
        .rst_n             (rst_sync_n),
        .glitch_alarm      (glitch_alarm)
`ifdef SIMULATION
        ,.sim_inject_glitch (sim_inject_glitch)
`endif
    );

    ironse03_shield_prng u_shield (
        .clk          (clk),
        .rst_n        (rst_sync_n),
        .trng_seed    (rand_a),
        .shield_rx    (shield_rx),
        .nir_pd_alarm ({7'd0, tamper_in_sync}),
        .shield_tx    (shield_tx),
        .shield_alarm (shield_alarm)
    );

    wire         cmd_valid, cmd_ready, resp_valid, resp_ready;
    wire [7:0]   cmd_code, resp_status;
    wire [5:0]   cmd_len, resp_len;
    wire [447:0] cmd_arg, resp_data;

    ironse03_spi_slave u_spi (
        .clk         (clk),
        .rst_n       (rst_sync_n),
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

    wire       puf_start, puf_busy, puf_done, puf_bit_valid, puf_bit_val;
    wire [7:0] puf_pair_idx;

    ironse04_puf_256 u_puf (
        .clk          (clk),
        .rst_n        (rst_sync_n),
        .wipe         (wipe),
        .start        (puf_start),
`ifdef SIMULATION
        .sim_flip_cnt (sim_puf_flips),
`endif
        .busy         (puf_busy),
        .done         (puf_done),
        .bit_valid    (puf_bit_valid),
        .pair_idx     (puf_pair_idx),
        .bit_val      (puf_bit_val)
    );

    wire         bch_start, bch_mode_decode, bch_busy, bch_done, bch_decode_fail;
    wire [4:0]   bch_err_count;
    wire [254:0] bch_word_in, bch_word_out;
    wire [123:0] bch_syn_in, bch_syn_out;

    ironse03_bch255 u_bch (
        .clk         (clk),
        .rst_n       (rst_sync_n),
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

    wire         ca_cmd_init, ca_cmd_absorb, ca_cmd_start, ca_busy, ca_done;
    wire [4:0]   ca_num_rounds;
    wire [127:0] ca_rate_in_s0, ca_rate_in_s1, ca_rate_in_s2, ca_rate_in_s3;
    wire [127:0] ca_rate_out_s0, ca_rate_out_s1, ca_rate_out_s2, ca_rate_out_s3;

    ironse05n_ca640_v3_d3_ed u_ca640_v3 (
        .clk          (clk),
        .rst_n        (rst_sync_n & ~wipe),
        .cmd_init     (ca_cmd_init),
        .cmd_absorb   (ca_cmd_absorb),
        .cmd_start    (ca_cmd_start),
        .num_rounds   (ca_num_rounds),
        .rate_in_s0   (ca_rate_in_s0),
        .rate_in_s1   (ca_rate_in_s1),
        .rate_in_s2   (ca_rate_in_s2),
        .rate_in_s3   (ca_rate_in_s3),
        .rand_a       (rand_a),
        .rand_b       (rand_b),
        .busy         (ca_busy),
        .done         (ca_done),
        .fault_alarm  (ca_fault_alarm),
        .rate_out_s0  (ca_rate_out_s0),
        .rate_out_s1  (ca_rate_out_s1),
        .rate_out_s2  (ca_rate_out_s2),
        .rate_out_s3  (ca_rate_out_s3)
`ifdef SIMULATION
        ,.sim_inject_fault (sim_inject_ca_fault)
`endif
    );

    wire       rr_cmd_birth, rr_cmd_provision, rr_cmd_spend, rr_cmd_replenish;
    wire       rr_pin_ok_m, rr_pin_ok_s_n;
    wire       rr_ready, rr_busy, rr_locked, rr_pin_grant, rr_nvm_err, rr_tamper_fault;
    wire [3:0] rr_tries_avail;
    wire [4:0] rr_wipe_epoch;
    wire [7:0] rr_head_ptr, rr_addr;
    wire [1:0] rr_op;
    wire       rr_strict, rr_req, rr_ack, rr_rdata;

    ironse05_reram_counter #(
        .N_CELLS     (256),
        .PIN_CELLS   (240),
        .EPOCH_CELLS (16),
        .ADDR_W      (8),
        .MAX_TRIES   (10)
    ) u_reram_cnt (
        .clk              (clk),
        .rst_n            (rst_sync_n),
        .factory_birth_en (birth_en_sync),
        .cmd_birth_init   (rr_cmd_birth),
        .cmd_provision    (rr_cmd_provision),
        .cmd_spend        (rr_cmd_spend),
        .cmd_replenish    (rr_cmd_replenish),
        .pin_ok_m         (rr_pin_ok_m),
        .pin_ok_s_n       (rr_pin_ok_s_n),
        .ready            (rr_ready),
        .busy             (rr_busy),
        .locked           (rr_locked),
        .pin_grant        (rr_pin_grant),
        .nvm_err          (rr_nvm_err),
        .tamper_fault     (rr_tamper_fault),
        .tries_avail      (rr_tries_avail),
        .wipe_epoch       (rr_wipe_epoch),
        .head_ptr         (rr_head_ptr),
        .rr_addr          (rr_addr),
        .rr_op            (rr_op),
        .rr_strict        (rr_strict),
        .rr_req           (rr_req),
        .rr_ack           (rr_ack),
        .rr_rdata         (rr_rdata)
    );

`ifndef SKY130_ASIC
    wire [15:0] rr_row_en_o, rr_col_en_o;
    wire        rr_en_rd_o, rr_en_set_o, rr_en_rst_o;
    wire        rr_dout_s_i = 1'b0;
    wire        rr_dout_l_i = 1'b0;
`endif

    ironse05n_reram_phy u_reram_phy (
        .clk               (clk),
        .rst_n             (rst_sync_n & ~wipe),
        .rr_addr           (rr_addr),
        .rr_op             (rr_op),
        .rr_strict         (rr_strict),
        .rr_req            (rr_req),
        .rr_ack            (rr_ack),
        .rr_rdata          (rr_rdata),
        .rr_row_en         (rr_row_en_o),
        .rr_col_en         (rr_col_en_o),
        .rr_en_rd          (rr_en_rd_o),
        .rr_en_set         (rr_en_set_o),
        .rr_en_rst         (rr_en_rst_o),
        .rr_dout_s         (rr_dout_s_i),
        .rr_dout_l         (rr_dout_l_i)
`ifdef SIMULATION
        ,.sim_bake_200c    (sim_bake_200c),
        .sim_force_dead_en (sim_force_dead_en),
        .sim_dead_addr     (sim_dead_addr)
`endif
    );

    ironse05n_vault_ca3 u_vault (
        .clk              (clk),
        .rst_n            (rst_sync_n),
        .tamper_alarm     (shield_alarm | ca_fault_alarm | trng_fault | glitch_alarm),
        .factory_birth_en (birth_en_sync),
        .rand_a           (rand_a),
        .rand_b           (rand_b),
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
        .ca_cmd_init      (ca_cmd_init),
        .ca_cmd_absorb    (ca_cmd_absorb),
        .ca_cmd_start     (ca_cmd_start),
        .ca_num_rounds    (ca_num_rounds),
        .ca_rate_in_s0    (ca_rate_in_s0),
        .ca_rate_in_s1    (ca_rate_in_s1),
        .ca_rate_in_s2    (ca_rate_in_s2),
        .ca_rate_in_s3    (ca_rate_in_s3),
        .ca_busy          (ca_busy),
        .ca_done          (ca_done),
        .ca_rate_out_s0   (ca_rate_out_s0),
        .ca_rate_out_s1   (ca_rate_out_s1),
        .ca_rate_out_s2   (ca_rate_out_s2),
        .ca_rate_out_s3   (ca_rate_out_s3),
        .rr_cmd_birth     (rr_cmd_birth),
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
        .rr_wipe_epoch    (rr_wipe_epoch),
        .rr_head_ptr      (rr_head_ptr),
        .wipe_o           (wipe),
        .busy_o           (busy_o),
        .locked_o         (locked_o),
        .tamper_o         (tamper_o)
    );
endmodule
