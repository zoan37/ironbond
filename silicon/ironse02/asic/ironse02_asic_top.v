// IronSE-02 — Tier-2-Architected SkyWater 130nm ASIC Top Wrapper
// Exposes SPI Mode-0 Slave + 8-bit Analog Tamper Sensor Bus + Live Lockstep Status
`timescale 1ns/1ps

module ironse02_asic_top (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         spi_sck,
    input  wire         spi_mosi,
    output wire         spi_miso,
    input  wire         spi_cs_n,
    input  wire [7:0]   tamper_analog,    // Foundry active mesh, optical/laser, voltage, clock, temp sensors
    input  wire [255:0] otp_pair_key,     // Foundry eFuse/OTP per-device pairing key (PRODUCTION_MODE=1)
    input  wire [255:0] otp_dev_root_key, // Foundry eFuse/OTP per-device root secret mixed with PUF
    output wire         trng_health_ok,
    output wire         session_active,
    output wire         provisioned,
    output wire         unlocked,
    output wire         locked,
    output wire         tamper_alarm,
    output wire [3:0]   attempts_left
);
    wire canary_alarm, tamper_any;
    ironse02_glitch_canary u_canary (
        .clk            (clk),
        .rst_n          (rst_n),
        .fault_inject   (1'b0),
        .tamper_analog  (tamper_analog),
        .canary_sim_bad (1'b0),
        .canary_alarm   (canary_alarm),
        .tamper_any     (tamper_any)
    );

    wire        puf_raw_ready;
    wire [15:0] puf_raw_bits;
    ironse02_puf u_puf (
        .clk     (clk),
        .rst_n   (rst_n),
        .wipe    (tamper_alarm),
        .ready   (puf_raw_ready),
        .raw_puf (puf_raw_bits)
    );

    wire         trng_ready;
    wire [255:0] trng_pool;
    ironse02_ro_trng u_trng (
        .clk          (clk),
        .rst_n        (rst_n),
        .wipe         (tamper_alarm),
        .entropy_pool (trng_pool),
        .ready        (trng_ready),
        .health_ok    (trng_health_ok)
    );

    wire         cmd_valid, cmd_ready;
    wire [7:0]   cmd_code;
    wire [5:0]   cmd_len;
    wire [447:0] cmd_arg;
    wire         resp_valid;
    wire [7:0]   resp_status;
    wire [5:0]   resp_len;
    wire [447:0] resp_data;

    ironse02_spi_slave u_spi (
        .clk         (clk),
        .rst_n       (rst_n),
        .wipe        (tamper_alarm),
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
        .resp_ready  ()
    );

    wire lockstep_fault;
    ironse02_vault_lockstep #(
        .PRODUCTION_MODE(1'b1)
    ) u_vault (
        .clk                (clk),
        .rst_n              (rst_n),
        .tamper_any         (tamper_any),
        .puf_raw_ready      (puf_raw_ready),
        .puf_raw_bits       (puf_raw_bits),
        .trng_ready         (trng_ready),
        .trng_health_ok     (trng_health_ok),
        .trng_pool          (trng_pool),
        .otp_pair_key       (otp_pair_key),
        .otp_dev_root_key   (otp_dev_root_key),
        .cmd_valid          (cmd_valid),
        .cmd_code           (cmd_code),
        .cmd_len            (cmd_len),
        .cmd_arg            (cmd_arg),
        .cmd_ready          (cmd_ready),
        .resp_valid         (resp_valid),
        .resp_status        (resp_status),
        .resp_len           (resp_len),
        .resp_data          (resp_data),
        .provisioned        (provisioned),
        .unlocked           (unlocked),
        .locked             (locked),
        .session_active     (session_active),
        .tamper_alarm       (tamper_alarm),
        .lockstep_fault_out (lockstep_fault),
        .attempts_left      (attempts_left)
    );
endmodule
