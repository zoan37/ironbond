// IronSE-02 (Rev 2.2 First-Silicon Hardened) — wafer.space GF180MCU (gf180mcuD) Chip Core
// 100% Zero-CPU, Zero-Firmware, Post-Quantum Symmetric, Formally-Verified Secure Element
//
// Pinout (compatible with wafer.space default breakout PCB across 0p5x0p5 / 0p5x1 / 1x1 slots):
//   clk_PAD        : System clock input (20 MHz nominal; signed off 3.0V-5.5V, works 4-25 MHz)
//   rst_n_PAD      : Active-low hardware reset (Schmitt input + internal PD; 2-FF synchronized)
//   input_PAD[0]   : spi_cs_n      (SPI Mode-0 CS#, internal pull-up)
//   input_PAD[1]   : spi_sck       (SPI Mode-0 SCK, 10 kHz .. clk/8, internal pull-down)
//   input_PAD[2]   : spi_mosi      (SPI Mode-0 MOSI, internal pull-down)
//   input_PAD[3]   : canary_en     (Glitch canary enable, internal pull-up = ON by default)
//   bidir_PAD[0]   : spi_miso      (SPI Mode-0 MISO, fast slew, true High-Z when spi_cs_n=1)
//   bidir_PAD[1]   : trng_health_ok (out, slow slew)
//   bidir_PAD[2]   : session_active (out, slow slew)
//   bidir_PAD[3]   : provisioned    (out, slow slew)
//   bidir_PAD[4]   : unlocked       (out, slow slew)
//   bidir_PAD[5]   : locked         (out, slow slew)
//   bidir_PAD[6]   : tamper_alarm   (out, registered, slow slew)
//   bidir_PAD[7]   : canary_alarm   (out, slow slew)
//   bidir_PAD[8]   : puf_ready      (out, slow slew)
//   bidir_PAD[9]   : trng_ready     (out, slow slew)
//   bidir_PAD[10]  : cmd_ready      (out, slow slew)
//   bidir_PAD[11]  : lockstep_fault (out, registered, slow slew)
//   bidir_PAD[15:12]: attempts_left[3:0] (out, slow slew)
//   bidir_PAD[16]  : heartbeat      (out, clk / 2^23 ~2.4 Hz alive indicator)
//   bidir_PAD[17]  : ro_mon_out     (out, matched 25-stage RO / 1024 bench frequency monitor)
//   bidir_PAD[18]  : fault_inject   (in, Schmitt + PD, 8-clk debounced active-high glitch trigger)
//   bidir_PAD[26:19]: tamper_ext[7:0] (in, Schmitt + PD, 8-clk debounced external tamper bus)
//   bidir_PAD[34:27]: dev_strap[7:0]  (in, Schmitt + PD, boot-latched PUF diversity strap)
//   bidir_PAD[35]  : puf_bypass     (in, Schmitt + PD=0 -> real PUF ON; pull HIGH for Rev 1 deterministic root)
//   bidir_PAD[36]  : resp_ready     (out, slow slew: HIGH when SPI response frame is latched & ready to read!)
//   bidir_PAD[37+] : unused (Hi-Z input disabled + internal PD, zero board contention!)

`default_nettype none

module chip_core #(
    parameter NUM_INPUT_PADS = 4,
    parameter NUM_BIDIR_PADS = 44,
    parameter NUM_ANALOG_PADS = 6
) (
`ifdef USE_POWER_PINS
    inout  wire VDD,
    inout  wire VSS,
`endif
    input  wire clk,
    input  wire rst_n,

    input  wire [NUM_INPUT_PADS-1:0]  input_in,
    output wire [NUM_INPUT_PADS-1:0]  input_pu,
    output wire [NUM_INPUT_PADS-1:0]  input_pd,

    input  wire [NUM_BIDIR_PADS-1:0]  bidir_in,
    output wire [NUM_BIDIR_PADS-1:0]  bidir_out,
    output wire [NUM_BIDIR_PADS-1:0]  bidir_oe,
    output wire [NUM_BIDIR_PADS-1:0]  bidir_cs,
    output wire [NUM_BIDIR_PADS-1:0]  bidir_sl,
    output wire [NUM_BIDIR_PADS-1:0]  bidir_ie,
    output wire [NUM_BIDIR_PADS-1:0]  bidir_pu,
    output wire [NUM_BIDIR_PADS-1:0]  bidir_pd,

    inout  wire [NUM_ANALOG_PADS-1:0] analog
);
    // -------------------------------------------------------------------------
    // 1. 2-FF Async-Assert, Sync-Deassert Reset Synchronizer
    // -------------------------------------------------------------------------
    (* keep = "true" *) reg [1:0] rst_sync;
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) rst_sync <= 2'b00;
        else        rst_sync <= {rst_sync[0], 1'b1};
    end
    wire rst_n_sync = rst_sync[1];

    // -------------------------------------------------------------------------
    // 2. Pad Pull-Up / Pull-Down, Synchronization, Debounce & Boot Latch
    // -------------------------------------------------------------------------
    // input_in[0]=spi_cs_n (PU), [1]=spi_sck (PD), [2]=spi_mosi (PD), [3]=canary_en (PU)
    assign input_pu = 4'b1001;
    assign input_pd = 4'b0110;

    wire spi_cs_n_in  = input_in[0];
    wire spi_sck_in   = input_in[1];
    wire spi_mosi_in  = input_in[2];
    wire canary_en_in = input_in[3];

    wire       fault_inject_in = bidir_in[18];
    wire [7:0] tamper_ext_in   = bidir_in[26:19];
    wire [7:0] dev_strap_in    = bidir_in[34:27];
    wire       puf_bypass_in   = bidir_in[35];

    reg [1:0] canary_en_s, fault_inject_s, puf_bypass_s;
    reg [7:0] tamper_ext_s1, tamper_ext_s2;
    reg [7:0] dev_strap_s1, dev_strap_s2;
    reg [7:0] dev_strap_latched;
    reg       puf_bypass_latched;
    reg       strap_locked;

    // 8-consecutive-clock debounce on external tamper/fault pads (eliminates breadboard crosstalk!)
    reg [2:0] fault_deb_cnt;
    reg       fault_deb_trip;
    reg [2:0] tamper_deb_cnt;
    reg       tamper_deb_trip;

    wire puf_raw_ready;

    always @(posedge clk) begin
        if (!rst_n_sync) begin
            canary_en_s        <= 2'b11;
            fault_inject_s     <= 2'b00;
            puf_bypass_s       <= 2'b00;
            tamper_ext_s1      <= 8'd0;
            tamper_ext_s2      <= 8'd0;
            dev_strap_s1       <= 8'd0;
            dev_strap_s2       <= 8'd0;
            dev_strap_latched  <= 8'd0;
            puf_bypass_latched <= 1'b0;
            strap_locked       <= 1'b0;
            fault_deb_cnt      <= 3'd0;
            fault_deb_trip     <= 1'b0;
            tamper_deb_cnt     <= 3'd0;
            tamper_deb_trip    <= 1'b0;
        end else begin
            canary_en_s    <= {canary_en_s[0], canary_en_in};
            fault_inject_s <= {fault_inject_s[0], fault_inject_in};
            puf_bypass_s   <= {puf_bypass_s[0], puf_bypass_in};
            tamper_ext_s1  <= tamper_ext_in;
            tamper_ext_s2  <= tamper_ext_s1;
            dev_strap_s1   <= dev_strap_in;
            dev_strap_s2   <= dev_strap_s1;

            // Capture board straps once while PUF is warming up, then freeze permanently!
            if (!strap_locked) begin
                dev_strap_latched  <= dev_strap_s2;
                puf_bypass_latched <= puf_bypass_s[1];
                if (puf_raw_ready) strap_locked <= 1'b1;
            end

            // Sticky 8-clock debounce for fault_inject
            if (fault_inject_s[1]) begin
                if (fault_deb_cnt == 3'd7) fault_deb_trip <= 1'b1;
                else                       fault_deb_cnt  <= fault_deb_cnt + 3'd1;
            end else begin
                fault_deb_cnt <= 3'd0;
            end

            // Sticky 8-clock debounce for external tamper_ext[7:0]
            if (|tamper_ext_s2) begin
                if (tamper_deb_cnt == 3'd7) tamper_deb_trip <= 1'b1;
                else                        tamper_deb_cnt  <= tamper_deb_cnt + 3'd1;
            end else begin
                tamper_deb_cnt <= 3'd0;
            end
        end
    end

    // -------------------------------------------------------------------------
    // 3. IronSE-02 Rev 2.2 Core Subsystems (Zero-CPU, Pure Hardwired Verilog)
    // -------------------------------------------------------------------------
    wire canary_alarm, canary_tamper_raw;
    ironse02_glitch_canary u_canary (
        .clk            (clk),
        .rst_n          (rst_n_sync),
        .fault_inject   (1'b0),
        .tamper_analog  (8'd0),
        .canary_sim_bad (1'b0),
        .canary_alarm   (canary_alarm),
        .tamper_any     (canary_tamper_raw)
    );

    wire vault_tamper_any = (canary_alarm & canary_en_s[1]) | fault_deb_trip | tamper_deb_trip;

    wire tamper_alarm_w, lockstep_fault_w;
    reg  tamper_alarm_r, lockstep_fault_r;
    always @(posedge clk) begin
        if (!rst_n_sync) begin
            tamper_alarm_r   <= 1'b0;
            lockstep_fault_r <= 1'b0;
        end else begin
            tamper_alarm_r   <= tamper_alarm_w;
            lockstep_fault_r <= lockstep_fault_w;
        end
    end

    wire [15:0] puf_raw_bits;
    ironse02_puf u_puf (
        .clk     (clk),
        .rst_n   (rst_n_sync),
        .wipe    (tamper_alarm_r),
        .ready   (puf_raw_ready),
        .raw_puf (puf_raw_bits)
    );

    wire         trng_ready, trng_health_ok;
    wire [255:0] trng_pool;
    ironse02_ro_trng u_trng (
        .clk          (clk),
        .rst_n        (rst_n_sync),
        .wipe         (tamper_alarm_r),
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
    wire         spi_miso_int;
    wire         spi_resp_ready;

    ironse02_spi_slave u_spi (
        .clk         (clk),
        .rst_n       (rst_n_sync),
        .wipe        (tamper_alarm_w), // Rev 2.5: true 1-cycle SPI buffer zeroization matching u_vault!
        .spi_sck     (spi_sck_in),
        .spi_mosi    (spi_mosi_in),
        .spi_miso    (spi_miso_int),
        .spi_cs_n    (spi_cs_n_in),
        .cmd_valid   (cmd_valid),
        .cmd_code    (cmd_code),
        .cmd_len     (cmd_len),
        .cmd_arg     (cmd_arg),
        .cmd_ready   (cmd_ready),
        .resp_valid  (resp_valid),
        .resp_status (resp_status),
        .resp_len    (resp_len),
        .resp_data   (resp_data),
        .resp_ready  (spi_resp_ready)
    );

    wire       provisioned, unlocked, locked, session_active;
    wire [3:0] attempts_left;

    // Real physical PUF by default (puf_bypass=0); if puf_bypass=1, enables full bench bring-up
    // override for PUF + TRNG (always waits for puf_raw_ready so straps lock cleanly before boot!)
    wire [15:0] puf_effective   = (puf_bypass_latched ? 16'hA5C3 : puf_raw_bits) ^ {8'd0, dev_strap_latched};
    wire        puf_ready_eff   = puf_raw_ready;
    wire        trng_ready_eff  = trng_ready | (puf_bypass_latched & puf_raw_ready);
    wire        trng_health_eff = trng_health_ok | puf_bypass_latched;

    ironse02_vault_lockstep #(
        .PRODUCTION_MODE(1'b0)
    ) u_vault (
        .clk                (clk),
        .rst_n              (rst_n_sync),
        .tamper_any         (vault_tamper_any),
        .puf_raw_ready      (puf_ready_eff),
        .puf_raw_bits       (puf_effective),
        .trng_ready         (trng_ready_eff),
        .trng_health_ok     (trng_health_eff),
        .trng_pool          (trng_pool),
        .otp_pair_key       (256'd0),
        .otp_dev_root_key   (256'd0),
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
        .tamper_alarm       (tamper_alarm_w),
        .lockstep_fault_out (lockstep_fault_w),
        .attempts_left      (attempts_left)
    );

    // -------------------------------------------------------------------------
    // 4. Bench Diagnostics: Heartbeat LED + Glitch-Free 25-Stage RO / 1024 Monitor
    // -------------------------------------------------------------------------
    reg [22:0] hb_cnt;
    reg        ro_mon_clr_n_q, ro_mon_run_q;
    always @(posedge clk) begin
        if (!rst_n_sync || tamper_alarm_r) begin
            hb_cnt         <= 23'd0;
            ro_mon_clr_n_q <= 1'b0;
            ro_mon_run_q   <= 1'b0;
        end else begin
            hb_cnt         <= hb_cnt + 23'd1;
            ro_mon_clr_n_q <= 1'b1;
            ro_mon_run_q   <= ro_mon_clr_n_q; // Enable RO 1 cycle after releasing clear!
        end
    end

    wire ro_mon_raw;
    ironse02_ro_ring #(.STAGES(25)) u_ro_mon (
        .en      (ro_mon_run_q),
        .osc_out (ro_mon_raw)
    );
    wire [9:0] ro_mon_div;
    ironse02_tff_async u_rm0 (.clk_in(ro_mon_raw), .rst_n(ro_mon_clr_n_q), .q(ro_mon_div[0]));
    genvar m;
    generate
        for (m = 1; m < 10; m = m + 1) begin : gen_rmon
            ironse02_tff_async u_rm (.clk_in(~ro_mon_div[m-1]), .rst_n(ro_mon_clr_n_q), .q(ro_mon_div[m]));
        end
    endgenerate

    // -------------------------------------------------------------------------
    // 5. Bidirectional Pad Muxing (True High-Z SPI MISO, Slow-Slew Status, Safe Unused)
    // -------------------------------------------------------------------------
    wire [NUM_BIDIR_PADS-1:0] out_bus;
    wire [NUM_BIDIR_PADS-1:0] oe_bus;
    wire [NUM_BIDIR_PADS-1:0] ie_bus;
    wire [NUM_BIDIR_PADS-1:0] cs_bus;
    wire [NUM_BIDIR_PADS-1:0] sl_bus;
    wire [NUM_BIDIR_PADS-1:0] pd_bus;

    assign out_bus[0]     = spi_miso_int;
    assign out_bus[1]     = trng_health_ok;
    assign out_bus[2]     = session_active;
    assign out_bus[3]     = provisioned;
    assign out_bus[4]     = unlocked;
    assign out_bus[5]     = locked;
    assign out_bus[6]     = tamper_alarm_r;
    assign out_bus[7]     = canary_alarm;
    assign out_bus[8]     = puf_ready_eff;
    assign out_bus[9]     = trng_ready;
    assign out_bus[10]    = cmd_ready;
    assign out_bus[11]    = lockstep_fault_r;
    assign out_bus[15:12] = attempts_left;
    assign out_bus[16]    = hb_cnt[22];
    assign out_bus[17]    = ro_mon_div[9];
    assign out_bus[35:18] = 18'd0;
    assign out_bus[36]    = spi_resp_ready;

    // Output enables: [0]=~spi_cs_n & rst_n_sync (High-Z when deselected OR in reset!)
    assign oe_bus[0]     = (~spi_cs_n_in) & rst_n_sync;
    assign oe_bus[17:1]  = 17'h1FFFF;
    assign oe_bus[35:18] = 18'd0;
    assign oe_bus[36]    = 1'b1;

    assign ie_bus[17:0]  = 18'd0;
    assign ie_bus[35:18] = 18'h3FFFF;
    assign ie_bus[36]    = 1'b0;

    assign cs_bus[17:0]  = 18'd0;
    assign cs_bus[35:18] = 18'h3FFFF; // Schmitt trigger on all sensor/strap inputs
    assign cs_bus[36]    = 1'b0;

    // Fast slew on spi_miso [0], slow slew (SL=1) on status/LED outputs to cut SSO rail bounce
    assign sl_bus[0]     = 1'b0;
    assign sl_bus[17:1]  = 17'h1FFFF;
    assign sl_bus[35:18] = 18'd0;
    assign sl_bus[36]    = 1'b1;

    assign pd_bus[17:0]  = 18'd0;
    assign pd_bus[35:18] = 18'h3FFFF; // Internal pull-down on all sensor/strap inputs
    assign pd_bus[36]    = 1'b0;

    // Unused pads [37+]: safe Hi-Z input-disabled with internal pull-down (zero contention!)
    generate
        if (NUM_BIDIR_PADS > 37) begin : gen_unused_pads
            assign out_bus[NUM_BIDIR_PADS-1:37] = {(NUM_BIDIR_PADS-37){1'b0}};
            assign oe_bus[NUM_BIDIR_PADS-1:37]  = {(NUM_BIDIR_PADS-37){1'b0}};
            assign ie_bus[NUM_BIDIR_PADS-1:37]  = {(NUM_BIDIR_PADS-37){1'b0}};
            assign cs_bus[NUM_BIDIR_PADS-1:37]  = {(NUM_BIDIR_PADS-37){1'b0}};
            assign sl_bus[NUM_BIDIR_PADS-1:37]  = {(NUM_BIDIR_PADS-37){1'b0}};
            assign pd_bus[NUM_BIDIR_PADS-1:37]  = {(NUM_BIDIR_PADS-37){1'b1}};
        end
    endgenerate

    assign bidir_out = out_bus;
    assign bidir_oe  = oe_bus;
    assign bidir_ie  = ie_bus;
    assign bidir_cs  = cs_bus;
    assign bidir_sl  = sl_bus;
    assign bidir_pu  = {NUM_BIDIR_PADS{1'b0}};
    assign bidir_pd  = pd_bus;

    wire _unused_ok = &{1'b0, canary_tamper_raw, bidir_in[17:0], bidir_in[NUM_BIDIR_PADS-1:36]};
endmodule

`default_nettype wire
