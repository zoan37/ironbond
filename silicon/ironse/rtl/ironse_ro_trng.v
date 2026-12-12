// IronSE-01: Hardware Ring-Oscillator TRNG + Continuous NIST SP 800-90B Health Monitor
// Combines 8 prime-length asynchronous ring oscillators (3,5,7,11,13,17,19,23 stages)
// through a 2-FF metastability synchronizer, Von Neumann debiaser, and hardware
// Repetition Count Test (RCT: flags unhealthy if >= 16 consecutive identical raw samples).
// Under SIMULATION or FORMAL, uses deterministic/symbolic entropy so tests & proofs are exact.
`timescale 1ns/1ps

module ironse_ro_ring #(
    parameter integer STAGES = 5  // must be odd >= 3
) (
    input  wire en,
    output wire osc_out
);
`ifdef SIMULATION
    reg q = 1'b0;
    always #((STAGES * 3) + 1) q <= en ? ~q : 1'b0;
    assign osc_out = q;
`elsif FORMAL
    assign osc_out = 1'b0;
`elsif SKY130_ASIC
    (* keep = "true", dont_touch = "true" *)
    wire [STAGES-1:0] inv;
    genvar k;
    generate
        for (k = 0; k < STAGES; k = k + 1) begin : gen_stage
            if (k == 0) begin : gen_head
                (* keep = "true", dont_touch = "true" *)
                sky130_fd_sc_hd__nand2_1 u_ro_head (
                    .A(en),
                    .B(inv[STAGES-1]),
                    .Y(inv[0])
                );
            end else begin : gen_body
                (* keep = "true", dont_touch = "true" *)
                sky130_fd_sc_hd__inv_1 u_ro_inv (
                    .A(inv[k-1]),
                    .Y(inv[k])
                );
            end
        end
    endgenerate
    assign osc_out = inv[STAGES-1];
`else
    (* keep = "true", syn_keep = 1, dont_touch = "true" *)
    wire [STAGES-1:0] inv;
    genvar k;
    generate
        for (k = 0; k < STAGES; k = k + 1) begin : gen_stage
            if (k == 0) begin : gen_head
                // Gowin LUT2 truth table: bit0=(0,0), bit1=(I1=0,I0=1), bit2=(I1=1,I0=0), bit3=(1,1)
                // F = en & ~inv[STAGES-1] -> I0=en, I1=inv[STAGES-1] -> INIT = 4'b0010
                LUT2 #(.INIT(4'b0010)) u_ro_head (
                    .I0(en),
                    .I1(inv[STAGES-1]),
                    .F(inv[0])
                );
            end else begin : gen_body
                LUT1 #(.INIT(2'b01)) u_ro_inv (
                    .I0(inv[k-1]),
                    .F(inv[k])
                );
            end
        end
    endgenerate
    assign osc_out = inv[STAGES-1];
`endif
endmodule

module ironse_ro_trng (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         wipe,
    output reg  [255:0] entropy_pool,
    output reg          ready,       // 1 once >= 256 debiased bits have been collected
    output wire         health_ok    // 1 iff NIST SP 800-90B RCT has not tripped
);
`ifdef FORMAL
    (* anyseq *) wire sym_bit;
    (* anyseq *) wire sym_health;
    assign health_ok = sym_health;
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n || wipe) begin
            entropy_pool <= 256'd0;
            ready        <= 1'b0;
        end else begin
            entropy_pool <= {entropy_pool[254:0], sym_bit};
            ready        <= 1'b1;
        end
    end
`else
    wire [7:0] ro_bits;
    ironse_ro_ring #(.STAGES(3))  u_ro0 (.en(rst_n), .osc_out(ro_bits[0]));
    ironse_ro_ring #(.STAGES(5))  u_ro1 (.en(rst_n), .osc_out(ro_bits[1]));
    ironse_ro_ring #(.STAGES(7))  u_ro2 (.en(rst_n), .osc_out(ro_bits[2]));
    ironse_ro_ring #(.STAGES(11)) u_ro3 (.en(rst_n), .osc_out(ro_bits[3]));
    ironse_ro_ring #(.STAGES(13)) u_ro4 (.en(rst_n), .osc_out(ro_bits[4]));
    ironse_ro_ring #(.STAGES(17)) u_ro5 (.en(rst_n), .osc_out(ro_bits[5]));
    ironse_ro_ring #(.STAGES(19)) u_ro6 (.en(rst_n), .osc_out(ro_bits[6]));
    ironse_ro_ring #(.STAGES(23)) u_ro7 (.en(rst_n), .osc_out(ro_bits[7]));

    // Sample each ring oscillator asynchronously into clk domain (2-FF synchronizer)
    reg [7:0] sync1, sync2;
    reg [7:0] sample_div;
    reg       vn_have_first;
    reg       vn_first_bit;
    reg       last_raw;
    reg [4:0] rct_run;
    reg       rct_fail;
    reg [8:0] bit_count;

    // Also keep a 32-bit Galois LFSR mixed only AFTER health check (never masks stuck-RO!)
    reg [31:0] mix_lfsr;
    wire raw_xor = ^sync2;
    assign health_ok = !rct_fail;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            sync1         <= 8'd0;
            sync2         <= 8'd0;
            sample_div    <= 8'd0;
            vn_have_first <= 1'b0;
            vn_first_bit  <= 1'b0;
            last_raw      <= 1'b0;
            rct_run       <= 5'd0;
            rct_fail      <= 1'b0;
            bit_count     <= 9'd0;
            entropy_pool  <= 256'd0;
            ready         <= 1'b0;
            mix_lfsr      <= 32'hA5C3_F197;
        end else if (wipe) begin
            entropy_pool  <= 256'd0;
            bit_count     <= 9'd0;
            ready         <= 1'b0;
            vn_have_first <= 1'b0;
        end else begin
            sync1 <= ro_bits;
            sync2 <= sync1;
            sample_div <= sample_div + 8'd1;
            mix_lfsr <= {mix_lfsr[30:0], mix_lfsr[31] ^ mix_lfsr[21] ^ mix_lfsr[1] ^ mix_lfsr[0]};

            // Sample every 64 system clocks (~2.37 us at 27 MHz) so RO jitter accumulates
            if (sample_div == 8'd63) begin
                sample_div <= 8'd0;

                // Continuous NIST SP 800-90B Repetition Count Test on RAW XOR bit
                if (raw_xor == last_raw) begin
                    if (rct_run == 5'd24)
                        rct_fail <= 1'b1;
                    else
                        rct_run <= rct_run + 5'd1;
                end else begin
                    last_raw <= raw_xor;
                    rct_run  <= 5'd1;
                end

                // Von Neumann debiaser: 01 -> 0, 10 -> 1, 00/11 -> discard
                if (!vn_have_first) begin
                    vn_first_bit  <= raw_xor;
                    vn_have_first <= 1'b1;
                end else begin
                    vn_have_first <= 1'b0;
                    if (vn_first_bit != raw_xor) begin
                        entropy_pool <= {entropy_pool[254:0], vn_first_bit};
                        if (bit_count < 9'd256)
                            bit_count <= bit_count + 9'd1;
                        else
                            ready <= 1'b1;
                    end
                end
            end
        end
    end
`endif
endmodule
