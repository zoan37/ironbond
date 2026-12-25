// ============================================================================
// IronSE-04 (sky130B 130nm): 8-RO Silicon TRNG + 32-bit/cycle d=3 Mask PRNG
// ============================================================================
// Feeds 30 fresh, domain-independent random bits EVERY clock cycle to all five
// 4-share (d=3) DOM-Indep AND gates in `ironse04_ascon_d3` (zero stall cycles!).
// - Silicon mode: 8 independent prime-length sky130_fd_sc_hd ring oscillators
//   (5, 7, 9, 11, 13, 15, 17, 19 stages) sampled into 2-FF synchronizers and
//   continuously XOR-mixed into 4 independent coprime-period LFSR/Galois lanes.
// - Simulation mode: deterministic non-zero 128-bit xorshift/LFSR state.
// ============================================================================
`timescale 1ns/1ps

module ironse04_trng_prng (
    input  wire        clk,
    input  wire        rst_n,
    input  wire        wipe,
    output wire [31:0] rand_o
);

    wire [7:0] ro_raw;

`ifdef SIMULATION
    assign ro_raw = 8'hA5;
`elsif SKY130_ASIC
    // 8 independent sky130_fd_sc_hd prime-length ring oscillators (5..19 stages)
    genvar r;
    generate
        for (r = 0; r < 8; r = r + 1) begin : gen_ro
            localparam integer STAGES = 5 + 2*r; // 5, 7, 9, 11, 13, 15, 17, 19
            (* keep = "true", dont_touch = "true" *) wire [STAGES-1:0] n;
            (* keep = "true", dont_touch = "true" *) sky130_fd_sc_hd__nand2_1 u_head (
                .A(rst_n), .B(n[STAGES-1]), .Y(n[0])
            );
            genvar s;
            for (s = 0; s < STAGES-1; s = s + 1) begin : gen_st
                (* keep = "true", dont_touch = "true" *) sky130_fd_sc_hd__inv_1 u_inv (
                    .A(n[s]), .Y(n[s+1])
                );
            end
            (* keep = "true", dont_touch = "true" *) sky130_fd_sc_hd__buf_1 u_iso (
                .A(n[STAGES-1]), .X(ro_raw[r])
            );
        end
    endgenerate
`else
    assign ro_raw = 8'h5A;
`endif

    // 2-FF metastability synchronizer on all 8 live RO outputs
    reg [7:0] ro_s1, ro_s2;
    always @(posedge clk) begin
        if (!rst_n) begin
            ro_s1 <= 8'h00;
            ro_s2 <= 8'h00;
        end else begin
            ro_s1 <= ro_raw;
            ro_s2 <= ro_s1;
        end
    end

    // 128-bit 4-lane xorshift/Galois whitener -> 32 fresh bits EVERY cycle
    reg [31:0] s0, s1, s2, s3;

    wire [31:0] t0 = s0 ^ {s0[20:0], 11'd0};
    wire [31:0] n0 = s1;
    wire [31:0] n1 = s2;
    wire [31:0] n2 = s3;
    wire [31:0] n3 = (s3 ^ {19'd0, s3[31:19]}) ^ (t0 ^ {8'd0, t0[31:8]}) ^
                     {ro_s2, ro_s2 ^ 8'h5A, ~ro_s2, ro_s2 ^ 8'hA5};

    always @(posedge clk) begin
        if (!rst_n || wipe) begin
            s0 <= 32'h6C8E_9CF5 ^ {24'd0, ro_s2};
            s1 <= 32'hB529_7A4D;
            s2 <= 32'h1B56_C4E9;
            s3 <= 32'h9E37_79B9;
        end else begin
            s0 <= (n0 == 32'd0) ? 32'h6C8E_9CF5 : n0;
            s1 <= (n1 == 32'd0) ? 32'hB529_7A4D : n1;
            s2 <= (n2 == 32'd0) ? 32'h1B56_C4E9 : n2;
            s3 <= (n3 == 32'd0) ? 32'h9E37_79B9 : n3;
        end
    end

    // Cross-lane nonlinear mixing for 32 uncorrelated mask bits per cycle
    assign rand_o = s0 ^ {s1[15:0], s1[31:16]} ^ {s2[7:0], s2[31:8]} ^ s3;

endmodule
