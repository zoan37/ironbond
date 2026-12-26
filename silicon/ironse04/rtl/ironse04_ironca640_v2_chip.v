// ============================================================================
// IronCA-640 v2 Standalone Tapeout Top (32-Bit MMIO Wrapper, 74 Bondable Pins)
// ============================================================================
// Wraps the zero-global-wire Double-Margolus GF(2^5)-MDS `ironse04_ironca640_v2`
// core with a standard 32-bit word-addressed MMIO interface (20 words = 640b)
// for clean `sky130B` 130nm GDSII tapeout & physical wirelength measurement!
// ============================================================================
`timescale 1ns / 1ps

module ironse04_ironca640_v2_chip (
    input  wire        clk,
    input  wire        rst_n,
    input  wire        wr_en,
    input  wire [4:0]  word_addr,  // 0..19 = 640-bit state words
    input  wire [31:0] wr_data,
    input  wire        start,
    output wire        busy,
    output wire        done,
    output wire [31:0] rd_data
);

    reg  [31:0] in_words [0:19];
    wire [639:0] state_in_bus;
    wire [639:0] state_out_bus;

    genvar gw;
    generate
        for (gw = 0; gw < 20; gw = gw + 1) begin : g_pack
            assign state_in_bus[gw*32 +: 32] = in_words[gw];
        end
    endgenerate

    integer iw;
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            for (iw = 0; iw < 20; iw = iw + 1)
                in_words[iw] <= 32'd0;
        end else if (wr_en && word_addr < 5'd20) begin
            in_words[word_addr] <= wr_data;
        end
    end

    ironse04_ironca640_v2 u_core (
        .clk       (clk),
        .rst_n     (rst_n),
        .start     (start),
        .state_in  (state_in_bus),
        .busy      (busy),
        .done      (done),
        .state_out (state_out_bus)
    );

    assign rd_data = (word_addr < 5'd20) ? state_out_bus[word_addr*32 +: 32] : 32'd0;

endmodule
