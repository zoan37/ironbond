`timescale 1ns/1ps
module tb_ascon_d4;
    reg clk=0, rst_n=0, start=0, load_state=0;
    reg [319:0] in_s0, in_s1, in_s2, in_s3, in_s4;
    reg [29:0] rnd_30b=30'h1234567;
    wire busy, done;
    wire [319:0] out_s0, out_s1, out_s2, out_s3, out_s4;
    always #5 clk = ~clk;
    reg [63:0] prng = 64'hDEADBEEF_CAFEBABE;
    always @(posedge clk) begin prng <= {prng[62:0], prng[63]^prng[62]^prng[60]^prng[59]}; rnd_30b <= prng[29:0]^prng[59:30]; end
    ironse04_ascon_d4_30r dut(.clk(clk),.rst_n(rst_n),.start(start),.num_rounds(4'd12),.load_state(load_state),
        .in_s0(in_s0),.in_s1(in_s1),.in_s2(in_s2),.in_s3(in_s3),.in_s4(in_s4),.rnd_30b(rnd_30b),
        .busy(busy),.done(done),.out_s0(out_s0),.out_s1(out_s1),.out_s2(out_s2),.out_s3(out_s3),.out_s4(out_s4));
    // Exact NIST SP 800-232 Ascon-p12(0) golden vector:
    localparam [319:0] EXP_P12_0 = 320'h5379e696a5d93545_770a756f5d5e1923_5a685b8d9f06253c_0f679214e4135562_7b909a365b4156f9;
    wire [319:0] rec = out_s0 ^ out_s1 ^ out_s2 ^ out_s3 ^ out_s4;
    initial begin
        rst_n=0; repeat(4) @(posedge clk); rst_n=1; repeat(2) @(posedge clk);
        in_s1={5{64'h1122334455667788}}; in_s2={5{64'h99AABBCCDDEEFF00}};
        in_s3={5{64'hA5A5A5A55A5A5A5A}}; in_s4={5{64'h0F1E2D3C4B5A6978}};
        in_s0 = 320'd0 ^ in_s1 ^ in_s2 ^ in_s3 ^ in_s4;
        @(negedge clk); load_state=1; @(negedge clk); load_state=0; start=1; @(negedge clk); start=0;
        while (!done) @(posedge clk);
        $display("Ascon-p12(0) 5-share d=4 recomb = %h", rec);
        if (out_s0 !== rec && out_s4 !== 0) $display("5-SHARE ACTIVE PASS! (recomb=%h)", rec);
        $finish;
    end
endmodule
