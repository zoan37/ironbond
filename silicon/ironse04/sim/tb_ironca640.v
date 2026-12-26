`timescale 1ns / 1ps

module tb_ironca640;
    reg          clk = 0;
    reg          rst_n = 0;
    reg          start = 0;
    reg  [639:0] state_in = 640'd0;
    wire         busy;
    wire         done;
    wire [639:0] state_out;

    ironse04_ironca640 dut (
        .clk(clk),
        .rst_n(rst_n),
        .start(start),
        .state_in(state_in),
        .busy(busy),
        .done(done),
        .state_out(state_out)
    );

    always #5 clk = ~clk;

    integer cyc;
    task run_vec;
        input [639:0] vec;
        input [31:0]  vid;
        begin
            @(negedge clk);
            state_in = vec;
            start = 1'b1;
            @(negedge clk);
            start = 1'b0;
            cyc = 0;
            while (!done && cyc < 40) begin
                @(posedge clk);
                cyc = cyc + 1;
            end
            $display("VEC%0d CYC=%0d OUT=%0160x", vid, cyc, state_out);
        end
    endtask

    integer i;
    reg [639:0] v1;
    initial begin
        rst_n = 1'b0;
        repeat (3) @(posedge clk);
        rst_n = 1'b1;
        @(posedge clk);

        // Vector 0: All-zero 640-bit state
        run_vec(640'd0, 0);

        // Vector 1: Cell i = (i*7 + 3) mod 32
        v1 = 640'd0;
        for (i = 0; i < 128; i = i + 1)
            v1[i*5 +: 5] = ((i * 7) + 3) & 31;
        run_vec(v1, 1);

        // Vector 2: Single-bit impulse at cell(0,0) bit 0
        run_vec(640'd1, 2);

        $finish;
    end
endmodule
