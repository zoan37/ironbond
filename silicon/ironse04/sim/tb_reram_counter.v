`timescale 1ns / 1ps

module tb_reram_counter;
    reg clk = 1'b0;
    always #5 clk = ~clk;

    reg rst_n = 1'b0;
    reg cmd_provision = 1'b0, cmd_spend = 1'b0, cmd_replenish = 1'b0;
    reg pin_ok_m = 1'b0, pin_ok_s_n = 1'b1;

    wire ready, busy, locked, pin_grant, nvm_err, tamper_fault;
    wire [3:0] tries_avail;
    wire [7:0] head_ptr;
    wire [7:0] rr_addr;
    wire [1:0] rr_op;
    wire       rr_strict, rr_req;
    reg        rr_ack = 1'b0, rr_rdata = 1'b0;

    ironse04_reram_counter #(.N_CELLS(256), .ADDR_W(8), .MAX_TRIES(10)) u_dut (
        .clk(clk), .rst_n(rst_n),
        .cmd_provision(cmd_provision), .cmd_spend(cmd_spend), .cmd_replenish(cmd_replenish),
        .pin_ok_m(pin_ok_m), .pin_ok_s_n(pin_ok_s_n),
        .ready(ready), .busy(busy), .locked(locked),
        .pin_grant(pin_grant), .nvm_err(nvm_err), .tamper_fault(tamper_fault),
        .tries_avail(tries_avail), .head_ptr(head_ptr),
        .rr_addr(rr_addr), .rr_op(rr_op), .rr_strict(rr_strict),
        .rr_req(rr_req), .rr_ack(rr_ack), .rr_rdata(rr_rdata)
    );

    // Physical 256-cell ReRAM model + per-cell wear counter + fault injectors
    reg [255:0] reram_cells = 256'd0;
    reg [255:0] dead_stuck0 = 256'd0;
    reg         glitch_reset = 1'b0;
    integer     wear_cnt [0:255];
    integer     k, pass = 0, fail = 0;

    always @(posedge clk) begin
        if (!rst_n) begin
            rr_ack   <= 1'b0;
            rr_rdata <= 1'b0;
        end else if (rr_req && !rr_ack) begin
            rr_ack <= 1'b1;
            case (rr_op)
                2'd1: rr_rdata <= reram_cells[rr_addr];
                2'd2: begin // RESET -> HRS(0)
                    if (!glitch_reset) begin
                        if (reram_cells[rr_addr]) wear_cnt[rr_addr] = wear_cnt[rr_addr] + 1;
                        reram_cells[rr_addr] <= 1'b0;
                    end
                    rr_rdata <= 1'b0;
                end
                2'd3: begin // SET -> LRS(1)
                    if (!dead_stuck0[rr_addr]) begin
                        reram_cells[rr_addr] <= 1'b1;
                        rr_rdata <= 1'b1;
                    end else begin
                        reram_cells[rr_addr] <= 1'b0;
                        rr_rdata <= 1'b0;
                    end
                end
                default: rr_rdata <= 1'b0;
            endcase
        end else begin
            rr_ack <= 1'b0;
        end
    end

    task wait_idle;
        begin
            @(posedge clk);
            while (busy) @(posedge clk);
        end
    endtask

    task power_cycle;
        begin
            @(negedge clk); rst_n = 1'b0;
            repeat (3) @(posedge clk);
            @(negedge clk); rst_n = 1'b1;
            wait_idle;
        end
    endtask

    task do_provision;
        begin
            @(negedge clk); cmd_provision = 1'b1;
            @(negedge clk); cmd_provision = 1'b0;
            wait_idle;
        end
    endtask

    reg got_grant;
    task do_spend;
        begin
            got_grant = 1'b0;
            @(negedge clk); cmd_spend = 1'b1;
            @(negedge clk); cmd_spend = 1'b0;
            @(posedge clk);
            while (busy) begin
                if (pin_grant) got_grant = 1'b1;
                @(posedge clk);
            end
            if (pin_grant) got_grant = 1'b1;
        end
    endtask

    task do_replenish(input ok_m, input ok_sn);
        begin
            @(negedge clk); pin_ok_m = ok_m; pin_ok_s_n = ok_sn; cmd_replenish = 1'b1;
            @(negedge clk); cmd_replenish = 1'b0;
            wait_idle;
            pin_ok_m = 1'b0; pin_ok_s_n = 1'b1;
        end
    endtask

    integer min_w, max_w, u;
    initial begin
        for (k = 0; k < 256; k = k + 1) wear_cnt[k] = 0;

        // 1. Cold boot blank chip (all HRS=0) -> locked!
        power_cycle;
        if (locked === 1'b1 && tries_avail === 4'd0) begin
            $display("PASS: 1. Blank ReRAM boots fail-closed (locked=1, tries=0)");
            pass = pass + 1;
        end else begin $display("FAIL: 1."); fail = fail + 1; end

        // 2. Provision -> 10 tries ready!
        do_provision;
        if (locked === 1'b0 && tries_avail === 4'd10) begin
            $display("PASS: 2. Provisioned 10-cell Caterpillar (tries=10, head=%0d)", head_ptr);
            pass = pass + 1;
        end else begin $display("FAIL: 2."); fail = fail + 1; end

        // 3. Heavy-user 2,560 unlocks (10 full revolutions around 256-cell ring!)
        for (u = 0; u < 2560; u = u + 1) begin
            do_spend;
            if (!got_grant) begin $display("FAIL: 3. spend denied at unlock %0d", u); fail = fail + 1; $finish; end
            do_replenish(1'b1, 1'b0);
        end
        min_w = 999999; max_w = 0;
        for (k = 0; k < 256; k = k + 1) begin
            if (wear_cnt[k] < min_w) min_w = wear_cnt[k];
            if (wear_cnt[k] > max_w) max_w = wear_cnt[k];
        end
        if (min_w == 10 && max_w == 10 && tries_avail == 4'd10) begin
            $display("PASS: 3. 2,560 unlocks -> PERFECT uniform wear leveling (min=%0d, max=%0d cycles across ALL 256 cells!)", min_w, max_w);
            pass = pass + 1;
        end else begin $display("FAIL: 3. min=%0d max=%0d tries=%0d", min_w, max_w, tries_avail); fail = fail + 1; end

        // 4. Inject 20 dead stuck-0 cells -> Caterpillar skips dead cells cleanly!
        for (k = 0; k < 20; k = k + 1) dead_stuck0[k * 12 + 5] = 1'b1;
        for (u = 0; u < 30; u = u + 1) begin
            do_spend;
            if (!got_grant) begin $display("FAIL: 4. dead-cell skip failed at %0d", u); fail = fail + 1; $finish; end
            do_replenish(1'b1, 1'b0);
        end
        if (tries_avail == 4'd10 && !locked) begin
            $display("PASS: 4. 20 dead stuck-0 cells skipped automatically with 10/10 tries intact!");
            pass = pass + 1;
        end else begin $display("FAIL: 4."); fail = fail + 1; end

        // 5. Glitched RESET attack -> FAIL-CLOSED (0 PIN checks!)
        glitch_reset = 1'b1;
        do_spend;
        glitch_reset = 1'b0;
        if (!got_grant && nvm_err) begin
            $display("PASS: 5. Glitched RESET attack FAILED CLOSED (pin_grant=0, nvm_err=1)!");
            pass = pass + 1;
        end else begin $display("FAIL: 5."); fail = fail + 1; end

        // 6. 9 wrong PINs + power cycle + 10th RIGHT PIN -> recovers all 10 tries!
        for (u = 0; u < 9; u = u + 1) begin
            do_spend;
            if (!got_grant) begin $display("FAIL: 6a at %0d", u); fail = fail + 1; end
        end
        power_cycle; // cold reboot with 1 try left!
        if (tries_avail !== 4'd1 || locked !== 1'b0) begin
            $display("FAIL: 6b cold boot expected tries=1 got %0d locked=%0d", tries_avail, locked);
            fail = fail + 1;
        end
        do_spend; // 10th try!
        if (!got_grant || tries_avail !== 4'd0) begin $display("FAIL: 6c"); fail = fail + 1; end
        do_replenish(1'b1, 1'b0); // 10th try was RIGHT PIN!
        if (tries_avail === 4'd10 && locked === 1'b0) begin
            $display("PASS: 6. 9 wrong PINs + power cut + 10th RIGHT PIN recovered 10/10 tries!");
            pass = pass + 1;
        end else begin $display("FAIL: 6d tries=%0d locked=%0d", tries_avail, locked); fail = fail + 1; end

        // 7. 10 wrong PINs across power cuts -> PERMANENT LOCKOUT (11th rejected!)
        for (u = 0; u < 10; u = u + 1) begin
            if (u == 4 || u == 8) power_cycle;
            do_spend;
            if (!got_grant) begin $display("FAIL: 7a at %0d", u); fail = fail + 1; end
        end
        power_cycle;
        do_spend; // 11th attempt MUST fail!
        if (!got_grant && locked === 1'b1 && tries_avail === 4'd0) begin
            $display("PASS: 7. Exact 10 wrong PINs across power cuts -> PERMANENT LOCKOUT (11th denied!)");
            pass = pass + 1;
        end else begin $display("FAIL: 7b"); fail = fail + 1; end

        // 8. 200C Thermal Bake (all LRS filaments dissolve -> HRS 0) -> FAIL-CLOSED!
        do_provision;
        reram_cells = 256'd0; // bake dissolves all filaments!
        do_spend;
        if (!got_grant && locked === 1'b1 && tries_avail === 4'd0) begin
            $display("PASS: 8. 200C thermal bake (LRS->HRS) FAILED CLOSED (0 PIN checks, locked=1)!");
            pass = pass + 1;
        end else begin $display("FAIL: 8."); fail = fail + 1; end

        // 9. Dual-rail pin_ok laser forgery (pin_ok_m=1, pin_ok_s_n=1) -> TAMPER FAULT!
        do_provision;
        do_spend;
        do_replenish(1'b1, 1'b1);
        if (tamper_fault === 1'b1 && locked === 1'b1) begin
            $display("PASS: 9. Single-rail pin_ok laser forgery caught (tamper_fault=1, locked=1)!");
            pass = pass + 1;
        end else begin $display("FAIL: 9."); fail = fail + 1; end

        $display("============================================================");
        $display("IRONSE-04 CATERPILLAR ReRAM COUNTER: %0d PASS, %0d FAIL", pass, fail);
        $display("============================================================");
        if (fail != 0) $fatal(1, "ReRAM counter test failed!");
        $finish;
    end
endmodule
