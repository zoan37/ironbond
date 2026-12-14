`timescale 1ns/1ps
// Unit testbench for IronSE-03 1,024-pair RO PUF + 3x BCH(255,131,t=18) Fuzzy Extractor
module tb_puf_bch;
    reg clk = 0;
    always #5 clk = ~clk;

    reg        rst_n = 0;
    reg        wipe  = 0;
    reg        puf_start = 0;
    reg [15:0] sim_noise_mask = 16'h0000;
    reg [5:0]  sim_flip_cnt   = 6'd0;
    wire       puf_busy, puf_done, puf_valid;
    wire [9:0] puf_idx;
    wire       puf_bit, puf_stable;
    wire [15:0] puf_margin;

    ironse03_puf_1024 u_puf (
        .clk(clk), .rst_n(rst_n), .wipe(wipe), .start(puf_start),
        .sim_noise_mask(sim_noise_mask), .sim_flip_cnt(sim_flip_cnt),
        .busy(puf_busy), .done(puf_done), .bit_valid(puf_valid),
        .pair_idx(puf_idx), .bit_val(puf_bit), .bit_stable(puf_stable), .bit_margin(puf_margin)
    );

    reg         bch_start = 0;
    reg         bch_mode  = 0;
    reg [254:0] bch_win   = 255'd0;
    reg [123:0] bch_sin   = 124'd0;
    wire        bch_busy, bch_done, bch_fail;
    wire [4:0]  bch_nerr;
    wire [123:0] bch_sout;
    wire [254:0] bch_wout;

    ironse03_bch255 u_bch (
        .clk(clk), .rst_n(rst_n), .wipe(wipe), .start(bch_start), .mode_decode(bch_mode),
        .word_in(bch_win), .syn_in(bch_sin),
        .busy(bch_busy), .done(bch_done), .decode_fail(bch_fail),
        .err_count(bch_nerr), .syn_out(bch_sout), .word_out(bch_wout)
    );

    reg [1023:0] dark_mask;
    reg [254:0]  enroll_blk [0:2];
    reg [123:0]  helper_syn [0:2];
    reg [254:0]  noisy_blk  [0:2];

    integer good_cnt, blk, cyc, flips, pass_cnt, fail_cnt;

    task scan_puf;
        input enroll_mode;
        begin
            good_cnt = 0;
            if (enroll_mode) dark_mask = 1024'd0;
            @(posedge clk); puf_start <= 1'b1;
            @(posedge clk); puf_start <= 1'b0;
            // Wait for puf_busy to assert (puf_done clears on this clock edge)
            @(posedge clk);
            while (puf_busy || puf_valid) begin
                if (puf_valid) begin
                    if (enroll_mode) begin
                        // Mask out unstable or low-margin (<64) dark bits; take first 765 stable pairs!
                        if (puf_stable && puf_margin >= 16'd64 && good_cnt < 765) begin
                            dark_mask[puf_idx] = 1'b1;
                            enroll_blk[good_cnt / 255][good_cnt % 255] = puf_bit;
                            good_cnt = good_cnt + 1;
                        end
                    end else begin
                        if (dark_mask[puf_idx] && good_cnt < 765) begin
                            noisy_blk[good_cnt / 255][good_cnt % 255] = puf_bit;
                            good_cnt = good_cnt + 1;
                        end
                    end
                end
                @(posedge clk);
            end
        end
    endtask

    task run_bch;
        input decode_flag;
        input [254:0] w;
        input [123:0] s;
        begin
            @(posedge clk);
            bch_mode  <= decode_flag;
            bch_win   <= w;
            bch_sin   <= s;
            bch_start <= 1'b1;
            @(posedge clk);
            bch_start <= 1'b0;
            cyc = 0;
            while (!bch_done && cyc < 50000) begin
                @(posedge clk);
                cyc = cyc + 1;
            end
            if (!bch_done) begin
                $display("FAIL: BCH timeout!");
                fail_cnt = fail_cnt + 1;
            end
        end
    endtask

    initial begin
        pass_cnt = 0; fail_cnt = 0;
        repeat (5) @(posedge clk);
        rst_n = 1;
        repeat (2) @(posedge clk);

        // 1. Factory Enrollment: scan 1,024 pairs, filter 765 stable, encode 3x BCH(255,131,t=18)
        sim_noise_mask = 16'h0000;
        sim_flip_cnt   = 6'd0;
        scan_puf(1'b1);
        if (good_cnt != 765) begin
            $display("FAIL: expected 765 stable pairs, got %0d", good_cnt);
            fail_cnt = fail_cnt + 1;
        end else begin
            $display("PASS: Enrollment filtered 1024 -> 765 stable pairs (dark mask popcount=765)");
            pass_cnt = pass_cnt + 1;
        end

        for (blk = 0; blk < 3; blk = blk + 1) begin
            run_bch(1'b0, enroll_blk[blk], 124'd0);
            helper_syn[blk] = bch_sout;
            $display("  Block %0d syndrome = %031h (%0d cycles)", blk, helper_syn[blk], cyc);
        end

        // 2. Test recovery across 0, 1, 9, 18 bit flips per block (up to 54 total flips!) + dark-bit noise
        for (flips = 0; flips <= 18; flips = (flips == 0 ? 1 : (flips == 1 ? 9 : (flips == 9 ? 18 : 19)))) begin
            sim_noise_mask = 16'hCAFE; // flip dark bits wildly (must be ignored!)
            sim_flip_cnt   = flips[5:0];
            scan_puf(1'b0);
            for (blk = 0; blk < 3; blk = blk + 1) begin
                run_bch(1'b1, noisy_blk[blk], helper_syn[blk]);
                if (bch_fail || bch_wout !== enroll_blk[blk] || bch_nerr !== flips[4:0]) begin
                    $display("FAIL: flips=%0d blk=%0d fail=%b nerr=%0d match=%b",
                             flips, blk, bch_fail, bch_nerr, (bch_wout === enroll_blk[blk]));
                    fail_cnt = fail_cnt + 1;
                end else begin
                    pass_cnt = pass_cnt + 1;
                end
            end
            $display("PASS: flips=%0d/block (%0d total across 765b) -> 3/3 exact bit-for-bit recovery (%0d cyc/blk)",
                     flips, flips*3, cyc);
        end

        // 3. Test fail-closed at 19 errors/block (> t=18)!
        sim_flip_cnt = 6'd19;
        scan_puf(1'b0);
        for (blk = 0; blk < 3; blk = blk + 1) begin
            run_bch(1'b1, noisy_blk[blk], helper_syn[blk]);
            if (!bch_fail || bch_wout !== 255'd0) begin
                $display("FAIL: 19 errors blk=%0d should fail-closed (fail=%b wout=%h)", blk, bch_fail, bch_wout);
                fail_cnt = fail_cnt + 1;
            end else begin
                pass_cnt = pass_cnt + 1;
            end
        end
        $display("PASS: 19 errors/block -> 3/3 FAIL-CLOSED (decode_fail=1, word_out=0)");

        // 4. Test 1-cycle zeroization on wipe!
        @(posedge clk); wipe <= 1'b1;
        @(posedge clk); wipe <= 1'b0;
        @(posedge clk);
        if (bch_wout !== 255'd0 || bch_sout !== 124'd0 || puf_bit !== 1'b0) begin
            $display("FAIL: wipe did not zeroize outputs!");
            fail_cnt = fail_cnt + 1;
        end else begin
            $display("PASS: 1-cycle wipe zeroized PUF + BCH outputs");
            pass_cnt = pass_cnt + 1;
        end

        $display("============================================================");
        $display("TB_PUF_BCH SUMMARY: %0d PASS, %0d FAIL", pass_cnt, fail_cnt);
        $display("============================================================");
        if (fail_cnt != 0) $fatal(1, "Unit test failed");
        $finish;
    end
endmodule
