`timescale 1ns/1ps
// Unit testbench for IronSE-03 Rev 3.2: Full 32,768-Bit PLFUSE + Hardened 1-Bit VBAT Latch
module tb_efuse_vbat;
    reg clk = 0;
    always #5 clk = ~clk;

    reg         rst_n = 0, wipe = 0, cfg_wr = 0, op_start = 0, req_ee = 0, req_af = 0;
    reg [10:0]  cfg_pls = 11'd6;
    reg [1:0]   op_code = 0;
    reg [4:0]   qa_idx = 0;
    reg [255:0] hlp_in = 256'hDEADBEEF_CAFEBABE_01234567_89ABCDEF_A5A55A5A_11223344_55667788_99AABBCC;

    wire        boot_ready, op_busy, op_done, op_ok, op_err, qa_loose, qa_strict;
    wire [255:0] hlp_out;
    wire        paired_lock, mode_eeprom, mode_antifuse;
    wire [15:0] fuse_F, fuses_rem, phy_addr;
    wire [10:0] act_pls;
    wire        phy_prog_en, phy_read_en, phy_margin_strict, phy_sense_out;

    reg sim_nvm_clear = 0, sim_force_dud = 0, sim_soft_blow = 0;

    // Test at FULL 32,768 BITS (wafer.space 1x1 production size!)
    ironse03_efuse_ctrl #(.FUSE_BITS(32768), .COUNTER_BASE(320)) u_ef (
        .clk(clk), .rst_n(rst_n), .wipe(wipe),
        .cfg_pulse_wr(cfg_wr), .cfg_pulse_cycles(cfg_pls),
        .op_start(op_start), .op_code(op_code), .qa_bit_idx(qa_idx),
        .req_mode_eeprom(req_ee), .req_mode_antifuse(req_af), .helper_hash_in(hlp_in),
        .boot_ready(boot_ready), .op_busy(op_busy), .op_done(op_done), .op_ok(op_ok), .op_err(op_err),
        .qa_loose_out(qa_loose), .qa_strict_out(qa_strict),
        .helper_hash_out(hlp_out), .paired_lock(paired_lock),
        .mode_eeprom(mode_eeprom), .mode_antifuse(mode_antifuse),
        .fuse_F(fuse_F), .fuses_remaining(fuses_rem), .active_pulse_cycles(act_pls),
        .phy_addr(phy_addr), .phy_prog_en(phy_prog_en), .phy_read_en(phy_read_en),
        .phy_margin_strict(phy_margin_strict), .phy_sense_out(phy_sense_out)
    );

    ironse03_plfuse_macro #(.FUSE_BITS(32768)) u_phy (
        .clk(clk), .addr(phy_addr), .prog_en(phy_prog_en), .read_en(phy_read_en),
        .margin_strict(phy_margin_strict),
        .sim_nvm_clear(sim_nvm_clear), .sim_force_dud(sim_force_dud), .sim_soft_blow(sim_soft_blow),
        .sense_out(phy_sense_out)
    );

    // FULL 65,536-Bit Gate-Oxide Antifuse Controller + Macro Unit Instance!
    reg         af_cfg_wr = 0, af_op_start = 0, af_mode_en = 1, af_lock = 0;
    reg [10:0]  af_cfg_pls = 11'd8;
    reg [1:0]   af_op_code = 0;
    reg [4:0]   af_qa_idx = 0;
    reg         sim_af_clear = 0, sim_af_dud = 0, sim_af_weak = 0;
    wire        af_boot_ready, af_op_busy, af_op_done, af_op_ok, af_op_err, af_qa_loose, af_qa_strict;
    wire [15:0] af_F, af_rem, af_phy_addr;
    wire [10:0] af_act_pls;
    wire        af_phy_prog, af_phy_rd, af_phy_strict, af_phy_sense;

    ironse03_antifuse_ctrl #(.AF_BITS(65536), .AF_CTR_BASE(32)) u_af (
        .clk(clk), .rst_n(rst_n), .wipe(wipe),
        .paired_lock(af_lock), .mode_antifuse(af_mode_en),
        .cfg_pulse_wr(af_cfg_wr), .cfg_pulse_cycles(af_cfg_pls), .active_pulse_cycles(af_act_pls),
        .op_start(af_op_start), .op_code(af_op_code), .qa_bit_idx(af_qa_idx),
        .boot_ready(af_boot_ready), .op_busy(af_op_busy), .op_done(af_op_done), .op_ok(af_op_ok), .op_err(af_op_err),
        .qa_loose_out(af_qa_loose), .qa_strict_out(af_qa_strict),
        .af_fuse_F(af_F), .af_fuses_remaining(af_rem),
        .phy_addr(af_phy_addr), .phy_prog_en(af_phy_prog), .phy_read_en(af_phy_rd),
        .phy_margin_strict(af_phy_strict), .phy_sense_out(af_phy_sense)
    );

    ironse03_antifuse_macro #(.AF_BITS(65536)) u_af_phy (
        .clk(clk), .addr(af_phy_addr), .prog_en(af_phy_prog), .read_en(af_phy_rd),
        .margin_strict(af_phy_strict),
        .sim_af_clear(sim_af_clear), .sim_af_dud(sim_af_dud), .sim_af_weak_bd(sim_af_weak),
        .sense_out(af_phy_sense)
    );

    reg vbat_rst_n = 0, dirty_m = 0, dirty_s = 1, clean_m = 0, clean_s = 1, force_dirty = 0;
    wire vbat_dirty_m, vbat_dirty_s, vbat_por_m, vbat_por_s, vbat_fault;

    ironse03_vbat_latch u_vbat (
        .clk(clk), .vdd_rst_n(rst_n), .vbat_rst_n(vbat_rst_n),
        .set_dirty_m(dirty_m), .set_dirty_s(dirty_s),
        .clean_req_m(clean_m), .clean_req_s(clean_s),
        .force_dirty(force_dirty),
        .vbat_dirty_m(vbat_dirty_m), .vbat_dirty_s(vbat_dirty_s),
        .vbat_por_m(vbat_por_m), .vbat_por_s(vbat_por_s), .vbat_fault(vbat_fault)
    );

    integer pass_cnt = 0, fail_cnt = 0;
    task check;
        input cond; input [639:0] msg;
        begin
            if (cond) begin $display("PASS: %0s", msg); pass_cnt = pass_cnt + 1; end
            else      begin $display("FAIL: %0s", msg); fail_cnt = fail_cnt + 1; end
        end
    endtask

    task run_ef_op;
        input [1:0] op; input [4:0] qidx;
        begin
            @(posedge clk); op_code <= op; qa_idx <= qidx; op_start <= 1'b1;
            @(posedge clk); op_start <= 1'b0; @(posedge clk);
            while (!op_done) @(posedge clk);
        end
    endtask

    task run_af_op;
        input [1:0] op; input [4:0] qidx;
        begin
            @(posedge clk); af_op_code <= op; af_qa_idx <= qidx; af_op_start <= 1'b1;
            @(posedge clk); af_op_start <= 1'b0; @(posedge clk);
            while (!af_op_done) @(posedge clk);
        end
    endtask

    initial begin
        repeat(4) @(posedge clk); rst_n <= 1;
        while (!boot_ready) @(posedge clk);
        check(paired_lock == 0 && mode_eeprom == 0 && fuse_F == 0 && fuses_rem == 16'd32448,
              "32768-bit fresh die boot scan clean (F=0, 32448 usable counter fuses)");

        @(posedge clk); cfg_pls <= 11'd8; cfg_wr <= 1'b1;
        @(posedge clk); cfg_wr <= 1'b0; @(posedge clk);
        check(act_pls == 11'd8, "Pre-lock pulse width calibration accepted");

        sim_soft_blow <= 1; run_ef_op(2'd2, 5'd0);
        check(op_err == 1 && qa_loose == 1 && qa_strict == 0, "QA detects VPROG soft-blow");
        sim_soft_blow <= 0; run_ef_op(2'd2, 5'd1);
        check(op_ok == 1 && qa_loose == 1 && qa_strict == 1, "QA clean blow passes >50kOhm strict verify");

        req_ee <= 0; run_ef_op(2'd3, 5'd0);
        check(op_ok == 1 && paired_lock == 1 && mode_eeprom == 0 && hlp_out == hlp_in,
              "32768-bit HELPER_HASH + 8x PAIRED_LOCK (>=4/8) burned & 0-bit verified");

        run_ef_op(2'd1, 5'd0); check(op_ok == 1 && fuse_F == 16'd1, "32768-bit counter burn #1 verified (F=1)");
        sim_soft_blow <= 1; run_ef_op(2'd1, 5'd0); check(op_err == 1 && fuse_F == 16'd6, "Soft-blow FAIL-CLOSED + RAM/NVM loose-synced (F=6, 0 PIN checks)");
        sim_soft_blow <= 0; sim_force_dud <= 1; run_ef_op(2'd1, 5'd0); check(op_err == 1 && fuse_F == 16'd6, "5 hard duds FAIL-CLOSED (F=6 unchanged)");
        sim_force_dud <= 0;

        // Verify 5-bit windowed binary-search boot scan at highest legal 32k address (32767)
        // WITH realistic 1..4 consecutive dud holes scattered throughout (including 4 duds right at 32763..32766)!
        begin : fill_32k_duds
            integer fi;
            for (fi = 320; fi < 32768; fi = fi + 1) begin
                // Leave periodic 4-consecutive-dud holes (e.g. fi%256 in 10..13, and 32763..32766)
                if (((fi % 256) >= 10 && (fi % 256) <= 13) || (fi >= 32763 && fi <= 32766))
                    u_phy.fuse_state[fi] = 2'b00;
                else
                    u_phy.fuse_state[fi] = 2'b11;
            end
        end
        @(posedge clk); rst_n <= 0; repeat(3) @(posedge clk); rst_n <= 1;
        while (!boot_ready) @(posedge clk);
        check(paired_lock == 1 && hlp_out == hlp_in && fuse_F == 16'd32448 && fuses_rem == 16'd0,
              "32768-bit binary-search highest address (32767) w/ 4-dud holes scanned accurately (F=32448, rem=0)");

        // Verify mid-array 4-consecutive-dud binary search (F = 12345 with duds at 12340..12343!)
        begin : fill_32k_mid
            integer fi;
            for (fi = 320; fi < 32768; fi = fi + 1) begin
                if (fi < 320 + 12345 && !(fi >= 320 + 12340 && fi <= 320 + 12343))
                    u_phy.fuse_state[fi] = 2'b11;
                else
                    u_phy.fuse_state[fi] = 2'b00;
            end
        end
        run_ef_op(2'd0, 5'd0); // OP_RESCAN
        check(op_ok == 1 && fuse_F == 16'd12345 && fuses_rem == (16'd32448 - 16'd12345),
              "32768-bit binary-search mid-array F=12345 w/ 4 consecutive duds exact!");

        // Hardened VBAT Latch tests (incl. vdd_rst_n power-off clamp immunity & vbat_fault!)
        vbat_rst_n <= 0; @(posedge clk); vbat_rst_n <= 1; @(posedge clk);
        check(vbat_dirty_m == 1 && vbat_dirty_s == 0 && vbat_por_m == 1 && vbat_fault == 0,
              "VBAT POR wakes strictly DIRTY + vbat_por=1");

        clean_m <= 1; clean_s <= 0; @(posedge clk); clean_m <= 0; clean_s <= 1; @(posedge clk);
        check(vbat_dirty_m == 0 && vbat_dirty_s == 1 && vbat_por_m == 0, "VBAT PIN_OK -> CLEAN");

        // Warm USB unplug (vdd_rst_n = 0, clamps clean_m=clean_s=0) MUST NOT wipe CLEAN!
        rst_n <= 0; clean_m <= 0; clean_s <= 0; dirty_m <= 0; dirty_s <= 0;
        repeat(3) @(posedge clk);
        clean_s <= 1; dirty_s <= 1; @(posedge clk); rst_n <= 1; @(posedge clk);
        check(vbat_dirty_m == 0 && vbat_dirty_s == 1, "VBAT survives VDD=0 clamps without losing CLEAN!");

        // 1-bit laser flip on clean_dr_m ONLY -> decodes DIRTY + raises vbat_fault!
        force u_vbat.clean_dr_m = 2'b00; #1;
        check(vbat_dirty_m == 1 && vbat_fault == 1, "VBAT 1-bit laser flip decodes DIRTY & asserts vbat_fault!");
        release u_vbat.clean_dr_m;

        // ==================== FULL 65,536-BIT GATE-OXIDE ANTIFUSE TESTS ====================
        while (!af_boot_ready) @(posedge clk);
        check(af_F == 16'd0 && af_rem == 16'd65504, "65536-bit Antifuse fresh scan clean (F=0, 65504 usable)");
        sim_af_weak <= 1; run_af_op(2'd2, 5'd0);
        check(af_op_err == 1 && af_qa_loose == 1 && af_qa_strict == 0, "Antifuse QA detects V_HV weak breakdown");
        sim_af_weak <= 0; run_af_op(2'd2, 5'd1);
        check(af_op_ok == 1 && af_qa_loose == 1 && af_qa_strict == 1, "Antifuse QA clean breakdown passes <1kOhm strict verify");
        run_af_op(2'd1, 5'd0);
        check(af_op_ok == 1 && af_F == 16'd1, "65536-bit Antifuse counter burn #1 verified (af_F=1)");
        sim_af_weak <= 1; run_af_op(2'd1, 5'd0);
        check(af_op_err == 1 && af_F == 16'd6, "Antifuse weak-breakdown FAIL-CLOSED + RAM/NVM loose-synced (af_F=6)");
        sim_af_weak <= 0; sim_af_dud <= 1; run_af_op(2'd1, 5'd0);
        check(af_op_err == 1 && af_F == 16'd6, "Antifuse 5 hard duds FAIL-CLOSED (af_F=6 unchanged)");
        sim_af_dud <= 0;
        // Verify 65536-bit 5-bit windowed binary-search at highest legal address (65535) w/ 4-dud holes!
        begin : fill_64k_duds
            integer fi;
            for (fi = 32; fi < 65536; fi = fi + 1) begin
                if (((fi % 512) >= 20 && (fi % 512) <= 23) || (fi >= 65531 && fi <= 65534))
                    u_af_phy.af_state[fi] = 2'b00;
                else
                    u_af_phy.af_state[fi] = 2'b11;
            end
        end
        run_af_op(2'd0, 5'd0);
        check(af_F == 16'd65504 && af_rem == 16'd0, "65536-bit Antifuse binary-search highest address (65535) w/ 4-dud holes exact!");

        // Verify mid-array 64k Antifuse binary-search (F = 41999 with 4 duds at 41994..41997!)
        begin : fill_64k_mid
            integer fi;
            for (fi = 32; fi < 65536; fi = fi + 1) begin
                if (fi < 32 + 41999 && !(fi >= 32 + 41994 && fi <= 32 + 41997))
                    u_af_phy.af_state[fi] = 2'b11;
                else
                    u_af_phy.af_state[fi] = 2'b00;
            end
        end
        run_af_op(2'd0, 5'd0);
        check(af_F == 16'd41999 && af_rem == (16'd65504 - 16'd41999),
              "65536-bit Antifuse binary-search mid-array F=41999 w/ 4 consecutive duds exact!");

        $display("============================================================");
        $display("TB_EFUSE_VBAT REV 3.3 (32k PLFUSE + 64k ANTIFUSE + VBAT): %0d PASS, %0d FAIL", pass_cnt, fail_cnt);
        $display("============================================================");
        if (fail_cnt != 0) $fatal(1, "Unit test failed");
        $finish;
    end
endmodule
