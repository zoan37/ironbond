`timescale 1ns/1ps
// Unit testbench for IronSE-03 2-Share Boolean-Masked SHA-256 & HMAC-SHA256
// Verifies exact FIPS 180-4 SHA-256 vectors + RFC 4231 HMAC-SHA256 vectors across
// distinct random Boolean share splits & live TRNG randomness + 1-cycle wipe!
module tb_sha_hmac_masked;
    reg clk = 0;
    always #5 clk = ~clk;

    reg         rst_n = 0;
    reg         wipe  = 0;
    reg [31:0]  trng_rand = 32'h1234_5678;
    always @(posedge clk) begin
        trng_rand <= {trng_rand[30:0], trng_rand[31]^trng_rand[21]^trng_rand[1]^trng_rand[0]};
    end

    // Standalone 3-Share (d=2) SHA-256 instance
    reg         sha_start = 0, sha_init = 1, sha_unmask = 1;
    reg [511:0] sha_ba = 0, sha_bb = 0, sha_bc = 0;
    wire [255:0] sha_da, sha_db, sha_dc, sha_d;
    wire        sha_done, sha_busy;

    wire [3:0]   sha_widx;
    wire [31:0]  sha_wa = sha_ba[511 - sha_widx*32 -: 32];
    wire [31:0]  sha_wb = sha_bb[511 - sha_widx*32 -: 32];
    wire [31:0]  sha_wc = sha_bc[511 - sha_widx*32 -: 32];

    ironse03_sha256_masked u_sha (
        .clk(clk), .rst_n(rst_n), .wipe(wipe), .start(sha_start), .init_iv(sha_init),
        .share_out_en(1'b1), .unmask_en(sha_unmask),
        .blk_word_idx(sha_widx), .blk_word_a(sha_wa), .blk_word_b(sha_wb), .blk_word_c(sha_wc),
        .trng_rand(trng_rand), .jitter_bits(3'd3),
        .digest_a(sha_da), .digest_b(sha_db), .digest_c(sha_dc), .digest(sha_d), .done(sha_done), .busy(sha_busy)
    );

    // Masked HMAC instance
    reg         hm_start = 0, hm_unmask = 1;
    reg [255:0] hm_ka = 0, hm_kb = 0;
    reg [439:0] hm_ma = 0, hm_mb = 0;
    reg [5:0]   hm_len = 0;
    wire [255:0] hm_out_a, hm_out_b, hm_out;
    wire        hm_done, hm_busy;

    wire [3:0]   hm_widx;
    wire [31:0]  hm_kwa = hm_ka[255 - hm_widx[2:0]*32 -: 32];
    wire [31:0]  hm_kwb = hm_kb[255 - hm_widx[2:0]*32 -: 32];
    wire [447:0] hm_ma_pad = {hm_ma, 8'd0};
    wire [447:0] hm_mb_pad = {hm_mb, 8'd0};
    wire [31:0]  hm_mwa = (hm_widx < 4'd14) ? hm_ma_pad[447 - hm_widx*32 -: 32] : 32'd0;
    wire [31:0]  hm_mwb = (hm_widx < 4'd14) ? hm_mb_pad[447 - hm_widx*32 -: 32] : 32'd0;

    ironse03_hmac_masked u_hmac (
        .clk(clk), .rst_n(rst_n), .wipe(wipe), .start(hm_start),
        .raw_mode(1'b0), .raw_init_iv(1'b1), .unmask_en(hm_unmask), .out_shift(1'b0),
        .word_idx(hm_widx), .raw_word_a(32'd0), .raw_word_b(32'd0),
        .key_word_a(hm_kwa), .key_word_b(hm_kwb), .msg_word_a(hm_mwa), .msg_word_b(hm_mwb), .msg_len(hm_len),
        .trng_rand(trng_rand ^ 32'hFACE_B00C), .jitter_bits(3'd2),
        .mac_a(hm_out_a), .mac_b(hm_out_b), .mac(hm_out), .done(hm_done), .busy(hm_busy)
    );

    integer pass_cnt = 0, fail_cnt = 0, cyc = 0;
    reg [255:0] share_a_run1, share_a_run2;

    task check;
        input cond;
        input [639:0] msg;
        begin
            if (cond) begin
                $display("PASS: %0s", msg);
                pass_cnt = pass_cnt + 1;
            end else begin
                $display("FAIL: %0s", msg);
                fail_cnt = fail_cnt + 1;
            end
        end
    endtask

    // NIST FIPS 180-4 SHA-256("abc") = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
    localparam [255:0] EXP_SHA_ABC = 256'hba7816bf_8f01cfea_414140de_5dae2223_b00361a3_96177a9c_b410ff61_f20015ad;
    // RFC 4231 Test Case 1: Key = 20 bytes of 0x0b (padded to 32B with 0s), Data = "Hi There" (8B)
    // HMAC-SHA256 = b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7
    localparam [255:0] EXP_HMAC_TC1 = 256'hb0344c61_d8db3853_5ca8afce_af0bf12b_881dc200_c9833da7_26e9376c_2e32cff7;
    // RFC 4231 Test Case 2: Key = "Jefe" (4B + 28B 0s), Data = "what do ya want for nothing?" (28B)
    // HMAC-SHA256 = 5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843
    localparam [255:0] EXP_HMAC_TC2 = 256'h5bdcc146_bf60754e_6a042426_089575c7_5a003f08_9d273983_9dec58b9_64ec3843;

    wire [511:0] blk_abc  = {24'h616263, 8'h80, 416'd0, 64'd24};
    wire [511:0] mask_512 = {16{32'hA55A_C33C}};
    wire [255:0] key_tc1  = {{20{8'h0b}}, 96'd0};
    wire [255:0] key_tc2  = {32'h4a656665, 224'd0};
    wire [255:0] kmask1   = 256'hDEADBEEF_11223344_55667788_99AABBCC_CAFEBABE_F00DF00D_13579BDF_2468ACE0;
    wire [255:0] kmask2   = 256'h01234567_89ABCDEF_FEDCBA98_76543210_A5A55A5A_3C3CC3C3_96966969_0F0FF0F0;

    initial begin
        repeat(4) @(posedge clk);
        rst_n <= 1;
        repeat(2) @(posedge clk);

        // 1. NIST SHA-256("abc") with random Boolean split
        sha_ba <= blk_abc ^ mask_512;
        sha_bb <= mask_512;
        sha_init <= 1'b1; sha_start <= 1'b1;
        @(posedge clk); sha_start <= 1'b0;
        cyc = 0; while (!sha_done) begin @(posedge clk); cyc = cyc + 1; end
        $display("  Masked SHA-256('abc') completed in %0d cycles: %064h", cyc, sha_d);
        check(sha_d === EXP_SHA_ABC, "Masked SHA-256('abc') matches NIST FIPS 180-4 bit-exact");
        share_a_run1 = sha_da;

        // 2. Re-run SHA-256("abc") -> same unmasked digest, DIFFERENT random Boolean shares!
        @(posedge clk);
        sha_ba <= blk_abc ^ (~mask_512);
        sha_bb <= ~mask_512;
        sha_init <= 1'b1; sha_start <= 1'b1;
        @(posedge clk); sha_start <= 1'b0;
        while (!sha_done) @(posedge clk);
        share_a_run2 = sha_da;
        check(sha_d === EXP_SHA_ABC && share_a_run1 !== share_a_run2 && share_a_run1 !== EXP_SHA_ABC,
              "Masked SHA-256 produces randomized shares across runs (share_a != digest)");

        // 3. RFC 4231 HMAC-SHA256 Test Case 1 ("Hi There", 8B) with masked key + masked msg
        @(posedge clk);
        hm_ka  <= key_tc1 ^ kmask1;
        hm_kb  <= kmask1;
        hm_ma  <= {64'h4869205468657265, 376'd0} ^ {13{32'h5A3C_96F0}};
        hm_mb  <= {13{32'h5A3C_96F0}};
        hm_len <= 6'd8;
        hm_start <= 1'b1;
        @(posedge clk); hm_start <= 1'b0;
        cyc = 0; while (!hm_done) begin @(posedge clk); cyc = cyc + 1; end
        $display("  Masked HMAC TC1 completed in %0d cycles: %064h", cyc, hm_out);
        check(hm_out === EXP_HMAC_TC1 && hm_out_a !== EXP_HMAC_TC1 && hm_out_b !== EXP_HMAC_TC1,
              "Masked HMAC-SHA256 RFC 4231 TC1 matches bit-exact with split output shares");

        // 4. RFC 4231 HMAC-SHA256 Test Case 2 ("what do ya want for nothing?", 28B)
        @(posedge clk);
        hm_ka  <= key_tc2 ^ kmask2;
        hm_kb  <= kmask2;
        hm_ma  <= {224'h7768617420646f2079612077616e7420666f72206e6f7468696e673f, 216'd0};
        hm_mb  <= 440'd0;
        hm_len <= 6'd28;
        hm_start <= 1'b1;
        @(posedge clk); hm_start <= 1'b0;
        while (!hm_done) @(posedge clk);
        check(hm_out === EXP_HMAC_TC2, "Masked HMAC-SHA256 RFC 4231 TC2 matches bit-exact");

        // 4b. Secret-mode unmask_en=0 check (public digest/mac MUST stay 0 while share_a^share_b == exact!)
        @(posedge clk);
        sha_unmask <= 1'b0; sha_ba <= blk_abc ^ mask_512; sha_bb <= mask_512;
        sha_init <= 1'b1; sha_start <= 1'b1;
        hm_unmask  <= 1'b0; hm_ka <= key_tc2 ^ kmask2; hm_kb <= kmask2;
        hm_ma <= {224'h7768617420646f2079612077616e7420666f72206e6f7468696e673f, 216'd0};
        hm_mb <= 440'd0; hm_len <= 6'd28; hm_start <= 1'b1;
        @(posedge clk); sha_start <= 1'b0; hm_start <= 1'b0;
        while (!sha_done) @(posedge clk);
        check(sha_d === 256'd0 && (sha_da ^ sha_db ^ sha_dc) === EXP_SHA_ABC && sha_da !== EXP_SHA_ABC,
              "Secret mode unmask_en=0 holds public SHA digest==0 while 3 shares remain exact");
        while (!hm_done) @(posedge clk);
        check(hm_out === 256'd0 && (hm_out_a ^ hm_out_b) === EXP_HMAC_TC2 && hm_out_a !== EXP_HMAC_TC2,
              "Secret mode unmask_en=0 holds public HMAC mac==0 while shares remain exact");

        // 5. 1-cycle zeroization of BOTH shares on wipe!
        @(posedge clk); wipe <= 1'b1;
        @(posedge clk); wipe <= 1'b0;
        @(posedge clk);
        check(sha_da === 256'd0 && sha_db === 256'd0 && sha_dc === 256'd0 && hm_out_a === 256'd0 && hm_out_b === 256'd0,
              "1-cycle wipe zeroizes ALL Boolean shares of SHA-256 and HMAC");

        $display("============================================================");
        $display("TB_SHA_HMAC_MASKED SUMMARY: %0d PASS, %0d FAIL", pass_cnt, fail_cnt);
        $display("============================================================");
        if (fail_cnt != 0) $fatal(1, "Unit test failed");
        $finish;
    end
endmodule
