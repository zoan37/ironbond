`timescale 1ns / 1ps

module tb_d3_crypto;
    reg clk = 1'b0;
    always #5 clk = ~clk;

    reg rst_n = 1'b0;

    // 64-bit xorshift PRNG for live 4-share fresh randomness every single cycle
    reg [63:0] prng = 64'hCAFE_BABE_1234_5678;
    always @(posedge clk) begin
        prng <= prng ^ (prng << 13);
        prng <= (prng ^ (prng << 13)) ^ ((prng ^ (prng << 13)) >> 7);
    end
    wire [29:0] rnd_30b = prng[29:0];

    // =========================================================================
    // DUT 1: 4-Share (d=3) Glitch-Extended Ascon-p[320]
    // =========================================================================
    reg         asc_start = 1'b0, asc_load = 1'b0;
    reg [3:0]   asc_rounds = 4'd12;
    reg [319:0] asc_in0, asc_in1, asc_in2, asc_in3;
    wire        asc_busy, asc_done;
    wire [319:0] asc_out0, asc_out1, asc_out2, asc_out3;

    ironse04_ascon_d3 u_ascon (
        .clk(clk), .rst_n(rst_n), .start(asc_start), .num_rounds(asc_rounds),
        .load_state(asc_load),
        .in_s0(asc_in0), .in_s1(asc_in1), .in_s2(asc_in2), .in_s3(asc_in3),
        .rnd_30b(rnd_30b),
        .busy(asc_busy), .done(asc_done),
        .out_s0(asc_out0), .out_s1(asc_out1), .out_s2(asc_out2), .out_s3(asc_out3)
    );

    wire [319:0] asc_unmasked = asc_out0 ^ asc_out1 ^ asc_out2 ^ asc_out3;

    // =========================================================================
    // DUT 2: 4-Share (d=3) Glitch-Extended Keccak-f[1600]
    // =========================================================================
    reg          kec_start = 1'b0, kec_load = 1'b0;
    reg [1599:0] kec_in0, kec_in1, kec_in2, kec_in3;
    wire         kec_busy, kec_done;
    wire [1599:0] kec_out0, kec_out1, kec_out2, kec_out3;

    ironse04_keccak_d3 u_keccak (
        .clk(clk), .rst_n(rst_n), .start(kec_start), .load_state(kec_load),
        .in_s0(kec_in0), .in_s1(kec_in1), .in_s2(kec_in2), .in_s3(kec_in3),
        .rnd_30b(rnd_30b),
        .busy(kec_busy), .done(kec_done),
        .out_s0(kec_out0), .out_s1(kec_out1), .out_s2(kec_out2), .out_s3(kec_out3)
    );

    wire [1599:0] kec_unmasked = kec_out0 ^ kec_out1 ^ kec_out2 ^ kec_out3;

    // Helper: reverse byte order of a 256-bit digest so lane[0] LSB prints left-to-right hex
    function [255:0] lanes_to_hex256;
        input [255:0] raw;
        integer b;
        begin
            for (b = 0; b < 32; b = b + 1)
                lanes_to_hex256[(31 - b)*8 +: 8] = raw[b*8 +: 8];
        end
    endfunction

    function [63:0] bswap64;
        input [63:0] w;
        begin
            bswap64 = {w[7:0], w[15:8], w[23:16], w[31:24], w[39:32], w[47:40], w[55:48], w[63:56]};
        end
    endfunction

    integer pass = 0, fail = 0;
    integer cyc;
    reg [319:0] m1, m2, m3;
    reg [1599:0] km1, km2, km3;
    reg [255:0] ascon_digest;
    reg [255:0] sha3_digest;
    reg [1599:0] kec_plain;
    integer i;

    task run_ascon_p12(input [319:0] plain);
        begin
            m1 = {5{prng ^ 64'h1111_2222_3333_4444}};
            m2 = {5{prng ^ 64'h5555_6666_7777_8888}};
            m3 = {5{prng ^ 64'h9999_AAAA_BBBB_CCCC}};
            @(negedge clk);
            asc_in0 = plain ^ m1 ^ m2 ^ m3;
            asc_in1 = m1; asc_in2 = m2; asc_in3 = m3;
            asc_load = 1'b1; asc_rounds = 4'd12;
            @(negedge clk);
            asc_load = 1'b0; asc_start = 1'b1;
            @(negedge clk);
            asc_start = 1'b0;
            cyc = 0;
            while (!asc_done) begin
                @(posedge clk);
                cyc = cyc + 1;
            end
        end
    endtask

    task run_keccak(input [1599:0] plain);
        begin
            km1 = {25{prng ^ 64'hA5A5_5A5A_F0F0_0F0F}};
            km2 = {25{prng ^ 64'h1234_5678_9ABC_DEF0}};
            km3 = {25{prng ^ 64'hDEAD_BEEF_CAFE_BABE}};
            @(negedge clk);
            kec_in0 = plain ^ km1 ^ km2 ^ km3;
            kec_in1 = km1; kec_in2 = km2; kec_in3 = km3;
            kec_load = 1'b1;
            @(negedge clk);
            kec_load = 1'b0; kec_start = 1'b1;
            @(negedge clk);
            kec_start = 1'b0;
            cyc = 0;
            while (!kec_done) begin
                @(posedge clk);
                cyc = cyc + 1;
            end
        end
    endtask

    initial begin
        rst_n = 1'b0;
        repeat (4) @(posedge clk);
        rst_n = 1'b1;
        repeat (2) @(posedge clk);

        // --- TEST 1: Ascon-p12(0) ---
        run_ascon_p12(320'd0);
        if (asc_unmasked === 320'h78ea7ae5cfebb108_9b9bfb8513b560f7_6937f83e03d11a50_3fe53f36f2c1178c_045d648e4def12c9) begin
            $display("PASS: 1. Ascon-p12(0) d=3 (4-share) EXACT match in %0d cycles!", cyc);
            pass = pass + 1;
        end else begin
            $display("FAIL: 1. Ascon-p12(0) got %080x", asc_unmasked);
            fail = fail + 1;
        end

        // --- TEST 2: NIST SP 800-232 Ascon-Hash256("") ---
        // IV = 0x0000080100cc0002 in x0, run p^12, XOR 0x01 into x0, squeeze 4x64b LE
        run_ascon_p12({64'h0000080100cc0002, 256'd0});
        // Absorb empty msg pad (0x01 in x0)
        run_ascon_p12(asc_unmasked ^ {64'h0000000000000001, 256'd0});
        ascon_digest[255:192] = bswap64(asc_unmasked[319:256]);
        run_ascon_p12(asc_unmasked);
        ascon_digest[191:128] = bswap64(asc_unmasked[319:256]);
        run_ascon_p12(asc_unmasked);
        ascon_digest[127:64]  = bswap64(asc_unmasked[319:256]);
        run_ascon_p12(asc_unmasked);
        ascon_digest[63:0]    = bswap64(asc_unmasked[319:256]);
        if (ascon_digest === 256'h0b3be5850f2f6b98caf29f8fdea89b64a1fa70aa249b8f839bd53baa304d92b2) begin
            $display("PASS: 2. NIST SP 800-232 Ascon-Hash256('') d=3 (4-share) BIT-EXACT!");
            pass = pass + 1;
        end else begin
            $display("FAIL: 2. Ascon-Hash256('') got %064x", ascon_digest);
            fail = fail + 1;
        end

        // --- TEST 3: NIST FIPS 202 SHA3-256("") ---
        // Rate = 1088 bits (136 bytes). Pad: byte 0 = 0x06, byte 135 = 0x80
        kec_plain = 1600'd0;
        kec_plain[7:0]       = 8'h06;
        kec_plain[135*8 +: 8] = 8'h80;
        run_keccak(kec_plain);
        sha3_digest = lanes_to_hex256(kec_unmasked[255:0]);
        if (sha3_digest === 256'ha7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a) begin
            $display("PASS: 3. NIST FIPS 202 SHA3-256('') d=3 (4-share) BIT-EXACT in %0d cycles!", cyc);
            pass = pass + 1;
        end else begin
            $display("FAIL: 3. SHA3-256('') got %064x", sha3_digest);
            fail = fail + 1;
        end

        // --- TEST 4: NIST FIPS 202 SHA3-256("abc") ---
        kec_plain = 1600'd0;
        kec_plain[0*8 +: 8]   = 8'h61; // 'a'
        kec_plain[1*8 +: 8]   = 8'h62; // 'b'
        kec_plain[2*8 +: 8]   = 8'h63; // 'c'
        kec_plain[3*8 +: 8]   = 8'h06;
        kec_plain[135*8 +: 8] = 8'h80;
        run_keccak(kec_plain);
        sha3_digest = lanes_to_hex256(kec_unmasked[255:0]);
        if (sha3_digest === 256'h3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532) begin
            $display("PASS: 4. NIST FIPS 202 SHA3-256('abc') d=3 (4-share) BIT-EXACT!");
            pass = pass + 1;
        end else begin
            $display("FAIL: 4. SHA3-256('abc') got %064x", sha3_digest);
            fail = fail + 1;
        end

        // --- TEST 5: NIST FIPS 202 SHAKE256("abc", 32B) ---
        // Rate = 1088 bits (136 bytes), domain sep = 0x1F at byte 3, 0x80 at byte 135
        kec_plain = 1600'd0;
        kec_plain[0*8 +: 8]   = 8'h61;
        kec_plain[1*8 +: 8]   = 8'h62;
        kec_plain[2*8 +: 8]   = 8'h63;
        kec_plain[3*8 +: 8]   = 8'h1F;
        kec_plain[135*8 +: 8] = 8'h80;
        run_keccak(kec_plain);
        sha3_digest = lanes_to_hex256(kec_unmasked[255:0]);
        if (sha3_digest === 256'h483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739) begin
            $display("PASS: 5. NIST FIPS 202 SHAKE256('abc') d=3 (4-share) BIT-EXACT!");
            pass = pass + 1;
        end else begin
            $display("FAIL: 5. SHAKE256('abc') got %064x", sha3_digest);
            fail = fail + 1;
        end

        // --- TEST 6: Verify shares are non-trivial (none equals plaintext!) ---
        if (kec_out0 !== kec_unmasked && kec_out1 !== 1600'd0 && kec_out2 !== 1600'd0 && kec_out3 !== 1600'd0 &&
            asc_out0 !== asc_unmasked && asc_out1 !== 320'd0  && asc_out2 !== 320'd0  && asc_out3 !== 320'd0) begin
            $display("PASS: 6. All 4 Boolean shares remain non-trivial and masked!");
            pass = pass + 1;
        end else begin
            $display("FAIL: 6. Share collapse detected!");
            fail = fail + 1;
        end

        $display("============================================================");
        $display("IRONSE-04 d=3 (4-SHARE) CRYPTO SUMMARY: %0d PASS, %0d FAIL", pass, fail);
        $display("============================================================");
        if (fail != 0) $fatal(1, "Crypto verification failed!");
        $finish;
    end
endmodule
