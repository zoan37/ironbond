#!/usr/bin/env python3
"""
IronSE-02 Rev 2.2 — Differential Hardware Fuzzer for Kogge-Stone + CSA SHA-256 & HMAC-SHA256
Cross-checks 2,005 randomized & adversarial corner vectors (all-1s carry overflow, all-0s,
alternating bits, 0x7FFFFFFF+0x80000000 carry chains, all 7 valid HMAC lengths, random
Boolean masks, and random jitter_bits 0..7) in ironse02_hmac + ironse02_sha256 against
independent Python hashlib.sha256 / hmac!
"""
import hashlib, hmac, os, random, subprocess, sys, tempfile

TEST_LENGTHS = [8, 9, 13, 24, 32, 40, 46]

def gen_vectors(n_rand=2000):
    rng = random.Random(0x12042026)
    vecs = []
    corners = [
        (b"\x00" * 32, b"\x00" * 32, b"\x00" * 8, 8, 0),
        (b"\xff" * 32, b"\x00" * 32, b"\xff" * 46, 46, 7),
        (b"\xff" * 32, b"\xff" * 32, b"\xaa" * 32, 32, 3),
        (b"\xaa" * 32, b"\x55" * 32, b"\x55" * 24, 24, 5),
        (b"\x7f\xff\xff\xff" * 8, b"\x80\x00\x00\x00" * 8, b"\xff\xff\xff\xff" * 10, 40, 1),
    ]
    for ka, kb, msg, ln, jit in corners:
        key = bytes(a ^ b for a, b in zip(ka, kb))
        exp = hmac.new(key, msg[:ln], hashlib.sha256).hexdigest()
        vecs.append((ka.hex(), kb.hex(), msg[:ln].ljust(55, b"\x00").hex(), ln, jit, exp))

    for _ in range(n_rand):
        ka = rng.randbytes(32)
        kb = rng.randbytes(32)
        ln = rng.choice(TEST_LENGTHS)
        msg = rng.randbytes(ln)
        jit = rng.randint(0, 7)
        key = bytes(a ^ b for a, b in zip(ka, kb))
        exp = hmac.new(key, msg, hashlib.sha256).hexdigest()
        vecs.append((ka.hex(), kb.hex(), msg.ljust(55, b"\x00").hex(), ln, jit, exp))
    return vecs

def main():
    rtl_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../rtl"))
    vecs = gen_vectors(2000)
    with tempfile.TemporaryDirectory() as td:
        vec_path = os.path.join(td, "vectors.txt")
        with open(vec_path, "w") as f:
            for ka, kb, msg, ln, jit, exp in vecs:
                f.write(f"{ka} {kb} {msg} {ln:02x} {jit:x} {exp}\n")

        tb_path = os.path.join(td, "tb_fuzz_hmac.v")
        with open(tb_path, "w") as f:
            f.write(f"""`timescale 1ns/1ps
module tb_fuzz_hmac;
    reg clk = 0, rst_n = 0, start = 0;
    always #5 clk = ~clk;
    reg [255:0] key_a = 0, key_b = 0, exp_mac = 0;
    reg [439:0] msg = 0;
    reg [5:0]   msg_len = 0;
    reg [2:0]   jitter_bits = 0;
    wire [255:0] mac;
    wire done, busy;

    ironse02_hmac dut (
        .clk(clk), .rst_n(rst_n), .wipe(1'b0), .start(start),
        .key_a(key_a), .key_b(key_b), .msg(msg), .msg_len(msg_len),
        .jitter_bits(jitter_bits), .mac(mac), .done(done), .busy(busy)
    );

    integer fd, rc, count, fails;
    reg [7:0] ln_hex;
    reg [3:0] jit_hex;

    initial begin
        count = 0; fails = 0;
        fd = $fopen("{vec_path}", "r");
        #20 rst_n = 1;
        @(negedge clk);
        while (!$feof(fd)) begin
            rc = $fscanf(fd, "%h %h %h %h %h %h\\n", key_a, key_b, msg, ln_hex, jit_hex, exp_mac);
            if (rc == 6) begin
                msg_len     = ln_hex[5:0];
                jitter_bits = jit_hex[2:0];
                start = 1; @(negedge clk);
                start = 0;
                wait(done);
                if (mac !== exp_mac) begin
                    $display("FAIL vec #%0d (len=%0d jit=%0d)\\n  EXP=%064h\\n  GOT=%064h",
                             count, msg_len, jitter_bits, exp_mac, mac);
                    fails = fails + 1;
                    if (fails >= 5) $finish;
                end
                @(negedge clk);
                count = count + 1;
            end
        end
        $fclose(fd);
        $display("Differential Kogge-Stone/CSA HMAC Fuzzer: %0d vectors tested vs Python hashlib, %0d fails", count, fails);
        if (fails != 0) $fatal(1, "HMAC FUZZ MISMATCH");
        $finish;
    end
endmodule
""")
        bin_path = os.path.join(td, "tb_fuzz_hmac")
        subprocess.run([
            "iverilog", "-o", bin_path,
            os.path.join(rtl_dir, "ironse02_sha256.v"),
            os.path.join(rtl_dir, "ironse02_hmac.v"),
            tb_path,
        ], check=True)
        res = subprocess.run(["vvp", bin_path], check=True)
        sys.exit(res.returncode)

if __name__ == "__main__":
    main()
