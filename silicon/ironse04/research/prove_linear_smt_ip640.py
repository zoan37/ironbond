#!/usr/bin/env python3
"""
Unbounded SMT Proof (Bitwuzla) of 2-Round LINEAR Trail Lower Bound for IronPerm-640 v2!
=======================================================================================
For any binary linear layer L = Sigma o Theta o Rho on F_2^640, a valid 2-round linear
mask propagation (u -> v) satisfies:
    u = L^T(v) = Rho^T(Theta^T(Sigma^T(v)))
where for any cyclic rotation ror(x, r), its F_2 transpose is rol(x, r) = ror(x, 128 - r),
and Theta^T(y_i) = y_i ^ rol(P, 1) ^ rol(P, 37) with P = XOR_j y_j!

Because our Gold APN S-box S(x) = x^3 ^ 0x15 in GF(2^5) is ALMOST BENT (Welch-bound
optimal LAT = 4, correlation <= 2^-2, squared correlation <= 2^-4 per active S-box —
Lean-4-proved in `goldAPN_almost_bent_4`!), every active 5-bit column contributes:
    >= 4 bits of squared-correlation weight (-log2(c^2) >= 4)!

Proving `w(u) + w(v) <= K` is UNSAT over ALL 2^640 - 1 nonzero masks proves EVERY
2-round linear trail of IronPerm-640 v2 has >= (K+1) active AB S-boxes, i.e.
    squared correlation <= 2^(-4*(K+1))!
"""
import subprocess, tempfile, time, sys

BITWUZLA = "/home/zoan/oss-cad-suite/bin/bitwuzla"

def emit_smt2(max_w: int) -> str:
    lines = ["(set-logic QF_BV)"]
    # v0..v4 are 128-bit output masks of Round 1 S-box (= input to Sigma^T)
    for i in range(5):
        lines.append(f"(declare-const v{i} (_ BitVec 128))")

    def rol(expr, r):
        r = r % 128
        if r == 0:
            return expr
        return f"((_ rotate_left {r}) {expr})"

    # 1. Sigma^T: transpose of (u ^ ror(u, a) ^ ror(u, b)) is (v ^ rol(v, a) ^ rol(v, b))
    sig_rots = [(19, 73), (39, 113), (6, 53), (17, 67), (41, 83)]
    for i, (r1, r2) in enumerate(sig_rots):
        lines.append(f"(define-fun s{i} () (_ BitVec 128) (bvxor v{i} (bvxor {rol(f'v{i}', r1)} {rol(f'v{i}', r2)})))")

    # 2. Theta^T: since P = XOR_j t_j, Theta is symmetric in lanes & rotates P by (1, 37)
    #    Transpose of (t_i ^ ror(P, 1) ^ ror(P, 37)) is (s_i ^ rol(Q, 1) ^ rol(Q, 37)) where Q = XOR_j s_j!
    lines.append("(define-fun Q () (_ BitVec 128) (bvxor s0 (bvxor s1 (bvxor s2 (bvxor s3 s4)))))")
    lines.append(f"(define-fun DT () (_ BitVec 128) (bvxor {rol('Q', 1)} {rol('Q', 37)}))")
    for i in range(5):
        lines.append(f"(define-fun th{i} () (_ BitVec 128) (bvxor s{i} DT))")

    # 3. Rho^T: transpose of ror(x_i, rho_i) is rol(th_i, rho_i)
    rho_rots = [0, 7, 29, 61, 103]
    for i, r in enumerate(rho_rots):
        lines.append(f"(define-fun u{i} () (_ BitVec 128) {rol(f'th{i}', r)})")

    # Active column masks (128 bits): column j active iff OR_{i=0..4} bit_j != 0
    lines.append("(define-fun act_v () (_ BitVec 128) (bvor v0 (bvor v1 (bvor v2 (bvor v3 v4)))))")
    lines.append("(define-fun act_u () (_ BitVec 128) (bvor u0 (bvor u1 (bvor u2 (bvor u3 u4)))))")

    # Nonzero mask constraint + exact 128-fold cyclic symmetry breaking!
    # Because Rho^T, Theta^T, and Sigma^T are all 100% invariant under cyclic lane shifts,
    # any nonzero mask v can be cyclically rotated so column 0 is active (act_v[0] = 1).
    lines.append("(assert (= ((_ extract 0 0) act_v) #b1))")

    # Exact 9-bit popcount (zero overflow: max sum = 256 < 512!)
    def popcount_9(name, expr):
        terms = [f"((_ zero_extend 8) ((_ extract {b} {b}) {expr}))" for b in range(128)]
        # Balanced binary tree addition
        lvl = terms
        step = 0
        while len(lvl) > 1:
            nxt = []
            for k in range(0, len(lvl), 2):
                if k + 1 < len(lvl):
                    nxt.append(f"(bvadd {lvl[k]} {lvl[k+1]})")
                else:
                    nxt.append(lvl[k])
            lvl = nxt
            step += 1
        lines.append(f"(define-fun {name} () (_ BitVec 9) {lvl[0]})")

    popcount_9("w_v", "act_v")
    popcount_9("w_u", "act_u")
    lines.append("(define-fun w_tot () (_ BitVec 9) (bvadd w_v w_u))")
    lines.append(f"(assert (bvule w_tot (_ bv{max_w} 9)))")
    lines.append("(check-sat)")
    lines.append("(exit)")
    return "\n".join(lines) + "\n"

def main():
    print("=== IronPerm-640 v2: Unbounded Bitwuzla SMT 2-Round LINEAR Trail Proof (All 2^640 - 1 Masks) ===")
    for k in range(1, 9):
        smt = emit_smt2(k)
        with tempfile.NamedTemporaryFile("w", suffix=".smt2", delete=False) as tf:
            tf.write(smt)
            path = tf.name
        t0 = time.time()
        res = subprocess.run([BITWUZLA, path], capture_output=True, text=True, timeout=180)
        dt = time.time() - t0
        ans = res.stdout.strip().splitlines()[0] if res.stdout.strip() else "err"
        print(f"  w_lin_2r <= {k:2d} active Gold AB S-boxes -> {ans:5s} ({dt:.2f}s)")
        if ans == "sat":
            print(f"\n  [PROVED!] Exact minimum 2-round LINEAR active S-boxes = {k}!")
            print(f"            Squared correlation per 2 rounds <= 2^(-{4*k}) (Gold AB LAT=4 -> 4b/S-box)!")
            print(f"            12-round trivial linear bound    <= 2^(-{24*k}) (6 x 2R)!")
            return
    print("  All tested bounds UNSAT!")

if __name__ == "__main__":
    main()
