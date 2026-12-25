#!/usr/bin/env python3
"""
Unbounded Bitwuzla SMT Proof of 3-ROUND Differential & Linear Trail Bounds
for `IronPerm-640 v2` (over ALL 2^640 - 1 states/masks) via exact wB-decomposition!
===================================================================================
In any 3-round trail (S1 -> L -> S2 -> L -> S3), active column masks (A, B, C) satisfy:
  A = act(x1),  B = act(L(x1)) = act(x2),  C = act(L(x2)),  B != 0.
Total 3-round active Gold APN/AB S-boxes:  w_3r = |A| + |B| + |C|.

EXACT SOUND DECOMPOSITION BY MIDDLE WEIGHT wB = |B|:
  For every integer wB >= 1:
    min_{trail, |B|=wB} (|A| + |B| + |C|)
      >=  min_{|act(L(x1))|=wB} |act(x1)|   +   wB   +   min_{|act(x2)|=wB} |act(L(x2))|
         \_____________________________/                 \_____________________________/
           exact 2-round backward SMT                      exact 2-round forward SMT

And for ALL wB >= K - 2: since A != 0 (|A| >= 1) and C != 0 (|C| >= 1),
  |A| + |B| + |C| >= 1 + (K - 2) + 1 = K  AUTOMATICALLY!

Thus proving  min_A(wB) + wB + min_C(wB) >= K  for every wB in {1, ..., K - 3}
constitutes a 100% MATHEMATICALLY RIGOROUS UNBOUNDED PROOF over all 2^1280 pairs
that EVERY 3-round trail activates >= K Gold APN/AB S-boxes:
  - 3-round bound  >= 4*K bits  (prob / corr^2 <= 2^(-4*K))
  - 12-round bound >= 16*K bits (prob / corr^2 <= 2^(-16*K))!
"""
import subprocess, tempfile, time, sys, os
from concurrent.futures import ThreadPoolExecutor

BITWUZLA = "/home/zoan/oss-cad-suite/bin/bitwuzla"

def emit_2r_fixed_wB_smt2(wB: int, bound_other: int, direction: str, linear: bool = False) -> str:
    """
    direction == 'fwd':  |act(x)| == wB  AND  |act(L(x))| <= bound_other
    direction == 'bwd':  |act(L(x))| == wB  AND  |act(x)| <= bound_other
    """
    lines = ["(set-logic QF_BV)"]
    for i in range(5):
        lines.append(f"(declare-const x_{i} (_ BitVec 128))")

    def rot(expr, r):
        r = r % 128
        if r == 0:
            return expr
        op = "rotate_left" if linear else "rotate_right"
        return f"((_ {op} {r}) {expr})"

    rho_rots = [0, 7, 29, 61, 103]
    sig_rots = [(19, 73), (39, 113), (6, 53), (17, 67), (41, 83)]
    if not linear:
        for i, r in enumerate(rho_rots):
            lines.append(f"(define-fun t_{i} () (_ BitVec 128) {rot(f'x_{i}', r)})")
        lines.append("(define-fun P () (_ BitVec 128) (bvxor t_0 (bvxor t_1 (bvxor t_2 (bvxor t_3 t_4)))))")
        lines.append(f"(define-fun D () (_ BitVec 128) (bvxor {rot('P', 1)} {rot('P', 37)}))")
        for i in range(5):
            lines.append(f"(define-fun u_{i} () (_ BitVec 128) (bvxor t_{i} D))")
        for i, (r1, r2) in enumerate(sig_rots):
            lines.append(f"(define-fun y_{i} () (_ BitVec 128) (bvxor u_{i} (bvxor {rot(f'u_{i}', r1)} {rot(f'u_{i}', r2)})))")
    else:
        for i, (r1, r2) in enumerate(sig_rots):
            lines.append(f"(define-fun s_{i} () (_ BitVec 128) (bvxor x_{i} (bvxor {rot(f'x_{i}', r1)} {rot(f'x_{i}', r2)})))")
        lines.append("(define-fun Q () (_ BitVec 128) (bvxor s_0 (bvxor s_1 (bvxor s_2 (bvxor s_3 s_4)))))")
        lines.append(f"(define-fun DT () (_ BitVec 128) (bvxor {rot('Q', 1)} {rot('Q', 37)}))")
        for i in range(5):
            lines.append(f"(define-fun th_{i} () (_ BitVec 128) (bvxor s_{i} DT))")
        for i, r in enumerate(rho_rots):
            lines.append(f"(define-fun y_{i} () (_ BitVec 128) {rot(f'th_{i}', r)})")

    lines.append("(define-fun act_x () (_ BitVec 128) (bvor x_0 (bvor x_1 (bvor x_2 (bvor x_3 x_4)))))")
    lines.append("(define-fun act_y () (_ BitVec 128) (bvor y_0 (bvor y_1 (bvor y_2 (bvor y_3 y_4)))))")

    # Cyclic symmetry breaking on the fixed-weight side (column 0 active)
    sym_var = "act_x" if direction == "fwd" else "act_y"
    lines.append(f"(assert (= ((_ extract 0 0) {sym_var}) #b1))")

    def popcount_8(name, expr):
        lvl = [f"((_ zero_extend 7) ((_ extract {b} {b}) {expr}))" for b in range(128)]
        while len(lvl) > 1:
            lvl = [f"(bvadd {lvl[k]} {lvl[k+1]})" if k + 1 < len(lvl) else lvl[k] for k in range(0, len(lvl), 2)]
        lines.append(f"(define-fun {name} () (_ BitVec 8) {lvl[0]})")

    popcount_8("wx", "act_x")
    popcount_8("wy", "act_y")

    if direction == "fwd":
        lines.append(f"(assert (= wx (_ bv{wB} 8)))")
        lines.append(f"(assert (bvule wy (_ bv{bound_other} 8)))")
    else:
        lines.append(f"(assert (= wy (_ bv{wB} 8)))")
        lines.append(f"(assert (bvule wx (_ bv{bound_other} 8)))")

    lines.append("(check-sat)")
    lines.append("(exit)")
    return "\n".join(lines) + "\n"

def run_smt(smt: str, timeout: int = 120):
    with tempfile.NamedTemporaryFile("w", suffix=".smt2", delete=False) as tf:
        tf.write(smt); path = tf.name
    t0 = time.time()
    try:
        res = subprocess.run([BITWUZLA, path], capture_output=True, text=True, timeout=timeout)
        ans = res.stdout.strip().splitlines()[0] if res.stdout.strip() else "err"
    except subprocess.TimeoutExpired:
        ans = "timeout"
    finally:
        try: os.unlink(path)
        except OSError: pass
    return ans, time.time() - t0

def prove_min_other(wB: int, direction: str, linear: bool, start_lo: int, max_hi: int, timeout: int = 60):
    """Find largest `u` proven UNSAT (so min >= u + 1), or exact min if SAT found."""
    proven_ge = start_lo
    for b in range(start_lo, max_hi + 1):
        ans, dt = run_smt(emit_2r_fixed_wB_smt2(wB, b, direction, linear), timeout=timeout)
        if ans == "unsat":
            proven_ge = b + 1
        elif ans == "sat":
            return proven_ge, True, dt  # exact!
        else:
            return proven_ge, False, dt  # sound lower bound
    return proven_ge, False, 0.0

def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "diff"
    target_K = int(sys.argv[2]) if len(sys.argv) > 2 else 17
    is_lin = (mode == "lin")
    w2r = 9 if is_lin else 7  # Already proven exact/lower 2-round bounds!
    print(f"=== IronPerm-640 v2: Exact wB-Decomposed 3-ROUND {'LINEAR' if is_lin else 'DIFFERENTIAL'} SMT Proof ===")
    print(f"Target: prove w_3r = wA + wB + wC >= {target_K} (4*K={4*target_K}b/3R, 12R >= {16*target_K}b)")
    print(f"(Using proven 2-round bound w_2r >= {w2r}; all wB >= {target_K-2} trivially satisfy w_3r >= {target_K})\n", flush=True)

    # For each wB in 1..target_K-3, we only need min_A(wB) + wB + min_C(wB) >= target_K!
    # Start from the known 2-round minimum: min_A >= max(1, w2r - wB), min_C >= max(1, w2r - wB).
    overall_min = 999
    rows = []

    def solve_slice(wB):
        t0 = time.time()
        # Need wA + wC >= need_sum
        need_sum = target_K - wB
        # Start checking from max(1, w2r - wB)
        lo = max(1, w2r - wB)
        # First check exact or sufficient lower bound on fwd (C) and bwd (A)
        # If 2*lo >= need_sum already (from 2-round bound!), zero SMT needed!
        if 2 * lo >= need_sum:
            return (wB, lo, False, lo, False, 2*lo + wB, 0.0, "2R-bound")

        # Try proving fwd up to need_sum - lo (or finding exact SAT)
        max_try_c = max(lo, need_sum - 1)
        min_c, exact_c, _ = prove_min_other(wB, "fwd", is_lin, lo, min(max_try_c, 28), timeout=45)
        rem_a = max(lo, need_sum - min_c)
        if min_c + wB + lo >= target_K:
            return (wB, lo, False, min_c, exact_c, lo + wB + min_c, time.time() - t0, "PROVED(fwd)")
        # Need bwd >= rem_a (test up to rem_a - 1 for UNSAT!)
        min_a, exact_a, _ = prove_min_other(wB, "bwd", is_lin, lo, rem_a - 1, timeout=60)
        tot = min_a + wB + min_c
        status = "PROVED" if tot >= target_K else f"GAP({tot}<{target_K})"
        return (wB, min_a, exact_a, min_c, exact_c, tot, time.time() - t0, status)

    with ThreadPoolExecutor(max_workers=8) as ex:
        for res in ex.map(solve_slice, range(1, target_K - 2)):
            wB, ma, ea, mc, ec, tot, dt, status = res
            overall_min = min(overall_min, tot)
            rows.append(res)
            a_tag = "=" if ea else ">="
            c_tag = "=" if ec else ">="
            print(f"  wB={wB:2d}: wA {a_tag:2s} {ma:2d}, wC {c_tag:2s} {mc:2d}  =>  w_3r >= {tot:2d}  [{status:12s}]  ({dt:.1f}s)", flush=True)

    # Also account for wB >= target_K - 2 -> w_3r >= target_K
    final_bound = min(overall_min, target_K)
    print(f"\n==================================================================")
    print(f"PROVED UNCONDITIONAL 3-ROUND {'LINEAR' if is_lin else 'DIFF'} LOWER BOUND: w_3r >= {final_bound} S-boxes")
    print(f"  -> 3-round security  >= {4*final_bound} bits  (<= 2^(-{4*final_bound}))")
    print(f"  -> 12-round security >= {16*final_bound} bits (<= 2^(-{16*final_bound}))")
    print(f"==================================================================")

if __name__ == "__main__":
    main()
