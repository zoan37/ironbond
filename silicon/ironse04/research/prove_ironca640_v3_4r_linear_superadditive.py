#!/usr/bin/env python3
"""
Round-10 Super-Additive Primal & Dual 4-Round Bound Push via Bitwuzla SMT:
  1. Prove Dual Linear-Mask Uniqueness: (|U|+|V| == 8 AND |Odd_H^T(U)| != 1) is UNSAT!
     => Dual 4R Linear-Mask Bound >= 18 S-boxes (>= 72b/4R -> >= 288 bits / 16R)!
  2. Test BOTH Primal & Dual Weight-9 Existence:
     Can |A|+|B| == 9 (Primal) OR |U|+|V| == 9 (Dual) EVER occur?!
     If UNSAT -> every non-weight-8 2R trail has >= 10 S-boxes ->
     4R Bound upgrades to 10 + 10 = 20 S-boxes (>= 80b/4R -> >= 320 BITS / 16 ROUNDS!!)!
"""
import os, subprocess, tempfile, time
from concurrent.futures import ThreadPoolExecutor

BITWUZLA = "/home/zoan/tools/oss-cad-suite/bin/bitwuzla"
if not os.path.exists(BITWUZLA):
    BITWUZLA = "bitwuzla"

def smt_m2(x):
    b = [f"((_ extract {i} {i}) {x})" for i in range(5)]
    return f"(concat {b[3]} (concat {b[2]} (concat (bvxor {b[1]} {b[4]}) (concat {b[0]} {b[4]}))))"

def smt_m16(x):
    b = [f"((_ extract {i} {i}) {x})" for i in range(5)]
    return f"(concat (bvxor {b[0]} {b[3]}) (concat (bvxor {b[2]} {b[4]}) (concat (bvxor {b[1]} (bvxor {b[3]} {b[4]})) (concat {b[2]} (bvxor {b[1]} {b[4]})))))"

# Exact F_2-transposes m2_T and m16_T (proved exact in Lean 4 Round-9!)
# m2_T(u)  = (u1, u2, u3, u4, u0^u2)
# m16_T(u) = m2_T^4(u): let's compute exact bit formulas for m16_T!
def m2_t_int(u):
    b = [(u >> i) & 1 for i in range(5)]
    return b[1] | (b[2]<<1) | (b[3]<<2) | (b[4]<<3) | ((b[0]^b[2])<<4)

def smt_linear5_from_fn(fn, x):
    # Express each output bit of 5x5 F_2 linear map fn as exact XOR of input bits of x
    b = [f"((_ extract {i} {i}) {x})" for i in range(5)]
    cols = [fn(1 << j) for j in range(5)]
    outs = []
    for i in range(5):
        terms = [b[j] for j in range(5) if (cols[j] >> i) & 1]
        expr = terms[0]
        for t in terms[1:]:
            expr = f"(bvxor {expr} {t})"
        outs.append(expr)
    return f"(concat {outs[4]} (concat {outs[3]} (concat {outs[2]} (concat {outs[1]} {outs[0]}))))"

def m16_t_int(u):
    return m2_t_int(m2_t_int(m2_t_int(m2_t_int(u))))

def smt_m2_t(x):  return smt_linear5_from_fn(m2_t_int, x)
def smt_m16_t(x): return smt_linear5_from_fn(m16_t_int, x)

def add_w(lines, pref, name):
    lvl = [f"(ite (= {pref}_{r}_{c} (_ bv0 5)) (_ bv0 8) (_ bv1 8))" for r in range(8) for c in range(16)]
    idx = 0
    while len(lvl) > 1:
        nl = []
        for i in range(0, len(lvl), 2):
            if i + 1 < len(lvl):
                n = f"{name}_{idx}"; idx += 1
                lines.append(f"(define-fun {n} () (_ BitVec 8) (bvadd {lvl[i]} {lvl[i+1]}))"); nl.append(n)
            else: nl.append(lvl[i])
        lvl = nl
    lines.append(f"(define-fun {name} () (_ BitVec 8) {lvl[0]})")

def run_2r_query(label, dual, target_sum, forbid_wmid1=False, timeout=90):
    lines = ["(set-logic QF_BV)"]
    for r in range(8):
        for c in range(16): lines.append(f"(declare-const A_{r}_{c} (_ BitVec 5))")
    # Primal: Even_H -> Odd_H; Dual (L^-1)^T = Even_H^T o Odd_H^T o InvShearRot^T:
    # Since InvShearRot^T preserves cell weight, dual 2R weights are identical to Odd_H^T -> Even_H^T!
    m2_fn = smt_m2_t if dual else smt_m2
    m16_fn = smt_m16_t if dual else smt_m16
    order = [(1, "A", "M"), (0, "M", "B")] if dual else [(0, "A", "M"), (1, "M", "B")]
    for sh, ip, op in order:
        for r0 in range(0, 8, 2):
            for c0 in range(0, 16, 2):
                rA, rB = (r0+sh)&7, (r0+1+sh)&7; cA, cB = (c0+sh)&15, (c0+1+sh)&15
                a, b, cc, d = f"{ip}_{rA}_{cA}", f"{ip}_{rA}_{cB}", f"{ip}_{rB}_{cA}", f"{ip}_{rB}_{cB}"
                t = f"{op}_{r0}_{c0}"
                lines.append(f"(define-fun {t}_u () (_ BitVec 5) {m2_fn(f'(bvxor {b} {d})')})")
                lines.append(f"(define-fun {t}_v () (_ BitVec 5) {m2_fn(f'(bvxor {a} {cc})')})")
                lines.append(f"(define-fun {t}_p () (_ BitVec 5) {m16_fn(f'(bvxor {cc} {d})')})")
                lines.append(f"(define-fun {t}_q () (_ BitVec 5) {m16_fn(f'(bvxor {a} {b})')})")
                lines.append(f"(define-fun {op}_{rA}_{cA} () (_ BitVec 5) (bvxor {a} (bvxor {t}_u {t}_p)))")
                lines.append(f"(define-fun {op}_{rA}_{cB} () (_ BitVec 5) (bvxor {b} (bvxor {t}_v {t}_p)))")
                lines.append(f"(define-fun {op}_{rB}_{cA} () (_ BitVec 5) (bvxor {cc} (bvxor {t}_u {t}_q)))")
                lines.append(f"(define-fun {op}_{rB}_{cB} () (_ BitVec 5) (bvxor {d} (bvxor {t}_v {t}_q)))")
    add_w(lines, "A", "wA"); add_w(lines, "M", "wM"); add_w(lines, "B", "wB")
    lines.append("(assert (bvuge wA (_ bv1 8)))")
    lines.append(f"(assert (= (bvadd wA wB) (_ bv{target_sum} 8)))")
    if forbid_wmid1:
        lines.append("(assert (not (= wM (_ bv1 8))))")
    lines.append("(check-sat)\n(exit)")
    with tempfile.NamedTemporaryFile("w", suffix=".smt2", delete=False) as tf:
        tf.write("\n".join(lines) + "\n"); p = tf.name
    t0 = time.time()
    try:
        res = subprocess.run([BITWUZLA, p], capture_output=True, text=True, timeout=timeout)
        ans = res.stdout.strip().splitlines()[0] if res.stdout.strip() else "err"
    except subprocess.TimeoutExpired:
        ans = f"TIMEOUT(>{timeout}s)"
    finally:
        try: os.unlink(p)
        except OSError: pass
    return label, ans, time.time() - t0

print("========================================================================================")
print("  ROUND-10 SUPER-ADDITIVE DUAL 4R LINEAR-MASK & WEIGHT-9 EXISTENCE PROOF (BITWUZLA SMT)")
print("========================================================================================", flush=True)

jobs = [
    ("Dual   (|U|+|V| == 8 AND |M| != 1) [Uniqueness]", True,  8, True,  120),
    ("Primal (|A|+|B| == 9) [Can weight-9 exist?]",     False, 9, False, 120),
    ("Dual   (|U|+|V| == 9) [Can weight-9 exist?]",     True,  9, False, 120),
    ("Primal (|A|+|B| == 10) [Can weight-10 exist?]",   False, 10, False, 120),
]

with ThreadPoolExecutor(max_workers=4) as ex:
    futs = [ex.submit(run_2r_query, *j) for j in jobs]
    for f in futs:
        lbl, ans, dt = f.result()
        print(f"    {lbl:48s}: {ans:14s} ({dt:.2f}s)", flush=True)

print("\n[DONE] Round-10 Dual 4R Linear-Mask & Weight-9/10 SMT sweep complete!", flush=True)
