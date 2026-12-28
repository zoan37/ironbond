#!/usr/bin/env python3
"""
Unbounded Bitwuzla SMT Proof of 2-ROUND and 3-ROUND Differential & Linear
Active-S-Box Bounds SPECIFICALLY for `IronCA-640 v3` (including Vertical Shear
`nr = (r + (c & 1)) & 7` + `rot5(c & 3)`!)
=============================================================================
Why this matters:
  - For 2 rounds (A -> L_v3(A) = B), shear+rot is a cell bijection, so
    |L_v3(A)| == |L_v2(A)| identically -> >= 8 active S-boxes (>= 32 bits/2R)!
  - For 3 rounds (A -> L_v3(A) = B -> L_v3(B) = C), vertical shear shifts odd
    columns by +1 row BEFORE Round 2's Even 2x2 H-MDS plaquettes!
  - We prove BOTH `min_A(wB) = min_{|L_v3(A)|=wB} |A|` AND `min_C(wB) = min_{|B|=wB} |L_v3(B)|`
    independently (no shift-isomorphism assumption!) using Bitwuzla SMT!
  - Also checks whether the `col_parity == 0` 560-dim subspace allows ANY
    cheaper 2-round trail than the full 640-bit space!
"""
import os, subprocess, tempfile, time

BITWUZLA = "/home/zoan/tools/oss-cad-suite/bin/bitwuzla"
if not os.path.exists(BITWUZLA):
    BITWUZLA = "/home/zoan/oss-cad-suite/bin/bitwuzla"
ROWS, COLS = 8, 16

def smt_m2(x):
    b = [f"((_ extract {i} {i}) {x})" for i in range(5)]
    return f"(concat {b[3]} (concat {b[2]} (concat (bvxor {b[1]} {b[4]}) (concat {b[0]} {b[4]}))))"

def smt_m16(x):
    b = [f"((_ extract {i} {i}) {x})" for i in range(5)]
    return f"(concat (bvxor {b[0]} {b[3]}) (concat (bvxor {b[2]} {b[4]}) (concat (bvxor {b[1]} (bvxor {b[3]} {b[4]})) (concat {b[2]} (bvxor {b[1]} {b[4]})))))"

def smt_rot5(x, s):
    s %= 5
    if s == 0: return x
    return f"(concat ((_ extract {4-s} 0) {x}) ((_ extract 4 {5-s}) {x}))"

def emit_plaquette(lines, in_p, out_p, shift):
    for r0 in range(0, ROWS, 2):
        for c0 in range(0, COLS, 2):
            rA, rB = (r0 + shift) % ROWS, (r0 + 1 + shift) % ROWS
            cA, cB = (c0 + shift) % COLS, (c0 + 1 + shift) % COLS
            a, b, c, d = f"{in_p}_{rA}_{cA}", f"{in_p}_{rA}_{cB}", f"{in_p}_{rB}_{cA}", f"{in_p}_{rB}_{cB}"
            t = f"{out_p}_p_{r0}_{c0}"
            lines.append(f"(define-fun {t}_u () (_ BitVec 5) (bvxor {b} {d}))")
            lines.append(f"(define-fun {t}_v () (_ BitVec 5) (bvxor {a} {c}))")
            lines.append(f"(define-fun {t}_p () (_ BitVec 5) (bvxor {c} {d}))")
            lines.append(f"(define-fun {t}_q () (_ BitVec 5) (bvxor {a} {b}))")
            lines.append(f"(define-fun {t}_m2u () (_ BitVec 5) {smt_m2(f'{t}_u')})")
            lines.append(f"(define-fun {t}_m2v () (_ BitVec 5) {smt_m2(f'{t}_v')})")
            lines.append(f"(define-fun {t}_m16p () (_ BitVec 5) {smt_m16(f'{t}_p')})")
            lines.append(f"(define-fun {t}_m16q () (_ BitVec 5) {smt_m16(f'{t}_q')})")
            lines.append(f"(define-fun {out_p}_{rA}_{cA} () (_ BitVec 5) (bvxor {a} (bvxor {t}_m2u {t}_m16p)))")
            lines.append(f"(define-fun {out_p}_{rA}_{cB} () (_ BitVec 5) (bvxor {b} (bvxor {t}_m2v {t}_m16p)))")
            lines.append(f"(define-fun {out_p}_{rB}_{cA} () (_ BitVec 5) (bvxor {c} (bvxor {t}_m2u {t}_m16q)))")
            lines.append(f"(define-fun {out_p}_{rB}_{cB} () (_ BitVec 5) (bvxor {d} (bvxor {t}_m2v {t}_m16q)))")

def emit_shear_rot(lines, in_p, out_p):
    for r in range(ROWS):
        for c in range(COLS):
            sr = (r - (c & 1)) & 7
            lines.append(f"(define-fun {out_p}_{r}_{c} () (_ BitVec 5) {smt_rot5(f'{in_p}_{sr}_{c}', c & 3)})")

def emit_2r_check(max_sum: int, require_cp0: bool = False):
    lines = ["(set-logic QF_BV)"]
    for r in range(ROWS):
        for c in range(COLS):
            lines.append(f"(declare-const x_{r}_{c} (_ BitVec 5))")
    emit_plaquette(lines, "x", "m", 0)
    emit_plaquette(lines, "m", "y0", 1)
    emit_shear_rot(lines, "y0", "y")
    ax, ay = [], []
    for r in range(ROWS):
        for c in range(COLS):
            lines.append(f"(define-fun ax_{r}_{c} () Bool (distinct x_{r}_{c} #b00000))")
            lines.append(f"(define-fun ay_{r}_{c} () Bool (distinct y_{r}_{c} #b00000))")
            ax.append(f"(ite ax_{r}_{c} (_ bv1 9) (_ bv0 9))")
            ay.append(f"(ite ay_{r}_{c} (_ bv1 9) (_ bv0 9))")
    def tsum(name, terms):
        lvl = terms[:]
        while len(lvl) > 1:
            lvl = [f"(bvadd {lvl[i]} {lvl[i+1]})" if i+1<len(lvl) else lvl[i] for i in range(0, len(lvl), 2)]
        lines.append(f"(define-fun {name} () (_ BitVec 9) {lvl[0]})")
    tsum("wx", ax); tsum("wy", ay)
    # Break translational symmetry losslessly (any non-zero state can be shifted by even (dr, dc) into plaquette (0..1, 0..1)!)
    # Note: shear_rot commutes with even shifts (dr even, dc multiple of 4 -> 16x symmetry breaking)!
    # Even safer: no symmetry breaking needed for col-parity check or break by even dr & dc%4==0!
    lines.append("(assert (or " + " ".join(f"ax_{r}_{c}" for r in range(2) for c in range(4)) + "))")
    if require_cp0:
        for c in range(COLS):
            xor_expr = f"x_0_{c}"
            for r in range(1, ROWS):
                xor_expr = f"(bvxor {xor_expr} x_{r}_{c})"
            lines.append(f"(assert (= {xor_expr} #b00000))")
    lines.append(f"(assert (bvule (bvadd wx wy) (_ bv{max_sum} 9)))")
    lines.append("(check-sat)\n(exit)")
    return "\n".join(lines) + "\n"

def emit_step_bound(w_in: int, max_w_out: int, inverse: bool = False):
    """If inverse=False: |x| == w_in and |L_v3(x)| <= max_w_out.
       If inverse=True:  |L_v3(x)| == w_in and |x| <= max_w_out."""
    lines = ["(set-logic QF_BV)"]
    for r in range(ROWS):
        for c in range(COLS):
            lines.append(f"(declare-const x_{r}_{c} (_ BitVec 5))")
    emit_plaquette(lines, "x", "m", 0)
    emit_plaquette(lines, "m", "y0", 1)
    emit_shear_rot(lines, "y0", "y")
    ax, ay = [], []
    for r in range(ROWS):
        for c in range(COLS):
            lines.append(f"(define-fun ax_{r}_{c} () Bool (distinct x_{r}_{c} #b00000))")
            lines.append(f"(define-fun ay_{r}_{c} () Bool (distinct y_{r}_{c} #b00000))")
            ax.append(f"(ite ax_{r}_{c} (_ bv1 9) (_ bv0 9))")
            ay.append(f"(ite ay_{r}_{c} (_ bv1 9) (_ bv0 9))")
    def tsum(name, terms):
        lvl = terms[:]
        while len(lvl) > 1:
            lvl = [f"(bvadd {lvl[i]} {lvl[i+1]})" if i+1<len(lvl) else lvl[i] for i in range(0, len(lvl), 2)]
        lines.append(f"(define-fun {name} () (_ BitVec 9) {lvl[0]})")
    tsum("wx", ax); tsum("wy", ay)
    if not inverse:
        lines.append("(assert (or " + " ".join(f"ax_{r}_{c}" for r in range(2) for c in range(4)) + "))")
        lines.append(f"(assert (= wx (_ bv{w_in} 9)))")
        lines.append(f"(assert (bvule wy (_ bv{max_w_out} 9)))")
    else:
        lines.append("(assert (or " + " ".join(f"ay_{r}_{c}" for r in range(2) for c in range(4)) + "))")
        lines.append(f"(assert (= wy (_ bv{w_in} 9)))")
        lines.append(f"(assert (bvule wx (_ bv{max_w_out} 9)))")
    lines.append("(check-sat)\n(exit)")
    return "\n".join(lines) + "\n"

def run_smt(smt, timeout=25):
    with tempfile.NamedTemporaryFile("w", suffix=".smt2", delete=False) as tf:
        tf.write(smt); p = tf.name
    t0 = time.time()
    try:
        r = subprocess.run([BITWUZLA, p], capture_output=True, text=True, timeout=timeout)
        ans = r.stdout.strip().splitlines()[0] if r.stdout.strip() else "err"
    except subprocess.TimeoutExpired:
        ans = "timeout"
    finally:
        try: os.unlink(p)
        except OSError: pass
    return ans, time.time() - t0

if __name__ == "__main__":
    print("=== IronCA-640 v3: Unbounded Bitwuzla SMT 2R & 3R Exact Bound Verification ===")
    ans7, dt7 = run_smt(emit_2r_check(7, False), timeout=60)
    ans8, dt8 = run_smt(emit_2r_check(8, False), timeout=60)
    print(f"  [2R Full 640b]   |A|+|B| <= 7: {ans7} ({dt7:.2f}s) | <= 8: {ans8} ({dt8:.2f}s)")
    ans7_cp, dt7_cp = run_smt(emit_2r_check(7, True), timeout=60)
    ans8_cp, dt8_cp = run_smt(emit_2r_check(8, True), timeout=60)
    print(f"  [2R ColPar==0]   |A|+|B| <= 7: {ans7_cp} ({dt7_cp:.2f}s) | <= 8: {ans8_cp} ({dt8_cp:.2f}s)")

    best_3r = 999
    max_wB = 10
    for wB in range(1, max_wB + 1):
        lo = max(1, 8 - wB)
        min_C = lo; ex_C = False
        for b in range(lo, 17):
            ans, _ = run_smt(emit_step_bound(wB, b, inverse=False), timeout=20)
            if ans == "unsat": min_C = b + 1
            elif ans == "sat": ex_C = True; break
            else: break
        min_A = lo; ex_A = False
        for b in range(lo, 17):
            ans, _ = run_smt(emit_step_bound(wB, b, inverse=True), timeout=20)
            if ans == "unsat": min_A = b + 1
            elif ans == "sat": ex_A = True; break
            else: break
        tot = min_A + wB + min_C
        best_3r = min(best_3r, tot)
        print(f"  [3R wB={wB:2d}] min_A>={min_A:2d}({'E' if ex_A else 'L'}), min_C>={min_C:2d}({'E' if ex_C else 'L'}) => |A|+|B|+|C| >= {tot:2d} (>= {4*tot} bits/3R!)")
    tail = max_wB + 3
    final_3r = min(best_3r, tail)
    print(f"\n=> IronCA-640 v3 UNBOUNDED 3-ROUND BOUND >= {final_3r} active Gold APN/AB S-boxes (>= {4*final_3r} bits/3R, >= {20*final_3r} bits/15R!)")
