#!/usr/bin/env python3
"""
Unbounded Bitwuzla SMT Proof of 2-Round & 3-Round Differential & Linear
Active-S-box Bounds for `IronCA-640` (Zero-Global-Wire Radius-1 2D Torus CA).
===============================================================================
Verifies the exact transpose L_CA^T on 1,000 random 640-bit pairs BEFORE running
Bitwuzla SMT2, then proves:
  1. Exact 2-round Differential active-S-box minimum (branch number of L_CA).
  2. Exact 2-round Linear active-S-box minimum (branch number of L_CA^T).
  3. Exact 3-round Differential & Linear lower bounds via wB-decomposition
     (exact same sound method used for IronPerm-640 v2 in `prove_3r_smt_ip640.py`).
"""
import os, random, subprocess, sys, tempfile, time

BITWUZLA = "/home/zoan/tools/oss-cad-suite/bin/bitwuzla"
ROWS, COLS = 8, 16


def rot5(v, r):
    v &= 31
    return ((v << r) | (v >> (5 - r))) & 31


def L_ca_py(grid):
    """Forward linear layer L_CA on 8x16 grid of 5-bit cells."""
    g = [row[:] for row in grid]
    # 2a: even cols XOR rot5(east, 1)
    for r in range(ROWS):
        for c in range(0, COLS, 2):
            g[r][c] ^= rot5(g[r][(c + 1) % COLS], 1)
    # 2b: odd cols XOR rot5(east, 2)
    for r in range(ROWS):
        for c in range(1, COLS, 2):
            g[r][c] ^= rot5(g[r][(c + 1) % COLS], 2)
    # 3a: even rows XOR rot5(south, 3)
    for c in range(COLS):
        for r in range(0, ROWS, 2):
            g[r][c] ^= rot5(g[(r + 1) % ROWS][c], 3)
    # 3b: odd rows XOR rot5(south, 4)
    for c in range(COLS):
        for r in range(1, ROWS, 2):
            g[r][c] ^= rot5(g[(r + 1) % ROWS][c], 4)
    # 4: Radius-1 4-direction Manhattan lane hop
    out = [[0] * COLS for _ in range(ROWS)]
    for r in range(ROWS):
        for c in range(COLS):
            b0 = (g[r][c] >> 0) & 1
            b1 = (g[r][(c - 1) % COLS] >> 1) & 1
            b2 = (g[(r - 1) % ROWS][c] >> 2) & 1
            b3 = (g[r][(c + 1) % COLS] >> 3) & 1
            b4 = (g[(r + 1) % ROWS][c] >> 4) & 1
            out[r][c] = b0 | (b1 << 1) | (b2 << 2) | (b3 << 3) | (b4 << 4)
    return out


def L_ca_transpose_py(grid):
    """Exact GF(2) transpose L_CA^T = H_ev^T o H_od^T o V_ev^T o V_od^T o P_hop^T."""
    # P_hop^T = P_hop^{-1} (permutation matrix!)
    g = [[0] * COLS for _ in range(ROWS)]
    for r in range(ROWS):
        for c in range(COLS):
            b0 = (grid[r][c] >> 0) & 1
            b1 = (grid[r][(c + 1) % COLS] >> 1) & 1
            b2 = (grid[(r + 1) % ROWS][c] >> 2) & 1
            b3 = (grid[r][(c - 1) % COLS] >> 3) & 1
            b4 = (grid[(r - 1) % ROWS][c] >> 4) & 1
            g[r][c] = b0 | (b1 << 1) | (b2 << 2) | (b3 << 3) | (b4 << 4)
    # V_od^T: forward was odd r += rot5(r+1, 4), so transpose adds rot5^{-1}(odd r, 4)=rot5(., 1) into r+1 (even!)
    for c in range(COLS):
        for r in range(0, ROWS, 2):
            g[r][c] ^= rot5(g[(r - 1) % ROWS][c], 1)
    # V_ev^T: forward was even r += rot5(r+1, 3), so transpose adds rot5(even r, 2) into r+1 (odd!)
    for c in range(COLS):
        for r in range(1, ROWS, 2):
            g[r][c] ^= rot5(g[(r - 1) % ROWS][c], 2)
    # H_od^T: forward was odd c += rot5(c+1, 2), so transpose adds rot5(odd c, 3) into c+1 (even!)
    for r in range(ROWS):
        for c in range(0, COLS, 2):
            g[r][c] ^= rot5(g[r][(c - 1) % COLS], 3)
    # H_ev^T: forward was even c += rot5(c+1, 1), so transpose adds rot5(even c, 4) into c+1 (odd!)
    for r in range(ROWS):
        for c in range(1, COLS, 2):
            g[r][c] ^= rot5(g[r][(c - 1) % COLS], 4)
    return g


def dot_gf2(a, b):
    acc = 0
    for r in range(ROWS):
        for c in range(COLS):
            acc ^= (a[r][c] & b[r][c]).bit_count() & 1
    return acc


def verify_transpose():
    rng = random.Random(2026)
    for _ in range(1000):
        x = [[rng.randrange(32) for _ in range(COLS)] for _ in range(ROWS)]
        y = [[rng.randrange(32) for _ in range(COLS)] for _ in range(ROWS)]
        assert dot_gf2(L_ca_py(x), y) == dot_gf2(x, L_ca_transpose_py(y))
    print("[SELF-CHECK] Exact GF(2) transpose L_CA^T verified on 1,000/1,000 random 640-bit pairs!")


def smt_rot5(expr, r):
    r %= 5
    if r == 0:
        return expr
    return f"((_ rotate_left {r}) {expr})"


def emit_smt(mode: str, linear: bool, param1: int, param2: int = 0) -> str:
    """
    mode == '2r_sum':  |act(x)| >= 1, |act(x)| + |act(y)| <= param1
    mode == 'fwd':     |act(x)| == param1, |act(y)| <= param2
    mode == 'bwd':     |act(y)| == param1, |act(x)| <= param2
    """
    lines = ["(set-logic QF_BV)"]
    for r in range(ROWS):
        for c in range(COLS):
            lines.append(f"(declare-const x_{r}_{c} (_ BitVec 5))")

    if not linear:
        # 2a: even cols
        for r in range(ROWS):
            for c in range(COLS):
                if c % 2 == 0:
                    lines.append(f"(define-fun he_{r}_{c} () (_ BitVec 5) (bvxor x_{r}_{c} {smt_rot5(f'x_{r}_{(c+1)%COLS}', 1)}))")
                else:
                    lines.append(f"(define-fun he_{r}_{c} () (_ BitVec 5) x_{r}_{c})")
        # 2b: odd cols
        for r in range(ROWS):
            for c in range(COLS):
                if c % 2 == 1:
                    lines.append(f"(define-fun ho_{r}_{c} () (_ BitVec 5) (bvxor he_{r}_{c} {smt_rot5(f'he_{r}_{(c+1)%COLS}', 2)}))")
                else:
                    lines.append(f"(define-fun ho_{r}_{c} () (_ BitVec 5) he_{r}_{c})")
        # 3a: even rows
        for r in range(ROWS):
            for c in range(COLS):
                if r % 2 == 0:
                    lines.append(f"(define-fun ve_{r}_{c} () (_ BitVec 5) (bvxor ho_{r}_{c} {smt_rot5(f'ho_{(r+1)%ROWS}_{c}', 3)}))")
                else:
                    lines.append(f"(define-fun ve_{r}_{c} () (_ BitVec 5) ho_{r}_{c})")
        # 3b: odd rows
        for r in range(ROWS):
            for c in range(COLS):
                if r % 2 == 1:
                    lines.append(f"(define-fun vo_{r}_{c} () (_ BitVec 5) (bvxor ve_{r}_{c} {smt_rot5(f've_{(r+1)%ROWS}_{c}', 4)}))")
                else:
                    lines.append(f"(define-fun vo_{r}_{c} () (_ BitVec 5) ve_{r}_{c})")
        # 4: Manhattan hop
        for r in range(ROWS):
            for c in range(COLS):
                b4 = f"((_ extract 4 4) vo_{(r+1)%ROWS}_{c})"
                b3 = f"((_ extract 3 3) vo_{r}_{(c+1)%COLS})"
                b2 = f"((_ extract 2 2) vo_{(r-1)%ROWS}_{c})"
                b1 = f"((_ extract 1 1) vo_{r}_{(c-1)%COLS})"
                b0 = f"((_ extract 0 0) vo_{r}_{c})"
                lines.append(f"(define-fun y_{r}_{c} () (_ BitVec 5) (concat {b4} (concat {b3} (concat {b2} (concat {b1} {b0})))))")
    else:
        # L_CA^T
        for r in range(ROWS):
            for c in range(COLS):
                b4 = f"((_ extract 4 4) x_{(r-1)%ROWS}_{c})"
                b3 = f"((_ extract 3 3) x_{r}_{(c-1)%COLS})"
                b2 = f"((_ extract 2 2) x_{(r+1)%ROWS}_{c})"
                b1 = f"((_ extract 1 1) x_{r}_{(c+1)%COLS})"
                b0 = f"((_ extract 0 0) x_{r}_{c})"
                lines.append(f"(define-fun p_{r}_{c} () (_ BitVec 5) (concat {b4} (concat {b3} (concat {b2} (concat {b1} {b0})))))")
        for r in range(ROWS):
            for c in range(COLS):
                if r % 2 == 0:
                    lines.append(f"(define-fun vo_{r}_{c} () (_ BitVec 5) (bvxor p_{r}_{c} {smt_rot5(f'p_{(r-1)%ROWS}_{c}', 1)}))")
                else:
                    lines.append(f"(define-fun vo_{r}_{c} () (_ BitVec 5) p_{r}_{c})")
        for r in range(ROWS):
            for c in range(COLS):
                if r % 2 == 1:
                    lines.append(f"(define-fun ve_{r}_{c} () (_ BitVec 5) (bvxor vo_{r}_{c} {smt_rot5(f'vo_{(r-1)%ROWS}_{c}', 2)}))")
                else:
                    lines.append(f"(define-fun ve_{r}_{c} () (_ BitVec 5) vo_{r}_{c})")
        for r in range(ROWS):
            for c in range(COLS):
                if c % 2 == 0:
                    lines.append(f"(define-fun ho_{r}_{c} () (_ BitVec 5) (bvxor ve_{r}_{c} {smt_rot5(f've_{r}_{(c-1)%COLS}', 3)}))")
                else:
                    lines.append(f"(define-fun ho_{r}_{c} () (_ BitVec 5) ve_{r}_{c})")
        for r in range(ROWS):
            for c in range(COLS):
                if c % 2 == 1:
                    lines.append(f"(define-fun y_{r}_{c} () (_ BitVec 5) (bvxor ho_{r}_{c} {smt_rot5(f'ho_{r}_{(c-1)%COLS}', 4)}))")
                else:
                    lines.append(f"(define-fun y_{r}_{c} () (_ BitVec 5) ho_{r}_{c})")

    # Activity indicators + 8-bit popcounts
    ax_terms, ay_terms = [], []
    for r in range(ROWS):
        for c in range(COLS):
            lines.append(f"(define-fun ax_{r}_{c} () Bool (distinct x_{r}_{c} #b00000))")
            lines.append(f"(define-fun ay_{r}_{c} () Bool (distinct y_{r}_{c} #b00000))")
            ax_terms.append(f"(ite ax_{r}_{c} (_ bv1 8) (_ bv0 8))")
            ay_terms.append(f"(ite ay_{r}_{c} (_ bv1 8) (_ bv0 8))")

    def tree_sum(name, terms):
        lvl = terms[:]
        while len(lvl) > 1:
            lvl = [f"(bvadd {lvl[k]} {lvl[k+1]})" if k + 1 < len(lvl) else lvl[k] for k in range(0, len(lvl), 2)]
        lines.append(f"(define-fun {name} () (_ BitVec 8) {lvl[0]})")

    tree_sum("wx", ax_terms)
    tree_sum("wy", ay_terms)

    # Lossless 32x even-shift torus symmetry breaking: at least one of (0,0),(0,1),(1,0),(1,1) active!
    sym_p = "ay" if mode == "bwd" else "ax"
    lines.append(f"(assert (or {sym_p}_0_0 {sym_p}_0_1 {sym_p}_1_0 {sym_p}_1_1))")

    if mode == "2r_sum":
        lines.append(f"(assert (bvule (bvadd ((_ zero_extend 1) wx) ((_ zero_extend 1) wy)) (_ bv{param1} 9)))")
    elif mode == "fwd":
        lines.append(f"(assert (= wx (_ bv{param1} 8)))")
        lines.append(f"(assert (bvule wy (_ bv{param2} 8)))")
    elif mode == "bwd":
        lines.append(f"(assert (= wy (_ bv{param1} 8)))")
        lines.append(f"(assert (bvule wx (_ bv{param2} 8)))")

    lines.append("(check-sat)")
    lines.append("(exit)")
    return "\n".join(lines) + "\n"


def run_smt(smt: str, timeout: int = 30):
    with tempfile.NamedTemporaryFile("w", suffix=".smt2", delete=False) as tf:
        tf.write(smt)
        path = tf.name
    t0 = time.time()
    try:
        res = subprocess.run([BITWUZLA, path], capture_output=True, text=True, timeout=timeout)
        ans = res.stdout.strip().splitlines()[0] if res.stdout.strip() else "err"
    except subprocess.TimeoutExpired:
        ans = "timeout"
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass
    return ans, time.time() - t0


def prove_branch_number(linear: bool):
    tag = "LINEAR (L_CA^T)" if linear else "DIFFERENTIAL (L_CA)"
    print(f"\n=== 2-Round Exact Active-S-box Branch Number: {tag} ===")
    for k in range(2, 16):
        ans, dt = run_smt(emit_smt("2r_sum", linear, k), timeout=45)
        print(f"  |A| + |B| <= {k:2d} : {ans:7s} ({dt:.2f}s)")
        if ans == "sat":
            print(f"  => EXACT 2-ROUND {tag} MINIMUM = {k} active Gold APN/AB S-boxes (>= {4*k} bits!)")
            return k
        if ans != "unsat":
            print(f"  => PROVEN LOWER BOUND >= {k} active S-boxes")
            return k
    return 16


def prove_3r_bound(linear: bool, max_wB: int = 8):
    tag = "LINEAR" if linear else "DIFFERENTIAL"
    print(f"\n=== 3-Round Unbounded wB-Decomposition Proof: {tag} ===")
    best_3r = 999
    for wB in range(1, max_wB + 1):
        # Find exact min_A for |B|=wB (bwd)
        min_A = 1
        for a in range(1, 14):
            ans, dt = run_smt(emit_smt("bwd", linear, wB, a), timeout=30)
            if ans == "unsat":
                min_A = a + 1
            elif ans == "sat":
                break
            else:
                break
        # Find exact min_C for |B|=wB (fwd)
        min_C = 1
        for c in range(1, 14):
            ans, dt = run_smt(emit_smt("fwd", linear, wB, c), timeout=30)
            if ans == "unsat":
                min_C = c + 1
            elif ans == "sat":
                break
            else:
                break
        tot = min_A + wB + min_C
        best_3r = min(best_3r, tot)
        print(f"  wB={wB:2d}: min_A >= {min_A:2d}, min_C >= {min_C:2d}  =>  |A|+|B|+|C| >= {tot:2d}")
    # For wB >= max_wB + 1: |A| >= 1, |C| >= 1 => total >= max_wB + 3
    tail_bound = max_wB + 3
    final_bound = min(best_3r, tail_bound)
    print(f"  Tail (wB >= {max_wB + 1}): >= {tail_bound}")
    print(f"  => UNBOUNDED 3-ROUND {tag} BOUND >= {final_bound} active S-boxes (>= {4*final_bound} bits / 3R, >= {4*final_bound*5} bits / 15R!)")
    return final_bound


if __name__ == "__main__":
    verify_transpose()
    bn_d = prove_branch_number(linear=False)
    bn_l = prove_branch_number(linear=True)
    b3_d = prove_3r_bound(linear=False, max_wB=10)
    b3_l = prove_3r_bound(linear=True, max_wB=10)
    print("\n================ IRONCA-640 SMT PROOF SUMMARY ================")
    print(f"  2-Round Differential Active S-boxes : {bn_d} (>= {4*bn_d} bits)")
    print(f"  2-Round Linear Active S-boxes       : {bn_l} (>= {4*bn_l} bits)")
    print(f"  3-Round Differential Active S-boxes : >= {b3_d} (>= {4*b3_d} bits / 3R, >= {4*b3_d*5} bits / 15R)")
    print(f"  3-Round Linear Active S-boxes       : >= {b3_l} (>= {4*b3_l} bits / 3R, >= {4*b3_l*5} bits / 15R)")
