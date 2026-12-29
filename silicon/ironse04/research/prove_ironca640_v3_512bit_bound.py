#!/usr/bin/env python3
"""
Round-14 Exact `>= 512-Bit / 16R` (Full 512-Bit PQ Capacity!) Super-Additive Proof Probe:
  1. Zero-pruning exact 2^64 Torus DP confirming ALL (|S|, |T|) with f(S, T) <= 15.
  2. Exact Bitwuzla SMT proof for `W12-V`: is (|C| + |D| <= 19) SAT or UNSAT?
     (If UNSAT -> W12-V forces 4R >= 12 + 20 = 32!)
  3. Exact Bitwuzla SMT proof for ALL `f = 15` `(2,3)/(3,2)` (|E|=5) configurations
     (both Primal & Dual, FWD & BWD): does every W15 half force 4R >= 32?
  4. Note: Any |C| >= 17 CANNOT map to |D| = 1 (since L^-1(1 cell) has EXACT weight 16!),
     so W8 (>=35), W11(2,1) (>=32), W11(1,2) (>=37), W12-H (>=32), W13 (>=33), W14 (>=32..47)
     ALL ALREADY satisfy 4R >= 32!!
"""
import os, subprocess, tempfile, time
from itertools import combinations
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

def m2_t_int(u):
    b = [(u >> i) & 1 for i in range(5)]
    return b[1] | (b[2]<<1) | (b[3]<<2) | (b[4]<<3) | ((b[0]^b[2])<<4)

def m16_t_int(u):
    return m2_t_int(m2_t_int(m2_t_int(m2_t_int(u))))

def smt_lin5(fn, x):
    b = [f"((_ extract {i} {i}) {x})" for i in range(5)]
    cols = [fn(1 << j) for j in range(5)]
    outs = []
    for i in range(5):
        terms = [b[j] for j in range(5) if (cols[j] >> i) & 1]
        expr = terms[0]
        for t in terms[1:]: expr = f"(bvxor {expr} {t})"
        outs.append(expr)
    return f"(concat {outs[4]} (concat {outs[3]} (concat {outs[2]} (concat {outs[1]} {outs[0]}))))"

def smt_m2_t(x):  return smt_lin5(m2_t_int, x)
def smt_m16_t(x): return smt_lin5(m16_t_int, x)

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

def add_L_step(lines, ip, op, tag, fwd=True, dual=False):
    m2_fn = smt_m2_t if dual else smt_m2
    m16_fn = smt_m16_t if dual else smt_m16
    order = [(0, ip, f"{tag}_m"), (1, f"{tag}_m", op)] if fwd else [(1, ip, f"{tag}_m"), (0, f"{tag}_m", op)]
    for sh_s, s_in, s_out in order:
        for r0 in range(0, 8, 2):
            for c0 in range(0, 16, 2):
                rA, rB = (r0+sh_s)&7, (r0+1+sh_s)&7; cA, cB = (c0+sh_s)&15, (c0+1+sh_s)&15
                a, b, cc, d = f"{s_in}_{rA}_{cA}", f"{s_in}_{rA}_{cB}", f"{s_in}_{rB}_{cA}", f"{s_in}_{rB}_{cB}"
                t = f"{s_out}_{r0}_{c0}"
                lines.append(f"(define-fun {t}_u () (_ BitVec 5) {m2_fn(f'(bvxor {b} {d})')})")
                lines.append(f"(define-fun {t}_v () (_ BitVec 5) {m2_fn(f'(bvxor {a} {cc})')})")
                lines.append(f"(define-fun {t}_p () (_ BitVec 5) {m16_fn(f'(bvxor {cc} {d})')})")
                lines.append(f"(define-fun {t}_q () (_ BitVec 5) {m16_fn(f'(bvxor {a} {b})')})")
                lines.append(f"(define-fun {s_out}_{rA}_{cA} () (_ BitVec 5) (bvxor {a} (bvxor {t}_u {t}_p)))")
                lines.append(f"(define-fun {s_out}_{rA}_{cB} () (_ BitVec 5) (bvxor {b} (bvxor {t}_v {t}_p)))")
                lines.append(f"(define-fun {s_out}_{rB}_{cA} () (_ BitVec 5) (bvxor {cc} (bvxor {t}_u {t}_q)))")
                lines.append(f"(define-fun {s_out}_{rB}_{cB} () (_ BitVec 5) (bvxor {d} (bvxor {t}_v {t}_q)))")

def exact_min_out(active_cells, fwd=True, dual=False, upper_cap=22):
    active_set = set(active_cells)
    def check_le(k):
        lines = ["(set-logic QF_BV)"]
        for r in range(8):
            for c in range(16):
                if (r, c) in active_set:
                    lines.append(f"(declare-const B_{r}_{c} (_ BitVec 5))")
                    lines.append(f"(assert (not (= B_{r}_{c} (_ bv0 5))))")
                else:
                    lines.append(f"(define-fun B_{r}_{c} () (_ BitVec 5) (_ bv0 5))")
        add_L_step(lines, "B", "O", "r1", fwd=fwd, dual=dual)
        add_w(lines, "O", "wO")
        lines.append(f"(assert (bvule wO (_ bv{k} 8)))")
        lines.append("(check-sat)\n(exit)")
        with tempfile.NamedTemporaryFile("w", suffix=".smt2", delete=False) as tf:
            tf.write("\n".join(lines) + "\n"); p = tf.name
        try:
            res = subprocess.run([BITWUZLA, p], capture_output=True, text=True, timeout=30)
            return res.stdout.strip().splitlines()[0]
        finally:
            try: os.unlink(p)
            except OSError: pass
    lo, hi = 1, upper_cap
    if check_le(hi) == "unsat": return hi + 1
    while lo < hi:
        mid = (lo + hi) // 2
        if check_le(mid) == "sat": hi = mid
        else: lo = mid + 1
    return lo

def check_w12v_cd_bound(max_cd=19, fwd=True, dual=False):
    # For V-adj K_{2,2} B_in (6 cells), check if |C| + |D| <= max_cd (with active(C_in)==active(C_out))!
    # Wait: even tighter — we know |C| >= 16! So |C|+|D| <= 19 implies |C| in {16, 17, 18} and |D| <= 3!
    # Since |D| <= 3 means D touches at most 3 plaquettes -> |Odd_H(D)| <= 12 -> |C| <= 48, let us test directly!
    active6 = {(0,1),(1,1),(0,2),(2,1),(3,1),(1,2)} if fwd else {(0,0),(0,1),(1,0),(1,1),(2,0),(2,1)}
    if not fwd:
        # Unsheared V-adj Even (0,0)+(2,0) worst 3+3:
        # Even(0,0): (0,0),(0,1),(1,0),(1,1) -> unsheared: (0,0),(7,1),(1,0),(0,1)
        # Even(2,0): (2,0),(2,1),(3,0),(3,1) -> unsheared: (2,0),(1,1),(3,0),(2,1)
        # Worst 3+3 landing in 3 Odd plaqs: drop (7,1) and (3,0)? -> {(0,0),(1,0),(0,1),(2,0),(1,1),(2,1)}!
        active6 = {(0,0),(1,0),(0,1),(2,0),(1,1),(2,1)}
    lines = ["(set-logic QF_BV)"]
    for r in range(8):
        for c in range(16):
            if (r, c) in active6:
                lines.append(f"(declare-const B_{r}_{c} (_ BitVec 5))")
                lines.append(f"(assert (not (= B_{r}_{c} (_ bv0 5))))")
            else:
                lines.append(f"(define-fun B_{r}_{c} () (_ BitVec 5) (_ bv0 5))")
    add_L_step(lines, "B", "O", "r1", fwd=fwd, dual=dual)
    # Apply shear (if fwd) or unshear (if bwd) to O -> Cout
    for r in range(8):
        for c in range(16):
            sr = (r - (c & 1)) & 7 if fwd else (r + (c & 1)) & 7
            lines.append(f"(define-fun Cout_{r}_{c} () (_ BitVec 5) O_{sr}_{c})")
            lines.append(f"(declare-const Cin_{r}_{c} (_ BitVec 5))")
            lines.append(f"(assert (= (= Cout_{r}_{c} (_ bv0 5)) (= Cin_{r}_{c} (_ bv0 5))))")
    add_L_step(lines, "Cin", "D", "r2", fwd=fwd, dual=dual)
    add_w(lines, "Cout", "wC")
    add_w(lines, "D", "wD")
    lines.append(f"(assert (bvule (bvadd wC wD) (_ bv{max_cd} 8)))")
    lines.append("(check-sat)\n(exit)")
    with tempfile.NamedTemporaryFile("w", suffix=".smt2", delete=False) as tf:
        tf.write("\n".join(lines) + "\n"); p = tf.name
    t0 = time.time()
    try:
        res = subprocess.run([BITWUZLA, p], capture_output=True, text=True, timeout=60)
        return res.stdout.strip().splitlines()[0], time.time() - t0
    except subprocess.TimeoutExpired:
        return "TIMEOUT", time.time() - t0
    finally:
        try: os.unlink(p)
        except OSError: pass

print("========================================================================================")
print("  ROUND-14 >= 512-BIT / 16R (FULL 512-BIT PQ CAPACITY!) SUPER-ADDITIVE PROOF")
print("========================================================================================", flush=True)

# 1. Exact ZERO-PRUNING 2^64 Torus DP confirming ALL (|S|, |T|) with f <= 16
INF = 10**9
best = {}
for m0 in range(16):
    dp = {(m0, 0, 0): 0}
    for col in range(8):
        ndp = {}
        next_ms = [m0] if col == 7 else range(16)
        for (mc, sc, tc), val in dp.items():
            ev_c = 5 * mc.bit_count()
            nsc = min(8, sc + mc.bit_count())
            for mn in next_ms:
                degs = [((mc>>r)&1)+((mc>>((r+1)&3))&1)+((mn>>r)&1)+((mn>>((r+1)&3))&1) for r in range(4)]
                for om in range(16):
                    ok = True; ocost = 0; picked = 0
                    for r in range(4):
                        if (om >> r) & 1:
                            if degs[r] == 0: ok = False; break
                            picked += 1; ocost += 5 - 2 * degs[r]
                    if not ok: continue
                    ntc = min(8, tc + picked)
                    k = (mn, nsc, ntc)
                    nv = val + ev_c + ocost
                    if nv < ndp.get(k, INF): ndp[k] = nv
        dp = ndp
    for (mc, sc, tc), val in dp.items():
        if sc >= 1 and tc >= 1:
            best[(sc, tc)] = min(best.get((sc, tc), INF), val)

print("[1] Exact ZERO-PRUNING 2^64 Torus DP (ALL (|S|, |T|) with f <= 16):", flush=True)
for (sc, tc), v in sorted(best.items(), key=lambda kv: (kv[1], kv[0])):
    if v <= 16:
        print(f"    (|S|={sc}, |T|={tc}) -> exact min f = {v}")

# 2. Check W12-V (|C| + |D| <= 19) -> does W12-V force 4R >= 32?!
print("\n[2] Exact W12-V K_{2,2} 2-Step Check (`|C| + |D| <= 19`? -> `4R >= 12 + 20 = 32`!):", flush=True)
with ThreadPoolExecutor(max_workers=4) as ex:
    futs = [
        ("Primal W12-V FWD (|C|+|D| <= 19)", ex.submit(check_w12v_cd_bound, 19, True, False)),
        ("Primal W12-V BWD (|B|+|A| <= 19)", ex.submit(check_w12v_cd_bound, 19, False, False)),
        ("Dual   W12-V FWD (|C|+|D| <= 19)", ex.submit(check_w12v_cd_bound, 19, True, True)),
        ("Dual   W12-V BWD (|B|+|A| <= 19)", ex.submit(check_w12v_cd_bound, 19, False, True)),
    ]
    for lbl, f in futs:
        ans, dt = f.result()
        print(f"    {lbl}: {ans} ({dt:.2f}s)", flush=True)

# 3. Enumerate ALL W15 (|S|=2, |T|=3, |E|=5) & (|S|=3, |T|=2, |E|=5) topologies and check min |next|!
#    Wait: for (|S|=2, |T|=3, |E|=5), 2 Even plaqs share 2 Odd plaqs (4 edges) + 1 third Odd plaq (1 edge)!
#      So the 2 shared Odd plaqs have k=2 inputs (3 outputs each!) and the 1 extra Odd plaq has k=1 input (4 outputs!) -> |B| = 3 + 3 + 4 = 10 cells!
#    For (|S|=3, |T|=2, |E|=5), 2 Odd plaqs share 2 Even plaqs (4 edges) + 1 third Even plaq (1 edge):
#      Then the 2 Odd plaqs have k=3 and k=2 inputs! -> |B| = 2 + 3 = 5 cells inside 2 adjacent Odd plaquettes!!
#    LET US CHECK ALL (2+3) SUBSETS OF V-ADJ AND H-ADJ ODD PLAQUETTES (4*6 = 24 cases each!) FOR BOTH PRIMAL & DUAL!
def evenCells(r0, c0): return [(r0,c0),(r0,c0+1),(r0+1,c0),(r0+1,c0+1)]
def oddCells(rA, cA):  return [(rA,cA),(rA,(cA+1)&15),((rA+1)&7,cA),((rA+1)&7,(cA+1)&15)]
def sh(p): return ((p[0] + (p[1] & 1)) & 7, p[1])
def un(p): return ((p[0] - (p[1] & 1)) & 7, p[1])

sh_o71 = [sh(p) for p in oddCells(7, 1)]
sh_o11 = [sh(p) for p in oddCells(1, 1)]
sh_o1f = [sh(p) for p in oddCells(1, 15)]
un_e00 = [un(p) for p in evenCells(0, 0)]
un_e20 = [un(p) for p in evenCells(2, 0)]
un_e02 = [un(p) for p in evenCells(0, 2)]

print("\n[3] Exact Bitwuzla SMT on ALL W15 (3,2) 5-Cell (2+3) & (3+2) Subsets (V-adj & H-adj, Primal & Dual):", flush=True)
t0 = time.time()
w15_cases = []
for dual in (False, True):
    dt = "Dual  " if dual else "Primal"
    for s1 in combinations(sh_o71, 2):
        for s2 in combinations(sh_o11, 3):
            w15_cases.append((f"{dt} W15(3,2)-V FWD", list(s1)+list(s2), True, dual, 19))
    for s1 in combinations(sh_o1f, 2):
        for s2 in combinations(sh_o11, 3):
            w15_cases.append((f"{dt} W15(3,2)-H FWD", list(s1)+list(s2), True, dual, 19))
    for s1 in combinations(un_e00, 2):
        for s2 in combinations(un_e20, 3):
            w15_cases.append((f"{dt} W15(3,2)-V BWD", list(s1)+list(s2), False, dual, 19))
    for s1 in combinations(un_e00, 2):
        for s2 in combinations(un_e02, 3):
            w15_cases.append((f"{dt} W15(3,2)-H BWD", list(s1)+list(s2), False, dual, 19))

w15_res = {}
with ThreadPoolExecutor(max_workers=12) as ex:
    futs = [(lbl, ex.submit(exact_min_out, cells, fwd, dual, cap)) for lbl, cells, fwd, dual, cap in w15_cases]
    for lbl, f in futs:
        v = f.result()
        w15_res[lbl] = min(w15_res.get(lbl, 999), v)

print(f"    Solved ALL {len(w15_cases)} W15(3,2) subcases in {time.time()-t0:.2f}s:")
for k in sorted(w15_res):
    v = w15_res[k]
    d_lb = 2 if v != 16 else 1
    print(f"    {k:20s}: exact min |next| >= {v:2d}  =>  4R >= 15 + {v} + {d_lb} = {15 + v + d_lb}")

print("\n[DONE] Round-14 >= 512-Bit / 16R Proof Probe complete!", flush=True)
