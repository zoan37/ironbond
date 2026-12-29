#!/usr/bin/env python3
r"""
Round-14 AIRTIGHT Exhaustive Shear-Asymmetry & Diagonal-Topology Audit for `>= 512 Bits / 16R`:
Closes EVERY SINGLE geometric subtlety in the `4R >= 32` proof (Primal Diff & Dual Lin, FWD & BWD):
  1. W11(1,2) (`|A|=3,|B|=8` -> needs `|C|+|D| >= 21`): ALL C(4,2)=6 pairs of neighbor plaquettes
     around 1 central plaquette (2 V-adj, 2 H-adj, 2 Diagonal `/` & `\`), Primal & Dual, FWD & BWD!
  2. P4 `(2,2) |E|=3` (`f=14`, `|B|=7` (3+4) & `|B|=8` (4+4) -> needs `|C|+|D| >= 18`):
     ALL 6 neighbor pairs around 1 plaquette (including BOTH diagonals `/` & `\`), ALL (3+4)/(4+3)/(4+4)!
  3. W14(1,3) (`|A|=2,|B|=12` -> needs `|C|+|D| >= 18`): ALL C(4,3)=4 triples of neighbor plaquettes!
  4. W15(3,2) (`|A|=10,|B|=5` -> needs `|C|+|D| >= 17`): BOTH `(2+3)` AND `(3+2)` orientations for
     V-adj & H-adj, Primal & Dual, FWD & BWD (ALL 384 subsets)!
  5. W15(2,3) (`|A|=5,|B|=10` -> needs `|C|+|D| >= 17`): ALL 4 choices of 3rd neighbor plaquette
     for BOTH V-adj and H-adj, Primal & Dual, FWD & BWD!
  6. W12-V (`|A|=6,|B|=6` -> needs `|C|+|D| >= 20`): ALL 16 (3+3) subsets of V-adj K_{2,2},
     Primal & Dual, FWD & BWD (ALL 64 subsets)!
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

def run_smt(lines, timeout=60):
    with tempfile.NamedTemporaryFile("w", suffix=".smt2", delete=False) as tf:
        tf.write("\n".join(lines) + "\n"); p = tf.name
    t0 = time.time()
    try:
        res = subprocess.run([BITWUZLA, p], capture_output=True, text=True, timeout=timeout)
        return res.stdout.strip().splitlines()[0], time.time() - t0
    except subprocess.TimeoutExpired:
        return "TIMEOUT", time.time() - t0
    finally:
        try: os.unlink(p)
        except OSError: pass

def check_1step_le(active_cells, k, fwd=True, dual=False, timeout=30):
    active_set = set(active_cells)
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
    return run_smt(lines, timeout=timeout)[0]

def check_2step_le(active_cells, max_cd, fwd=True, dual=False, timeout=60):
    active_set = set(active_cells)
    lines = ["(set-logic QF_BV)"]
    for r in range(8):
        for c in range(16):
            if (r, c) in active_set:
                lines.append(f"(declare-const B_{r}_{c} (_ BitVec 5))")
                lines.append(f"(assert (not (= B_{r}_{c} (_ bv0 5))))")
            else:
                lines.append(f"(define-fun B_{r}_{c} () (_ BitVec 5) (_ bv0 5))")
    add_L_step(lines, "B", "O", "r1", fwd=fwd, dual=dual)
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
    return run_smt(lines, timeout=timeout)[0]

def evenCells(r0, c0): return [(r0,c0),(r0,c0+1),(r0+1,c0),(r0+1,c0+1)]
def oddCells(rA, cA):  return [(rA,cA),(rA,(cA+1)&15),((rA+1)&7,cA),((rA+1)&7,(cA+1)&15)]
def sh(p): return ((p[0] + (p[1] & 1)) & 7, p[1])
def un(p): return ((p[0] - (p[1] & 1)) & 7, p[1])

# 4 Odd neighbors of Even(0,0): Odd(7,15), Odd(7,1), Odd(1,15), Odd(1,1)
odd_nbs = {
    "TL": [sh(p) for p in oddCells(7, 15)],
    "TR": [sh(p) for p in oddCells(7, 1)],
    "BL": [sh(p) for p in oddCells(1, 15)],
    "BR": [sh(p) for p in oddCells(1, 1)],
}
# 4 Even neighbors of Odd(1,1): Even(0,0), Even(0,2), Even(2,0), Even(2,2)
even_nbs = {
    "TL": [un(p) for p in evenCells(0, 0)],
    "TR": [un(p) for p in evenCells(0, 2)],
    "BL": [un(p) for p in evenCells(2, 0)],
    "BR": [un(p) for p in evenCells(2, 2)],
}

def verify_batch(title, jobs, max_cd):
    """For each (lbl, cells, fwd, dual): first check fast 1-step `<= max_cd-2` (if UNSAT and max_cd-2>=16, |C|>=max_cd-1>=17 -> |D|>=2 -> |C|+|D|>=max_cd+1!).
    If 1-step is SAT, run exact 2-step `|C|+|D| <= max_cd`!"""
    t0 = time.time()
    k1 = max(16, max_cd - 2)
    def run_one(job):
        lbl, cells, fwd, dual = job
        a1 = check_1step_le(cells, k1, fwd, dual)
        if a1 == "unsat":
            return (lbl, "UNSAT-1", None)
        a2 = check_2step_le(cells, max_cd, fwd, dual)
        return (lbl, "UNSAT-2" if a2 == "unsat" else a2.upper(), cells)
    u1 = u2 = bad = 0
    with ThreadPoolExecutor(max_workers=12) as ex:
        for lbl, st, cells in ex.map(run_one, jobs):
            if st == "UNSAT-1": u1 += 1
            elif st == "UNSAT-2": u2 += 1
            else:
                bad += 1
                print(f"    [FAIL: {st}] {lbl} cells={cells}", flush=True)
    print(f"  {title:52s} | total={len(jobs):3d} | 1-step={u1:3d}, 2-step={u2:3d}, FAIL={bad} ({time.time()-t0:.2f}s)", flush=True)
    return bad

print("========================================================================================")
print("  ROUND-14 AIRTIGHT SHEAR-ASYMMETRY & DIAGONAL-TOPOLOGY AUDIT (`4R >= 32` / `512b/16R`)")
print("========================================================================================", flush=True)
total_fail = 0

# [1] W11(1,2): ALL C(4,2)=6 neighbor pairs (V, H, Diag / & \), |B|=8 -> needs |C|+|D| >= 21 (test <= 20!)
jobs1 = []
for dual in (False, True):
    dt = "D" if dual else "P"
    for n1, n2 in combinations(["TL", "TR", "BL", "BR"], 2):
        jobs1.append((f"{dt}-W11(1,2)-FWD-{n1}+{n2}", odd_nbs[n1] + odd_nbs[n2], True, dual))
        jobs1.append((f"{dt}-W11(1,2)-BWD-{n1}+{n2}", even_nbs[n1] + even_nbs[n2], False, dual))
total_fail += verify_batch("[1] W11(1,2) ALL 6 pairs (V/H/Diag, |C|+|D|<=20)", jobs1, 20)

# [2] P4 `(2,2) |E|=3` (f=14): ALL 6 neighbor pairs, |B|=7 (3+4 & 4+3) -> needs |C|+|D| >= 18 (test <= 17!)
jobs2 = []
for dual in (False, True):
    dt = "D" if dual else "P"
    for n1, n2 in combinations(["TL", "TR", "BL", "BR"], 2):
        for s3 in combinations(odd_nbs[n1], 3):
            jobs2.append((f"{dt}-P4-FWD-{n1}(3)+{n2}(4)", list(s3) + odd_nbs[n2], True, dual))
        for s3 in combinations(odd_nbs[n2], 3):
            jobs2.append((f"{dt}-P4-FWD-{n1}(4)+{n2}(3)", odd_nbs[n1] + list(s3), True, dual))
        for s3 in combinations(even_nbs[n1], 3):
            jobs2.append((f"{dt}-P4-BWD-{n1}(3)+{n2}(4)", list(s3) + even_nbs[n2], False, dual))
        for s3 in combinations(even_nbs[n2], 3):
            jobs2.append((f"{dt}-P4-BWD-{n1}(4)+{n2}(3)", even_nbs[n1] + list(s3), False, dual))
total_fail += verify_batch("[2] P4 (2,2) |E|=3 ALL 6 pairs 7-cell (|C|+|D|<=17)", jobs2, 17)

# [3] W14(1,3): ALL C(4,3)=4 neighbor triples (|B|=12) -> needs |C|+|D| >= 18 (test <= 17!)
jobs3 = []
for dual in (False, True):
    dt = "D" if dual else "P"
    for t3 in combinations(["TL", "TR", "BL", "BR"], 3):
        jobs3.append((f"{dt}-W14(1,3)-FWD-{t3}", sum([odd_nbs[x] for x in t3], []), True, dual))
        jobs3.append((f"{dt}-W14(1,3)-BWD-{t3}", sum([even_nbs[x] for x in t3], []), False, dual))
total_fail += verify_batch("[3] W14(1,3) ALL 4 triples 12-cell (|C|+|D|<=17)", jobs3, 17)

# [4] W15(3,2): BOTH (2+3) AND (3+2) for V-adj & H-adj, Primal & Dual, FWD & BWD -> needs |C|+|D| >= 17 (test <= 16!)
jobs4 = []
for dual in (False, True):
    dt = "D" if dual else "P"
    for tag, pA, pB, fwd in [
        ("V-FWD", odd_nbs["TR"], odd_nbs["BR"], True),
        ("H-FWD", odd_nbs["BL"], odd_nbs["BR"], True),
        ("V-BWD", even_nbs["TL"], even_nbs["BL"], False),
        ("H-BWD", even_nbs["TL"], even_nbs["TR"], False),
    ]:
        for s2 in combinations(pA, 2):
            for s3 in combinations(pB, 3):
                jobs4.append((f"{dt}-W15(3,2)-{tag}(2+3)", list(s2) + list(s3), fwd, dual))
        for s3 in combinations(pA, 3):
            for s2 in combinations(pB, 2):
                jobs4.append((f"{dt}-W15(3,2)-{tag}(3+2)", list(s3) + list(s2), fwd, dual))
total_fail += verify_batch("[4] W15(3,2) ALL 384 (2+3)&(3+2) (|C|+|D|<=16)", jobs4, 16)

# [5] W15(2,3): ALL 4 choices of 3rd neighbor plaquette for BOTH V-adj & H-adj -> needs |C|+|D| >= 17 (test <= 16!)
# V-adj Even(0,0)+(2,0) share Odd(1,15) & Odd(1,1); 4 possible 3rd Odd plaqs: (7,15), (7,1), (3,15), (3,1)
# H-adj Even(0,0)+(0,2) share Odd(7,1) & Odd(1,1); 4 possible 3rd Odd plaqs: (7,15), (1,15), (7,3), (1,3)
# BWD V-adj Odd(1,1)+(3,1) share Even(2,0) & Even(2,2); 4 possible 3rd Even plaqs: (0,0), (0,2), (4,0), (4,2)
# BWD H-adj Odd(1,1)+(1,3) share Even(0,2) & Even(2,2); 4 possible 3rd Even plaqs: (0,0), (2,0), (0,4), (2,4)
jobs5 = []
sh_odd = lambda r, c: [sh(p) for p in oddCells(r, c)]
un_ev  = lambda r, c: [un(p) for p in evenCells(r, c)]
for dual in (False, True):
    dt = "D" if dual else "P"
    for p3_r, p3_c in [(7,15),(7,1),(3,15),(3,1)]:
        p3 = sh_odd(p3_r, p3_c)
        for s1 in combinations(sh_odd(1,15), 3):
            for s2 in combinations(sh_odd(1,1), 3):
                jobs5.append((f"{dt}-W15(2,3)-V-FWD-{p3_r}_{p3_c}", list(s1)+list(s2)+p3, True, dual))
    for p3_r, p3_c in [(7,15),(1,15),(7,3),(1,3)]:
        p3 = sh_odd(p3_r, p3_c)
        for s1 in combinations(sh_odd(7,1), 3):
            for s2 in combinations(sh_odd(1,1), 3):
                jobs5.append((f"{dt}-W15(2,3)-H-FWD-{p3_r}_{p3_c}", list(s1)+list(s2)+p3, True, dual))
    for p3_r, p3_c in [(0,0),(0,2),(4,0),(4,2)]:
        p3 = un_ev(p3_r, p3_c)
        for s1 in combinations(un_ev(2,0), 3):
            for s2 in combinations(un_ev(2,2), 3):
                jobs5.append((f"{dt}-W15(2,3)-V-BWD-{p3_r}_{p3_c}", list(s1)+list(s2)+p3, False, dual))
    for p3_r, p3_c in [(0,0),(2,0),(0,4),(2,4)]:
        p3 = un_ev(p3_r, p3_c)
        for s1 in combinations(un_ev(0,2), 3):
            for s2 in combinations(un_ev(2,2), 3):
                jobs5.append((f"{dt}-W15(2,3)-H-BWD-{p3_r}_{p3_c}", list(s1)+list(s2)+p3, False, dual))
total_fail += verify_batch("[5] W15(2,3) ALL 512 3rd-plaq variants (|C|+|D|<=16)", jobs5, 16)

# [6] W12-V: ALL 16 (3+3) subsets of V-adj K_{2,2}, Primal & Dual, FWD & BWD -> needs |C|+|D| >= 20 (test <= 19!)
jobs6 = []
for dual in (False, True):
    dt = "D" if dual else "P"
    for s1 in combinations(odd_nbs["TR"], 3):
        for s2 in combinations(odd_nbs["BR"], 3):
            jobs6.append((f"{dt}-W12-V-FWD", list(s1) + list(s2), True, dual))
    for s1 in combinations(even_nbs["TL"], 3):
        for s2 in combinations(even_nbs["BL"], 3):
            jobs6.append((f"{dt}-W12-V-BWD", list(s1) + list(s2), False, dual))
total_fail += verify_batch("[6] W12-V ALL 64 (3+3) subsets (|C|+|D|<=19)", jobs6, 19)

print("\n========================================================================================")
if total_fail == 0:
    print("  *** ZERO FAILURES ACROSS ALL 1,192 EXHAUSTIVE SUBCASES! ***")
    print("  *** AIRTIGHT 4R >= 32 S-BOXES => >= 512 BITS / 16 ROUNDS (100% PQ CAPACITY!) ***")
else:
    print(f"  TOTAL FAILURES: {total_fail} (investigate tightest bound!)")
print("========================================================================================", flush=True)
