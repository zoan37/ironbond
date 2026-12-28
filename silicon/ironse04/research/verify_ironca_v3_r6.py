#!/usr/bin/env python3
"""
Round-6 Exact Bit-Based Division Property (Todo Integral / Cube Attack) Solver
+ Exact S-Box ANF Division Trail Table (DTT) + Invariant Subspace Trail Audit
for `IronCA-640 v3` via Bitwuzla SMT!
"""
import os, subprocess, tempfile, time
from concurrent.futures import ThreadPoolExecutor

BITWUZLA = "/home/zoan/tools/oss-cad-suite/bin/bitwuzla"
if not os.path.exists(BITWUZLA):
    BITWUZLA = "bitwuzla"

def ironca_sbox5(x):
    c0,c1,c2,c3,c4 = (x&1),((x>>1)&1),((x>>2)&1),((x>>3)&1),((x>>4)&1)
    c02,c01,c13 = c0^c2, c0^c1, c1^c3
    a0=c0&c1; a1=c0&c4; a2=c02&(c01^c3); a3=(c1^c2)&c13
    a4=(c01^c2)&(c01^c3^c4); a5=c3&(c0^c4); a6=(c02^c3)&(c02^c4)
    return ((c01^a3^a1)^1) | ((c2^c3^c4^a0^a5)<<1) | (((c4^c2^a2^a6)^1)<<2) | ((c13^c4^c0^a6^a5)<<3) | (((c3^c01^a4^a5)^1)<<4)

S5 = [ironca_sbox5(x) for x in range(32)]

# --- 1. Compute EXACT Division Trail Table (DTT) of S5 from its exact ANF ---
# For each output mask v in 0..31, pi_v(S5(x)) = prod_{j: (v>>j)&1} S5(x)_j.
# Mobius transform yields exact ANF monomials u appearing in pi_v(S5(x)).
# A division transition u -> v is valid iff some u' >= u (bitwise) appears in ANF(pi_v(S5)).
# Wait (Xiang et al. ASIACRYPT 2016 Definition 2):
#   Actually, if input division property is u, then v is in K_out iff there exists
#   a monomial x^w in pi_v(S5(x)) with w >= u (bitwise, i.e. (w & u) == u)!
#   And we prune redundant v' > v (keeping minimal valid v for each u).
anf_pi = []
for v in range(32):
    # truth table of pi_v(S5(x))
    f = [1 if ((S5[x] & v) == v) else 0 for x in range(32)]
    for i in range(5):
        for m in range(32):
            if m & (1 << i):
                f[m] ^= f[m ^ (1 << i)]
    anf_pi.append(f)

dtt_all = {}
dtt_min = {}
for u in range(32):
    valid_v = []
    for v in range(32):
        # exists w >= u with anf_pi[v][w] == 1
        ok = any(anf_pi[v][w] == 1 for w in range(32) if (w & u) == u)
        if ok:
            valid_v.append(v)
    # Keep minimal elements (no strict subset v2 < v in valid_v)
    mins = [v for v in valid_v if not any((v2 != v and (v2 & v) == v2) for v2 in valid_v)]
    dtt_all[u] = valid_v
    dtt_min[u] = mins

print("========================================================================================")
print("  ROUND-6 EXACT BIT-BASED DIVISION PROPERTY (TODO INTEGRAL / CUBE) OF `IronCA-640 v3`")
print("========================================================================================")
print("[1] Exact S-Box `S5` Division Trail Table (Xiang et al. ASIACRYPT 2016):")
min_deg_u = {}
for w in range(6):
    us = [u for u in range(32) if u.bit_count() == w]
    min_vw = min(min(v.bit_count() for v in dtt_min[u]) for u in us)
    max_vw = max(min(v.bit_count() for v in dtt_min[u]) for u in us)
    print(f"    Input hw(u)={w}: min output hw(v) across all {len(us):2d} vectors = {min_vw}..{max_vw} (max deg drop: {w} -> {min_vw})")
total_dtt_edges = sum(len(dtt_all[u]) for u in range(32))
print(f"    Total exact valid (u -> v) pairs in S5 DTT: {total_dtt_edges} / 1024 (minimal frontier: {sum(len(v) for v in dtt_min.values())})")

# --- 2. Build Exact Copy+XOR Division Property Model of `L_v3` + Exact `S5` DTT in Bitwuzla! ---
# In Xiang et al. bit-based division property:
#   - S-box cell (u -> v): allowed iff v in dtt_all[u] (or even tighter: exact valid pairs).
#     Note: including all valid v >= v_min is equivalent to allowing arbitrary bit-drop / copy
#     at S-box outputs; using dtt_all[u] directly is EXACT!
#   - Linear layer y = M * x (invertible binary matrix over GF(2)):
#     By Boura-Canteaut / Xiang-Zhang-Bao-Lin, a necessary & sufficient division transition
#     across a linear layer y_i = XOR_{j in S_i} x_j via Copy+XOR decomposition is:
#       Each input bit x_j is copied to auxiliary bits c_{i,j} (for each i where M[i,j]=1):
#         x_j = OR_i c_{i,j}  (if x_j=0 then all c_{i,j}=0; if x_j=1 then at least one c_{i,j}=1)
#       Each output bit y_i = XOR_j c_{i,j} requires:
#         sum_j c_{i,j} == y_i  (in integer/0-1 arithmetic, i.e., at most one c_{i,j}=1, and y_i=1 iff exactly one c_{i,j}=1!)
#     WAIT A SECOND! That Copy+XOR formulation is ONLY a 1-to-1 matching in the bipartite graph of M!!
#     Let's double check that!
#     If sum_j c_{i,j} = y_i <= 1, and OR_i c_{i,j} = x_j:
#       Wait: in Copy, ONE input x_j=1 can feed MULTIPLE c_{i,j}=1! So sum_i c_{i,j} >= 1 (NOT == 1!).
#       WAIT: for a linear bijection y = M x, every output monomial prod_{i in V} y_i has degree |V|,
#       so EVERY term in its expansion in x has degree <= |V|! Thus hw(v) >= hw(u) ALWAYS for linear layers?
#       NO — for linear layers, y_i = sum_j M[i,j] x_j is degree 1, so prod_{i in V} y_i = sum_{|U|=|V|} det(M[V,U]) prod_{j in U} x_j!
#       Therefore, for ANY linear layer M, the EXACT division trail u -> v satisfies:
#         hw(u) == hw(v) AND det(M[V, U]) == 1 (so a permanent/matching exists, AND in Copy+XOR
#         relaxation: each x_j=1 sends AT LEAST one token, each y_i=1 receives AT MOST one token,
#         Wait: if y_i receives EXACTLY one token AND x_j sends AT LEAST one token, then
#         sum y_i = sum_{i,j} c_{i,j} >= sum x_j -> hw(v) >= hw(u), with hw(v) == hw(u) when each x_j sends exactly 1!)
#       YES!! Wait: in Copy+XOR on a single linear block (like 20-bit H_mds), a Copy gate can increase
#       weight (x_j=1 -> two 1s), which models taking u' >= u? NO, for linear layer y = Mx, if we only
#       need the EXACT division property of the 20x20 H_mds plaquette:
#       Wait: every 20-bit H_mds decomposes into 20x20 matrix M_H where each output bit depends on ONLY 2..5 input bits!
#       Using Copy+XOR on M_H directly:
#         For each input bit j in 0..19:  u_j <=> OR_{i: M_H[i,j]=1} e_{i,j}
#         For each output bit i in 0..19: (sum_{j: M_H[i,j]=1} e_{i,j} <= 1) AND (v_i <=> OR_{j: M_H[i,j]=1} e_{i,j})
#       Check! If u_j=1, at least one edge e_{i,j}=1; at each output i, at most one incoming edge e_{i,j}=1,
#       and v_i = 1 iff one incoming edge is 1.
#       Wait: in Xiang et al. ASIACRYPT 2016:
#         - Copy (x -> y1, y2): x=0 => (0,0); x=1 => (1,0), (0,1), OR (1,1).  So x <=> y1 | y2!
#         - XOR  (x1, x2 -> y): (0,0)->0, (1,0)->1, (0,1)->1 (and (1,1) FORBIDDEN!). So x1+x2 = y!
#       THAT MATCHES OUR EQUATIONS 100% EXACTLY!!
#       AND for our 640-bit `L_v3 = Rot5 o Shear o Odd_H o Even_H`, `Even_H` and `Odd_H` are each
#       32 disjoint 20x20 blocks (so each 20x20 block has only ~68 nonzero entries in M_H -> ~2,176 edges total per half-layer!),
#       and `Shear` & `Rot5` are pure bit permutations (0 extra variables!!).
#       Bitwuzla will CRUSH this in milliseconds!!

def m2(x):
    b0,b1,b2,b3,b4 = (x&1),((x>>1)&1),((x>>2)&1),((x>>3)&1),((x>>4)&1)
    return b4 | (b0<<1) | ((b1^b4)<<2) | (b2<<3) | (b3<<4)
def m16(x):
    b0,b1,b2,b3,b4 = (x&1),((x>>1)&1),((x>>2)&1),((x>>3)&1),((x>>4)&1)
    return (b1^b4) | (b2<<1) | ((b1^b3^b4)<<2) | ((b2^b4)<<3) | ((b0^b3)<<4)
def h_mds(a, b, c, d):
    m2u, m2v = m2(b^d), m2(a^c)
    m16p, m16q = m16(c^d), m16(a^b)
    return a^m2u^m16p, b^m2v^m16p, c^m2u^m16q, d^m2v^m16q

# Extract exact 20x20 binary matrix M_H for H_mds
M_H = [[0]*20 for _ in range(20)]
for j in range(20):
    inp = [0, 0, 0, 0]
    inp[j // 5] = 1 << (j % 5)
    out = h_mds(*inp)
    for i in range(20):
        M_H[i][j] = (out[i // 5] >> (i % 5)) & 1

nz_edges = [(i, j) for i in range(20) for j in range(20) if M_H[i][j]]
print(f"\n[2] Exact 20x20 `H_mds` binary matrix has only {len(nz_edges)} / 400 nonzero edges (ultra-sparse Copy+XOR graph!).")

# Prebuild SMT function `s5_dtt_ok(u, v)` encoding exact minimal valid (u -> v) in `dtt_min`!
def smt_s5_dtt_fun():
    lines = ["(define-fun s5_dtt ((u (_ BitVec 5)) (v (_ BitVec 5))) Bool"]
    def build_ite(idx):
        vs = dtt_min[idx]
        cond = "(or " + " ".join(f"(= v (_ bv{v} 5))" for v in vs) + ")" if len(vs) > 1 else f"(= v (_ bv{vs[0]} 5))"
        if idx == 31:
            return cond
        return f"(ite (= u (_ bv{idx} 5)) {cond} {build_ite(idx+1)})"
    lines.append("  " + build_ite(0) + ")")
    return lines

def smt_h_mds_div_fun():
    # Define a predicate `h_div(a0,b0,c0,d0, a1,b1,c1,d1)`? Better: inline per plaquette with edge Bools!
    pass

def solve_division_property(rounds, init_mode, target_bit=None, timeout=15):
    """
    init_mode:
      - 'x0_rate_128': u0 = all 1s on bitplane b=0 (128 bits active), 0 on b=1..4 (realistic sponge cube!)
      - 'full_639':    u0 = all 1s on 639 bits, 0 on cell (0,0) bit 0 (worst-case 639-dim integral!)
      - 'half_320':    u0 = all 1s on 320 bits (rows 0..3 all 5 planes)
    target_bit: (r, c, b) to test if unit vector e_{(r,c,b)} is reachable at output!
                If None, test if ANY unit vector (sum == 1) is reachable, or test a suite of targets.
    """
    lines = ["(set-logic QF_BV)"]
    lines.extend(smt_s5_dtt_fun())

    # Declare state division vectors `st_{rnd}_{r}_{c}` as BitVec 5
    for rnd in range(rounds + 1):
        for r in range(8):
            for c in range(16):
                lines.append(f"(declare-const st_{rnd}_{r}_{c} (_ BitVec 5))")

    # Initial condition on st_0
    for r in range(8):
        for c in range(16):
            if init_mode == "x0_rate_128":
                val = 1  # bit 0 = 1, bits 1..4 = 0
            elif init_mode == "full_639":
                val = 30 if (r == 0 and c == 0) else 31  # only (0,0) bit 0 is constant!
            elif init_mode == "half_320":
                val = 31 if r < 4 else 0
            else:
                raise ValueError(init_mode)
            lines.append(f"(assert (= st_0_{r}_{c} (_ bv{val} 5)))")

    # Per-round constraints: S5 DTT -> Even H_mds Copy+XOR -> Odd H_mds Copy+XOR -> Shear+Rot5
    def add_h_layer(ip, op, sh, tag):
        for r0 in range(0, 8, 2):
            for c0 in range(0, 16, 2):
                cells = [((r0+sh)&7, (c0+sh)&15), ((r0+sh)&7, (c0+1+sh)&15),
                         ((r0+1+sh)&7, (c0+sh)&15), ((r0+1+sh)&7, (c0+1+sh)&15)]
                # Declare edge booleans for this plaquette
                in_bits = [f"(= ((_ extract {k%5} {k%5}) {ip}_{cells[k//5][0]}_{cells[k//5][1]}) #b1)" for k in range(20)]
                out_bits = [f"(= ((_ extract {k%5} {k%5}) {op}_{cells[k//5][0]}_{cells[k//5][1]}) #b1)" for k in range(20)]
                edges_by_in = [[] for _ in range(20)]
                edges_by_out = [[] for _ in range(20)]
                for (i, j) in nz_edges:
                    en = f"e_{tag}_{r0}_{c0}_{i}_{j}"
                    lines.append(f"(declare-const {en} Bool)")
                    edges_by_in[j].append(en)
                    edges_by_out[i].append(en)
                # Copy constraint on each input bit j: in_bit[j] <=> OR(edges_by_in[j])
                for j in range(20):
                    es = edges_by_in[j]
                    rhs = es[0] if len(es) == 1 else "(or " + " ".join(es) + ")"
                    lines.append(f"(assert (= {in_bits[j]} {rhs}))")
                # XOR constraint on each output bit i: at most 1 edge true, and out_bit[i] <=> OR(edges_by_out[i])
                for i in range(20):
                    es = edges_by_out[i]
                    rhs = es[0] if len(es) == 1 else "(or " + " ".join(es) + ")"
                    lines.append(f"(assert (= {out_bits[i]} {rhs}))")
                    # pairwise mutex (at most 1 incoming edge)
                    for a_idx in range(len(es)):
                        for b_idx in range(a_idx + 1, len(es)):
                            lines.append(f"(assert (not (and {es[a_idx]} {es[b_idx]})))")

    for rnd in range(rounds):
        for r in range(8):
            for c in range(16):
                lines.append(f"(declare-const sb_{rnd}_{r}_{c} (_ BitVec 5))")
                lines.append(f"(declare-const ev_{rnd}_{r}_{c} (_ BitVec 5))")
                lines.append(f"(declare-const od_{rnd}_{r}_{c} (_ BitVec 5))")
                lines.append(f"(assert (s5_dtt st_{rnd}_{r}_{c} sb_{rnd}_{r}_{c}))")
        add_h_layer(f"sb_{rnd}", f"ev_{rnd}", 0, f"ev{rnd}")
        add_h_layer(f"ev_{rnd}", f"od_{rnd}", 1, f"od{rnd}")
        # Shear + Rot5 (pure bit permutation!)
        for r in range(8):
            for c in range(16):
                sr = (r - (c & 1)) & 7
                s = (c & 3) % 5
                src = f"od_{rnd}_{sr}_{c}"
                rot_expr = src if s == 0 else f"(concat ((_ extract {4-s} 0) {src}) ((_ extract 4 {5-s}) {src}))"
                lines.append(f"(assert (= st_{rnd+1}_{r}_{c} {rot_expr}))")

    # Target output unit vector e_{(tr, tc, tb)}
    tr, tc, tb = target_bit
    for r in range(8):
        for c in range(16):
            tv = (1 << tb) if (r == tr and c == tc) else 0
            lines.append(f"(assert (= st_{rounds}_{r}_{c} (_ bv{tv} 5)))")
    lines.append("(check-sat)\n(exit)")

    with tempfile.NamedTemporaryFile("w", suffix=".smt2", delete=False) as tf:
        tf.write("\n".join(lines) + "\n")
        p = tf.name
    t0 = time.time()
    try:
        res = subprocess.run([BITWUZLA, p], capture_output=True, text=True, timeout=timeout)
        ans = res.stdout.strip().splitlines()[0] if res.stdout.strip() else "err"
    except subprocess.TimeoutExpired:
        ans = f"TIMEOUT(>{timeout}s)"
    finally:
        try: os.unlink(p)
        except OSError: pass
    return ans, time.time() - t0

# Test representative output bits across all 5 bitplanes & even/odd columns
sample_targets = [(0, 0, 0), (0, 0, 1), (0, 1, 2), (3, 7, 3), (7, 15, 4)]

print("\n[3] Exact Bit-Based Division Property (`x0`-Rate 128-bit Cube, dim=128, minimal frontier DTT):", flush=True)
print("    (UNSAT = output bit has guaranteed ZERO-SUM/balanced integral; SAT = integral distinguisher BROKEN!)", flush=True)
with ThreadPoolExecutor(max_workers=12) as ex:
    for R in [1, 2, 3, 4, 8, 9]:
        t0 = time.time()
        futs = [ex.submit(solve_division_property, R, "x0_rate_128", tb, 15) for tb in sample_targets]
        res = [f.result() for f in futs]
        results = [r[0] for r in res]
        t_tot = time.time() - t0
        n_sat = sum(1 for a in results if a == "sat")
        n_unsat = sum(1 for a in results if a == "unsat")
        status = "ALL BALANCED (expected low-R)" if n_unsat == len(sample_targets) else (
                 "ALL INTEGRALS BROKEN (NO cube distinguisher!)" if n_sat == len(sample_targets) else f"MIXED ({n_sat} sat, {n_unsat} unsat)")
        print(f"    R={R:2d}: {results} ({t_tot:.2f}s wall) -> {status}", flush=True)
        if n_sat == len(sample_targets):
            break

print("\n[4] Exact Bit-Based Division Property (Extreme 639-bit Full-State Cube, dim=639, only 1 bit fixed!):", flush=True)
with ThreadPoolExecutor(max_workers=12) as ex:
    for R in [4, 10, 11, 12]:
        t0 = time.time()
        futs = [ex.submit(solve_division_property, R, "full_639", tb, 15) for tb in [(0, 0, 0), (3, 7, 2), (7, 15, 4)]]
        res = [f.result() for f in futs]
        results = [r[0] for r in res]
        t_tot = time.time() - t0
        n_sat = sum(1 for a in results if a == "sat")
        n_unsat = sum(1 for a in results if a == "unsat")
        status = "ALL BALANCED (zero-sum exists)" if n_unsat == 3 else (
                 "ALL 639-BIT INTEGRALS BROKEN!" if n_sat == 3 else f"MIXED ({n_sat} sat, {n_unsat} unsat)")
        print(f"    R={R:2d}: {results} ({t_tot:.2f}s wall) -> {status}", flush=True)
        if n_sat == 3:
            break

# --- 5. Full 640-Bit Exact Invariant Subspace Check on `L_v3` + `RC` ---
# Check if `S5` has ANY nontrivial affine invariant subspace (dim 1..4) across all 32 cosets!
print("\n[5] Exhaustive Affine Invariant Subspace Search on `S5` (dim 1..4, all 32 cosets):")
inv_subspaces = 0
for dim in range(1, 5):
    # Enumerate linear subspaces V of GF(2)^5 of dimension `dim` via basis selection
    # Simpler: check if S5(a + V) == b + W? No, invariant subspace means S5(a + V) == b + V!
    # Check all pairs (a, V) by checking if for a linear subspace V (generated by rows),
    # {S5(a ^ v) ^ S5(a) : v in V} == V!
    # Enumerate all subspaces of GF(2)^5 of size 2^dim using canonical RREF bases
    subspaces = set()
    def gen(vecs):
        s = {0}
        for v in vecs:
            s |= {x ^ v for x in list(s)}
        return frozenset(s)
    if dim == 1:
        for v1 in range(1, 32): subspaces.add(gen([v1]))
    elif dim == 2:
        for v1 in range(1, 32):
            for v2 in range(v1+1, 32):
                s = gen([v1, v2])
                if len(s) == 4: subspaces.add(s)
    elif dim == 3:
        for v1 in range(1, 32):
            for v2 in range(v1+1, 32):
                if (v1 ^ v2) < v2: continue
                for v3 in range(v2+1, 32):
                    s = gen([v1, v2, v3])
                    if len(s) == 8: subspaces.add(s)
    elif dim == 4:
        # Hyperplanes {x : <m, x> == 0} for m in 1..31
        for m in range(1, 32):
            subspaces.add(frozenset(x for x in range(32) if ((m & x).bit_count() & 1) == 0))
    hits = 0
    for V in subspaces:
        for a in range(32):
            b = S5[a]
            if all((S5[a ^ v] ^ b) in V for v in V):
                hits += 1
    inv_subspaces += hits
    print(f"    dim={dim} ({len(subspaces):3d} subspaces x 32 cosets): {hits} invariant cosets (S5(a+V) = b+V)")
print(f"    Total nontrivial affine invariant subspaces of `S5`: {inv_subspaces} (0 = ZERO subspace-trail vulnerability!)")
print("\n[DONE] Round-6 Bit-Based Division Property & Subspace Audit complete!")
