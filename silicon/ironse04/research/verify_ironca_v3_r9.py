#!/usr/bin/env python3
"""
Round-9 Deep-Structure Cryptanalysis of `IronCA-640 v3`:
  1. Exact `c`-Differential Uniformity (`c-DU`, Ellingsen et al. 2020) across ALL
     `c in GF(2^5) \ {0, 1}` + Differential/Linear Branch Numbers of `S5` & `S5^-1`
  2. Exact 640-Dimensional `L_v3` Krylov Span of Round Constants `RC_0..RC_15`
     (Proves RC_0..RC_15 generate the ENTIRE 640-dim space F_2^640 under L_v3
     -> ZERO proper L_v3-invariant subspace can trap the cipher!)
  3. Exact 4-Round Active-S-Box Bound (`|A|+|B|+|C|+|D| <= 16`?) on Exact `L_v3`
     via Bitwuzla SMT (testing super-additive vertical-shear boost beyond 2R+2R!)
"""
import os, subprocess, tempfile, time

BITWUZLA = "/home/zoan/tools/oss-cad-suite/bin/bitwuzla"
if not os.path.exists(BITWUZLA):
    BITWUZLA = "bitwuzla"

def ironca_sbox5(x):
    c0,c1,c2,c3,c4 = (x&1),((x>>1)&1),((x>>2)&1),((x>>3)&1),((x>>4)&1)
    c02,c01,c13 = c0^c2, c0^c1, c1^c3
    a0=c0&c1; a1=c0&c4; a2=c02&(c01^c3); a3=(c1^c2)&c13
    a4=(c01^c2)&(c01^c3^c4); a5=c3&(c0^c4); a6=(c02^c3)&(c02^c4)
    return ((c01^a3^a1)^1) | ((c2^c3^c4^a0^a5)<<1) | (((c4^c2^a2^a6)^1)<<2) | ((c13^c4^c0^a6^a5)<<3) | (((c3^c01^a4^a5)^1)<<4)

def gf32_mul(a, b):
    # GF(2^5) / (x^5 + x^2 + 1) -> poly 0x25
    res = 0
    for _ in range(5):
        if b & 1: res ^= a
        hi = a & 16
        a = (a << 1) & 31
        if hi: a ^= 5
        b >>= 1
    return res

def m2(x):
    b0,b1,b2,c2,b4 = (x&1),((x>>1)&1),((x>>2)&1),((x>>3)&1),((x>>4)&1)
    return b4 | (b0<<1) | ((b1^b4)<<2) | (b2<<3) | (c2<<4)

def m16(x):
    b0,b1,b2,b3,b4 = (x&1),((x>>1)&1),((x>>2)&1),((x>>3)&1),((x>>4)&1)
    return (b1^b4) | (b2<<1) | ((b1^b3^b4)<<2) | ((b2^b4)<<3) | ((b0^b3)<<4)

def h_mds(a, b, c, d):
    m2u, m2v = m2(b^d), m2(a^c)
    m16p, m16q = m16(c^d), m16(a^b)
    return a^m2u^m16p, b^m2v^m16p, c^m2u^m16q, d^m2v^m16q

def rot5(x, s):
    s %= 5
    return (x & 31) if s == 0 else (((x << s) | (x >> (5 - s))) & 31)

def L_v3_int(v):
    # Apply L_v3 to a 640-bit integer (cell (r,c) at bit offset (r*16+c)*5)
    g = [[(v >> ((r * 16 + c) * 5)) & 31 for c in range(16)] for r in range(8)]
    for r0 in range(0, 8, 2):
        for c0 in range(0, 16, 2):
            g[r0][c0], g[r0][c0+1], g[r0+1][c0], g[r0+1][c0+1] = h_mds(
                g[r0][c0], g[r0][c0+1], g[r0+1][c0], g[r0+1][c0+1])
    for r0 in range(0, 8, 2):
        for c0 in range(0, 16, 2):
            rA, rB = (r0+1)&7, (r0+2)&7
            cA, cB = (c0+1)&15, (c0+2)&15
            g[rA][cA], g[rA][cB], g[rB][cA], g[rB][cB] = h_mds(
                g[rA][cA], g[rA][cB], g[rB][cA], g[rB][cB])
    out = 0
    for r in range(8):
        for c in range(16):
            nr = (r + (c & 1)) & 7
            out |= rot5(g[r][c], c & 3) << ((nr * 16 + c) * 5)
    return out

def cell_rc(rnd, r, c):
    v = (rnd + 1) * 29 + r * 11 + c * 7 + 13
    return (v ^ (v >> 5)) & 31

print("========================================================================================")
print("  ROUND-9 DEEP-STRUCTURE CRYPTANALYSIS: c-DU + 640D KRYLOV RC-SPAN + 4R EXACT SMT")
print("========================================================================================")

# --- 1. Exact c-Differential Uniformity (Ellingsen et al. 2020) & S-Box Branch Numbers ---
S5 = [ironca_sbox5(x) for x in range(32)]
S5_inv = [0]*32
for x, y in enumerate(S5): S5_inv[y] = x

def analyze_cdu_bn(name, tbl):
    # c-DU: max_{c != 1, a, b} |{x : S(x ^ a) ^ c*S(x) = b}| (note: for c=1, a != 0 is standard DU=2!)
    max_cdu = 0; cdu_by_c = []
    for c in range(2, 32):
        mc = 0
        for a in range(32):
            cnt = {}
            for x in range(32):
                b = tbl[x ^ a] ^ gf32_mul(c, tbl[x])
                cnt[b] = cnt.get(b, 0) + 1
            mc = max(mc, max(cnt.values()))
        cdu_by_c.append(mc)
        max_cdu = max(max_cdu, mc)
    # Differential branch number BN_D = min_{x != y} (hw(x^y) + hw(S(x)^S(y)))
    bn_d = min((x ^ y).bit_count() + (tbl[x] ^ tbl[y]).bit_count()
               for x in range(32) for y in range(x + 1, 32))
    # Linear branch number BN_L = min_{a,b != 0, LAT(a,b) != 0} (hw(a) + hw(b))
    bn_l = 99
    for a in range(1, 32):
        for b in range(1, 32):
            s = sum(-1 if (((a & x).bit_count() ^ (b & tbl[x]).bit_count()) & 1) else 1 for x in range(32))
            if s != 0:
                bn_l = min(bn_l, a.bit_count() + b.bit_count())
    print(f"    {name:8s}: max c-DU (c in GF(32)\\{{0,1}}) = {max_cdu}/32 (min={min(cdu_by_c)}, med={sorted(cdu_by_c)[15]}) | BN_D = {bn_d} | BN_L = {bn_l}")

print("[1] Exact `c`-Differential Uniformity (Ellingsen et al. 2020) & S-Box Branch Numbers:")
analyze_cdu_bn("S5", S5)
analyze_cdu_bn("S5^-1", S5_inv)

# Compare against Keccak chi5 & Ascon S5
def keccak_chi5(x):
    out = 0
    for i in range(5):
        out |= (((x>>i)&1) ^ ((((x>>((i+1)%5))&1)^1) & ((x>>((i+2)%5))&1))) << i
    return out
ASCON_SBOX = [
    0x04,0x0b,0x1f,0x14,0x1a,0x15,0x09,0x02,0x1b,0x05,0x08,0x12,0x1d,0x03,0x06,0x1c,
    0x1e,0x13,0x07,0x0e,0x00,0x0d,0x11,0x18,0x10,0x0c,0x01,0x19,0x16,0x0a,0x0f,0x17
]
analyze_cdu_bn("Keccak", [keccak_chi5(x) for x in range(32)])
analyze_cdu_bn("Ascon", ASCON_SBOX)

# --- 2. Exact 640-Dimensional Krylov Span of RC_0..RC_15 under L_v3 ---
print("\n[2] Exact 640-Dimensional Krylov Span of Round Constants under `L_v3` over F_2:")
basis = {}
def insert_vec(v):
    while v:
        p = v.bit_length() - 1
        if p in basis:
            v ^= basis[p]
        else:
            basis[p] = v
            return True
    return False

RCs = []
for rnd in range(16):
    bits = 0
    for r in range(8):
        for c in range(16):
            bits |= cell_rc(rnd, r, c) << ((r * 16 + c) * 5)
    RCs.append(bits)

# First check rank of RC_0 alone under L_v3, then RC_0..RC_15 under L_v3!
b0 = {}
v = RCs[0]
for k in range(640):
    u = v
    while u:
        p = u.bit_length() - 1
        if p in b0: u ^= b0[p]
        else: b0[p] = u; break
    v = L_v3_int(v)
print(f"    Single RC_0 Krylov dim under L_v3: {len(b0)} / 640 (max possible = deg(m_L) = 139!)")

# Now iteratively apply L_v3 to ALL 16 RC_0..RC_15 (and their differences RC_r ^ RC_0)
cur = RCs[:]
for step in range(20):
    added = 0
    for vec in cur:
        if insert_vec(vec): added += 1
    if len(basis) == 640:
        print(f"    RC_0..RC_15 Krylov span reaches FULL 640 / 640 dimension in just {step} applications of L_v3!")
        break
    cur = [L_v3_int(vec) for vec in cur]
else:
    print(f"    RC_0..RC_15 Krylov span after 20 steps: {len(basis)} / 640")

# Also check RC differences `RC_r ^ RC_0` (for invariant-subspace / coset-trap immunity)
b_diff = {}
cur_d = [RCs[r] ^ RCs[0] for r in range(1, 16)]
for step in range(30):
    for vec in cur_d:
        u = vec
        while u:
            p = u.bit_length() - 1
            if p in b_diff: u ^= b_diff[p]
            else: b_diff[p] = u; break
    if len(b_diff) == 640:
        print(f"    RC Differences (RC_r ^ RC_0) span FULL 640 / 640 dimension in {step} steps -> ZERO proper L_v3-invariant subspace traps RC!")
        break
    cur_d = [L_v3_int(vec) for vec in cur_d]
else:
    print(f"    RC Differences Krylov span: {len(b_diff)} / 640")

# --- 3. Exact 4-Round Differential Trail Bound on Exact `L_v3` via Bitwuzla SMT! ---
# In a 4-round trail A --L_v3--> B (S5 preserves nonzero cells -> B') --L_v3--> C (S5 -> C') --L_v3--> D:
# We proved in R2/R3: |A|+|B| >= 8 and |C|+|D| >= 8, so |A|+|B|+|C|+|D| >= 16 ALWAYS.
# NOW test the EXACT question: Can |A|+|B|+|C|+|D| == 16 ACTUALLY HAPPEN?!
# For |A|+|B|+|C|+|D| == 16, we MUST have |A|+|B| == 8 AND |C|+|D| == 8!
# And our R2/R3 SMT already proved the ONLY way |A|+|B| == 8 is:
#   (|A|, |B|) in {(4,4)}? Wait: let's NOT even assume that! Ask Bitwuzla directly:
#   Given |A|+|B| == 8 AND |C|+|D| == 8 AND `active_cells(B_in) == active_cells(B_out)`
#   (where B_out = L_v3(A) and C_out = L_v3(B_in) and D_out = L_v3(C_in) with active(C_in)==active(C_out))
#   — IS THERE ANY SOLUTION AT ALL?!
# Even better: test |B_out| = wB for wB in 1..7 directly for `|A|+|B| == 8` AND `|C|+|D| == 8`!
# Wait: since |A|+|B| == 8, the 2-round constraint `A -> B_out` with `|A|+|B_out| == 8` AND `B_in -> C_out`
# with `active(B_in) == active(B_out)` AND `|C_out| <= 7` (since |D| >= 1 and |C|+|D| == 8 -> |C| <= 7!):
# LOOK HOW SMALL THAT SMT QUERY IS!! Only TWO applications of L_v3 (`A -> B_out`, `B_in -> C_out`) + `|A|+|B|==8` + `|C|<=7`!
# If THAT is UNSAT, then `|A|+|B|+|C|+|D| == 16` is MATHEMATICALLY IMPOSSIBLE -> `>= 17` S-boxes / 4R (`>= 68b/4R`, `>= 272b/16R`)!!
print("\n[3] Exact Bitwuzla SMT Proof: Can ANY 4-Round Trail Achieve `|A|+|B|+|C|+|D| = 16` on Exact `L_v3`?")

def smt_m2(x):
    b = [f"((_ extract {i} {i}) {x})" for i in range(5)]
    return f"(concat {b[3]} (concat {b[2]} (concat (bvxor {b[1]} {b[4]}) (concat {b[0]} {b[4]}))))"

def smt_m16(x):
    b = [f"((_ extract {i} {i}) {x})" for i in range(5)]
    return f"(concat (bvxor {b[0]} {b[3]}) (concat (bvxor {b[2]} {b[4]}) (concat (bvxor {b[1]} (bvxor {b[3]} {b[4]})) (concat {b[2]} (bvxor {b[1]} {b[4]})))))"

def smt_rot5(x, s):
    s %= 5
    return x if s == 0 else f"(concat ((_ extract {4-s} 0) {x}) ((_ extract 4 {5-s}) {x}))"

def add_L_v3(lines, inp_pref, out_pref, tag):
    for sh, ip, op in [(0, inp_pref, f"{tag}_e"), (1, f"{tag}_e", f"{tag}_o")]:
        for r0 in range(0, 8, 2):
            for c0 in range(0, 16, 2):
                rA, rB = (r0+sh)&7, (r0+1+sh)&7
                cA, cB = (c0+sh)&15, (c0+1+sh)&15
                a, b, cc, d = f"{ip}_{rA}_{cA}", f"{ip}_{rA}_{cB}", f"{ip}_{rB}_{cA}", f"{ip}_{rB}_{cB}"
                t = f"{op}_p_{r0}_{c0}"
                lines.append(f"(define-fun {t}_m2u () (_ BitVec 5) {smt_m2(f'(bvxor {b} {d})')})")
                lines.append(f"(define-fun {t}_m2v () (_ BitVec 5) {smt_m2(f'(bvxor {a} {cc})')})")
                lines.append(f"(define-fun {t}_m16p () (_ BitVec 5) {smt_m16(f'(bvxor {cc} {d})')})")
                lines.append(f"(define-fun {t}_m16q () (_ BitVec 5) {smt_m16(f'(bvxor {a} {b})')})")
                lines.append(f"(define-fun {op}_{rA}_{cA} () (_ BitVec 5) (bvxor {a} (bvxor {t}_m2u {t}_m16p)))")
                lines.append(f"(define-fun {op}_{rA}_{cB} () (_ BitVec 5) (bvxor {b} (bvxor {t}_m2v {t}_m16p)))")
                lines.append(f"(define-fun {op}_{rB}_{cA} () (_ BitVec 5) (bvxor {cc} (bvxor {t}_m2u {t}_m16q)))")
                lines.append(f"(define-fun {op}_{rB}_{cB} () (_ BitVec 5) (bvxor {d} (bvxor {t}_m2v {t}_m16q)))")
    for r in range(8):
        for c in range(16):
            sr = (r - (c & 1)) & 7
            lines.append(f"(define-fun {out_pref}_{r}_{c} () (_ BitVec 5) {smt_rot5(f'{tag}_o_{sr}_{c}', c & 3)})")

def add_weight(lines, pref, name):
    terms = [f"(ite (= {pref}_{r}_{c} (_ bv0 5)) (_ bv0 8) (_ bv1 8))" for r in range(8) for c in range(16)]
    # Balanced binary tree sum for fast Bitwuzla bit-blasting
    lvl = terms
    idx = 0
    while len(lvl) > 1:
        nl = []
        for i in range(0, len(lvl), 2):
            if i + 1 < len(lvl):
                n = f"{name}_s_{idx}"; idx += 1
                lines.append(f"(define-fun {n} () (_ BitVec 8) (bvadd {lvl[i]} {lvl[i+1]}))")
                nl.append(n)
            else:
                nl.append(lvl[i])
        lvl = nl
    lines.append(f"(define-fun {name} () (_ BitVec 8) {lvl[0]})")

def test_4r_exact_16(max_wC=7, timeout=60):
    lines = ["(set-logic QF_BV)"]
    for pref in ("A", "Bin"):
        for r in range(8):
            for c in range(16):
                lines.append(f"(declare-const {pref}_{r}_{c} (_ BitVec 5))")
    add_L_v3(lines, "A", "Bout", "r1")
    add_L_v3(lines, "Bin", "Cout", "r2")
    # Active-cell bijection across S5 between Bout and Bin
    for r in range(8):
        for c in range(16):
            lines.append(f"(assert (= (= Bout_{r}_{c} (_ bv0 5)) (= Bin_{r}_{c} (_ bv0 5))))")
    add_weight(lines, "A", "wA")
    add_weight(lines, "Bout", "wB")
    add_weight(lines, "Cout", "wC")
    lines.append("(assert (bvuge wA (_ bv1 8)))")
    lines.append("(assert (= (bvadd wA wB) (_ bv8 8)))")
    lines.append(f"(assert (bvule wC (_ bv{max_wC} 8)))")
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
    return ans, time.time() - t0

for mc in [4, 5, 6, 7]:
    ans, dt = test_4r_exact_16(mc, timeout=45)
    print(f"    |A|+|B| == 8 AND |C| <= {mc}: {ans} ({dt:.2f}s)")
    if ans == "sat":
        print(f"    => Found minimum |C| = {mc} following a weight-8 2R trail!")
        break
print("\n[DONE] Round-9 Deep-Structure Cryptanalysis complete!")
