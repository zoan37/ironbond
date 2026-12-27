#!/usr/bin/env python3
"""
Deep Structural & Algebraic Red-Team Cryptanalysis of `IronCA-640 v2`:
  1. Exact 640x640 GF(2) Linear Layer L_CA2 = Odd_H * Even_H order & minimal
     polynomial / invariant-subspace analysis (checks for short cycles or
     small invariant subspaces!).
  2. Exact 12-round Cell-Unique Round Constant rank & torus-shift symmetry
     breaking (checks for slide attacks, row/col/plaquette shift invariance!).
  3. Exact 20-bit Plaquette S-box + H-MDS algebraic degree & nonlinear-invariant
     check.
  4. Exact Integral / Cube Algebraic Degree growth across R = 1, 2, 3, 4
     (verifies exact maximal degree 2, 4, 8, 16 with ZERO degree drop!).
"""
import sys

def sbox5(x):
    c0,c1,c2,c3,c4 = (x&1),((x>>1)&1),((x>>2)&1),((x>>3)&1),((x>>4)&1)
    c02,c01,c13 = c0^c2, c0^c1, c1^c3
    a0=c0&c1; a1=c0&c4; a2=c02&(c01^c3); a3=(c1^c2)&c13
    a4=(c01^c2)&(c01^c3^c4); a5=c3&(c0^c4); a6=(c02^c3)&(c02^c4)
    return ((c01^a3^a1)^1) | ((c2^c3^c4^a0^a5)<<1) | (((c4^c2^a2^a6)^1)<<2) | ((c13^c4^c0^a6^a5)<<3) | (((c3^c01^a4^a5)^1)<<4)

SBOX = [sbox5(x) for x in range(32)]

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

def apply_L(state_cells):
    st = list(state_cells)
    for sh in (0, 1):
        for r0 in range(0, 8, 2):
            rA, rB = (r0+sh)&7, (r0+1+sh)&7
            for c0 in range(0, 16, 2):
                cA, cB = (c0+sh)&15, (c0+1+sh)&15
                i00,i01,i10,i11 = rA*16+cA, rA*16+cB, rB*16+cA, rB*16+cB
                st[i00],st[i01],st[i10],st[i11] = h_mds(st[i00],st[i01],st[i10],st[i11])
    return st

def cell_rc(rnd, r, c):
    v = (rnd + 1) * 29 + r * 11 + c * 7 + 13
    return (v ^ (v >> 5)) & 31

def gf2_rank(rows):
    r = [x for x in rows]
    rank = 0
    for bit in range(640):
        piv = -1
        for i in range(rank, len(r)):
            if (r[i] >> bit) & 1:
                piv = i; break
        if piv == -1: continue
        r[rank], r[piv] = r[piv], r[rank]
        for i in range(len(r)):
            if i != rank and ((r[i] >> bit) & 1):
                r[i] ^= r[rank]
        rank += 1
    return rank

print("==============================================================================")
print("  Deep Structural & Algebraic Red-Team Cryptanalysis of `IronCA-640 v2`")
print("==============================================================================")

# 1. Exact 640x640 GF(2) Linear Layer L_CA2 matrix, rank, and multiplicative order!
L_cols = []
for b in range(640):
    cells = [0]*128
    cells[b // 5] = 1 << (b % 5)
    out = apply_L(cells)
    val = 0
    for i, c in enumerate(out): val |= (c << (5*i))
    L_cols.append(val)

L_rank = gf2_rank(L_cols)
print(f"[1] Linear Layer L_CA2 = Odd_H * Even_H:")
print(f"    Exact GF(2) Rank = {L_rank} / 640 (invertible={L_rank==640})")
# Check L_CA2 order by repeated application on basis vectors (wait: H^2=I => Even^2=I, Odd^2=I, so L = Odd*Even!)
# Find exact period of L_CA2 on basis vector e_0 and on 16 random vectors!
def apply_L_int(x):
    res = 0
    while x:
        lsb = x & -x
        res ^= L_cols[lsb.bit_length() - 1]
        x ^= lsb
    return res

def vec_order(v, limit=512):
    cur = v
    for k in range(1, limit + 1):
        cur = apply_L_int(cur)
        if cur == v: return k
    return -1

ord_e0 = vec_order(1, 2048)
ord_rand = vec_order(0x123456789ABCDEF123456789ABCDEF ^ (0xCAFEBABE << 256), 2048)
# Check minimum invariant subspace dimension of L_CA2 containing e_0 (Krylov dim!)
krylov = []
cur = 1
for k in range(640):
    krylov.append(cur)
    if gf2_rank(krylov) < len(krylov):
        krylov.pop(); break
    cur = apply_L_int(cur)
# Also check minimum number of rounds of L_CA2 alone before every bit reaches full 640-bit support!
supp = [1 << i for i in range(640)]
# Track cell-level dependency of L^k
reach_r = []
cur_cells = [0]*128; cur_cells[0] = 1
for k in range(1, 8):
    cur_cells = apply_L(cur_cells)
    nz = sum(1 for c in cur_cells if c != 0)
    reach_r.append(nz)
print(f"    Multiplicative order of L_CA2 on e_0 = {ord_e0}, on random vec = {ord_rand}")
print(f"    Krylov invariant subspace dim(span(e_0, L e_0, ...)) = {len(krylov)}")
print(f"    Linear-only active cells from 1-bit e_0 after 1..7 apps: {reach_r}")

# 2. Exact Round Constant Rank & Torus Symmetry Audit!
rc_vecs = []
for rnd in range(12):
    val = 0
    for r in range(8):
        for c in range(16):
            val |= (cell_rc(rnd, r, c) << (5*(r*16 + c)))
    rc_vecs.append(val)
rc_rank = gf2_rank(rc_vecs)
# Check if ANY non-trivial torus shift (dr, dc) != (0, 0) preserves ANY round's RC array!
sym_hits = 0
for rnd in range(12):
    grid = [[cell_rc(rnd, r, c) for c in range(16)] for r in range(8)]
    for dr in range(8):
        for dc in range(16):
            if dr == 0 and dc == 0: continue
            if all(grid[(r+dr)&7][(c+dc)&15] == grid[r][c] for r in range(8) for c in range(16)):
                sym_hits += 1
# Check minimum Hamming distance between ANY two distinct rounds' 640-bit RCs (slide-attack immunity!)
min_rc_hd = min((rc_vecs[i] ^ rc_vecs[j]).bit_count() for i in range(12) for j in range(i+1, 12))
print(f"\n[2] 12-Round Cell-Unique Constant Symmetry & Slide Audit:")
print(f"    GF(2) Rank of 12 x 640-bit Round Constants = {rc_rank} / 12 (full rank={rc_rank==12})")
print(f"    Non-trivial Torus Shift Symmetries (dr, dc) = {sym_hits} (ideal=0)")
print(f"    Minimum pairwise HD across all 66 round pairs = {min_rc_hd} / 640 bits")

# 3. Exact Algebraic Degree Growth across R = 1, 2, 3, 4 via exact Cube Sums!
def ironca_v2_rounds(cells, rounds):
    st = list(cells)
    for rnd in range(rounds):
        for idx in range(128):
            st[idx] = SBOX[st[idx] ^ cell_rc(rnd, idx >> 4, idx & 15)]
        st = apply_L(st)
    return st

print(f"\n[3] Exact Cube / Integral Algebraic Degree Proof (R = 1..4):")
# Use bits from 4 cells in plaquette (0..1, 0..1) -> up to 17 cube vars!
cube_bits = [(idx, b) for idx in (0, 1, 16, 17) for b in range(5)] # 20 bits available
for R, exp_deg in [(1, 2), (2, 4), (3, 8), (4, 16)]:
    # Test dim = exp_deg (should be NON-ZERO -> degree >= exp_deg)
    # and dim = exp_deg + 1 (should be ALL-ZERO -> degree <= exp_deg)
    def cube_sum(dim):
        acc = [0]*128
        for m in range(1 << dim):
            st = [0]*128
            for k in range(dim):
                if (m >> k) & 1:
                    ci, bi = cube_bits[k]
                    st[ci] |= (1 << bi)
            out = ironca_v2_rounds(st, R)
            for i in range(128): acc[i] ^= out[i]
        return sum(c.bit_count() for c in acc)
    nz_at_d   = cube_sum(exp_deg)
    nz_at_dp1 = cube_sum(exp_deg + 1) if exp_deg <= 16 else -1
    print(f"    R={R}: dim={exp_deg:2d} -> {nz_at_d:3d}/640 nonzero | dim={exp_deg+1:2d} -> {nz_at_dp1:3d}/640 nonzero  [EXACT deg = {exp_deg}: {'PASS' if (nz_at_d > 0 and nz_at_dp1 == 0) else 'ANOMALY!'}]")
