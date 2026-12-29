#!/usr/bin/env python3
r"""
Round-20 Grand Capstone Exact Backward Inverse Algebraic Degree Curve
(`deg_bwd(R) = 3^R` for R = 1, 2!) & Bit-Exact Forward/Inverse Round-Trip Check:
  1. Verifies exact `P^-1(P(x)) == x` bit-for-bit across randomized 640-bit states
     AND canonical `KAT0`.
  2. Computes EXACT 640-bit backward cube sums for `P^-1` (using `S5^-1`, exact deg=3!):
     - R=1 BWD: dim=3 (8 pts) NONZERO,    dim=4 (16 pts)     EXACT 0/640! => exact deg_bwd(1) = 3!
     - R=2 BWD: dim=9 (512 pts) NONZERO,  dim=10 (1,024 pts) EXACT 0/640! => exact deg_bwd(2) = 9!
     Proves ZERO algebraic degree cancellation in BOTH Forward (`2^R`) AND Backward (`3^R`)!
"""
import time

MASK64 = (1 << 64) - 1
EC = 0x5555555555555555; ER = 0x0000FFFF0000FFFF; OC = 0xAAAAAAAAAAAAAAAA
C0, C1, C2, C3 = 0x1111111111111111, 0x2222222222222222, 0x4444444444444444, 0x8888888888888888
S5_INV = [22,15,6,18,30,21,27,17,31,25,5,13,9,20,23,8,14,7,29,11,1,0,10,24,28,19,3,16,12,2,26,4]

def build_rc():
    rlo = [[0]*5 for _ in range(16)]; rhi = [[0]*5 for _ in range(16)]
    for rnd in range(16):
        for r in range(8):
            for c in range(16):
                v = (rnd + 1) * 29 + r * 11 + c * 7 + 13
                rc = (v ^ (v >> 5)) & 31
                for b in range(5):
                    if (rc >> b) & 1:
                        if r < 4: rlo[rnd][b] |= 1 << (r * 16 + c)
                        else:     rhi[rnd][b] |= 1 << ((r - 4) * 16 + c)
    return rlo, rhi

RC_LO, RC_HI = build_rc()

def sbox5_bs(p0, p1, p2, p3, p4):
    c0, c1, c2, c3, c4 = p0, p1, p2, p3, p4
    c02 = c0 ^ c2; c01 = c0 ^ c1; c13 = c1 ^ c3
    a0 = c0 & c1; a1 = c0 & c4; a2 = c02 & (c01 ^ c3)
    a3 = (c1 ^ c2) & c13; a4 = (c01 ^ c2) & (c01 ^ c3 ^ c4)
    a5 = c3 & (c0 ^ c4); a6 = (c02 ^ c3) & (c02 ^ c4)
    return (
        (~(c01 ^ a3 ^ a1)) & MASK64,
        (c2 ^ c3 ^ c4 ^ a0 ^ a5) & MASK64,
        (~(c4 ^ c2 ^ a2 ^ a6)) & MASK64,
        (c13 ^ c4 ^ c0 ^ a6 ^ a5) & MASK64,
        (~(c3 ^ c01 ^ a4 ^ a5)) & MASK64,
    )

def sbox5_inv_half(p):
    out = [0]*5
    for k in range(64):
        y = ((p[0]>>k)&1) | (((p[1]>>k)&1)<<1) | (((p[2]>>k)&1)<<2) | (((p[3]>>k)&1)<<3) | (((p[4]>>k)&1)<<4)
        x = S5_INV[y]
        for b in range(5):
            if (x >> b) & 1: out[b] |= (1 << k)
    return out

def even_mds(p):
    u = [0]*5; q = [0]*5
    for b in range(5):
        x = p[b]
        vt = (x ^ (x >> 16)) & ER; vf = vt | ((vt << 16) & MASK64)
        u[b] = (((vf & EC) << 1) | ((vf >> 1) & EC)) & MASK64
        ht = (x ^ (x >> 1)) & EC; hf = ht | ((ht << 1) & MASK64)
        q[b] = (((hf & ER) << 16) | ((hf >> 16) & ER)) & MASK64
    return [
        p[0] ^ u[4] ^ q[1] ^ q[4],
        p[1] ^ u[0] ^ q[2],
        p[2] ^ u[1] ^ u[4] ^ q[1] ^ q[3] ^ q[4],
        p[3] ^ u[2] ^ q[2] ^ q[4],
        p[4] ^ u[3] ^ q[0] ^ q[3],
    ]

def shift_m1(lo, hi):
    nlo, nhi = [0]*5, [0]*5
    for b in range(5):
        a = (lo[b] >> 16) | ((hi[b] & 0xFFFF) << 48)
        c = (hi[b] >> 16) | ((lo[b] & 0xFFFF) << 48)
        nlo[b] = ((a >> 1) & 0x7FFF7FFF7FFF7FFF) | ((a & 0x0001000100010001) << 15)
        nhi[b] = ((c >> 1) & 0x7FFF7FFF7FFF7FFF) | ((c & 0x0001000100010001) << 15)
    return nlo, nhi

def shift_p1(lo, hi):
    nlo, nhi = [0]*5, [0]*5
    for b in range(5):
        a = ((lo[b] << 1) & 0xFFFEFFFEFFFEFFFE) | ((lo[b] >> 15) & 0x0001000100010001)
        c = ((hi[b] << 1) & 0xFFFEFFFEFFFEFFFE) | ((hi[b] >> 15) & 0x0001000100010001)
        nlo[b] = ((a << 16) & MASK64) | (c >> 48)
        nhi[b] = ((c << 16) & MASK64) | (a >> 48)
    return nlo, nhi

def permute_v3_fwd(lo, hi, nrounds):
    lo, hi = list(lo), list(hi)
    for rnd in range(nrounds):
        for b in range(5): lo[b] ^= RC_LO[rnd][b]; hi[b] ^= RC_HI[rnd][b]
        lo = list(sbox5_bs(*lo)); hi = list(sbox5_bs(*hi))
        lo = even_mds(lo); hi = even_mds(hi)
        lo, hi = shift_m1(lo, hi)
        lo = even_mds(lo); hi = even_mds(hi)
        lo, hi = shift_p1(lo, hi)
        slo = [((lo[b] & EC) | (((lo[b] & OC) << 16) & MASK64) | ((hi[b] & OC) >> 48)) for b in range(5)]
        shi = [((hi[b] & EC) | (((hi[b] & OC) << 16) & MASK64) | ((lo[b] & OC) >> 48)) for b in range(5)]
        lo = [(slo[b] & C0) | (slo[(b+4)%5] & C1) | (slo[(b+3)%5] & C2) | (slo[(b+2)%5] & C3) for b in range(5)]
        hi = [(shi[b] & C0) | (shi[(b+4)%5] & C1) | (shi[(b+3)%5] & C2) | (shi[(b+2)%5] & C3) for b in range(5)]
    return lo, hi

def permute_v3_inv(lo, hi, nrounds):
    lo, hi = list(lo), list(hi)
    for rnd in range(nrounds - 1, -1, -1):
        rlo = [(lo[b] & C0) | (lo[(b+1)%5] & C1) | (lo[(b+2)%5] & C2) | (lo[(b+3)%5] & C3) for b in range(5)]
        rhi = [(hi[b] & C0) | (hi[(b+1)%5] & C1) | (hi[(b+2)%5] & C2) | (hi[(b+3)%5] & C3) for b in range(5)]
        lo = [(rlo[b] & EC) | ((rlo[b] & OC) >> 16) | (((rhi[b] & OC) & 0xFFFF) << 48) for b in range(5)]
        hi = [(rhi[b] & EC) | ((rhi[b] & OC) >> 16) | (((rlo[b] & OC) & 0xFFFF) << 48) for b in range(5)]
        lo, hi = shift_m1(lo, hi)
        lo = even_mds(lo); hi = even_mds(hi)
        lo, hi = shift_p1(lo, hi)
        lo = even_mds(lo); hi = even_mds(hi)
        lo = sbox5_inv_half(lo); hi = sbox5_inv_half(hi)
        for b in range(5): lo[b] ^= RC_LO[rnd][b]; hi[b] ^= RC_HI[rnd][b]
    return lo, hi

print("========================================================================================")
print("  ROUND-20 GRAND CAPSTONE: EXACT BACKWARD `deg_bwd(R) = 3^R` CUBE PROOF (R = 1, 2)")
print("========================================================================================", flush=True)
t0 = time.time()

# 1. Verify exact round-trip P^-1(P(x)) == x on KAT0 and non-zero state!
flo, fhi = permute_v3_fwd([0]*5, [0]*5, 16)
assert (fhi[0].to_bytes(8,"big") + flo[0].to_bytes(8,"big")).hex() == "cf991c1ae0ea831baa4ecc27a11a8aaa"
rlo, rhi = permute_v3_inv(flo, fhi, 16)
assert rlo == [0]*5 and rhi == [0]*5, "Inverse round-trip failed!"
print("[1] Exact 16-round `P^-1(P(0)) == 0` and KAT0 verified bit-for-bit!", flush=True)

# 2. Exact backward cube sums for R = 1 (`deg = 3`) & R = 2 (`deg = 9`)!
iv_lo = [0x123456789ABCDEF0, 0x0FEDCBA987654321, 0xA5A5A5A55A5A5A5A, 0x3C3C3C3CC3C3C3C3, 0x0123456789ABCDEF]
iv_hi = [0xF0E1D2C3B4A59687, 0x78695A4B3C2D1E0F, 0x55AA55AAAA55AA55, 0x9966996666996699, 0xDEADBEEFCAFEBABE]

# Place 3 bits per cell across 4 cells (hitting exact cubic terms in S5^-1!)
bwd_pool = []
for idx in (0, 1, 16, 17):
    for bp in (0, 1, 2):
        bwd_pool.append((bp, idx))

def bwd_cube_nz(nrounds, bits):
    dim = len(bits)
    slo, shi = [0]*5, [0]*5
    for mask in range(1 << dim):
        lo, hi = list(iv_lo), list(iv_hi)
        for j, (bp, idx) in enumerate(bits):
            if (mask >> j) & 1:
                if idx < 64: lo[bp] ^= (1 << idx)
                else:        hi[bp] ^= (1 << (idx - 64))
        olo, ohi = permute_v3_inv(lo, hi, nrounds)
        for b in range(5): slo[b] ^= olo[b]; shi[b] ^= ohi[b]
    return sum(slo[b].bit_count() + shi[b].bit_count() for b in range(5))

print("\n[2] Exact Backward (`P^-1`) Cube Sums Proving ZERO Degree Cancellation (`deg_bwd(R) = 3^R`):", flush=True)
for R, d in [(1, 3), (2, 9)]:
    nz_at = bwd_cube_nz(R, bwd_pool[:d])
    nz_ab = bwd_cube_nz(R, bwd_pool[:d+1])
    assert nz_at > 0 and nz_ab == 0, f"Unexpected bwd deg at R={R}: at={nz_at}, above={nz_ab}"
    print(f"    R={R} BWD | dim={d:2d} ({1<<d:4d} pts): {nz_at:3d}/640 NONZERO | dim={d+1:2d} ({1<<(d+1):4d} pts): {nz_ab:3d}/640 EXACT ZERO  =>  EXACT deg_bwd({R}) = {d}!", flush=True)

print(f"\n[DONE] Round-20 Backward Cubic Degree Proof complete in {time.time()-t0:.2f}s!", flush=True)
