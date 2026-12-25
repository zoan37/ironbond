#!/usr/bin/env python3
"""
Exact Mathematical Proof of 3rd-Order Glitch-Extended Security (I = 0 bits)
for IronSE-04's 4-Share (d=3) DOM-Indep AND Gadget (`ironse04_dom_and_d3`).
Zero external dependencies — exhaustive over all 2^14 = 16,384 states and all
C(20, 3) = 1,140 triples of glitch-extended probes!
"""
import itertools

N_RAND = 12  # 6 share masks (a1..a3, b1..b3) + 6 fresh random bits (r01..r23)
N_WORLDS = 1 << N_RAND

PROBE_NAMES = [
    "G_p00", "G_p11", "G_p22", "G_p33",
    "G_q01", "G_q10", "G_q02", "G_q20", "G_q03", "G_q30",
    "G_q12", "G_q21", "G_q13", "G_q31", "G_q23", "G_q32",
    "OUT_c0", "OUT_c1", "OUT_c2", "OUT_c3",
]

def eval_probes(A: int, B: int):
    # Precompute 20 lists of 4096 integers (each probe cone <= 4 bits)
    cols = [[0] * N_WORLDS for _ in range(20)]
    for w in range(N_WORLDS):
        a1  = (w >> 0) & 1; a2  = (w >> 1) & 1; a3  = (w >> 2) & 1
        b1  = (w >> 3) & 1; b2  = (w >> 4) & 1; b3  = (w >> 5) & 1
        r01 = (w >> 6) & 1; r02 = (w >> 7) & 1; r03 = (w >> 8) & 1
        r12 = (w >> 9) & 1; r13 = (w >> 10) & 1; r23 = (w >> 11) & 1
        a0 = A ^ a1 ^ a2 ^ a3
        b0 = B ^ b1 ^ b2 ^ b3

        p00 = a0 & b0; p11 = a1 & b1; p22 = a2 & b2; p33 = a3 & b3
        q01 = (a0 & b1) ^ r01; q10 = (a1 & b0) ^ r01
        q02 = (a0 & b2) ^ r02; q20 = (a2 & b0) ^ r02
        q03 = (a0 & b3) ^ r03; q30 = (a3 & b0) ^ r03
        q12 = (a1 & b2) ^ r12; q21 = (a2 & b1) ^ r12
        q13 = (a1 & b3) ^ r13; q31 = (a3 & b1) ^ r13
        q23 = (a2 & b3) ^ r23; q32 = (a3 & b2) ^ r23

        c0 = p00 ^ q01 ^ q02 ^ q03
        c1 = p11 ^ q10 ^ q12 ^ q13
        c2 = p22 ^ q20 ^ q21 ^ q23
        c3 = p33 ^ q30 ^ q31 ^ q32
        assert (c0 ^ c1 ^ c2 ^ c3) == (A & B), f"Algebraic bug for A={A}, B={B}!"

        vals = (
            a0 | (b0 << 1),
            a1 | (b1 << 1),
            a2 | (b2 << 1),
            a3 | (b3 << 1),
            a0 | (b1 << 1) | (r01 << 2),
            a1 | (b0 << 1) | (r01 << 2),
            a0 | (b2 << 1) | (r02 << 2),
            a2 | (b0 << 1) | (r02 << 2),
            a0 | (b3 << 1) | (r03 << 2),
            a3 | (b0 << 1) | (r03 << 2),
            a1 | (b2 << 1) | (r12 << 2),
            a2 | (b1 << 1) | (r12 << 2),
            a1 | (b3 << 1) | (r13 << 2),
            a3 | (b1 << 1) | (r13 << 2),
            a2 | (b3 << 1) | (r23 << 2),
            a3 | (b2 << 1) | (r23 << 2),
            p00 | (q01 << 1) | (q02 << 2) | (q03 << 3),
            p11 | (q10 << 1) | (q12 << 2) | (q13 << 3),
            p22 | (q20 << 1) | (q21 << 2) | (q23 << 3),
            p33 | (q30 << 1) | (q31 << 2) | (q32 << 3),
        )
        for idx_p, v in enumerate(vals):
            cols[idx_p][w] = v
    return cols

secrets = [(0, 0), (0, 1), (1, 0), (1, 1)]
table = {s: eval_probes(*s) for s in secrets}
print("1. Algebraic correctness: c0^c1^c2^c3 == A & B PASS across all 16,384 input states!")

# Check ALL C(20, 3) = 1,140 triples of glitch-extended probes!
total = 0
leaks = []
for i, j, k in itertools.combinations(range(20), 3):
    total += 1
    ref = None
    for s in secrets:
        pi, pj, pk = table[s][i], table[s][j], table[s][k]
        hist = {}
        for w in range(N_WORLDS):
            key = (pi[w] << 8) | (pj[w] << 4) | pk[w]
            hist[key] = hist.get(key, 0) + 1
        if ref is None:
            ref = hist
        elif hist != ref:
            leaks.append((PROBE_NAMES[i], PROBE_NAMES[j], PROBE_NAMES[k]))
            break

print(f"2. Exhaustive 3rd-order (d=3) glitch-extended probing check: {total - len(leaks)}/{total} triples have EXACT I = 0.000000 bits!")
if leaks:
    print(f"   LEAKING TRIPLES ({len(leaks)}):", leaks[:10])
    raise SystemExit(1)

# Positive 4th-order control: 4 probes OUT_c0..c3 MUST distinguish (0,0) vs (1,1)!
def hist4(s):
    p = table[s]
    h = {}
    for w in range(N_WORLDS):
        key = (p[16][w] << 12) | (p[17][w] << 8) | (p[18][w] << 4) | p[19][w]
        h[key] = h.get(key, 0) + 1
    return h
assert hist4((0, 0)) != hist4((1, 1)), "Positive control failed!"
print("3. Positive 4th-order control (OUT_c0..c3): CAUGHT expected 4th-order recombination leak!")
print("\nVERDICT: ironse04_dom_and_d3 PROVED EXACT 3rd-ORDER (d=3) GLITCH-EXTENDED SECURE (I = 0 bits across ALL 1,140/1,140 probe triples)!")
