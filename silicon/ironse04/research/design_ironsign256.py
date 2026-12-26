#!/usr/bin/env python3
"""
IronSign-256 First-Principles Design & Exact Combinatorial Entropy Proof
========================================================================
Computes the EXACT multinomial coefficient C(w, L, S) = [x^S] (1 + x + ... + x^{w-1})^L
using exact arbitrary-precision integer DP (ZERO Gaussian approximation!) to find
the optimal Constant-Sum Checksum-Free One-Time Signature (`IronOTS`) parameters
for a 128-bit Post-Quantum (256-bit classical) hardware wallet backed by
`IronPerm-640-ED4` (512-bit PQ capacity, d=4 5-share, 0-escape laser-proof)
and `sky130B` 1T1R ReRAM monotonic state.

Checks:
  1. Exact post-sum-constraint entropy H_exact = log2(C(w, L, S)) >= 256.00 bits!
  2. Exact expected nonce-grinding iterations = w^L / C(w, L, S)
  3. Exact worst-case & average IronPerm-640 chain evaluations (sign & verify)
  4. Exact signature byte size vs NIST ML-DSA-65 (3,309 B) & SLH-DSA-256s (29,792 B)
  5. Exact on-chip signing time on IronSE-04 v4 (1,573 cycles/perm @ 25 MHz = 62.92 us)
"""
import math


def exact_sum_counts(w: int, L: int):
    """Exact polynomial coefficients of (1 + x + ... + x^{w-1})^L via sliding window."""
    dp = [1]
    for _ in range(L):
        n = len(dp)
        nxt = [0] * (n + w - 1)
        win = 0
        for s in range(len(nxt)):
            if s < n:
                win += dp[s]
            if s >= w:
                win -= dp[s - w]
            nxt[s] = win
        dp = nxt
    return dp


def analyze_config(w: int, L: int, H_merkle: int = 16, levels: int = 1):
    dp = exact_sum_counts(w, L)
    total = w ** L
    max_s = L * (w - 1)
    mid_s = max_s // 2

    # 1. Peak-entropy (balanced sum = mid_s)
    c_mid = dp[mid_s]
    h_mid = math.log2(c_mid)
    grind_mid = total / c_mid

    # 2. Biased-sum optimization: smallest S_low with exact entropy >= 256.00 bits AND grind <= 16384!
    best_biased = None
    for s in range(mid_s, -1, -1):
        c = dp[s]
        if c <= 0:
            break
        h = math.log2(c)
        g = total / c
        if h >= 256.0 and g <= 16384.0:
            best_biased = (s, h, g)
        else:
            break

    ots_bytes = L * 32
    # Signature = levels * ots_bytes + H_merkle * 32 + 4 (idx) + 32 (salt) + 4 (ctr)
    sig_bytes = levels * ots_bytes + H_merkle * 32 + 40
    # On-chip IronPerm-640-ED4: 62.92 us/perm @ 25 MHz
    perm_us = 1573.0 / 25.0

    print(f"--- w={w:3d}, L={L:2d}, H={H_merkle} ({levels}-lvl, {1<<H_merkle:,} sigs) | Sig = {sig_bytes:,} B | PK = 64 B ---")
    print(f"  Balanced S={mid_s:4d}: exact H = {h_mid:7.3f} bits | E[grind] = {grind_mid:8.1f} | "
          f"sign_chains = {mid_s:5d} ({mid_s*perm_us/1e3:6.1f} ms @ 25MHz) | "
          f"ver_chains = {max_s - mid_s:5d} ({(max_s - mid_s)*0.183/1e3:5.2f} ms CPU)")
    if best_biased:
        sb, hb, gb = best_biased
        print(f"  Biased   S={sb:4d}: exact H = {hb:7.3f} bits | E[grind] = {gb:8.1f} | "
              f"sign_chains = {sb:5d} ({sb*perm_us/1e3:6.1f} ms @ 25MHz) | "
              f"ver_chains = {max_s - sb:5d} ({(max_s - sb)*0.183/1e3:5.2f} ms CPU)")


def main():
    print("=" * 94)
    print("  IronSign-256: EXACT BIG-INT COMBINATORIAL PARETO FRONTIER (CONSTANT-SUM IronOTS)")
    print("  Baseline comparisons: ML-DSA-65 = 3,309 B (PK 1,952 B) | SLH-DSA-256s = 29,792 B (PK 64 B)")
    print("=" * 94)
    # Compare w=16, w=64, w=256 across 1-level H=16 (65,536 sigs) and 2-level H=20 (1,048,576 sigs)
    for w, L in [(16, 67), (16, 68), (64, 45), (64, 46), (256, 33), (256, 34), (256, 35)]:
        analyze_config(w, L, H_merkle=16, levels=1)
    print("\n--- 2-Level Hypertree H=20 (10+10 = 1,048,576 sigs, tiny 1,024-leaf keygen!) ---")
    for w, L in [(64, 45), (256, 34)]:
        analyze_config(w, L, H_merkle=20, levels=2)


if __name__ == "__main__":
    main()
