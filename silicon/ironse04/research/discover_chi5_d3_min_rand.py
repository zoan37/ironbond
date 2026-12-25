#!/usr/bin/env python3
"""
IronSE-04 First-Principles Mathematical Discovery:
==================================================
Exact d=3 (4-Share) Glitch-Extended Probing Analysis of the 5-Bit Chi S-Box
(Keccak-f[1600] & Ascon-p[320]: y_i = x_i ^ (~x_{i+1} & x_{i+2}), i in Z_5)

Goal:
  Standard 5x independent d=3 DOM-Indep ANDs require 5 * 6 = 30 fresh random
  bits per 5-bit slice.
  Can we INVENT a randomness-reuse or state-share-recycling ("Higher-Order
  Changing of the Guards") algebraic schedule over Z_5 that achieves EXACT
  d=3 glitch-extended non-interference (3-NI / 3-SNI: ZERO secret leakage
  across EVERY triple of glitch-extended probes across the ENTIRE 5-bit chi
  row!) using FAR fewer than 30 random bits per cycle?

Method (Exact Algebraic Linear Independence / Probing Reduction):
  In the glitch-extended probing model (Faust et al. / Gross et al. DOM):
  Every wire/register inside gate g in {0..4} depends on a set of input shares
  and masks:
    - Register p_{g, i, j} (i != j):
        depends on { a_{g,i}, b_{g,j}, M_{g, min(i,j), max(i,j)} }
        where a_g = ~x_{(g+1)%5} (bit-flipped on share 0 only), b_g = x_{(g+2)%5},
        and M_{g, u, v} is the blinding mask for unordered pair {u,v} in gate g!
    - Output share y_{g, i} = x_{g,i} ^ (a_{g,i} & b_{g,i}) ^ XOR_{j!=i} p_{g,i,j}:
        a glitch-extended probe on output share i of gate g observes:
          { x_{g,i}, a_{g,i}, b_{g,i} }  UNION  { p_{g,i,j} for all j != i }!
        Wait: since p_{g,i,j} is REGISTERED (clock barrier!), probing y_{g,i}
        observes the REGISTERED values { p_{g,i,j} }, NOT their pre-register
        combinational inputs! (Only probing BEFORE the register expands into
        { a_{g,i}, b_{g,j}, M_{g,u,v} }!)

  CRITICAL INSIGHT (Exact Distribution Check via Symbolic Degree & Share-Support):
  Let's check BOTH:
    1. Exact symbolic share-set & mask-cancellation analysis across ALL
       C(P, 3) triples of glitch-extended probes!
    2. Exact Monte-Carlo / exhaustive information-theoretic check over all
       secret assignments (x0..x4 in {0,1}^5) for any candidate that passes
       symbolic cancellation!
"""
import itertools
from collections import defaultdict

PAIRS = [(0,1), (0,2), (0,3), (1,2), (1,3), (2,3)] # 6 unordered share pairs for d=3 (4 shares)

def make_chi5_probes(mask_assign, use_guard_state=False):
    """
    Build all glitch-extended probes for the 5-bit d=3 DOM chi row.
    mask_assign[g][pair_idx] = mask_expr: tuple of ('R', rid) or ('X', var, share) terms XORed together!

    Probe types for each gate g in 0..4 (computing y_g = x_g ^ (a_g & b_g), a_g = x_{g+1}, b_g = x_{g+2}):
      - Pre-register glitch-extended probes (12 per gate, 60 total):
          P_pre(g, i, j) for i != j: observes { a_{g,i}, b_{g,j} } + all variables in M_{g, {i,j}}!
          (Wait: because a glitch before FF exposes ALL inputs to the combinational cone of p_{g,i,j}!)
      - Post-register output glitch-extended probes (4 per gate, 20 total):
          P_out(g, i): observes { x_{g,i}, a_{g,i}, b_{g,i} } PLUS the 3 registered scalar bits
          { reg(g, i, j) for j != i }!
          NOTE: Because reg(g,i,j) = (a_{g,i} & b_{g,j}) ^ M_{g,{i,j}} is a SINGLE registered bit,
          probing P_out(g,i) gives x_{g,i}, a_{g,i}, b_{g,i} AND the 3 exact bit values reg(g,i,j)!
          In particular, if ANOTHER probe also leaks M_{g,{i,j}} (either directly or by cancelling
          with another reg(g',i',j') that uses the SAME mask M!), then the attacker learns
          a_{g,i} & b_{g,j} — or even worse, if they know a_{g,i} and b_{g,j} across all 4 shares!
    """
    probes = []
    # 1. Pre-register glitch-extended probes: cone of (a_{g,i} & b_{g,j}) ^ M_{g,pair}
    for g in range(5):
        va, vb = (g + 1) % 5, (g + 2) % 5
        for i in range(4):
            for j in range(4):
                if i == j:
                    continue
                pidx = PAIRS.index((min(i, j), max(i, j)))
                m_terms = mask_assign[g][pidx]
                probes.append(('PRE', g, i, j, va, vb, m_terms))
    # 2. Post-register output glitch-extended probes (includes own-domain x_{g,i}, a_{g,i}, b_{g,i} + 3 regs!)
    for g in range(5):
        va, vb = (g + 1) % 5, (g + 2) % 5
        for i in range(4):
            regs = []
            for j in range(4):
                if j == i:
                    continue
                pidx = PAIRS.index((min(i, j), max(i, j)))
                regs.append((g, i, j, va, vb, mask_assign[g][pidx]))
            probes.append(('OUT', g, i, g, va, vb, regs))
    return probes

def eval_probe_tuple_exact(triple, x_vec, s_shares, r_bits):
    """
    Evaluate a triple of glitch-extended probes on a concrete (x_vec, shares, rand).
    Returns an integer bit-packed observation!
    """
    obs = 0
    shift = 0
    def get_x(var, sh):
        return s_shares[var][sh]
    def eval_mask(m_terms):
        v = 0
        for t in m_terms:
            if t[0] == 'R':
                v ^= r_bits[t[1]]
            else:
                v ^= s_shares[t[1]][t[2]]
        return v

    for p in triple:
        if p[0] == 'PRE':
            _, g, i, j, va, vb, m_terms = p
            # Glitch before FF leaks EVERY input to the combinational cone!
            obs |= (get_x(va, i) << shift); shift += 1
            obs |= (get_x(vb, j) << shift); shift += 1
            for t in m_terms:
                val = r_bits[t[1]] if t[0] == 'R' else s_shares[t[1]][t[2]]
                obs |= (val << shift); shift += 1
        else: # 'OUT'
            _, g, i, vx, va, vb, regs = p
            # Glitch in output combinational cone leaks x_{g,i}, a_{g,i}, b_{g,i} AND the 3 registered bits!
            obs |= (get_x(vx, i) << shift); shift += 1
            obs |= (get_x(va, i) << shift); shift += 1
            obs |= (get_x(vb, i) << shift); shift += 1
            for (rg, ri, rj, rva, rvb, rm_terms) in regs:
                # reg = (~a_i if ri==0 else a_i) & b_j ^ mask
                ai = get_x(rva, ri) ^ (1 if ri == 0 else 0)
                bj = get_x(rvb, rj)
                rval = (ai & bj) ^ eval_mask(rm_terms)
                obs |= (rval << shift); shift += 1
    return obs

def fast_symbolic_screen(mask_assign, n_rand):
    """
    Fast exact symbolic leak detector for ALL C(80, 3) = 82,160 probe triples!
    A triple of probes CAN ONLY leak a secret variable x_v if, after accounting for
    all observed shares and any mask-cancellations between probes, all 4 shares
    {0, 1, 2, 3} of some variable v appear in the triple's effective dependence!

    Let's check carefully:
      - Each probe directly exposes a set of raw shares `direct_shares[v]` and
        raw random bits `direct_rands`.
      - Each 'OUT' probe ALSO exposes 3 masked register equations:
          reg_k = (a_i & b_j) ^ XOR(mask_terms).
        A register equation can leak b_j (its remote share j!) ONLY if its mask
        is NOT uniquely blinded by a fresh random bit (or an unprobed independent
        state share) that appears NOWHERE else in the triple!
        Even stronger (conservative sufficient condition for ZERO leak!):
        Treat ANY mask term that appears >= 2 times across the triple (either in
        two reg equations or once in a reg and once directly in a PRE probe) as
        CANCELLED, exposing {a_i, b_j} + all remaining terms of that reg!
        If NO variable v ever has all 4 shares {0,1,2,3} exposed, then the triple
        is GUARANTEED 100% information-theoretically 3-NI (I = 0.000000 bits)!
        Any suspicious triple that DOES reach 4 shares of some v is returned for
        EXACT full probability-distribution verification!
    """
    probes = make_chi5_probes(mask_assign)
    suspicious = []

    # Precompute for each probe: direct shares, direct rands, reg equations
    p_info = []
    for p in probes:
        d_sh = set()
        d_rn = set()
        regs = []
        if p[0] == 'PRE':
            _, g, i, j, va, vb, m_terms = p
            d_sh.add((va, i))
            d_sh.add((vb, j))
            for t in m_terms:
                if t[0] == 'R': d_rn.add(t[1])
                else: d_sh.add((t[1], t[2]))
        else:
            _, g, i, vx, va, vb, reg_list = p
            d_sh.add((vx, i))
            d_sh.add((va, i))
            d_sh.add((vb, i))
            for (rg, ri, rj, rva, rvb, rm_terms) in reg_list:
                regs.append(((rva, ri), (rvb, rj), rm_terms))
        p_info.append((d_sh, d_rn, regs))

    n = len(probes)
    for idx0 in range(n):
        d0, r0, reg0 = p_info[idx0]
        for idx1 in range(idx0 + 1, n):
            d1, r1, reg1 = p_info[idx1]
            for idx2 in range(idx1 + 1, n):
                d2, r2, reg2 = p_info[idx2]
                direct_sh = d0 | d1 | d2
                direct_rn = r0 | r1 | r2
                all_regs  = reg0 + reg1 + reg2

                # Check if direct shares alone already hit all 4 shares of any var!
                cnt = [0, 0, 0, 0, 0]
                for (v, sh) in direct_sh:
                    cnt[v] |= (1 << sh)
                if 15 in cnt:
                    suspicious.append((idx0, idx1, idx2, "DIRECT_4_SHARES"))
                    continue

                # Iteratively peel off any reg equation that does NOT have a unique private blinder!
                # A term t in m_terms is a private blinder for reg k iff:
                #   - If t = ('R', r): r not in direct_rn AND r appears in NO other active reg!
                #   - If t = ('X', v, s): (v,s) not in direct_sh AND (v,s) appears in NO other active reg
                #     AND exposing (v,s) wouldn't complete 4 shares of v (wait: even stricter, v has <=2 other shares!)
                active = list(range(len(all_regs)))
                exposed_sh = set(direct_sh)
                changed = True
                while changed and active:
                    changed = False
                    # Count occurrences of every mask term across active regs
                    r_occ = defaultdict(int)
                    x_occ = defaultdict(int)
                    for k in active:
                        _, _, mt = all_regs[k]
                        for t in mt:
                            if t[0] == 'R': r_occ[t[1]] += 1
                            else: x_occ[(t[1], t[2])] += 1
                    # Also count shares already in exposed_sh or in (a,b) of active regs
                    ab_occ = defaultdict(int)
                    for k in active:
                        a_t, b_t, _ = all_regs[k]
                        ab_occ[a_t] += 1
                        ab_occ[b_t] += 1

                    # Any reg WITH a unique private random bit (occ==1 and not in direct_rn) is 100% uniformly blinded!
                    # Any reg WITH a unique private state share (v,s) (not in exposed_sh, x_occ==1, ab_occ==0,
                    # and total touched shares of v across everything <= 3!) is ALSO 100% uniformly blinded!
                    new_active = []
                    for k in active:
                        a_t, b_t, mt = all_regs[k]
                        has_priv = False
                        for t in mt:
                            if t[0] == 'R':
                                if t[1] not in direct_rn and r_occ[t[1]] == 1:
                                    has_priv = True
                                    break
                            else:
                                vs = (t[1], t[2])
                                # Check if (v,s) is unused anywhere else AND v still has another untouched share!
                                if vs not in exposed_sh and x_occ[vs] == 1 and ab_occ[vs] == 0:
                                    # Conservative: check all shares of v used anywhere in triple
                                    v_mask = 0
                                    for (vv, ss) in exposed_sh:
                                        if vv == t[1]: v_mask |= (1 << ss)
                                    for kk in active:
                                        aa, bb, mm = all_regs[kk]
                                        if aa[0] == t[1]: v_mask |= (1 << aa[1])
                                        if bb[0] == t[1]: v_mask |= (1 << bb[1])
                                        for tt in mm:
                                            if tt[0] == 'X' and tt[1] == t[1]: v_mask |= (1 << tt[2])
                                    if v_mask != 15:
                                        has_priv = True
                                        break
                        if has_priv:
                            changed = True # This reg is strictly uniform random -> drop it!
                        else:
                            new_active.append(k)
                    active = new_active

                # Whatever regs remain unblinded expose their a_t, b_t, and mask shares!
                if active:
                    for k in active:
                        a_t, b_t, mt = all_regs[k]
                        exposed_sh.add(a_t)
                        exposed_sh.add(b_t)
                        for t in mt:
                            if t[0] == 'X': exposed_sh.add((t[1], t[2]))
                    cnt2 = [0, 0, 0, 0, 0]
                    for (v, sh) in exposed_sh:
                        cnt2[v] |= (1 << sh)
                    if 15 in cnt2:
                        suspicious.append((idx0, idx1, idx2, "UNBLINDED_4_SHARES"))

    return probes, suspicious

def verify_exact_distribution(probes, suspicious_triples, n_rand):
    """
    For any suspicious triple, check EXACT joint probability distribution
    Pr[obs | x_vec] across ALL secret inputs x_vec in {0,1}^5!
    Wait: for exact enumeration we only need the variables & random bits that
    actually appear in the triple (tiny! typically <= 12-16 bits -> exact in milliseconds!).
    """
    real_leaks = []
    for (i0, i1, i2, reason) in suspicious_triples:
        triple = (probes[i0], probes[i1], probes[i2])
        # Collect all vars and rands touched by this triple
        vars_used = set()
        rands_used = set()
        for p in triple:
            if p[0] == 'PRE':
                _, g, i, j, va, vb, mt = p
                vars_used.update([va, vb])
                for t in mt:
                    if t[0] == 'R': rands_used.add(t[1])
                    else: vars_used.add(t[1])
            else:
                _, g, i, vx, va, vb, regs = p
                vars_used.update([vx, va, vb])
                for (_, _, _, rva, rvb, mt) in regs:
                    vars_used.update([rva, rvb])
                    for t in mt:
                        if t[0] == 'R': rands_used.add(t[1])
                        else: vars_used.add(t[1])
        vlist = sorted(vars_used)
        rlist = sorted(rands_used)
        # Check exact distribution for x_vec = all-0 vs each single-bit-flipped x_vec (and all-1)!
        # Wait: even better, enumerate ALL (3 shares per var in vlist) + (rands in rlist) if <= 14 bits!
        total_bits = 3 * len(vlist) + len(rlist)
        if total_bits > 15:
            # Too big for naive loop -> test 1-var marginal by fixing unused vars to 0 & checking exact
            real_leaks.append((i0, i1, i2, reason, f"TOO_BIG({total_bits}b)"))
            continue

        # Test all 2^len(vlist) secret values of vlist!
        ref_dist = None
        leaked = False
        r_bits = [0] * max(1, n_rand)
        s_shares = [[0,0,0,0] for _ in range(5)]
        for x_idx in range(1 << len(vlist)):
            x_vec = [0]*5
            for bi, v in enumerate(vlist):
                x_vec[v] = (x_idx >> bi) & 1
            dist = defaultdict(int)
            for mask_state in range(1 << total_bits):
                bitp = 0
                for v in vlist:
                    s1 = (mask_state >> bitp) & 1; bitp += 1
                    s2 = (mask_state >> bitp) & 1; bitp += 1
                    s3 = (mask_state >> bitp) & 1; bitp += 1
                    s_shares[v][0] = x_vec[v] ^ s1 ^ s2 ^ s3
                    s_shares[v][1] = s1
                    s_shares[v][2] = s2
                    s_shares[v][3] = s3
                for r in rlist:
                    r_bits[r] = (mask_state >> bitp) & 1; bitp += 1
                obs = eval_probe_tuple_exact(triple, x_vec, s_shares, r_bits)
                dist[obs] += 1
            if ref_dist is None:
                ref_dist = dist
            elif dist != ref_dist:
                leaked = True
                break
        if leaked:
            real_leaks.append((i0, i1, i2, reason, "PROVEN_LEAK"))
    return real_leaks

def test_schedule(name, mask_assign, n_rand):
    probes, susp = fast_symbolic_screen(mask_assign, n_rand)
    print(f"[{name:42s}] R={n_rand:2d}b/cyc | Symbolic suspicious: {len(susp):5d} / 82,160", end="")
    if len(susp) == 0:
        print(" -> GUARANTEED EXACT 3-NI (0.000000 bits!)")
        return True
    elif len(susp) <= 400:
        leaks = verify_exact_distribution(probes, susp, n_rand)
        print(f" | Exact leaks: {len(leaks)}")
        if len(leaks) == 0:
            print("    >>> BOOM!! ZERO EXACT LEAKS ACROSS ALL 82,160 GLITCH-EXTENDED 3-PROBE TRIPLES!! <<<")
            return True
        else:
            print(f"    First leak example: {leaks[0]}")
            return False
    else:
        # Sample first 10 suspicious triples to check if real leak
        leaks = verify_exact_distribution(probes, susp[:10], n_rand)
        print(f" | Real leaks in sample10: {len(leaks)} -> FAIL")
        return False

if __name__ == "__main__":
    print("=== IronSE-04 First-Principles Discovery: Minimum-Randomness d=3 Glitch-Extended Chi_5 ===\n")

    # 1. Baseline: 30 fresh random bits (5 independent d=3 DOM ANDs)
    m30 = [[(('R', g*6 + p),) for p in range(6)] for g in range(5)]
    test_schedule("Baseline: 5x Independent DOM (30b)", m30, 30)

    # 2. Naive full sharing: 6 bits reused across all 5 gates (expect FAIL!)
    m6 = [[(('R', p),) for p in range(6)] for g in range(5)]
    test_schedule("Control: Naive 6b Shared All Gates", m6, 6)

    # 3. 18-bit Disjoint-Gate Sharing:
    #    Gate 0 (x1,x2) & Gate 2 (x3,x4) share R[0..5];
    #    Gate 1 (x2,x3) & Gate 3 (x4,x0) share R[6..11];
    #    Gate 4 (x0,x1) uses R[12..17]! (40% randomness reduction: 30 -> 18b!)
    grp18 = [0, 1, 0, 1, 2]
    m18 = [[(('R', grp18[g]*6 + p),) for p in range(6)] for g in range(5)]
    test_schedule("Discovery A: Disjoint-Pair Reuse (18b)", m18, 18)

    # 4. 12-bit Cyclic Pairwise Sharing (2 groups of 6b? Wait: 5 gates -> some adjacent share!):
    #    Wait: what if Gate 0..4 use R[0..11] with PERMUTED pair indices so NO two gates
    #    ever reuse the same random bit on the SAME share pair (i,j)!!
    #    Wait: 5 gates x 6 pairs = 30 uses across 12 random bits -> each random bit used 2-3 times!
    #    Let's test 18b PERMUTED vs 15b vs 12b PERMUTED (each random bit used at most TWICE on
    #    disjoint gates AND disjoint share pairs!)
    #    15 random bits: 30 / 2 = EXACTLY 15 random bits (each random bit used TWICE, on non-adjacent
    #    gates g and (g+2)%5, AND on DIFFERENT share pairs p and (p+3)%6!)
    #    Let's build exact 15-bit graph matching on the 5-cycle complement (5-cycle of non-adjacent gates:
    #    edges (0,2), (2,4), (4,1), (1,3), (3,0) — a 5-cycle! Assign 3 random bits to each of the 5
    #    non-adjacent pairs -> 5 * 3 = 15 random bits TOTAL -> 50% REDUCTION!)
    edges = [(0,2), (2,4), (4,1), (1,3), (3,0)]
    m15 = [[None]*6 for _ in range(5)]
    rid = 0
    for e_idx, (ga, gb) in enumerate(edges):
        # First 3 pairs for ga come from edge e_idx, next 3 from previous edge!
        pass
    # Clean assignment: each gate g belongs to two edges: (g, (g+2)%5) and ((g+3)%5, g).
    # Give edge e_g = (g, (g+2)%5) 3 fresh random bits: r = 3*g + {0,1,2}.
    # In gate g: use them for pairs 0,1,2 -> (0,1), (0,2), (0,3)!
    # In gate (g+2)%5: use them for pairs 3,4,5 -> (1,2), (1,3), (2,3)!
    # MIND BLOWN: Not only are gates g and (g+2)%5 input-disjoint, their share pairs
    # {0,1},{0,2},{0,3} vs {1,2},{1,3},{2,3} are COMPLETELY COMPLEMENTARY (zero common pair!)!
    m15 = [[None]*6 for _ in range(5)]
    for g in range(5):
        g2 = (g + 2) % 5
        for k in range(3):
            r = (('R', 3*g + k),)
            m15[g][k]      = r # pairs (0,1), (0,2), (0,3)
            m15[g2][3 + k] = r # pairs (1,2), (1,3), (2,3) -> COMPLEMENTARY!
    test_schedule("Discovery B: 5-Cycle Compl-Pair (15b!)", m15, 15)

    # 5. EVEN WILDER: What if we XOR a single untouched state share from x_{(g+3)%5} or x_{(g+4)%5}
    #    into the reused mask (Higher-Order Changing of the Guards!)?
    #    Test 10 bits, 6 bits, and ZERO fresh random bits using untouched state shares!
    #    For gate g (uses x_{g+1}, x_{g+2}, outputs x_g): untouched vars are u = (g+3)%5, w = (g+4)%5!
    #    For pair (i,j): try blinding with x_{u, i} ^ x_{w, j} (0 fresh random bits!)
    m0_guard = []
    for g in range(5):
        u, w = (g + 3) % 5, (g + 4) % 5
        row = []
        for (i, j) in PAIRS:
            row.append((('X', u, i), ('X', w, j)))
        m0_guard.append(row)
    test_schedule("Discovery C: 0-Rand Guard (x_u,i ^ x_w,j)", m0_guard, 0)

    # 6. Hybrid Discovery D: 12-bit or 10-bit or 6-bit + Guard!
    #    Use ONLY 6 fresh random bits R[0..5] across all 5 gates, XORed with untouched
    #    guard share x_{(g+3)%5, i} or x_{(g+4)%5, j}!
    m6_guard = []
    for g in range(5):
        u = (g + 3) % 5
        row = []
        for pidx, (i, j) in enumerate(PAIRS):
            row.append((('R', pidx), ('X', u, (i + j) % 4)))
        m6_guard.append(row)
    test_schedule("Discovery D: 6b Rand + Guard Share", m6_guard, 6)

    # 7. Discovery E: 15-bit Complementary-Pair with DIFFERENT share-pair mapping (check all 6!?)
    #    And Discovery F: 12-bit (60% reduction!) with 2-way/3-way non-adjacent reuse!
    m12 = [[None]*6 for _ in range(5)]
    # 12 random bits: 5 gates x 6 = 30 slots -> 6 bits used 3x, 6 bits used 2x?
    # Better: test 15b with complementary pair (i,j) <-> (3-j, 3-i) so share sets {i,j} and {3-j,3-i}
    # are 100% DISJOINT! {(0,1)<->(2,3), (0,2)<->(1,3), (0,3)<->(1,2)}!!
    # OH!! READ THAT AGAIN!!
    # In PAIRS: 0=(0,1), 1=(0,2), 2=(0,3), 3=(1,2), 4=(1,3), 5=(2,3)!
    # Complementary DISJOINT pairs are:
    #   (0,1) [0] <-> (2,3) [5]
    #   (0,2) [1] <-> (1,3) [4]
    #   (0,3) [2] <-> (1,2) [3]
    # That means when random bit r is shared between gate g pair {0,1} and gate (g+2)%5 pair {2,3},
    # BOTH the input variables AND the share indices are 100% DISJOINT!!
    m15_disjoint = [[None]*6 for _ in range(5)]
    for g in range(5):
        g2 = (g + 2) % 5
        for k in range(3):
            r = (('R', 3*g + k),)
            m15_disjoint[g][k]      = r     # (0,1), (0,2), (0,3)
            m15_disjoint[g2][5 - k] = r     # (2,3), (1,3), (1,2) -> 100% DISJOINT SHARE INDICES!
    test_schedule("Discovery E: 5-Cycle Disjoint-Idx (15b!)", m15_disjoint, 15)
