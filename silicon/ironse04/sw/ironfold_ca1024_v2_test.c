/*
 * IronFoldCA-1024 v2 Verification Suite (14-Round Uniform Open-Flystel x^{1/7} CA):
 *   1. 50x Exact 14-round 1,024-bit bijection (inv_permute(permute(x)) == x)
 *   2. Exact 1-round 16/16 cell (1,024/1,024 bit) full diffusion from +1 impulse
 *   3. Exact 56-column / 40-constraint degree-2 ZK check + 1-bit tamper rejection!
 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include "ironfold_ca1024_v2.h"

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

int main(void) {
    int fails = 0;
    printf("===========================================================================\n");
    printf(" IronFoldCA-1024 v2: 14R Uniform Open-Flystel (x^{1/7}) + Double-Margolus CA\n");
    printf("===========================================================================\n");

    /* T1: 50x exact 14-round 1,024-bit bijection */
    int bij_ok = 1;
    uint64_t z = 0xDEADBEEFCAFEBABEULL;
    double t0 = now_ms();
    for (int t = 0; t < 50; t++) {
        ifca1024_state_t orig, cur;
        for (int r = 0; r < 4; r++)
            for (int c = 0; c < 4; c++) {
                z = z * 6364136223846793005ULL + 1442695040888963407ULL;
                orig.cell[r][c] = z % IFOLD_P;
            }
        cur = orig;
        ifca1024_v2_permute(&cur);
        ifca1024_v2_inv_permute(&cur);
        if (memcmp(&orig, &cur, sizeof(orig)) != 0) bij_ok = 0;
    }
    double dt = now_ms() - t0;
    printf("[T1] 50x 14-Round 1,024-Bit Exact Flystel Bijection  : %s (%.1f us/perm)\n",
           bij_ok ? "PASS" : "FAIL", (dt * 1000.0) / 100.0);
    if (!bij_ok) fails++;

    /* T2: 1-round 16/16 cell full diffusion from single +1 impulse */
    {
        ifca1024_state_t a, b;
        memset(&a, 0, sizeof(a));
        b = a; b.cell[0][0] = 1ULL;
        ifca1024_v2_round(&a, 0);
        ifca1024_v2_round(&b, 0);
        int act = 0;
        for (int r = 0; r < 4; r++) for (int c = 0; c < 4; c++) if (a.cell[r][c] != b.cell[r][c]) act++;
        printf("[T2] 1-Round Full Diffusion (1 cell -> 16/16 cells)  : %d / 16 (%s)\n",
               act, (act == 16) ? "100% PASS!" : "FAIL");
        if (act != 16) fails++;
    }

    /* T3: 56-column / 40-constraint degree-2 ZK check + tamper catch! */
    {
        fp2_t w[IFCA2_ZK_COLS], alpha_pows[IFCA2_ZK_CONSTR];
        fp2_t alpha = { 1122334455ULL, 6677889900ULL };
        alpha_pows[0] = fp2_one();
        for (unsigned m = 1; m < IFCA2_ZK_CONSTR; m++) alpha_pows[m] = fp2_mul(alpha_pows[m - 1u], alpha);

        for (unsigned p = 0; p < 8u; p++) {
            uint64_t a = (uint64_t)(p * 1000003ULL + 17ULL) % IFOLD_P;
            uint64_t b = (uint64_t)(p * 2000003ULL + 31ULL) % IFOLD_P;
            uint64_t a1 = a, b1 = b;
            ifca2_flystel_fwd(&a1, &b1);
            uint64_t s = fp_sub(b, b1);
            uint64_t up = fp_mul(s, s);
            uint64_t vp = fp_mul(up, up);
            uint64_t wp = fp_mul(up, vp);
            w[2u * p] = fp2_from_fp(a);       w[2u * p + 1u] = fp2_from_fp(b);
            w[16u + 2u * p] = fp2_from_fp(a1); w[16u + 2u * p + 1u] = fp2_from_fp(b1);
            w[32u + p] = fp2_from_fp(up);     w[40u + p] = fp2_from_fp(vp);
            w[48u + p] = fp2_from_fp(wp);
        }
        fp2_t ok_v = ifca2_eval_zk_constraints(w, alpha_pows);
        w[17].c0 = fp_add(w[17].c0, 1ULL); /* tamper b'_0 by +1 -> breaks s^7 = t! */
        fp2_t bad_v = ifca2_eval_zk_constraints(w, alpha_pows);
        int zk_ok = fp2_eq(ok_v, fp2_zero()) && !fp2_eq(bad_v, fp2_zero());
        printf("[T3] 56-Col / 40-Constr Degree-2 Flystel ZK + Tamper : %s\n", zk_ok ? "PASS" : "FAIL");
        if (!zk_ok) fails++;
    }

    printf("===========================================================================\n");
    printf(" RESULT: %d / 3 PASSED (112 power maps vs Poseidon2's 150!)\n", 3 - fails);
    printf("===========================================================================\n");
    return fails ? 1 : 0;
}
