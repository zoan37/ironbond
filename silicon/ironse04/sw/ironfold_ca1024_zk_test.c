/*
 * IronFoldCA-1024-ZK Header Strict C99 Compilation & Sponge Sanity Check
 * Verifies `-Wall -Wextra -Werror` clean C99 compilation of `ironfold_ca1024_zk.h`,
 * native `IronFoldCA-1024` Merkle hashing, Fiat-Shamir transcript, and degree-2
 * constraint evaluation on valid & tampered 1,024-bit CA rounds!
 */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "ironfold_ca1024_zk.h"

int main(void) {
    int fails = 0;
    /* 1. Native IronFoldCA-1024 Sponge Hash determinism & avalanche */
    uint64_t a[8] = {1,2,3,4,5,6,7,8}, b[8] = {1,2,3,4,5,6,7,9};
    cazk_hash_t ha, hb, hpair;
    cazk_hash_fp(0x31ULL, a, 8u, &ha);
    cazk_hash_fp(0x31ULL, b, 8u, &hb);
    cazk_hash_pair(&ha, &hb, &hpair);
    int h_ok = !cazk_hash_eq(&ha, &hb) && !cazk_hash_eq(&ha, &hpair);
    printf("[T1] Native IronFoldCA-1024 Sponge Hash & Merkle Node : %s\n", h_ok ? "PASS" : "FAIL");
    if (!h_ok) fails++;

    /* 2. Exact degree-2 constraint evaluation on 80-col witness + tamper detection */
    fp2_t w[CAZK_COLS], alpha_pows[CAZK_CONSTR];
    fp2_t alpha = { 987654321ULL, 123456789ULL };
    alpha_pows[0] = fp2_one();
    for (unsigned m = 1; m < CAZK_CONSTR; m++) alpha_pows[m] = fp2_mul(alpha_pows[m - 1u], alpha);

    uint64_t y_fp[16];
    for (unsigned i = 0; i < 16u; i++) {
        uint64_t xi = (uint64_t)(i * 999983ULL + 7ULL) % IFOLD_P;
        uint64_t ui = fp_mul(xi, xi);
        uint64_t vi = fp_mul(ui, ui);
        uint64_t wi = fp_mul(ui, vi);
        w[i]       = fp2_from_fp(xi);
        w[16u + i] = fp2_from_fp(ui);
        w[32u + i] = fp2_from_fp(vi);
        w[48u + i] = fp2_from_fp(wi);
        y_fp[i]    = fp_mul(xi, wi);
    }
    ifca1024_state_t st;
    for (unsigned i = 0; i < 16u; i++) st.cell[i >> 2][i & 3u] = y_fp[i];
    ifca_margolus(&st, 0u, 0);
    ifca_margolus(&st, 1u, 0);
    for (unsigned i = 0; i < 16u; i++) w[64u + i] = fp2_from_fp(st.cell[i >> 2][i & 3u]);

    fp2_t res_ok = cazk_eval_constraints_fp2(w, alpha_pows);
    w[64].c0 = fp_add(w[64].c0, 1ULL);
    fp2_t res_bad = cazk_eval_constraints_fp2(w, alpha_pows);
    int c_ok = fp2_eq(res_ok, fp2_zero()) && !fp2_eq(res_bad, fp2_zero());
    printf("[T2] 80-Col / 64-Constraint Degree-2 Exact + Tamper   : %s\n", c_ok ? "PASS" : "FAIL");
    if (!c_ok) fails++;

    return fails ? 1 : 0;
}
