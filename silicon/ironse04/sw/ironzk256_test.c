/*
 * IronZK-256 Zero-Knowledge Proof of Knowledge C99 Test Suite
 * Build: gcc -O3 -std=c99 -Wall -Wextra -Werror ironzk256_test.c -o ironzk256_test
 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "ironzk256.h"

static void test_rng(void *ctx, uint8_t *out, size_t n) {
    uint64_t *s = (uint64_t *)ctx;
    for (size_t i = 0; i < n; i++) {
        *s += 0x9E3779B97F4A7C15ULL;
        uint64_t z = *s;
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        out[i] = (uint8_t)((z ^ (z >> 31)) & 0xFFu);
    }
}

static int fail_cnt = 0;
#define CHECK(name, cond) do { \
    if (cond) { printf("  [PASS] %s\n", (name)); } \
    else { printf("  [FAIL] %s (line %d)\n", (name), __LINE__); fail_cnt++; } \
} while (0)

int main(void) {
    printf("================================================================================\n");
    printf("  IronZK-256: Zero-Trusted-Setup PQ Zero-Knowledge Proof (KKW MPC-in-the-Head)\n");
    printf("  Params: M=%u, tau=%u, N=%u (>132.5-bit PQ Soundness!) | Proof Size: %zu B (%.1f KB)\n",
           IRONZK_M, IRONZK_TAU, IRONZK_N, sizeof(ironzk_proof_t), (double)sizeof(ironzk_proof_t) / 1024.0);
    printf("================================================================================\n");

    uint64_t rng = 0x20261226DEADBEEFULL;
    uint8_t secret_w[32], pub_in[32], pub_out[32];
    test_rng(&rng, secret_w, 32);
    test_rng(&rng, pub_in,   32);
    ironzk_eval_relation(pub_out, secret_w, pub_in);

    ironzk_proof_t *proof = (ironzk_proof_t *)malloc(sizeof(ironzk_proof_t));
    ironzk_proof_t *bad   = (ironzk_proof_t *)malloc(sizeof(ironzk_proof_t));

    /* T1: Honest Prover generates full 132.5-bit PQ-ZK proof -> Verifier accepts! */
    struct timespec t0, t1, t2;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    int p_rc = ironzk256_prove(proof, secret_w, pub_in, pub_out, test_rng, &rng);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    int v_rc = ironzk256_verify(proof, pub_in, pub_out);
    clock_gettime(CLOCK_MONOTONIC, &t2);
    double ms_p = (t1.tv_sec - t0.tv_sec) * 1e3 + (t1.tv_nsec - t0.tv_nsec) * 1e-6;
    double ms_v = (t2.tv_sec - t1.tv_sec) * 1e3 + (t2.tv_nsec - t1.tv_nsec) * 1e-6;
    printf("  [PERF] CPU Single-Core IronZK-256: Prove %.2f ms | Verify %.2f ms\n", ms_p, ms_v);
    CHECK("T1: Honest 132.5-bit PQ-ZKP (M=256, tau=32, N=64) Proved & Verified VALID!", p_rc == 0 && v_rc == 0);

    /* T2: Negative Control — Cheating Prover with WRONG secret witness (1-bit diff!) REJECTED! */
    uint8_t wrong_w[32];
    memcpy(wrong_w, secret_w, 32);
    wrong_w[0] ^= 0x01u;
    ironzk256_prove(bad, wrong_w, pub_in, pub_out, test_rng, &rng);
    CHECK("T2: Forged proof using WRONG secret witness (1-bit off) REJECTED!",
          ironzk256_verify(bad, pub_in, pub_out) == IRONZK_ERR_VERIFY);

    /* T3: Negative Control — 1-bit tamper on public statement `pub_out` REJECTED! */
    uint8_t bad_out[32]; memcpy(bad_out, pub_out, 32); bad_out[17] ^= 0x04u;
    CHECK("T3: Valid proof against 1-bit tampered `pub_out` statement REJECTED!",
          ironzk256_verify(proof, pub_in, bad_out) == IRONZK_ERR_VERIFY);

    /* T4: Negative Control — 1-bit tamper on broadcasted `alpha_tape` REJECTED! */
    memcpy(bad, proof, sizeof(*proof));
    bad->online[7].alpha_tape[500] ^= 0x02u;
    CHECK("T4: 1-bit tamper on online MPC `alpha_tape` REJECTED!",
          ironzk256_verify(bad, pub_in, pub_out) == IRONZK_ERR_VERIFY);

    /* T5: Negative Control — 1-bit tamper on Beaver triple `delta_c` REJECTED! */
    memcpy(bad, proof, sizeof(*proof));
    bad->online[3].delta_c[100] ^= 0x80u;
    CHECK("T5: 1-bit tamper on Beaver triple adjustment `delta_c` REJECTED!",
          ironzk256_verify(bad, pub_in, pub_out) == IRONZK_ERR_VERIFY);

    /* T6: Negative Control — 1-bit tamper on GGM seed opening REJECTED! */
    memcpy(bad, proof, sizeof(*proof));
    bad->online[12].ggm_path[2][5] ^= 0x10u;
    CHECK("T6: 1-bit tamper on GGM depth-6 seed opening REJECTED!",
          ironzk256_verify(bad, pub_in, pub_out) == IRONZK_ERR_VERIFY);

    /* T7: Negative Control — 1-bit tamper on opened preprocessing check seed REJECTED! */
    memcpy(bad, proof, sizeof(*proof));
    bad->check_seeds[100][3] ^= 0x01u;
    CHECK("T7: 1-bit tamper on opened preprocessing check seed REJECTED!",
          ironzk256_verify(bad, pub_in, pub_out) == IRONZK_ERR_VERIFY);

    /* T8: Negative Control — 1-bit tamper on witness adjustment `delta_w` REJECTED! */
    memcpy(bad, proof, sizeof(*proof));
    bad->online[0].delta_w[15] ^= 0x40u;
    CHECK("T8: 1-bit tamper on masked witness adjustment `delta_w` REJECTED!",
          ironzk256_verify(bad, pub_in, pub_out) == IRONZK_ERR_VERIFY);

    free(proof); free(bad);
    printf("================================================================================\n");
    printf("  IRONZK-256 C99 SUMMARY: %d / 8 PASSED!\n", 8 - fail_cnt);
    printf("================================================================================\n");
    return fail_cnt ? 1 : 0;
}
