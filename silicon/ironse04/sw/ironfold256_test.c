/*
 * IronFold-256 End-to-End C99 Verification & Benchmark Suite
 * Tests Goldilocks F_p / F_{p^2}, Zero-LogUp Gold APN Arithmetization,
 * BaseFold Foldable Encoding, Full Prover/Verifier, and Soundness Rejections!
 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include "ironfold256.h"

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

int main(void) {
    int fails = 0;
    printf("===========================================================================\n");
    printf(" IronFold-256: Zero-LogUp Goldilocks F_{p^2} Sumcheck + Radix-4 BaseFold\n");
    printf("===========================================================================\n");

    /* T1: Goldilocks F_p & F_{p^2} field axioms */
    {
        uint64_t a = 0x123456789ABCDEF0ULL % IFOLD_P;
        uint64_t inv_a = fp_inv(a);
        fp2_t x = { 0xCAFEBABE12345678ULL % IFOLD_P, 0xDEADBEEF87654321ULL % IFOLD_P };
        fp2_t prod = fp2_mul(x, fp2_inv(x));
        uint64_t inv6 = fp_inv(6ULL);
        int ok = (fp_mul(a, inv_a) == 1ULL) &&
                 (fp_mul(2ULL, IFOLD_INV2) == 1ULL) &&
                 (fp_mul(6ULL, inv6) == 1ULL) &&
                 fp2_eq(prod, fp2_one()) &&
                 (inv6 == 15372286724512153601ULL);
        printf("[T1] Goldilocks F_p & F_{p^2}=F_p[u]/(u^2-7) Axioms : %s\n", ok ? "PASS" : "FAIL");
        if (!ok) fails++;
    }

    /* T2: Zero-LogUp 36-Column Gold APN S-box Exactness on ALL 32 inputs + soundness */
    {
        int ok = 1;
        fp2_t alpha_pows[IFOLD_NUM_CONSTR];
        fp2_t alpha = { 1234567ULL, 8901234ULL };
        alpha_pows[0] = fp2_one();
        for (unsigned m = 1; m < IFOLD_NUM_CONSTR; m++) alpha_pows[m] = fp2_mul(alpha_pows[m-1], alpha);

        for (unsigned x = 0; x < 32u; x++) {
            uint64_t row[IFOLD_NUM_COLS];
            ifold_fill_sbox_row((uint8_t)x, row);
            uint8_t s_got = (uint8_t)(row[31] | (row[32]<<1) | (row[33]<<2) | (row[34]<<3) | (row[35]<<4));
            if (s_got != ifold_gold_apn_sbox5((uint8_t)x)) ok = 0;
            fp2_t w[IFOLD_NUM_COLS];
            for (unsigned m = 0; m < IFOLD_NUM_COLS; m++) w[m] = fp2_from_fp(row[m]);
            if (!fp2_eq(ifold_eval_constraints_fp2(w, alpha_pows), fp2_zero())) ok = 0;
            /* Flip 1 output bit -> MUST violate constraints! */
            w[31] = fp2_sub(fp2_one(), w[31]);
            if (fp2_eq(ifold_eval_constraints_fp2(w, alpha_pows), fp2_zero())) ok = 0;
        }
        printf("[T2] Zero-LogUp Gold APN S-Box (32/32 exact + tamper): %s\n", ok ? "PASS" : "FAIL");
        if (!ok) fails++;
    }

    /* T3: Full End-to-End Prove & Verify for K=10 (1,024 Gold APN S-Boxes!) */
    const unsigned K = 10u;
    const size_t N = (size_t)1u << K;
    uint8_t *inputs = (uint8_t *)malloc(N);
    for (size_t i = 0; i < N; i++) inputs[i] = (uint8_t)((i * 13u + 7u) & 31u);
    ifold_hash_t pub_hash;
    ifold_hash_bytes(0x23u, inputs, N, &pub_hash);

    ifold_proof_t *proof = (ifold_proof_t *)malloc(sizeof(ifold_proof_t));
    double t0 = now_ms();
    int prc = ironfold256_prove(K, inputs, &pub_hash, proof);
    double t_prove = now_ms() - t0;

    double t1 = now_ms();
    int vrc = ironfold256_verify(&pub_hash, proof);
    double t_verify = now_ms() - t1;
    size_t wire_b = ifold_proof_wire_bytes(K);

    printf("[T3] K=%u (%zu Gold APN S-Boxes, B=8, Q=%u, >129b PQ) : %s\n",
           K, N, IFOLD_QUERIES, (prc == 0 && vrc == 1) ? "PASS" : "FAIL");
    printf("     CPU Prove = %.2f ms | CPU Verify = %.2f ms | Wire Proof = %.1f KB (%zu B)\n",
           t_prove, t_verify, (double)wire_b / 1024.0, wire_b);
    if (prc != 0 || vrc != 1) fails++;

    /* T4: Soundness Rejection — 1-bit tamper in Sumcheck poly */
    {
        ifold_proof_t *bad = (ifold_proof_t *)malloc(sizeof(ifold_proof_t));
        memcpy(bad, proof, sizeof(ifold_proof_t));
        bad->sc_polys[3][2].c0 ^= 1ULL;
        int ok = (ironfold256_verify(&pub_hash, bad) == 0);
        printf("[T4] Reject 1-Bit Tamper in Sumcheck Round Poly      : %s\n", ok ? "PASS" : "FAIL");
        if (!ok) fails++;
        free(bad);
    }

    /* T5: Soundness Rejection — 1-bit tamper in Claimed Multilinear Eval */
    {
        ifold_proof_t *bad = (ifold_proof_t *)malloc(sizeof(ifold_proof_t));
        memcpy(bad, proof, sizeof(ifold_proof_t));
        bad->claimed_cols[31].c0 = fp_add(bad->claimed_cols[31].c0, 1ULL);
        int ok = (ironfold256_verify(&pub_hash, bad) == 0);
        printf("[T5] Reject 1-Bit Tamper in Claimed S-Box Output Eval: %s\n", ok ? "PASS" : "FAIL");
        if (!ok) fails++;
        free(bad);
    }

    /* T6: Soundness Rejection — 1-bit tamper in BaseFold Merkle Query Leaf */
    {
        ifold_proof_t *bad = (ifold_proof_t *)malloc(sizeof(ifold_proof_t));
        memcpy(bad, proof, sizeof(ifold_proof_t));
        bad->queries[0].col_vals[1][15] ^= 1ULL;
        int ok = (ironfold256_verify(&pub_hash, bad) == 0);
        printf("[T6] Reject 1-Bit Tamper in BaseFold Query Leaf      : %s\n", ok ? "PASS" : "FAIL");
        if (!ok) fails++;
        free(bad);
    }

    /* T7: Soundness Rejection — Wrong Public Context Hash */
    {
        ifold_hash_t bad_pub = pub_hash;
        bad_pub.h[0] ^= 0x01u;
        int ok = (ironfold256_verify(&bad_pub, proof) == 0);
        printf("[T7] Reject Wrong Public Statement Hash              : %s\n", ok ? "PASS" : "FAIL");
        if (!ok) fails++;
    }

    /* T8: Scale test K=12 (4,096 Gold APN S-Boxes = 32 FULL IronPerm-640 states!) */
    {
        const unsigned K12 = 12u;
        const size_t N12 = (size_t)1u << K12;
        uint8_t *in12 = (uint8_t *)malloc(N12);
        for (size_t i = 0; i < N12; i++) in12[i] = (uint8_t)((i * 19u + 5u) & 31u);
        ifold_hash_t pub12;
        ifold_hash_bytes(0x23u, in12, N12, &pub12);
        double p0 = now_ms();
        int pr = ironfold256_prove(K12, in12, &pub12, proof);
        double tp = now_ms() - p0;
        double v0 = now_ms();
        int vr = ironfold256_verify(&pub12, proof);
        double tv = now_ms() - v0;
        size_t wb = ifold_proof_wire_bytes(K12);
        printf("[T8] K=%u (%zu Gold APN S-Boxes = 32x IronPerm-640!): %s\n",
               K12, N12, (pr == 0 && vr == 1) ? "PASS" : "FAIL");
        printf("     CPU Prove = %.2f ms | CPU Verify = %.2f ms | Wire Proof = %.1f KB (%zu B)\n",
               tp, tv, (double)wb / 1024.0, wb);
        if (pr != 0 || vr != 1) fails++;
        free(in12);
    }

    free(inputs);
    free(proof);
    printf("===========================================================================\n");
    printf(" RESULT: %d / 8 PASSED (fails=%d)\n", 8 - fails, fails);
    printf("===========================================================================\n");
    return fails ? 1 : 0;
}
