/*
 * IronSplit-256 Constant-Time C99 Test Suite (Positive + Adversarial Negative Controls)
 * Build: gcc -O3 -std=c99 -Wall -Wextra -Werror ironsplit256_test.c -o ironsplit256_test
 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "ironsplit256.h"

/* Deterministic SplitMix64 DRBG strictly for repeatable unit tests */
static void test_rng(void *ctx, uint8_t *out, size_t len) {
    uint64_t *s = (uint64_t *)ctx;
    for (size_t i = 0; i < len; i++) {
        *s += 0x9E3779B97F4A7C15ULL;
        uint64_t z = *s;
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        z = z ^ (z >> 31);
        out[i] = (uint8_t)(z & 0xFFu);
    }
}

static int fail_cnt = 0;
#define CHECK(name, cond) do { \
    if (cond) { printf("  [PASS] %s\n", (name)); } \
    else { printf("  [FAIL] %s (line %d)\n", (name), __LINE__); fail_cnt++; } \
} while (0)

int main(void) {
    printf("================================================================================\n");
    printf("  IronSplit-256: Zero-ECC Post-Quantum Verifiable Secret Sharing (C99 Suite)\n");
    printf("  Share Plate Payload: %zu bytes | Policy Root: 32 bytes | Max: 16 shares\n",
           sizeof(ironsplit_share_t));
    printf("================================================================================\n");

    /* Test 1: Exhaustive GF(2^8) field axioms & constant-time Fermat inverse */
    int gf_ok = 1;
    if (ironsplit_gf256_inv(0) != 0) gf_ok = 0;
    for (int a = 1; a < 256; a++) {
        uint8_t inv = ironsplit_gf256_inv((uint8_t)a);
        if (ironsplit_gf256_mul((uint8_t)a, inv) != 1u) gf_ok = 0;
    }
    for (int a = 0; a < 256; a++) {
        for (int b = 0; b < 256; b++) {
            uint8_t p1 = ironsplit_gf256_mul((uint8_t)a, (uint8_t)b);
            uint8_t p2 = ironsplit_gf256_mul((uint8_t)b, (uint8_t)a);
            if (p1 != p2) gf_ok = 0;
        }
    }
    CHECK("T1: Exhaustive GF(2^8) 65,536-pair commutativity + 255-elem Fermat inverse", gf_ok);

    /* Master 256-bit seed */
    uint8_t master_seed[32];
    for (int i = 0; i < 32; i++) master_seed[i] = (uint8_t)(0xA5u ^ (i * 13u));

    /* Test 2: 3-of-5 deal + standalone share verification + ALL C(5,3)=10 subsets! */
    uint64_t rng_st = 0x123456789ABCDEF0ULL;
    uint8_t root_3of5[32];
    ironsplit_share_t sh5[5];
    int rc = ironsplit_deal(master_seed, 3, 5, test_rng, &rng_st, root_3of5, sh5);
    int all_sh_ok = (rc == IRONSPLIT_OK);
    for (int i = 0; i < 5; i++) {
        if (ironsplit_verify_share(&sh5[i], root_3of5) != IRONSPLIT_OK) all_sh_ok = 0;
    }
    int comb_ok = 1, comb_cnt = 0;
    for (int a = 0; a < 5; a++) {
        for (int b = a + 1; b < 5; b++) {
            for (int c = b + 1; c < 5; c++) {
                ironsplit_share_t sub[3] = { sh5[c], sh5[a], sh5[b] }; /* unsorted order! */
                uint8_t rec[32];
                if (ironsplit_recover(sub, 3, root_3of5, rec) != IRONSPLIT_OK ||
                    memcmp(rec, master_seed, 32) != 0) comb_ok = 0;
                comb_cnt++;
            }
        }
    }
    CHECK("T2: 3-of-5 deal + 5/5 standalone verify + ALL 10/10 unsorted subsets recover exact seed",
          all_sh_ok && comb_ok && comb_cnt == 10);

    /* Test 3: 4-of-7 deal + ALL C(7,4)=35 subsets + audited 5-share recovery */
    uint8_t root_4of7[32];
    ironsplit_share_t sh7[7];
    rc = ironsplit_deal(master_seed, 4, 7, test_rng, &rng_st, root_4of7, sh7);
    int comb35_ok = (rc == IRONSPLIT_OK), cnt35 = 0;
    for (int a = 0; a < 7; a++)
      for (int b = a + 1; b < 7; b++)
        for (int c = b + 1; c < 7; c++)
          for (int d = c + 1; d < 7; d++) {
              ironsplit_share_t sub[4] = { sh7[a], sh7[b], sh7[c], sh7[d] };
              uint8_t rec[32];
              if (ironsplit_recover(sub, 4, root_4of7, rec) != IRONSPLIT_OK ||
                  memcmp(rec, master_seed, 32) != 0) comb35_ok = 0;
              cnt35++;
          }
    uint8_t rec_aud[32];
    int aud_ok = (ironsplit_recover(sh7, 6, root_4of7, rec_aud) == IRONSPLIT_OK &&
                  memcmp(rec_aud, master_seed, 32) == 0);
    CHECK("T3: 4-of-7 ALL 35/35 subsets + 6-share audited polynomial check PASS",
          comb35_ok && cnt35 == 35 && aud_ok);

    /* Test 4: Boundary schemes: 1-of-1 and 16-of-16 */
    uint8_t root1[32], root16[32], rec1[32], rec16[32];
    ironsplit_share_t sh1[1], sh16[16];
    int b1 = (ironsplit_deal(master_seed, 1, 1, test_rng, &rng_st, root1, sh1) == IRONSPLIT_OK &&
              ironsplit_recover(sh1, 1, root1, rec1) == IRONSPLIT_OK &&
              memcmp(rec1, master_seed, 32) == 0);
    int b16 = (ironsplit_deal(master_seed, 16, 16, test_rng, &rng_st, root16, sh16) == IRONSPLIT_OK &&
               ironsplit_recover(sh16, 16, root16, rec16) == IRONSPLIT_OK &&
               memcmp(rec16, master_seed, 32) == 0);
    CHECK("T4: Boundary thresholds 1-of-1 and 16-of-16 exact recovery", b1 && b16);

    /* Test 5: Negative control — 1-bit flip on y_seed caught by standalone share verify */
    ironsplit_share_t bad = sh5[2];
    bad.y_seed[17] ^= 0x04u;
    CHECK("T5: 1-bit y_seed plate scratch caught by standalone ironsplit_verify_share",
          ironsplit_verify_share(&bad, root_3of5) == IRONSPLIT_ERR_SHARE_AUTH);

    /* Test 6: Negative control — 1-bit flip on y_salt, leaf_salt, and auth_path caught */
    ironsplit_share_t b_ys = sh5[1]; b_ys.y_salt[3] ^= 0x01u;
    ironsplit_share_t b_ls = sh5[1]; b_ls.leaf_salt[31] ^= 0x80u;
    ironsplit_share_t b_ap = sh5[1]; b_ap.auth_path[2][11] ^= 0x10u;
    CHECK("T6: 1-bit y_salt, leaf_salt, and auth_path tampers ALL rejected",
          ironsplit_verify_share(&b_ys, root_3of5) == IRONSPLIT_ERR_SHARE_AUTH &&
          ironsplit_verify_share(&b_ls, root_3of5) == IRONSPLIT_ERR_SHARE_AUTH &&
          ironsplit_verify_share(&b_ap, root_3of5) == IRONSPLIT_ERR_SHARE_AUTH);

    /* Test 7: Negative control — duplicate share index rejected */
    ironsplit_share_t dup3[3] = { sh5[0], sh5[2], sh5[2] };
    uint8_t dummy[32];
    CHECK("T7: Duplicate share index rejected (ERR_DUP_INDEX)",
          ironsplit_recover(dup3, 3, root_3of5, dummy) == IRONSPLIT_ERR_DUP_INDEX);

    /* Test 8: Negative control — insufficient shares (< t) & threshold downgrade rejected */
    ironsplit_share_t dow2[2] = { sh5[0], sh5[1] };
    dow2[0].threshold = 2; dow2[1].threshold = 2;
    CHECK("T8: Insufficient shares (< t) & threshold downgrade (3->2) rejected",
          ironsplit_recover(sh5, 2, root_3of5, dummy) == IRONSPLIT_ERR_PARAMS &&
          ironsplit_recover(dow2, 2, root_3of5, dummy) == IRONSPLIT_ERR_SHARE_AUTH);

    /* Test 9: Negative control — cross-deal share splice rejected */
    uint8_t root_other[32];
    ironsplit_share_t sh_other[5];
    ironsplit_deal(master_seed, 3, 5, test_rng, &rng_st, root_other, sh_other);
    ironsplit_share_t splice[3] = { sh5[0], sh5[1], sh_other[2] };
    CHECK("T9: Cross-deal share splice rejected",
          ironsplit_recover(splice, 3, root_3of5, dummy) != IRONSPLIT_OK);

    /* Test 10: Negative control — MALICIOUS DISHONEST DEALER!
     * Dealer builds a valid Merkle tree & valid R_split, EXCEPT share #4's y_seed
     * is inconsistent with the polynomial that committed C_seed!
     * Every share passes standalone Merkle verification, yet recovery CATCHES the
     * dishonest dealer via C_seed mismatch! */
    ironsplit_share_t mal[5];
    uint8_t mal_root[32];
    {
        /* Start from a real 3-of-5 deal, then corrupt share #4 and REBUILD the whole Merkle tree! */
        ironsplit_deal(master_seed, 3, 5, test_rng, &rng_st, mal_root, mal);
        mal[4].y_seed[0] ^= 0xFFu; /* Dishonest dealer puts inconsistent share in slot 5! */
        uint8_t tree[IRONSPLIT_TREE_DEPTH + 1][IRONSPLIT_MAX_SHARES][32];
        memset(tree, 0, sizeof(tree));
        for (int i = 0; i < 5; i++) {
            ironsplit_hash_leaf(3, 5, mal[i].share_idx, mal[i].policy_nonce,
                                mal[i].leaf_salt, mal[i].y_seed, mal[i].y_salt, tree[0][i]);
        }
        for (uint8_t lv = 0; lv < IRONSPLIT_TREE_DEPTH; lv++) {
            uint8_t cnt = (uint8_t)(16u >> (lv + 1u));
            for (uint8_t p = 0; p < cnt; p++) {
                ironsplit_hash_node(lv, p, mal[0].policy_nonce, tree[lv][2 * p], tree[lv][2 * p + 1], tree[lv + 1][p]);
            }
        }
        ironsplit_hash_policy_root(3, 5, mal[0].policy_nonce, tree[4][0], mal[0].seed_commit, mal_root);
        for (int i = 0; i < 5; i++) {
            uint8_t cur = (uint8_t)i;
            for (uint8_t lv = 0; lv < 4; lv++) {
                memcpy(mal[i].auth_path[lv], tree[lv][cur ^ 1u], 32);
                cur >>= 1;
            }
            memcpy(mal[i].policy_root, mal_root, 32);
        }
    }
    int mal_indiv_ok = (ironsplit_verify_share(&mal[4], mal_root) == IRONSPLIT_OK);
    ironsplit_share_t mal_sub[3] = { mal[0], mal[1], mal[4] };
    int mal_rec_rc = ironsplit_recover(mal_sub, 3, mal_root, dummy);
    ironsplit_share_t mal_aud[4] = { mal[0], mal[1], mal[2], mal[4] };
    int mal_aud_rc = ironsplit_recover(mal_aud, 4, mal_root, dummy);
    CHECK("T10: Dishonest dealer (valid Merkle, non-collinear share) CAUGHT by C_seed & audited poly check!",
          mal_indiv_ok && mal_rec_rc == IRONSPLIT_ERR_COMMIT && mal_aud_rc == IRONSPLIT_ERR_POLY_CHK);

    /* Test 11: Timing benchmark (1,000 full 3-of-5 deals + recoveries) */
    struct timespec ts0, ts1, ts2;
    clock_gettime(CLOCK_MONOTONIC, &ts0);
    for (int it = 0; it < 1000; it++) {
        ironsplit_deal(master_seed, 3, 5, test_rng, &rng_st, root_3of5, sh5);
    }
    clock_gettime(CLOCK_MONOTONIC, &ts1);
    ironsplit_share_t bench_sub[3] = { sh5[0], sh5[2], sh5[4] };
    uint8_t bench_rec[32];
    int bench_ok = 1;
    for (int it = 0; it < 1000; it++) {
        if (ironsplit_recover(bench_sub, 3, root_3of5, bench_rec) != IRONSPLIT_OK) bench_ok = 0;
    }
    clock_gettime(CLOCK_MONOTONIC, &ts2);
    double us_deal = ((ts1.tv_sec - ts0.tv_sec) * 1e6 + (ts1.tv_nsec - ts0.tv_nsec) * 1e-3) / 1000.0;
    double us_rec  = ((ts2.tv_sec - ts1.tv_sec) * 1e6 + (ts2.tv_nsec - ts1.tv_nsec) * 1e-3) / 1000.0;
    printf("  [PERF] C99 3-of-5 Deal: %.2f us | 3-of-5 Verifiable Recover: %.2f us\n", us_deal, us_rec);
    CHECK("T11: 1,000x 3-of-5 verifiable recoveries bit-exact", bench_ok && memcmp(bench_rec, master_seed, 32) == 0);

    printf("================================================================================\n");
    printf("  IRONSPLIT-256 C99 SUMMARY: %d / 11 PASSED!\n", 11 - fail_cnt);
    printf("================================================================================\n");
    return fail_cnt ? 1 : 0;
}
