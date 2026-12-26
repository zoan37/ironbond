/*
 * IronSign-256 Constant-Time C99 Test & Benchmark Suite
 * Compile: gcc -O3 -Wall -Wextra -Werror sw/ironsign256_test.c -o /tmp/ironsign256_test
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "ironsign256.h"

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e3 + (double)ts.tv_nsec * 1e-6;
}

int main(void) {
    const unsigned TREE_H = 5u; /* 32 leaves for crisp CPU test + benchmark */
    const uint32_t N_LEAVES = 1u << TREE_H;
    uint8_t *nodes = (uint8_t *)malloc((size_t)(2u * N_LEAVES) * 32u);
    if (!nodes) return 1;

    uint8_t sk_seed[32], pub_seed[32];
    for (unsigned i = 0; i < 32u; i++) {
        sk_seed[i]  = (uint8_t)(0xA0u + i);
        pub_seed[i] = (uint8_t)(0x50u + i);
    }

    ironsign_ctx_t ctx;
    uint8_t pk[IRONSIGN_PK_BYTES];
    double t0 = now_ms();
    ironsign_keygen(&ctx, pk, sk_seed, pub_seed, TREE_H, nodes);
    double t_kg = now_ms() - t0;

    printf("============================================================================\n");
    printf("  IronSign-256 (IronPerm-640 + Constant-Sum IronOTS w=256 L=34 S=4335) TEST\n");
    printf("============================================================================\n");
    printf("  Keygen (H=%u, %u leaves): %.2f ms | PK=64 B | Root=", TREE_H, N_LEAVES, t_kg);
    for (int i = 0; i < 8; i++) printf("%02x", pk[i]);
    printf("...\n");
    printf("  Signature size @ H=%u: %zu B  (@ H=16 / 65,536 sigs: %zu B!)\n",
           TREE_H, ironsign_sig_bytes(TREE_H), ironsign_sig_bytes(16u));

    int pass = 0, total = 0;
    size_t sig_sz = ironsign_sig_bytes(TREE_H);
    uint8_t *sig = (uint8_t *)malloc(sig_sz);
    if (!sig) return 1;

    /* Test 1: Sign & Verify 16 consecutive monotonic transactions */
    total++;
    double t_sign_sum = 0.0, t_ver_sum = 0.0;
    uint64_t grind_sum = 0;
    int all_ok = 1;
    for (unsigned i = 0; i < 16u; i++) {
        char msg[64];
        snprintf(msg, sizeof(msg), "IronBond PQ TX #%u -> bc1q_postquantum_vault", i);
        uint32_t gr = 0;
        double ts0 = now_ms();
        int rc_s = ironsign_sign(&ctx, sig, (const uint8_t *)msg, strlen(msg), 1, &gr);
        t_sign_sum += now_ms() - ts0;
        grind_sum += gr;

        double tv0 = now_ms();
        int rc_v = ironsign_verify(pk, sig, sig_sz, TREE_H, (const uint8_t *)msg, strlen(msg));
        t_ver_sum += now_ms() - tv0;

        if (rc_s != 0 || rc_v != 0 || is256_load_le32(sig) != i) all_ok = 0;
    }
    printf("  [%s] Test 1: 16/16 monotonic Sign+Verify (avg sign=%.2f ms, ver=%.2f ms, grind=%.0f)\n",
           all_ok ? "PASS" : "FAIL", t_sign_sum / 16.0, t_ver_sum / 16.0, (double)grind_sum / 16.0);
    if (all_ok) pass++;

    /* Keep last valid msg + sig (#15) for negative tamper tests */
    const char *last_msg = "IronBond PQ TX #15 -> bc1q_postquantum_vault";
    size_t last_len = strlen(last_msg);

    /* Test 2: Message 1-bit tamper rejected */
    total++;
    char bad_msg[64];
    strcpy(bad_msg, last_msg);
    bad_msg[10] ^= 0x01;
    int ok2 = (ironsign_verify(pk, sig, sig_sz, TREE_H, (const uint8_t *)bad_msg, last_len) != 0);
    printf("  [%s] Test 2: 1-bit message tamper rejected\n", ok2 ? "PASS" : "FAIL");
    if (ok2) pass++;

    /* Test 3: Signature OTS byte tamper rejected */
    total++;
    sig[40 + 17 * 32 + 5] ^= 0x80;
    int ok3 = (ironsign_verify(pk, sig, sig_sz, TREE_H, (const uint8_t *)last_msg, last_len) != 0);
    sig[40 + 17 * 32 + 5] ^= 0x80;
    printf("  [%s] Test 3: 1-bit IronOTS chain tamper rejected\n", ok3 ? "PASS" : "FAIL");
    if (ok3) pass++;

    /* Test 4: Merkle auth path tamper rejected */
    total++;
    sig[40 + IRONSIGN_OTS_BYTES + 12] ^= 0x04;
    int ok4 = (ironsign_verify(pk, sig, sig_sz, TREE_H, (const uint8_t *)last_msg, last_len) != 0);
    sig[40 + IRONSIGN_OTS_BYTES + 12] ^= 0x04;
    printf("  [%s] Test 4: 1-bit Merkle auth-path tamper rejected\n", ok4 ? "PASS" : "FAIL");
    if (ok4) pass++;

    /* Test 5: Grind counter tamper (breaks constant-sum antichain!) rejected */
    total++;
    sig[36] ^= 0x01;
    int ok5 = (ironsign_verify(pk, sig, sig_sz, TREE_H, (const uint8_t *)last_msg, last_len) != 0);
    sig[36] ^= 0x01;
    printf("  [%s] Test 5: Grind counter / constant-sum violation rejected\n", ok5 ? "PASS" : "FAIL");
    if (ok5) pass++;

    /* Test 6: Salt tamper rejected */
    total++;
    sig[10] ^= 0x02;
    int ok6 = (ironsign_verify(pk, sig, sig_sz, TREE_H, (const uint8_t *)last_msg, last_len) != 0);
    sig[10] ^= 0x02;
    printf("  [%s] Test 6: Per-signature salt tamper rejected\n", ok6 ? "PASS" : "FAIL");
    if (ok6) pass++;

    /* Test 7: Leaf index spoof rejected */
    total++;
    sig[0] ^= 0x01;
    int ok7 = (ironsign_verify(pk, sig, sig_sz, TREE_H, (const uint8_t *)last_msg, last_len) != 0);
    sig[0] ^= 0x01;
    printf("  [%s] Test 7: Leaf index spoof rejected\n", ok7 ? "PASS" : "FAIL");
    if (ok7) pass++;

    /* Test 8: Fail-closed ReRAM Write-Before-Sign refusal on brownout/write error */
    total++;
    uint32_t before_nvm = ctx.nvm_idx;
    int rc_fail = ironsign_sign(&ctx, sig, (const uint8_t *)last_msg, last_len, 0, NULL);
    int ok8 = (rc_fail != 0 && ctx.nvm_idx == before_nvm);
    printf("  [%s] Test 8: ReRAM Write-Before-Sign brownout fails closed (nvm_idx unchanged=%u)\n",
           ok8 ? "PASS" : "FAIL", ctx.nvm_idx);
    if (ok8) pass++;

    /* Test 9: Exhaust remaining leaves -> 33rd signature MUST fail closed! */
    total++;
    int rem_ok = 1;
    for (unsigned i = 16u; i < N_LEAVES; i++) {
        if (ironsign_sign(&ctx, sig, (const uint8_t *)last_msg, last_len, 1, NULL) != 0) rem_ok = 0;
    }
    int rc_over = ironsign_sign(&ctx, sig, (const uint8_t *)last_msg, last_len, 1, NULL);
    int ok9 = (rem_ok && rc_over != 0 && ctx.nvm_idx == N_LEAVES);
    printf("  [%s] Test 9: Key exhaustion fails closed at leaf %u/%u (zero leaf reuse!)\n",
           ok9 ? "PASS" : "FAIL", ctx.nvm_idx, N_LEAVES);
    if (ok9) pass++;

    /* Test 10: Wrong public key rejected */
    total++;
    pk[0] ^= 0x01;
    int ok10 = (ironsign_verify(pk, sig, sig_sz, TREE_H, (const uint8_t *)last_msg, last_len) != 0);
    pk[0] ^= 0x01;
    printf("  [%s] Test 10: Wrong public key rejected\n", ok10 ? "PASS" : "FAIL");
    if (ok10) pass++;

    /* Test 11: AirGap-16 zero-collision recovery generations under the EXACT SAME 64B PK! */
    total++;
    int ok11 = 1;
    uint32_t seen_leaves[32] = {0};
    for (uint32_t gen = 0; gen < 4u; gen++) {
        /* 4 recovery generations x 8 leaves each = 32 leaves in H=5 tree */
        if (ironsign_airgap_select(&ctx, 2u, gen) != 0) ok11 = 0;
        for (uint32_t k = 0; k < 8u; k++) {
            if (ironsign_sign(&ctx, sig, (const uint8_t *)last_msg, last_len, 1, NULL) != 0) ok11 = 0;
            uint32_t lf = is256_load_le32(sig);
            if (lf >= N_LEAVES || seen_leaves[lf]) ok11 = 0;
            seen_leaves[lf] = 1u;
            if (ironsign_verify(pk, sig, sig_sz, TREE_H, (const uint8_t *)last_msg, last_len) != 0) ok11 = 0;
        }
        /* 9th sign in same generation MUST fail closed before crossing into gen+1! */
        if (ironsign_sign(&ctx, sig, (const uint8_t *)last_msg, last_len, 1, NULL) == 0) ok11 = 0;
    }
    printf("  [%s] Test 11: AirGap recovery generations (4x8 disjoint subtrees, same 64B PK, fail-closed boundary)\n",
           ok11 ? "PASS" : "FAIL");
    if (ok11) pass++;

    printf("============================================================================\n");
    printf("  IRONSIGN-256 C99 RESULT: %d / %d PASSED!\n", pass, total);
    printf("============================================================================\n");

    free(sig);
    free(nodes);
    return (pass == total) ? 0 : 1;
}
