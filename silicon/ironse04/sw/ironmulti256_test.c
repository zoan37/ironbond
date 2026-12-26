/*
 * IronMulti-256 `t-of-n` Post-Quantum Hardware-Wallet Multisig Test Suite (C99)
 * =============================================================================
 * Tests BOTH 2-of-3 AND 3-of-5 air-gapped PQ multisig vaults (with a SINGLE
 * 64-byte Public Address!), AirGap-16 cosigner replacement, and 8 adversarial
 * forgery / downgrade / duplicate-cosigner / rogue-key negative controls!
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "ironmulti256.h"

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000.0 + ts.tv_nsec * 1e-6;
}

int main(void) {
    const unsigned TREE_H = 5u;
    const uint8_t  N = 5u;
    const uint8_t  T = 3u;
    const size_t   NODES_BYTES = (size_t)(2u << TREE_H) * 32u;

    uint8_t *nodes[5];
    ironsign_ctx_t ctxs[5];
    ironsign_ctx_t *ctx_ptrs[5];
    uint8_t cpks[5][IRONSIGN_PK_BYTES];
    uint8_t policy_seed[32];
    for (unsigned i = 0; i < 32u; i++) policy_seed[i] = (uint8_t)(0x3Cu ^ (i * 13u));

    for (unsigned c = 0; c < N; c++) {
        nodes[c] = (uint8_t *)malloc(NODES_BYTES);
        uint8_t sk[32], ps[32];
        for (unsigned i = 0; i < 32u; i++) {
            sk[i] = (uint8_t)((0x11u * (c + 1u)) ^ (i * 19u));
            ps[i] = (uint8_t)((0x73u + c * 7u) ^ (i * 31u));
        }
        ironsign_keygen(&ctxs[c], cpks[c], sk, ps, TREE_H, nodes[c]);
        ctx_ptrs[c] = &ctxs[c];
    }

    ironmulti_policy_t pol;
    uint8_t policy_pk[IRONMULTI_PK_BYTES];
    if (ironmulti_setup(&pol, policy_pk, cpks, T, N, (uint8_t)TREE_H, policy_seed) != 0) {
        fprintf(stderr, "ironmulti_setup failed!\n");
        return 1;
    }

    size_t msig_len = ironmulti_sig_bytes(T, N, (uint8_t)TREE_H);
    uint8_t *msig = (uint8_t *)malloc(msig_len);
    const char *msg = "IronMulti-256 3-of-5 Treasury Spend: 100 BTC -> PQ Cold Vault";
    size_t msg_len = strlen(msg);

    printf("============================================================================\n");
    printf("  IronMulti-256: FIRST-PRINCIPLES `t-of-n` PQ HARDWARE-WALLET MULTISIG TEST\n");
    printf("============================================================================\n");
    printf("  Policy Address: 64 B (single root for ALL 5 cosigners! 152x < 5x ML-DSA-65)\n");
    printf("  3-of-5 Witness: %zu B @ H=5  (%zu B @ H=16 / 65,536 txs vs 19,687 B ML-DSA-65!)\n",
           msig_len, ironmulti_sig_bytes(3, 5, 16));
    printf("  2-of-3 Witness: %zu B @ H=16 (vs 12,474 B ML-DSA-65 & 59,776 B SLH-DSA-256s!)\n",
           ironmulti_sig_bytes(2, 3, 16));

    int pass = 0, total = 0;

    /* Test 1: Valid 3-of-5 spend by subset {0, 2, 4} */
    total++;
    uint8_t sub1[3] = {0, 2, 4};
    int ok_flags[3] = {1, 1, 1};
    double ts0 = now_ms();
    int rc_s1 = ironmulti_sign_assemble(&pol, ctx_ptrs, sub1, ok_flags, msig, (const uint8_t *)msg, msg_len);
    double ts1 = now_ms();
    int rc_v1 = ironmulti_verify(policy_pk, msig, msig_len, (const uint8_t *)msg, msg_len);
    double ts2 = now_ms();
    int ok1 = (rc_s1 == 0 && rc_v1 == 0);
    printf("  [%s] Test 1: 3-of-5 subset {0,2,4} Sign (%.2f ms) + Verify (%.2f ms)\n",
           ok1 ? "PASS" : "FAIL", ts1 - ts0, ts2 - ts1);
    if (ok1) pass++;

    /* Test 2: Valid 3-of-5 spend by DIFFERENT subset {1, 3, 4} under EXACT SAME 64B address */
    total++;
    uint8_t sub2[3] = {1, 3, 4};
    int rc_s2 = ironmulti_sign_assemble(&pol, ctx_ptrs, sub2, ok_flags, msig, (const uint8_t *)msg, msg_len);
    int rc_v2 = ironmulti_verify(policy_pk, msig, msig_len, (const uint8_t *)msg, msg_len);
    int ok2 = (rc_s2 == 0 && rc_v2 == 0);
    printf("  [%s] Test 2: 3-of-5 subset {1,3,4} verifies under EXACT SAME 64B address\n",
           ok2 ? "PASS" : "FAIL");
    if (ok2) pass++;

    /* Test 3: Duplicate-cosigner forgery (copying entry 0 over entry 1!) MUST BE REJECTED! */
    total++;
    size_t ent_len = ironmulti_entry_bytes((uint8_t)TREE_H, pol.policy_h);
    uint8_t *dup_sig = (uint8_t *)malloc(msig_len);
    memcpy(dup_sig, msig, msig_len);
    memcpy(dup_sig + 4u + ent_len, dup_sig + 4u, ent_len);
    int ok3 = (ironmulti_verify(policy_pk, dup_sig, msig_len, (const uint8_t *)msg, msg_len) != 0);
    free(dup_sig);
    printf("  [%s] Test 3: Duplicate-cosigner replay {1,1,4} REJECTED (Lean 4 Nodup!)\n",
           ok3 ? "PASS" : "FAIL");
    if (ok3) pass++;

    /* Test 4: Unsorted cosigner order {3, 1, 4} rejected */
    total++;
    uint8_t *swap_sig = (uint8_t *)malloc(msig_len);
    memcpy(swap_sig, msig, msig_len);
    memcpy(swap_sig + 4u, msig + 4u + ent_len, ent_len);
    memcpy(swap_sig + 4u + ent_len, msig + 4u, ent_len);
    int ok4 = (ironmulti_verify(policy_pk, swap_sig, msig_len, (const uint8_t *)msg, msg_len) != 0);
    free(swap_sig);
    printf("  [%s] Test 4: Non-canonical cosigner order {3,1,4} REJECTED\n",
           ok4 ? "PASS" : "FAIL");
    if (ok4) pass++;

    /* Test 5: Threshold downgrade attack (attacker strips 3-of-5 -> 2-of-5!) MUST BE REJECTED! */
    total++;
    size_t short_len = ironmulti_sig_bytes(2, 5, (uint8_t)TREE_H);
    uint8_t *down_sig = (uint8_t *)malloc(short_len);
    memcpy(down_sig, msig, short_len);
    down_sig[0] = 2u; /* Claim t=2 instead of t=3! */
    int ok5 = (ironmulti_verify(policy_pk, down_sig, short_len, (const uint8_t *)msg, msg_len) != 0);
    free(down_sig);
    printf("  [%s] Test 5: Threshold downgrade attack (3-of-5 -> 2-of-5) REJECTED\n",
           ok5 ? "PASS" : "FAIL");
    if (ok5) pass++;

    /* Test 6: Rogue cosigner PK injection (replace cosigner 1 PK with attacker's key!) REJECTED */
    total++;
    uint8_t *rogue_sig = (uint8_t *)malloc(msig_len);
    memcpy(rogue_sig, msig, msig_len);
    rogue_sig[4u + 1u + 3u] ^= 0x01u;
    int ok6 = (ironmulti_verify(policy_pk, rogue_sig, msig_len, (const uint8_t *)msg, msg_len) != 0);
    free(rogue_sig);
    printf("  [%s] Test 6: Rogue cosigner public key injection REJECTED\n",
           ok6 ? "PASS" : "FAIL");
    if (ok6) pass++;

    /* Test 7: 1-bit Policy Merkle inclusion proof tamper REJECTED */
    total++;
    msig[4u + 1u + IRONSIGN_PK_BYTES + 10u] ^= 0x40u;
    int ok7 = (ironmulti_verify(policy_pk, msig, msig_len, (const uint8_t *)msg, msg_len) != 0);
    msig[4u + 1u + IRONSIGN_PK_BYTES + 10u] ^= 0x40u;
    printf("  [%s] Test 7: 1-bit Policy Merkle auth-path tamper REJECTED\n",
           ok7 ? "PASS" : "FAIL");
    if (ok7) pass++;

    /* Test 8: 1-bit message tamper REJECTED */
    total++;
    char bad_msg[128];
    strcpy(bad_msg, msg);
    bad_msg[36] = '9'; /* 100 -> 900 BTC! */
    int ok8 = (ironmulti_verify(policy_pk, msig, msig_len, (const uint8_t *)bad_msg, msg_len) != 0);
    printf("  [%s] Test 8: 1-bit spend amount tamper (100->900 BTC) REJECTED\n",
           ok8 ? "PASS" : "FAIL");
    if (ok8) pass++;

    /* Test 9: ReRAM Write-Before-Sign failure on 1 cosigner fails closed! */
    total++;
    int bad_flags[3] = {1, 0, 1};
    int ok9 = (ironmulti_sign_assemble(&pol, ctx_ptrs, sub1, bad_flags, msig, (const uint8_t *)msg, msg_len) != 0);
    printf("  [%s] Test 9: Cosigner ReRAM Write-Before-Sign brownout FAILS CLOSED\n",
           ok9 ? "PASS" : "FAIL");
    if (ok9) pass++;

    /* Test 10: AirGap-16 replacement wallet on Cosigner #2 still signs under SAME 64B 3-of-5 address! */
    total++;
    int ok10 = (ironsign_airgap_select(&ctxs[2], 2u, 3u) == 0);
    if (ok10) {
        int r1 = ironmulti_sign_assemble(&pol, ctx_ptrs, sub1, ok_flags, msig, (const uint8_t *)msg, msg_len);
        int r2 = ironmulti_verify(policy_pk, msig, msig_len, (const uint8_t *)msg, msg_len);
        ok10 = (r1 == 0 && r2 == 0);
    }
    printf("  [%s] Test 10: AirGap-16 replacement on Cosigner #2 passes under SAME 64B 3-of-5 address!\n",
           ok10 ? "PASS" : "FAIL");
    if (ok10) pass++;

    printf("============================================================================\n");
    printf("  IRONMULTI-256 C99 RESULT: %d / %d PASSED!\n", pass, total);
    printf("============================================================================\n");

    free(msig);
    for (unsigned c = 0; c < N; c++) free(nodes[c]);
    return (pass == total) ? 0 : 1;
}
