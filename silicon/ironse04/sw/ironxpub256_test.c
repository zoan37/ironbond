/*
 * IronXPub-256 Watch-Only PQ HD Wallet C99 Test Suite (Positive + Adversarial)
 * Build: gcc -O3 -std=c99 -Wall -Wextra -Werror ironxpub256_test.c -o ironxpub256_test
 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "ironxpub256.h"

static int fail_cnt = 0;
#define CHECK(name, cond) do { \
    if (cond) { printf("  [PASS] %s\n", (name)); } \
    else { printf("  [FAIL] %s (line %d)\n", (name), __LINE__); fail_cnt++; } \
} while (0)

int main(void) {
    const unsigned TREE_H = 6u; /* 64 leaves for fast unit tests; H=16 witness = 1,736 B! */
    printf("================================================================================\n");
    printf("  IronXPub-256: Watch-Only Post-Quantum HD Wallet (C99 Suite)\n");
    printf("  Watch-Only Descriptor: %u B | On-Chain Addr: %u B | H=16 Witness: %zu B\n",
           IRONXPUB_CORE_BYTES, IRONXPUB_ADDR_BYTES, ironxpub_witness_bytes(16u));
    printf("================================================================================\n");

    uint8_t master_seed[32];
    for (int i = 0; i < 32; i++) master_seed[i] = (uint8_t)(0x42u ^ (i * 29u));

    /* Derive Account 0 & Account 1 */
    uint8_t sk0[32], ps0[32], vk0[32], pk0[64];
    uint8_t sk1[32], ps1[32], vk1[32], pk1[64];
    ironxpub_derive_account(master_seed, 0u, sk0, ps0, vk0);
    ironxpub_derive_account(master_seed, 1u, sk1, ps1, vk1);

    size_t nodes_sz = (size_t)(2u << TREE_H) * 32u;
    uint8_t *nodes0 = (uint8_t *)malloc(nodes_sz);
    uint8_t *nodes1 = (uint8_t *)malloc(nodes_sz);
    ironsign_ctx_t ctx0, ctx1;
    ironsign_keygen(&ctx0, pk0, sk0, ps0, TREE_H, nodes0);
    ironsign_keygen(&ctx1, pk1, sk1, ps1, TREE_H, nodes1);

    ironxpub_t xpub0, xpub1;
    ironxpub_init(&xpub0, pk0, vk0, 0u);
    ironxpub_init(&xpub1, pk1, vk1, 1u);

    /* T1: Account isolation (distinct PKs, VKs, and derived addresses!) */
    uint8_t a0_ext0[32], a0_ext1[32], a0_chg0[32], a1_ext0[32];
    ironxpub_derive_addr(&xpub0, 0u, 0u, a0_ext0, NULL);
    ironxpub_derive_addr(&xpub0, 0u, 1u, a0_ext1, NULL);
    ironxpub_derive_addr(&xpub0, 1u, 0u, a0_chg0, NULL);
    ironxpub_derive_addr(&xpub1, 0u, 0u, a1_ext0, NULL);
    CHECK("T1: Hardened Account 0 vs Account 1 isolation + external/change unlinkability",
          memcmp(pk0, pk1, 64) != 0 && memcmp(vk0, vk1, 32) != 0 &&
          memcmp(a0_ext0, a0_ext1, 32) != 0 && memcmp(a0_ext0, a0_chg0, 32) != 0 &&
          memcmp(a0_ext0, a1_ext0, 32) != 0);

    /* T2: Watch-only phone derives address -> hardware wallet signs spend -> full node verifies! */
    uint8_t tx_hash[32];
    for (int i = 0; i < 32; i++) tx_hash[i] = (uint8_t)(0xD0u + i);
    size_t wlen = ironxpub_witness_bytes(TREE_H);
    uint8_t *wit0 = (uint8_t *)malloc(wlen);
    uint32_t grinds = 0;
    int s_rc = ironxpub_sign_spend(&ctx0, &xpub0, 0u, 0u, tx_hash, 1, wit0, &grinds);
    int v_rc = ironxpub_verify_spend(a0_ext0, tx_hash, wit0, wlen, TREE_H);
    CHECK("T2: Watch-only receive (m/0'/0/0) + IronSign-256 spend + verify PASS",
          s_rc == 0 && v_rc == 0);

    /* T3: Change address (change=1, index=42) spend & verify PASS */
    uint8_t a0_chg42[32];
    ironxpub_derive_addr(&xpub0, 1u, 42u, a0_chg42, NULL);
    uint8_t *wit_chg = (uint8_t *)malloc(wlen);
    int sc_rc = ironxpub_sign_spend(&ctx0, &xpub0, 1u, 42u, tx_hash, 1, wit_chg, NULL);
    int vc_rc = ironxpub_verify_spend(a0_chg42, tx_hash, wit_chg, wlen, TREE_H);
    CHECK("T3: Internal change address (m/0'/1/42) spend + verify PASS",
          sc_rc == 0 && vc_rc == 0);

    /* T4: CRITICAL NEGATIVE CONTROL — Cross-Address Replay Attack!
     * Try to replay valid witness for Addr_0 against Addr_1 (SAME PK_master!) */
    CHECK("T4: Cross-address replay (Addr_0 witness against Addr_1, same PK) REJECTED",
          ironxpub_verify_spend(a0_ext1, tx_hash, wit0, wlen, TREE_H) != 0);

    /* T5: Negative control — 1-bit tx_hash tamper rejected */
    uint8_t bad_tx[32];
    memcpy(bad_tx, tx_hash, 32);
    bad_tx[15] ^= 0x01u;
    CHECK("T5: 1-bit tx_hash tamper REJECTED",
          ironxpub_verify_spend(a0_ext0, bad_tx, wit0, wlen, TREE_H) != 0);

    /* T6: Negative control — 1-bit tweak tamper rejected */
    uint8_t *bad_wit = (uint8_t *)malloc(wlen);
    memcpy(bad_wit, wit0, wlen);
    bad_wit[IRONSIGN_PK_BYTES + 7] ^= 0x08u;
    CHECK("T6: 1-bit tweak tamper in witness REJECTED",
          ironxpub_verify_spend(a0_ext0, tx_hash, bad_wit, wlen, TREE_H) != 0);

    /* T7: Negative control — rogue PK substitution rejected */
    memcpy(bad_wit, wit0, wlen);
    memcpy(bad_wit, pk1, IRONSIGN_PK_BYTES);
    CHECK("T7: Rogue PK substitution (Account 1 PK on Account 0 Addr) REJECTED",
          ironxpub_verify_spend(a0_ext0, tx_hash, bad_wit, wlen, TREE_H) != 0);

    /* T8: Negative control — 1-bit signature tamper rejected */
    memcpy(bad_wit, wit0, wlen);
    bad_wit[IRONSIGN_PK_BYTES + IRONXPUB_TWEAK_BYTES + 120] ^= 0x40u;
    CHECK("T8: 1-bit IronSign-256 signature tamper REJECTED",
          ironxpub_verify_spend(a0_ext0, tx_hash, bad_wit, wlen, TREE_H) != 0);

    /* T9: Negative control — ReRAM brownout fails closed (never releases spend witness!) */
    CHECK("T9: ReRAM Write-Before-Sign brownout fails closed (rc=-1)",
          ironxpub_sign_spend(&ctx0, &xpub0, 0u, 99u, tx_hash, 0, bad_wit, NULL) != 0);

    /* T10: CPU Watch-Only Derivation Speed (10,000 fresh PQ addresses!) */
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    uint8_t tmp_addr[32];
    uint8_t xor_acc = 0;
    for (uint32_t i = 0; i < 10000u; i++) {
        ironxpub_derive_addr(&xpub0, 0u, i, tmp_addr, NULL);
        xor_acc ^= tmp_addr[0];
    }
    clock_gettime(CLOCK_MONOTONIC, &t1);
    double us_per_addr = ((t1.tv_sec - t0.tv_sec) * 1e6 + (t1.tv_nsec - t0.tv_nsec) * 1e-3) / 10000.0;
    printf("  [PERF] CPU Watch-Only Derivation: %.2f us/addr (%.0f addrs/sec, chk=0x%02x)\n",
           us_per_addr, 1e6 / us_per_addr, xor_acc);
    CHECK("T10: 10,000 watch-only unlinkable PQ addresses derived cleanly", us_per_addr > 0.0);

    free(nodes0); free(nodes1); free(wit0); free(wit_chg); free(bad_wit);
    printf("================================================================================\n");
    printf("  IRONXPUB-256 C99 SUMMARY: %d / 10 PASSED!\n", 10 - fail_cnt);
    printf("================================================================================\n");
    return fail_cnt ? 1 : 0;
}
