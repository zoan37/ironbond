/*
 * IronStealth-256 End-to-End Post-Quantum Silent Payment Verification Suite
 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include "ironstealth256.h"

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

int main(void) {
    int fails = 0;
    printf("===========================================================================\n");
    printf(" IronStealth-256: Zero-ECC Post-Quantum Silent Payments / Stealth Addresses\n");
    printf("===========================================================================\n");

    uint8_t alice_seed[64], bob_seed[64], alice_pk_spend[32], bob_pk_spend[32];
    for (int i = 0; i < 64; i++) { alice_seed[i] = (uint8_t)(i + 1); bob_seed[i] = (uint8_t)(i + 99); }
    for (int i = 0; i < 32; i++) { alice_pk_spend[i] = (uint8_t)(0xA0 + i); bob_pk_spend[i] = (uint8_t)(0xB0 + i); }

    ironstealth_meta_addr_t alice_meta, bob_meta;
    ironstealth_scan_key_t  alice_scan, bob_scan;
    ironstealth_keygen(alice_seed, alice_pk_spend, &alice_meta, &alice_scan);
    ironstealth_keygen(bob_seed,   bob_pk_spend,   &bob_meta,   &bob_scan);

    /* T1: Two payments to Alice's SAME static meta-address produce completely unlinkable addresses! */
    uint8_t c1[32] = {1,2,3,4}, c2[32] = {5,6,7,8};
    ironstealth_output_t out1, out2;
    ironstealth_send(&alice_meta, c1, 0u, &out1);
    ironstealth_send(&alice_meta, c2, 0u, &out2);
    int unlink_ok = (memcmp(out1.stealth_addr, out2.stealth_addr, 32) != 0) &&
                    (memcmp(out1.ct, out2.ct, IRONKEM_CT_BYTES) != 0);
    printf("[T1] Unlinkable One-Time PQ Addresses from Same Meta-Addr : %s\n", unlink_ok ? "PASS" : "FAIL");
    if (!unlink_ok) fails++;

    /* T2: Watch-Only Scan (Alice finds hers, Bob rejects Alice's!) */
    uint8_t ss1[32], ss2[32], ss_bob[32];
    int s_ok = ironstealth_scan(&alice_scan, &out1, ss1) &&
               ironstealth_scan(&alice_scan, &out2, ss2) &&
               !ironstealth_scan(&bob_scan, &out1, ss_bob);
    printf("[T2] Watch-Only Scan (Alice=MATCH, Bob=REJECT, no SK_spd) : %s\n", s_ok ? "PASS" : "FAIL");
    if (!s_ok) fails++;

    /* T3: Cold Spend Binding Verification + Cross-Output Replay Rejection! */
    uint8_t tx_hash[32] = {0xDE, 0xAD, 0xBE, 0xEF};
    ironstealth_spend_witness_t wit1;
    ironstealth_prepare_spend(&out1, alice_pk_spend, ss1, tx_hash, &wit1);
    int v_ok = ironstealth_verify_spend_binding(&out1, tx_hash, &wit1);
    int replay_rej = !ironstealth_verify_spend_binding(&out2, tx_hash, &wit1); /* replay onto out2 MUST FAIL! */
    uint8_t bad_tx[32]; memcpy(bad_tx, tx_hash, 32); bad_tx[0] ^= 1u;
    int tx_rej = !ironstealth_verify_spend_binding(&out1, bad_tx, &wit1);
    printf("[T3] Cold Spend Binding + Cross-Output Anti-Replay        : %s\n",
           (v_ok && replay_rej && tx_rej) ? "PASS" : "FAIL");
    if (!(v_ok && replay_rej && tx_rej)) fails++;

    /* T4: IND-CCA2 Ciphertext Tamper Rejection */
    ironstealth_output_t bad_out = out1;
    bad_out.ct[10] ^= 0x01u;
    int cca_ok = !ironstealth_scan(&alice_scan, &bad_out, ss_bob);
    printf("[T4] Reject 1-Bit Tamper in Ephemeral IronKEM-768 CT      : %s\n", cca_ok ? "PASS" : "FAIL");
    if (!cca_ok) fails++;

    /* T5: CPU Watch-Only Blockchain Scan Benchmark (200 outputs: 1 match + 199 decoys) */
    ironstealth_output_t block[200];
    for (int i = 0; i < 200; i++) {
        uint8_t coins[32]; memset(coins, (uint8_t)i, 32);
        ironstealth_send((i == 137) ? &alice_meta : &bob_meta, coins, (uint32_t)i, &block[i]);
    }
    int found = -1;
    double t0 = now_ms();
    for (int i = 0; i < 200; i++) {
        if (ironstealth_scan(&alice_scan, &block[i], ss_bob)) found = i;
    }
    double dt = now_ms() - t0;
    printf("[T5] Watch-Only Block Scan (200 PQ outputs -> hit #%d)   : %s (%.2f ms = %.0f tx/s CPU!)\n",
           found, (found == 137) ? "PASS" : "FAIL", dt, 200.0 / (dt / 1000.0));
    if (found != 137) fails++;

    printf("===========================================================================\n");
    printf(" RESULT: %d / 5 PASSED\n", 5 - fails);
    printf("===========================================================================\n");
    return fails ? 1 : 0;
}
