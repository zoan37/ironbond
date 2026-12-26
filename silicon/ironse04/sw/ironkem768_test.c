/*
 * IronKEM-768 C99 Test Suite + Live IronKEM-768 -> IronLink-512 Full Handshake!
 * Build: gcc -O3 -std=c99 -Wall -Wextra -Werror ironkem768_test.c -o ironkem768_test
 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "ironkem768.h"
#include "ironlink512.h"

static void prng_bytes(uint64_t *st, uint8_t *out, size_t n) {
    for (size_t i = 0; i < n; i++) {
        *st += 0x9E3779B97F4A7C15ULL;
        uint64_t z = *st;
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
    printf("  IronKEM-768: NIST-L3 Module-LWE KEM Powered by IronPerm-640 v2 (C99 Suite)\n");
    printf("  PK: %u B | CT: %u B | Shared Secret: %u B | IND-CCA2 Implicit Rejection\n",
           IRONKEM_PK_BYTES, IRONKEM_CT_BYTES, IRONKEM_SS_BYTES);
    printf("================================================================================\n");

    uint64_t rng = 0xCAFEBABE00768001ULL;

    /* T1: Exact NTT / InvNTT roundtrip & schoolbook negacyclic convolution parity! */
    int ntt_ok = 1;
    ikem_poly_t a, b, a_ntt, b_ntt, c_ntt;
    int32_t c_ref[256];
    memset(c_ref, 0, sizeof(c_ref));
    for (int i = 0; i < 256; i++) {
        uint8_t r2[2]; prng_bytes(&rng, r2, 2);
        a.c[i] = (int16_t)(((int)r2[0] * 13) % IRONKEM_Q);
        b.c[i] = (int16_t)(((int)r2[1] * 17) % IRONKEM_Q);
    }
    for (int i = 0; i < 256; i++) {
        for (int j = 0; j < 256; j++) {
            int32_t prod = (int32_t)a.c[i] * (int32_t)b.c[j];
            if (i + j < 256) c_ref[i + j] += prod;
            else             c_ref[i + j - 256] -= prod;
        }
    }
    a_ntt = a; b_ntt = b;
    ikem_ntt(a_ntt.c); ikem_ntt(b_ntt.c);
    memset(&c_ntt, 0, sizeof(c_ntt));
    ikem_poly_basemul_acc(&c_ntt, &a_ntt, &b_ntt);
    ikem_invntt(c_ntt.c);
    for (int i = 0; i < 256; i++) {
        int32_t want = ((c_ref[i] % IRONKEM_Q) + IRONKEM_Q) % IRONKEM_Q;
        int32_t got  = ikem_to_canon(c_ntt.c[i]);
        if (want != got) { ntt_ok = 0; break; }
    }
    CHECK("T1: Exact NTT x InvNTT matches schoolbook Z_3329[X]/(X^256+1) product bit-for-bit!", ntt_ok);

    /* T2: 100 randomized IronKEM-768 Keygen -> Encaps -> Decaps handshakes! */
    int kem_ok = 1;
    uint8_t pk[IRONKEM_PK_BYTES], sk[IRONKEM_SK_BYTES], ct[IRONKEM_CT_BYTES];
    uint8_t ss_enc[32], ss_dec[32], coins64[64], rand_m[32];
    for (int t = 0; t < 100; t++) {
        prng_bytes(&rng, coins64, 64);
        prng_bytes(&rng, rand_m, 32);
        ironkem768_keygen(pk, sk, coins64);
        ironkem768_encaps(ct, ss_enc, pk, rand_m);
        ironkem768_decaps(ss_dec, ct, sk);
        if (memcmp(ss_enc, ss_dec, 32) != 0) kem_ok = 0;
    }
    CHECK("T2: 100 / 100 randomized IronKEM-768 Keygen/Encaps/Decaps exact shared secret!", kem_ok);

    /* T3: IND-CCA2 Negative Control — 1-bit ciphertext tamper -> deterministic implicit rejection! */
    uint8_t bad_ct[IRONKEM_CT_BYTES], ss_bad1[32], ss_bad2[32];
    memcpy(bad_ct, ct, IRONKEM_CT_BYTES);
    bad_ct[512] ^= 0x01u;
    ironkem768_decaps(ss_bad1, bad_ct, sk);
    ironkem768_decaps(ss_bad2, bad_ct, sk);
    CHECK("T3: 1-bit CT tamper triggers deterministic pseudorandom IND-CCA2 implicit rejection",
          memcmp(ss_bad1, ss_enc, 32) != 0 && memcmp(ss_bad1, ss_bad2, 32) == 0);

    /* T4: IND-CCA2 Negative Control — 1-bit v-component tamper & wrong SK rejected */
    uint8_t bad_ct_v[IRONKEM_CT_BYTES], ss_badv[32], pk2[IRONKEM_PK_BYTES], sk2[IRONKEM_SK_BYTES], ss_wsk[32];
    memcpy(bad_ct_v, ct, IRONKEM_CT_BYTES); bad_ct_v[1087] ^= 0x80u;
    ironkem768_decaps(ss_badv, bad_ct_v, sk);
    prng_bytes(&rng, coins64, 64);
    ironkem768_keygen(pk2, sk2, coins64);
    ironkem768_decaps(ss_wsk, ct, sk2);
    CHECK("T4: 1-bit v-component tamper & wrong secret key BOTH produce unrelated keys",
          memcmp(ss_badv, ss_enc, 32) != 0 && memcmp(ss_wsk, ss_enc, 32) != 0);

    /* T5: LIVE FULL-STACK INTEGRATION — IronKEM-768 Handshake -> IronLink-512 Encrypted Session! */
    uint8_t chip_pk[IRONKEM_PK_BYTES], chip_sk[IRONKEM_SK_BYTES], hs_ct[IRONKEM_CT_BYTES];
    uint8_t host_ss[32], chip_ss[32];
    prng_bytes(&rng, coins64, 64);
    prng_bytes(&rng, rand_m, 32);
    ironkem768_keygen(chip_pk, chip_sk, coins64);
    ironkem768_encaps(hs_ct, host_ss, chip_pk, rand_m);
    ironkem768_decaps(chip_ss, hs_ct, chip_sk);

    ironlink_session_t host_ch, chip_ch;
    ironlink_session_init(&host_ch, host_ss, 0xCAFE04ULL, 1);
    ironlink_session_init(&chip_ch, chip_ss, 0xCAFE04ULL, 0);

    const uint8_t cmd[] = "SIGN_TX_IRONSE04_ED4:0xdeadbeef";
    uint8_t pkt_ct[64], pkt_tag[32], pkt_dec[64];
    uint64_t seq = 0;
    ironlink_session_send(&host_ch, NULL, 0, cmd, sizeof(cmd), &seq, pkt_ct, pkt_tag);
    int rx_rc = ironlink_session_recv(&chip_ch, seq, NULL, 0, pkt_ct, sizeof(cmd), pkt_tag, pkt_dec);
    CHECK("T5: LIVE IronKEM-768 PQ Handshake -> IronLink-512 Forward-Secret Host<->Chip Channel PASS!",
          memcmp(host_ss, chip_ss, 32) == 0 && rx_rc == IRONLINK_OK && memcmp(pkt_dec, cmd, sizeof(cmd)) == 0);

    /* T6: Performance Benchmark (1,000 full Keygen / Encaps / Decaps cycles) */
    struct timespec t0, t1, t2, t3;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (int i = 0; i < 1000; i++) ironkem768_keygen(pk, sk, coins64);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    for (int i = 0; i < 1000; i++) ironkem768_encaps(ct, ss_enc, pk, rand_m);
    clock_gettime(CLOCK_MONOTONIC, &t2);
    for (int i = 0; i < 1000; i++) ironkem768_decaps(ss_dec, ct, sk);
    clock_gettime(CLOCK_MONOTONIC, &t3);
    double us_kg  = ((t1.tv_sec - t0.tv_sec) * 1e6 + (t1.tv_nsec - t0.tv_nsec) * 1e-3) / 1000.0;
    double us_enc = ((t2.tv_sec - t1.tv_sec) * 1e6 + (t2.tv_nsec - t1.tv_nsec) * 1e-3) / 1000.0;
    double us_dec = ((t3.tv_sec - t2.tv_sec) * 1e6 + (t3.tv_nsec - t2.tv_nsec) * 1e-3) / 1000.0;
    printf("  [PERF] C99 Single-Core IronKEM-768: Keygen %.1f us | Encaps %.1f us | Decaps %.1f us\n",
           us_kg, us_enc, us_dec);
    CHECK("T6: 1,000x Keygen/Encaps/Decaps benchmark verified", memcmp(ss_enc, ss_dec, 32) == 0);

    printf("================================================================================\n");
    printf("  IRONKEM-768 C99 SUMMARY: %d / 6 PASSED!\n", 6 - fail_cnt);
    printf("================================================================================\n");
    return fail_cnt ? 1 : 0;
}
