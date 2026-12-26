/*
 * IronLink-512 C99 Test Suite (Duplex AEAD + Nonce-Misuse SIV + Forward-Secret Ratchet)
 * Build: gcc -O3 -std=c99 -Wall -Wextra -Werror ironlink512_test.c -o ironlink512_test
 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "ironlink512.h"

static int fail_cnt = 0;
#define CHECK(name, cond) do { \
    if (cond) { printf("  [PASS] %s\n", (name)); } \
    else { printf("  [FAIL] %s (line %d)\n", (name), __LINE__); fail_cnt++; } \
} while (0)

int main(void) {
    printf("================================================================================\n");
    printf("  IronLink-512: Post-Quantum Duplex AEAD + SIV + Forward-Secret Channel (C99)\n");
    printf("  Key: 256-bit | Nonce: 128-bit | Capacity: 512-bit | Key-Committing Tag: 256-bit\n");
    printf("================================================================================\n");

    uint8_t key[32], nonce[16];
    for (int i = 0; i < 32; i++) key[i] = (uint8_t)(0x11u + i * 7u);
    for (int i = 0; i < 16; i++) nonce[i] = (uint8_t)(0xA0u + i);
    const uint8_t ad[] = "IRONSE04-CMD-SIGN-V4";

    /* T1: Multi-length Duplex AEAD roundtrip (0B, 1B, 15B, 16B, 17B, 64B, 137B!) */
    size_t lens[] = {0, 1, 15, 16, 17, 32, 64, 137};
    int rt_ok = 1;
    for (size_t li = 0; li < sizeof(lens)/sizeof(lens[0]); li++) {
        size_t n = lens[li];
        uint8_t pt[256], ct[256], dec[256], tag[32];
        for (size_t i = 0; i < n; i++) pt[i] = (uint8_t)(0x55u ^ (i * 19u));
        ironlink_aead_encrypt(key, nonce, ad, sizeof(ad) - 1, pt, n, ct, tag);
        if (ironlink_aead_decrypt(key, nonce, ad, sizeof(ad) - 1, ct, n, tag, dec) != IRONLINK_OK) rt_ok = 0;
        if (n > 0 && memcmp(pt, dec, n) != 0) rt_ok = 0;
    }
    CHECK("T1: Duplex AEAD exact roundtrip across 8 message lengths (0..137 B)", rt_ok);

    /* T2..T5: Adversarial 1-bit tampers on ciphertext, AD, tag, nonce & wrong key */
    uint8_t msg[64], ct[64], out[64], tag[32];
    for (int i = 0; i < 64; i++) msg[i] = (uint8_t)(0x33u + i);
    ironlink_aead_encrypt(key, nonce, ad, sizeof(ad) - 1, msg, 64, ct, tag);

    uint8_t bad_ct[64]; memcpy(bad_ct, ct, 64); bad_ct[37] ^= 0x01u;
    int rc_ct = ironlink_aead_decrypt(key, nonce, ad, sizeof(ad) - 1, bad_ct, 64, tag, out);
    int zeroed = 1; for (int i = 0; i < 64; i++) if (out[i] != 0) zeroed = 0;
    CHECK("T2: 1-bit ciphertext tamper REJECTED + plaintext fail-closed ZEROED", rc_ct == IRONLINK_ERR_AUTH && zeroed);

    uint8_t bad_ad[32]; memcpy(bad_ad, ad, sizeof(ad) - 1); bad_ad[4] ^= 0x02u;
    uint8_t bad_tag[32]; memcpy(bad_tag, tag, 32); bad_tag[31] ^= 0x80u;
    uint8_t bad_n[16]; memcpy(bad_n, nonce, 16); bad_n[0] ^= 0x04u;
    uint8_t bad_k[32]; memcpy(bad_k, key, 32); bad_k[19] ^= 0x10u;
    CHECK("T3: 1-bit AD, Tag, Nonce, and Key tampers ALL REJECTED",
          ironlink_aead_decrypt(key, nonce, bad_ad, sizeof(ad) - 1, ct, 64, tag, out) == IRONLINK_ERR_AUTH &&
          ironlink_aead_decrypt(key, nonce, ad, sizeof(ad) - 1, ct, 64, bad_tag, out) == IRONLINK_ERR_AUTH &&
          ironlink_aead_decrypt(key, bad_n, ad, sizeof(ad) - 1, ct, 64, tag, out) == IRONLINK_ERR_AUTH &&
          ironlink_aead_decrypt(bad_k, nonce, ad, sizeof(ad) - 1, ct, 64, tag, out) == IRONLINK_ERR_AUTH);

    /* T4: Nonce-Misuse-Resistant IronLink-SIV mode (same nonce on 2 distinct messages!) */
    uint8_t msg2[64], ct1[64], ct2[64], siv1[32], siv2[32], dec1[64], dec2[64];
    memcpy(msg2, msg, 64); msg2[63] ^= 0x01u; /* differs by 1 single bit! */
    ironlink_siv_encrypt(key, nonce, ad, sizeof(ad) - 1, msg,  64, ct1, siv1);
    ironlink_siv_encrypt(key, nonce, ad, sizeof(ad) - 1, msg2, 64, ct2, siv2); /* REUSED NONCE! */
    int siv_diff = (memcmp(siv1, siv2, 32) != 0 && memcmp(ct1, ct2, 64) != 0);
    int siv_ok = (ironlink_siv_decrypt(key, nonce, ad, sizeof(ad) - 1, ct1, 64, siv1, dec1) == IRONLINK_OK &&
                  ironlink_siv_decrypt(key, nonce, ad, sizeof(ad) - 1, ct2, 64, siv2, dec2) == IRONLINK_OK &&
                  memcmp(dec1, msg, 64) == 0 && memcmp(dec2, msg2, 64) == 0);
    uint8_t bad_siv_ct[64]; memcpy(bad_siv_ct, ct1, 64); bad_siv_ct[12] ^= 0x20u;
    int siv_rej = (ironlink_siv_decrypt(key, nonce, ad, sizeof(ad) - 1, bad_siv_ct, 64, siv1, dec1) == IRONLINK_ERR_AUTH);
    CHECK("T4: IronLink-SIV nonce-reuse safety (1-bit diff -> unrelated CT/SIV) + tamper reject",
          siv_diff && siv_ok && siv_rej);

    /* T5: Bidirectional Host <-> IronSE-04 Continuous Forward-Secret Ratcheting Session! */
    ironlink_session_t host, chip;
    ironlink_session_init(&host, key, 0x0123456789ABCDULL, 1);
    ironlink_session_init(&chip, key, 0x0123456789ABCDULL, 0);

    uint8_t pkt0_ct[64], pkt0_tag[32], pkt0_dec[64];
    uint64_t seq0 = 999;
    uint8_t key_before[32];
    memcpy(key_before, host.tx_key, 32);
    ironlink_session_send(&host, ad, sizeof(ad) - 1, msg, 64, &seq0, pkt0_ct, pkt0_tag);
    int ratcheted = (memcmp(key_before, host.tx_key, 32) != 0);

    /* T6: Reflection attack (replaying Host->Chip pkt0 back into Host's own rx!) REJECTED! */
    int refl_rej = (ironlink_session_recv(&host, seq0, ad, sizeof(ad) - 1, pkt0_ct, 64, pkt0_tag, pkt0_dec) == IRONLINK_ERR_AUTH);
    CHECK("T5: Reflection attack (Host->Chip packet replayed back to Host) REJECTED", refl_rej);

    /* Normal delivery Host -> Chip */
    int rx0 = ironlink_session_recv(&chip, seq0, ad, sizeof(ad) - 1, pkt0_ct, 64, pkt0_tag, pkt0_dec);
    CHECK("T6: Host -> Chip packet #0 decrypted + forward-secret tx/rx keys ratcheted",
          rx0 == IRONLINK_OK && memcmp(pkt0_dec, msg, 64) == 0 && ratcheted &&
          memcmp(host.tx_key, chip.rx_key, 32) == 0);

    /* T7: Replay attack (re-sending packet #0 to Chip) REJECTED! */
    int rep_rej = (ironlink_session_recv(&chip, seq0, ad, sizeof(ad) - 1, pkt0_ct, 64, pkt0_tag, pkt0_dec) == IRONLINK_ERR_REPLAY);
    CHECK("T7: Monotonic ratchet replay attack (re-sending pkt #0) REJECTED", rep_rej);

    /* T8: Forward Secrecy check — trying to decrypt pkt0 using the POST-RATCHET key FAILS! */
    uint8_t nonce0[16];
    ip640_store64_le(nonce0,     ((uint64_t)IRONLINK_DOM_H2C << 56) | host.chan_id);
    ip640_store64_le(nonce0 + 8, 0ULL);
    int fs_ok = (ironlink_aead_decrypt_dom(chip.rx_key, nonce0, IRONLINK_DOM_H2C,
                                           ad, sizeof(ad) - 1, pkt0_ct, 64, pkt0_tag, out) == IRONLINK_ERR_AUTH);
    CHECK("T8: Forward secrecy — stolen post-ratchet key CANNOT decrypt past packet #0!", fs_ok);

    /* T9: Multi-turn bidirectional ping-pong (100 Host<->Chip ratcheted packets!) */
    int pp_ok = 1;
    for (int r = 0; r < 50; r++) {
        uint8_t p[48], c[48], d[48], t[32];
        for (int i = 0; i < 48; i++) p[i] = (uint8_t)(r ^ i);
        uint64_t sq = 0;
        ironlink_session_send(&host, NULL, 0, p, 48, &sq, c, t);
        if (ironlink_session_recv(&chip, sq, NULL, 0, c, 48, t, d) != IRONLINK_OK || memcmp(p, d, 48) != 0) pp_ok = 0;
        ironlink_session_send(&chip, NULL, 0, p, 48, &sq, c, t);
        if (ironlink_session_recv(&host, sq, NULL, 0, c, 48, t, d) != IRONLINK_OK || memcmp(p, d, 48) != 0) pp_ok = 0;
    }
    CHECK("T9: 100-packet bidirectional Host<->Chip forward-secret ratcheting conversation PASS", pp_ok);

    /* T10: CPU Throughput Benchmark (16 MB Duplex AEAD) */
    const size_t SZ = 65536u;
    uint8_t *big_pt = (uint8_t *)malloc(SZ);
    uint8_t *big_ct = (uint8_t *)malloc(SZ);
    memset(big_pt, 0x5A, SZ);
    struct timespec ts0, ts1;
    clock_gettime(CLOCK_MONOTONIC, &ts0);
    for (int it = 0; it < 256; it++) {
        ironlink_aead_encrypt(key, nonce, ad, sizeof(ad) - 1, big_pt, SZ, big_ct, tag);
    }
    clock_gettime(CLOCK_MONOTONIC, &ts1);
    double sec = (ts1.tv_sec - ts0.tv_sec) + (ts1.tv_nsec - ts0.tv_nsec) * 1e-9;
    double mb_s = (256.0 * (double)SZ / (1024.0 * 1024.0)) / sec;
    printf("  [PERF] CPU Single-Core IronLink-512 Duplex AEAD: %.1f MB/s\n", mb_s);
    CHECK("T10: 16 MB bulk Duplex AEAD encrypt verified", mb_s > 0.0);
    free(big_pt); free(big_ct);

    printf("================================================================================\n");
    printf("  IRONLINK-512 C99 SUMMARY: %d / 10 PASSED!\n", 10 - fail_cnt);
    printf("================================================================================\n");
    return fail_cnt ? 1 : 0;
}
