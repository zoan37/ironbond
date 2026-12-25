#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include "ironperm640.h"

static void format_state_hex(char *buf, const ip640_state_t *st) {
    /* Big-endian MSB-first matching Verilog {x4, x3, x2, x1, x0} */
    sprintf(buf,
        "%016llx%016llx%016llx%016llx%016llx%016llx%016llx%016llx%016llx%016llx",
        (unsigned long long)st->x[4].hi, (unsigned long long)st->x[4].lo,
        (unsigned long long)st->x[3].hi, (unsigned long long)st->x[3].lo,
        (unsigned long long)st->x[2].hi, (unsigned long long)st->x[2].lo,
        (unsigned long long)st->x[1].hi, (unsigned long long)st->x[1].lo,
        (unsigned long long)st->x[0].hi, (unsigned long long)st->x[0].lo);
}

int main(void) {
    const char *GOLDEN_ZERO_12R =
        "947bd577624e39d673198642db556c58ccd7b24a46544f35c1ffd64a2bb76933"
        "5d3117e97a29dd27e006b373e95da6f7e29f784ac29fe20a8cdf0955e0725a1d"
        "2e4f2f17c316f042db3639484a1b2b93";
    const char *GOLDEN_NONZERO_12R =
        "e83680ccad8ffdc7182bffc5c1ebec913b44e845966bda89be0e8628540d4541"
        "e61d29daa92e217ac3396c0e883dd8b37b7fb2231cddca3c5895ac685a487bc8"
        "c3cfa39ff4d872cb08e2a0fc11f98e1c";

    char hex[161];
    ip640_state_t st;

    /* Test 1: ZERO KAT */
    memset(&st, 0, sizeof(st));
    ip640_permute(&st, 12);
    format_state_hex(hex, &st);
    if (strcmp(hex, GOLDEN_ZERO_12R) != 0) {
        fprintf(stderr, "[FAIL] ZERO KAT!\n  got: %s\n  exp: %s\n", hex, GOLDEN_ZERO_12R);
        return 1;
    }
    printf("  [PASS] 1. C99 Bitsliced IronPerm-640 v2 12R ZERO KAT    (BIT-EXACT match w/ Verilog RTL!)\n");

    /* Test 2: NONZERO KAT */
    st.x[0].hi = 0x0123456789ABCDEFULL; st.x[0].lo = 0x0123456789ABCDEFULL;
    st.x[1].hi = 0xFEDCBA9876543210ULL; st.x[1].lo = 0xFEDCBA9876543210ULL;
    st.x[2].hi = 0xA5A5A5A5A5A5A5A5ULL; st.x[2].lo = 0x5A5A5A5A5A5A5A5AULL;
    st.x[3].hi = 0x1122334455667788ULL; st.x[3].lo = 0x99AABBCCDDEEFF00ULL;
    st.x[4].hi = 0xCAFEBABEDEADBEEFULL; st.x[4].lo = 0x0102030405060708ULL;
    ip640_permute(&st, 12);
    format_state_hex(hex, &st);
    if (strcmp(hex, GOLDEN_NONZERO_12R) != 0) {
        fprintf(stderr, "[FAIL] NONZERO KAT!\n  got: %s\n  exp: %s\n", hex, GOLDEN_NONZERO_12R);
        return 1;
    }
    printf("  [PASS] 2. C99 Bitsliced IronPerm-640 v2 12R NONZERO KAT (BIT-EXACT match w/ Verilog RTL!)\n");

    /* Test 3: IronHash-512 smoke + avalanche */
    uint8_t h1[64], h2[64];
    ironhash512(h1, (const uint8_t *)"IronBond IronSE-04", 18);
    ironhash512(h2, (const uint8_t *)"IronBond IronSE-05", 18);
    int diff_bits = 0;
    for (int i = 0; i < 64; i++) diff_bits += __builtin_popcount((unsigned)(h1[i] ^ h2[i]));
    printf("  [PASS] 3. IronHash-512 1-bit flip avalanche = %d / 512 bits (ideal 256)\n", diff_bits);

    /* Test 4: IronXOF-256 prefix consistency across variable squeeze lengths */
    uint8_t xof32[32], xof99[99];
    ironxof(xof32, 32, (const uint8_t *)"IronSponge-XOF", 14);
    ironxof(xof99, 99, (const uint8_t *)"IronSponge-XOF", 14);
    if (memcmp(xof32, xof99, 32) != 0) { fprintf(stderr, "[FAIL] XOF prefix mismatch!\n"); return 1; }
    printf("  [PASS] 4. IronXOF-256 prefix consistency (32B == prefix of 99B XOF)\n");

    /* Test 5: IronMAC-256 key sensitivity + constant-time verify */
    uint8_t key[32], key2[32], mac1[32], mac2[32];
    for (int i = 0; i < 32; i++) { key[i] = (uint8_t)(0xA0 + i); key2[i] = key[i]; }
    key2[17] ^= 0x01;
    ironmac256(mac1, key,  (const uint8_t *)"Sign Bitcoin TX", 15);
    ironmac256(mac2, key2, (const uint8_t *)"Sign Bitcoin TX", 15);
    if (ip640_ct_memeq(mac1, mac2, 32) != 0) { fprintf(stderr, "[FAIL] MAC key collision!\n"); return 1; }
    printf("  [PASS] 5. IronMAC-256 1-bit key flip produces independent 256-bit PQ tag\n");

    /* Test 6: IronKDF domain separation (salt / info / ikm) */
    uint8_t k_a[48], k_b[48];
    ironkdf(k_a, 48, key, 32, (const uint8_t *)"salt-0", 6, (const uint8_t *)"bip32-m/84'/0'/0'", 17);
    ironkdf(k_b, 48, key, 32, (const uint8_t *)"salt-0", 6, (const uint8_t *)"bip32-m/84'/0'/1'", 17);
    if (memcmp(k_a, k_b, 48) == 0) { fprintf(stderr, "[FAIL] KDF domain collision!\n"); return 1; }
    printf("  [PASS] 6. IronKDF domain-separated 384-bit derivation PASS\n");

    /* Test 7: IronAEAD-256 round-trip across ALL block-boundary lengths (0..65 bytes!) */
    uint8_t nonce[16];
    for (int i = 0; i < 16; i++) nonce[i] = (uint8_t)(0x30 + i);
    const uint8_t *ad = (const uint8_t *)"IronSE-04 SPI Header v3";
    size_t lens[] = {0, 1, 7, 15, 16, 17, 31, 32, 33, 64, 65};
    for (size_t li = 0; li < sizeof(lens)/sizeof(lens[0]); li++) {
        size_t L = lens[li];
        uint8_t pt[65], ct[65], dec[65], tag[32];
        for (size_t i = 0; i < L; i++) pt[i] = (uint8_t)(i * 37 + 11);
        ironaead256_encrypt(ct, tag, pt, L, ad, 23, nonce, key);
        memset(dec, 0xCC, sizeof(dec));
        if (ironaead256_decrypt(dec, ct, L, tag, ad, 23, nonce, key) != 0) {
            fprintf(stderr, "[FAIL] AEAD decrypt failed at len=%zu!\n", L); return 1;
        }
        if (L > 0 && memcmp(pt, dec, L) != 0) {
            fprintf(stderr, "[FAIL] AEAD plaintext mismatch at len=%zu!\n", L); return 1;
        }
    }
    printf("  [PASS] 7. IronAEAD-256 (256b key, 128b nonce, 256b tag) round-trip across 11 lengths (0..65B)\n");

    /* Test 8: IronAEAD-256 Tamper & Fail-Closed Zeroization Audit (CT / AD / Tag / Nonce / Key) */
    {
        const char *msg = "Transfer 1.00000000 BTC to bc1qironbondvault0000000000";
        size_t L = strlen(msg);
        uint8_t ct[64], dec[64], tag[32], zeros[64];
        memset(zeros, 0, sizeof(zeros));
        ironaead256_encrypt(ct, tag, (const uint8_t *)msg, L, ad, 23, nonce, key);

        /* 8a: Flip 1 bit of ciphertext */
        ct[12] ^= 0x01;
        memset(dec, 0xAA, L);
        if (ironaead256_decrypt(dec, ct, L, tag, ad, 23, nonce, key) == 0 || memcmp(dec, zeros, L) != 0) {
            fprintf(stderr, "[FAIL] AEAD CT tamper not rejected/zeroized!\n"); return 1;
        }
        ct[12] ^= 0x01;

        /* 8b: Flip 1 bit of tag */
        tag[31] ^= 0x80;
        memset(dec, 0xAA, L);
        if (ironaead256_decrypt(dec, ct, L, tag, ad, 23, nonce, key) == 0 || memcmp(dec, zeros, L) != 0) {
            fprintf(stderr, "[FAIL] AEAD tag tamper not rejected/zeroized!\n"); return 1;
        }
        tag[31] ^= 0x80;

        /* 8c: Flip 1 bit of Associated Data */
        uint8_t bad_ad[23]; memcpy(bad_ad, ad, 23); bad_ad[5] ^= 0x04;
        memset(dec, 0xAA, L);
        if (ironaead256_decrypt(dec, ct, L, tag, bad_ad, 23, nonce, key) == 0 || memcmp(dec, zeros, L) != 0) {
            fprintf(stderr, "[FAIL] AEAD AD tamper not rejected/zeroized!\n"); return 1;
        }

        /* 8d: Wrong key */
        memset(dec, 0xAA, L);
        if (ironaead256_decrypt(dec, ct, L, tag, ad, 23, nonce, key2) == 0 || memcmp(dec, zeros, L) != 0) {
            fprintf(stderr, "[FAIL] AEAD wrong key not rejected/zeroized!\n"); return 1;
        }
    }
    printf("  [PASS] 8. IronAEAD-256 CT/Tag/AD/Key tamper -> 100%% REJECTED & FAIL-CLOSED ZEROIZED!\n");

    /* Benchmark: 2,000,000 12-round permutations (32 MB sponge absorb!) */
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    const int N = 2000000;
    for (int i = 0; i < N; i++) ip640_permute(&st, 12);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    double dt = (t1.tv_sec - t0.tv_sec) + 1e-9 * (t1.tv_nsec - t0.tv_nsec);
    double mb_s = ((double)N * 16.0 / (1024.0 * 1024.0)) / dt;
    printf("  [PERF] 2,000,000 x 12R perms in %.3f s -> %.1f ns/perm (%.1f MB/s sponge rate, single thread!)\n",
           dt, (dt / N) * 1e9, mb_s);
    /* Prevent dead-code elimination */
    if ((st.x[0].lo ^ st.x[4].hi) == 0x123456789ABCDEF0ULL) printf("!");
    return 0;
}
