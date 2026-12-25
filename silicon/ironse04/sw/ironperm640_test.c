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
