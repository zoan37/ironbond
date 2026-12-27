#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "ironca640_v3.h"

static void dump_vec(const char *lbl, const ironca640_v2_state_t *st) {
    printf("%s:", lbl);
    for (int i = 0; i < 16; i++) printf(" %02x", st->cell[i >> 4][i & 15]);
    printf("\n");
}

int main(void) {
    // 1. Verify 1000/1000 exact 12-round forward+inverse round-trips
    uint64_t rng = 0x123456789ABCDEF0ULL;
    for (int t = 0; t < 1000; t++) {
        ironca640_v2_state_t orig, st;
        for (int r = 0; r < 8; r++)
            for (int c = 0; c < 16; c++) {
                rng = rng * 6364136223846793005ULL + 1442695040888963407ULL;
                orig.cell[r][c] = (uint8_t)((rng >> 59) & 31u);
            }
        st = orig;
        ironca640_v3_permute(&st, 12u);
        ironca640_v3_inv_permute(&st, 12u);
        if (memcmp(&orig, &st, sizeof(orig)) != 0) {
            fprintf(stderr, "FAIL: roundtrip %d\n", t);
            return 1;
        }
    }
    printf("[PASS] 1,000 / 1,000 IronCA-640 v3 12-round bijections EXACT!\n");

    // 2. Emit exact 12-round Golden KATs for Verilog cross-check
    ironca640_v2_state_t v0; memset(&v0, 0, sizeof(v0));
    ironca640_v3_permute(&v0, 12u);
    dump_vec("KAT0_12R_FIRST16", &v0);

    ironca640_v2_state_t v1; memset(&v1, 0, sizeof(v1)); v1.cell[0][0] = 1u;
    ironca640_v3_permute(&v1, 12u);
    dump_vec("KAT1_12R_FIRST16", &v1);

    // Emit full 640-bit hex for KAT0 and KAT1 (packed 5 bits/cell LSB-first)
    for (int k = 0; k < 2; k++) {
        const ironca640_v2_state_t *p = (k == 0) ? &v0 : &v1;
        uint8_t bytes[80] = {0};
        for (int i = 0; i < 128; i++) {
            uint8_t c5 = p->cell[i >> 4][i & 15];
            for (int b = 0; b < 5; b++) {
                int bit = i * 5 + b;
                if ((c5 >> b) & 1u) bytes[bit / 8] |= (uint8_t)(1u << (bit % 8));
            }
        }
        printf("KAT%d_HEX640 = 640'h", k);
        for (int b = 79; b >= 0; b--) printf("%02x", bytes[b]);
        printf(";\n");
    }
    return 0;
}
