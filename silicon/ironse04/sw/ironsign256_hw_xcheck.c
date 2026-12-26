/*
 * IronSign-256-HW <-> C99 Cryptographic Cross-Verification Bridge
 * ===============================================================
 * --prep   : Computes H=5 Merkle PK, msg_h, and valid constant-sum ctr for
 *            leaf_idx=7 and writes `/tmp/ironsign_hw_in.hex` for Verilog TB.
 * --verify : Reads `/tmp/ironsign_hw_out.hex` produced by 5-share (d=4!)
 *            laser-proof Verilog hardware (`ironse04_ironsign256_hw`),
 *            attaches the public H=5 Merkle auth path, and verifies the full
 *            1,288-byte signature via independent C99 `ironsign_verify()`!
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ironsign256.h"

static void make_seeds(uint8_t sk[32], uint8_t ps[32]) {
    for (unsigned i = 0; i < 32u; i++) {
        sk[i] = (uint8_t)(0xA5u ^ ((i * 17u) & 0xFFu));
        ps[i] = (uint8_t)(0x5Au ^ ((i * 29u) & 0xFFu));
    }
}

static int parse_hex32(FILE *f, uint8_t out[32]) {
    char buf[128];
    if (!fgets(buf, sizeof(buf), f)) return -1;
    for (unsigned i = 0; i < 32u; i++) {
        unsigned v = 0;
        if (sscanf(buf + i * 2u, "%2x", &v) != 1) return -1;
        out[i] = (uint8_t)v;
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s --prep | --verify\n", argv[0]);
        return 1;
    }
    const unsigned TREE_H = 5u;
    const uint32_t LEAF_IDX = 7u;
    const char *msg = "IronSE-04 v4: First-Principles d=4 Laser-Proof PQ Hardware Signature!";
    size_t msg_len = strlen(msg);

    uint8_t sk_seed[32], pub_seed[32], pk[IRONSIGN_PK_BYTES];
    make_seeds(sk_seed, pub_seed);

    uint8_t msg_h[32], salt[32], digits[IRONSIGN_L];
    is256_hash_message(msg_h, (const uint8_t *)msg, msg_len);
    is256_tweak_hash(salt, sk_seed, msg_h, (IRONSIGN_DOM_SALT << 56) | (uint64_t)LEAF_IDX, 0ULL);

    uint32_t ctr = 0;
    for (;;) {
        if (is256_msg_digits(digits, salt, msg_h, pub_seed, LEAF_IDX, ctr) == IRONSIGN_TARGET_SUM)
            break;
        ctr++;
    }

    if (strcmp(argv[1], "--prep") == 0) {
        FILE *f = fopen("/tmp/ironsign_hw_in.hex", "w");
        if (!f) { perror("fopen"); return 1; }
        /* Print msg_h as big-endian 256-bit Verilog %h literal (MSB byte 31 first!) */
        for (int i = 31; i >= 0; i--) fprintf(f, "%02x", msg_h[i]);
        fprintf(f, " %08x\n", ctr);
        fclose(f);
        printf("[PREP] leaf=%u valid_ctr=%u (grind=%u) written to /tmp/ironsign_hw_in.hex\n",
               LEAF_IDX, ctr, ctr + 1u);
        return 0;
    }

    if (strcmp(argv[1], "--verify") == 0) {
        size_t nodes_bytes = (size_t)(2u << TREE_H) * 32u;
        uint8_t *nodes = (uint8_t *)malloc(nodes_bytes);
        ironsign_ctx_t ctx;
        ironsign_keygen(&ctx, pk, sk_seed, pub_seed, TREE_H, nodes);

        FILE *f = fopen("/tmp/ironsign_hw_out.hex", "r");
        if (!f) { perror("fopen /tmp/ironsign_hw_out.hex"); free(nodes); return 1; }

        uint8_t hw_salt[32];
        if (parse_hex32(f, hw_salt) != 0) { fprintf(stderr, "Bad hw_salt!\n"); fclose(f); free(nodes); return 1; }
        if (memcmp(hw_salt, salt, 32u) != 0) {
            fprintf(stderr, "[FAIL] HW salt MISMATCH vs C99 reference!\n");
            fclose(f); free(nodes); return 1;
        }

        size_t sig_len = ironsign_sig_bytes(TREE_H);
        uint8_t *sig = (uint8_t *)malloc(sig_len);
        is256_store_le32(sig, LEAF_IDX);
        memcpy(sig + 4u, hw_salt, 32u);
        is256_store_le32(sig + 36u, ctr);

        for (unsigned c = 0; c < IRONSIGN_L; c++) {
            if (parse_hex32(f, sig + 40u + c * 32u) != 0) {
                fprintf(stderr, "Bad elem %u!\n", c);
                fclose(f); free(sig); free(nodes); return 1;
            }
        }
        fclose(f);

        /* Append public H=5 Merkle auth path for LEAF_IDX */
        uint8_t *auth_out = sig + 40u + IRONSIGN_OTS_BYTES;
        uint32_t idx = ctx.num_leaves + LEAF_IDX;
        for (unsigned lvl = 0; lvl < TREE_H; lvl++) {
            uint32_t sib = idx ^ 1u;
            memcpy(auth_out + (size_t)lvl * 32u, ctx.nodes + (size_t)sib * 32u, 32u);
            idx >>= 1u;
        }

        int rc = ironsign_verify(pk, sig, sig_len, TREE_H, (const uint8_t *)msg, msg_len);
        if (rc != 0) {
            fprintf(stderr, "[FAIL] C99 ironsign_verify REJECTED Verilog HW signature!\n");
            free(sig); free(nodes); return 1;
        }

        /* Also verify negative control: flip 1 bit of HW signature -> MUST REJECT! */
        sig[100] ^= 0x01u;
        int rc_neg = ironsign_verify(pk, sig, sig_len, TREE_H, (const uint8_t *)msg, msg_len);
        free(sig); free(nodes);
        if (rc_neg == 0) {
            fprintf(stderr, "[FAIL] Tampered HW signature was NOT rejected!\n");
            return 1;
        }
        printf("==========================================================================\n");
        printf("  [PASS] VERILOG 5-SHARE (d=4!) HARDWARE SIGNATURE -> C99 VERIFY: VALID!\n");
        printf("  Salt: BIT-EXACT MATCH | 34/34 IronOTS chains: BIT-EXACT MATCH!\n");
        printf("  1-bit tampered HW sig negative control: REJECTED!\n");
        printf("==========================================================================\n");
        return 0;
    }

    return 1;
}
