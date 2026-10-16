// Firmware image checks: BIP340 vectors through libsecp256k1, and an image made
// by tools/sign_firmware.py (BIP340 reference implementation) verified by the C
// bootloader code, then tampered with in every way that must fail.
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fwimage.h"
#include "secp256k1.h"
#include "secp256k1_extrakeys.h"
#include "secp256k1_schnorrsig.h"

static int failures, checks;
#define CHECK(cond, ...)                                \
    do {                                                \
        checks++;                                       \
        if (!(cond)) {                                  \
            failures++;                                 \
            printf("FAIL %s:%d: ", __FILE__, __LINE__); \
            printf(__VA_ARGS__);                        \
            printf("\n");                               \
        }                                               \
    } while (0)

static size_t unhex(const char *s, size_t n, uint8_t *out)
{
    for (size_t i = 0; i < n / 2; i++) {
        unsigned v;
        sscanf(s + 2 * i, "%2x", &v);
        out[i] = (uint8_t)v;
    }
    return n / 2;
}

static void test_bip340(const char *csv)
{
    FILE *f = fopen(csv, "r");
    char line[2048];
    int n = 0;
    secp256k1_context *ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    CHECK(f != NULL, "open %s", csv);
    if (!f)
        return;
    fgets(line, sizeof(line), f);  // header
    while (fgets(line, sizeof(line), f)) {
        char *col[8] = {0}, *p = line;
        for (int i = 0; i < 8 && p; i++) {
            col[i] = p;
            p = strchr(p, ',');
            if (p)
                *p++ = 0;
        }
        uint8_t pub[32], msg[256], sig[64];
        size_t mlen = unhex(col[4], strlen(col[4]), msg);
        unhex(col[2], 64, pub);
        unhex(col[5], 128, sig);
        bool want = col[6][0] == 'T';
        secp256k1_xonly_pubkey pk;
        bool got = secp256k1_xonly_pubkey_parse(ctx, &pk, pub) && secp256k1_schnorrsig_verify(ctx, sig, msg, mlen, &pk);
        CHECK(got == want, "bip340 vector %s: verify %d, want %d", col[0], got, want);
        n++;
    }
    fclose(f);
    secp256k1_context_destroy(ctx);
    CHECK(n >= 15, "%d BIP340 vectors", n);
}

static uint8_t *load(const char *path, size_t *len)
{
    FILE *f = fopen(path, "rb");
    if (!f)
        return NULL;
    fseek(f, 0, SEEK_END);
    *len = (size_t)ftell(f);
    rewind(f);
    uint8_t *b = malloc(*len);
    if (fread(b, 1, *len, f) != *len)
        *len = 0;
    fclose(f);
    return b;
}

int main(int argc, char **argv)
{
    if (argc != 4) {
        fprintf(stderr, "usage: boot_tests BIP340_CSV IMAGE PUBKEYS(k0,k1,k2)\n");
        return 2;
    }
    test_bip340(argv[1]);

    uint8_t keys[FW_KEYS][32];
    for (int i = 0; i < FW_KEYS; i++)
        unhex(argv[3] + 65 * i, 64, keys[i]);
    size_t len = 0;
    uint8_t *img = load(argv[2], &len), *t = malloc(len);
    uint32_t ver = 0;
    const char *why = NULL;
    CHECK(img && len > FW_HEADER_SIZE, "load image");
    CHECK(fw_verify(img, len, keys, 0, &ver, &why) == FW_VALID && ver == 0x010203, "image from sign_firmware.py verifies (%s)",
          why ? why : "ok");
    CHECK(fw_verify(img, len, keys, 0x010203, &ver, &why) == FW_VALID, "same version allowed");
    CHECK(fw_verify(img, len, keys, 0x010204, &ver, &why) != FW_VALID && strstr(why, "downgrade"), "downgrade blocked");

#define TAMPER(desc, expect, stmt)                                                         \
    do {                                                                                   \
        memcpy(t, img, len);                                                               \
        size_t tl = len;                                                                   \
        stmt;                                                                              \
        why = NULL;                                                                        \
        CHECK(fw_verify(t, tl, keys, 0, &ver, &why) != FW_VALID && strstr(why, expect), "%s: %s", \
              desc, why ? why : "ACCEPTED");                                               \
    } while (0)
    fw_header_t *h = (fw_header_t *)t;
    TAMPER("payload byte flipped", "hash mismatch", t[len - 1] ^= 1);
    TAMPER("payload truncated", "size", tl = len - 1);
    TAMPER("version raised", "invalid signature", h->version += 1);
    TAMPER("one signature removed", "2 of the 3", h->sig_mask &= ~1u);
    TAMPER("signature bit flipped", "invalid signature", h->sigs[2][10] ^= 1);
    TAMPER("third slot claimed, garbage", "invalid signature", h->sig_mask |= 2);
    TAMPER("signatures moved to other key slots", "invalid signature",
           (memcpy(h->sigs[1], h->sigs[0], 64), h->sig_mask = 0x6));
    TAMPER("reserved bytes", "Not a clearsign", h->pad[100] = 1);
    TAMPER("magic", "Not a clearsign", h->magic[0] = 'X');
    TAMPER("short", "too short", tl = 100);
    uint8_t other[FW_KEYS][32];
    memcpy(other, keys, sizeof(other));
    other[2][5] ^= 1;
    CHECK(fw_verify(img, len, other, 0, &ver, &why) != FW_VALID, "different key set refuses the image");
    free(img);
    free(t);
    printf("%d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
