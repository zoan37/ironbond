// Hybrid Post-Quantum Firmware Image checks:
//   - All BIP340 vectors through libsecp256k1
//   - A hybrid (BIP340 Schnorr + NIST FIPS 204 ML-DSA-65) Format 2 image made by
//     independent Python implementations (tools/sign_firmware.py + tools/mldsa65.py)
//     verified by C (libsecp256k1 + mldsa-native), then tampered with across both
//     classical and post-quantum fields.
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fwimage.h"
#include "rollback.h"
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

static uint8_t rb_sim_page[256];
static int rb_sim_prog(uint32_t off, const uint8_t q[16])
{
    if ((off & 15u) != 0u || off + 16u > sizeof(rb_sim_page))
        return -1;
    for (size_t i = 0; i < 16u; i++)
        if (rb_sim_page[off + i] != 0xFFu)
            return -1;  // ECC flash: never program an already-written quad-word
    memcpy(rb_sim_page + off, q, 16u);
    return 0;
}

static int rb_ecc_hit_at = -1;
static int rb_ecc_calls = 0;
static bool rb_sim_take_ecc(void)
{
    int cur = rb_ecc_calls++;
    return cur == rb_ecc_hit_at;
}

static void test_rollback(void)
{
    memset(rb_sim_page, 0xFF, sizeof(rb_sim_page));
    uint32_t ver = 99, pair = 99;
    CHECK(rb_scan(rb_sim_page, sizeof(rb_sim_page), &ver, &pair) == 0 && ver == 0 && pair == 0,
          "rollback: virgin page scans as version 0, pair 0");
    CHECK(rb_advance(rb_sim_page, sizeof(rb_sim_page), 0x010203u, rb_sim_prog) == 0,
          "rollback: advance 0 -> 0x010203");
    CHECK(rb_scan(rb_sim_page, sizeof(rb_sim_page), &ver, &pair) == 0 && ver == 0x010203u && pair == 1,
          "rollback: scans back version 0x010203, pair 1");
    CHECK(rb_advance(rb_sim_page, sizeof(rb_sim_page), 0x010203u, rb_sim_prog) == 0,
          "rollback: same version is a no-op");
    CHECK(rb_scan(rb_sim_page, sizeof(rb_sim_page), &ver, &pair) == 0 && pair == 1,
          "rollback: same version did not consume another pair");
    CHECK(rb_advance(rb_sim_page, sizeof(rb_sim_page), 0x010202u, rb_sim_prog) == -1,
          "rollback: downgrade refused");
    CHECK(rb_advance(rb_sim_page, sizeof(rb_sim_page), 0x010204u, rb_sim_prog) == 0,
          "rollback: monotonic upgrade 0x010203 -> 0x010204");
    CHECK(rb_scan(rb_sim_page, sizeof(rb_sim_page), &ver, &pair) == 0 && ver == 0x010204u && pair == 2,
          "rollback: version updated to 0x010204, pair 2");

    // Power-cut resilience: torn primary at tail (mirror erased) skips torn pair cleanly.
    rb_sim_page[2 * RB_PAIR_SIZE + 0] = 0x55;
    CHECK(rb_scan(rb_sim_page, sizeof(rb_sim_page), &ver, &pair) == 0 && ver == 0x010204u && pair == 3,
          "rollback: torn primary at tail preserves floor and skips pair");
    // ECC double-error on torn primary (with cleanly erased mirror) also skips pair cleanly.
    // Call sequence: 0=drain, 1=pair0 s0, 2=pair0 s1, 3=pair0 v0, 4=pair0 v1,
    //                5=pair1 s0, 6=pair1 s1, 7=pair1 v0, 8=pair1 v1, 9=pair2 s0 (ECC!).
    rb_ecc_calls = 0, rb_ecc_hit_at = 9;
    CHECK(rb_scan_ex(rb_sim_page, sizeof(rb_sim_page), rb_sim_take_ecc, &ver, &pair) == 0 && ver == 0x010204u && pair == 3,
          "rollback: ECC fault on torn primary with erased mirror skips pair cleanly");
    // ECC double-error on mirror of torn primary fails closed.
    rb_ecc_calls = 0, rb_ecc_hit_at = 10;
    CHECK(rb_scan_ex(rb_sim_page, sizeof(rb_sim_page), rb_sim_take_ecc, &ver, &pair) == -1,
          "rollback: ECC fault on mirror of torn primary fails closed");
    CHECK(rb_advance(rb_sim_page, sizeof(rb_sim_page), 0x010205u, rb_sim_prog) == 0,
          "rollback: recovery advance succeeds into next pair");

    // Power-cut / tamper on mirror of latest pair still enforces primary's version (never rolls back).
    rb_sim_page[3 * RB_PAIR_SIZE + 16] ^= 0x01;
    CHECK(rb_scan(rb_sim_page, sizeof(rb_sim_page), &ver, &pair) == 0 && ver == 0x010205u && pair == 4,
          "rollback: damaged mirror at tail still enforces floor 0x010205");

    // Trailing non-erased byte after log end fails closed.
    rb_sim_page[6 * RB_PAIR_SIZE] = 0x00;
    CHECK(rb_scan(rb_sim_page, sizeof(rb_sim_page), &ver, &pair) == -1, "rollback: trailing garbage fails closed");
    rb_sim_page[6 * RB_PAIR_SIZE] = 0xFF;

    // Bit-flip in primary of a committed pair (mirror non-erased) fails closed.
    rb_sim_page[4] ^= 0x01;
    CHECK(rb_scan(rb_sim_page, sizeof(rb_sim_page), &ver, &pair) == -1, "rollback: corrupted committed slot fails closed");

    // Full log: same version succeeds, further upgrade fails closed.
    memset(rb_sim_page, 0xFF, sizeof(rb_sim_page));
    uint32_t max_pairs = (uint32_t)(sizeof(rb_sim_page) / RB_PAIR_SIZE);
    for (uint32_t i = 1; i <= max_pairs; i++)
        CHECK(rb_advance(rb_sim_page, sizeof(rb_sim_page), i, rb_sim_prog) == 0, "rollback: fill pair %u", i);
    CHECK(rb_advance(rb_sim_page, sizeof(rb_sim_page), max_pairs, rb_sim_prog) == 0, "rollback: full log allows same version");
    CHECK(rb_advance(rb_sim_page, sizeof(rb_sim_page), max_pairs + 1u, rb_sim_prog) == -1, "rollback: full log blocks further advance");

    // ARM vector-table validation (including uint32 wrap on 0xFFFFFFFF and out-of-payload entry).
    uint8_t fake_app[1024];
    memset(fake_app, 0, sizeof(fake_app));
    uint32_t msp = 0x200C0000u, entry = 0x08024000u + 568u + 1u;
    memcpy(fake_app, &msp, 4);
    memcpy(fake_app + 4, &entry, 4);
    const char *vwhy = NULL;
    uint32_t om = 0, oe = 0;
    CHECK(fw_check_arm_vectors(fake_app, sizeof(fake_app), 0x08024000u, 142u, 0x20000000u, 0x200C0000u, &om, &oe, &vwhy) == 0,
          "vectors: valid 142-word STM32U585 table accepted");
    uint32_t bad_wrap = 0xFFFFFFFFu;
    memcpy(fake_app + 8, &bad_wrap, 4);
    CHECK(fw_check_arm_vectors(fake_app, sizeof(fake_app), 0x08024000u, 142u, 0x20000000u, 0x200C0000u, &om, &oe, &vwhy) != 0,
          "vectors: 0xFFFFFFFF wrap vector rejected");
    uint32_t bad_oob = 0x08024000u + sizeof(fake_app) + 1u;
    memset(fake_app + 8, 0, 4);
    memcpy(fake_app + 4, &bad_oob, 4);
    CHECK(fw_check_arm_vectors(fake_app, sizeof(fake_app), 0x08024000u, 142u, 0x20000000u, 0x200C0000u, &om, &oe, &vwhy) != 0,
          "vectors: entry past authenticated payload rejected");
}

int main(int argc, char **argv)
{
    if (argc != 4) {
        fprintf(stderr, "usage: boot_tests BIP340_CSV IMAGE KEYS_BIN\n");
        return 2;
    }
    test_bip340(argv[1]);
    test_rollback();

    size_t klen = 0;
    uint8_t *kbuf = load(argv[3], &klen);
    CHECK(kbuf && klen == FW_KEYS * sizeof(fw_key_t), "load hybrid key bundle (%zu bytes)", klen);
    if (!kbuf || klen != FW_KEYS * sizeof(fw_key_t))
        return 1;
    fw_key_t keys[FW_KEYS];
    memcpy(keys, kbuf, sizeof(keys));
    free(kbuf);

    size_t len = 0;
    uint8_t *img = load(argv[2], &len), *t = malloc(len);
    uint32_t ver = 0;
    const char *why = NULL;
    CHECK(img && len > FW_HEADER_SIZE, "load image");
    CHECK(fw_verify(img, len, keys, 0, &ver, &why) == FW_VALID && ver == 0x010203,
          "hybrid image from sign_firmware.py verifies (%s)", why ? why : "ok");
    CHECK(fw_verify(img, len, keys, 0x010203, &ver, &why) == FW_VALID, "same version allowed");
    CHECK(fw_verify(img, len, keys, 0x010204, &ver, &why) != FW_VALID && strstr(why, "downgrade"), "downgrade blocked");

#define TAMPER(desc, expect, stmt)                                                                     \
    do {                                                                                               \
        memcpy(t, img, len);                                                                           \
        size_t tl = len;                                                                               \
        stmt;                                                                                          \
        why = NULL;                                                                                    \
        CHECK(fw_verify(t, tl, keys, 0, &ver, &why) != FW_VALID && why && strstr(why, expect), "%s: %s", \
              desc, why ? why : "ACCEPTED");                                                           \
    } while (0)
    fw_header_t *h = (fw_header_t *)t;
    TAMPER("payload byte flipped", "hash mismatch", t[len - 1] ^= 1);
    TAMPER("payload truncated", "size", tl = len - 1);
    TAMPER("version raised", "invalid signature", h->version += 1);
    TAMPER("one signer removed (zeroed)", "2 of the 3",
           (h->sig_mask &= ~1u, memset(h->sigs[0], 0, 64), memset(h->pq_sigs[0], 0, FW_PQ_SIG_SIZE)));
    TAMPER("one signer removed (non-zero leftover)", "invalid signature", h->sig_mask &= ~1u);
    TAMPER("BIP340 signature bit flipped (PQ still valid)", "invalid signature", h->sigs[2][10] ^= 1);
    TAMPER("ML-DSA-65 signature bit flipped (BIP340 still valid)", "invalid signature", h->pq_sigs[2][500] ^= 1);
    TAMPER("third slot claimed, garbage", "invalid signature", h->sig_mask |= 2);
    TAMPER("garbage in unsigned PQ slot", "invalid signature", h->pq_sigs[1][42] = 0xAA);
    TAMPER("signatures moved to other key slots", "invalid signature",
           (memcpy(h->sigs[1], h->sigs[0], 64), memcpy(h->pq_sigs[1], h->pq_sigs[0], FW_PQ_SIG_SIZE),
            memset(h->sigs[0], 0, 64), memset(h->pq_sigs[0], 0, FW_PQ_SIG_SIZE), h->sig_mask = 0x6));
    TAMPER("reserved bytes", "Not an ironbond", h->pad[100] = 1);
    TAMPER("magic", "Not an ironbond", h->magic[0] = 'X');
    TAMPER("format v1 rejected", "Not an ironbond", h->format = 1);
    TAMPER("short", "too short", tl = 100);

    fw_key_t other[FW_KEYS];
    memcpy(other, keys, sizeof(other));
    other[2].schnorr[5] ^= 1;
    CHECK(fw_verify(img, len, other, 0, &ver, &why) != FW_VALID, "wrong BIP340 key refuses image");

    memcpy(other, keys, sizeof(other));
    other[2].mldsa65[100] ^= 1;
    CHECK(fw_verify(img, len, other, 0, &ver, &why) != FW_VALID, "wrong ML-DSA-65 key refuses image");

    memcpy(other, keys, sizeof(other));
    other[1] = other[0];
    CHECK(fw_verify(img, len, other, 0, &ver, &why) != FW_VALID && why && strstr(why, "Duplicate"),
          "duplicate firmware signing keys are refused");

    free(img);
    free(t);
    printf("%d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
