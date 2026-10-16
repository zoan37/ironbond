// OPTIGA Trust M driver, without the chip (no simulator exists):
//  - our PAL's shielded-connection crypto (TLS-PRF-SHA256, AES-128-CCM) against
//    independent references (tools/gen_optiga_vectors.py);
//  - the library's instances fit our static memory pool;
//  - with no chip on the bus every driver call fails cleanly (no hang, no secret).
#include <stdio.h>
#include <string.h>
#include <time.h>

#include "optiga_crypt.h"
#include "optiga_util.h"
#include "optiga_vectors.h"
#include "pal_crypt.h"
#include "se_optiga.h"

static int failures, checks;
#define CHECK(cond, ...)                                \
    do {                                                \
        checks++;                                       \
        if (!(cond)) {                                  \
            failures++;                                 \
            printf("FAIL %s:%d: ", __FILE__, __LINE__); \
            printf(__VA_ARGS__);                        \
            printf("\n");                               \
        } else {                                        \
            printf("ok    ");                           \
            printf(__VA_ARGS__);                        \
            printf("\n");                               \
        }                                               \
    } while (0)

// ---- hw_ stubs: an empty I2C bus ----------------------------------------------------------

static int i2c_calls;
int hw_i2c_write(int bus, uint8_t addr, const uint8_t *buf, size_t len) { (void)bus, (void)addr, (void)buf, (void)len; i2c_calls++; return -1; }
int hw_i2c_read(int bus, uint8_t addr, uint8_t *buf, size_t len) { (void)bus, (void)addr, (void)buf, (void)len; i2c_calls++; return -1; }
uint32_t hw_millis(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint32_t)(t.tv_sec * 1000 + t.tv_nsec / 1000000);
}
void hw_delay_ms(uint32_t ms)
{
    struct timespec t = {ms / 1000, (long)(ms % 1000) * 1000000};
    nanosleep(&t, NULL);
}
void hw_rng_fill(void *buf, size_t len) { memset(buf, 0x5a, len); }
int hw_storage_read(const char *name, uint8_t *buf, size_t cap) { (void)name, (void)buf, (void)cap; return -1; }
int hw_storage_write(const char *name, const uint8_t *buf, size_t len) { (void)name, (void)buf, (void)len; return -1; }

static void cb(void *ctx, optiga_lib_status_t s) { (void)ctx, (void)s; }

int main(void)
{
    for (size_t i = 0; i < sizeof(prf_vecs) / sizeof(prf_vecs[0]); i++) {
        const prf_vec_t *v = &prf_vecs[i];
        uint8_t out[100];
        pal_status_t rc = pal_crypt_tls_prf_sha256(NULL, v->secret, v->secret_len, (const uint8_t *)v->label,
                                                   (uint16_t)strlen(v->label), v->seed, v->seed_len, out, v->out_len);
        CHECK(rc == PAL_STATUS_SUCCESS && memcmp(out, v->out, v->out_len) == 0, "TLS PRF vector %zu (%u bytes)", i,
              v->out_len);
    }

    for (size_t i = 0; i < sizeof(ccm_vecs) / sizeof(ccm_vecs[0]); i++) {
        const ccm_vec_t *v = &ccm_vecs[i];
        uint8_t ct[80], pt[64];
        uint16_t ct_len = (uint16_t)(v->pt_len + v->mac_len);
        pal_status_t rc = pal_crypt_encrypt_aes128_ccm(NULL, v->pt, v->pt_len, v->key, v->nonce, v->nonce_len, v->ad,
                                                       v->ad_len, v->mac_len, ct);
        CHECK(rc == PAL_STATUS_SUCCESS && memcmp(ct, v->ct, ct_len) == 0, "AES-CCM encrypt vector %zu", i);
        rc = pal_crypt_decrypt_aes128_ccm(NULL, v->ct, ct_len, v->key, v->nonce, v->nonce_len, v->ad, v->ad_len,
                                          v->mac_len, pt);
        CHECK(rc == PAL_STATUS_SUCCESS && memcmp(pt, v->pt, v->pt_len) == 0, "AES-CCM decrypt vector %zu", i);
        memcpy(ct, v->ct, ct_len);
        ct[ct_len - 1] ^= 1;
        memset(pt, 0xee, sizeof(pt));
        rc = pal_crypt_decrypt_aes128_ccm(NULL, ct, ct_len, v->key, v->nonce, v->nonce_len, v->ad, v->ad_len,
                                          v->mac_len, pt);
        int leaked = 0;
        for (int j = 0; j < v->pt_len; j++)
            leaked |= pt[j] != 0 && pt[j] != 0xee;
        CHECK(rc != PAL_STATUS_SUCCESS && !leaked, "AES-CCM vector %zu: a bad MAC is rejected, no plaintext out", i);
    }
    uint8_t ct[8];
    CHECK(pal_crypt_decrypt_aes128_ccm(NULL, ct, 4, ccm_vecs[0].key, ccm_vecs[0].nonce, 8, NULL, 0, 8, ct) !=
              PAL_STATUS_SUCCESS,
          "AES-CCM: input shorter than the MAC is rejected");

    // The library allocates its instances through our pool.
    for (int round = 0; round < 3; round++) {
        optiga_util_t *u = optiga_util_create(0, cb, NULL);
        optiga_crypt_t *c = optiga_crypt_create(0, cb, NULL);
        CHECK(u && c, "util + crypt instances fit the static pool (round %d)", round);
        if (c)
            optiga_crypt_destroy(c);
        if (u)
            optiga_util_destroy(u);
    }

    // No chip: every call fails, quickly, and never returns secret bytes.
    uint32_t t0 = hw_millis();
    uint8_t proof[32] = {1}, secret[32], left = 77;
    memset(secret, 0xcc, sizeof(secret));
    CHECK(opt_release(proof, secret, &left) == SE_ERROR, "release with no chip: error");
    int zero = 1;
    for (int j = 0; j < 32; j++)
        zero &= secret[j] == 0;
    CHECK(zero, "release with no chip: secret buffer wiped");
    CHECK(opt_provision(proof, 10, proof, secret) == SE_ERROR, "provision with no chip: error");
    CHECK(opt_attempts_left(&left) == SE_ERROR, "attempts_left with no chip: error");
    CHECK(opt_wipe() == SE_ERROR, "wipe with no chip: error");
    CHECK(opt_pair() == SE_ERROR, "pair with no chip: error");
    uint32_t ms = hw_millis() - t0;
    CHECK(i2c_calls > 0 && ms < 30000, "no-chip calls hit the bus and gave up (%d transfers, %u ms)", i2c_calls, ms);

    printf("%d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
