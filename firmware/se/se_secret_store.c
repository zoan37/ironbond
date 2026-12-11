#include "se_secret_store.h"

#include <string.h>

#include "chacha20poly1305/rfc7539.h"
#include "consteq.h"
#include "hmac.h"
#include "hw/rng.h"
#include "hw/storage.h"
#include "hw/zeroize.h"
#include "sha2.h"

// Record format: "IBSE" (4) | version=1 (1) | nonce (12) | ciphertext (len) | tag (16)
#define SS_MAGIC "IBSE"
#define SS_VERSION 1u
#define SS_HDR_LEN (4u + 1u + 12u)
#define SS_TAG_LEN 16u
#define SS_MAX_NAME 15u
#define SS_MAX_REC (SS_HDR_LEN + SE_SECRET_STORE_MAX_LEN + SS_TAG_LEN)

static int derive_record_key(const char *name, size_t name_len, uint8_t key[32])
{
    static const char bind_domain[] = "ironbond/se-pair-bind/v1|";
    static const char key_domain[] = "ironbond/se-pair-key/v1|";
    uint8_t seed_in[32], bound[32];
    SHA256_CTX s;
    sha256_Init(&s);
    sha256_Update(&s, (const uint8_t *)bind_domain, sizeof(bind_domain) - 1);
    sha256_Update(&s, (const uint8_t *)name, (uint32_t)name_len);
    sha256_Final(&s, seed_in);

    int rc = hw_device_bind(seed_in, bound);
    if (rc == 0) {
        HMAC_SHA256_CTX h;
        hmac_sha256_Init(&h, bound, sizeof(bound));
        hmac_sha256_Update(&h, (const uint8_t *)key_domain, sizeof(key_domain) - 1);
        hmac_sha256_Update(&h, (const uint8_t *)name, (uint32_t)name_len);
        hmac_sha256_Final(&h, key);
        hw_zeroize(&h, sizeof(h));
    }
    hw_zeroize(&s, sizeof(s));
    hw_zeroize(seed_in, sizeof(seed_in));
    hw_zeroize(bound, sizeof(bound));
    return rc == 0 ? 0 : -1;
}

static __attribute__((noinline)) void ss_scrub_stack(void)
{
    uint8_t z[512];
    hw_zeroize(z, sizeof(z));
}

int se_secret_store_write(const char *name, const uint8_t *pt, size_t len)
{
    if (!name || !pt || len == 0 || len > SE_SECRET_STORE_MAX_LEN)
        return -1;
    size_t name_len = strlen(name);
    if (name_len == 0 || name_len > SS_MAX_NAME)
        return -1;

    _Alignas(4) uint8_t key[32];
    _Alignas(4) uint8_t nonce[12];
    _Alignas(4) uint8_t aligned_pt[SE_SECRET_STORE_MAX_LEN];
    _Alignas(4) uint8_t aligned_ct[SE_SECRET_STORE_MAX_LEN];
    uint8_t rec[SS_MAX_REC], aad[SS_HDR_LEN + SS_MAX_NAME];
    chacha20poly1305_ctx c;
    int rc = -1;

    if (derive_record_key(name, name_len, key) != 0)
        goto out;

    memcpy(rec, SS_MAGIC, 4);
    rec[4] = SS_VERSION;
    hw_rng_fill(nonce, sizeof(nonce));
    memcpy(rec + 5, nonce, sizeof(nonce));

    memcpy(aad, rec, SS_HDR_LEN);
    memcpy(aad + SS_HDR_LEN, name, name_len);
    size_t aad_len = SS_HDR_LEN + name_len;
    memcpy(aligned_pt, pt, len);

    rfc7539_init(&c, key, nonce);
    rfc7539_auth(&c, aad, aad_len);
    chacha20poly1305_encrypt(&c, aligned_pt, aligned_ct, len);
    rfc7539_finish(&c, aad_len, len, rec + SS_HDR_LEN + len);
    memcpy(rec + SS_HDR_LEN, aligned_ct, len);

    rc = hw_storage_write(name, rec, SS_HDR_LEN + len + SS_TAG_LEN) == 0 ? 0 : -1;
out:
    hw_zeroize(key, sizeof(key));
    hw_zeroize(nonce, sizeof(nonce));
    hw_zeroize(aligned_pt, sizeof(aligned_pt));
    hw_zeroize(aligned_ct, sizeof(aligned_ct));
    hw_zeroize(rec, sizeof(rec));
    hw_zeroize(aad, sizeof(aad));
    hw_zeroize(&c, sizeof(c));
    ss_scrub_stack();
    return rc;
}

int se_secret_store_read(const char *name, uint8_t *pt, size_t len)
{
    if (!name || !pt || len == 0 || len > SE_SECRET_STORE_MAX_LEN)
        return -1;
    hw_zeroize(pt, len);
    size_t name_len = strlen(name);
    if (name_len == 0 || name_len > SS_MAX_NAME)
        return -1;

    _Alignas(4) uint8_t key[32];
    _Alignas(4) uint8_t nonce[12];
    _Alignas(4) uint8_t aligned_ct[SE_SECRET_STORE_MAX_LEN];
    _Alignas(4) uint8_t tmp[SE_SECRET_STORE_MAX_LEN];
    uint8_t rec[SS_MAX_REC], aad[SS_HDR_LEN + SS_MAX_NAME], tag[SS_TAG_LEN];
    chacha20poly1305_ctx c;
    volatile int rc = SE_SECRET_ERROR;  // fail closed in stack memory against glitching
    volatile int tag_ok1 = 0;
    volatile int tag_ok2 = 0;
    size_t want = SS_HDR_LEN + len + SS_TAG_LEN;

    int got = hw_storage_read(name, rec, sizeof(rec));
    if (got == HW_STORAGE_NOT_FOUND) {
        rc = SE_SECRET_NOT_FOUND;
        goto out;
    }
    if (got != (int)want || memcmp(rec, SS_MAGIC, 4) != 0 || rec[4] != SS_VERSION)
        goto out;

    if (derive_record_key(name, name_len, key) != 0)
        goto out;

    memcpy(aad, rec, SS_HDR_LEN);
    memcpy(aad + SS_HDR_LEN, name, name_len);
    size_t aad_len = SS_HDR_LEN + name_len;
    memcpy(nonce, rec + 5, sizeof(nonce));
    memcpy(aligned_ct, rec + SS_HDR_LEN, len);

    rfc7539_init(&c, key, nonce);
    rfc7539_auth(&c, aad, aad_len);
    chacha20poly1305_decrypt(&c, aligned_ct, tmp, len);
    rfc7539_finish(&c, aad_len, len, tag);

    // Independent dual AEAD tag check so a single skip, 2-insn burst, or R0 glitch
    // cannot release a tampered SE pairing secret.
    tag_ok1 = consteq(tag, rec + SS_HDR_LEN + len, SS_TAG_LEN);
    tag_ok2 = consteq(tag, rec + SS_HDR_LEN + len, SS_TAG_LEN);
    if (tag_ok1 == 1 && tag_ok2 == 1) {
        memcpy(pt, tmp, len);
        if (tag_ok1 == 1 && tag_ok2 == 1)
            rc = SE_SECRET_OK;
        else
            hw_zeroize(pt, len);
    }
out:
    hw_zeroize(key, sizeof(key));
    hw_zeroize(nonce, sizeof(nonce));
    hw_zeroize(aligned_ct, sizeof(aligned_ct));
    hw_zeroize(rec, sizeof(rec));
    hw_zeroize(aad, sizeof(aad));
    hw_zeroize(tmp, sizeof(tmp));
    hw_zeroize(tag, sizeof(tag));
    hw_zeroize(&c, sizeof(c));
    ss_scrub_stack();
    int final_rc = rc;
    if (final_rc == SE_SECRET_OK && (tag_ok1 != 1 || tag_ok2 != 1)) {
        hw_zeroize(pt, len);
        final_rc = SE_SECRET_ERROR;
    }
    return final_rc;
}
