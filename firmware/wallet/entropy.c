#include "entropy.h"

#include <string.h>

#include "hw/zeroize.h"
#include "sha2.h"

// Cutoffs from SP 800-90B 4.4 with alpha = 2^-20 and H = 2 bits/byte:
// RCT: 1 + ceil(20 / H) = 11. APT: binomial(511, 1/4) tail <= 2^-20 -> 178 (W = 512).
#define RCT_CUTOFF 11
#define APT_WINDOW 512
#define APT_CUTOFF 178

static const char TAG[] = "clearsign/seed-entropy/v1";

entropy_err_t entropy_health_check(const uint8_t *s, size_t len)
{
    if (len < ENTROPY_SAMPLE_LEN)
        return ENTROPY_ERR_SHORT;

    size_t run = 1;
    for (size_t i = 1; i < len; i++) {
        run = (s[i] == s[i - 1]) ? run + 1 : 1;
        if (run >= RCT_CUTOFF)
            return ENTROPY_ERR_REPEAT;
    }

    for (size_t w = 0; w + APT_WINDOW <= len; w += APT_WINDOW) {
        size_t count = 0;
        for (size_t i = w; i < w + APT_WINDOW; i++)
            count += s[i] == s[w];
        if (count >= APT_CUTOFF)
            return ENTROPY_ERR_PROPORTION;
    }
    return ENTROPY_OK;
}

static void put_u32(SHA256_CTX *c, uint32_t v)
{
    uint8_t b[4] = {v >> 24, v >> 16, v >> 8, v};
    sha256_Update(c, b, 4);
}

entropy_err_t entropy_mix(const entropy_source_t *src, size_t n, const char *dice, uint8_t out[32])
{
    size_t rolls = strlen(dice);
    for (size_t i = 0; i < rolls; i++)
        if (dice[i] < '1' || dice[i] > '6')
            return ENTROPY_ERR_DICE_BAD;
    if (rolls < ENTROPY_MIN_DICE)
        return ENTROPY_ERR_DICE_FEW;
    if (n == 0 || n > ENTROPY_MAX_SOURCES)
        return ENTROPY_ERR_NO_SOURCE;
    for (size_t i = 0; i < n; i++) {
        entropy_err_t e = entropy_health_check(src[i].data, src[i].len);
        if (e != ENTROPY_OK)
            return e;
    }

    SHA256_CTX c;
    sha256_Init(&c);
    sha256_Update(&c, (const uint8_t *)TAG, sizeof(TAG) - 1);
    for (size_t i = 0; i < n; i++) {
        size_t nl = strlen(src[i].name);
        put_u32(&c, nl);
        sha256_Update(&c, (const uint8_t *)src[i].name, nl);
        put_u32(&c, src[i].len);
        sha256_Update(&c, src[i].data, src[i].len);
    }
    put_u32(&c, rolls);
    sha256_Update(&c, (const uint8_t *)dice, rolls);
    sha256_Final(&c, out);
    hw_zeroize(&c, sizeof(c));
    return ENTROPY_OK;
}

const char *entropy_strerror(entropy_err_t e)
{
    switch (e) {
    case ENTROPY_OK: return "ok";
    case ENTROPY_ERR_DICE_FEW: return "need at least 99 dice rolls";
    case ENTROPY_ERR_DICE_BAD: return "dice rolls must be 1-6";
    case ENTROPY_ERR_NO_SOURCE: return "no hardware RNG source";
    case ENTROPY_ERR_SHORT: return "RNG sample too short";
    case ENTROPY_ERR_REPEAT: return "RNG health: stuck output";
    case ENTROPY_ERR_PROPORTION: return "RNG health: biased output";
    }
    return "unknown";
}
