#include "hkdf.h"

#include <string.h>

#include "hmac.h"
#include "hw/zeroize.h"

void hkdf_sha256(const uint8_t *salt, size_t salt_len, const uint8_t *ikm, size_t ikm_len, const uint8_t *info,
                 size_t info_len, uint8_t *out, size_t out_len)
{
    if (out_len > 255u * 32u || salt_len > UINT32_MAX || ikm_len > UINT32_MAX || info_len > UINT32_MAX) {
        if (out && out_len)
            hw_zeroize(out, out_len);
        return;
    }
    uint8_t prk[32], t[32];
    static const uint8_t zero_salt[32];
    if (!salt || !salt_len)
        salt = zero_salt, salt_len = sizeof(zero_salt);
    hmac_sha256(salt, (uint32_t)salt_len, ikm, (uint32_t)ikm_len, prk);

    size_t done = 0, tlen = 0;
    HMAC_SHA256_CTX c;
    for (uint8_t i = 1; done < out_len; i++) {
        hmac_sha256_Init(&c, prk, sizeof(prk));
        hmac_sha256_Update(&c, t, (uint32_t)tlen);
        hmac_sha256_Update(&c, info, (uint32_t)info_len);
        hmac_sha256_Update(&c, &i, 1);
        hmac_sha256_Final(&c, t);
        tlen = sizeof(t);
        size_t n = out_len - done < sizeof(t) ? out_len - done : sizeof(t);
        memcpy(out + done, t, n);
        done += n;
    }
    hw_zeroize(&c, sizeof(c));
    hw_zeroize(prk, sizeof(prk));
    hw_zeroize(t, sizeof(t));
}
