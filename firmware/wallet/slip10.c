#include "slip10.h"

#include <string.h>

#include "bip32.h"
#include "hmac.h"
#include "hw/zeroize.h"

int slip10_ed25519_derive(const uint8_t *seed, size_t seed_len, const uint32_t *path, size_t n, uint8_t key[32],
                          uint8_t chain[32])
{
    if (!seed || !key || !chain || (n > 0 && !path))
        return -1;
    uint8_t I[64], data[37];
    static const char curve[] = "ed25519 seed";
    hmac_sha512((const uint8_t *)curve, sizeof(curve) - 1, seed, (uint32_t)seed_len, I);
    for (size_t i = 0; i < n; i++) {
        if (!(path[i] & BIP32_HARDENED)) {  // Ed25519 has no public derivation
            hw_zeroize(I, sizeof(I));
            hw_zeroize(data, sizeof(data));
            return -1;
        }
        data[0] = 0;
        memcpy(data + 1, I, 32);
        data[33] = path[i] >> 24, data[34] = path[i] >> 16, data[35] = path[i] >> 8, data[36] = (uint8_t)path[i];
        uint8_t c[32];
        memcpy(c, I + 32, 32);
        hmac_sha512(c, 32, data, sizeof(data), I);
        hw_zeroize(c, sizeof(c));
    }
    memcpy(key, I, 32);
    memcpy(chain, I + 32, 32);
    hw_zeroize(I, sizeof(I));
    hw_zeroize(data, sizeof(data));
    return 0;
}
