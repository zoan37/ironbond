#include "bip32.h"

#include "ct.h"

#include <string.h>

#include "hmac.h"
#include "hw/zeroize.h"
#include "secp.h"

static int from_hmac(const uint8_t I[64], bip32_node_t *out)
{
    memcpy(out->key, I, 32);
    memcpy(out->chain, I + 32, 32);
    return 0;
}

int bip32_master(const uint8_t *seed, size_t len, bip32_node_t *out)
{
    uint8_t I[64];
    if (!seed || !out || !secp_ctx())
        return -1;
    hmac_sha512((const uint8_t *)"Bitcoin seed", 12, seed, len, I);
    int ok = secp256k1_ec_seckey_verify(secp_ctx(), I);  // 0 < IL < n
    ct_declassify(&ok, sizeof(ok));                       // fails with probability ~2^-127
    if (ok)
        from_hmac(I, out);
    hw_zeroize(I, sizeof(I));
    return ok ? 0 : -1;
}

int bip32_child(const bip32_node_t *parent, uint32_t index, bip32_node_t *child)
{
    const secp256k1_context *ctx = secp_ctx();
    uint8_t data[37], I[64];

    if (!ctx)
        return -1;
    if (index & BIP32_HARDENED) {
        data[0] = 0;
        memcpy(data + 1, parent->key, 32);
    } else {
        secp256k1_pubkey pub;
        size_t plen = 33;
        int okp = secp256k1_ec_pubkey_create(ctx, &pub, parent->key);
        ct_declassify(&okp, sizeof(okp));
        if (!okp)
            return -1;
        ct_declassify(&pub, sizeof(pub));  // the parent public key is public (it's in the xpub)
        secp256k1_ec_pubkey_serialize(ctx, data, &plen, &pub, SECP256K1_EC_COMPRESSED);
    }
    data[33] = index >> 24, data[34] = index >> 16, data[35] = index >> 8, data[36] = index;
    hmac_sha512(parent->chain, 32, data, sizeof(data), I);

    // k_i = IL + k_par (mod n). tweak_add fails if IL >= n or the result is 0,
    // which are exactly BIP32's "invalid child" cases.
    uint8_t key[32];
    memcpy(key, parent->key, 32);
    int ok = secp256k1_ec_seckey_tweak_add(ctx, key, I);
    ct_declassify(&ok, sizeof(ok));
    if (ok) {
        memcpy(child->key, key, 32);
        memcpy(child->chain, I + 32, 32);
    }
    hw_zeroize(key, sizeof(key));
    hw_zeroize(I, sizeof(I));
    hw_zeroize(data, sizeof(data));
    return ok ? 0 : -1;
}

int bip32_parse_path(const char *s, uint32_t *path, size_t max, size_t *n)
{
    if (!s || !n || (max > 0 && !path))
        return -1;
    *n = 0;
    if (s[0] != 'm')
        return -1;
    s++;
    while (*s) {
        if (*s++ != '/' || *n >= max || *s < '0' || *s > '9')
            return -1;
        uint64_t v = 0;
        while (*s >= '0' && *s <= '9') {
            v = v * 10 + (*s++ - '0');
            if (v >= BIP32_HARDENED)
                return -1;
        }
        if (*s == '\'' || *s == 'h' || *s == 'H') {
            v |= BIP32_HARDENED;
            s++;
        }
        path[(*n)++] = (uint32_t)v;
    }
    return 0;
}

int bip32_derive(const uint8_t *seed, size_t seed_len, const uint32_t *path, size_t n, bip32_node_t *out)
{
    bip32_node_t node;
    int rc = bip32_master(seed, seed_len, &node);
    for (size_t i = 0; rc == 0 && i < n; i++)
        rc = bip32_child(&node, path[i], &node);
    if (rc == 0)
        *out = node;
    hw_zeroize(&node, sizeof(node));
    return rc;
}
