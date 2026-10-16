#include "monero_wallet.h"

#include <string.h>

#include "bip32.h"
#include "ct.h"
#include "hw/zeroize.h"
#include "ed25519-donna.h"
#include "sha3.h"
#include "slip10.h"
#include "wallet.h"

static const char ALPHABET[] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
static const int BLOCK_CHARS[9] = {0, 2, 3, 5, 6, 7, 9, 10, 11};  // encoded size of a 0..8-byte block

int xmr_base58_encode(const uint8_t *data, size_t len, char *out, size_t cap)
{
    size_t full = len / 8, rest = len % 8, n = full * 11 + (size_t)BLOCK_CHARS[rest];
    if (n + 1 > cap)
        return -1;
    char *o = out;
    for (size_t b = 0; b <= full; b++) {
        size_t bl = b < full ? 8 : rest;
        if (!bl)
            break;
        uint64_t v = 0;
        for (size_t i = 0; i < bl; i++)
            v = v << 8 | data[8 * b + i];  // big-endian block
        int chars = BLOCK_CHARS[bl];
        for (int i = chars - 1; i >= 0; i--, v /= 58)
            o[i] = ALPHABET[v % 58];
        o += chars;
    }
    *o = 0;
    return 0;
}

bool wallet_xmr_path_ok(const uint32_t *p, size_t n)
{
    const uint32_t H = BIP32_HARDENED;
    return n == 3 && p[0] == (44 | H) && p[1] == (128 | H) && p[2] >= H && p[2] < (100 | H);
}

// Monero's Hs: Keccak-256, then reduce mod the group order.
static void hash_to_scalar(bignum256modm r, const uint8_t *data, size_t len)
{
    uint8_t h[32];
    keccak_256(data, len, h);
    expand256_modm(r, h, 32);
    hw_zeroize(h, sizeof(h));
}

// m = Hs("SubAddr\0" || view || major || minor), indices little-endian.
static void subaddress_scalar(bignum256modm r, uint32_t major, uint32_t minor, const bignum256modm view)
{
    uint8_t data[8 + 32 + 8];
    memcpy(data, "SubAddr", 8);  // includes the NUL
    contract256_modm(data + 8, view);
    for (int i = 0; i < 4; i++) {
        data[40 + i] = (uint8_t)(major >> (8 * i));
        data[44 + i] = (uint8_t)(minor >> (8 * i));
    }
    hash_to_scalar(r, data, sizeof(data));
    hw_zeroize(data, sizeof(data));
}

// spend and view secret scalars for an account.
static int account_keys(const uint32_t *path, size_t n, bignum256modm spend, bignum256modm view)
{
    uint8_t k[32], chain[32], buf[32];
    const char *why;
    if (!wallet_xmr_path_ok(path, n) || wallet_slip10_ed25519(path, n, k, chain, &why))
        return -1;
    expand256_modm(spend, k, 32);  // sc_reduce32
    contract256_modm(buf, spend);
    hash_to_scalar(view, buf, 32);
    hw_zeroize(k, sizeof(k));
    hw_zeroize(chain, sizeof(chain));
    hw_zeroize(buf, sizeof(buf));
    return 0;
}

int xmr_view_key(const uint32_t *path, size_t n, uint8_t out[32])
{
    bignum256modm spend, view;
    int rc = account_keys(path, n, spend, view);
    if (rc == 0)
        contract256_modm(out, view);
    hw_zeroize(spend, sizeof(spend));
    hw_zeroize(view, sizeof(view));
    return rc;
}

int xmr_address(const uint32_t *path, size_t n, uint32_t major, uint32_t minor, char *out, size_t cap)
{
    bignum256modm spend, view, m;
    ge25519 ALIGN(16) S, V, M, D, C;
    uint8_t data[69], h[32];
    if (account_keys(path, n, spend, view))
        return -1;
    ge25519_scalarmult_base_wrapper(&S, spend);
    if (major == 0 && minor == 0) {  // primary address: spend and view public keys
        data[0] = 0x12;
        ge25519_scalarmult_base_wrapper(&V, view);
        ge25519_pack(data + 1, &S);
        ge25519_pack(data + 33, &V);
    } else {  // subaddress
        data[0] = 0x2a;
        subaddress_scalar(m, major, minor, view);
        ge25519_scalarmult_base_wrapper(&M, m);
        ge25519_add(&D, &S, &M, 0);
        ge25519_scalarmult(&C, &D, view);
        ge25519_pack(data + 1, &D);
        ge25519_pack(data + 33, &C);
    }
    hw_zeroize(spend, sizeof(spend));
    hw_zeroize(view, sizeof(view));
    ct_declassify(data, 65);  // the address is public
    keccak_256(data, 65, h);
    memcpy(data + 65, h, 4);
    return xmr_base58_encode(data, sizeof(data), out, cap);
}
