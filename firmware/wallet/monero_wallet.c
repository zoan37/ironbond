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

int xmr_public_keys(const uint32_t *path, size_t n, uint32_t major, uint32_t minor, uint8_t spend_pub[32],
                    uint8_t view_pub[32])
{
    bignum256modm spend, view, m;
    ge25519 ALIGN(16) S, V, M, D, C;
    if (account_keys(path, n, spend, view))
        return -1;
    ge25519_scalarmult_base_wrapper(&S, spend);
    if (major == 0 && minor == 0) {  // primary address: spend and view public keys
        ge25519_scalarmult_base_wrapper(&V, view);
        ge25519_pack(spend_pub, &S);
        ge25519_pack(view_pub, &V);
    } else {  // subaddress
        subaddress_scalar(m, major, minor, view);
        ge25519_scalarmult_base_wrapper(&M, m);
        ge25519_add(&D, &S, &M, 0);
        ge25519_scalarmult(&C, &D, view);
        ge25519_pack(spend_pub, &D);
        ge25519_pack(view_pub, &C);
        hw_zeroize(m, sizeof(m));
    }
    hw_zeroize(spend, sizeof(spend));
    hw_zeroize(view, sizeof(view));
    ct_declassify(spend_pub, 32);  // public keys
    ct_declassify(view_pub, 32);
    return 0;
}

int xmr_address(const uint32_t *path, size_t n, uint32_t major, uint32_t minor, char *out, size_t cap)
{
    uint8_t data[69], h[32];
    data[0] = major == 0 && minor == 0 ? 0x12 : 0x2a;
    if (xmr_public_keys(path, n, major, minor, data + 1, data + 33))
        return -1;
    keccak_256(data, 65, h);
    memcpy(data + 65, h, 4);
    return xmr_base58_encode(data, sizeof(data), out, cap);
}

// ---- key images ------------------------------------------------------------------------------

#include "hw/rng.h"

static int varint(uint8_t *out, uint32_t v)
{
    int n = 0;
    while (v >= 0x80) {
        out[n++] = (uint8_t)(v | 0x80);
        v >>= 7;
    }
    out[n++] = (uint8_t)v;
    return n;
}

void xmr_hash_to_scalar(const uint8_t *data, size_t len, uint8_t out[32])
{
    bignum256modm s;
    hash_to_scalar(s, data, len);
    contract256_modm(out, s);
}

int xmr_hash_to_point(const uint8_t hash[32], uint8_t out[32])
{
    ge25519 ALIGN(16) p;
    ge25519_fromfe_frombytes_vartime(&p, hash);
    ge25519_pack(out, &p);
    return 0;
}

static void hp(ge25519 *r, const uint8_t key[32])  // Hp(key) = 8 * ge_fromfe(keccak(key))
{
    uint8_t h[32];
    ge25519 ALIGN(16) p;
    keccak_256(key, 32, h);
    ge25519_fromfe_frombytes_vartime(&p, h);
    ge25519_mul8(r, &p);
}

void xmr_hash_to_ec(const uint8_t key[32], uint8_t out[32])
{
    ge25519 ALIGN(16) p;
    hp(&p, key);
    ge25519_pack(out, &p);
}

int xmr_key_derivation(const uint8_t pub[32], const uint8_t sec[32], uint8_t out[32])
{
    ge25519 ALIGN(16) P, sP, D;
    bignum256modm s;
    if (!ge25519_unpack_vartime(&P, pub))
        return -1;
    expand256_modm(s, sec, 32);
    ge25519_scalarmult(&sP, &P, s);
    ge25519_mul8(&D, &sP);
    ge25519_pack(out, &D);
    hw_zeroize(s, sizeof(s));
    return 0;
}

// Hs(derivation || varint(index)) + base
static void derive_secret(bignum256modm r, const uint8_t derivation[32], uint32_t index, const bignum256modm base)
{
    uint8_t buf[32 + 5];
    bignum256modm s;
    memcpy(buf, derivation, 32);
    hash_to_scalar(s, buf, 32u + (size_t)varint(buf + 32, index));
    add256_modm(r, s, base);
    hw_zeroize(s, sizeof(s));
    hw_zeroize(buf, sizeof(buf));
}

void xmr_derive_secret_key(const uint8_t derivation[32], uint32_t index, const uint8_t base[32], uint8_t out[32])
{
    bignum256modm b, r;
    expand256_modm(b, base, 32);
    derive_secret(r, derivation, index, b);
    contract256_modm(out, r);
    hw_zeroize(b, sizeof(b));
    hw_zeroize(r, sizeof(r));
}

int xmr_generate_key_image(const uint8_t pub[32], const uint8_t sec[32], uint8_t out[32])
{
    ge25519 ALIGN(16) H, I;
    bignum256modm x;
    hp(&H, pub);
    expand256_modm(x, sec, 32);
    ge25519_scalarmult(&I, &H, x);
    ge25519_pack(out, &I);
    hw_zeroize(x, sizeof(x));
    return 0;
}

// A 32-byte scalar is canonical if it is already reduced mod l.
static bool canonical(const uint8_t s[32])
{
    bignum256modm m;
    uint8_t back[32];
    expand256_modm(m, s, 32);
    contract256_modm(back, m);
    return memcmp(back, s, 32) == 0;
}

// c' = Hs(prefix || c*P + r*G || r*Hp(P) + c*I); valid iff c' == c.
bool xmr_ring1_check(const uint8_t prefix[32], const uint8_t image[32], const uint8_t pub[32], const uint8_t sig[64])
{
    ge25519 ALIGN(16) P, I, H, A, B;
    bignum256modm c, r, c2;
    uint8_t buf[96], cc[32];
    if (!canonical(sig) || !canonical(sig + 32) || !ge25519_unpack_vartime(&I, image) ||
        !ge25519_unpack_vartime(&P, pub))
        return false;
    expand256_modm(c, sig, 32);
    expand256_modm(r, sig + 32, 32);
    hp(&H, pub);
    ge25519_double_scalarmult_vartime(&A, &P, c, r);
    ge25519_double_scalarmult_vartime2(&B, &H, r, &I, c);
    memcpy(buf, prefix, 32);
    ge25519_pack(buf + 32, &A);
    ge25519_pack(buf + 64, &B);
    hash_to_scalar(c2, buf, sizeof(buf));
    contract256_modm(cc, c2);
    return memcmp(cc, sig, 32) == 0;
}

int xmr_key_image(const uint32_t *path, size_t n, const uint8_t tx_pub[32], uint32_t index, uint32_t major,
                  uint32_t minor, const uint8_t out_key[32], uint8_t ki[32], uint8_t sig[64])
{
    bignum256modm spend, view, x, m, k, c, r;
    ge25519 ALIGN(16) X, H, I, A, B;
    uint8_t deriv[32], buf[96], xb[32], seed[32 + 32 + 32 + 32];
    int rc = -1;
    if (account_keys(path, n, spend, view))
        return -1;
    contract256_modm(xb, view);
    if (xmr_key_derivation(tx_pub, xb, deriv))  // 8 * view * R
        goto out;
    derive_secret(x, deriv, index, spend);  // x = Hs(8aR || index) + b
    if (major || minor) {
        subaddress_scalar(m, major, minor, view);
        add256_modm(x, x, m);
    }
    ge25519_scalarmult_base_wrapper(&X, x);
    ge25519_pack(xb, &X);
    ct_declassify(xb, 32);  // x*G is public: it must equal the output key P
    if (memcmp(xb, out_key, 32) != 0)  // not this account's output (or wrong index/subaddress)
        goto out;

    hp(&H, out_key);
    ge25519_scalarmult(&I, &H, x);
    ge25519_pack(ki, &I);
    ct_declassify(ki, 32);  // the key image is public (it goes on chain when the output is spent)

    // Proof: Monero's ring signature with one member and prefix hash = the key image.
    // Hedged nonce: k = Hs(domain || x || ki || hardware randomness), so a weak RNG
    // alone can't expose x, and a fixed k is never reused across key images.
    memcpy(seed, "clearsign/xmr-key-image-nonce\0\0\0", 32);
    contract256_modm(seed + 32, x);
    memcpy(seed + 64, ki, 32);
    hw_rng_fill(seed + 96, 32);
    hash_to_scalar(k, seed, sizeof(seed));
    ge25519_scalarmult_base_wrapper(&A, k);
    ge25519_scalarmult(&B, &H, k);
    memcpy(buf, ki, 32);
    ge25519_pack(buf + 32, &A);
    ge25519_pack(buf + 64, &B);
    hash_to_scalar(c, buf, sizeof(buf));
    mul256_modm(r, c, x);
    sub256_modm(r, k, r);  // r = k - c*x
    contract256_modm(sig, c);
    contract256_modm(sig + 32, r);
    ct_declassify(sig, 64);  // the proof is public
    // Check our own proof before it leaves: a fault in the math must not release a
    // bad r (r and c with a known k would give x away).
    rc = xmr_ring1_check(ki, ki, out_key, sig) ? 0 : -1;
    if (rc)
        memset(sig, 0, 64), memset(ki, 0, 32);
out:
    hw_zeroize(spend, sizeof(spend));
    hw_zeroize(view, sizeof(view));
    hw_zeroize(x, sizeof(x));
    hw_zeroize(m, sizeof(m));
    hw_zeroize(k, sizeof(k));
    hw_zeroize(r, sizeof(r));
    hw_zeroize(seed, sizeof(seed));
    hw_zeroize(xb, sizeof(xb));
    hw_zeroize(deriv, sizeof(deriv));
    return rc;
}
