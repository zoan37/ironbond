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

// Scrub residual stack frames left by vendored ed25519-donna scalar helpers
// without modifying hash-pinned upstream files.
static __attribute__((noinline)) void monero_scrub_stack(void)
{
    uint8_t z[512];
    hw_zeroize(z, sizeof(z));
}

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
    hw_zeroize(s, sizeof(s));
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
    hw_zeroize(&P, sizeof(P));
    hw_zeroize(&sP, sizeof(sP));
    hw_zeroize(&D, sizeof(D));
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

// The one-time secret x for an output this account received (and the amount key
// s = Hs(8aR || index) that encrypts its amount and mask). Returns -1 unless
// x*G == out_key, i.e. unless the output really is this account's.
static int onetime(const uint32_t *path, size_t n, const uint8_t tx_pub[32], uint32_t index, uint32_t major,
                   uint32_t minor, const uint8_t out_key[32], bignum256modm x, uint8_t amount_key[32])
{
    bignum256modm spend, view, m, s0;
    ge25519 ALIGN(16) X;
    uint8_t deriv[32], buf[32 + 5], xb[32];
    int rc = -1;
    if (account_keys(path, n, spend, view))
        return -1;
    contract256_modm(xb, view);
    if (xmr_key_derivation(tx_pub, xb, deriv))  // 8 * view * R
        goto out;
    memcpy(buf, deriv, 32);
    hash_to_scalar(s0, buf, 32u + (size_t)varint(buf + 32, index));  // amount key
    add256_modm(x, s0, spend);  // x = Hs(8aR || index) + b
    if (major || minor) {
        subaddress_scalar(m, major, minor, view);
        add256_modm(x, x, m);
    }
    ge25519_scalarmult_base_wrapper(&X, x);
    ge25519_pack(xb, &X);
    ct_declassify(xb, 32);  // x*G is public: it must equal the output key P
    if (memcmp(xb, out_key, 32) != 0)  // not this account's output (or wrong index/subaddress)
        goto out;
    if (amount_key)
        contract256_modm(amount_key, s0);
    rc = 0;
out:
    hw_zeroize(spend, sizeof(spend));
    hw_zeroize(view, sizeof(view));
    hw_zeroize(m, sizeof(m));
    hw_zeroize(s0, sizeof(s0));
    hw_zeroize(deriv, sizeof(deriv));
    hw_zeroize(buf, sizeof(buf));
    hw_zeroize(xb, sizeof(xb));
    if (rc)
        hw_zeroize(x, sizeof(bignum256modm));
    return rc;
}

int xmr_onetime(const uint32_t *path, size_t n, const uint8_t tx_pub[32], uint32_t index, uint32_t major,
                uint32_t minor, const uint8_t out_key[32], uint8_t x[32], uint8_t amount_key[32])
{
    bignum256modm xs;
    int rc = onetime(path, n, tx_pub, index, major, minor, out_key, xs, amount_key);
    if (rc == 0)
        contract256_modm(x, xs);
    hw_zeroize(xs, sizeof(xs));
    return rc;
}

__attribute__((noinline)) static uint32_t xmr_ring1_once(const uint8_t prefix[32], const uint8_t image[32],
                                                         const uint8_t pub[32], const uint8_t sig[64])
{
    return xmr_ring1_check(prefix, image, pub, sig) ? XMR_CHECK_OK : XMR_CHECK_BAD;
}

uint32_t xmr_ring1_verify_checked(const uint8_t prefix[32], const uint8_t image[32], const uint8_t pub[32],
                                  const uint8_t sig[64])
{
    volatile uint32_t r1 = xmr_ring1_once(prefix, image, pub, sig);
    volatile uint32_t rc = XMR_CHECK_BAD;
    volatile uint32_t r2 = XMR_CHECK_BAD;
    r2 = xmr_ring1_once(prefix, image, pub, sig);
    if (r1 == XMR_CHECK_OK && r2 == XMR_CHECK_OK) {
        if (r1 == XMR_CHECK_OK && r2 == XMR_CHECK_OK)
            rc = XMR_CHECK_OK;
    }
    uint32_t out = rc;
    if (out == XMR_CHECK_OK && (r1 != XMR_CHECK_OK || r2 != XMR_CHECK_OK))
        out = XMR_CHECK_BAD;
    return out;
}

int xmr_key_image(const uint32_t *path, size_t n, const uint8_t tx_pub[32], uint32_t index, uint32_t major,
                  uint32_t minor, const uint8_t out_key[32], uint8_t ki[32], uint8_t sig[64])
{
    bignum256modm x, k, c, r;
    ge25519 ALIGN(16) H, I, A, B;
    uint8_t buf[96], seed[32 + 32 + 32 + 32];
    volatile int rc = -1;
    if (onetime(path, n, tx_pub, index, major, minor, out_key, x, NULL))
        return -1;

    hp(&H, out_key);
    ge25519_scalarmult(&I, &H, x);
    ge25519_pack(ki, &I);
    ct_declassify(ki, 32);  // the key image is public (it goes on chain when the output is spent)

    // Proof: Monero's ring signature with one member and prefix hash = the key image.
    // Hedged nonce: k = Hs(domain || x || ki || hardware randomness), so a weak RNG
    // alone can't expose x, and a fixed k is never reused across key images.
    memcpy(seed, "ironbond/xmr-key-image-nonce\0\0\0\0", 32);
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
    // Dual post-sign self-verification (Hamming-distant sentinel): a fault in the math
    // must not release a bad r (r and c with a known k would give x away).
    volatile uint32_t chk = xmr_ring1_verify_checked(ki, ki, out_key, sig);
    if (chk == XMR_CHECK_OK) {
        if (chk == XMR_CHECK_OK)
            rc = 0;
    }
    if (rc != 0 || chk != XMR_CHECK_OK) {
        rc = -1;
        hw_zeroize(sig, 64);
        hw_zeroize(ki, 32);
    }
    hw_zeroize(x, sizeof(x));
    hw_zeroize(k, sizeof(k));
    hw_zeroize(r, sizeof(r));
    hw_zeroize(seed, sizeof(seed));
    monero_scrub_stack();
    return rc;
}

// ---- spending (stage 2b): addresses, outputs, commitments, CLSAG ---------------------------

// Monero's second generator for amounts in commitments (rct::H).
static const uint8_t XMR_H[32] = {0x8b, 0x65, 0x59, 0x70, 0x15, 0x37, 0x99, 0xaf, 0x2a, 0xea, 0xdc, 0x9f, 0xf1, 0xad, 0xd0, 0xea,
                                  0x6c, 0x72, 0x51, 0xd5, 0x41, 0x54, 0xcf, 0xa9, 0x2c, 0x17, 0x3a, 0x0d, 0xd3, 0x9c, 0x1f, 0x94};
// 8^-1 mod l
static const uint8_t INV_EIGHT[32] = {0x79, 0x2f, 0xdc, 0xe2, 0x29, 0xe5, 0x06, 0x61, 0xd0, 0xda, 0x1c, 0x7d, 0xb3, 0x9d, 0xd3, 0x07,
                                      0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x06};

int xmr_base58_decode(const char *s, uint8_t *out, size_t cap, size_t *len)
{
    size_t n = strlen(s), full = n / 11, rest = n % 11, rest_bytes = 0, o = 0;
    for (size_t b = 1; b < 9; b++)
        if ((size_t)BLOCK_CHARS[b] == rest)
            rest_bytes = b;
    if (rest && !rest_bytes)
        return -1;
    if (full * 8 + rest_bytes > cap)
        return -1;
    for (size_t b = 0; b <= full; b++) {
        size_t chars = b < full ? 11 : rest, bytes = b < full ? 8 : rest_bytes;
        if (!chars)
            break;
        uint64_t v = 0;  // 11 base58 digits can exceed 2^64: that block is invalid
        for (size_t i = 0; i < chars; i++) {
            const char *p = strchr(ALPHABET, s[11 * b + i]);
            if (!p || !s[11 * b + i] || __builtin_mul_overflow(v, 58u, &v) || __builtin_add_overflow(v, (uint64_t)(p - ALPHABET), &v))
                return -1;
        }
        if (bytes < 8 && (v >> (8 * bytes)) != 0)
            return -1;  // doesn't fit the block size: not a valid encoding
        for (size_t i = 0; i < bytes; i++)
            out[o + i] = (uint8_t)(v >> (8 * (bytes - 1 - i)));
        o += bytes;
    }
    *len = o;
    return 0;
}

static bool xmr_valid_prime_order_point(const uint8_t bytes[32])
{
    static const uint8_t ID[32] = {1};  // Ed25519 identity point (0, 1)
    ge25519 ALIGN(16) P, Q, R;
    bignum256modm inv8;
    uint8_t re[32], qpack[32], rpack[32];
    if (!ge25519_unpack_vartime(&P, bytes))
        return false;
    ge25519_pack(re, &P);
    if (memcmp(re, bytes, 32) != 0)
        return false;  // non-canonical encoding
    ge25519_mul8(&Q, &P);
    ge25519_pack(qpack, &Q);
    if (memcmp(qpack, ID, 32) == 0)
        return false;  // small-order / identity point
    expand256_modm(inv8, INV_EIGHT, 32);
    ge25519_scalarmult(&R, &Q, inv8);
    ge25519_pack(rpack, &R);
    return memcmp(rpack, bytes, 32) == 0;  // zero torsion iff [8^-1]([8]P) == P
}

int xmr_address_decode(const char *s, xmr_addr_t *a)
{
    uint8_t raw[80], h[32];
    size_t n;
    memset(a, 0, sizeof(*a));
    if (xmr_base58_decode(s, raw, sizeof(raw), &n) || (n != 69 && n != 77))
        return -1;
    keccak_256(raw, n - 4, h);
    if (memcmp(h, raw + n - 4, 4))
        return -1;  // checksum
    if (raw[0] == 0x12 && n == 69)
        a->kind = XMR_ADDR_STANDARD;
    else if (raw[0] == 0x2a && n == 69)
        a->kind = XMR_ADDR_SUBADDRESS;
    else if (raw[0] == 0x13 && n == 77)
        a->kind = XMR_ADDR_INTEGRATED;
    else
        return -1;  // another network (testnet/stagenet) or type
    memcpy(a->spend, raw + 1, 32);
    memcpy(a->view, raw + 33, 32);
    if (a->kind == XMR_ADDR_INTEGRATED)
        memcpy(a->payment_id, raw + 65, 8);
    if (!xmr_valid_prime_order_point(a->spend) || !xmr_valid_prime_order_point(a->view))
        return -1;
    return 0;
}

static void scalar_from_u64(bignum256modm r, uint64_t v)
{
    uint8_t b[32] = {0};
    for (int i = 0; i < 8; i++)
        b[i] = (uint8_t)(v >> (8 * i));
    expand256_modm(r, b, 32);
    hw_zeroize(b, sizeof(b));
}

// C = mask*G + amount*H (constant time: the mask hides the amount)
void xmr_commit(const uint8_t mask[32], uint64_t amount, uint8_t out[32])
{
    bignum256modm m, v;
    ge25519 ALIGN(16) Hp, mG, vH, C;
    expand256_modm(m, mask, 32);
    scalar_from_u64(v, amount);
    ge25519_unpack_vartime(&Hp, XMR_H);  // public constant
    ge25519_scalarmult_base_wrapper(&mG, m);
    ge25519_scalarmult(&vH, &Hp, v);
    ge25519_add(&C, &mG, &vH, 0);
    ge25519_pack(out, &C);
    hw_zeroize(m, sizeof(m));
    hw_zeroize(v, sizeof(v));
}

// genCommitmentMask: Hs("commitment_mask" || amount_key)
void xmr_commitment_mask(const uint8_t amount_key[32], uint8_t mask[32])
{
    uint8_t buf[15 + 32];
    bignum256modm m;
    memcpy(buf, "commitment_mask", 15);
    memcpy(buf + 15, amount_key, 32);
    hash_to_scalar(m, buf, sizeof(buf));
    contract256_modm(mask, m);
    hw_zeroize(buf, sizeof(buf));
    hw_zeroize(m, sizeof(m));
}

// The 8 amount bytes in ecdhInfo: amount (LE) XOR keccak("amount" || amount_key).
void xmr_amount_xor(const uint8_t amount_key[32], uint8_t io[8])
{
    uint8_t buf[6 + 32], h[32];
    memcpy(buf, "amount", 6);
    memcpy(buf + 6, amount_key, 32);
    keccak_256(buf, sizeof(buf), h);
    for (int i = 0; i < 8; i++)
        io[i] ^= h[i];
    hw_zeroize(buf, sizeof(buf));
    hw_zeroize(h, sizeof(h));
}

void xmr_output(const uint8_t deriv[32], uint32_t index, const uint8_t spend_pub[32], uint64_t amount, xmr_out_t *o)
{
    uint8_t buf[32 + 8 + 5], h[32];
    bignum256modm s;
    ge25519 ALIGN(16) sG, B, P;
    int vn;
    // amount key s = Hs(derivation || varint(index)); P = sG + B
    memcpy(buf, deriv, 32);
    vn = varint(buf + 32, index);
    hash_to_scalar(s, buf, 32u + (size_t)vn);
    contract256_modm(o->amount_key, s);
    ge25519_scalarmult_base_wrapper(&sG, s);
    ge25519_unpack_vartime(&B, spend_pub);
    ge25519_add(&P, &sG, &B, 0);
    ge25519_pack(o->key, &P);
    // view tag: first byte of keccak("view_tag" || derivation || varint(index))
    memcpy(buf, "view_tag", 8);
    memcpy(buf + 8, deriv, 32);
    vn = varint(buf + 40, index);
    keccak_256(buf, 40u + (size_t)vn, h);
    o->view_tag = h[0];
    xmr_commitment_mask(o->amount_key, o->mask);
    xmr_commit(o->mask, amount, o->commitment);
    for (int i = 0; i < 8; i++)
        o->enc_amount[i] = (uint8_t)(amount >> (8 * i));
    xmr_amount_xor(o->amount_key, o->enc_amount);
    hw_zeroize(buf, sizeof(buf));
    hw_zeroize(s, sizeof(s));
}

// ---- CLSAG (Monero's CLSAG_Gen / verRctCLSAGSimple, ring signatures over P and C) ----

#define CLSAG_MAX_RING 16

static void hash_keys(bignum256modm out, const uint8_t (*k)[32], size_t n)  // hash_to_scalar(keyV)
{
    SHA3_CTX c;
    uint8_t h[32];
    keccak_256_Init(&c);
    for (size_t i = 0; i < n; i++)
        sha3_Update(&c, k[i], 32);
    keccak_Final(&c, h);
    expand256_modm(out, h, 32);
}

static void domain_key(uint8_t k[32], const char *s)
{
    memset(k, 0, 32);
    memcpy(k, s, strlen(s));
}

// aggregation coefficients mu_P, mu_C over (domain, P[], C[], I, D/8, C_offset)
static void clsag_mu(size_t n, const uint8_t (*P)[32], const uint8_t (*C)[32], const uint8_t I[32], const uint8_t D8[32],
                     const uint8_t c_offset[32], bignum256modm mu_P, bignum256modm mu_C)
{
    static uint8_t buf[2 * CLSAG_MAX_RING + 4][32];
    domain_key(buf[0], "CLSAG_agg_0");
    memcpy(buf[1], P, 32 * n);
    memcpy(buf[1 + n], C, 32 * n);
    memcpy(buf[2 * n + 1], I, 32);
    memcpy(buf[2 * n + 2], D8, 32);
    memcpy(buf[2 * n + 3], c_offset, 32);
    hash_keys(mu_P, (const uint8_t(*)[32])buf, 2 * n + 4);
    domain_key(buf[0], "CLSAG_agg_1");
    hash_keys(mu_C, (const uint8_t(*)[32])buf, 2 * n + 4);
}

static void clsag_round(size_t n, const uint8_t (*P)[32], const uint8_t (*C)[32], const uint8_t c_offset[32],
                        const uint8_t msg[32], const uint8_t L[32], const uint8_t R[32], bignum256modm c)
{
    static uint8_t buf[2 * CLSAG_MAX_RING + 5][32];
    domain_key(buf[0], "CLSAG_round");
    memcpy(buf[1], P, 32 * n);
    memcpy(buf[1 + n], C, 32 * n);
    memcpy(buf[2 * n + 1], c_offset, 32);
    memcpy(buf[2 * n + 2], msg, 32);
    memcpy(buf[2 * n + 3], L, 32);
    memcpy(buf[2 * n + 4], R, 32);
    hash_keys(c, (const uint8_t(*)[32])buf, 2 * n + 5);
}

// L = s*G + c_p*P + c_c*(C - C_offset); R = s*Hp(P) + c_p*I + c_c*D. Public values only.
static int clsag_LR(const uint8_t Pi[32], const uint8_t Ci[32], const ge25519 *Coff, const ge25519 *I, const ge25519 *D,
                    const bignum256modm s, const bignum256modm c_p, const bignum256modm c_c, uint8_t L[32], uint8_t R[32])
{
    ge25519 ALIGN(16) P, Cz, t, u, Hp;
    if (!ge25519_unpack_vartime(&P, Pi) || !ge25519_unpack_vartime(&Cz, Ci))
        return -1;
    ge25519_add(&Cz, &Cz, Coff, 1);  // C - C_offset
    ge25519_double_scalarmult_vartime(&t, &P, c_p, s);  // c_p*P + s*G
    ge25519_scalarmult(&u, &Cz, c_c);
    ge25519_add(&t, &t, &u, 0);
    ge25519_pack(L, &t);
    hp(&Hp, Pi);
    ge25519_double_scalarmult_vartime2(&t, &Hp, s, I, c_p);  // s*Hp + c_p*I
    ge25519_scalarmult(&u, D, c_c);
    ge25519_add(&t, &t, &u, 0);
    ge25519_pack(R, &t);
    return 0;
}

bool xmr_clsag_verify(const uint8_t msg[32], size_t n, const uint8_t (*P)[32], const uint8_t (*C)[32],
                      const uint8_t c_offset[32], const xmr_clsag_t *sig)
{
    ge25519 ALIGN(16) Coff, I, D8, D;
    bignum256modm mu_P, mu_C, c, c_p, c_c, s, eight;
    uint8_t L[32], R[32], t[32], ident[32] = {1};
    if (n < 1 || n > CLSAG_MAX_RING || !canonical(sig->c1) || !memcmp(sig->I, ident, 32))
        return false;
    for (size_t i = 0; i < n; i++)
        if (!canonical(sig->s[i]))
            return false;
    if (!ge25519_unpack_vartime(&Coff, c_offset) || !ge25519_unpack_vartime(&I, sig->I) ||
        !ge25519_unpack_vartime(&D8, sig->D))
        return false;
    scalar_from_u64(eight, 8);
    ge25519_scalarmult(&D, &D8, eight);  // D = 8 * (D/8)
    ge25519_pack(t, &D);
    if (!memcmp(t, ident, 32))
        return false;
    clsag_mu(n, P, C, sig->I, sig->D, c_offset, mu_P, mu_C);
    expand256_modm(c, sig->c1, 32);
    for (size_t i = 0; i < n; i++) {
        mul256_modm(c_p, mu_P, c);
        mul256_modm(c_c, mu_C, c);
        expand256_modm(s, sig->s[i], 32);
        if (clsag_LR(P[i], C[i], &Coff, &I, &D, s, c_p, c_c, L, R))
            return false;
        clsag_round(n, P, C, c_offset, msg, L, R, c);
        if (iszero256_modm(c))
            return false;
    }
    contract256_modm(t, c);
    return memcmp(t, sig->c1, 32) == 0;
}

int xmr_clsag_sign(const uint8_t msg[32], size_t n, const uint8_t (*P)[32], const uint8_t (*C)[32],
                   const uint8_t c_offset[32], const uint8_t p_bytes[32], const uint8_t z_bytes[32], size_t l, xmr_clsag_t *sig)
{
    bignum256modm p, z, a, mu_P, mu_C, c, c_p, c_c, s, inv8, t1, t2;
    ge25519 ALIGN(16) Hl, Ip, Dp, D8p, Coff, aG, aH;
    uint8_t aGb[32], aHb[32], L[32], R[32], seed[32 * 6 + 1];
    int rc = -1;
    if (n < 1 || n > CLSAG_MAX_RING || l >= n || !ge25519_unpack_vartime(&Coff, c_offset))
        return -1;
    memset(sig, 0, sizeof(*sig));
    expand256_modm(p, p_bytes, 32);
    expand256_modm(z, z_bytes, 32);
    hp(&Hl, P[l]);
    ge25519_scalarmult(&Ip, &Hl, p);  // I = p*Hp(P_l)
    ge25519_pack(sig->I, &Ip);
    ct_declassify(sig->I, 32);
    ge25519_scalarmult(&Dp, &Hl, z);  // D = z*Hp(P_l), published as D/8
    expand256_modm(inv8, INV_EIGHT, 32);
    ge25519_scalarmult(&D8p, &Dp, inv8);
    ge25519_pack(sig->D, &D8p);
    ct_declassify(sig->D, 32);
    ct_declassify(&Ip, sizeof(Ip));  // I and D are published (D as D/8): the loop below may be variable-time
    ct_declassify(&Dp, sizeof(Dp));
    // Hedged nonce a, and the decoy responses derived from it.
    // Bind the full ring (P[], C[], c_offset) into the nonce seed so varying decoys
    // across repeated approvals can never cause nonce reuse even under a weak RNG.
    uint8_t ring_hash[32];
    {
        SHA3_CTX rc;
        keccak_256_Init(&rc);
        for (size_t k = 0; k < n; k++) {
            sha3_Update(&rc, P[k], 32);
            sha3_Update(&rc, C[k], 32);
        }
        sha3_Update(&rc, c_offset, 32);
        keccak_Final(&rc, ring_hash);
    }
    memcpy(seed, "ironbond/clsag-nonce/v2\0\0\0\0\0\0\0\0\0", 32);
    memcpy(seed + 32, p_bytes, 32);
    memcpy(seed + 64, z_bytes, 32);
    memcpy(seed + 96, msg, 32);
    memcpy(seed + 128, ring_hash, 32);
    hw_rng_fill(seed + 160, 32);
    seed[192] = (uint8_t)l;
    hash_to_scalar(a, seed, sizeof(seed));
    hw_zeroize(ring_hash, sizeof(ring_hash));
    ge25519_scalarmult_base_wrapper(&aG, a);
    ge25519_scalarmult(&aH, &Hl, a);
    ge25519_pack(aGb, &aG);
    ge25519_pack(aHb, &aH);
    ct_declassify(aGb, 32);
    ct_declassify(aHb, 32);
    clsag_mu(n, P, C, sig->I, sig->D, c_offset, mu_P, mu_C);
    clsag_round(n, P, C, c_offset, msg, aGb, aHb, c);
    size_t i = (l + 1) % n;
    if (i == 0)
        contract256_modm(sig->c1, c);
    while (i != l) {
        uint8_t sb[32 + 32 + 1];  // decoy response: Hs(a || "clsag-s" || i), unpredictable without a
        contract256_modm(sb, a);
        memcpy(sb + 32, "ironbond/clsag-decoy-response\0\0\0", 32);
        sb[64] = (uint8_t)i;
        hash_to_scalar(s, sb, sizeof(sb));
        hw_zeroize(sb, sizeof(sb));
        contract256_modm(sig->s[i], s);
        ct_declassify(sig->s[i], 32);
        ct_declassify(s, sizeof(bignum256modm));  // a decoy response: published in the signature
        mul256_modm(c_p, mu_P, c);
        mul256_modm(c_c, mu_C, c);
        if (clsag_LR(P[i], C[i], &Coff, &Ip, &Dp, s, c_p, c_c, L, R))
            goto out;
        clsag_round(n, P, C, c_offset, msg, L, R, c);
        i = (i + 1) % n;
        if (i == 0)
            contract256_modm(sig->c1, c);
    }
    // s_l = a - c*(mu_P*p + mu_C*z)
    mul256_modm(t1, mu_P, p);
    mul256_modm(t2, mu_C, z);
    add256_modm(t1, t1, t2);
    mul256_modm(t1, c, t1);
    sub256_modm(s, a, t1);
    contract256_modm(sig->s[l], s);
    ct_declassify(sig->s[l], 32);
    ct_declassify(sig->c1, 32);
    // Dual post-sign self-verification (Hamming-distant sentinel): a fault must not release a bad s_l.
    volatile uint32_t chk = xmr_clsag_verify_checked(msg, n, P, C, c_offset, sig);
    if (chk == XMR_CHECK_OK) {
        if (chk == XMR_CHECK_OK)
            rc = 0;
    }
    if (chk != XMR_CHECK_OK)
        rc = -1;
out:
    if (rc)
        hw_zeroize(sig, sizeof(*sig));
    hw_zeroize(p, sizeof(p));
    hw_zeroize(z, sizeof(z));
    hw_zeroize(a, sizeof(a));
    hw_zeroize(s, sizeof(s));
    hw_zeroize(t1, sizeof(t1));
    hw_zeroize(t2, sizeof(t2));
    hw_zeroize(seed, sizeof(seed));
    monero_scrub_stack();
    return rc;
}

__attribute__((noinline)) static uint32_t xmr_clsag_once(const uint8_t msg[32], size_t n, const uint8_t (*P)[32],
                                                         const uint8_t (*C)[32], const uint8_t c_offset[32],
                                                         const xmr_clsag_t *sig)
{
    return xmr_clsag_verify(msg, n, P, C, c_offset, sig) ? XMR_CHECK_OK : XMR_CHECK_BAD;
}

uint32_t xmr_clsag_verify_checked(const uint8_t msg[32], size_t n, const uint8_t (*P)[32], const uint8_t (*C)[32],
                                  const uint8_t c_offset[32], const xmr_clsag_t *sig)
{
    volatile uint32_t r1 = xmr_clsag_once(msg, n, P, C, c_offset, sig);
    volatile uint32_t rc = XMR_CHECK_BAD;
    volatile uint32_t r2 = XMR_CHECK_BAD;
    r2 = xmr_clsag_once(msg, n, P, C, c_offset, sig);
    if (r1 == XMR_CHECK_OK && r2 == XMR_CHECK_OK) {
        if (r1 == XMR_CHECK_OK && r2 == XMR_CHECK_OK)
            rc = XMR_CHECK_OK;
    }
    uint32_t out = rc;
    if (out == XMR_CHECK_OK && (r1 != XMR_CHECK_OK || r2 != XMR_CHECK_OK))
        out = XMR_CHECK_BAD;
    return out;
}
