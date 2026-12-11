// Minimal, zero-heap, constant-time NIST P-256 (secp256r1) implementation.
// Used only by firmware/se/se_optiga.c for:
//  - Hash-to-Curve P-256 (OPRF input point Q(PIN) for OPTIGA hardware ECDH)
//  - Deterministic RFC 6979 ECDSA P-256 (signing OPTIGA Protected Update manifests
//    and self-signed Trust Anchor X.509 certificates).
//
// Arithmetic uses 8 x 32-bit little-endian limbs with Montgomery multiplication
// for both field F_p and scalar group F_n (uniform, branch-free, no Solinas edge
// cases) and complete Jacobian-to-affine / complete projective addition formulas
// (Renes-Costello-Batina 2015, Algorithm 4 for a = -3).
#include "p256.h"

#include <string.h>

#include "hmac.h"
#include "hw/zeroize.h"
#include "sha2.h"

typedef uint32_t u256[8];  // little-endian limbs: [0] is least significant

// ---- Curve constants (little-endian 32-bit limbs) ----

// p = 2^256 - 2^224 + 2^192 + 2^96 - 1
static const u256 P256_P = {
    0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0x00000000u,
    0x00000000u, 0x00000000u, 0x00000001u, 0xFFFFFFFFu,
};
// -p^-1 mod 2^32 = 1 (since p mod 2^32 = 2^32 - 1 = -1)
#define P256_P_N0 0x00000001u
// R^2 mod p = 2^512 mod p
static const u256 P256_P_R2 = {
    0x00000003u, 0x00000000u, 0xFFFFFFFFu, 0xFFFFFFFBu,
    0xFFFFFFFEu, 0xFFFFFFFFu, 0xFFFFFFFDu, 0x00000004u,
};
// R mod p = 2^256 mod p
static const u256 P256_P_ONE = {
    0x00000001u, 0x00000000u, 0x00000000u, 0xFFFFFFFFu,
    0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFEu, 0x00000000u,
};

// n = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
static const u256 P256_N = {
    0xFC632551u, 0xF3B9CAC2u, 0xA7179E84u, 0xBCE6FAADu,
    0xFFFFFFFFu, 0xFFFFFFFFu, 0x00000000u, 0xFFFFFFFFu,
};
// -n^-1 mod 2^32 = 0xEE00BC4F
#define P256_N_N0 0xEE00BC4Fu
// R^2 mod n = 2^512 mod n
static const u256 P256_N_R2 = {
    0xBE79EEA2u, 0x83244C95u, 0x49BD6FA6u, 0x4699799Cu,
    0x2B6BEC59u, 0x2845B239u, 0xF3D95620u, 0x66E12D94u,
};

// b = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
static const u256 P256_B = {
    0x27D2604Bu, 0x3BCE3C3Eu, 0xCC53B0F6u, 0x651D06B0u,
    0x769886BCu, 0xB3EBBD55u, 0xAA3A93E7u, 0x5AC635D8u,
};

// Generator G
static const u256 P256_GX = {
    0xD898C296u, 0xF4A13945u, 0x2DEB33A0u, 0x77037D81u,
    0x63A440F2u, 0xF8BCE6E5u, 0xE12C4247u, 0x6B17D1F2u,
};
static const u256 P256_GY = {
    0x37BF51F5u, 0xCBB64068u, 0x6B315ECEu, 0x2BCE3357u,
    0x7C0F9E16u, 0x8EE7EB4Au, 0xFE1A7F9Bu, 0x4FE342E2u,
};

// ---- Constant-time 256-bit helpers ----

static void u256_from_be(u256 out, const uint8_t in[32])
{
    for (int i = 0; i < 8; i++) {
        const uint8_t *p = in + 4 * (7 - i);
        out[i] = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
    }
}

static void u256_to_be(uint8_t out[32], const u256 in)
{
    for (int i = 0; i < 8; i++) {
        uint32_t v = in[7 - i];
        out[4 * i + 0] = (uint8_t)(v >> 24);
        out[4 * i + 1] = (uint8_t)(v >> 16);
        out[4 * i + 2] = (uint8_t)(v >> 8);
        out[4 * i + 3] = (uint8_t)v;
    }
}

static uint32_t u256_is_zero(const u256 a)
{
    uint32_t v = 0;
    for (int i = 0; i < 8; i++)
        v |= a[i];
    return (uint32_t)(1u ^ ((v | (0u - v)) >> 31));
}

static uint32_t u256_add(u256 out, const u256 a, const u256 b)
{
    uint64_t c = 0;
    for (int i = 0; i < 8; i++) {
        c += (uint64_t)a[i] + b[i];
        out[i] = (uint32_t)c;
        c >>= 32;
    }
    return (uint32_t)c;
}

static uint32_t u256_sub(u256 out, const u256 a, const u256 b)
{
    int64_t c = 0;
    for (int i = 0; i < 8; i++) {
        c += (int64_t)a[i] - (int64_t)b[i];
        out[i] = (uint32_t)c;
        c >>= 32;
    }
    return (uint32_t)(c & 1);  // 1 if borrow
}

// Constant-time select: out = mask ? a : b (mask must be 0 or 1).
static void u256_cselect(u256 out, const u256 a, const u256 b, uint32_t mask)
{
    uint32_t m = 0u - (mask & 1u);
    for (int i = 0; i < 8; i++)
        out[i] = (a[i] & m) | (b[i] & ~m);
}

static void mod_add(u256 out, const u256 a, const u256 b, const u256 m)
{
    u256 s, d;
    uint32_t carry = u256_add(s, a, b);
    uint32_t borrow = u256_sub(d, s, m);
    uint32_t use_d = carry | (borrow ^ 1u);
    u256_cselect(out, d, s, use_d);
    hw_zeroize(s, sizeof(s));
    hw_zeroize(d, sizeof(d));
}

static void mod_sub(u256 out, const u256 a, const u256 b, const u256 m)
{
    u256 d, s;
    uint32_t borrow = u256_sub(d, a, b);
    (void)u256_add(s, d, m);
    u256_cselect(out, s, d, borrow);
    hw_zeroize(d, sizeof(d));
    hw_zeroize(s, sizeof(s));
}

// CIOS Montgomery multiplication: out = a * b * R^-1 mod m (R = 2^256).
static void mont_mul(u256 out, const u256 a, const u256 b, const u256 m, uint32_t n0)
{
    uint32_t t[10] = {0};
    for (int i = 0; i < 8; i++) {
        uint64_t c = 0;
        for (int j = 0; j < 8; j++) {
            c += (uint64_t)a[i] * b[j] + t[j];
            t[j] = (uint32_t)c;
            c >>= 32;
        }
        c += t[8];
        t[8] = (uint32_t)c;
        t[9] = (uint32_t)(c >> 32);

        uint32_t q = t[0] * n0;
        c = ((uint64_t)q * m[0] + t[0]) >> 32;
        for (int j = 1; j < 8; j++) {
            c += (uint64_t)q * m[j] + t[j];
            t[j - 1] = (uint32_t)c;
            c >>= 32;
        }
        c += t[8];
        t[7] = (uint32_t)c;
        t[8] = t[9] + (uint32_t)(c >> 32);
        t[9] = 0;
    }
    u256 d;
    uint32_t borrow = u256_sub(d, t, m);
    uint32_t use_d = (t[8] & 1u) | (borrow ^ 1u);
    u256_cselect(out, d, t, use_d);
    hw_zeroize(t, sizeof(t));
    hw_zeroize(d, sizeof(d));
}

static void mont_pow(u256 out, const u256 base_mont, const u256 exp, const u256 m, uint32_t n0, const u256 r_mod_m)
{
    u256 acc, tmp;
    memcpy(acc, r_mod_m, sizeof(u256));
    for (int i = 255; i >= 0; i--) {
        mont_mul(acc, acc, acc, m, n0);
        mont_mul(tmp, acc, base_mont, m, n0);
        uint32_t bit = (exp[i >> 5] >> (i & 31)) & 1u;
        u256_cselect(acc, tmp, acc, bit);
    }
    memcpy(out, acc, sizeof(u256));
    hw_zeroize(acc, sizeof(acc));
    hw_zeroize(tmp, sizeof(tmp));
}

// ---- Field F_p (Montgomery form) ----

static void fp_to_mont(u256 out, const u256 a) { mont_mul(out, a, P256_P_R2, P256_P, P256_P_N0); }
static void fp_from_mont(u256 out, const u256 a)
{
    static const u256 one = {1, 0, 0, 0, 0, 0, 0, 0};
    mont_mul(out, a, one, P256_P, P256_P_N0);
}
static void fp_add(u256 out, const u256 a, const u256 b) { mod_add(out, a, b, P256_P); }
static void fp_sub(u256 out, const u256 a, const u256 b) { mod_sub(out, a, b, P256_P); }
static void fp_mul(u256 out, const u256 a, const u256 b) { mont_mul(out, a, b, P256_P, P256_P_N0); }
static void fp_sqr(u256 out, const u256 a) { mont_mul(out, a, a, P256_P, P256_P_N0); }

static void fp_inv(u256 out, const u256 a)
{
    // p - 2
    static const u256 pm2 = {
        0xFFFFFFFDu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0x00000000u,
        0x00000000u, 0x00000000u, 0x00000001u, 0xFFFFFFFFu,
    };
    mont_pow(out, a, pm2, P256_P, P256_P_N0, P256_P_ONE);
}

// ---- Scalar field F_n (Montgomery form) ----

static void fn_from_u256(u256 out, const u256 a)
{
    // Reduce a < 2^256 modulo n (at most one subtraction since n > 2^255).
    u256 d;
    uint32_t borrow = u256_sub(d, a, P256_N);
    u256_cselect(out, a, d, borrow);
    hw_zeroize(d, sizeof(d));
}

static void fn_inv(u256 out, const u256 a)
{
    static const u256 nm2 = {
        0xFC63254Fu, 0xF3B9CAC2u, 0xA7179E84u, 0xBCE6FAADu,
        0xFFFFFFFFu, 0xFFFFFFFFu, 0x00000000u, 0xFFFFFFFFu,
    };
    static const u256 one = {1, 0, 0, 0, 0, 0, 0, 0};
    u256 r_mod_n, am, invm;
    mont_mul(r_mod_n, one, P256_N_R2, P256_N, P256_N_N0);
    mont_mul(am, a, P256_N_R2, P256_N, P256_N_N0);
    mont_pow(invm, am, nm2, P256_N, P256_N_N0, r_mod_n);
    mont_mul(out, invm, one, P256_N, P256_N_N0);
    hw_zeroize(r_mod_n, sizeof(r_mod_n));
    hw_zeroize(am, sizeof(am));
    hw_zeroize(invm, sizeof(invm));
}

static void fn_mul(u256 out, const u256 a, const u256 b)
{
    static const u256 one = {1, 0, 0, 0, 0, 0, 0, 0};
    u256 am, bm, cm;
    mont_mul(am, a, P256_N_R2, P256_N, P256_N_N0);
    mont_mul(bm, b, P256_N_R2, P256_N, P256_N_N0);
    mont_mul(cm, am, bm, P256_N, P256_N_N0);
    mont_mul(out, cm, one, P256_N, P256_N_N0);
    hw_zeroize(am, sizeof(am));
    hw_zeroize(bm, sizeof(bm));
    hw_zeroize(cm, sizeof(cm));
}

// ---- Complete projective point arithmetic (Renes-Costello-Batina 2015, Alg. 4 for a = -3) ----

typedef struct {
    u256 x, y, z;  // Montgomery form in F_p
} p256_pt_t;

static void pt_cselect(p256_pt_t *out, const p256_pt_t *a, const p256_pt_t *b, uint32_t mask)
{
    u256_cselect(out->x, a->x, b->x, mask);
    u256_cselect(out->y, a->y, b->y, mask);
    u256_cselect(out->z, a->z, b->z, mask);
}

// Verified complete projective point addition (Renes-Costello-Batina 2015, Alg. 4, a = -3).
static void pt_add_rcb(p256_pt_t *r, const p256_pt_t *p, const p256_pt_t *q, const u256 b_mont)
{
    u256 t0, t1, t2, t3, t4, t5, y3_in, x3_tmp, z3_mid, t1_plus, f_y, f_s;
    fp_mul(t0, p->x, q->x);        // X1*X2
    fp_mul(t1, p->y, q->y);        // Y1*Y2
    fp_mul(t2, p->z, q->z);        // Z1*Z2
    fp_add(t3, p->x, p->y);
    fp_add(t4, q->x, q->y);
    fp_mul(t3, t3, t4);
    fp_add(t4, t0, t1);
    fp_sub(t3, t3, t4);            // t3 = X1*Y2 + X2*Y1
    fp_add(t4, p->y, p->z);
    fp_add(t5, q->y, q->z);
    fp_mul(t4, t4, t5);
    fp_add(t5, t1, t2);
    fp_sub(t4, t4, t5);            // t4 = Y1*Z2 + Y2*Z1
    fp_add(t5, p->x, p->z);
    fp_add(y3_in, q->x, q->z);
    fp_mul(y3_in, t5, y3_in);
    fp_add(t5, t0, t2);
    fp_sub(y3_in, y3_in, t5);      // y3_in = X1*Z2 + X2*Z1

    // x3_tmp = 3 * (y3_in - b * t2)
    fp_mul(t5, b_mont, t2);
    fp_sub(x3_tmp, y3_in, t5);
    fp_add(t5, x3_tmp, x3_tmp);
    fp_add(x3_tmp, x3_tmp, t5);

    fp_sub(z3_mid, t1, x3_tmp);    // t1 - 3*(y3_in - b*t2)
    fp_add(t1_plus, t1, x3_tmp);   // t1 + 3*(y3_in - b*t2)

    // f_y = 3 * (b * y3_in - t0 - 3 * t2)
    fp_mul(f_y, b_mont, y3_in);
    fp_sub(f_y, f_y, t0);
    fp_add(t5, t2, t2);
    fp_add(t5, t5, t2);            // 3 * t2
    fp_sub(f_y, f_y, t5);
    fp_add(t5, f_y, f_y);
    fp_add(f_y, f_y, t5);

    // f_s = 3 * (t0 - t2)
    fp_sub(f_s, t0, t2);
    fp_add(t5, f_s, f_s);
    fp_add(f_s, f_s, t5);

    // X3 = t3 * t1_plus - t4 * f_y  (wait: check sign for P=(x,y,1), Q=(x,-y,1):
    //   t0=x^2, t1=-y^2, t2=1, t3=0, t4=0 => X3=0, Z3=0, Y3 != 0 -> point at infinity (0,Y,0)! Exact!)
    // Check P=(x,y,1), Q=(0,1,0) [point at infinity]:
    //   t0=0, t1=y, t2=0, t3=x, t4=1, y3_in=0, x3_tmp=0, z3_mid=y, t1_plus=y, f_y=0, f_s=0
    //   X3 = x*y, Y3 = y*y, Z3 = 1*y = y -> affine (x, y)! Exact!
    u256 a, b;
    fp_mul(a, t3, t1_plus);
    fp_mul(b, t4, f_y);
    fp_sub(r->x, a, b);

    fp_mul(a, t1_plus, z3_mid);
    fp_mul(b, f_s, f_y);
    fp_add(r->y, a, b);

    fp_mul(a, z3_mid, t4);
    fp_mul(b, f_s, t3);
    fp_add(r->z, a, b);

    hw_zeroize(t0, sizeof(t0));
    hw_zeroize(t1, sizeof(t1));
    hw_zeroize(t2, sizeof(t2));
    hw_zeroize(t3, sizeof(t3));
    hw_zeroize(t4, sizeof(t4));
    hw_zeroize(t5, sizeof(t5));
    hw_zeroize(y3_in, sizeof(y3_in));
    hw_zeroize(x3_tmp, sizeof(x3_tmp));
    hw_zeroize(z3_mid, sizeof(z3_mid));
    hw_zeroize(t1_plus, sizeof(t1_plus));
    hw_zeroize(f_y, sizeof(f_y));
    hw_zeroize(f_s, sizeof(f_s));
    hw_zeroize(a, sizeof(a));
    hw_zeroize(b, sizeof(b));
}

// Constant-time scalar multiplication R = k * P (256 iterations, always double+add).
static void pt_mul(p256_pt_t *r, const u256 k, const p256_pt_t *p, const u256 b_mont)
{
    p256_pt_t acc, tmp;
    memset(&acc, 0, sizeof(acc));
    memcpy(acc.y, P256_P_ONE, sizeof(u256));  // (0, 1, 0) = point at infinity
    for (int i = 255; i >= 0; i--) {
        pt_add_rcb(&acc, &acc, &acc, b_mont);
        pt_add_rcb(&tmp, &acc, p, b_mont);
        uint32_t bit = (k[i >> 5] >> (i & 31)) & 1u;
        pt_cselect(&acc, &tmp, &acc, bit);
    }
    *r = acc;
    hw_zeroize(&acc, sizeof(acc));
    hw_zeroize(&tmp, sizeof(tmp));
}

static bool pt_to_affine(u256 x_out, u256 y_out, const p256_pt_t *p)
{
    u256 z_plain;
    fp_from_mont(z_plain, p->z);
    if (u256_is_zero(z_plain)) {
        hw_zeroize(z_plain, sizeof(z_plain));
        return false;
    }
    u256 zinv, xm, ym;
    fp_inv(zinv, p->z);
    fp_mul(xm, p->x, zinv);
    fp_mul(ym, p->y, zinv);
    fp_from_mont(x_out, xm);
    fp_from_mont(y_out, ym);
    hw_zeroize(z_plain, sizeof(z_plain));
    hw_zeroize(zinv, sizeof(zinv));
    hw_zeroize(xm, sizeof(xm));
    hw_zeroize(ym, sizeof(ym));
    return true;
}

static bool pt_from_pub65(p256_pt_t *out, const uint8_t pub65[65], const u256 b_mont)
{
    if (pub65[0] != 0x04)
        return false;
    u256 x, y, d;
    u256_from_be(x, pub65 + 1);
    u256_from_be(y, pub65 + 33);
    // Reject x >= p or y >= p
    if (!u256_sub(d, x, P256_P) || !u256_sub(d, y, P256_P))
        return false;
    // Verify y^2 == x^3 - 3x + b (mod p)
    u256 xm, ym, lhs, rhs, x2, x3, x3m;
    fp_to_mont(xm, x);
    fp_to_mont(ym, y);
    fp_sqr(lhs, ym);
    fp_sqr(x2, xm);
    fp_mul(x3, x2, xm);
    fp_add(x3m, xm, xm);
    fp_add(x3m, x3m, xm);
    fp_sub(rhs, x3, x3m);
    fp_add(rhs, rhs, b_mont);
    if (memcmp(lhs, rhs, sizeof(u256)) != 0)
        return false;
    memcpy(out->x, xm, sizeof(u256));
    memcpy(out->y, ym, sizeof(u256));
    memcpy(out->z, P256_P_ONE, sizeof(u256));
    return true;
}

// ---- Public API ----

void p256_derive_key(const uint8_t seed[32], uint8_t sk[32])
{
    static const char domain[] = "ironbond/p256-key/v1";
    uint8_t buf[32], ctr = 0;
    u256 k, d;
    SHA256_CTX h;
    for (;;) {
        sha256_Init(&h);
        sha256_Update(&h, (const uint8_t *)domain, sizeof(domain) - 1);
        sha256_Update(&h, seed, 32);
        sha256_Update(&h, &ctr, 1);
        sha256_Final(&h, buf);
        u256_from_be(k, buf);
        // Valid iff 0 < k < n
        if (!u256_is_zero(k) && u256_sub(d, k, P256_N) == 1u) {
            memcpy(sk, buf, 32);
            break;
        }
        ctr++;
    }
    hw_zeroize(&h, sizeof(h));
    hw_zeroize(buf, sizeof(buf));
    hw_zeroize(k, sizeof(k));
    hw_zeroize(d, sizeof(d));
}

bool p256_public_key(const uint8_t sk[32], uint8_t pub65[65])
{
    u256 k, d, b_mont, rx, ry;
    u256_from_be(k, sk);
    if (u256_is_zero(k) || u256_sub(d, k, P256_N) != 1u) {
        hw_zeroize(k, sizeof(k));
        hw_zeroize(d, sizeof(d));
        return false;
    }
    fp_to_mont(b_mont, P256_B);
    p256_pt_t g, r;
    fp_to_mont(g.x, P256_GX);
    fp_to_mont(g.y, P256_GY);
    memcpy(g.z, P256_P_ONE, sizeof(u256));
    pt_mul(&r, k, &g, b_mont);
    bool ok = pt_to_affine(rx, ry, &r);
    if (ok) {
        pub65[0] = 0x04;
        u256_to_be(pub65 + 1, rx);
        u256_to_be(pub65 + 33, ry);
    }
    hw_zeroize(k, sizeof(k));
    hw_zeroize(d, sizeof(d));
    hw_zeroize(&r, sizeof(r));
    return ok;
}

bool p256_hash_to_point(const uint8_t msg[32], uint8_t pt65[65])
{
    // (p + 1) / 4 = 0x3FFFFFFFC00000004000000000000000000000000400000000000000000000000
    static const u256 PP1_4 = {
        0x00000000u, 0x00000000u, 0x40000000u, 0x00000000u,
        0x00000000u, 0x40000000u, 0xC0000000u, 0x3FFFFFFFu,
    };
    static const char domain[] = "ironbond/opt-h2c/v1";
    u256 b_mont, x = {0}, d = {0}, xm = {0}, x2 = {0}, x3 = {0}, x3m = {0};
    u256 rhs = {0}, ym = {0}, y2 = {0}, y_plain = {0}, neg = {0};
    uint8_t digest[32] = {0};
    SHA256_CTX h;
    bool ok = false;
    fp_to_mont(b_mont, P256_B);

    for (uint32_t ctr = 0; ctr < 256; ctr++) {
        uint8_t c = (uint8_t)ctr;
        sha256_Init(&h);
        sha256_Update(&h, (const uint8_t *)domain, sizeof(domain) - 1);
        sha256_Update(&h, msg, 32);
        sha256_Update(&h, &c, 1);
        sha256_Final(&h, digest);

        u256_from_be(x, digest);
        if (u256_sub(d, x, P256_P) != 1u)
            continue;  // x >= p

        fp_to_mont(xm, x);
        fp_sqr(x2, xm);
        fp_mul(x3, x2, xm);
        fp_add(x3m, xm, xm);
        fp_add(x3m, x3m, xm);
        fp_sub(rhs, x3, x3m);
        fp_add(rhs, rhs, b_mont);

        mont_pow(ym, rhs, PP1_4, P256_P, P256_P_N0, P256_P_ONE);
        fp_sqr(y2, ym);
        if (memcmp(y2, rhs, sizeof(u256)) != 0)
            continue;

        fp_from_mont(y_plain, ym);
        if (y_plain[0] & 1u) {
            u256_sub(neg, P256_P, y_plain);
            memcpy(y_plain, neg, sizeof(u256));
        }
        pt65[0] = 0x04;
        u256_to_be(pt65 + 1, x);
        u256_to_be(pt65 + 33, y_plain);
        ok = true;
        break;
    }
    hw_zeroize(&h, sizeof(h));
    hw_zeroize(digest, sizeof(digest));
    hw_zeroize(b_mont, sizeof(b_mont));
    hw_zeroize(x, sizeof(x));
    hw_zeroize(d, sizeof(d));
    hw_zeroize(xm, sizeof(xm));
    hw_zeroize(x2, sizeof(x2));
    hw_zeroize(x3, sizeof(x3));
    hw_zeroize(x3m, sizeof(x3m));
    hw_zeroize(rhs, sizeof(rhs));
    hw_zeroize(ym, sizeof(ym));
    hw_zeroize(y2, sizeof(y2));
    hw_zeroize(y_plain, sizeof(y_plain));
    hw_zeroize(neg, sizeof(neg));
    return ok;
}

bool p256_ecdh(const uint8_t sk[32], const uint8_t peer_pub65[65], uint8_t shared32[32])
{
    u256 k, d, b_mont, rx, ry;
    u256_from_be(k, sk);
    if (u256_is_zero(k) || u256_sub(d, k, P256_N) != 1u) {
        hw_zeroize(k, sizeof(k));
        hw_zeroize(d, sizeof(d));
        return false;
    }
    fp_to_mont(b_mont, P256_B);
    p256_pt_t peer, r;
    if (!pt_from_pub65(&peer, peer_pub65, b_mont)) {
        hw_zeroize(k, sizeof(k));
        hw_zeroize(d, sizeof(d));
        return false;
    }
    pt_mul(&r, k, &peer, b_mont);
    bool ok = pt_to_affine(rx, ry, &r);
    if (ok)
        u256_to_be(shared32, rx);
    hw_zeroize(rx, sizeof(rx));
    hw_zeroize(ry, sizeof(ry));
    hw_zeroize(k, sizeof(k));
    hw_zeroize(d, sizeof(d));
    hw_zeroize(&r, sizeof(r));
    return ok;
}

// RFC 6979 Section 3.2 deterministic nonce generation (HMAC-SHA256) + ECDSA sign.
bool p256_ecdsa_sign_digest(const uint8_t sk[32], const uint8_t digest[32], uint8_t sig64[64])
{
    u256 d_key, tmp, z, b_mont;
    u256_from_be(d_key, sk);
    if (u256_is_zero(d_key) || u256_sub(tmp, d_key, P256_N) != 1u) {
        hw_zeroize(d_key, sizeof(d_key));
        hw_zeroize(tmp, sizeof(tmp));
        return false;
    }
    u256_from_be(z, digest);
    fn_from_u256(z, z);

    uint8_t h1[32];
    u256_to_be(h1, z);  // bits2octets(h1)

    uint8_t V[32], K[32];
    memset(V, 0x01, 32);
    memset(K, 0x00, 32);

    HMAC_SHA256_CTX hm;
    uint8_t sep = 0x00;
    hmac_sha256_Init(&hm, K, 32);
    hmac_sha256_Update(&hm, V, 32);
    hmac_sha256_Update(&hm, &sep, 1);
    hmac_sha256_Update(&hm, sk, 32);
    hmac_sha256_Update(&hm, h1, 32);
    hmac_sha256_Final(&hm, K);
    hmac_sha256(K, 32, V, 32, V);

    sep = 0x01;
    hmac_sha256_Init(&hm, K, 32);
    hmac_sha256_Update(&hm, V, 32);
    hmac_sha256_Update(&hm, &sep, 1);
    hmac_sha256_Update(&hm, sk, 32);
    hmac_sha256_Update(&hm, h1, 32);
    hmac_sha256_Final(&hm, K);
    hmac_sha256(K, 32, V, 32, V);

    fp_to_mont(b_mont, P256_B);
    p256_pt_t g;
    fp_to_mont(g.x, P256_GX);
    fp_to_mont(g.y, P256_GY);
    memcpy(g.z, P256_P_ONE, sizeof(u256));

    bool ok = false;
    for (int tries = 0; tries < 32; tries++) {
        hmac_sha256(K, 32, V, 32, V);
        u256 k;
        u256_from_be(k, V);
        if (!u256_is_zero(k) && u256_sub(tmp, k, P256_N) == 1u) {
            p256_pt_t rpt;
            u256 rx, ry, r, kinv, rd, s;
            pt_mul(&rpt, k, &g, b_mont);
            if (pt_to_affine(rx, ry, &rpt)) {
                fn_from_u256(r, rx);
                if (!u256_is_zero(r)) {
                    fn_inv(kinv, k);
                    fn_mul(rd, r, d_key);
                    mod_add(s, z, rd, P256_N);
                    fn_mul(s, kinv, s);
                    if (!u256_is_zero(s)) {
                        u256_to_be(sig64, r);
                        u256_to_be(sig64 + 32, s);
                        ok = true;
                        hw_zeroize(k, sizeof(k));
                        hw_zeroize(kinv, sizeof(kinv));
                        hw_zeroize(rd, sizeof(rd));
                        hw_zeroize(&rpt, sizeof(rpt));
                        break;
                    }
                }
            }
            hw_zeroize(kinv, sizeof(kinv));
            hw_zeroize(rd, sizeof(rd));
            hw_zeroize(&rpt, sizeof(rpt));
        }
        hw_zeroize(k, sizeof(k));
        sep = 0x00;
        hmac_sha256_Init(&hm, K, 32);
        hmac_sha256_Update(&hm, V, 32);
        hmac_sha256_Update(&hm, &sep, 1);
        hmac_sha256_Final(&hm, K);
        hmac_sha256(K, 32, V, 32, V);
    }

    hw_zeroize(d_key, sizeof(d_key));
    hw_zeroize(tmp, sizeof(tmp));
    hw_zeroize(V, sizeof(V));
    hw_zeroize(K, sizeof(K));
    hw_zeroize(&hm, sizeof(hm));
    return ok;
}

static size_t der_int(uint8_t *dst, const uint8_t src[32])
{
    size_t i = 0;
    while (i < 31 && src[i] == 0)
        i++;
    size_t len = 32 - i;
    bool pad = (src[i] & 0x80u) != 0;
    dst[0] = 0x02;
    dst[1] = (uint8_t)(len + (pad ? 1u : 0u));
    size_t o = 2;
    if (pad)
        dst[o++] = 0x00;
    memcpy(dst + o, src + i, len);
    return o + len;
}

size_t p256_sig_to_der(const uint8_t sig64[64], uint8_t der[72])
{
    uint8_t body[70];
    size_t n1 = der_int(body, sig64);
    size_t n2 = der_int(body + n1, sig64 + 32);
    der[0] = 0x30;
    der[1] = (uint8_t)(n1 + n2);
    memcpy(der + 2, body, n1 + n2);
    return 2 + n1 + n2;
}
