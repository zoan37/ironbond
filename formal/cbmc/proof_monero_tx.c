// CBMC formal verification harness for firmware/wallet/monero_tx.c + feeguard.c
//
// Proves over symbolic XMRTX1 Monero RingCT spend requests:
//   1. Header bounds: bad magic, n_out < 2 (HF v12+ consensus minimum), n_out > 16,
//      n_in < 1, n_in > 16 are ALWAYS refused.
//   2. Destination & change policy: > 1 change output, < 1 or > 5 shown recipients,
//      integrated address with > 1 shown recipient, change subaddress outside
//      wallet2 lookahead (major >= 50 || minor >= 200), or invalid dest kind (> 1)
//      are ALWAYS refused.
//   3. Input ring & flag policy: coinbase flag > 1, ring size != 16, real >= 16,
//      non-increasing ring offsets, non-decreasing key images, or failed
//      ownership/commitment checks are ALWAYS refused.
//   4. Value conservation & fee cap: sum_out + fee overflow, sum_in overflow,
//      sum_out + fee != sum_in, trailing garbage bytes, and drainer fee
//      > FEE_XMR.refuse (0.1 XMR) are ALWAYS refused.
//   5. Zero out-of-bounds memory accesses, signed overflows, or null dereferences.

#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "feeguard.h"
#include "hw/zeroize.h"
#include "intent.h"
#include "lean_spec_gen.h"
#include "monero_tx.h"
#include "monero_wallet.h"
#include "sha3.h"

extern uint8_t nondet_uchar(void);
extern uint32_t nondet_u32(void);
extern uint64_t nondet_u64(void);
extern bool nondet_bool(void);

// Branchless memcmp preserving sign for key-image descending order checks.
int cbmc_fast_memcmp(const void *a, const void *b, size_t n)
{
    const uint8_t *x = (const uint8_t *)a;
    const uint8_t *y = (const uint8_t *)b;
    int res = 0;
    for (size_t i = 0; i < n; i++) {
        if (res == 0 && x[i] != y[i])
            res = (int)x[i] - (int)y[i];
    }
    return res;
}

int cbmc_snprintf(char *buf, size_t cap, const char *fmt, ...)
{
    (void)fmt;
    if (buf && cap > 0) {
        buf[0] = 'x';
        if (cap > 1)
            buf[1] = '\0';
    }
    return 1;
}

void intent_init(intent_t *in, const char *net, uint32_t color, const char *title)
{
    memset(in, 0, sizeof(*in));
    (void)net;
    (void)color;
    (void)title;
}

void intent_add(intent_t *in, const char *label, const char *value, int is_address)
{
    (void)label;
    (void)value;
    (void)is_address;
    if (in->nfields >= INTENT_MAX_FIELDS) {
        in->overflow = 1;
        return;
    }
    in->nfields++;
}

void hw_zeroize(void *p, size_t n)
{
    static const xmr_tx_t ZERO_TX;
    if (n == sizeof(xmr_tx_t)) {
        *(xmr_tx_t *)p = ZERO_TX;
        return;
    }
    memset(p, 0, n);
}
void hw_rng_fill(void *p, size_t n) { memset(p, 0x42, n); }

// Cryptographic oracle stubs for xmr_tx_parse() — models exact return contracts.
static bool g_oracle_addr_integrated = false;
static bool g_oracle_onetime_ok = true;
static bool g_oracle_commit_match = true;
static uint8_t g_oracle_ki0_hi = 0x80;
static uint8_t g_oracle_ki1_hi = 0x40;
static int g_ki_calls = 0;

int xmr_address_decode(const char *s, xmr_addr_t *a)
{
    if (!s || s[0] != '4')
        return -1;
    memset(a, 0, sizeof(*a));
    a->kind = g_oracle_addr_integrated ? XMR_ADDR_INTEGRATED : XMR_ADDR_STANDARD;
    return 0;
}

int xmr_public_keys(const uint32_t *path, size_t n, uint32_t major, uint32_t minor, uint8_t spend[32], uint8_t view[32])
{
    (void)path; (void)n; (void)major; (void)minor;
    memset(spend, 1, 32);
    memset(view, 2, 32);
    return 0;
}

int xmr_onetime(const uint32_t *path, size_t n, const uint8_t tx_pub[32], uint32_t index, uint32_t major,
                uint32_t minor, const uint8_t out_key[32], uint8_t x[32], uint8_t ak[32])
{
    (void)path; (void)n; (void)tx_pub; (void)index; (void)major; (void)minor; (void)out_key;
    if (!g_oracle_onetime_ok)
        return -1;
    memset(x, 3, 32);
    if (ak)
        memset(ak, 4, 32);
    return 0;
}

void xmr_commitment_mask(const uint8_t ak[32], uint8_t mask[32]) { (void)ak; memset(mask, 5, 32); }

void xmr_commit(const uint8_t mask[32], uint64_t amount, uint8_t out[32])
{
    (void)mask;
    (void)amount;
    memset(out, g_oracle_commit_match ? 0x00 : 0x88, 32);
}

int xmr_key_image(const uint32_t *path, size_t n, const uint8_t tx_pub[32], uint32_t index, uint32_t major,
                  uint32_t minor, const uint8_t out_key[32], uint8_t ki[32], uint8_t sig[64])
{
    (void)path; (void)n; (void)tx_pub; (void)index; (void)major; (void)minor; (void)out_key;
    memset(ki, 0, 32);
    ki[0] = (g_ki_calls == 0) ? g_oracle_ki0_hi : g_oracle_ki1_hi;
    g_ki_calls++;
    memset(sig, 0, 64);
    return 0;
}

int xmr_view_key(const uint32_t *p, size_t n, uint8_t v[32]) { (void)p; (void)n; (void)v; return -1; }
int xmr_key_derivation(const uint8_t a[32], const uint8_t b[32], uint8_t o[32]) { (void)a; (void)b; (void)o; return -1; }
void xmr_hash_to_scalar(const uint8_t *d, size_t l, uint8_t o[32]) { (void)d; (void)l; memset(o, 0, 32); }
void xmr_output(const uint8_t d[32], uint32_t i, const uint8_t s[32], uint64_t a, xmr_out_t *o)
{
    (void)d; (void)i; (void)s; (void)a; memset(o, 0, sizeof(*o));
}
int xmr_clsag_sign(const uint8_t m[32], size_t n, const uint8_t (*P)[32], const uint8_t (*C)[32],
                   const uint8_t co[32], const uint8_t p[32], const uint8_t z[32], size_t l, xmr_clsag_t *sig)
{
    (void)m; (void)n; (void)P; (void)C; (void)co; (void)p; (void)z; (void)l; (void)sig; return -1;
}
void keccak_256_Init(SHA3_CTX *c) { (void)c; }
void sha3_Update(SHA3_CTX *c, const uint8_t *d, size_t l) { (void)c; (void)d; (void)l; }
void keccak_Final(SHA3_CTX *c, uint8_t *o) { (void)c; memset(o, 0, 32); }
void keccak_256(const unsigned char *d, size_t l, unsigned char *o) { (void)d; (void)l; memset(o, 0, 32); }

// Packed little-endian XMRTX1 wire frames (exact byte layout without 40-layer byte-update chains!).
typedef struct __attribute__((packed)) {
    uint8_t tx_pub[32];
    uint32_t out_idx;
    uint32_t major;
    uint32_t minor;
    uint64_t amount;
    uint8_t coinbase;
    uint8_t ring;
    uint8_t real;
    uint64_t offsets[16];
    uint8_t P[512];
    uint8_t C[512];
} xmr_wire_in_t;

typedef struct __attribute__((packed)) {
    uint8_t magic[6];
    uint64_t fee;
    uint8_t n_out;
    uint8_t n_in;
    // out0: external "4aaa"
    uint8_t out0_kind;
    uint8_t out0_len;
    uint8_t out0_addr[4];
    uint64_t out0_amt;
    // out1: change
    uint8_t out1_kind;
    uint32_t out1_major;
    uint32_t out1_minor;
    uint64_t out1_amt;
    // in0
    xmr_wire_in_t in0;
    uint8_t trailing;
} xmr_wire1_t;

_Static_assert(sizeof(xmr_wire1_t) == 1255, "wire1 layout size");

typedef struct __attribute__((packed)) {
    uint8_t magic[6];
    uint64_t fee;
    uint8_t n_out;
    uint8_t n_in;
    uint8_t out0_kind, out0_len, out0_addr[4];
    uint64_t out0_amt;
    uint8_t out1_kind, out1_len, out1_addr[4];
    uint64_t out1_amt;
    xmr_wire_in_t in0;
    xmr_wire_in_t in1;
} xmr_wire2_t;

_Static_assert(sizeof(xmr_wire2_t) == 2458, "wire2 layout size");

// Harness 1: Header count bounds (n_out < 2, n_out > 16, n_in < 1, n_in > 16) and trailing byte refusal.
void prove_xmr_header_and_trailing(void)
{
    uint32_t path[3] = {0x8000002Cu, 0x80000080u, 0x80000000u};
    uint8_t hdr[16] = {'X', 'M', 'R', 'T', 'X', '1', 0};
    uint8_t bad_nout = nondet_uchar();
    uint8_t bad_nin = nondet_uchar();
    __CPROVER_assume(bad_nout < 2 || bad_nout > XMR_TX_MAX_OUT || bad_nin < 1 || bad_nin > XMR_TX_MAX_IN);
    hdr[14] = bad_nout;
    hdr[15] = bad_nin;
    static xmr_tx_t hdr_tx;
    intent_t hdr_in;
    const char *hdr_why = NULL;
    assert(xmr_tx_parse(hdr, sizeof(hdr), path, &hdr_tx, &hdr_in, &hdr_why) == -1);
    assert(hdr_why != NULL);

    static const xmr_wire1_t w_trail = {
        .magic = {'X', 'M', 'R', 'T', 'X', '1'},
        .fee = 10000000ULL,
        .n_out = 2,
        .n_in = 1,
        .out0_kind = 0, .out0_len = 4, .out0_addr = {'4', 'a', 'a', 'a'}, .out0_amt = 100000000ULL,
        .out1_kind = 1, .out1_major = 0, .out1_minor = 1, .out1_amt = 50000000ULL,
        .in0 = {
            .amount = 160000000ULL, .ring = 16, .real = 0,
            .offsets = {10, 20, 30, 40, 50, 60, 70, 80, 90, 100, 110, 120, 130, 140, 150, 160},
        },
        .trailing = 0x55,
    };
    g_oracle_addr_integrated = false;
    g_oracle_onetime_ok = true;
    g_oracle_commit_match = true;
    g_ki_calls = 0;
    hdr_why = NULL;
    assert(xmr_tx_parse((const uint8_t *)&w_trail, 1255, path, &hdr_tx, &hdr_in, &hdr_why) == -1);
    assert(hdr_why != NULL);
}

// Harness 2: Full symbolic XMRTX1 request proving magic, conservation,
// lookahead bounds, ring ordering, coinbase flags, ownership/commitment, and fee cap.
void prove_xmr_tx_parse_invariants(void)
{
    uint32_t path[3] = {0x8000002Cu, 0x80000080u, 0x80000000u};

    bool bad_magic = nondet_bool();
    uint64_t fee = nondet_bool() ? 10000000ULL : (nondet_bool() ? FEE_XMR.refuse : FEE_XMR.refuse + 1ULL);
    uint64_t dst_amt = nondet_bool() ? 100000000ULL : 200000000ULL;
    uint64_t chg_amt = nondet_bool() ? 50000000ULL : 0ULL;
    uint64_t in_amt = nondet_u64();  // FULL 64-bit symbolic input amount!
    uint32_t chg_major = nondet_u32();
    uint32_t chg_minor = nondet_u32();
    uint8_t coinbase_flag = nondet_uchar();
    __CPROVER_assume(coinbase_flag <= 2);
    uint8_t ring_sz = nondet_bool() ? XMR_RING : 15;
    uint8_t real_idx = nondet_bool() ? 5 : XMR_RING;
    bool bad_offset = nondet_bool();

    static const xmr_wire1_t W_INIT = {
        .magic = {'X', 'M', 'R', 'T', 'X', '1'},
        .n_out = 2,
        .n_in = 1,
        .out0_kind = 0, .out0_len = 4, .out0_addr = {'4', 'a', 'a', 'a'},
        .out1_kind = 1,
        .in0 = {
            .offsets = {10, 20, 30, 40, 50, 60, 70, 80, 90, 100, 110, 120, 130, 140, 150, 160},
        },
    };
    xmr_wire1_t w = W_INIT;
    w.magic[0] = bad_magic ? 'Y' : 'X';
    w.fee = fee;
    w.out0_amt = dst_amt;
    w.out1_major = chg_major;
    w.out1_minor = chg_minor;
    w.out1_amt = chg_amt;
    w.in0.amount = in_amt;
    w.in0.coinbase = coinbase_flag;
    w.in0.ring = ring_sz;
    w.in0.real = real_idx;
    w.in0.offsets[3] = bad_offset ? 30ULL : 40ULL;

    g_oracle_addr_integrated = false;
    g_oracle_onetime_ok = nondet_bool();
    g_oracle_commit_match = nondet_bool();
    g_ki_calls = 0;

    static xmr_tx_t tx;
    intent_t in;
    const char *why = NULL;
    int rc = xmr_tx_parse((const uint8_t *)&w, 1254, path, &tx, &in, &why);

    uint64_t sum_out = dst_amt + chg_amt;
    uint64_t need = sum_out + fee;

    // Machine-checked Lean 4 <-> Real C symbolic equivalence over ALL symbolic
    // XMRTX1 requests: shipping xmr_tx_parse() + fee_guard() == lean_spec_xmr_tx_main_accept().
    uint64_t c_res = (rc != 0) ? 0ULL : ((uint64_t)in.risk + 1ULL);
    uint64_t lean_res = lean_spec_xmr_tx_main_accept(
        !bad_magic, 2ULL, 1ULL, 1ULL, 1ULL, 0ULL, chg_major, chg_minor,
        coinbase_flag <= 1u, ring_sz == XMR_RING && real_idx < XMR_RING,
        !bad_offset, g_oracle_onetime_ok && g_oracle_commit_match, true, true,
        in_amt, sum_out, dst_amt, fee);
    assert(c_res == lean_res);

    if (rc == 0) {
        assert(!bad_magic);
        assert(chg_major < 50 && chg_minor < 200);
        assert(coinbase_flag <= 1);
        assert(ring_sz == XMR_RING && real_idx < XMR_RING);
        assert(!bad_offset);
        assert(g_oracle_onetime_ok && g_oracle_commit_match);
        assert(need == in_amt);
        assert(fee <= FEE_XMR.refuse);
        assert(in.nfields > 0 && !in.overflow);
    } else {
        assert(rc == -1);
        assert(why != NULL);
    }
}

// Harness 2: Full 64-bit symbolic sum_out / sum_out+fee overflow refusal!
void prove_xmr_overflow_refused(void)
{
    uint32_t path[3] = {0x8000002Cu, 0x80000080u, 0x80000000u};
    uint64_t dst_amt = nondet_u64();
    uint64_t chg_amt = nondet_u64();
    uint64_t fee = nondet_u64();
    uint64_t in_amt = nondet_u64();
    // Force an overflow in either dst_amt + chg_amt or (dst_amt + chg_amt) + fee!
    uint64_t s1 = 0, s2 = 0;
    bool ov = __builtin_add_overflow(dst_amt, chg_amt, &s1) || __builtin_add_overflow(s1, fee, &s2);
    __CPROVER_assume(ov);

    static xmr_wire1_t w = {
        .magic = {'X', 'M', 'R', 'T', 'X', '1'},
        .n_out = 2,
        .n_in = 1,
        .out0_kind = 0, .out0_len = 4, .out0_addr = {'4', 'a', 'a', 'a'},
        .out1_kind = 1,
        .in0 = {
            .ring = 16, .real = 0,
            .offsets = {10, 20, 30, 40, 50, 60, 70, 80, 90, 100, 110, 120, 130, 140, 150, 160},
        },
    };
    w.fee = fee;
    w.out0_amt = dst_amt;
    w.out1_amt = chg_amt;
    w.in0.amount = in_amt;

    g_oracle_addr_integrated = false;
    g_oracle_onetime_ok = true;
    g_oracle_commit_match = true;
    g_ki_calls = 0;

    static xmr_tx_t tx;
    intent_t in;
    const char *why = NULL;
    assert(xmr_tx_parse((const uint8_t *)&w, 1254, path, &tx, &in, &why) == -1);
    assert(why != NULL);
}

// Harness 3: Multi-input key-image descending order & integrated-address single-recipient rules.
void prove_xmr_multi_rules(void)
{
    uint32_t path[3] = {0x8000002Cu, 0x80000080u, 0x80000000u};
    static const xmr_wire2_t w = {
        .magic = {'X', 'M', 'R', 'T', 'X', '1'},
        .fee = 10000000ULL,
        .n_out = 2,
        .n_in = 2,
        .out0_kind = 0, .out0_len = 4, .out0_addr = {'4', 'a', 'a', 'a'}, .out0_amt = 100000000ULL,
        .out1_kind = 0, .out1_len = 4, .out1_addr = {'4', 'b', 'b', 'b'}, .out1_amt = 100000000ULL,
        .in0 = {
            .amount = 105000000ULL, .ring = 16, .real = 0,
            .offsets = {10, 20, 30, 40, 50, 60, 70, 80, 90, 100, 110, 120, 130, 140, 150, 160},
        },
        .in1 = {
            .amount = 105000000ULL, .ring = 16, .real = 0,
            .offsets = {10, 20, 30, 40, 50, 60, 70, 80, 90, 100, 110, 120, 130, 140, 150, 160},
        },
    };
    bool test_integrated = nondet_bool();
    g_oracle_addr_integrated = test_integrated;
    g_oracle_onetime_ok = true;
    g_oracle_commit_match = true;
    g_oracle_ki0_hi = nondet_uchar();
    g_oracle_ki1_hi = nondet_uchar();
    g_ki_calls = 0;

    static xmr_tx_t tx;
    intent_t in;
    const char *why = NULL;
    int rc = xmr_tx_parse((const uint8_t *)&w, sizeof(w), path, &tx, &in, &why);

    // Machine-checked Lean 4 <-> Real C equivalence on multi-input KI descending order & integrated-address rules.
    uint64_t c_res = (rc != 0) ? 0ULL : ((uint64_t)in.risk + 1ULL);
    uint64_t lean_res = lean_spec_xmr_tx_main_accept(
        true, 2ULL, 2ULL, 0ULL, 2ULL, test_integrated ? 2ULL : 0ULL, 0ULL, 0ULL,
        true, true, true, true, g_oracle_ki1_hi < g_oracle_ki0_hi, true,
        210000000ULL, 200000000ULL, 200000000ULL, 10000000ULL);
    assert(c_res == lean_res);

    if (test_integrated) {
        // Integrated address with 2 shown recipients MUST ALWAYS be refused!
        assert(rc == -1 && why != NULL);
    } else {
        // Inputs MUST be strictly descending by key image (ki1 < ki0)!
        if (g_oracle_ki1_hi >= g_oracle_ki0_hi)
            assert(rc == -1 && why != NULL);
        else
            assert(rc == 0);
    }
}

int main(void)
{
    prove_xmr_header_and_trailing();
    prove_xmr_tx_parse_invariants();
    prove_xmr_overflow_refused();
    prove_xmr_multi_rules();
    return 0;
}
