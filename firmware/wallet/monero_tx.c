#include "monero_tx.h"

#include <stdio.h>
#include <string.h>

#include "ct.h"
#include "ed25519-donna.h"
#include "feeguard.h"
#include "hw/rng.h"
#include "hw/zeroize.h"
#include "sha3.h"

static const uint8_t ONE[32] = {1};

static uint32_t le32(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint64_t le64(const uint8_t *p) { return (uint64_t)le32(p) | (uint64_t)le32(p + 4) << 32; }

static size_t put_varint(uint8_t *o, uint64_t v)
{
    size_t n = 0;
    while (v >= 0x80) {
        o[n++] = (uint8_t)(v | 0x80);
        v >>= 7;
    }
    o[n++] = (uint8_t)v;
    return n;
}

static void keccak_varint(SHA3_CTX *c, uint64_t v)
{
    uint8_t b[10];
    sha3_Update(c, b, put_varint(b, v));
}

void xmr_format_amount(uint64_t v, char *out, size_t cap)
{
    char frac[13];
    uint64_t f = v % 1000000000000ULL;
    for (int i = 11; i >= 0; i--, f /= 10)
        frac[i] = (char)('0' + f % 10);
    frac[12] = 0;
    for (int i = 11; i > 0 && frac[i] == '0'; i--)  // trim, keep at least one decimal
        frac[i] = 0;
    snprintf(out, cap, "%llu.%s XMR", (unsigned long long)(v / 1000000000000ULL), frac);
}

// A secret scalar: Hs(domain || hardware randomness || wallet secret || context || i).
// Hedged with the wallet's private view key so neither a weak RNG alone nor a
// repeated request exposes tx keys or pseudo-output masks.
static void secret_scalar(uint8_t out[32], const char *domain, const uint8_t secret[32], const uint8_t ctx[32], uint32_t i)
{
    uint8_t buf[32 + 32 + 32 + 32 + 4];
    memset(buf, 0, 32);
    memcpy(buf, domain, strlen(domain) < 32 ? strlen(domain) : 32);
    hw_rng_fill(buf + 32, 32);
    memcpy(buf + 64, secret, 32);
    memcpy(buf + 96, ctx, 32);
    memcpy(buf + 128, &i, 4);
    xmr_hash_to_scalar(buf, sizeof(buf), out);
    hw_zeroize(buf, sizeof(buf));
}

// ---- parsing the request ---------------------------------------------------------------------
//
// magic "XMRTX1" | fee u64 | n_out u8 | n_in u8
// outputs: kind u8 (0 address: len u8 + chars; 1 change: major u32, minor u32) | amount u64
// inputs:  tx_pub[32] | out_index u32 | major u32 | minor u32 | amount u64 | flags u8 (1 = coinbase)
//          | ring u8 (16) | real u8 | offsets u64[ring] (global indices, increasing) | P[ring][32] | C[ring][32]
// All integers little-endian.

typedef struct {
    const uint8_t *p, *end;
} rd_t;

static const uint8_t *take(rd_t *r, size_t n)
{
    if ((size_t)(r->end - r->p) < n)
        return NULL;
    const uint8_t *q = r->p;
    r->p += n;
    return q;
}

#define NEED(ptr, n, msg)                 \
    do {                                  \
        if (!((ptr) = take(&r, (n)))) {   \
            *why = msg;                   \
            return -1;                    \
        }                                 \
    } while (0)

static int xmr_tx_parse_inner(const uint8_t *buf, size_t len, const uint32_t path[3], xmr_tx_t *tx, intent_t *in,
                              const char **why)
{
    rd_t r = {buf, buf + len};
    const uint8_t *q;
    uint64_t sum_in = 0, sum_out = 0, sent = 0;
    size_t shown = 0, changes = 0, integrated = 0;
    xmr_tx_clear(tx);
    memcpy(tx->path, path, sizeof(tx->path));
    *why = "Malformed Monero transaction request";
    NEED(q, 6 + 8 + 2, *why);
    if (memcmp(q, "XMRTX1", 6))
        return -1;
    tx->fee = le64(q + 6);
    tx->n_out = q[14];
    tx->n_in = q[15];
    if (tx->n_out < 2 || tx->n_out > XMR_TX_MAX_OUT || tx->n_in < 1 || tx->n_in > XMR_TX_MAX_IN) {
        *why = "Monero: 1-16 inputs and 2-16 outputs";
        return -1;
    }
    for (size_t j = 0; j < tx->n_out; j++) {
        xmr_dest_t *d = &tx->dst[j];
        NEED(q, 1, *why);
        if (q[0] == 0) {
            const uint8_t *l, *a;
            NEED(l, 1, *why);
            if (l[0] == 0 || l[0] >= sizeof(d->text))
                return -1;
            NEED(a, l[0], *why);
            memcpy(d->text, a, l[0]);
            d->text[l[0]] = 0;
            if (xmr_address_decode(d->text, &d->addr)) {
                *why = "Not a valid Monero mainnet address";
                return -1;
            }
            integrated += d->addr.kind == XMR_ADDR_INTEGRATED;
        } else if (q[0] == 1) {
            NEED(q, 8, *why);
            d->change = true;
            d->major = le32(q);
            d->minor = le32(q + 4);
            // Keep change inside standard wallet2 subaddress lookahead (50 accounts x 200 subaddresses: 0..49, 0..199)
            // so a malicious host cannot strand change at an unscanned subaddress.
            if (d->major >= 50 || d->minor >= 200 ||
                xmr_public_keys(path, 3, d->major, d->minor, d->addr.spend, d->addr.view)) {
                *why = "Change must go to a scanned subaddress of this account";
                return -1;
            }
            d->addr.kind = d->major || d->minor ? XMR_ADDR_SUBADDRESS : XMR_ADDR_STANDARD;
            changes++;
        } else
            return -1;
        NEED(q, 8, *why);
        d->amount = le64(q);
        if (__builtin_add_overflow(sum_out, d->amount, &sum_out))
            return -1;
        if (!d->change) {
            shown++;
            sent += d->amount;
        }
    }
    if (changes > 1 || shown < 1 || shown > XMR_TX_MAX_SHOWN) {
        *why = changes > 1 ? "Only one change output" : "Monero: 1-5 destinations per transaction";
        return -1;
    }
    if (integrated && shown != 1) {
        *why = "An integrated address must be the only destination";
        return -1;
    }

    // Pass 1: parse all inputs and verify all PUBLIC structural / sum / trailing-byte
    // invariants BEFORE any private-key check (xmr_onetime / xmr_key_image), so an
    // unapproved host cannot use flags=1 (coinbase) + distinct error messages as a
    // pre-approval ownership or subaddress scanning oracle.
    for (size_t i = 0; i < tx->n_in; i++) {
        xmr_src_t *s = &tx->in[i];
        NEED(q, 32 + 4 + 4 + 4 + 8 + 1 + 1 + 1, *why);
        memcpy(s->tx_pub, q, 32);
        s->out_index = le32(q + 32);
        s->major = le32(q + 36);
        s->minor = le32(q + 40);
        s->amount = le64(q + 44);
        if (q[52] > 1) {
            *why = "Malformed Monero input flags";
            return -1;
        }
        s->coinbase = q[52] != 0;
        if (q[53] != XMR_RING || q[54] >= XMR_RING) {
            *why = "Monero rings have 16 members";
            return -1;
        }
        s->real = q[54];
        NEED(s->offsets, 8 * XMR_RING, *why);
        for (size_t k = 1; k < XMR_RING; k++)
            if (le64(s->offsets + 8 * k) <= le64(s->offsets + 8 * (k - 1))) {
                *why = "Ring members must be in increasing order";
                return -1;
            }
        NEED(q, 32 * XMR_RING, *why);
        s->P = (const uint8_t(*)[32])q;
        NEED(q, 32 * XMR_RING, *why);
        s->C = (const uint8_t(*)[32])q;
        if (__builtin_add_overflow(sum_in, s->amount, &sum_in))
            return -1;
    }
    if (r.p != r.end)
        return -1;
    uint64_t need;
    if (__builtin_add_overflow(sum_out, tx->fee, &need) || need != sum_in) {
        *why = "Inputs don't add up to outputs plus fee";
        return -1;
    }

    char amt[40], acct[96];
    intent_init(in, "MONERO", 0xFF6600, "Send");
    for (size_t j = 0; j < tx->n_out; j++) {
        if (tx->dst[j].change)
            continue;
        xmr_format_amount(tx->dst[j].amount, amt, sizeof(amt));
        intent_add(in, tx->dst[j].addr.kind == XMR_ADDR_INTEGRATED ? "To (integrated)" : "To", tx->dst[j].text, 1);
        intent_add(in, "Amount", amt, 0);
    }
    xmr_format_amount(tx->fee, amt, sizeof(amt));
    intent_add(in, "Network fee", amt, 0);
    if (fee_guard(in, tx->fee, sent, &FEE_XMR, amt, why))
        return -1;
    for (size_t j = 0; j < tx->n_out; j++)
        if (tx->dst[j].change) {
            xmr_format_amount(tx->dst[j].amount, amt, sizeof(amt));
            snprintf(acct, sizeof(acct), "%s (acct %lu, sub %lu/%lu)", amt, (unsigned long)(path[2] & 0x7fffffffu),
                     (unsigned long)tx->dst[j].major, (unsigned long)tx->dst[j].minor);
            intent_add(in, "Change back to you", acct, 0);
        }
    return 0;
}

int xmr_tx_parse_public(const uint8_t *buf, size_t len, const uint32_t path[3], xmr_tx_t *tx, intent_t *in,
                        const char **why)
{
    int rc = xmr_tx_parse_inner(buf, len, path, tx, in, why);
    if (rc != 0)
        xmr_tx_clear(tx);
    return rc;
}

int xmr_tx_verify_inputs(xmr_tx_t *tx, const uint32_t path[3], const char **why)
{
    // Pass 2: private-key ownership, commitment, and key-image verification.
    // Run ONLY after user approval in host.c (closes both error-string and review-presence oracles).
    for (size_t i = 0; i < tx->n_in; i++) {
        xmr_src_t *s = &tx->in[i];
        uint8_t x[32], ak[32], C[32], sig[64];
        bool ok = xmr_onetime(path, 3, s->tx_pub, s->out_index, s->major, s->minor, s->P[s->real], x, ak) == 0;
        if (ok) {
            if (s->coinbase)
                memcpy(s->mask, ONE, 32);
            else
                xmr_commitment_mask(ak, s->mask);
            xmr_commit(s->mask, s->amount, C);
            ok = memcmp(C, s->C[s->real], 32) == 0;
        }
        hw_zeroize(x, sizeof(x));
        hw_zeroize(ak, sizeof(ak));
        if (ok)
            ok = xmr_key_image(path, 3, s->tx_pub, s->out_index, s->major, s->minor, s->P[s->real], s->key_image, sig) == 0;
        if (ok && i && memcmp(s->key_image, tx->in[i - 1].key_image, 32) >= 0)
            ok = false;
        if (!ok) {
            xmr_tx_clear(tx);
            if (why)
                *why = "An input could not be verified for this account";
            return -1;
        }
    }
    return 0;
}

int xmr_tx_parse(const uint8_t *buf, size_t len, const uint32_t path[3], xmr_tx_t *tx, intent_t *in, const char **why)
{
    if (xmr_tx_parse_public(buf, len, path, tx, in, why) != 0)
        return -1;
    return xmr_tx_verify_inputs(tx, path, why);
}

// ---- building it (after approval) ------------------------------------------------------------

static bool same_addr(const xmr_addr_t *a, const xmr_addr_t *b)
{
    return !memcmp(a->spend, b->spend, 32) && !memcmp(a->view, b->view, 32);
}

int xmr_tx_build(xmr_tx_t *tx)
{
    uint8_t r[32], rj[32], ctx[32], view_sec[32], deriv[32];
    memset(r, 0, sizeof(r));
    memset(rj, 0, sizeof(rj));
    memset(view_sec, 0, sizeof(view_sec));
    memset(deriv, 0, sizeof(deriv));
    size_t n_std = 0, n_sub = 0, single_sub = 0;
    SHA3_CTX c;
    int rc = -1;
    // Context for the hedged secrets: everything the user approved.
    keccak_256_Init(&c);
    sha3_Update(&c, (const uint8_t *)tx->dst, sizeof(tx->dst[0]) * tx->n_out);
    for (size_t i = 0; i < tx->n_in; i++)
        sha3_Update(&c, tx->in[i].key_image, 32);
    keccak_Final(&c, ctx);

    // Distinct non-change destinations, as wallet2's classify_addresses.
    for (size_t j = 0; j < tx->n_out; j++) {
        if (tx->dst[j].change)
            continue;
        bool seen = false;
        for (size_t k = 0; k < j; k++)
            seen |= !tx->dst[k].change && same_addr(&tx->dst[k].addr, &tx->dst[j].addr);
        if (seen)
            continue;
        if (tx->dst[j].addr.kind == XMR_ADDR_SUBADDRESS) {
            n_sub++;
            single_sub = j;
        } else
            n_std++;
    }
    bool need_additional = n_sub > 0 && (n_std > 0 || n_sub > 1);

    if (xmr_view_key(tx->path, 3, view_sec))
        goto out;

    // Transaction key r; R = r*G, or r*D for a single subaddress destination.
    secret_scalar(r, "ironbond/xmr-tx-key", view_sec, ctx, 0);
    {
        bignum256modm rs;
        ge25519 ALIGN(16) Rp, D;
        expand256_modm(rs, r, 32);
        if (n_std == 0 && n_sub == 1) {
            ge25519_unpack_vartime(&D, tx->dst[single_sub].addr.spend);
            ge25519_scalarmult(&Rp, &D, rs);
        } else
            ge25519_scalarmult_base_wrapper(&Rp, rs);
        ge25519_pack(tx->R, &Rp);
        hw_zeroize(rs, sizeof(rs));
    }

    for (size_t j = 0; j < tx->n_out; j++) {
        xmr_dest_t *d = &tx->dst[j];
        memcpy(rj, r, 32);
        if (need_additional) {  // per-output key: r_j*G, or r_j*D for a subaddress
            bignum256modm rjs;
            ge25519 ALIGN(16) Ap, D;
            secret_scalar(rj, "ironbond/xmr-tx-key-extra", view_sec, ctx, (uint32_t)j + 1);
            expand256_modm(rjs, rj, 32);
            if (d->addr.kind == XMR_ADDR_SUBADDRESS && !d->change) {
                ge25519_unpack_vartime(&D, d->addr.spend);
                ge25519_scalarmult(&Ap, &D, rjs);
            } else
                ge25519_scalarmult_base_wrapper(&Ap, rjs);
            ge25519_pack(tx->add_pub[tx->n_add++], &Ap);
            hw_zeroize(rjs, sizeof(rjs));
        }
        if (d->change) {
            if (xmr_key_derivation(tx->R, view_sec, deriv))  // 8*a*R: we're the receiver too
                goto out;
        } else {
            const uint8_t *k = d->addr.kind == XMR_ADDR_SUBADDRESS && need_additional ? rj : r;
            if (xmr_key_derivation(d->addr.view, k, deriv))  // 8*r*A (or 8*r_j*C)
                goto out;
        }
        hw_zeroize(rj, sizeof(rj));
        xmr_output(deriv, (uint32_t)j, d->addr.spend, d->amount, &tx->out[j]);
        ct_declassify(tx->out[j].key, 32);
        ct_declassify(&tx->out[j].view_tag, 1);
        ct_declassify(tx->out[j].commitment, 32);
        ct_declassify(tx->out[j].enc_amount, 8);
    }

    // extra: tx pubkey | additional pubkeys | encrypted payment id (wallet2's order).
    size_t e = 0;
    tx->extra[e++] = 0x01;
    memcpy(tx->extra + e, tx->R, 32);
    e += 32;
    if (need_additional) {
        tx->extra[e++] = 0x04;
        e += put_varint(tx->extra + e, tx->n_add);
        memcpy(tx->extra + e, tx->add_pub, 32 * tx->n_add);
        e += 32 * tx->n_add;
    }
    // wallet2 adds an encrypted payment id (the integrated address's, or a dummy of
    // zeros) whenever there's one destination plus at most change, so most
    // transactions look alike.
    size_t only = tx->n_out, distinct = 0;
    for (size_t j = 0; j < tx->n_out; j++)
        if (!tx->dst[j].change) {
            bool seen = false;
            for (size_t k = 0; k < j; k++)
                seen |= !tx->dst[k].change && same_addr(&tx->dst[k].addr, &tx->dst[j].addr);
            if (!seen)
                distinct++, only = j;
        }
    if (tx->n_out <= 2 && distinct == 1) {
        uint8_t pid[8] = {0}, d8[33], h[32];
        if (tx->dst[only].addr.kind == XMR_ADDR_INTEGRATED)
            memcpy(pid, tx->dst[only].addr.payment_id, 8);
        if (xmr_key_derivation(tx->dst[only].addr.view, r, d8))
            goto out;
        d8[32] = 0x8d;
        keccak_256(d8, 33, h);
        for (int b = 0; b < 8; b++)
            pid[b] ^= h[b];
        tx->extra[e++] = 0x02;
        tx->extra[e++] = 9;
        tx->extra[e++] = 0x01;  // encrypted payment id
        memcpy(tx->extra + e, pid, 8);
        e += 8;
        hw_zeroize(d8, sizeof(d8));
        hw_zeroize(h, sizeof(h));
        hw_zeroize(pid, sizeof(pid));
    }
    tx->extra_len = e;

    // Pseudo-outputs: masks a_i that add up to the output masks; amount = input's.
    {
        bignum256modm sum_out, sum_a, a;
        memset(sum_out, 0, sizeof(sum_out));
        memset(sum_a, 0, sizeof(sum_a));
        for (size_t j = 0; j < tx->n_out; j++) {
            expand256_modm(a, tx->out[j].mask, 32);
            add256_modm(sum_out, sum_out, a);
        }
        for (size_t i = 0; i < tx->n_in; i++) {
            if (i + 1 < tx->n_in) {
                secret_scalar(tx->in[i].pseudo_mask, "ironbond/xmr-pseudo-mask", view_sec, ctx, (uint32_t)i);
                expand256_modm(a, tx->in[i].pseudo_mask, 32);
                add256_modm(sum_a, sum_a, a);
            } else {
                sub256_modm(a, sum_out, sum_a);
                contract256_modm(tx->in[i].pseudo_mask, a);
            }
            xmr_commit(tx->in[i].pseudo_mask, tx->in[i].amount, tx->in[i].pseudo_out);
            ct_declassify(tx->in[i].pseudo_out, 32);
        }
        hw_zeroize(a, sizeof(a));
        hw_zeroize(sum_a, sizeof(sum_a));
        hw_zeroize(sum_out, sizeof(sum_out));
    }

    // Prefix hash: version 2, unlock 0, inputs, outputs, extra.
    keccak_256_Init(&c);
    keccak_varint(&c, 2);
    keccak_varint(&c, 0);
    keccak_varint(&c, tx->n_in);
    for (size_t i = 0; i < tx->n_in; i++) {
        uint8_t tag = 0x02;  // txin_to_key
        sha3_Update(&c, &tag, 1);
        keccak_varint(&c, 0);  // amount (RingCT: 0)
        keccak_varint(&c, XMR_RING);
        uint64_t prev = 0;
        for (size_t k = 0; k < XMR_RING; k++) {  // relative offsets
            uint64_t g = le64(tx->in[i].offsets + 8 * k);
            keccak_varint(&c, g - prev);
            prev = g;
        }
        sha3_Update(&c, tx->in[i].key_image, 32);
    }
    keccak_varint(&c, tx->n_out);
    for (size_t j = 0; j < tx->n_out; j++) {
        uint8_t tag = 0x03;  // txout_to_tagged_key
        keccak_varint(&c, 0);
        sha3_Update(&c, &tag, 1);
        sha3_Update(&c, tx->out[j].key, 32);
        sha3_Update(&c, &tx->out[j].view_tag, 1);
    }
    keccak_varint(&c, tx->extra_len);
    sha3_Update(&c, tx->extra, tx->extra_len);
    keccak_Final(&c, tx->prefix_hash);
    tx->built = true;
    rc = 0;
out:
    hw_zeroize(r, sizeof(r));
    hw_zeroize(rj, sizeof(rj));
    hw_zeroize(view_sec, sizeof(view_sec));
    hw_zeroize(deriv, sizeof(deriv));
    return rc;
}

void xmr_tx_set_bp(xmr_tx_t *tx, const uint8_t bp_hash[32])
{
    if (!tx->built || tx->have_bp)
        return;
    // RingCT base: type 6 (CLSAG + BP+) | fee | 8-byte encrypted amounts | commitments
    uint8_t base_hash[32], hashes[96], t = 6;
    SHA3_CTX c;
    keccak_256_Init(&c);
    sha3_Update(&c, &t, 1);
    keccak_varint(&c, tx->fee);
    for (size_t j = 0; j < tx->n_out; j++)
        sha3_Update(&c, tx->out[j].enc_amount, 8);
    for (size_t j = 0; j < tx->n_out; j++)
        sha3_Update(&c, tx->out[j].commitment, 32);
    keccak_Final(&c, base_hash);
    memcpy(hashes, tx->prefix_hash, 32);
    memcpy(hashes + 32, base_hash, 32);
    memcpy(hashes + 64, bp_hash, 32);
    keccak_256(hashes, sizeof(hashes), tx->prehash);
    tx->have_bp = true;
}

int xmr_tx_clsag(xmr_tx_t *tx, size_t i, xmr_clsag_t *sig)
{
    uint8_t x[32], z[32];
    bignum256modm ms, as;
    if (!tx->built || !tx->have_bp || i >= tx->n_in || tx->signed_in[i])
        return -1;
    xmr_src_t *s = &tx->in[i];
    if (xmr_onetime(tx->path, 3, s->tx_pub, s->out_index, s->major, s->minor, s->P[s->real], x, NULL))
        return -1;
    expand256_modm(ms, s->mask, 32);
    expand256_modm(as, s->pseudo_mask, 32);
    sub256_modm(ms, ms, as);  // z = input mask - pseudo-output mask
    contract256_modm(z, ms);
    int rc = xmr_clsag_sign(tx->prehash, XMR_RING, s->P, s->C, s->pseudo_out, x, z, s->real, sig);
    if (rc == 0 && memcmp(sig->I, s->key_image, 32))
        rc = -1;
    if (rc == 0)
        tx->signed_in[i] = true;  // one signature per input per approval
    hw_zeroize(x, sizeof(x));
    hw_zeroize(z, sizeof(z));
    hw_zeroize(ms, sizeof(ms));
    hw_zeroize(as, sizeof(as));
    return rc;
}

void xmr_tx_clear(xmr_tx_t *tx)
{
    hw_zeroize(tx, sizeof(*tx));
}
