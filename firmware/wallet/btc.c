#include "btc.h"

#include <stdio.h>
#include <string.h>

#include "base58.h"
#include "bech32.h"
#include "bip32.h"
#include "feeguard.h"
#include "hyperliquid.h"
#include "sha2.h"
#include "wallet.h"

// ---- byte reader ----
typedef struct {
    const uint8_t *p, *end;
    bool err;
} rd_t;

static const uint8_t *rd_bytes(rd_t *r, size_t n)
{
    if (r->err || (size_t)(r->end - r->p) < n) {
        r->err = true;
        return NULL;
    }
    const uint8_t *v = r->p;
    r->p += n;
    return v;
}

static uint64_t rd_le(rd_t *r, int n)
{
    const uint8_t *b = rd_bytes(r, (size_t)n);
    uint64_t v = 0;
    for (int i = n - 1; b && i >= 0; i--)
        v = v << 8 | b[i];
    return v;
}

// CompactSize, canonical encodings only.
static uint64_t rd_varint(rd_t *r)
{
    uint64_t v = rd_le(r, 1);
    if (v == 0xfd) {
        v = rd_le(r, 2);
        r->err |= v < 0xfd;
    } else if (v == 0xfe) {
        v = rd_le(r, 4);
        r->err |= v <= 0xffff;
    } else if (v == 0xff) {
        v = rd_le(r, 8);
        r->err |= v <= 0xffffffff;
    }
    return v;
}

// Read a CompactSize byte-length safely on both 32-bit and 64-bit targets without truncation.
static size_t rd_len(rd_t *r)
{
    uint64_t v = rd_varint(r);
    if (r->err || v > (uint64_t)(r->end - r->p)) {
        r->err = true;
        return 0;
    }
    return (size_t)v;
}

static void dsha256_final(SHA256_CTX *c, uint8_t out[32])
{
    sha256_Final(c, out);
    sha256_Raw(out, 32, out);
}

#define DOGE_MAX_OUTPUT_SHIBES (10000000000ULL * 100000000ULL)  // 10B DOGE per input/output (fits display & sums)

// ---- unsigned transaction ----
static int parse_tx_body(rd_t *r, btc_tx_t *tx, uint64_t max_amt, const char **why)
{
    const uint8_t *start = r->p;
    tx->version = (uint32_t)rd_le(r, 4);
    uint64_t nin = rd_varint(r);
    if (r->err || nin == 0 || nin > BTC_MAX_INPUTS) {
        *why = nin > BTC_MAX_INPUTS ? "Too many inputs (max 24 per transaction)" : "Malformed transaction";
        return -1;
    }
    tx->nin = (size_t)nin;
    for (size_t i = 0; i < tx->nin; i++) {
        const uint8_t *op = rd_bytes(r, 36);
        if (op) {
            memcpy(tx->in[i].prevout, op, 36);
            for (size_t j = 0; j < i; j++) {
                if (memcmp(tx->in[j].prevout, tx->in[i].prevout, 36) == 0) {
                    *why = "Duplicate transaction input";
                    return -1;
                }
            }
        }
        if (rd_varint(r) != 0) {  // PSBT unsigned txs carry empty scriptSigs
            *why = "Malformed transaction (scriptSig not empty)";
            return -1;
        }
        tx->in[i].sequence = (uint32_t)rd_le(r, 4);
    }
    uint64_t nout = rd_varint(r);
    if (r->err || nout == 0 || nout > BTC_MAX_OUTPUTS) {
        *why = nout > BTC_MAX_OUTPUTS ? "Too many outputs (max 16 per transaction)" : "Malformed transaction";
        return -1;
    }
    tx->nout = (size_t)nout;
    for (size_t i = 0; i < tx->nout; i++) {
        btc_output_t *o = &tx->out[i];
        o->amount = rd_le(r, 8);
        uint64_t sl = rd_varint(r);
        o->script_len = (size_t)sl;
        o->script = sl > 10000 ? (r->err = true, NULL) : rd_bytes(r, (size_t)sl);
        o->is_change = false;
        if (o->amount > max_amt)
            r->err = true;
    }
    tx->locktime = (uint32_t)rd_le(r, 4);
    if (r->err) {
        *why = "Malformed transaction";
        return -1;
    }
    tx->base_size = (size_t)(r->p - start);
    return 0;
}

static int parse_unsigned_tx_limit(const uint8_t *raw, size_t len, uint64_t max_amt, btc_tx_t *tx, const char **why)
{
    rd_t r = {raw, raw + len, false};
    memset(tx, 0, sizeof(*tx));
    if (parse_tx_body(&r, tx, max_amt, why))
        return -1;
    if (r.p != r.end) {
        *why = "Malformed transaction (trailing bytes)";
        return -1;
    }
    return 0;
}

int btc_parse_unsigned_tx(const uint8_t *raw, size_t len, btc_tx_t *tx, const char **why)
{
    return parse_unsigned_tx_limit(raw, len, BTC_MAX_MONEY, tx, why);
}

// A previous transaction (any serialization): its txid, and output `vout`.
static int prev_output(const uint8_t *raw, size_t len, uint32_t vout, uint8_t txid[32], uint64_t *amount,
                       const uint8_t **script, size_t *script_len)
{
    rd_t r = {raw, raw + len, false};
    SHA256_CTX c;
    if (!rd_bytes(&r, 4))
        return -1;
    sha256_Init(&c);
    sha256_Update(&c, raw, 4);  // version
    bool segwit = r.end - r.p >= 2 && r.p[0] == 0 && r.p[1] == 1;
    if (segwit)
        rd_bytes(&r, 2);  // marker, flag: not part of the txid
    const uint8_t *body = r.p;
    uint64_t nin = rd_varint(&r);
    if (nin == 0 || nin > 100000)
        return -1;
    for (uint64_t i = 0; i < nin && !r.err; i++) {
        rd_bytes(&r, 36);
        rd_bytes(&r, rd_len(&r));
        rd_bytes(&r, 4);
    }
    uint64_t nout = rd_varint(&r);
    bool found = false;
    for (uint64_t i = 0; i < nout && !r.err; i++) {
        uint64_t amt = rd_le(&r, 8);
        size_t sl = rd_len(&r);
        const uint8_t *s = rd_bytes(&r, sl);
        if (i == vout && s) {
            *amount = amt, *script = s, *script_len = sl;
            found = true;
        }
    }
    if (r.err || !found)
        return -1;
    sha256_Update(&c, body, (size_t)(r.p - body));
    if (segwit)
        for (uint64_t i = 0; i < nin && !r.err; i++) {
            uint64_t items = rd_varint(&r);
            for (uint64_t k = 0; k < items && !r.err; k++)
                rd_bytes(&r, rd_len(&r));
        }
    const uint8_t *lock = rd_bytes(&r, 4);
    if (r.err || r.p != r.end)
        return -1;
    sha256_Update(&c, lock, 4);
    dsha256_final(&c, txid);
    return 0;
}

// ---- PSBT ----
typedef struct {
    const uint8_t *key, *val;
    size_t klen, vlen;
} kv_t;

// Next key-value pair of a map; returns 0 at the map's terminator, 1 for a pair, -1 on error.
static int next_kv(rd_t *r, kv_t *kv)
{
    size_t kl = rd_len(r);
    if (r->err)
        return -1;
    if (kl == 0)
        return 0;
    kv->klen = kl;
    kv->key = rd_bytes(r, kv->klen);
    kv->vlen = rd_len(r);
    kv->val = rd_bytes(r, kv->vlen);
    return r->err ? -1 : 1;
}

static uint32_t le32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

// A BIP32_DERIVATION entry for our fingerprint: pubkey + path. 1 if ours, 0 if someone else's, -1 malformed.
static int our_derivation(const kv_t *kv, uint32_t fp, uint8_t pub[33], uint32_t path[5])
{
    if (kv->klen != 34 || (kv->key[1] != 2 && kv->key[1] != 3) || kv->vlen < 4 || (kv->vlen - 4) % 4)
        return -1;
    uint32_t got = (uint32_t)kv->val[0] << 24 | (uint32_t)kv->val[1] << 16 | (uint32_t)kv->val[2] << 8 | kv->val[3];
    if (got != fp)
        return 0;
    if (kv->vlen != 4 + 4 * WALLET_BTC_DEPTH)
        return -1;
    memcpy(pub, kv->key + 1, 33);
    for (int i = 0; i < WALLET_BTC_DEPTH; i++)
        path[i] = le32(kv->val + 4 + 4 * i);
    return 1;
}

// A TAP_BIP32_DERIVATION entry (key: type || x-only key; value: leaf hashes,
// fingerprint, path). Only key-path entries (no leaf hashes). 1 ours, 0 not, -1 bad.
static int our_tap_derivation(const kv_t *kv, uint32_t fp, uint8_t xonly[32], uint32_t path[5])
{
    if (kv->klen != 33)
        return -1;
    rd_t v = {kv->val, kv->val + kv->vlen, false};
    uint64_t leaves = rd_varint(&v);
    if (v.err || leaves != 0)
        return -1;  // only key-path Taproot entries (no script-path leaves)
    const uint8_t *fpb = rd_bytes(&v, 4);
    if (v.err)
        return -1;
    uint32_t got = (uint32_t)fpb[0] << 24 | (uint32_t)fpb[1] << 16 | (uint32_t)fpb[2] << 8 | fpb[3];
    if (got != fp)
        return 0;
    if ((size_t)(v.end - v.p) != 4 * WALLET_BTC_DEPTH)
        return -1;
    memcpy(xonly, kv->key + 1, 32);
    for (int i = 0; i < WALLET_BTC_DEPTH; i++)
        path[i] = le32(v.p + 4 * i);
    return 1;
}

static bool is_p2wpkh(const uint8_t *s, size_t n)
{
    return n == 22 && s[0] == 0x00 && s[1] == 0x14;
}

static bool is_p2tr(const uint8_t *s, size_t n)
{
    return n == 34 && s[0] == 0x51 && s[1] == 0x20;
}

static bool is_p2pkh(const uint8_t *s, size_t n)
{
    return n == 25 && s[0] == 0x76 && s[1] == 0xa9 && s[2] == 0x14 && s[23] == 0x88 && s[24] == 0xac;
}

int btc_parse_psbt(const uint8_t *psbt, size_t len, uint32_t fp, btc_tx_t *tx, const char **why)
{
    rd_t r = {psbt, psbt + len, false};
    kv_t kv;
    int rc;
    memset(tx, 0, sizeof(*tx));
    const uint8_t *magic = rd_bytes(&r, 5);
    if (!magic || memcmp(magic, "psbt\xff", 5)) {
        *why = "Not a PSBT";
        return -1;
    }
    bool have_tx = false, have_ver = false;
    while ((rc = next_kv(&r, &kv)) == 1) {
        if (kv.key[0] == 0x00) {  // PSBT_GLOBAL_UNSIGNED_TX
            if (have_tx || kv.klen != 1 || parse_unsigned_tx_limit(kv.val, kv.vlen, DOGE_MAX_OUTPUT_SHIBES, tx, why))
                goto bad;
            have_tx = true;
        } else if (kv.key[0] == 0xfb) {  // PSBT_GLOBAL_VERSION
            if (have_ver || kv.klen != 1 || kv.vlen != 4 || le32(kv.val) != 0) {
                *why = "Only PSBT version 0 is supported";
                return -1;
            }
            have_ver = true;
        }  // other global fields (xpubs, proprietary) don't change what is signed
    }
    if (rc < 0 || !have_tx)
        goto bad;

    tx->coin = 0xffffffff;
    bool has_v0_input = false, has_witness_only_prevout = false;
    for (size_t i = 0; i < tx->nin; i++) {
        btc_input_t *in = &tx->in[i];
        const uint8_t *nwu = NULL, *wu = NULL;
        size_t nwu_len = 0, wu_len = 0;
        int mine = 0, tap_mine = 0;
        bool have_sighash = false, have_internal = false, have_tap_deriv = false;
        uint32_t sighash = 0;
        uint8_t internal[32], tap_xonly[32];
        uint32_t tap_path[5];
        while ((rc = next_kv(&r, &kv)) == 1) {
            switch (kv.key[0]) {
            case 0x00:  // NON_WITNESS_UTXO
                if (nwu || kv.klen != 1)
                    goto bad;
                nwu = kv.val, nwu_len = kv.vlen;
                break;
            case 0x01:  // WITNESS_UTXO
                if (wu || kv.klen != 1)
                    goto bad;
                wu = kv.val, wu_len = kv.vlen;
                break;
            case 0x03:  // SIGHASH_TYPE
                if (have_sighash || kv.klen != 1 || kv.vlen != 4)
                    goto bad;
                have_sighash = true;
                sighash = le32(kv.val);
                break;
            case 0x04:
            case 0x05:
                *why = "Script inputs (P2SH / P2WSH, multisig) are not supported yet";
                return -1;
            case 0x07:
            case 0x08:
                *why = "An input is already finalized";
                return -1;
            case 0x14:  // TAP_SCRIPT_SIG
            case 0x15:  // TAP_LEAF_SCRIPT
            case 0x18:  // TAP_MERKLE_ROOT
                *why = "Taproot script paths are not supported (key path only)";
                return -1;
            case 0x06: {  // BIP32_DERIVATION
                int ours = our_derivation(&kv, fp, in->pubkey, in->path);
                if (ours < 0)
                    goto bad;
                mine += ours;
                break;
            }
            case 0x16: {  // TAP_BIP32_DERIVATION
                int ours = our_tap_derivation(&kv, fp, tap_xonly, tap_path);
                if (ours < 0)
                    goto bad;
                have_tap_deriv = true;
                tap_mine += ours;
                break;
            }
            case 0x17:  // TAP_INTERNAL_KEY
                if (have_internal || kv.klen != 1 || kv.vlen != 32)
                    goto bad;
                memcpy(internal, kv.val, 32);
                have_internal = true;
                break;
            default:
                break;  // partial sigs, proprietary: they don't change what is signed
            }
        }
        if (rc < 0)
            goto bad;
        if (mine + tap_mine == 0) {
            *why = "An input is not from this wallet (no matching key)";
            return -1;
        }
        if (mine + tap_mine > 1) {
            *why = "An input has two keys from this wallet";
            return -1;
        }

        // The UTXO being spent: from the full previous transaction (txid checked),
        // or, for Taproot only, from WITNESS_UTXO (BIP341 commits to all amounts).
        const uint8_t *script = NULL, *ws = NULL;
        size_t script_len = 0, ws_len = 0;
        uint64_t wu_amount = 0;
        if (wu) {
            rd_t w = {wu, wu + wu_len, false};
            wu_amount = rd_le(&w, 8);
            ws_len = rd_len(&w);
            ws = rd_bytes(&w, ws_len);
            if (w.err || w.p != w.end)
                goto bad;
        }
        if (nwu) {
            uint8_t txid[32];
            if (prev_output(nwu, nwu_len, le32(in->prevout + 32), txid, &in->amount, &script, &script_len) ||
                memcmp(txid, in->prevout, 32)) {
                *why = "An input's previous transaction doesn't match its txid";
                return -1;
            }
            if (wu && (wu_amount != in->amount || ws_len != script_len || memcmp(ws, script, script_len))) {
                *why = "An input's UTXO fields disagree";
                return -1;
            }
        } else if (wu && is_p2tr(ws, ws_len)) {
            in->amount = wu_amount, script = ws, script_len = ws_len;
            has_witness_only_prevout = true;
        } else {
            *why = "An input is missing its previous transaction (needed to verify the amount)";
            return -1;
        }
        if (in->amount > DOGE_MAX_OUTPUT_SHIBES) {
            *why = "Malformed PSBT";
            return -1;
        }

        if (is_p2wpkh(script, script_len) && mine == 1) {
            uint8_t h160[20], pub[33];
            in->kind = BTC_P2WPKH;
            if (have_internal || have_tap_deriv) {
                *why = "Non-Taproot input contains Taproot fields";
                return -1;
            }
            if (have_sighash && sighash != 1) {
                *why = "Only SIGHASH_ALL is supported";
                return -1;
            }
            in->sighash = 1;
            if (!wallet_btc_path_ok(in->path, WALLET_BTC_DEPTH) || in->path[0] != (84 | BIP32_HARDENED)) {
                *why = "An input uses a key path outside this wallet's accounts";
                return -1;
            }
            if (wallet_btc_pubkey(in->path, WALLET_BTC_DEPTH, pub, h160) || memcmp(pub, in->pubkey, 33) ||
                memcmp(h160, script + 2, 20)) {
                *why = "An input's key doesn't match this wallet";
                return -1;
            }
            memcpy(in->pkh, h160, 20);
            has_v0_input = true;
        } else if (is_p2tr(script, script_len) && tap_mine == 1) {
            uint8_t p[32], q[32];
            memcpy(in->path, tap_path, sizeof(tap_path));
            in->kind = BTC_P2TR;
            if (have_sighash && sighash > 1) {
                *why = "Only SIGHASH_DEFAULT / ALL are supported";
                return -1;
            }
            in->sighash = (uint8_t)(have_sighash ? sighash : 0);
            if (!wallet_btc_path_ok(in->path, WALLET_BTC_DEPTH) || in->path[0] != (86 | BIP32_HARDENED)) {
                *why = "An input uses a key path outside this wallet's accounts";
                return -1;
            }
            if (wallet_btc_taproot_keys(in->path, WALLET_BTC_DEPTH, p, q) || memcmp(p, tap_xonly, 32) ||
                memcmp(q, script + 2, 32) || (have_internal && memcmp(internal, p, 32))) {
                *why = "An input's key doesn't match this wallet";
                return -1;
            }
            in->pubkey[0] = 0;
            memcpy(in->pubkey + 1, p, 32);
        } else if (is_p2pkh(script, script_len) && mine == 1 && nwu) {  // Dogecoin (legacy)
            uint8_t h160[20], pub[33];
            in->kind = BTC_P2PKH;
            if (have_internal || have_tap_deriv) {
                *why = "Non-Taproot input contains Taproot fields";
                return -1;
            }
            if (have_sighash && sighash != 1) {
                *why = "Only SIGHASH_ALL is supported";
                return -1;
            }
            in->sighash = 1;
            if (!wallet_btc_path_ok(in->path, WALLET_BTC_DEPTH) || in->path[0] != (44 | BIP32_HARDENED)) {
                *why = "An input uses a key path outside this wallet's accounts";
                return -1;
            }
            if (wallet_btc_pubkey(in->path, WALLET_BTC_DEPTH, pub, h160) || memcmp(pub, in->pubkey, 33) ||
                memcmp(h160, script + 3, 20)) {
                *why = "An input's key doesn't match this wallet";
                return -1;
            }
            memcpy(in->pkh, h160, 20);
        } else {
            *why = "Only native SegWit (P2WPKH), Taproot (P2TR) and Dogecoin (P2PKH) inputs from this wallet are supported";
            return -1;
        }
        memcpy(in->spk, script, script_len);
        in->spk_len = (uint8_t)script_len;
        uint32_t coin = in->path[1] & ~BIP32_HARDENED;
        if (tx->coin != 0xffffffff && tx->coin != coin) {
            *why = "Inputs mix coins or networks (Bitcoin, testnet, Dogecoin)";
            return -1;
        }
        tx->coin = coin;
        if (coin != BTC_COIN_DOGE && in->amount > BTC_MAX_MONEY) {
            *why = "Malformed PSBT";
            return -1;
        }
    }
    // Mixed SegWit v0 (P2WPKH) + Taproot (P2TR) transactions MUST provide full previous
    // transactions (NON_WITNESS_UTXO) for Taproot inputs: BIP143 commits only to its own
    // input amount, so an unauthenticated Taproot WITNESS_UTXO could misstate the fee
    // while still yielding a usable P2WPKH signature.
    if (has_v0_input && has_witness_only_prevout) {
        *why = "Mixed SegWit/Taproot PSBT requires full previous transactions for every input";
        return -1;
    }
    if (tx->coin != BTC_COIN_DOGE) {
        for (size_t i = 0; i < tx->nout; i++) {
            if (tx->out[i].amount > BTC_MAX_MONEY) {
                *why = "Malformed transaction";
                return -1;
            }
        }
    }

    for (size_t i = 0; i < tx->nout; i++) {
        btc_output_t *o = &tx->out[i];
        uint8_t pub[33], dpub[33], h160[20], xonly[32];
        uint32_t path[5], tpath[5];
        int mine = 0, tap_mine = 0;
        while ((rc = next_kv(&r, &kv)) == 1) {
            if (kv.key[0] == 0x02) {  // BIP32_DERIVATION
                int ours = our_derivation(&kv, fp, pub, path);
                if (ours < 0)
                    goto bad;
                mine += ours;
            } else if (kv.key[0] == 0x07) {  // TAP_BIP32_DERIVATION
                int ours = our_tap_derivation(&kv, fp, xonly, tpath);
                if (ours < 0)
                    goto bad;
                tap_mine += ours;
            }
        }
        if (rc < 0)
            goto bad;
        // Change only if exactly one of our keys is claimed, the path is an internal change
        // address (/1/i, i < 50 within standard recovery gap limits) in the same account and
        // purpose as an input, and the device derives the exact output script from it.
        // External (/0/i), cross-purpose (84'<->86'), or high-index (>=50) self-outputs are
        // still displayed explicitly with their full address rather than silently aggregated.
        bool account_matches = false;
        const uint32_t *cand_path = (mine == 1 && !tap_mine) ? path : (tap_mine == 1 && !mine ? tpath : NULL);
        if (cand_path) {
            for (size_t k = 0; k < tx->nin; k++) {
                if (memcmp(tx->in[k].path, cand_path, 3 * sizeof(uint32_t)) == 0) {
                    account_matches = true;
                    break;
                }
            }
        }
        if (mine == 1 && !tap_mine && account_matches && wallet_btc_path_ok(path, WALLET_BTC_DEPTH) &&
            path[0] == (84 | BIP32_HARDENED) && (path[1] & ~BIP32_HARDENED) == tx->coin &&
            path[3] == 1u && path[4] < 50u && is_p2wpkh(o->script, o->script_len)) {
            if (wallet_btc_pubkey(path, WALLET_BTC_DEPTH, dpub, h160) || memcmp(dpub, pub, 33) ||
                memcmp(h160, o->script + 2, 20)) {
                *why = "A change output doesn't match the key it claims";
                return -1;
            }
            o->is_change = true;
            memcpy(o->path, path, sizeof(path));
        } else if (mine == 1 && !tap_mine && account_matches && wallet_btc_path_ok(path, WALLET_BTC_DEPTH) &&
                   path[0] == (44 | BIP32_HARDENED) && (path[1] & ~BIP32_HARDENED) == tx->coin &&
                   path[3] == 1u && path[4] < 50u && is_p2pkh(o->script, o->script_len)) {
            if (wallet_btc_pubkey(path, WALLET_BTC_DEPTH, dpub, h160) || memcmp(dpub, pub, 33) ||
                memcmp(h160, o->script + 3, 20)) {
                *why = "A change output doesn't match the key it claims";
                return -1;
            }
            o->is_change = true;
            memcpy(o->path, path, sizeof(path));
        } else if (tap_mine == 1 && !mine && account_matches && wallet_btc_path_ok(tpath, WALLET_BTC_DEPTH) &&
                   tpath[0] == (86 | BIP32_HARDENED) && (tpath[1] & ~BIP32_HARDENED) == tx->coin &&
                   tpath[3] == 1u && tpath[4] < 50u && is_p2tr(o->script, o->script_len)) {
            uint8_t p[32], q[32];
            if (wallet_btc_taproot_keys(tpath, WALLET_BTC_DEPTH, p, q) || memcmp(p, xonly, 32) ||
                memcmp(q, o->script + 2, 32)) {
                *why = "A change output doesn't match the key it claims";
                return -1;
            }
            o->is_change = true;
            memcpy(o->path, tpath, sizeof(tpath));
        }
    }
    if (r.p != r.end)
        goto bad;
    return 0;
bad:
    if (!*why)
        *why = "Malformed PSBT";
    return -1;
}

// ---- BIP143 ----
static void put_le(SHA256_CTX *c, uint64_t v, int n)
{
    uint8_t b[8];
    for (int i = 0; i < n; i++)
        b[i] = (uint8_t)(v >> (8 * i));
    sha256_Update(c, b, (size_t)n);
}

static void put_varint(SHA256_CTX *c, uint64_t v)
{
    if (v < 0xfd)
        put_le(c, v, 1);
    else if (v <= 0xffff)
        put_le(c, 0xfd, 1), put_le(c, v, 2);
    else
        put_le(c, 0xfe, 1), put_le(c, v, 4);
}

static void sighash_bip143(const btc_tx_t *tx, size_t i, uint8_t digest[32])
{
    uint8_t prevouts[32], sequences[32], outputs[32];
    SHA256_CTX c;
    sha256_Init(&c);
    for (size_t k = 0; k < tx->nin; k++)
        sha256_Update(&c, tx->in[k].prevout, 36);
    dsha256_final(&c, prevouts);
    sha256_Init(&c);
    for (size_t k = 0; k < tx->nin; k++)
        put_le(&c, tx->in[k].sequence, 4);
    dsha256_final(&c, sequences);
    sha256_Init(&c);
    for (size_t k = 0; k < tx->nout; k++) {
        put_le(&c, tx->out[k].amount, 8);
        put_varint(&c, tx->out[k].script_len);
        sha256_Update(&c, tx->out[k].script, tx->out[k].script_len);
    }
    dsha256_final(&c, outputs);

    const btc_input_t *in = &tx->in[i];
    static const uint8_t code_head[] = {0x19, 0x76, 0xa9, 0x14}, code_tail[] = {0x88, 0xac};
    sha256_Init(&c);
    put_le(&c, tx->version, 4);
    sha256_Update(&c, prevouts, 32);
    sha256_Update(&c, sequences, 32);
    sha256_Update(&c, in->prevout, 36);
    sha256_Update(&c, code_head, sizeof(code_head));  // scriptCode: P2PKH of the key hash
    sha256_Update(&c, in->pkh, 20);
    sha256_Update(&c, code_tail, sizeof(code_tail));
    put_le(&c, in->amount, 8);
    put_le(&c, in->sequence, 4);
    sha256_Update(&c, outputs, 32);
    put_le(&c, tx->locktime, 4);
    put_le(&c, 1, 4);  // SIGHASH_ALL
    dsha256_final(&c, digest);
}

// BIP341 key-path signature message, SIGHASH_DEFAULT (0) or ALL (1), no annex.
static void sighash_bip341(const btc_tx_t *tx, size_t i, uint8_t digest[32])
{
    uint8_t sha_prevouts[32], sha_amounts[32], sha_spks[32], sha_seqs[32], sha_outputs[32], th[32];
    SHA256_CTX c;
    sha256_Init(&c);
    for (size_t k = 0; k < tx->nin; k++)
        sha256_Update(&c, tx->in[k].prevout, 36);
    sha256_Final(&c, sha_prevouts);
    sha256_Init(&c);
    for (size_t k = 0; k < tx->nin; k++)
        put_le(&c, tx->in[k].amount, 8);
    sha256_Final(&c, sha_amounts);
    sha256_Init(&c);
    for (size_t k = 0; k < tx->nin; k++) {
        put_varint(&c, tx->in[k].spk_len);
        sha256_Update(&c, tx->in[k].spk, tx->in[k].spk_len);
    }
    sha256_Final(&c, sha_spks);
    sha256_Init(&c);
    for (size_t k = 0; k < tx->nin; k++)
        put_le(&c, tx->in[k].sequence, 4);
    sha256_Final(&c, sha_seqs);
    sha256_Init(&c);
    for (size_t k = 0; k < tx->nout; k++) {
        put_le(&c, tx->out[k].amount, 8);
        put_varint(&c, tx->out[k].script_len);
        sha256_Update(&c, tx->out[k].script, tx->out[k].script_len);
    }
    sha256_Final(&c, sha_outputs);

    sha256_Raw((const uint8_t *)"TapSighash", 10, th);
    sha256_Init(&c);
    sha256_Update(&c, th, 32);
    sha256_Update(&c, th, 32);
    put_le(&c, 0, 1);                  // epoch
    put_le(&c, tx->in[i].sighash, 1);  // hash_type
    put_le(&c, tx->version, 4);
    put_le(&c, tx->locktime, 4);
    sha256_Update(&c, sha_prevouts, 32);
    sha256_Update(&c, sha_amounts, 32);
    sha256_Update(&c, sha_spks, 32);
    sha256_Update(&c, sha_seqs, 32);
    sha256_Update(&c, sha_outputs, 32);
    put_le(&c, 0, 1);  // spend_type: key path, no annex
    put_le(&c, i, 4);
    sha256_Final(&c, digest);
}

// Legacy (pre-SegWit) SIGHASH_ALL: the transaction with input i's scriptSig set to
// the UTXO's script and every other scriptSig empty, then the hash type; double SHA-256.
static void sighash_legacy(const btc_tx_t *tx, size_t i, uint8_t digest[32])
{
    SHA256_CTX c;
    sha256_Init(&c);
    put_le(&c, tx->version, 4);
    put_varint(&c, tx->nin);
    for (size_t k = 0; k < tx->nin; k++) {
        sha256_Update(&c, tx->in[k].prevout, 36);
        if (k == i) {
            put_varint(&c, tx->in[k].spk_len);
            sha256_Update(&c, tx->in[k].spk, tx->in[k].spk_len);
        } else {
            put_varint(&c, 0);
        }
        put_le(&c, tx->in[k].sequence, 4);
    }
    put_varint(&c, tx->nout);
    for (size_t k = 0; k < tx->nout; k++) {
        put_le(&c, tx->out[k].amount, 8);
        put_varint(&c, tx->out[k].script_len);
        sha256_Update(&c, tx->out[k].script, tx->out[k].script_len);
    }
    put_le(&c, tx->locktime, 4);
    put_le(&c, 1, 4);  // SIGHASH_ALL
    dsha256_final(&c, digest);
}

void btc_sighash(const btc_tx_t *tx, size_t i, uint8_t digest[32])
{
    if (tx->in[i].kind == BTC_P2TR)
        sighash_bip341(tx, i, digest);
    else if (tx->in[i].kind == BTC_P2PKH)
        sighash_legacy(tx, i, digest);
    else
        sighash_bip143(tx, i, digest);
}

// ---- display ----
void btc_format_amount(uint64_t sats, uint32_t coin, char *out, size_t cap)
{
    snprintf(out, cap, "%llu.%08llu %s", (unsigned long long)(sats / 100000000ULL),
             (unsigned long long)(sats % 100000000ULL),
             coin == BTC_COIN_DOGE ? "DOGE" : coin == BTC_COIN_TEST ? "tBTC" : "BTC");
}

int btc_script_address(const uint8_t *s, size_t n, uint32_t coin, char *out, size_t cap)
{
    const char *hrp = coin ? "tb" : "bc";
    bool doge = coin == BTC_COIN_DOGE;
    // Restrict witness outputs to standard SegWit v0 (P2WPKH 20 B / P2WSH 32 B)
    // and Taproot v1 (P2TR 32 B); refuse unallocated v2..v16 or non-32-byte v1.
    if (!doge && (n == 22 || n == 34) && s[0] == 0x00 && s[1] == n - 2)
        return segwit_addr_encode(out, cap, hrp, 0, s + 2, n - 2);
    if (!doge && n == 34 && s[0] == 0x51 && s[1] == 32)
        return segwit_addr_encode(out, cap, hrp, 1, s + 2, 32);
    uint8_t payload[21];
    if (n == 25 && s[0] == 0x76 && s[1] == 0xa9 && s[2] == 0x14 && s[23] == 0x88 && s[24] == 0xac) {
        payload[0] = doge ? 0x1e : coin ? 0x6f : 0x00;  // P2PKH: D... / m,n... / 1...
        memcpy(payload + 1, s + 3, 20);
        return base58check_encode(payload, 21, out, cap);
    }
    if (n == 23 && s[0] == 0xa9 && s[1] == 0x14 && s[22] == 0x87) {
        payload[0] = doge ? 0x16 : coin ? 0xc4 : 0x05;  // P2SH: 9,A... / 2... / 3...
        memcpy(payload + 1, s + 2, 20);
        return base58check_encode(payload, 21, out, cap);
    }
    return -1;
}

int btc_tx_intent(const btc_tx_t *tx, intent_t *in, const char **why)
{
    uint64_t total_in = 0, total_out = 0, sent = 0;
    for (size_t i = 0; i < tx->nin; i++) {
        if (__builtin_add_overflow(total_in, tx->in[i].amount, &total_in)) {
            *why = "Transaction input total overflows";
            return -1;
        }
    }
    for (size_t i = 0; i < tx->nout; i++) {
        if (__builtin_add_overflow(total_out, tx->out[i].amount, &total_out)) {
            *why = "Transaction output total overflows";
            return -1;
        }
        if (!tx->out[i].is_change)
            sent += tx->out[i].amount;
    }
    if (total_out > total_in) {
        *why = "Outputs are larger than inputs";
        return -1;
    }
    uint64_t fee = total_in - total_out;
    bool testnet = tx->coin == BTC_COIN_TEST, doge = tx->coin == BTC_COIN_DOGE;
    intent_init(in, doge ? "DOGECOIN" : testnet ? "BITCOIN TESTNET" : "BITCOIN",
                doge ? 0xC2A633 : testnet ? 0x9BE1A0 : 0xF7931A, sent ? "Send" : "Send to yourself");

    char s[100], addr[96];
    for (size_t i = 0; i < tx->nout; i++) {
        const btc_output_t *o = &tx->out[i];
        if (o->is_change)
            continue;
        if (btc_script_address(o->script, o->script_len, tx->coin, addr, sizeof(addr))) {
            *why = o->script_len && o->script[0] == 0x6a ? "Data (OP_RETURN) outputs are not supported yet"
                                                          : "An output has a script this device can't show as an address";
            return -1;
        }
        if (in->nfields + 4 > INTENT_MAX_FIELDS) {
            *why = "Too many outputs to show in full";
            return -1;
        }
        // One field per payment, so an amount is never on a different page than its address.
        char label[64], amt[40];  // too long for a label (only absurd DOGE amounts): intent_add refuses
        btc_format_amount(o->amount, tx->coin, amt, sizeof(amt));
        snprintf(label, sizeof(label), "%s to", amt);
        intent_add(in, label, addr, 1);
    }
    uint64_t change = total_out - sent;
    if (change) {
        int n = 0;
        for (size_t i = 0; i < tx->nout; i++)
            n += tx->out[i].is_change;
        btc_format_amount(change, tx->coin, s, sizeof(s));
        char label[28];
        snprintf(label, sizeof(label), n > 1 ? "Change (%d outputs, yours)" : "Change (yours)", n);
        intent_add(in, label, s, 0);
    }
    // Signed size estimate per input type: P2WPKH witness ~108 bytes and P2TR ~66 (both at
    // 1/4 weight, plus the 2-byte SegWit marker), P2PKH scriptSig ~107 bytes (full weight).
    uint64_t weight = 4 * (uint64_t)tx->base_size;
    bool segwit = false;
    for (size_t i = 0; i < tx->nin; i++) {
        weight += tx->in[i].kind == BTC_P2PKH ? 4 * 107 : tx->in[i].kind == BTC_P2TR ? 66 : 108;
        segwit |= tx->in[i].kind != BTC_P2PKH;
    }
    weight += segwit ? 2 : 0;
    uint64_t vsize = (weight + 3) / 4;
    uint64_t rate10 = (!doge && fee <= UINT64_MAX / 10) ? (fee * 10 / vsize) : 0;
    btc_format_amount(fee, tx->coin, s, sizeof(s));
    if (!doge)
        snprintf(s + strlen(s), sizeof(s) - strlen(s), " (%llu.%llu sat/vB)", (unsigned long long)(rate10 / 10),
                 (unsigned long long)(rate10 % 10));
    intent_add(in, "Network fee", s, 0);
    bool lock_enforced = false;  // consensus ignores nLockTime when every input is final
    for (size_t i = 0; i < tx->nin; i++)
        lock_enforced |= tx->in[i].sequence != 0xffffffffu;
    if (tx->locktime && !lock_enforced) {
        intent_add(in, "Lock time", "none (every input is final)", 0);
    } else if (tx->locktime) {
        if (tx->locktime < 500000000)
            snprintf(s, sizeof(s), "not before block %lu", (unsigned long)tx->locktime);
        else {
            char t[40];
            format_utc(tx->locktime, t, sizeof(t));
            snprintf(s, sizeof(s), "not before %s", t);
        }
        intent_add(in, "Lock time", s, 0);
    }

    // Fee guard (feeguard.h): absolute limits per coin, relative to the amount sent,
    // and the fee rate. Absurd fees are refused outright.
    btc_format_amount(fee, tx->coin, s, sizeof(s));
    if (fee_guard(in, fee, sent, doge ? &FEE_DOGE : testnet ? &FEE_BTC_TEST : &FEE_BTC, s, why))
        return -1;
    if (!doge && rate10 > 10000 && in->risk < RISK_DANGER) {  // > 1000 sat/vB
        in->risk = RISK_DANGER;
        snprintf(in->warning, sizeof(in->warning), "Extreme fee rate (%llu sat/vB): far above what the network needs.",
                 (unsigned long long)(rate10 / 10));
    } else if (!doge && rate10 > 3000 && in->risk < RISK_WARN) {  // > 300 sat/vB
        in->risk = RISK_WARN;
        snprintf(in->warning, sizeof(in->warning), "High fee rate (%llu sat/vB): check the fee before you sign.",
                 (unsigned long long)(rate10 / 10));
    }
    return 0;
}
