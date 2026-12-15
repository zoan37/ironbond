// ============================================================================
// Ironbond STM32U585 Zero-Heap C11 Driver for IronSE-03 (Rev 3.6 Wave 10C)
// ============================================================================
#include "se_ironse03.h"
#include <string.h>

static void volatile_zero(void *p, size_t n) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    for (size_t i = 0; i < n; i++) v[i] = 0;
}

static bool ct_eq(const uint8_t *a, const uint8_t *b, size_t n) {
    uint8_t diff = 0;
    for (size_t i = 0; i < n; i++) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}

static uint32_t rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32u - n));
}

static uint32_t load_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |  (uint32_t)p[3];
}

static void store_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v);
}

static uint16_t load_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

// Self-contained FIPS 180-4 SHA-256 (zero heap, <= 320 B stack)
static const uint32_t SHA256_K[64] = {
    0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
    0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
    0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
    0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
    0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
    0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
    0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
    0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};

typedef struct {
    uint32_t st[8];
    uint64_t total;
    uint8_t  buf[64];
    size_t   used;
} sha256_ctx_t;

static void sha256_compress(uint32_t st[8], const uint8_t blk[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) w[i] = load_be32(blk + (size_t)i * 4u);
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i-15], 7) ^ rotr32(w[i-15], 18) ^ (w[i-15] >> 3);
        uint32_t s1 = rotr32(w[i-2], 17) ^ rotr32(w[i-2], 19)  ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a=st[0], b=st[1], c=st[2], d=st[3], e=st[4], f=st[5], g=st[6], h=st[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + SHA256_K[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    st[0]+=a; st[1]+=b; st[2]+=c; st[3]+=d; st[4]+=e; st[5]+=f; st[6]+=g; st[7]+=h;
    volatile_zero(w, sizeof(w));
}

static void sha256_init(sha256_ctx_t *c) {
    c->st[0]=0x6a09e667u; c->st[1]=0xbb67ae85u; c->st[2]=0x3c6ef372u; c->st[3]=0xa54ff53au;
    c->st[4]=0x510e527fu; c->st[5]=0x9b05688cu; c->st[6]=0x1f83d9abu; c->st[7]=0x5be0cd19u;
    c->total = 0;
    c->used  = 0;
}

static void sha256_update(sha256_ctx_t *c, const uint8_t *data, size_t len) {
    c->total += len;
    while (len > 0) {
        size_t take = 64u - c->used;
        if (take > len) take = len;
        memcpy(c->buf + c->used, data, take);
        c->used += take; data += take; len -= take;
        if (c->used == 64u) {
            sha256_compress(c->st, c->buf);
            c->used = 0;
        }
    }
}

static void sha256_final(sha256_ctx_t *c, uint8_t out[32]) {
    uint64_t bits = c->total * 8u;
    uint8_t pad = 0x80u;
    sha256_update(c, &pad, 1);
    uint8_t zero = 0;
    while (c->used != 56u) sha256_update(c, &zero, 1);
    uint8_t lenb[8];
    for (int i = 0; i < 8; i++) lenb[i] = (uint8_t)(bits >> (56 - i * 8));
    sha256_update(c, lenb, 8);
    for (int i = 0; i < 8; i++) store_be32(out + (size_t)i * 4u, c->st[i]);
    volatile_zero(c, sizeof(*c));
}

void se03_hmac_sha256(const uint8_t key[32], const uint8_t *msg, size_t msg_len, uint8_t out[32]) {
    uint8_t ipad[64], opad[64], inner[32];
    for (int i = 0; i < 64; i++) {
        uint8_t kb = (i < 32) ? key[i] : 0u;
        ipad[i] = (uint8_t)(kb ^ 0x36u);
        opad[i] = (uint8_t)(kb ^ 0x5cu);
    }
    sha256_ctx_t ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, ipad, 64);
    sha256_update(&ctx, msg, msg_len);
    sha256_final(&ctx, inner);

    sha256_init(&ctx);
    sha256_update(&ctx, opad, 64);
    sha256_update(&ctx, inner, 32);
    sha256_final(&ctx, out);

    volatile_zero(ipad, sizeof(ipad));
    volatile_zero(opad, sizeof(opad));
    volatile_zero(inner, sizeof(inner));
}

uint8_t se03_crc8(const uint8_t *data, size_t len) {
    uint8_t c = 0;
    for (size_t i = 0; i < len; i++) {
        c ^= data[i];
        for (int b = 0; b < 8; b++) {
            c = (c & 0x80u) ? (uint8_t)((c << 1) ^ 0x07u) : (uint8_t)(c << 1);
        }
    }
    return c;
}

void se03_init(se03_ctx_t *se, const se03_hal_t *hal) {
    memset(se, 0, sizeof(*se));
    se->hal = *hal;
    if (se->hal.max_poll_iters == 0) se->hal.max_poll_iters = 5000000u;
}

void se03_zeroize(se03_ctx_t *se) {
    volatile_zero(se->pair_key, sizeof(se->pair_key));
    volatile_zero(se->senc, sizeof(se->senc));
    volatile_zero(se->smac, sizeof(se->smac));
    se->seq = 0;
    se->session_open = false;
}

int se03_raw_cmd(se03_ctx_t *se, uint8_t op, const uint8_t *arg, uint8_t arg_len,
                 uint8_t *resp_out, uint8_t *resp_len_out) {
    if (!se || arg_len > 56u) return SE03_ERR_ARG;

    uint8_t tx[64];
    uint8_t rx[64];
    tx[0] = 0xA5u;
    tx[1] = 0x5Au;
    tx[2] = op;
    tx[3] = arg_len;
    if (arg_len > 0 && arg) memcpy(tx + 4, arg, arg_len);
    tx[4 + arg_len] = se03_crc8(tx + 2, (size_t)arg_len + 2u);

    se->hal.cs_set(se->hal.ctx, false);
    se->hal.spi_xfer(se->hal.ctx, tx, rx, (size_t)arg_len + 5u);
    se->hal.cs_set(se->hal.ctx, true);

    uint32_t polls = 0;
    while (!se->hal.irq_ready(se->hal.ctx)) {
        if (++polls >= se->hal.max_poll_iters) {
            volatile_zero(tx, sizeof(tx));
            return SE03_ERR_TIMEOUT;
        }
    }

    uint8_t zhdr[4] = {0, 0, 0, 0};
    uint8_t rhdr[4] = {0, 0, 0, 0};
    se->hal.cs_set(se->hal.ctx, false);
    se->hal.spi_xfer(se->hal.ctx, zhdr, rhdr, 4);

    if (rhdr[0] != 0x5Au || rhdr[1] != 0xA5u) {
        se->hal.cs_set(se->hal.ctx, true);
        volatile_zero(tx, sizeof(tx));
        return SE03_ERR_FRAMING;
    }
    uint8_t r_st  = rhdr[2];
    uint8_t r_len = rhdr[3];
    if (r_len > 56u) {
        se->hal.cs_set(se->hal.ctx, true);
        volatile_zero(tx, sizeof(tx));
        return SE03_ERR_FRAMING;
    }

    uint8_t zbody[57];
    uint8_t rbody[57];
    memset(zbody, 0, (size_t)r_len + 1u);
    se->hal.spi_xfer(se->hal.ctx, zbody, rbody, (size_t)r_len + 1u);
    se->hal.cs_set(se->hal.ctx, true);

    uint8_t crc_buf[58];
    crc_buf[0] = r_st;
    crc_buf[1] = r_len;
    if (r_len > 0) memcpy(crc_buf + 2, rbody, r_len);
    uint8_t calc = se03_crc8(crc_buf, (size_t)r_len + 2u);
    uint8_t got  = rbody[r_len];

    volatile_zero(tx, sizeof(tx));
    volatile_zero(rx, sizeof(rx));
    if (calc != got) {
        volatile_zero(rbody, sizeof(rbody));
        volatile_zero(crc_buf, sizeof(crc_buf));
        return SE03_ERR_CRC;
    }

    se->last_status = r_st;
    if (resp_out && r_len > 0) memcpy(resp_out, rbody, r_len);
    if (resp_len_out) *resp_len_out = r_len;
    volatile_zero(rbody, sizeof(rbody));
    volatile_zero(crc_buf, sizeof(crc_buf));
    return SE03_OK;
}

int se03_info(se03_ctx_t *se, se03_info_t *out) {
    uint8_t d[56];
    uint8_t dlen = 0;
    int rc = se03_raw_cmd(se, 0x01u, NULL, 0, d, &dlen);
    if (rc != SE03_OK) return rc;
    if (se->last_status != SE03_ST_OK || dlen < 28u) return SE03_ERR_STATUS;
    memset(out, 0, sizeof(*out));
    memcpy(out->magic, d, 8);
    out->magic[8] = '\0';
    out->rev            = d[8];
    uint8_t f0          = d[9];
    out->paired_lock    = (f0 & 0x80u) != 0;
    out->puf_ok         = (f0 & 0x40u) != 0;
    out->provisioned    = (f0 & 0x20u) != 0;
    out->unlocked       = (f0 & 0x10u) != 0;
    out->locked         = (f0 & 0x08u) != 0;
    out->session_active = (f0 & 0x04u) != 0;
    out->vbat_por       = (f0 & 0x02u) != 0;
    out->mode_eeprom    = (f0 & 0x01u) != 0;
    out->active_F       = load_be16(d + 10);
    out->B              = load_be16(d + 12);
    out->fuses_remaining= load_be16(d + 14);
    out->mode_antifuse  = (d[16] & 0x02u) != 0;
    out->vbat_dirty     = (d[16] & 0x01u) != 0;
    out->attempts_left  = d[17] & 0x0Fu;
    out->ee_tries_avail = d[18] & 0x0Fu;
    out->total_bch_err  = d[19];
    memcpy(out->helper_hash_prefix, d + 20, 8);
    return SE03_OK;
}

int se03_random(se03_ctx_t *se, uint8_t out32[32]) {
    uint8_t d[56];
    uint8_t dlen = 0;
    int rc = se03_raw_cmd(se, 0x02u, NULL, 0, d, &dlen);
    if (rc != SE03_OK) return rc;
    if (se->last_status != SE03_ST_OK || dlen < 32u) return SE03_ERR_STATUS;
    memcpy(out32, d, 32);
    volatile_zero(d, sizeof(d));
    return SE03_OK;
}

int se03_factory_puf_enroll(se03_ctx_t *se, uint16_t margin_thresh, se03_helper_t *helper_out) {
    uint8_t arg[3] = {0x03u, (uint8_t)(margin_thresh >> 8), (uint8_t)(margin_thresh & 0xFFu)};
    uint8_t d[56];
    uint8_t dlen = 0;
    int rc = se03_raw_cmd(se, 0x04u, arg, 3, d, &dlen);
    if (rc != SE03_OK) return rc;
    if (se->last_status != SE03_ST_OK) return SE03_ERR_STATUS;

    for (uint8_t idx = 0; idx < 4u; idx++) {
        uint8_t q[2] = {0x04u, idx};
        rc = se03_raw_cmd(se, 0x04u, q, 2, d, &dlen);
        if (rc != SE03_OK) return rc;
        if (se->last_status != SE03_ST_OK) return SE03_ERR_STATUS;
        if (idx == 0) memcpy(helper_out->c0, d, 48);
        else if (idx == 1) memcpy(helper_out->c1, d, 48);
        else if (idx == 2) memcpy(helper_out->c2, d, 48);
        else memcpy(helper_out->c3, d, 31);
    }
    return SE03_OK;
}

int se03_pair_once(se03_ctx_t *se, uint8_t mode, uint8_t pair_key_out[32]) {
    uint8_t d[56];
    uint8_t dlen = 0;
    int rc = se03_raw_cmd(se, 0x05u, &mode, 1, d, &dlen);
    if (rc != SE03_OK) return rc;
    if (se->last_status != SE03_ST_OK || dlen < 32u) return SE03_ERR_STATUS;
    memcpy(pair_key_out, d, 32);
    volatile_zero(d, sizeof(d));
    return SE03_OK;
}

int se03_load_helper(se03_ctx_t *se, const se03_helper_t *helper, uint8_t *corrected_flips_out) {
    uint8_t buf[49];
    uint8_t d[56];
    uint8_t dlen = 0;
    for (uint8_t idx = 0; idx < 4u; idx++) {
        buf[0] = idx;
        uint8_t clen = (idx < 3u) ? 48u : 31u;
        const uint8_t *src = (idx == 0) ? helper->c0 :
                             (idx == 1) ? helper->c1 :
                             (idx == 2) ? helper->c2 : helper->c3;
        memcpy(buf + 1, src, clen);
        int rc = se03_raw_cmd(se, 0x06u, buf, (uint8_t)(clen + 1u), d, &dlen);
        if (rc != SE03_OK) return rc;
        if (se->last_status != SE03_ST_OK) return SE03_ERR_STATUS;
    }
    if (corrected_flips_out && dlen >= 1u) *corrected_flips_out = d[0];
    return SE03_OK;
}

int se03_open_session(se03_ctx_t *se, const uint8_t pair_key[32]) {
    uint8_t nh[16];
    se->hal.get_random(se->hal.ctx, nh, 16);

    uint8_t m_auth[24];
    memcpy(m_auth, "SE03AUTH", 8);
    memcpy(m_auth + 8, nh, 16);
    uint8_t htag[32];
    se03_hmac_sha256(pair_key, m_auth, 24, htag);

    uint8_t req[48];
    memcpy(req, nh, 16);
    memcpy(req + 16, htag, 32);

    uint8_t d[56];
    uint8_t dlen = 0;
    int rc = se03_raw_cmd(se, 0x03u, req, 48, d, &dlen);
    if (rc != SE03_OK) return rc;
    if (se->last_status != SE03_ST_OK || dlen < 48u) return SE03_ERR_STATUS;

    const uint8_t *nc   = d;
    const uint8_t *dtag = d + 16;

    uint8_t m_dev[40];
    memcpy(m_dev, "SE03DEV\0", 8);
    memcpy(m_dev + 8, nh, 16);
    memcpy(m_dev + 24, nc, 16);
    uint8_t exp_dtag[32];
    se03_hmac_sha256(pair_key, m_dev, 40, exp_dtag);
    if (!ct_eq(dtag, exp_dtag, 32)) {
        volatile_zero(exp_dtag, sizeof(exp_dtag));
        return SE03_ERR_MAC;
    }

    memcpy(se->pair_key, pair_key, 32);
    memcpy(m_dev, "SE03SENC", 8);
    se03_hmac_sha256(pair_key, m_dev, 40, se->senc);
    memcpy(m_dev, "SE03SMAC", 8);
    se03_hmac_sha256(pair_key, m_dev, 40, se->smac);
    se->seq = 0;
    se->session_open = true;

    volatile_zero(htag, sizeof(htag));
    volatile_zero(exp_dtag, sizeof(exp_dtag));
    volatile_zero(m_dev, sizeof(m_dev));
    return SE03_OK;
}

int se03_enc_cmd(se03_ctx_t *se, uint8_t inner_op, const uint8_t pt36[36],
                 uint8_t *inner_st_out, uint8_t rpt36[36]) {
    if (!se || !se->session_open) return SE03_ERR_ARG;

    uint8_t pt_buf[36];
    if (pt36) memcpy(pt_buf, pt36, 36);
    else      memset(pt_buf, 0, 36);

    uint8_t ks_msg[12];
    uint8_t ks0[32], ks1[32], ct[36];
    memcpy(ks_msg, "SE03KS0\0", 8);
    store_be32(ks_msg + 8, se->seq);
    se03_hmac_sha256(se->senc, ks_msg, 12, ks0);
    ks_msg[6] = '1';
    se03_hmac_sha256(se->senc, ks_msg, 12, ks1);

    for (int i = 0; i < 32; i++) ct[i] = (uint8_t)(pt_buf[i] ^ ks0[i]);
    for (int i = 0; i < 4;  i++) ct[32 + i] = (uint8_t)(pt_buf[32 + i] ^ ks1[i]);

    uint8_t ct_msg[49];
    memcpy(ct_msg, "SE03CT\0\0", 8);
    store_be32(ct_msg + 8, se->seq);
    ct_msg[12] = inner_op;
    memcpy(ct_msg + 13, ct, 36);
    uint8_t tag[32];
    se03_hmac_sha256(se->smac, ct_msg, 49, tag);

    uint8_t req[53];
    req[0] = inner_op;
    memcpy(req + 1, ct, 36);
    memcpy(req + 37, tag, 16);

    uint8_t d[56];
    uint8_t dlen = 0;
    int rc = se03_raw_cmd(se, 0x10u, req, 53, d, &dlen);
    se->seq += 1u;

    volatile_zero(pt_buf, sizeof(pt_buf));
    volatile_zero(ks0, sizeof(ks0));
    volatile_zero(ks1, sizeof(ks1));
    volatile_zero(tag, sizeof(tag));

    if (rc != SE03_OK) return rc;
    if (se->last_status != SE03_ST_OK || dlen < 53u) return SE03_ERR_STATUS;

    uint8_t in_st = d[0];
    const uint8_t *rct  = d + 1;
    const uint8_t *rtag = d + 37;

    uint8_t rtg_msg[49];
    memcpy(rtg_msg, "SE03RTG\0", 8);
    store_be32(rtg_msg + 8, se->seq);
    rtg_msg[12] = in_st;
    memcpy(rtg_msg + 13, rct, 36);
    uint8_t exp_rtag[32];
    se03_hmac_sha256(se->smac, rtg_msg, 49, exp_rtag);
    if (!ct_eq(rtag, exp_rtag, 16)) {
        volatile_zero(exp_rtag, sizeof(exp_rtag));
        return SE03_ERR_MAC;
    }

    uint8_t rks0[32], rks1[32];
    memcpy(ks_msg, "SE03RKS0", 8);
    store_be32(ks_msg + 8, se->seq);
    se03_hmac_sha256(se->senc, ks_msg, 12, rks0);
    ks_msg[7] = '1';
    se03_hmac_sha256(se->senc, ks_msg, 12, rks1);

    if (rpt36) {
        for (int i = 0; i < 32; i++) rpt36[i] = (uint8_t)(rct[i] ^ rks0[i]);
        for (int i = 0; i < 4;  i++) rpt36[32 + i] = (uint8_t)(rct[32 + i] ^ rks1[i]);
    }
    se->last_inner_status = in_st;
    if (inner_st_out) *inner_st_out = in_st;

    volatile_zero(exp_rtag, sizeof(exp_rtag));
    volatile_zero(rks0, sizeof(rks0));
    volatile_zero(rks1, sizeof(rks1));
    volatile_zero(d, sizeof(d));
    return SE03_OK;
}

int se03_provision(se03_ctx_t *se, const uint8_t pin32[32]) {
    uint8_t pt[36] = {0}, rpt[36], ist = 0xFFu;
    memcpy(pt, pin32, 32);
    int rc = se03_enc_cmd(se, 0x20u, pt, &ist, rpt);
    volatile_zero(pt, sizeof(pt));
    volatile_zero(rpt, sizeof(rpt));
    if (rc != SE03_OK) return rc;
    return (ist == SE03_ST_OK) ? SE03_OK : SE03_ERR_STATUS;
}

int se03_release(se03_ctx_t *se, const uint8_t pin32[32]) {
    uint8_t pt[36] = {0}, rpt[36], ist = 0xFFu;
    memcpy(pt, pin32, 32);
    int rc = se03_enc_cmd(se, 0x21u, pt, &ist, rpt);
    volatile_zero(pt, sizeof(pt));
    volatile_zero(rpt, sizeof(rpt));
    if (rc != SE03_OK) return rc;
    return (ist == SE03_ST_OK) ? SE03_OK : SE03_ERR_STATUS;
}

int se03_hmac_derive(se03_ctx_t *se, const uint8_t chal32[32], uint8_t out32[32]) {
    uint8_t pt[36] = {0}, rpt[36], ist = 0xFFu;
    memcpy(pt, chal32, 32);
    int rc = se03_enc_cmd(se, 0x22u, pt, &ist, rpt);
    volatile_zero(pt, sizeof(pt));
    if (rc != SE03_OK) { volatile_zero(rpt, sizeof(rpt)); return rc; }
    if (ist != SE03_ST_OK) { volatile_zero(rpt, sizeof(rpt)); return SE03_ERR_STATUS; }
    memcpy(out32, rpt, 32);
    volatile_zero(rpt, sizeof(rpt));
    return SE03_OK;
}

int se03_lock(se03_ctx_t *se) {
    uint8_t ist = 0xFFu;
    int rc = se03_enc_cmd(se, 0x23u, NULL, &ist, NULL);
    if (rc != SE03_OK) return rc;
    return (ist == SE03_ST_OK) ? SE03_OK : SE03_ERR_STATUS;
}

int se03_wipe(se03_ctx_t *se) {
    uint8_t ist = 0xFFu;
    int rc = se03_enc_cmd(se, 0x24u, NULL, &ist, NULL);
    if (rc != SE03_OK) return rc;
    return (ist == SE03_ST_OK) ? SE03_OK : SE03_ERR_STATUS;
}

int se03_nvm_export(se03_ctx_t *se, se03_nvm_blob_t *blob_out) {
    uint8_t rpt[36], ist = 0xFFu;
    int rc = se03_enc_cmd(se, 0x25u, NULL, &ist, rpt);
    if (rc != SE03_OK || ist != SE03_ST_OK) return (rc != SE03_OK) ? rc : SE03_ERR_STATUS;
    memcpy(blob_out->blob0, rpt, 36);
    rc = se03_enc_cmd(se, 0x26u, NULL, &ist, rpt);
    if (rc != SE03_OK || ist != SE03_ST_OK) return (rc != SE03_OK) ? rc : SE03_ERR_STATUS;
    memcpy(blob_out->blob1, rpt, 32);
    rc = se03_enc_cmd(se, 0x27u, NULL, &ist, rpt);
    if (rc != SE03_OK || ist != SE03_ST_OK) return (rc != SE03_OK) ? rc : SE03_ERR_STATUS;
    memcpy(blob_out->blob2, rpt, 32);
    return SE03_OK;
}

int se03_nvm_import(se03_ctx_t *se, const se03_nvm_blob_t *blob) {
    uint8_t pt[36], ist = 0xFFu;
    int rc = se03_enc_cmd(se, 0x28u, blob->blob0, &ist, NULL);
    if (rc != SE03_OK || ist != SE03_ST_OK) return (rc != SE03_OK) ? rc : SE03_ERR_STATUS;
    memset(pt, 0, 36); memcpy(pt, blob->blob1, 32);
    rc = se03_enc_cmd(se, 0x29u, pt, &ist, NULL);
    if (rc != SE03_OK || ist != SE03_ST_OK) return (rc != SE03_OK) ? rc : SE03_ERR_STATUS;
    memset(pt, 0, 36); memcpy(pt, blob->blob2, 32);
    rc = se03_enc_cmd(se, 0x2Au, pt, &ist, NULL);
    if (rc != SE03_OK || ist != SE03_ST_OK) return (rc != SE03_OK) ? rc : SE03_ERR_STATUS;
    return SE03_OK;
}
