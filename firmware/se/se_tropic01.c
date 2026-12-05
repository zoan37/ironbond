#include "se_tropic01.h"

#include <stddef.h>
#include <stdio.h>
#include <string.h>

#include "consteq.h"
#include "hmac.h"
#include "hw/rng.h"
#include "hw/storage.h"
#include "hw/zeroize.h"
#include "libtropic_common.h"
#include "sha2.h"

// What the scheme keeps in the chip's R-memory (not secret on its own).
typedef struct __attribute__((packed)) {
    uint8_t magic[4];  // "CST1"
    uint8_t max;       // attempts when full
    uint8_t i;         // attempts left
    uint8_t c[TR01_MAX_ATTEMPTS][32];  // master secret, encrypted under each slot's key
    uint8_t t[32];     // tag: HMAC(s, 0x00), checks a recovered secret
    uint32_t seq;      // records alternate between two slots; the higher seq is current
    uint8_t check[8];  // SHA-256 of the above: a torn write is never loaded
} tr01_nvm_t;

_Static_assert(sizeof(tr01_nvm_t) <= 444, "fits one R-memory slot (444 bytes on every TROPIC01 firmware)");

#define STPUB_NAME "tr01_stpub"

// The chip's identity key (STPUB) is pinned in MCU storage when the chip is first
// set up, and every later session must present the same key. libtropic's
// lt_verify_chip_and_start_secure_session takes STPUB from certificates the chip
// sends without checking them, so without the pin anything on the SPI bus could
// stand in for the chip and see the PIN-derived input of an unlock.
// VERIFY: also check the certificate chain against Tropic Square's root at bring-up.
static lt_ret_t open_session(lt_handle_t *h, bool may_pin)
{
    static uint8_t c0[TR01_L2_GET_INFO_REQ_CERT_SIZE_SINGLE], c1[TR01_L2_GET_INFO_REQ_CERT_SIZE_SINGLE],
        c2[TR01_L2_GET_INFO_REQ_CERT_SIZE_SINGLE], c3[TR01_L2_GET_INFO_REQ_CERT_SIZE_SINGLE];
    struct lt_cert_store_t store = {
        .certs = {c0, c1, c2, c3},
        .buf_len = {sizeof(c0), sizeof(c1), sizeof(c2), sizeof(c3)},
    };
    uint8_t stpub[TR01_STPUB_LEN], pinned[TR01_STPUB_LEN];
    lt_ret_t ret = lt_init(h);
    if (ret != LT_OK)
        return ret;
    ret = lt_get_info_cert_store(h, &store);
    if (ret == LT_OK)
        ret = lt_get_st_pub(&store, stpub);
    if (ret == LT_OK) {
        int n = hw_storage_read(STPUB_NAME, pinned, sizeof(pinned));
        if (n == (int)sizeof(pinned))
            ret = memcmp(pinned, stpub, sizeof(stpub)) ? LT_FAIL : LT_OK;  // not the chip we set up with
        else if (may_pin)
            ret = hw_storage_write(STPUB_NAME, stpub, sizeof(stpub)) == 0 ? LT_OK : LT_FAIL;  // first setup
        else
            ret = LT_FAIL;  // never set up: nothing to talk to
    }
    // Development: factory pairing key in slot 0 (libtropic's default SH0 key).
    // Production: our own pairing key, provisioned once (docs/key-storage.md).
    if (ret == LT_OK)
        ret = lt_session_start(h, stpub, TR01_PAIRING_KEY_SLOT_INDEX_0, lt_sh0priv_prod0, lt_sh0pub_prod0);
    if (ret != LT_OK)
        lt_deinit(h);
    return ret;
}

static void close_session(lt_handle_t *h)
{
    lt_session_abort(h);
    lt_deinit(h);
}

static void hmac(const uint8_t *key, size_t klen, const uint8_t *msg, size_t mlen, uint8_t out[32])
{
    hmac_sha256(key, (uint32_t)klen, msg, (uint32_t)mlen, out);
}

static void record_check(const tr01_nvm_t *n, uint8_t out[8])
{
    uint8_t d[32];
    sha256_Raw((const uint8_t *)n, offsetof(tr01_nvm_t, check), d);
    memcpy(out, d, 8);
}

static int read_slot(lt_handle_t *h, uint16_t slot, tr01_nvm_t *n)
{
    uint16_t got = 0;
    uint8_t c[8];
    if (lt_r_mem_data_read(h, slot, (uint8_t *)n, sizeof(*n), &got) != LT_OK || got != sizeof(*n))
        return -1;
    record_check(n, c);
    return memcmp(n->magic, "CST1", 4) || memcmp(c, n->check, 8) || n->max > TR01_MAX_ATTEMPTS || n->i > n->max ? -1 : 0;
}

// The current record: the valid one of the two slots with the higher seq.
// *slot says where it is (the next store goes to the other one).
static lt_ret_t load_at(lt_handle_t *h, tr01_nvm_t *n, uint16_t *slot)
{
    tr01_nvm_t b;
    int va = read_slot(h, TR01_RMEM_SLOT, n) == 0, vb = read_slot(h, TR01_RMEM_SLOT + 1, &b) == 0;
    if (vb && (!va || (int32_t)(b.seq - n->seq) > 0)) {
        memcpy(n, &b, sizeof(b));
        *slot = TR01_RMEM_SLOT + 1;
    } else {
        *slot = TR01_RMEM_SLOT;
    }
    hw_zeroize(&b, sizeof(b));
    return va || vb ? LT_OK : LT_FAIL;
}

static lt_ret_t load(lt_handle_t *h, tr01_nvm_t *n)
{
    uint16_t slot;
    return load_at(h, n, &slot);
}

// Writes n (seq + 1) into the slot not holding the current record, so a power
// cut at any point leaves either the old record or the new one.
static lt_ret_t store(lt_handle_t *h, tr01_nvm_t *n)
{
    tr01_nvm_t cur;
    uint16_t slot;
    if (load_at(h, &cur, &slot) == LT_OK) {
        n->seq = cur.seq + 1;
        slot = slot == TR01_RMEM_SLOT ? TR01_RMEM_SLOT + 1 : TR01_RMEM_SLOT;
    } else {
        n->seq = 1;
        slot = TR01_RMEM_SLOT;
    }
    hw_zeroize(&cur, sizeof(cur));
    record_check(n, n->check);
    lt_ret_t ret = lt_r_mem_data_erase(h, slot);
    return ret != LT_OK ? ret : lt_r_mem_data_write(h, slot, (const uint8_t *)n, sizeof(*n));
}

static volatile lt_ret_t tr01_last_probe_rc;
static uint8_t tr01_last_fw[TR01_L2_GET_INFO_RISCV_FW_SIZE];

bool tr01_probe(lt_handle_t *h)
{
    uint8_t ver[TR01_L2_GET_INFO_RISCV_FW_SIZE] = {0};
    lt_ret_t ret = lt_init(h);
    if (ret != LT_OK) {
        tr01_last_probe_rc = ret;
        return false;
    }
    ret = lt_get_info_riscv_fw_ver(h, ver);
    lt_deinit(h);
    tr01_last_probe_rc = ret;
    if (ret == LT_OK)
        memcpy(tr01_last_fw, ver, sizeof(ver));
    return ret == LT_OK;
}

int tr01_selftest_ro(lt_handle_t *h, char *out, size_t cap)
{
    static uint8_t c0[TR01_L2_GET_INFO_REQ_CERT_SIZE_SINGLE], c1[TR01_L2_GET_INFO_REQ_CERT_SIZE_SINGLE],
        c2[TR01_L2_GET_INFO_REQ_CERT_SIZE_SINGLE], c3[TR01_L2_GET_INFO_REQ_CERT_SIZE_SINGLE];
    struct lt_cert_store_t store = {
        .certs = {c0, c1, c2, c3},
        .buf_len = {sizeof(c0), sizeof(c1), sizeof(c2), sizeof(c3)},
    };
    uint8_t fw[TR01_L2_GET_INFO_RISCV_FW_SIZE] = {0};
    uint8_t stpub[TR01_STPUB_LEN] = {0};
    uint8_t rnd[32] = {0};

    lt_ret_t ret = lt_init(h);
    if (ret != LT_OK) {
        snprintf(out, cap, "TR01:init_err(%d)", (int)ret);
        return -1;
    }
    ret = lt_get_info_riscv_fw_ver(h, fw);
    if (ret != LT_OK) {
        lt_deinit(h);
        snprintf(out, cap, "TR01:fw_err(%d)", (int)ret);
        return -1;
    }
    ret = lt_get_info_cert_store(h, &store);
    if (ret == LT_OK)
        ret = lt_get_st_pub(&store, stpub);
    if (ret != LT_OK) {
        lt_deinit(h);
        snprintf(out, cap, "TR01:cert_err(%d)", (int)ret);
        return -1;
    }
    ret = lt_session_start(h, stpub, TR01_PAIRING_KEY_SLOT_INDEX_0, lt_sh0priv_prod0, lt_sh0pub_prod0);
    if (ret != LT_OK) {
        lt_deinit(h);
        snprintf(out, cap, "TR01:sess_err(%d)", (int)ret);
        return -1;
    }
    ret = lt_random_value_get(h, rnd, sizeof(rnd));
    close_session(h);
    if (ret != LT_OK) {
        hw_zeroize(rnd, sizeof(rnd));
        snprintf(out, cap, "TR01:rng_err(%d)", (int)ret);
        return -1;
    }
    uint8_t or_all = 0, and_all = 0xFF;
    for (size_t i = 0; i < sizeof(rnd); i++) {
        or_all |= rnd[i];
        and_all &= rnd[i];
    }
    bool rng_ok = (or_all != 0 && and_all != 0xFF);
    hw_zeroize(rnd, sizeof(rnd));
    snprintf(out, cap, "TR01:ok(fw=%u.%u.%u,cert,x25519,rng=%s)", fw[2], fw[1], fw[0], rng_ok ? "ok" : "flat");
    return rng_ok ? 0 : -1;
}

se_rc_t tr01_provision(lt_handle_t *h, const uint8_t proof[32], uint8_t max_attempts, uint8_t secret[32])
{
    static const uint8_t zeros[32] = {0};
    uint8_t s[32], mixed[64], u[32], v[32], w[32], k[32], ignore[32];
    tr01_nvm_t n;
    se_rc_t rc = SE_ERROR;
    if (max_attempts == 0 || max_attempts > TR01_MAX_ATTEMPTS || open_session(h, true) != LT_OK)
        return SE_ERROR;
    // Master secret s: the chip's TRNG and the MCU's, hashed together (either one
    // being good is enough).
    if (lt_random_value_get(h, mixed, 32) != LT_OK)
        goto out;
    hw_rng_fill(mixed + 32, 32);
    sha256_Raw(mixed, sizeof(mixed), s);

    memset(&n, 0, sizeof(n));
    memcpy(n.magic, "CST1", 4);
    n.max = n.i = max_attempts;
    hmac(s, 32, (const uint8_t[]){0x00}, 1, n.t);
    hmac(s, 32, (const uint8_t[]){0x01}, 1, u);  // initializes a slot
    hmac(zeros, 32, proof, 32, v);               // from the PIN proof
    for (uint8_t i = 0; i < max_attempts; i++) {
        // init the slot with u; M&D with v gives w_i (and consumes it); init again.
        if (lt_mac_and_destroy(h, (lt_mac_and_destroy_slot_t)i, u, ignore) != LT_OK || lt_mac_and_destroy(h, (lt_mac_and_destroy_slot_t)i, v, w) != LT_OK ||
            lt_mac_and_destroy(h, (lt_mac_and_destroy_slot_t)i, u, ignore) != LT_OK)
            goto out;
        hmac(w, 32, proof, 32, k);  // k_i: only the right proof AND an intact slot give it back
        for (int b = 0; b < 32; b++)
            n.c[i][b] = s[b] ^ k[b];
    }
    if (store(h, &n) != LT_OK)
        goto out;
    hmac(s, 32, (const uint8_t *)"2", 1, secret);
    rc = SE_OK;
out:
    hw_zeroize(s, sizeof(s)), hw_zeroize(mixed, sizeof(mixed)), hw_zeroize(u, sizeof(u));
    hw_zeroize(v, sizeof(v)), hw_zeroize(w, sizeof(w)), hw_zeroize(k, sizeof(k)), hw_zeroize(&n, sizeof(n));
    close_session(h);
    return rc;
}

se_rc_t tr01_release(lt_handle_t *h, const uint8_t proof[32], uint8_t secret[32], uint8_t *attempts_left)
{
    static const uint8_t zeros[32] = {0};
    uint8_t s[32], u[32], v[32], w[32], k[32], t[32], ignore[32];
    tr01_nvm_t n;
    se_rc_t rc = SE_ERROR;
    *attempts_left = 0;
    if (open_session(h, false) != LT_OK)
        return SE_ERROR;
    if (load(h, &n) != LT_OK)
        goto out;
    if (n.i == 0) {
        rc = SE_LOCKED;
        goto out;
    }
    // Spend the attempt first, and persist it, before anything depends on the PIN.
    n.i--;
    if (store(h, &n) != LT_OK)
        goto out;
    *attempts_left = n.i;
    hmac(zeros, 32, proof, 32, v);
    if (lt_mac_and_destroy(h, (lt_mac_and_destroy_slot_t)n.i, v, w) != LT_OK)  // a wrong v destroys this slot
        goto out;
    hmac(w, 32, proof, 32, k);
    for (int b = 0; b < 32; b++)
        s[b] = n.c[n.i][b] ^ k[b];
    hmac(s, 32, (const uint8_t[]){0x00}, 1, t);
    if (!consteq(t, n.t, 32)) {
        rc = n.i ? SE_WRONG_PIN : SE_LOCKED;
        goto out;
    }
    // Right PIN: re-initialize every slot used since the last success (n.i .. max-1),
    // then refill the counter.
    hmac(s, 32, (const uint8_t[]){0x01}, 1, u);
    for (uint8_t x = n.i; x < n.max; x++)
        if (lt_mac_and_destroy(h, (lt_mac_and_destroy_slot_t)x, u, ignore) != LT_OK)
            goto out;
    n.i = n.max;
    if (store(h, &n) != LT_OK)
        goto out;
    *attempts_left = n.max;
    hmac(s, 32, (const uint8_t *)"2", 1, secret);
    rc = SE_OK;
out:
    hw_zeroize(s, sizeof(s)), hw_zeroize(u, sizeof(u)), hw_zeroize(v, sizeof(v)), hw_zeroize(w, sizeof(w));
    hw_zeroize(k, sizeof(k)), hw_zeroize(t, sizeof(t)), hw_zeroize(&n, sizeof(n));
    close_session(h);
    return rc;
}

se_rc_t tr01_attempts_left(lt_handle_t *h, uint8_t *left)
{
    tr01_nvm_t n;
    *left = 0;
    if (open_session(h, false) != LT_OK)
        return SE_ERROR;
    se_rc_t rc = load(h, &n) == LT_OK ? SE_OK : SE_ERROR;
    if (rc == SE_OK)
        *left = n.i;
    hw_zeroize(&n, sizeof(n));
    close_session(h);
    return rc;
}

se_rc_t tr01_wipe(lt_handle_t *h)
{
    // Erasing the ciphertexts is enough: without them no slot output helps.
    if (open_session(h, false) != LT_OK)
        return SE_ERROR;
    se_rc_t rc = lt_r_mem_data_erase(h, TR01_RMEM_SLOT) == LT_OK && lt_r_mem_data_erase(h, TR01_RMEM_SLOT + 1) == LT_OK
                     ? SE_OK
                     : SE_ERROR;
    close_session(h);
    return rc;
}
