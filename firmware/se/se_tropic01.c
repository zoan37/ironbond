#include "se_tropic01.h"

#include <stddef.h>
#include <stdio.h>
#include <string.h>

#include "consteq.h"
#include "ed25519-donna/ed25519.h"
#include "hmac.h"
#include "hw/rng.h"
#include "hw/storage.h"
#include "hw/zeroize.h"
#include "libtropic_common.h"
#include "se_secret_store.h"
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
#define SH1_NAME   "tr01_sh1"
#define SH1_LEN    64u  // sh1_priv[32] || sh1_pub[32], stored AEAD-bound via se_secret_store

// The chip's identity key (STPUB) is pinned in MCU storage when the chip is first
// set up, and every later session must present the same key. libtropic's
// lt_verify_chip_and_start_secure_session takes STPUB from certificates the chip
// sends without checking them, so without the pin anything on the SPI bus could
// stand in for the chip and see the PIN-derived input of an unlock.
// Per-device pairing key (SH1) is stored AEAD-encrypted under STM32U585 SAES DHUK
// via se_secret_store and provisioned into slot 1 on first tr01_provision().
// VERIFY: also check the certificate chain against Tropic Square's root at bring-up.
static lt_ret_t open_session_ex(lt_handle_t *h, bool may_pin, bool *used_sh1)
{
    static uint8_t c0[TR01_L2_GET_INFO_REQ_CERT_SIZE_SINGLE], c1[TR01_L2_GET_INFO_REQ_CERT_SIZE_SINGLE],
        c2[TR01_L2_GET_INFO_REQ_CERT_SIZE_SINGLE], c3[TR01_L2_GET_INFO_REQ_CERT_SIZE_SINGLE];
    struct lt_cert_store_t store = {
        .certs = {c0, c1, c2, c3},
        .buf_len = {sizeof(c0), sizeof(c1), sizeof(c2), sizeof(c3)},
    };
    uint8_t stpub[TR01_STPUB_LEN], pinned[TR01_STPUB_LEN], sh1[SH1_LEN];
    if (used_sh1)
        *used_sh1 = false;
    lt_ret_t ret = lt_init(h);
    if (ret != LT_OK)
        return ret;
    ret = lt_get_info_cert_store(h, &store);
    if (ret == LT_OK)
        ret = lt_get_st_pub(&store, stpub);
    bool need_pin = false;
    if (ret == LT_OK) {
        int n = hw_storage_read(STPUB_NAME, pinned, sizeof(pinned));
        if (n == (int)sizeof(pinned))
            ret = consteq(pinned, stpub, sizeof(stpub)) ? LT_OK : LT_FAIL;  // not the chip we set up with
        else if (n == HW_STORAGE_NOT_FOUND && may_pin)
            need_pin = true;  // defer pinning until AFTER lt_session_start() authenticates the chip!
        else
            ret = LT_FAIL;  // storage error, corrupted pin record, or not set up
    }
    if (ret == LT_OK) {
        int sr = se_secret_store_read(SH1_NAME, sh1, sizeof(sh1));
        if (sr == SE_SECRET_OK) {
            ret = lt_session_start(h, stpub, TR01_PAIRING_KEY_SLOT_INDEX_1, sh1, sh1 + 32);
            if (ret == LT_OK && used_sh1)
                *used_sh1 = true;
        } else if (sr == SE_SECRET_NOT_FOUND) {
#ifdef IRONBOND_TR01_REQUIRE_SH1
            if (!may_pin)
                ret = LT_FAIL;
            else
#endif
            ret = lt_session_start(h, stpub, TR01_PAIRING_KEY_SLOT_INDEX_0, lt_sh0priv_prod0, lt_sh0pub_prod0);
        } else {
            // Tampered/corrupted tr01_sh1 record: fail closed, never silently downgrade to factory SH0.
            ret = LT_FAIL;
        }
        hw_zeroize(sh1, sizeof(sh1));
    }
    if (ret == LT_OK && need_pin)
        ret = hw_storage_write(STPUB_NAME, stpub, sizeof(stpub)) == 0 ? LT_OK : LT_FAIL;
    if (ret != LT_OK)
        lt_deinit(h);
    return ret;
}

static lt_ret_t open_session(lt_handle_t *h, bool may_pin)
{
    return open_session_ex(h, may_pin, NULL);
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

enum { SLOT_IO_ERR = -1, SLOT_CORRUPT = -2, SLOT_EMPTY = 0, SLOT_VALID = 1 };
enum { JOURNAL_VALID = 1, JOURNAL_EMPTY = 0, JOURNAL_IO_ERR = -1, JOURNAL_CORRUPT = -2 };

static int read_slot(lt_handle_t *h, uint16_t slot, tr01_nvm_t *n)
{
    uint16_t got = 0;
    uint8_t c[8];
    lt_ret_t ret = lt_r_mem_data_read(h, slot, (uint8_t *)n, sizeof(*n), &got);
    if (ret == LT_L3_R_MEM_DATA_READ_SLOT_EMPTY)
        return SLOT_EMPTY;
    if (ret != LT_OK)
        return SLOT_IO_ERR;
    if (got != sizeof(*n))
        return SLOT_CORRUPT;
    record_check(n, c);
    return memcmp(n->magic, "CST1", 4) || memcmp(c, n->check, 8) || n->max > TR01_MAX_ATTEMPTS || n->i > n->max
               ? SLOT_CORRUPT
               : SLOT_VALID;
}

// Loads the current journal record (highest seq of the two slots).
// Fails closed on any transport/IO error on either slot so a transient bus error
// can never silently select an older record or reset the journal.
// Returns JOURNAL_VALID (1) = valid record loaded (*slot, *seq set),
//         JOURNAL_EMPTY (0) = both slots verified empty,
//         JOURNAL_CORRUPT (-2) = no IO error, but neither slot holds a valid record,
//         JOURNAL_IO_ERR (-1) = transport/IO error.
static int load_journal(lt_handle_t *h, tr01_nvm_t *n, uint16_t *slot, uint32_t *seq)
{
    tr01_nvm_t b;
    memset(&b, 0, sizeof(b));
    int sa = read_slot(h, TR01_RMEM_SLOT, n);
    if (sa == SLOT_IO_ERR)
        return JOURNAL_IO_ERR;
    int sb = read_slot(h, TR01_RMEM_SLOT + 1, &b);
    if (sb == SLOT_IO_ERR) {
        hw_zeroize(&b, sizeof(b));
        return JOURNAL_IO_ERR;
    }
    int rc = JOURNAL_CORRUPT;
    if (sa == SLOT_VALID && sb == SLOT_VALID) {
        if ((int32_t)(b.seq - n->seq) > 0) {
            memcpy(n, &b, sizeof(b));
            *slot = TR01_RMEM_SLOT + 1;
        } else {
            *slot = TR01_RMEM_SLOT;
        }
        *seq = n->seq;
        rc = JOURNAL_VALID;
    } else if (sa == SLOT_VALID && sb == SLOT_EMPTY) {
        *slot = TR01_RMEM_SLOT;
        *seq = n->seq;
        rc = JOURNAL_VALID;
    } else if (sb == SLOT_VALID && sa == SLOT_EMPTY) {
        memcpy(n, &b, sizeof(b));
        *slot = TR01_RMEM_SLOT + 1;
        *seq = n->seq;
        rc = JOURNAL_VALID;
    } else if (sa == SLOT_VALID || sb == SLOT_VALID) {
        // One valid record + one torn/corrupt sibling (power cut mid-write): keep valid record.
        if (sb == SLOT_VALID) {
            memcpy(n, &b, sizeof(b));
            *slot = TR01_RMEM_SLOT + 1;
        } else {
            *slot = TR01_RMEM_SLOT;
        }
        *seq = n->seq;
        rc = JOURNAL_VALID;
    } else if (sa == SLOT_EMPTY && sb == SLOT_EMPTY) {
        *slot = TR01_RMEM_SLOT + 1;  // next write goes to TR01_RMEM_SLOT with seq = 1
        *seq = 0;
        rc = JOURNAL_EMPTY;
    }
    hw_zeroize(&b, sizeof(b));
    return rc;
}

// Writes n into the sibling slot of *cur_slot with *cur_seq + 1, updating *cur_slot/*cur_seq on success.
static lt_ret_t store_next(lt_handle_t *h, tr01_nvm_t *n, uint16_t *cur_slot, uint32_t *cur_seq)
{
    uint16_t target = (*cur_slot == TR01_RMEM_SLOT) ? (uint16_t)(TR01_RMEM_SLOT + 1) : (uint16_t)TR01_RMEM_SLOT;
    n->seq = *cur_seq + 1u;
    record_check(n, n->check);
    lt_ret_t ret = lt_r_mem_data_erase(h, target);
    if (ret != LT_OK)
        return ret;
    ret = lt_r_mem_data_write(h, target, (const uint8_t *)n, sizeof(*n));
    if (ret == LT_OK) {
        *cur_slot = target;
        *cur_seq = n->seq;
    }
    return ret;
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
    // If a TROPIC01 identity key is already pinned, verify this chip matches it (detects swapped chip).
    uint8_t pinned[TR01_STPUB_LEN];
    int pn = hw_storage_read(STPUB_NAME, pinned, sizeof(pinned));
    if (pn == (int)sizeof(pinned) && !consteq(pinned, stpub, sizeof(stpub))) {
        lt_deinit(h);
        snprintf(out, cap, "TR01:stpub_mismatch");
        return -1;
    }
    if (pn != HW_STORAGE_NOT_FOUND && pn != (int)sizeof(pinned)) {
        lt_deinit(h);
        snprintf(out, cap, "TR01:pin_err");
        return -1;
    }
    uint8_t sh1[SH1_LEN];
    unsigned sh_slot = 0;
    int sr = se_secret_store_read(SH1_NAME, sh1, sizeof(sh1));
    if (sr == SE_SECRET_OK) {
        sh_slot = 1;
        ret = lt_session_start(h, stpub, TR01_PAIRING_KEY_SLOT_INDEX_1, sh1, sh1 + 32);
    } else if (sr == SE_SECRET_NOT_FOUND) {
        ret = lt_session_start(h, stpub, TR01_PAIRING_KEY_SLOT_INDEX_0, lt_sh0priv_prod0, lt_sh0pub_prod0);
    } else {
        hw_zeroize(sh1, sizeof(sh1));
        lt_deinit(h);
        snprintf(out, cap, "TR01:sh1_err");
        return -1;
    }
    hw_zeroize(sh1, sizeof(sh1));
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
    snprintf(out, cap, "TR01:ok(fw=%u.%u.%u,cert,x25519,sh=%u,rng=%s)", fw[2], fw[1], fw[0], sh_slot,
             rng_ok ? "ok" : "flat");
    return rng_ok ? 0 : -1;
}

se_rc_t tr01_random(lt_handle_t *h, uint8_t *out, size_t len)
{
    if (!out || len == 0)
        return SE_ERROR;
    if (open_session(h, true) != LT_OK)
        return SE_ERROR;
    se_rc_t rc = SE_OK;
    for (size_t off = 0; off < len;) {
        uint16_t chunk = (len - off > 255u) ? 255u : (uint16_t)(len - off);
        if (lt_random_value_get(h, out + off, chunk) != LT_OK) {
            rc = SE_ERROR;
            break;
        }
        off += chunk;
    }
    close_session(h);
    if (rc != SE_OK)
        hw_zeroize(out, len);
    return rc;
}

static char tr01_diag[20];
const char *tr01_last_diag(void);
const char *tr01_last_diag(void) { return tr01_diag; }

se_rc_t tr01_provision(lt_handle_t *h, const uint8_t proof[32], uint8_t max_attempts, uint8_t secret[32])
{
    static const uint8_t zeros[32] = {0};
    uint8_t s[32], mixed[64], u[32], v[32], w[32], k[32], ignore[32];
    tr01_nvm_t n, prev;
    uint16_t cur_slot = TR01_RMEM_SLOT + 1;
    uint32_t cur_seq = 0;
    bool used_sh1 = false;
    se_rc_t rc = SE_ERROR;
    hw_zeroize(secret, 32);
    snprintf(tr01_diag, sizeof(tr01_diag), "open");
    if (max_attempts == 0 || max_attempts > TR01_MAX_ATTEMPTS || open_session_ex(h, true, &used_sh1) != LT_OK)
        return SE_ERROR;
    // Provision a per-device DHUK-bound X25519 pairing key into slot 1 on first setup
    // so subsequent sessions do not rely on the public factory SH0 key.
    if (!used_sh1) {
        uint8_t existing_pub[32] = {0};
        lt_ret_t pr = lt_pairing_key_read(h, existing_pub, TR01_PAIRING_KEY_SLOT_INDEX_1);
        if (pr == LT_L3_SLOT_EMPTY) {
            uint8_t sh1[SH1_LEN], sh_mix[64];
            if (lt_random_value_get(h, sh_mix, 32) == LT_OK) {
                hw_rng_fill(sh_mix + 32, 32);
                sha256_Raw(sh_mix, sizeof(sh_mix), sh1);
                sh1[0] &= 248u;
                sh1[31] &= 127u;
                sh1[31] |= 64u;
                curve25519_scalarmult_basepoint(sh1 + 32, sh1);
                if (lt_pairing_key_write(h, sh1 + 32, TR01_PAIRING_KEY_SLOT_INDEX_1) == LT_OK &&
                    lt_pairing_key_read(h, existing_pub, TR01_PAIRING_KEY_SLOT_INDEX_1) == LT_OK &&
                    consteq(existing_pub, sh1 + 32, 32)) {
                    if (se_secret_store_write(SH1_NAME, sh1, sizeof(sh1)) == 0) {
#ifdef IRONBOND_TR01_INVALIDATE_SH0
                        (void)lt_pairing_key_invalidate(h, TR01_PAIRING_KEY_SLOT_INDEX_0);
#endif
                    }
                }
            }
            hw_zeroize(sh1, sizeof(sh1));
            hw_zeroize(sh_mix, sizeof(sh_mix));
        }
        hw_zeroize(existing_pub, sizeof(existing_pub));
    }
    // Inspect existing journal first: fail closed on IO error. If a prior first-time
    // setup was interrupted leaving only corrupt data (no valid sibling), erase both
    // journal slots and re-initialize cleanly (keystore_setup already verified reset keys).
    snprintf(tr01_diag, sizeof(tr01_diag), "j_io");
    int jl = load_journal(h, &prev, &cur_slot, &cur_seq);
    hw_zeroize(&prev, sizeof(prev));
    if (jl == JOURNAL_IO_ERR)
        goto out;
    if (jl == JOURNAL_CORRUPT) {
        snprintf(tr01_diag, sizeof(tr01_diag), "j_er");
        if (lt_r_mem_data_erase(h, TR01_RMEM_SLOT) != LT_OK ||
            lt_r_mem_data_erase(h, TR01_RMEM_SLOT + 1) != LT_OK)
            goto out;
        cur_slot = TR01_RMEM_SLOT + 1;
        cur_seq = 0;
    }
    // Master secret s: the chip's TRNG and the MCU's, hashed together (either one
    // being good is enough).
    snprintf(tr01_diag, sizeof(tr01_diag), "rnd");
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
        snprintf(tr01_diag, sizeof(tr01_diag), "md_%u", i);
        // init the slot with u; M&D with v gives w_i (and consumes it); init again.
        if (lt_mac_and_destroy(h, (lt_mac_and_destroy_slot_t)i, u, ignore) != LT_OK || lt_mac_and_destroy(h, (lt_mac_and_destroy_slot_t)i, v, w) != LT_OK ||
            lt_mac_and_destroy(h, (lt_mac_and_destroy_slot_t)i, u, ignore) != LT_OK)
            goto out;
        hmac(w, 32, proof, 32, k);  // k_i: only the right proof AND an intact slot give it back
        for (int b = 0; b < 32; b++)
            n.c[i][b] = s[b] ^ k[b];
    }
    snprintf(tr01_diag, sizeof(tr01_diag), "store");
    if (store_next(h, &n, &cur_slot, &cur_seq) != LT_OK)
        goto out;
    hmac(s, 32, (const uint8_t *)"2", 1, secret);
    tr01_diag[0] = '\0';
    rc = SE_OK;
out:
    if (rc != SE_OK)
        hw_zeroize(secret, 32);
    hw_zeroize(s, sizeof(s)), hw_zeroize(mixed, sizeof(mixed)), hw_zeroize(u, sizeof(u));
    hw_zeroize(v, sizeof(v)), hw_zeroize(w, sizeof(w)), hw_zeroize(k, sizeof(k));
    hw_zeroize(ignore, sizeof(ignore)), hw_zeroize(&n, sizeof(n));
    close_session(h);
    return rc;
}

se_rc_t tr01_release(lt_handle_t *h, const uint8_t proof[32], uint8_t secret[32], uint8_t *attempts_left)
{
    static const uint8_t zeros[32] = {0};
    uint8_t s[32], u[32], v[32], w[32], k[32], t[32], ignore[32];
    tr01_nvm_t n;
    uint16_t cur_slot = 0;
    uint32_t cur_seq = 0;
    se_rc_t rc = SE_ERROR;
    hw_zeroize(secret, 32);
    if (attempts_left)
        *attempts_left = 0;
    if (open_session(h, false) != LT_OK)
        return SE_ERROR;
    if (load_journal(h, &n, &cur_slot, &cur_seq) != 1)
        goto out;
    if (n.i == 0) {
        rc = SE_LOCKED;
        goto out;
    }
    // Spend the attempt first, and persist it using the verified slot/seq, before anything depends on the PIN.
    n.i--;
    if (store_next(h, &n, &cur_slot, &cur_seq) != LT_OK)
        goto out;
    if (attempts_left)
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
    if (store_next(h, &n, &cur_slot, &cur_seq) != LT_OK)
        goto out;
    if (attempts_left)
        *attempts_left = n.max;
    hmac(s, 32, (const uint8_t *)"2", 1, secret);
    rc = SE_OK;
out:
    if (rc != SE_OK)
        hw_zeroize(secret, 32);
    hw_zeroize(s, sizeof(s)), hw_zeroize(u, sizeof(u)), hw_zeroize(v, sizeof(v)), hw_zeroize(w, sizeof(w));
    hw_zeroize(k, sizeof(k)), hw_zeroize(t, sizeof(t)), hw_zeroize(ignore, sizeof(ignore)), hw_zeroize(&n, sizeof(n));
    close_session(h);
    return rc;
}

se_rc_t tr01_attempts_left(lt_handle_t *h, uint8_t *left)
{
    tr01_nvm_t n;
    uint16_t slot = 0;
    uint32_t seq = 0;
    *left = 0;
    if (open_session(h, false) != LT_OK)
        return SE_ERROR;
    se_rc_t rc = load_journal(h, &n, &slot, &seq) == 1 ? SE_OK : SE_ERROR;
    if (rc == SE_OK)
        *left = n.i;
    hw_zeroize(&n, sizeof(n));
    close_session(h);
    return rc;
}

se_rc_t tr01_wipe(lt_handle_t *h)
{
    // Erase both R-memory ciphertext slots AND scrub all hardware Mac-and-Destroy slots
    // with random bytes so previously read R-memory cannot be decrypted post-wipe.
    // Never short-circuit so every slot is attempted even if one fails.
    if (open_session(h, false) != LT_OK)
        return SE_ERROR;
    lt_ret_t r0 = lt_r_mem_data_erase(h, TR01_RMEM_SLOT);
    lt_ret_t r1 = lt_r_mem_data_erase(h, TR01_RMEM_SLOT + 1);
    bool md_ok = true;
    uint8_t rnd[32], ignore[32];
    for (uint8_t i = 0; i < TR01_MAX_ATTEMPTS; i++) {
        hw_rng_fill(rnd, sizeof(rnd));
        if (lt_mac_and_destroy(h, (lt_mac_and_destroy_slot_t)i, rnd, ignore) != LT_OK)
            md_ok = false;
    }
    hw_zeroize(rnd, sizeof(rnd));
    hw_zeroize(ignore, sizeof(ignore));
    se_rc_t rc = (r0 == LT_OK && r1 == LT_OK && md_ok) ? SE_OK : SE_ERROR;
    close_session(h);
    return rc;
}
