#include "se_optiga.h"

#include <stdio.h>
#include <string.h>

#include "hmac.h"
#include "hw/rng.h"
#include "hw/time.h"
#include "hw/zeroize.h"
#include "optiga_crypt.h"
#include "optiga_pal.h"
#include "optiga_util.h"
#include "pal_os_datastore.h"
#include "sha2.h"

#define OP_TIMEOUT_MS 5000

// Access-condition bytes (OPTIGA Trust M Solution Reference Manual, "Access conditions").
#define AC_NEV 0xFF
#define AC_AND 0xFD
#define AC_OR 0xFE
#define AC_CONF 0x20  // + OID: command/response must use the shielded connection keyed by OID
#define AC_AUTO 0x23  // + OID: only while the auto state for OID is set (after hmac_verify)
#define AC_LUC 0x40   // + OID: only while the counter OID is below its threshold
#define TAG_LCSO 0xC0
#define LCSO_CREATION 0x01
#define TAG_CHANGE 0xD0
#define TAG_READ 0xD1
#define TAG_EXECUTE 0xD3
#define TAG_TYPE 0xE8
#define TYPE_AUTOREF 0x31
#define OPT_ERR_AUTH_FAIL 0x2Fu  // Infineon OPTIGA Trust M: HMAC/auth verification failed

#define OID(o) (uint8_t)((o) >> 8), (uint8_t)(o)
#define CONF_BINDING AC_CONF, OID(OPT_OID_BINDING)
#define AUTO_PROOF AC_AUTO, OID(OPT_OID_PROOF)
#define AUTO_RESET AC_AUTO, OID(OPT_OID_RESET)

// Development boards: while an object's lifecycle state is "creation", its
// metadata can be rewritten (VERIFY), so provisioning opens everything to the
// paired MCU, writes, then sets the final access conditions. Nothing is enforced
// on such a board; production sets LcsO = operational (irreversible, not done here)
// after writing the reset-key object as zeros.
static const uint8_t md_open_autoref[] = {0x20, 0x08, TAG_TYPE, 0x01, TYPE_AUTOREF, TAG_CHANGE, 0x03, CONF_BINDING};
static const uint8_t md_open[] = {0x20, 0x05, TAG_CHANGE, 0x03, CONF_BINDING};
// Final state:
//   F1D2 reset key  Execute: Conf. Change: Auto(F1D2) AND Conf (only its holder changes it).
//   F1D0 PIN proof  Execute: Luc(E120) AND Conf. Change: Auto(F1D2) AND Conf.
//   F1D1 secret     Read: Auto(F1D0) AND Conf. Change: Conf (can only destroy it).
//   E120 counter    Change: (Auto(F1D0) AND Conf) OR (Auto(F1D2) AND Conf): refilled by
//                   the right PIN, or reset by the recovery words after a lockout.
// VERIFY the operator precedence on hardware (AND binds tighter in the SRM's examples).
static const uint8_t md_reset[] = {0x20, 0x14, TAG_TYPE, 0x01, TYPE_AUTOREF, TAG_EXECUTE, 0x03, CONF_BINDING,
                                   TAG_CHANGE, 0x07, AUTO_RESET, AC_AND, CONF_BINDING, TAG_READ, 0x01, AC_NEV};
static const uint8_t md_proof[] = {0x20, 0x18, TAG_TYPE, 0x01, TYPE_AUTOREF,
                                   TAG_EXECUTE, 0x07, AC_LUC, OID(OPT_OID_COUNTER), AC_AND, CONF_BINDING,
                                   TAG_CHANGE, 0x07, AUTO_RESET, AC_AND, CONF_BINDING,
                                   TAG_READ, 0x01, AC_NEV};
static const uint8_t md_secret[] = {0x20, 0x0e, TAG_READ, 0x07, AUTO_PROOF, AC_AND, CONF_BINDING,
                                    TAG_CHANGE, 0x03, CONF_BINDING};
static const uint8_t md_counter[] = {0x20, 0x11, TAG_CHANGE, 0x0f, AUTO_PROOF, AC_AND, CONF_BINDING, AC_OR,
                                     AUTO_RESET, AC_AND, CONF_BINDING};

_Static_assert(sizeof(md_reset) == 2 + 0x14 && sizeof(md_proof) == 2 + 0x18 && sizeof(md_secret) == 2 + 0x0e &&
                   sizeof(md_counter) == 2 + 0x11 && sizeof(md_open_autoref) == 2 + 0x08 && sizeof(md_open) == 2 + 0x05,
               "metadata length bytes");

static const uint8_t ZERO_KEY[32];  // the reset-key object on a fresh chip
static const uint8_t AUTH_LABEL[] = "ironbond/optiga-pin/v1";
static const uint8_t RESET_LABEL[] = "ironbond/optiga-reset/v1";

// ---- running one library operation to completion -----------------------------------------

static optiga_util_t *util;
static optiga_crypt_t *crypt;
static volatile optiga_lib_status_t op_status;

static void op_done(void *ctx, optiga_lib_status_t status)
{
    (void)ctx;
    op_status = status;
}

static optiga_lib_status_t finish(optiga_lib_status_t rc)
{
    if (rc != OPTIGA_LIB_SUCCESS)
        return rc;
    uint32_t t0 = hw_millis();
    while (op_status == OPTIGA_LIB_BUSY) {
        if (hw_millis() - t0 > OP_TIMEOUT_MS)
            return OPTIGA_COMMS_ERROR;
        optiga_pal_poll();
    }
    return op_status;
}

// The library resets the protection level after every call, so set it each time.
static void util_level(uint8_t level) { OPTIGA_UTIL_SET_COMMS_PROTECTION_LEVEL(util, level); }
static void crypt_level(uint8_t level) { OPTIGA_CRYPT_SET_COMMS_PROTECTION_LEVEL(crypt, level); }

// Every call goes over the shielded connection (both directions encrypted).
#define UTIL(call) (util_level(OPTIGA_COMMS_FULL_PROTECTION), op_status = OPTIGA_LIB_BUSY, finish(call))
#define CRYPT(call) (crypt_level(OPTIGA_COMMS_FULL_PROTECTION), op_status = OPTIGA_LIB_BUSY, finish(call))
#define UTIL_PLAIN(call) (util_level(OPTIGA_COMMS_NO_PROTECTION), op_status = OPTIGA_LIB_BUSY, finish(call))
#define CRYPT_PLAIN(call) (crypt_level(OPTIGA_COMMS_NO_PROTECTION), op_status = OPTIGA_LIB_BUSY, finish(call))

static void close_app(void)
{
    if (util) {
        op_status = OPTIGA_LIB_BUSY;
        finish(optiga_util_close_application(util, 0));
        optiga_util_destroy(util);
    }
    if (crypt)
        optiga_crypt_destroy(crypt);
    util = NULL;
    crypt = NULL;
}

static bool open_app(void)
{
    util = optiga_util_create(0, op_done, NULL);
    crypt = optiga_crypt_create(0, op_done, NULL);
    if (!util || !crypt) {
        close_app();
        return false;
    }
    OPTIGA_UTIL_SET_COMMS_PROTOCOL_VERSION(util, OPTIGA_COMMS_PROTOCOL_VERSION_PRE_SHARED_SECRET);
    OPTIGA_CRYPT_SET_COMMS_PROTOCOL_VERSION(crypt, OPTIGA_COMMS_PROTOCOL_VERSION_PRE_SHARED_SECRET);
    op_status = OPTIGA_LIB_BUSY;
    if (finish(optiga_util_open_application(util, 0)) != OPTIGA_LIB_SUCCESS) {
        close_app();
        return false;
    }
    return true;
}

static bool write_obj(uint16_t oid, const uint8_t *data, uint16_t len)
{
    return UTIL(optiga_util_write_data(util, oid, OPTIGA_UTIL_ERASE_AND_WRITE, 0, data, len)) == OPTIGA_LIB_SUCCESS;
}

static bool write_md(uint16_t oid, const uint8_t *md, uint8_t len)
{
    return UTIL(optiga_util_write_metadata(util, oid, md, len)) == OPTIGA_LIB_SUCCESS;
}

// Counter object: 4-byte big-endian value, then 4-byte threshold.
static bool read_counter(uint8_t *left, uint8_t *max_out)
{
    uint8_t c[8];
    uint16_t n = sizeof(c);
    if (UTIL(optiga_util_read_data(util, OPT_OID_COUNTER, 0, c, &n)) != OPTIGA_LIB_SUCCESS || n != 8)
        return false;
    uint32_t used = (uint32_t)c[0] << 24 | (uint32_t)c[1] << 16 | (uint32_t)c[2] << 8 | c[3];
    uint32_t max = (uint32_t)c[4] << 24 | (uint32_t)c[5] << 16 | (uint32_t)c[6] << 8 | c[7];
    if (max > 255)
        return false;  // we never provision more than 255
    *left = used >= max ? 0 : (uint8_t)(max - used);
    if (max_out)
        *max_out = (uint8_t)max;
    return true;
}

static bool reset_counter(uint8_t max)
{
    const uint8_t c[8] = {0, 0, 0, 0, 0, 0, 0, max};
    return write_obj(OPT_OID_COUNTER, c, sizeof(c));
}

// Challenge-response against an AUTOREF object: the chip's random r, then
// HMAC(key, r || label); success sets the chip's auto state for that object.
static optiga_lib_status_t prove(uint16_t oid, const uint8_t key[32], const uint8_t *label, size_t label_len)
{
    uint8_t input[32 + 32], mac[32];
    if (label_len > 32)
        return OPTIGA_COMMS_ERROR;
    optiga_lib_status_t v = CRYPT(optiga_crypt_generate_auth_code(crypt, OPTIGA_RNG_TYPE_TRNG, NULL, 0, input, 32));
    if (v == OPTIGA_LIB_SUCCESS) {
        memcpy(input + 32, label, label_len);
        hmac_sha256(key, 32, input, (uint32_t)(32 + label_len), mac);
        v = CRYPT(optiga_crypt_hmac_verify(crypt, OPTIGA_HMAC_SHA_256, oid, input, (uint32_t)(32 + label_len), mac, sizeof(mac)));
    }
    hw_zeroize(mac, sizeof(mac));
    return v;
}

// ---- the PIN scheme ------------------------------------------------------------------------

se_rc_t opt_pair(void)
{
    uint8_t pbs[OPTIGA_SHARED_SECRET_MAX_LENGTH], chip[32];
    se_rc_t rc = SE_ERROR;
    if (!open_app())
        return SE_ERROR;
    // Binding secret: SHA-512(MCU TRNG || chip TRNG) - either one being good is enough.
    // Unprotected: there is no binding secret yet to protect anything with (a
    // shielded request would start a handshake that needs it). Pairing happens
    // once, at bring-up, in a trusted setting.
    hw_rng_fill(pbs, sizeof(pbs));
    if (CRYPT_PLAIN(optiga_crypt_random(crypt, OPTIGA_RNG_TYPE_TRNG, chip, sizeof(chip))) == OPTIGA_LIB_SUCCESS) {
        SHA512_CTX h;
        sha512_Init(&h);
        sha512_Update(&h, pbs, sizeof(pbs));
        sha512_Update(&h, chip, sizeof(chip));
        sha512_Final(&h, pbs);
        // VERIFY: E140's default Change AC allows this first, unprotected write.
        if (UTIL_PLAIN(optiga_util_write_data(util, OPT_OID_BINDING, OPTIGA_UTIL_ERASE_AND_WRITE, 0, pbs,
                                              sizeof(pbs))) == OPTIGA_LIB_SUCCESS &&
            pal_os_datastore_write(OPTIGA_PLATFORM_BINDING_SHARED_SECRET_ID, pbs, sizeof(pbs)) == PAL_STATUS_SUCCESS)
            rc = SE_OK;
    }
    hw_zeroize(pbs, sizeof(pbs));
    hw_zeroize(chip, sizeof(chip));
    close_app();
    return rc;
}

bool opt_policy_metadata(uint16_t oid, const uint8_t **out, size_t *len)
{
    if (!out || !len)
        return false;
    switch (oid) {
    case OPT_OID_RESET:
        *out = md_reset;
        *len = sizeof(md_reset);
        return true;
    case OPT_OID_PROOF:
        *out = md_proof;
        *len = sizeof(md_proof);
        return true;
    case OPT_OID_SECRET:
        *out = md_secret;
        *len = sizeof(md_secret);
        return true;
    case OPT_OID_COUNTER:
        *out = md_counter;
        *len = sizeof(md_counter);
        return true;
    default:
        return false;
    }
}

static bool metadata_is_creation(const uint8_t *md, uint16_t len)
{
    if (len < 2 || md[0] != 0x20)
        return false;
    uint16_t end = (uint16_t)(2u + md[1]);
    if (end > len)
        end = len;
    for (uint16_t i = 2; i + 2 <= end;) {
        uint8_t tag = md[i], tlen = md[i + 1];
        if ((uint16_t)(i + 2 + tlen) > end)
            break;
        if (tag == TAG_LCSO && tlen == 1)
            return md[i + 2] == LCSO_CREATION;
        i = (uint16_t)(i + 2 + tlen);
    }
    return false;
}

se_rc_t opt_check_reset(const uint8_t reset_key[32])
{
    se_rc_t rc = SE_ERROR;
    if (!open_app())
        return SE_ERROR;
    optiga_lib_status_t v = prove(OPT_OID_RESET, reset_key, RESET_LABEL, sizeof(RESET_LABEL) - 1);
    if (v == OPTIGA_LIB_SUCCESS) {
        CRYPT(optiga_crypt_clear_auto_state(crypt, OPT_OID_RESET));
        rc = SE_OK;
        goto out;
    }
    if (!(v & OPTIGA_DEVICE_ERROR))
        goto out;
    v = prove(OPT_OID_RESET, ZERO_KEY, RESET_LABEL, sizeof(RESET_LABEL) - 1);
    if (v == OPTIGA_LIB_SUCCESS) {
        CRYPT(optiga_crypt_clear_auto_state(crypt, OPT_OID_RESET));
        rc = SE_OK;
        goto out;
    }
    if (!(v & OPTIGA_DEVICE_ERROR))
        goto out;
    uint8_t md[64];
    uint16_t md_len = sizeof(md);
    v = UTIL(optiga_util_read_metadata(util, OPT_OID_RESET, md, &md_len));
    if (v == OPTIGA_LIB_SUCCESS)
        rc = metadata_is_creation(md, md_len) ? SE_OK : SE_BOUND;
    else if (v & OPTIGA_DEVICE_ERROR)
        rc = SE_BOUND;
out:
    close_app();
    return rc;
}

se_rc_t opt_provision(const uint8_t proof[32], uint8_t max_attempts, const uint8_t reset_key[32], uint8_t secret[32])
{
    uint8_t chip[32], mix[64];
    se_rc_t rc = SE_ERROR;
    bool dev_board = false;
    hw_zeroize(secret, 32);
    if (max_attempts == 0 || !open_app())
        return SE_ERROR;
    hw_rng_fill(mix, 32);
    if (CRYPT(optiga_crypt_random(crypt, OPTIGA_RNG_TYPE_TRNG, chip, sizeof(chip))) != OPTIGA_LIB_SUCCESS)
        goto out;
    memcpy(mix + 32, chip, 32);
    sha256_Raw(mix, sizeof(mix), secret);

    // Who may set this chip up: the holder of its reset key - ours if we set it up
    // before, zeros on a fresh chip. Proving it unlocks the proof, counter and key.
    if (prove(OPT_OID_RESET, reset_key, RESET_LABEL, sizeof(RESET_LABEL) - 1) != OPTIGA_LIB_SUCCESS &&
        prove(OPT_OID_RESET, ZERO_KEY, RESET_LABEL, sizeof(RESET_LABEL) - 1) != OPTIGA_LIB_SUCCESS) {
        // A development board (metadata still open) can be set up regardless; a
        // production chip set up with other words can't.
        dev_board = write_md(OPT_OID_RESET, md_open_autoref, sizeof(md_open_autoref)) &&
                    write_md(OPT_OID_PROOF, md_open_autoref, sizeof(md_open_autoref)) &&
                    write_md(OPT_OID_SECRET, md_open, sizeof(md_open)) && write_md(OPT_OID_COUNTER, md_open, sizeof(md_open));
        if (!dev_board) {
            rc = SE_BOUND;
            goto out;
        }
    }
    if (write_obj(OPT_OID_RESET, reset_key, 32) && write_obj(OPT_OID_PROOF, proof, 32) &&
        write_obj(OPT_OID_SECRET, secret, 32) && reset_counter(max_attempts))
        rc = SE_OK;
    if (rc == SE_OK && dev_board &&
        !(write_md(OPT_OID_RESET, md_reset, sizeof(md_reset)) && write_md(OPT_OID_PROOF, md_proof, sizeof(md_proof)) &&
          write_md(OPT_OID_SECRET, md_secret, sizeof(md_secret)) && write_md(OPT_OID_COUNTER, md_counter, sizeof(md_counter))))
        rc = SE_ERROR;
    CRYPT(optiga_crypt_clear_auto_state(crypt, OPT_OID_RESET));
out:
    if (rc != SE_OK)
        hw_zeroize(secret, 32);
    hw_zeroize(chip, sizeof(chip));
    hw_zeroize(mix, sizeof(mix));
    close_app();
    return rc;
}

// The OPTIGA refills its own counter on a correct PIN (opt_release).
se_rc_t opt_refill(const uint8_t reset_key[32])
{
    (void)reset_key;
    return SE_OK;
}

se_rc_t opt_release(const uint8_t proof[32], uint8_t secret[32], uint8_t *attempts_left)
{
    uint8_t left = 0, max = 0;
    se_rc_t rc = SE_ERROR;
    hw_zeroize(secret, 32);  // on every failure path the caller gets zeros, never stale bytes
    if (!open_app())
        goto out;
    if (!read_counter(&left, &max))
        goto out;
    if (left == 0) {
        rc = SE_LOCKED;
        goto out;
    }
    // md_proof links Execute to counter E120 via AC_LUC, so the chip itself
    // advances the counter on hmac_verify. Do not manually increment beforehand
    // (that double-charges attempts and locks out a valid final try).
    uint8_t before_left = left;
    optiga_lib_status_t v = prove(OPT_OID_PROOF, proof, AUTH_LABEL, sizeof(AUTH_LABEL) - 1);
    if (v != OPTIGA_LIB_SUCCESS) {
        uint8_t after_left = left;
        bool counter_ok = read_counter(&after_left, NULL);
        if (counter_ok)
            left = after_left;
        if (!(v & OPTIGA_DEVICE_ERROR)) {
            rc = SE_ERROR;
        } else if (counter_ok && after_left == 0) {
            rc = SE_LOCKED;
        } else if ((v & 0xFFu) == OPT_ERR_AUTH_FAIL) {
            // Explicit HMAC auth failure (0x802F): if rereading E120 failed,
            // never report the stale pre-attempt count as remaining.
            if (!counter_ok)
                left = before_left > 0 ? (uint8_t)(before_left - 1u) : 0u;
            rc = left ? SE_WRONG_PIN : SE_LOCKED;
        } else if (counter_ok && after_left < before_left) {
            rc = left ? SE_WRONG_PIN : SE_LOCKED;
        } else {
            rc = SE_ERROR;
        }
        goto out;
    }
    uint16_t n = 32;
    if (UTIL(optiga_util_read_data(util, OPT_OID_SECRET, 0, secret, &n)) == OPTIGA_LIB_SUCCESS && n == 32) {
        // Right PIN: refill the counter (value 0, same threshold).
        if (reset_counter(max)) {
            left = max;
            rc = SE_OK;
        }
    }
    CRYPT(optiga_crypt_clear_auto_state(crypt, OPT_OID_PROOF));
out:
    if (rc != SE_OK)
        hw_zeroize(secret, 32);
    if (attempts_left)
        *attempts_left = left;
    close_app();
    return rc;
}

se_rc_t opt_attempts_left(uint8_t *left)
{
    if (!open_app())
        return SE_ERROR;
    se_rc_t rc = read_counter(left, NULL) ? SE_OK : SE_ERROR;
    close_app();
    return rc;
}

se_rc_t opt_wipe(void)
{
    // Overwriting the secret needs only the paired MCU (not the PIN): it can only
    // destroy, never reveal.
    static const uint8_t zero[32];
    if (!open_app())
        return SE_ERROR;
    se_rc_t rc = write_obj(OPT_OID_SECRET, zero, sizeof(zero)) ? SE_OK : SE_ERROR;
    close_app();
    return rc;
}

int opt_selftest_ro(char *out, size_t cap)
{
    if (!open_app()) {
        snprintf(out, cap, "OPTG:open_err");
        return -1;
    }
    uint8_t uid[32] = {0}, md[44] = {0}, rnd[32] = {0};
    uint16_t uid_len = sizeof(uid), md_len = sizeof(md);
    optiga_lib_status_t r1 = UTIL_PLAIN(optiga_util_read_data(util, 0xE0C2, 0, uid, &uid_len));
    optiga_lib_status_t r2 = UTIL_PLAIN(optiga_util_read_metadata(util, OPT_OID_BINDING, md, &md_len));
    optiga_lib_status_t r3 = CRYPT_PLAIN(optiga_crypt_random(crypt, OPTIGA_RNG_TYPE_TRNG, rnd, sizeof(rnd)));
    close_app();
    if (r1 != OPTIGA_LIB_SUCCESS || r2 != OPTIGA_LIB_SUCCESS || r3 != OPTIGA_LIB_SUCCESS) {
        hw_zeroize(rnd, sizeof(rnd));
        snprintf(out, cap, "OPTG:err(%04x,%04x,%04x)", (unsigned)r1, (unsigned)r2, (unsigned)r3);
        return -1;
    }
    uint8_t or_all = 0, and_all = 0xFF;
    for (size_t i = 0; i < sizeof(rnd); i++) {
        or_all |= rnd[i];
        and_all &= rnd[i];
    }
    bool rng_ok = (or_all != 0 && and_all != 0xFF);
    hw_zeroize(rnd, sizeof(rnd));
    // Extract LcsO (tag 0xC0) from E140 metadata if present
    int lcso = -1;
    for (uint16_t i = 2; i + 2 < md_len;) {
        uint8_t tag = md[i], tlen = md[i + 1];
        if (i + 2u + tlen > md_len)
            break;
        if (tag == TAG_LCSO && tlen == 1)
            lcso = md[i + 2];
        i = (uint16_t)(i + 2u + tlen);
    }
    snprintf(out, cap, "OPTG:ok(uid=%uB,e140_lcso=%02x,rng=%s)", (unsigned)uid_len, (unsigned)(lcso & 0xFF),
             rng_ok ? "ok" : "flat");
    return rng_ok ? 0 : -1;
}
