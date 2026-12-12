#include "se_optiga.h"

#include <stdio.h>
#include <string.h>

#include "consteq.h"
#include "hw/rng.h"
#include "hw/storage.h"
#include "hw/time.h"
#include "hw/zeroize.h"
#include "optiga_crypt.h"
#include "optiga_pal.h"
#include "optiga_util.h"
#include "p256.h"
#include "pal_os_datastore.h"
#include "se_secret_store.h"
#include "sha2.h"

#define OP_TIMEOUT_MS 5000

// Access-condition bytes (OPTIGA Trust M Solution Reference Manual).
#define AC_AND 0xFD
#define AC_CONF 0x20  // + OID: command/response must use the shielded connection keyed by OID
#define AC_INT 0x21   // + OID: integrity-protected update signed by Trust Anchor OID
#define AC_LUC 0x40   // + OID: only while the counter OID is below its threshold
#define TAG_LCSO 0xC0
#define TAG_VERSION 0xC1
#define TAG_USED_SIZE 0xC5
#define LCSO_CREATION 0x01
#define TAG_CHANGE 0xD0
#define TAG_READ 0xD1
#define TAG_EXECUTE 0xD3
#define TAG_TYPE 0xE8
#define TYPE_TRUST_ANCHOR 0x11

#define OID(o) (uint8_t)((o) >> 8), (uint8_t)(o)
#define CONF_BINDING AC_CONF, OID(OPT_OID_BINDING)
#define INT_ANCHOR AC_INT, OID(OPT_OID_ANCHOR)

// Development boards (LcsO = creation) allow rewriting metadata to open objects
// during bring-up; production chips set LcsO = operational (irreversible, not done here).
static const uint8_t md_open[] = {0x20, 0x05, TAG_CHANGE, 0x03, CONF_BINDING};
static const uint8_t md_open_anchor[] = {0x20, 0x08, TAG_CHANGE, 0x03, CONF_BINDING, TAG_TYPE, 0x01, TYPE_TRUST_ANCHOR};

// Final access-condition policy (works identically on OPTIGA Trust M V1 and V3):
//   E140 Binding secret Read: Never (blocks plaintext I2C read after pairing; upgraded to
//                       Change: Int(E0E8), Read: Never once Trust Anchor E0E8 is provisioned).
//   E0E8 Trust Anchor   Change: Int(E0E8) AND Conf. Read/Execute: Conf. Type: Trust Anchor.
//   E0F1 OPRF P-256 key Execute: Luc(E120) AND Conf. Change: Conf (wipe/re-provision only destroys d).
//   E120 Attempt count  Change: Int(E0E8) AND Conf. Read: Conf.
//   F1D0 Check tag      Change: Conf. Read: Conf.
static const uint8_t md_binding[] = {0x20, 0x03, TAG_READ, 0x01, 0xFF};
static const uint8_t md_binding_bound[] = {0x20, 0x08, TAG_CHANGE, 0x03, INT_ANCHOR, TAG_READ, 0x01, 0xFF};
static const uint8_t md_anchor[] = {0x20, 0x16, TAG_CHANGE, 0x07, INT_ANCHOR, AC_AND, CONF_BINDING,
                                    TAG_READ, 0x03, CONF_BINDING, TAG_EXECUTE, 0x03, CONF_BINDING,
                                    TAG_TYPE, 0x01, TYPE_TRUST_ANCHOR};
static const uint8_t md_key[] = {0x20, 0x0E, TAG_CHANGE, 0x03, CONF_BINDING,
                                 TAG_EXECUTE, 0x07, AC_LUC, OID(OPT_OID_COUNTER), AC_AND, CONF_BINDING};
static const uint8_t md_counter[] = {0x20, 0x0E, TAG_CHANGE, 0x07, INT_ANCHOR, AC_AND, CONF_BINDING,
                                     TAG_READ, 0x03, CONF_BINDING};
static const uint8_t md_check[] = {0x20, 0x0A, TAG_CHANGE, 0x03, CONF_BINDING, TAG_READ, 0x03, CONF_BINDING};

_Static_assert(sizeof(md_binding) == 2 + 0x03 && sizeof(md_binding_bound) == 2 + 0x08 &&
                   sizeof(md_anchor) == 2 + 0x16 && sizeof(md_key) == 2 + 0x0E &&
                   sizeof(md_counter) == 2 + 0x0E && sizeof(md_check) == 2 + 0x0A && sizeof(md_open) == 2 + 0x05 &&
                   sizeof(md_open_anchor) == 2 + 0x08,
               "metadata length bytes");

static const char DOM_SEC[] = "ironbond/opt-v1-sec";
static const char DOM_CHK[] = "ironbond/opt-v1-chk";

// ---- running one library operation to completion -----------------------------------------

static optiga_util_t *util;
static optiga_crypt_t *crypt;
static volatile optiga_lib_status_t op_status;
static volatile uint32_t op_gen;
static bool session_poisoned;

static void op_done(void *ctx, optiga_lib_status_t status)
{
    // Ignore stale callbacks from any previously timed-out/destroyed session.
    if ((uint32_t)(uintptr_t)ctx != op_gen)
        return;
    op_status = status;
}

static void abort_session(void)
{
    session_poisoned = true;
    op_gen++;
    optiga_pal_cancel();
    if (util)
        optiga_util_destroy(util);
    if (crypt)
        optiga_crypt_destroy(crypt);
    util = NULL;
    crypt = NULL;
}

static optiga_lib_status_t finish(optiga_lib_status_t rc)
{
    if (session_poisoned)
        return OPTIGA_COMMS_ERROR;
    if (rc != OPTIGA_LIB_SUCCESS)
        return rc;
    uint32_t t0 = hw_millis();
    while (op_status == OPTIGA_LIB_BUSY) {
        if (hw_millis() - t0 > OP_TIMEOUT_MS) {
            // Quiesce timers and tear down handles before returning so async code can never touch expired stack buffers.
            abort_session();
            return OPTIGA_COMMS_ERROR;
        }
        optiga_pal_poll();
    }
    return op_status;
}

// The library resets the protection level after every call, so set it each time.
static void util_level(uint8_t level) { if (util) OPTIGA_UTIL_SET_COMMS_PROTECTION_LEVEL(util, level); }
static void crypt_level(uint8_t level) { if (crypt) OPTIGA_CRYPT_SET_COMMS_PROTECTION_LEVEL(crypt, level); }

// Every call goes over the shielded connection (both directions encrypted).
#define UTIL(call) ((session_poisoned || !util) ? OPTIGA_COMMS_ERROR : (util_level(OPTIGA_COMMS_FULL_PROTECTION), op_status = OPTIGA_LIB_BUSY, finish(call)))
#define CRYPT(call) ((session_poisoned || !crypt) ? OPTIGA_COMMS_ERROR : (crypt_level(OPTIGA_COMMS_FULL_PROTECTION), op_status = OPTIGA_LIB_BUSY, finish(call)))
#define UTIL_PLAIN(call) ((session_poisoned || !util) ? OPTIGA_COMMS_ERROR : (util_level(OPTIGA_COMMS_NO_PROTECTION), op_status = OPTIGA_LIB_BUSY, finish(call)))
#define CRYPT_PLAIN(call) ((session_poisoned || !crypt) ? OPTIGA_COMMS_ERROR : (crypt_level(OPTIGA_COMMS_NO_PROTECTION), op_status = OPTIGA_LIB_BUSY, finish(call)))

#include "ifx_i2c/ifx_i2c_config.h"

static char opt_diag[20];
const char *opt_last_diag(void);
const char *opt_last_diag(void) { return opt_diag; }

void opt_clear_session_ram(void);
void opt_clear_session_ram(void)
{
    // Upstream ifx_i2c_prl_close() with SESSION_CONTEXT_NONE does not zero session_key
    // or plaintext APDU frame buffers; wipe them explicitly on session close and lock,
    // and reset negotiation/sequence state so the next open always runs a fresh handshake.
    hw_zeroize(ifx_i2c_context_0.prl.session_key, sizeof(ifx_i2c_context_0.prl.session_key));
    hw_zeroize(ifx_i2c_context_0.prl.prl_saved_ctx.session_key, sizeof(ifx_i2c_context_0.prl.prl_saved_ctx.session_key));
    hw_zeroize(ifx_i2c_context_0.prl.random, sizeof(ifx_i2c_context_0.prl.random));
    hw_zeroize(ifx_i2c_context_0.prl.prl_txrx_buffer, sizeof(ifx_i2c_context_0.prl.prl_txrx_buffer));
    hw_zeroize(ifx_i2c_context_0.tx_frame_buffer, sizeof(ifx_i2c_context_0.tx_frame_buffer));
    hw_zeroize(ifx_i2c_context_0.rx_frame_buffer, sizeof(ifx_i2c_context_0.rx_frame_buffer));
    ifx_i2c_context_0.prl.negotiation_state = 0;
    ifx_i2c_context_0.prl.master_sequence_number = 0;
    ifx_i2c_context_0.prl.slave_sequence_number = 0;
    ifx_i2c_context_0.prl.save_slave_sequence_number = 0;
    ifx_i2c_context_0.prl.prl_saved_ctx.negotiation_state = 0;
    ifx_i2c_context_0.prl.prl_saved_ctx.stored_context_flag = 0;
}

static void close_app(void)
{
    if (!session_poisoned && util) {
        op_status = OPTIGA_LIB_BUSY;
        finish(optiga_util_close_application(util, 0));
    }
    op_gen++;
    optiga_pal_cancel();
    if (util)
        optiga_util_destroy(util);
    if (crypt)
        optiga_crypt_destroy(crypt);
    util = NULL;
    crypt = NULL;
    opt_clear_session_ram();
    // Note: if a timeout poisoned the vendored static comms state, keep session_poisoned
    // sticky until reboot (fail-closed) rather than touching wedged upstream internals.
}

static bool open_app(void)
{
    if (session_poisoned)
        return false;
    close_app();
    op_gen++;
    void *ctx = (void *)(uintptr_t)op_gen;
    util = optiga_util_create(0, op_done, ctx);
    crypt = optiga_crypt_create(0, op_done, ctx);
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

// ---- metadata parsing helpers ------------------------------------------------------------

static bool metadata_valid_envelope(const uint8_t *md, uint16_t len, uint16_t *end_out)
{
    if (!md || len < 2 || md[0] != 0x20)
        return false;
    uint16_t end = (uint16_t)(2u + md[1]);
    if (end > len)
        return false;  // reject truncated outer envelope (fail closed!)
    for (uint16_t i = 2; i < end;) {
        if (i + 2 > end)
            return false;
        uint8_t tlen = md[i + 1];
        if ((uint16_t)(i + 2 + tlen) > end)
            return false;  // reject truncated inner TLV (fail closed!)
        i = (uint16_t)(i + 2 + tlen);
    }
    if (end_out)
        *end_out = end;
    return true;
}

static bool metadata_find_tag(const uint8_t *md, uint16_t len, uint8_t want_tag, const uint8_t **val, uint8_t *vlen)
{
    uint16_t end = 0;
    if (!metadata_valid_envelope(md, len, &end))
        return false;
    for (uint16_t i = 2; i < end;) {
        uint8_t tag = md[i], tlen = md[i + 1];
        if (tag == want_tag) {
            *val = md + i + 2;
            *vlen = tlen;
            return true;
        }
        i = (uint16_t)(i + 2 + tlen);
    }
    return false;
}

static bool metadata_is_creation(const uint8_t *md, uint16_t len)
{
    const uint8_t *v = NULL;
    uint8_t vlen = 0;
    return metadata_find_tag(md, len, TAG_LCSO, &v, &vlen) && vlen == 1 && v[0] == LCSO_CREATION;
}

static uint16_t metadata_used_size(const uint8_t *md, uint16_t len)
{
    const uint8_t *v = NULL;
    uint8_t vlen = 0;
    if (!metadata_find_tag(md, len, TAG_USED_SIZE, &v, &vlen))
        return 0xFFFFu;  // missing tag or malformed envelope -> unknown/non-empty (fail closed!)
    if (vlen == 1)
        return v[0];
    if (vlen == 2)
        return (uint16_t)(((uint16_t)v[0] << 8) | v[1]);
    return 0xFFFFu;  // unexpected encoding -> treat as non-empty (fail closed)
}

static bool metadata_change_is_int_anchor(const uint8_t *md, uint16_t len)
{
    static const uint8_t want[3] = {INT_ANCHOR};
    const uint8_t *v = NULL;
    uint8_t vlen = 0;
    return metadata_find_tag(md, len, TAG_CHANGE, &v, &vlen) && vlen == sizeof(want) &&
           memcmp(v, want, sizeof(want)) == 0;
}

static bool read_counter(uint8_t *left, uint8_t *max_out)
{
    uint8_t c[8];
    uint16_t n = sizeof(c);
    if (UTIL(optiga_util_read_data(util, OPT_OID_COUNTER, 0, c, &n)) != OPTIGA_LIB_SUCCESS || n != 8)
        return false;
    uint32_t used = (uint32_t)c[0] << 24 | (uint32_t)c[1] << 16 | (uint32_t)c[2] << 8 | c[3];
    uint32_t max = (uint32_t)c[4] << 24 | (uint32_t)c[5] << 16 | (uint32_t)c[6] << 8 | c[7];
    if (max > 255)
        return false;
    *left = used >= max ? 0 : (uint8_t)(max - used);
    if (max_out)
        *max_out = (uint8_t)max;
    return true;
}

// ---- minimal DER X.509 v3 Trust Anchor certificate & COSE_Sign1 Protected Update ---------

static size_t der_wrap(uint8_t tag, const uint8_t *body, size_t blen, uint8_t *out)
{
    size_t o = 0;
    out[o++] = tag;
    if (blen < 128) {
        out[o++] = (uint8_t)blen;
    } else if (blen < 256) {
        out[o++] = 0x81;
        out[o++] = (uint8_t)blen;
    } else {
        out[o++] = 0x82;
        out[o++] = (uint8_t)(blen >> 8);
        out[o++] = (uint8_t)blen;
    }
    memcpy(out + o, body, blen);
    return o + blen;
}

// Build a deterministic self-signed DER X.509 v3 certificate for P-256 key sk/pub65.
// OPTIGA parses SubjectPublicKeyInfo from Trust Anchor OID 0xE0E8.
static size_t build_anchor_cert(const uint8_t sk[32], const uint8_t pub65[65], uint8_t out[320])
{
    // Fixed TBS prefix: v3, serial=1, alg=ecdsa-with-SHA256, issuer="CN=IB", validity=2025..2049, subject="CN=IB"
    static const uint8_t tbs_hdr[] = {
        0xA0, 0x03, 0x02, 0x01, 0x02,                                            // [0] v3
        0x02, 0x01, 0x01,                                                        // serial = 1
        0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02,  // ecdsa-with-SHA256
        0x30, 0x0D, 0x31, 0x0B, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x02, 'I', 'B',  // issuer CN=IB
        0x30, 0x1E,                                                              // validity
        0x17, 0x0D, '2', '5', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z',
        0x17, 0x0D, '4', '9', '1', '2', '3', '1', '2', '3', '5', '9', '5', '9', 'Z',
        0x30, 0x0D, 0x31, 0x0B, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x02, 'I', 'B',  // subject CN=IB
        // SubjectPublicKeyInfo (91 bytes total: 0x30 0x59 + alg 21B + BIT STRING 68B)
        0x30, 0x59,
        0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01,
        0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07,
        0x03, 0x42, 0x00,
    };
    static const uint8_t sig_alg[] = {
        0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02,
    };

    uint8_t tbs_body[sizeof(tbs_hdr) + 65];
    memcpy(tbs_body, tbs_hdr, sizeof(tbs_hdr));
    memcpy(tbs_body + sizeof(tbs_hdr), pub65, 65);

    uint8_t tbs[sizeof(tbs_body) + 4];
    size_t tbs_len = der_wrap(0x30, tbs_body, sizeof(tbs_body), tbs);

    uint8_t digest[32], sig64[64], sig_der[72];
    sha256_Raw(tbs, tbs_len, digest);
    if (!p256_ecdsa_sign_digest(sk, digest, sig64))
        return 0;
    size_t sig_der_len = p256_sig_to_der(sig64, sig_der);

    uint8_t cert_body[sizeof(tbs) + sizeof(sig_alg) + 76];
    size_t o = 0;
    memcpy(cert_body + o, tbs, tbs_len);
    o += tbs_len;
    memcpy(cert_body + o, sig_alg, sizeof(sig_alg));
    o += sizeof(sig_alg);
    cert_body[o++] = 0x03;  // BIT STRING
    cert_body[o++] = (uint8_t)(sig_der_len + 1);
    cert_body[o++] = 0x00;  // 0 unused bits
    memcpy(cert_body + o, sig_der, sig_der_len);
    o += sig_der_len;

    hw_zeroize(sig64, sizeof(sig64));
    return der_wrap(0x30, cert_body, o, out);
}

// Check if the DER cert in buf[0..len) contains pub65 inside its SPKI BIT STRING.
static bool cert_matches_pub(const uint8_t *buf, uint16_t len, const uint8_t pub65[65])
{
    static const uint8_t marker[] = {0x03, 0x42, 0x00};
    if (len < sizeof(marker) + 65)
        return false;
    for (uint16_t i = 0; i + sizeof(marker) + 65 <= len; i++) {
        if (memcmp(buf + i, marker, sizeof(marker)) == 0)
            return consteq(buf + i + sizeof(marker), pub65, 65);
    }
    return false;
}

static size_t cbor_uint(uint8_t *dst, uint16_t v)
{
    if (v < 24) {
        dst[0] = (uint8_t)v;
        return 1;
    }
    if (v < 256) {
        dst[0] = 0x18;
        dst[1] = (uint8_t)v;
        return 2;
    }
    dst[0] = 0x19;
    dst[1] = (uint8_t)(v >> 8);
    dst[2] = (uint8_t)v;
    return 3;
}

// Integrity-protected COSE_Sign1 update of a data object (0xE120 counter or 0xE140 binding secret)
// signed by SK derived from reset_key (verified by OPTIGA against Trust Anchor 0xE0E8).
static se_rc_t protected_write_data(uint16_t oid, const uint8_t reset_key[32], const uint8_t *payload,
                                    uint16_t payload_len, uint8_t write_type, bool shielded)
{
    uint8_t md[64];
    uint16_t md_len = sizeof(md);
    optiga_lib_status_t r = shielded ? UTIL(optiga_util_read_metadata(util, oid, md, &md_len))
                                     : UTIL_PLAIN(optiga_util_read_metadata(util, oid, md, &md_len));
    if (r != OPTIGA_LIB_SUCCESS)
        return SE_ERROR;
    uint16_t ver = 0;
    const uint8_t *vptr = NULL;
    uint8_t vlen = 0;
    if (metadata_find_tag(md, md_len, TAG_VERSION, &vptr, &vlen) && vlen == 2)
        ver = (uint16_t)(((uint16_t)(vptr[0] & 0x7Fu) << 8) | vptr[1]);
    if (ver >= 0x7FFFu)
        return SE_ERROR;
    ver++;

    uint8_t payload_hash[32];
    sha256_Raw(payload, payload_len, payload_hash);

    // Build OPTIGA Trust M Protected Update CBOR manifest (RFC 8152 COSE_Sign1 payload).
    uint8_t manifest[84];
    size_t m = 0;
    manifest[m++] = 0x86;  // array(6)
    manifest[m++] = 0x01;  // manifestVersion = 1
    manifest[m++] = 0xF6;  // NULL
    manifest[m++] = 0xF6;  // NULL
    manifest[m++] = 0x84;  // Resources: array(4)
    manifest[m++] = 0x20;  // payloadType = -1 (Data Object)
    m += cbor_uint(manifest + m, payload_len);
    m += cbor_uint(manifest + m, ver);
    manifest[m++] = 0x82;  // AddInfo: [offset=0, writeType (1=Write, 2=EraseAndWrite)]
    manifest[m++] = 0x00;
    manifest[m++] = write_type;
    manifest[m++] = 0x82;  // Processors: array(2)
    manifest[m++] = 0x82;  // Integrity: [-1, bstr(37)]
    manifest[m++] = 0x20;
    manifest[m++] = 0x58;
    manifest[m++] = 0x25;
    manifest[m++] = 0x82;  // IFX DigestInfo: [41 (SHA-256), bstr(32)]
    manifest[m++] = 0x18;
    manifest[m++] = 0x29;
    manifest[m++] = 0x58;
    manifest[m++] = 0x20;
    memcpy(manifest + m, payload_hash, 32);
    m += 32;
    manifest[m++] = 0xF6;  // NULL
    manifest[m++] = 0x82;  // Target: [h'', oid]
    manifest[m++] = 0x40;
    manifest[m++] = 0x42;
    manifest[m++] = (uint8_t)(oid >> 8);
    manifest[m++] = (uint8_t)oid;

    // COSE Sig_structure = [h'Signature1', h'A10126', h'', manifest]
    // Note: OPTIGA Trust M encodes "Signature1" as CBOR bstr (0x4A), not tstr (0x6A).
    static const uint8_t sig_prefix[] = {
        0x84, 0x4A, 'S', 'i', 'g', 'n', 'a', 't', 'u', 'r', 'e', '1',
        0x43, 0xA1, 0x01, 0x26,  // protected = {1: -7 (ES256)}
        0x40,                    // external_aad = h''
        0x58,
    };
    uint8_t to_sign[sizeof(sig_prefix) + 1 + sizeof(manifest)];
    size_t ts = 0;
    memcpy(to_sign + ts, sig_prefix, sizeof(sig_prefix));
    ts += sizeof(sig_prefix);
    to_sign[ts++] = (uint8_t)m;
    memcpy(to_sign + ts, manifest, m);
    ts += m;

    uint8_t sk[32], digest[32], sig64[64];
    p256_derive_key(reset_key, sk);
    sha256_Raw(to_sign, ts, digest);
    bool signed_ok = p256_ecdsa_sign_digest(sk, digest, sig64);
    hw_zeroize(sk, sizeof(sk));
    hw_zeroize(payload_hash, sizeof(payload_hash));
    if (!signed_ok)
        return SE_ERROR;

    // Assemble COSE_Sign1 = [h'A10126', {4: h'E0E8'}, manifest, sig64]
    uint8_t cose[164];
    size_t c = 0;
    cose[c++] = 0x84;
    cose[c++] = 0x43; cose[c++] = 0xA1; cose[c++] = 0x01; cose[c++] = 0x26;
    cose[c++] = 0xA1; cose[c++] = 0x04; cose[c++] = 0x42;
    cose[c++] = (uint8_t)(OPT_OID_ANCHOR >> 8);
    cose[c++] = (uint8_t)OPT_OID_ANCHOR;
    cose[c++] = 0x58;
    cose[c++] = (uint8_t)m;
    memcpy(cose + c, manifest, m);
    c += m;
    cose[c++] = 0x58;
    cose[c++] = 0x40;
    memcpy(cose + c, sig64, 64);
    c += 64;
    hw_zeroize(sig64, sizeof(sig64));

    optiga_lib_status_t st = shielded
                                 ? UTIL(optiga_util_protected_update_start(util, 0x01, cose, (uint16_t)c))
                                 : UTIL_PLAIN(optiga_util_protected_update_start(util, 0x01, cose, (uint16_t)c));
    if (st != OPTIGA_LIB_SUCCESS)
        return (st & OPTIGA_DEVICE_ERROR) ? SE_BOUND : SE_ERROR;
    st = shielded ? UTIL(optiga_util_protected_update_final(util, payload, payload_len))
                  : UTIL_PLAIN(optiga_util_protected_update_final(util, payload, payload_len));
    if (st == OPTIGA_LIB_SUCCESS)
        return SE_OK;
    return (st & OPTIGA_DEVICE_ERROR) ? SE_BOUND : SE_ERROR;
}

static bool protected_reset_counter(const uint8_t reset_key[32], uint8_t max)
{
    const uint8_t payload[8] = {0, 0, 0, 0, 0, 0, 0, max};
    return protected_write_data(OPT_OID_COUNTER, reset_key, payload, sizeof(payload), 0x01, true) == SE_OK;
}

// ---- ECDH-OPRF helper --------------------------------------------------------------------

static void derive_tagged(const char *domain, const uint8_t raw[32], uint8_t out[32])
{
    SHA256_CTX h;
    sha256_Init(&h);
    sha256_Update(&h, (const uint8_t *)domain, (uint32_t)strlen(domain));
    sha256_Update(&h, raw, 32);
    sha256_Final(&h, out);
    hw_zeroize(&h, sizeof(h));
}

// Compute raw_s = x(d_E0F1 * HashToCurve(proof)) on OPTIGA (burns 1 count on E120).
static optiga_lib_status_t oprf_eval(const uint8_t proof[32], uint8_t raw_s[32])
{
    uint8_t der_pt[68];
    der_pt[0] = 0x03;  // ASN.1 BIT STRING
    der_pt[1] = 0x42;  // 66 bytes
    der_pt[2] = 0x00;  // 0 unused bits
    if (!p256_hash_to_point(proof, der_pt + 3))
        return OPTIGA_COMMS_ERROR;
    public_key_from_host_t peer = {
        .public_key = der_pt,
        .length = sizeof(der_pt),
        .key_type = (uint8_t)OPTIGA_ECC_CURVE_NIST_P_256,
    };
    optiga_lib_status_t v = CRYPT(optiga_crypt_ecdh(crypt, (optiga_key_id_t)OPT_OID_KEY, &peer, TRUE, raw_s));
    hw_zeroize(der_pt, sizeof(der_pt));
    return v;
}

// ---- Public driver API -------------------------------------------------------------------

static bool opt_ensure_binding_protected(void);

se_rc_t opt_pair(void)
{
    uint8_t pbs[OPTIGA_SHARED_SECRET_MAX_LENGTH], chip[32];
    se_rc_t rc = SE_ERROR;
    if (!open_app())
        return SE_ERROR;
    // Binding secret: SHA-512(MCU TRNG || chip TRNG) - either one being good is enough.
    hw_rng_fill(pbs, sizeof(pbs));
    if (CRYPT_PLAIN(optiga_crypt_random(crypt, OPTIGA_RNG_TYPE_TRNG, chip, sizeof(chip))) == OPTIGA_LIB_SUCCESS) {
        SHA512_CTX h;
        sha512_Init(&h);
        sha512_Update(&h, pbs, sizeof(pbs));
        sha512_Update(&h, chip, sizeof(chip));
        sha512_Final(&h, pbs);
        hw_zeroize(&h, sizeof(h));
        if (UTIL_PLAIN(optiga_util_write_data(util, OPT_OID_BINDING, OPTIGA_UTIL_ERASE_AND_WRITE, 0, pbs,
                                              sizeof(pbs))) == OPTIGA_LIB_SUCCESS &&
            pal_os_datastore_write(OPTIGA_PLATFORM_BINDING_SHARED_SECRET_ID, pbs, sizeof(pbs)) == PAL_STATUS_SUCCESS &&
            write_md(OPT_OID_BINDING, md_binding, sizeof(md_binding)) && opt_ensure_binding_protected())
            rc = SE_OK;
    }
    hw_zeroize(pbs, sizeof(pbs));
    hw_zeroize(chip, sizeof(chip));
    close_app();
    return rc;
}

static se_rc_t opt_pair_protected(const uint8_t reset_key[32])
{
    uint8_t pbs[OPTIGA_SHARED_SECRET_MAX_LENGTH], chip[32];
    se_rc_t rc = SE_ERROR;
    if (!open_app())
        return SE_ERROR;
    hw_rng_fill(pbs, sizeof(pbs));
    if (CRYPT_PLAIN(optiga_crypt_random(crypt, OPTIGA_RNG_TYPE_TRNG, chip, sizeof(chip))) == OPTIGA_LIB_SUCCESS) {
        SHA512_CTX h;
        sha512_Init(&h);
        sha512_Update(&h, pbs, sizeof(pbs));
        sha512_Update(&h, chip, sizeof(chip));
        sha512_Final(&h, pbs);
        hw_zeroize(&h, sizeof(h));
        rc = protected_write_data(OPT_OID_BINDING, reset_key, pbs, sizeof(pbs), 0x02, false);
        if (rc == SE_OK) {
            if (pal_os_datastore_write(OPTIGA_PLATFORM_BINDING_SHARED_SECRET_ID, pbs, sizeof(pbs)) !=
                    PAL_STATUS_SUCCESS ||
                !opt_ensure_binding_protected())
                rc = SE_ERROR;
        }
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
    case OPT_OID_BINDING:
        *out = md_binding_bound;
        *len = sizeof(md_binding_bound);
        return true;
    case OPT_OID_ANCHOR:
        *out = md_anchor;
        *len = sizeof(md_anchor);
        return true;
    case OPT_OID_KEY:
        *out = md_key;
        *len = sizeof(md_key);
        return true;
    case OPT_OID_COUNTER:
        *out = md_counter;
        *len = sizeof(md_counter);
        return true;
    case OPT_OID_CHECK:
        *out = md_check;
        *len = sizeof(md_check);
        return true;
    default:
        return false;
    }
}

// Auto-pair ONLY when PBS is explicitly absent (SE_SECRET_NOT_FOUND) and hardware binding (RDP >= 1) is active.
// If 0xE140 already locks Change to Int(0xE0E8), re-pair via reset_key-signed COSE_Sign1 Protected Update so
// MCU mass-erase / replacement recovers cleanly with the owner's 24 words (returning SE_BOUND on wrong words).
static se_rc_t opt_ensure_paired(const uint8_t reset_key[32])
{
    uint8_t pbs[OPTIGA_SHARED_SECRET_MAX_LENGTH];
    int sr = se_secret_store_read("optiga_pbs", pbs, sizeof(pbs));
    hw_zeroize(pbs, sizeof(pbs));
    if (sr == SE_SECRET_OK)
        return SE_OK;
    if (sr != SE_SECRET_NOT_FOUND)
        return SE_ERROR;
    if (!hw_device_bind_is_hardware())
        return SE_ERROR;
    uint8_t bmd[64];
    uint16_t bmd_len = sizeof(bmd);
    bool use_protected = false;
    if (!open_app())
        return SE_ERROR;
    optiga_lib_status_t r = UTIL_PLAIN(optiga_util_read_metadata(util, OPT_OID_BINDING, bmd, &bmd_len));
    close_app();
    if (r != OPTIGA_LIB_SUCCESS)
        return SE_ERROR;
    use_protected = metadata_change_is_int_anchor(bmd, bmd_len);
    if (use_protected)
        return reset_key ? opt_pair_protected(reset_key) : SE_BOUND;
    return opt_pair();
}

se_rc_t opt_check_reset(const uint8_t reset_key[32])
{
    se_rc_t rc = SE_ERROR;
    uint8_t sk[32], pub65[65], cert[320], md[64];
    se_rc_t pr = opt_ensure_paired(reset_key);
    if (pr != SE_OK)
        return pr;
    p256_derive_key(reset_key, sk);
    bool pk_ok = p256_public_key(sk, pub65);
    hw_zeroize(sk, sizeof(sk));
    if (!pk_ok || !open_app())
        return SE_ERROR;

    uint16_t cert_len = sizeof(cert);
    optiga_lib_status_t v = UTIL(optiga_util_read_data(util, OPT_OID_ANCHOR, 0, cert, &cert_len));
    if (v == OPTIGA_LIB_SUCCESS) {
        if (cert_len == 0 || cert_matches_pub(cert, cert_len, pub65)) {
            rc = SE_OK;
            goto out;
        }
        // Occupied by a different key: allowed only on a dev board (LcsO == creation).
        uint16_t md_len = sizeof(md);
        if (UTIL(optiga_util_read_metadata(util, OPT_OID_ANCHOR, md, &md_len)) == OPTIGA_LIB_SUCCESS)
            rc = metadata_is_creation(md, md_len) ? SE_OK : SE_BOUND;
    } else if (v & OPTIGA_DEVICE_ERROR) {
        // Empty/unwritten anchor or unreadable: check LcsO.
        uint16_t md_len = sizeof(md);
        if (UTIL(optiga_util_read_metadata(util, OPT_OID_ANCHOR, md, &md_len)) == OPTIGA_LIB_SUCCESS)
            rc = metadata_is_creation(md, md_len) ? SE_OK : SE_BOUND;
    }
out:
    close_app();
    return rc;
}

typedef enum {
    OBJ_CREATION = 0,
    OBJ_NON_CREATION = 1,
    OBJ_IO_ERR = 2,
} obj_lcs_t;

static obj_lcs_t obj_lcs(uint16_t oid)
{
    uint8_t md[64];
    uint16_t md_len = sizeof(md);
    if (UTIL(optiga_util_read_metadata(util, oid, md, &md_len)) != OPTIGA_LIB_SUCCESS)
        return OBJ_IO_ERR;
    return metadata_is_creation(md, md_len) ? OBJ_CREATION : OBJ_NON_CREATION;
}

// Verify that E140 (Platform Binding Secret) has Read=Never (0xFF), migrating
// any paired creation-state chip and failing closed on metadata read/write errors.
static bool opt_ensure_binding_protected(void)
{
    uint8_t md[64];
    uint16_t md_len = sizeof(md);
    snprintf(opt_diag, sizeof(opt_diag), "e140_rd");
    if (UTIL(optiga_util_read_metadata(util, OPT_OID_BINDING, md, &md_len)) != OPTIGA_LIB_SUCCESS)
        return false;
    const uint8_t *rv = NULL;
    uint8_t rlen = 0;
    if (metadata_find_tag(md, md_len, TAG_READ, &rv, &rlen) && rlen == 1 && rv[0] == 0xFFu)
        return true;
    snprintf(opt_diag, sizeof(opt_diag), "e140_nc");
    if (!metadata_is_creation(md, md_len))
        return false;  // operational chip without Read=Never: refuse to trust exposed PBS
    snprintf(opt_diag, sizeof(opt_diag), "e140_wr");
    if (!write_md(OPT_OID_BINDING, md_binding, sizeof(md_binding)))
        return false;
    snprintf(opt_diag, sizeof(opt_diag), "e140_rd2");
    md_len = sizeof(md);
    if (UTIL(optiga_util_read_metadata(util, OPT_OID_BINDING, md, &md_len)) != OPTIGA_LIB_SUCCESS)
        return false;
    snprintf(opt_diag, sizeof(opt_diag), "e140_tag");
    return metadata_find_tag(md, md_len, TAG_READ, &rv, &rlen) && rlen == 1 && rv[0] == 0xFFu;
}

se_rc_t opt_provision(const uint8_t proof[32], uint8_t max_attempts, const uint8_t reset_key[32], uint8_t secret[32])
{
    uint8_t sk[32], pub65[65], cert[320], existing[320], pub_discard[100], raw_s[32], check_tag[32];
    se_rc_t rc = SE_ERROR;
    hw_zeroize(secret, 32);
    snprintf(opt_diag, sizeof(opt_diag), "pair_open");
    if (max_attempts == 0)
        return SE_ERROR;
    se_rc_t pr = opt_ensure_paired(reset_key);
    if (pr != SE_OK)
        return pr;
    if (!open_app())
        return SE_ERROR;

    snprintf(opt_diag, sizeof(opt_diag), "pk");
    p256_derive_key(reset_key, sk);
    if (!p256_public_key(sk, pub65))
        goto out;

    // 1. Verify or install Trust Anchor 0xE0E8 bound to reset_key.
    bool anchor_ready = false;
    uint16_t ex_len = sizeof(existing);
    if (UTIL(optiga_util_read_data(util, OPT_OID_ANCHOR, 0, existing, &ex_len)) == OPTIGA_LIB_SUCCESS &&
        ex_len > 0 && cert_matches_pub(existing, ex_len, pub65)) {
        anchor_ready = true;
    }
    if (!anchor_ready) {
        snprintf(opt_diag, sizeof(opt_diag), "anc_ro");
        obj_lcs_t alcs = obj_lcs(OPT_OID_ANCHOR);
        if (alcs != OBJ_CREATION) {
            rc = (alcs == OBJ_NON_CREATION) ? SE_BOUND : SE_ERROR;
            goto out;
        }
        snprintf(opt_diag, sizeof(opt_diag), "anc_cert");
        size_t cert_len = build_anchor_cert(sk, pub65, cert);
        if (!cert_len)
            goto out;
        snprintf(opt_diag, sizeof(opt_diag), "anc_md0");
        if (!write_md(OPT_OID_ANCHOR, md_open_anchor, sizeof(md_open_anchor)))
            goto out;
        snprintf(opt_diag, sizeof(opt_diag), "anc_wr");
        if (!write_obj(OPT_OID_ANCHOR, cert, (uint16_t)cert_len))
            goto out;
        snprintf(opt_diag, sizeof(opt_diag), "anc_md1");
        if (!write_md(OPT_OID_ANCHOR, md_anchor, sizeof(md_anchor)))
            goto out;
    } else {
        snprintf(opt_diag, sizeof(opt_diag), "anc_md");
        obj_lcs_t alcs2 = obj_lcs(OPT_OID_ANCHOR);
        if (alcs2 == OBJ_IO_ERR)
            goto out;
        // Reconcile anchor metadata in case an earlier setup was interrupted after writing cert.
        if (alcs2 == OBJ_CREATION && !write_md(OPT_OID_ANCHOR, md_anchor, sizeof(md_anchor)))
            goto out;
    }
    // Now that Trust Anchor 0xE0E8 is installed, lock 0xE140 Change to Int(0xE0E8) alongside
    // Read=Never while in creation state (blocks plaintext I2C PBS overwrite once LcsO=Operational).
    obj_lcs_t blcs = obj_lcs(OPT_OID_BINDING);
    if (blcs == OBJ_IO_ERR)
        goto out;
    if (blcs == OBJ_CREATION) {
        snprintf(opt_diag, sizeof(opt_diag), "e140_chg");
        if (!write_md(OPT_OID_BINDING, md_binding_bound, sizeof(md_binding_bound)))
            goto out;
    }

    // 2. Ensure E120 counter policy + F1D0 check policy are in place, and reset E120.
    // Never assume completion solely from anchor_ready: reconcile metadata if an earlier
    // setup was interrupted mid-way.
    snprintf(opt_diag, sizeof(opt_diag), "cnt_rst");
    bool counter_reset_ok = anchor_ready && protected_reset_counter(reset_key, max_attempts);
    if (!counter_reset_ok) {
        snprintf(opt_diag, sizeof(opt_diag), "cnt_ro");
        obj_lcs_t clcs = obj_lcs(OPT_OID_COUNTER);
        if (clcs != OBJ_CREATION) {
            if (clcs == OBJ_NON_CREATION)
                rc = SE_BOUND;
            goto out;
        }
        static const uint8_t reset_ver[] = {0x20, 0x04, TAG_VERSION, 0x02, 0x00, 0x00};
        const uint8_t init_c[8] = {0, 0, 0, 0, 0, 0, 0, max_attempts};
        snprintf(opt_diag, sizeof(opt_diag), "cnt_md0");
        if (!write_md(OPT_OID_COUNTER, md_open, sizeof(md_open)))
            goto out;
        snprintf(opt_diag, sizeof(opt_diag), "cnt_wr");
        if (!write_obj(OPT_OID_COUNTER, init_c, sizeof(init_c)))
            goto out;
        snprintf(opt_diag, sizeof(opt_diag), "cnt_ver");
        if (!write_md(OPT_OID_COUNTER, reset_ver, sizeof(reset_ver)))
            goto out;
        snprintf(opt_diag, sizeof(opt_diag), "cnt_md1");
        if (!write_md(OPT_OID_COUNTER, md_counter, sizeof(md_counter)))
            goto out;
    }
    snprintf(opt_diag, sizeof(opt_diag), "e140");
    if (!opt_ensure_binding_protected())
        goto out;
    snprintf(opt_diag, sizeof(opt_diag), "chk_md");
    obj_lcs_t chklcs = obj_lcs(OPT_OID_CHECK);
    if (chklcs == OBJ_IO_ERR || (chklcs == OBJ_CREATION && !write_md(OPT_OID_CHECK, md_check, sizeof(md_check))))
        goto out;
    snprintf(opt_diag, sizeof(opt_diag), "key_md0");
    obj_lcs_t klcs = obj_lcs(OPT_OID_KEY);
    if (klcs == OBJ_IO_ERR)
        goto out;
    bool key_creation = (klcs == OBJ_CREATION);
    if (key_creation && !write_md(OPT_OID_KEY, md_open, sizeof(md_open)))
        goto out;

    // 3. Generate a fresh unexportable P-256 key d inside 0xE0F1 (discard public key).
    snprintf(opt_diag, sizeof(opt_diag), "keygen");
    optiga_key_id_t key_oid = (optiga_key_id_t)OPT_OID_KEY;
    uint16_t pub_len = sizeof(pub_discard);
    if (CRYPT(optiga_crypt_ecc_generate_keypair(crypt, OPTIGA_ECC_CURVE_NIST_P_256,
                                                (uint8_t)OPTIGA_KEY_USAGE_KEY_AGREEMENT, FALSE, &key_oid,
                                                pub_discard, &pub_len)) != OPTIGA_LIB_SUCCESS)
        goto out;
    // Always enforce Luc(E120) AND Conf(E140) on 0xE0F1 whenever lifecycle permits.
    snprintf(opt_diag, sizeof(opt_diag), "key_md1");
    if (key_creation && !write_md(OPT_OID_KEY, md_key, sizeof(md_key)))
        goto out;

    // 4. Evaluate OPRF once for the real PIN, store check_tag, and verify counter consumed 1 unit.
    uint8_t before_left = 0, after_left = 0;
    uint8_t cbuf[8];
    uint16_t clen = sizeof(cbuf);
    if (UTIL(optiga_util_read_data(util, OPT_OID_COUNTER, 0, cbuf, &clen)) == OPTIGA_LIB_SUCCESS && clen == 8) {
        uint32_t cur = ((uint32_t)cbuf[0] << 24) | ((uint32_t)cbuf[1] << 16) | ((uint32_t)cbuf[2] << 8) | cbuf[3];
        uint32_t lim = ((uint32_t)cbuf[4] << 24) | ((uint32_t)cbuf[5] << 16) | ((uint32_t)cbuf[6] << 8) | cbuf[7];
        before_left = cur < lim ? (uint8_t)(lim - cur) : 0;
    }
    snprintf(opt_diag, sizeof(opt_diag), "oprf");
    if (oprf_eval(proof, raw_s) != OPTIGA_LIB_SUCCESS)
        goto out;
    snprintf(opt_diag, sizeof(opt_diag), "cnt_rd");
    clen = sizeof(cbuf);
    if (UTIL(optiga_util_read_data(util, OPT_OID_COUNTER, 0, cbuf, &clen)) != OPTIGA_LIB_SUCCESS || clen != 8)
        goto out;
    {
        uint32_t cur = ((uint32_t)cbuf[0] << 24) | ((uint32_t)cbuf[1] << 16) | ((uint32_t)cbuf[2] << 8) | cbuf[3];
        uint32_t lim = ((uint32_t)cbuf[4] << 24) | ((uint32_t)cbuf[5] << 16) | ((uint32_t)cbuf[6] << 8) | cbuf[7];
        after_left = cur < lim ? (uint8_t)(lim - cur) : 0;
    }
    // Fail closed if E0F1 did not actually enforce Luc(E120) counter decrement.
    snprintf(opt_diag, sizeof(opt_diag), "cnt_%u_%u", before_left, after_left);
    if (before_left == 0 || after_left + 1u != before_left)
        goto out;
    derive_tagged(DOM_SEC, raw_s, secret);
    derive_tagged(DOM_CHK, raw_s, check_tag);
    snprintf(opt_diag, sizeof(opt_diag), "chk_wr");
    if (!write_obj(OPT_OID_CHECK, check_tag, sizeof(check_tag)))
        goto out;
    snprintf(opt_diag, sizeof(opt_diag), "pu_rst");
    if (!protected_reset_counter(reset_key, max_attempts))
        goto out;
    opt_diag[0] = '\0';
    rc = SE_OK;

out:
    if (rc != SE_OK)
        hw_zeroize(secret, 32);
    hw_zeroize(sk, sizeof(sk));
    hw_zeroize(pub_discard, sizeof(pub_discard));
    hw_zeroize(raw_s, sizeof(raw_s));
    hw_zeroize(check_tag, sizeof(check_tag));
    close_app();
    return rc;
}

se_rc_t opt_refill(const uint8_t reset_key[32])
{
    uint8_t left = 0, max = 0;
    se_rc_t rc = SE_ERROR;
    if (!open_app())
        return SE_ERROR;
    if (read_counter(&left, &max) && max > 0 && protected_reset_counter(reset_key, max))
        rc = SE_OK;
    close_app();
    return rc;
}

se_rc_t opt_release(const uint8_t proof[32], uint8_t secret[32], uint8_t *attempts_left)
{
    uint8_t left = 0, max = 0, raw_s[32], got_tag[32], want_tag[32];
    se_rc_t rc = SE_ERROR;
    hw_zeroize(secret, 32);
    if (!open_app())
        goto out;
    if (!opt_ensure_binding_protected())
        goto out;
    if (!read_counter(&left, &max))
        goto out;
    if (left == 0) {
        rc = SE_LOCKED;
        goto out;
    }

    uint8_t before_left = left;
    // Executes 0xE0F1 (Execute: Luc(E120) AND Conf(E140)): hardware increments E120 before returning.
    optiga_lib_status_t v = oprf_eval(proof, raw_s);
    if (v != OPTIGA_LIB_SUCCESS) {
        uint8_t after_left = left;
        bool c_ok = read_counter(&after_left, NULL);
        if (c_ok)
            left = after_left;
        if ((v & OPTIGA_DEVICE_ERROR) && c_ok && after_left == 0)
            rc = SE_LOCKED;
        goto out;
    }

    uint16_t tlen = sizeof(want_tag);
    if (UTIL(optiga_util_read_data(util, OPT_OID_CHECK, 0, want_tag, &tlen)) != OPTIGA_LIB_SUCCESS || tlen != 32)
        goto out;
    derive_tagged(DOM_CHK, raw_s, got_tag);

    uint8_t after_left = left;
    if (read_counter(&after_left, NULL))
        left = after_left;
    else if (before_left > 0)
        left = (uint8_t)(before_left - 1u);

    if (consteq(got_tag, want_tag, 32)) {
        derive_tagged(DOM_SEC, raw_s, secret);
        rc = SE_OK;
    } else {
        rc = left ? SE_WRONG_PIN : SE_LOCKED;
    }

out:
    if (rc != SE_OK)
        hw_zeroize(secret, 32);
    if (attempts_left)
        *attempts_left = left;
    hw_zeroize(raw_s, sizeof(raw_s));
    hw_zeroize(got_tag, sizeof(got_tag));
    hw_zeroize(want_tag, sizeof(want_tag));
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
    // Regenerate 0xE0F1 with a fresh key (permanently destroys old d) and zeroize F1D0.
    // Neither action can reveal the old secret; both require only Conf(E140).
    static const uint8_t zero[32];
    uint8_t pub_discard[100];
    uint16_t pub_len = sizeof(pub_discard);
    optiga_key_id_t key_oid = (optiga_key_id_t)OPT_OID_KEY;
    if (!open_app())
        return SE_ERROR;
    bool ok = CRYPT(optiga_crypt_ecc_generate_keypair(crypt, OPTIGA_ECC_CURVE_NIST_P_256,
                                                      (uint8_t)OPTIGA_KEY_USAGE_KEY_AGREEMENT, FALSE, &key_oid,
                                                      pub_discard, &pub_len)) == OPTIGA_LIB_SUCCESS;
    ok = write_obj(OPT_OID_CHECK, zero, sizeof(zero)) && ok;
    hw_zeroize(pub_discard, sizeof(pub_discard));
    close_app();
    return ok ? SE_OK : SE_ERROR;
}

se_rc_t opt_rebind(const uint8_t old_reset_key[32], const uint8_t new_reset_key[32])
{
    // Verify old_reset_key against Trust Anchor 0xE0E8 (failing closed on comms or non-empty device errors!),
    // then install the new_reset_key Trust Anchor while 0xE0E8 is in creation state.
    se_rc_t rc = SE_ERROR;
    uint8_t sk[32], pub65[65], cert[320], md[64];
    se_rc_t pr = opt_ensure_paired(old_reset_key);
    if (pr != SE_OK)
        return pr;
    p256_derive_key(old_reset_key, sk);
    bool pk_ok = p256_public_key(sk, pub65);
    hw_zeroize(sk, sizeof(sk));
    if (!pk_ok || !open_app())
        return SE_ERROR;

    uint16_t md_len = sizeof(md);
    if (UTIL(optiga_util_read_metadata(util, OPT_OID_ANCHOR, md, &md_len)) != OPTIGA_LIB_SUCCESS)
        goto out;
    uint16_t used_size = metadata_used_size(md, md_len);
    uint16_t cert_len = sizeof(cert);
    optiga_lib_status_t v = UTIL(optiga_util_read_data(util, OPT_OID_ANCHOR, 0, cert, &cert_len));
    if (v != OPTIGA_LIB_SUCCESS) {
        if (!(v & OPTIGA_DEVICE_ERROR) || used_size != 0)
            goto out;  // comms error or non-empty anchor unreadable: fail closed
    } else if (cert_len > 0 && !cert_matches_pub(cert, cert_len, pub65)) {
        rc = SE_BOUND;
        goto out;
    }
    p256_derive_key(new_reset_key, sk);
    pk_ok = p256_public_key(sk, pub65);
    size_t new_len = pk_ok ? build_anchor_cert(sk, pub65, cert) : 0;
    hw_zeroize(sk, sizeof(sk));
    if (!new_len)
        goto out;
    if (metadata_is_creation(md, md_len)) {
        // Creation state: relax metadata, write new anchor, restore md_anchor.
        if (write_md(OPT_OID_ANCHOR, md_open_anchor, sizeof(md_open_anchor)) &&
            write_obj(OPT_OID_ANCHOR, cert, new_len) &&
            write_md(OPT_OID_ANCHOR, md_anchor, sizeof(md_anchor)))
            rc = SE_OK;
    } else {
        // Operational state (LcsO == 0x07): rotate 0xE0E8 via COSE_Sign1 Protected Update signed by old_reset_key!
        if (protected_write_data(OPT_OID_ANCHOR, old_reset_key, cert, (uint16_t)new_len, 0x02, true))
            rc = SE_OK;
    }
out:
    close_app();
    return rc;
}

se_bind_state_t opt_bind_state(void)
{
    uint8_t pbs[OPTIGA_SHARED_SECRET_MAX_LENGTH];
    int ps = se_secret_store_read("optiga_pbs", pbs, sizeof(pbs));
    hw_zeroize(pbs, sizeof(pbs));
    if (ps == SE_SECRET_ERROR)
        return SE_BIND_UNKNOWN;

    uint8_t md[64], bmd[64], cert[320];
    uint16_t md_len = sizeof(md), bmd_len = sizeof(bmd), cert_len = sizeof(cert);
    if (!open_app())
        return SE_BIND_UNKNOWN;
    se_bind_state_t st = SE_BIND_UNKNOWN;
    if (ps == SE_SECRET_NOT_FOUND) {
        // Factory-fresh unpaired chip: read metadata/anchor in plain mode so NEW SEED never deadlocks.
        optiga_lib_status_t r_anc = UTIL_PLAIN(optiga_util_read_metadata(util, OPT_OID_ANCHOR, md, &md_len));
        optiga_lib_status_t r_bnd = UTIL_PLAIN(optiga_util_read_metadata(util, OPT_OID_BINDING, bmd, &bmd_len));
        if (r_anc == OPTIGA_LIB_SUCCESS && r_bnd == OPTIGA_LIB_SUCCESS) {
            const uint8_t *rv = NULL;
            uint8_t rlen = 0;
            bool pbs_locked = (metadata_find_tag(bmd, bmd_len, TAG_READ, &rv, &rlen) && rlen == 1 && rv[0] == 0xFFu) ||
                              metadata_change_is_int_anchor(bmd, bmd_len);
            if (!metadata_is_creation(md, md_len) || pbs_locked) {
                st = SE_BIND_BOUND;
            } else {
                uint16_t used_size = metadata_used_size(md, md_len);
                optiga_lib_status_t r_dat = UTIL_PLAIN(optiga_util_read_data(util, OPT_OID_ANCHOR, 0, cert, &cert_len));
                if (r_dat == OPTIGA_LIB_SUCCESS)
                    st = (cert_len == 0) ? SE_BIND_FRESH : SE_BIND_BOUND;
                else if (r_dat & OPTIGA_DEVICE_ERROR)
                    st = (used_size == 0) ? SE_BIND_FRESH : SE_BIND_BOUND;
            }
        }
    } else {
        // Paired chip: read both metadata and anchor presence over the shielded connection.
        if (UTIL(optiga_util_read_metadata(util, OPT_OID_ANCHOR, md, &md_len)) == OPTIGA_LIB_SUCCESS) {
            if (!metadata_is_creation(md, md_len)) {
                st = SE_BIND_BOUND;
            } else {
                uint16_t used_size = metadata_used_size(md, md_len);
                optiga_lib_status_t r_dat = UTIL(optiga_util_read_data(util, OPT_OID_ANCHOR, 0, cert, &cert_len));
                if (r_dat == OPTIGA_LIB_SUCCESS)
                    st = (cert_len == 0) ? SE_BIND_FRESH : SE_BIND_BOUND;
                else if (r_dat & OPTIGA_DEVICE_ERROR)
                    st = (used_size == 0) ? SE_BIND_FRESH : SE_BIND_BOUND;
            }
        }
    }
    hw_zeroize(cert, sizeof(cert));
    close_app();
    return st;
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
    int lcso = -1;
    const uint8_t *v = NULL;
    uint8_t vlen = 0;
    if (metadata_find_tag(md, md_len, TAG_LCSO, &v, &vlen) && vlen == 1)
        lcso = v[0];
    snprintf(out, cap, "OPTG:ok(uid=%uB,e140_lcso=%02x,rng=%s)", (unsigned)uid_len, (unsigned)(lcso & 0xFF),
             rng_ok ? "ok" : "flat");
    return rng_ok ? 0 : -1;
}

se_rc_t opt_random(uint8_t *out, size_t len)
{
    if (!out || len == 0)
        return SE_ERROR;
    // Use shielded I2C encryption whenever the platform binding secret is already paired;
    // before first PIN setup (unpaired factory chip: SE_SECRET_NOT_FOUND), fall back to plain TRNG read.
    // Fail closed on SE_SECRET_ERROR (corrupted/tampered optiga_pbs) — never silently downgrade to plaintext.
    uint8_t pbs[OPTIGA_SHARED_SECRET_MAX_LENGTH];
    int sr = se_secret_store_read("optiga_pbs", pbs, sizeof(pbs));
    hw_zeroize(pbs, sizeof(pbs));
    if (sr != SE_SECRET_OK && sr != SE_SECRET_NOT_FOUND)
        return SE_ERROR;
    bool shielded = (sr == SE_SECRET_OK);
    if (!open_app())
        return SE_ERROR;
    se_rc_t rc = SE_OK;
    uint8_t tmp[16];
    for (size_t off = 0; off < len;) {
        size_t rem = len - off;
        if (rem >= 8u) {
            uint16_t chunk = rem > 256u ? 256u : (uint16_t)rem;
            optiga_lib_status_t st =
                shielded ? CRYPT(optiga_crypt_random(crypt, OPTIGA_RNG_TYPE_TRNG, out + off, chunk))
                         : CRYPT_PLAIN(optiga_crypt_random(crypt, OPTIGA_RNG_TYPE_TRNG, out + off, chunk));
            if (st != OPTIGA_LIB_SUCCESS) {
                rc = SE_ERROR;
                break;
            }
            off += chunk;
        } else {
            optiga_lib_status_t st =
                shielded ? CRYPT(optiga_crypt_random(crypt, OPTIGA_RNG_TYPE_TRNG, tmp, sizeof(tmp)))
                         : CRYPT_PLAIN(optiga_crypt_random(crypt, OPTIGA_RNG_TYPE_TRNG, tmp, sizeof(tmp)));
            if (st != OPTIGA_LIB_SUCCESS) {
                rc = SE_ERROR;
                break;
            }
            memcpy(out + off, tmp, rem);
            off += rem;
        }
    }
    hw_zeroize(tmp, sizeof(tmp));
    close_app();
    if (rc != SE_OK)
        hw_zeroize(out, len);
    return rc;
}
