// OPTIGA Trust M platform layer (PAL) on our hw_ layer and trezor-crypto.
//
// Single-threaded and polled: I2C transfers complete synchronously (as in
// Infineon's Linux PAL), and the library's one-shot timer events fire from
// optiga_pal_poll(), which se_optiga.c calls while it waits for an operation.
// No heap: the library's three instances come from a small static pool.
#include <string.h>

#include "aes/aes.h"
#include "aes/aesccm.h"
#include "hmac.h"
#include "hw/i2c.h"
#include "hw/storage.h"
#include "hw/time.h"
#include "hw/zeroize.h"
#include "optiga_pal.h"
#include "pal.h"
#include "pal_crypt.h"
#include "pal_gpio.h"
#include "pal_i2c.h"
#include "pal_ifx_i2c_config.h"
#include "pal_os_datastore.h"
#include "pal_os_event.h"
#include "pal_os_lock.h"
#include "pal_os_memory.h"
#include "pal_os_timer.h"
#include "se_secret_store.h"

// ---- board wiring: the OPTIGA shares the SE I2C bus with the ATECC608 -------------

pal_i2c_t optiga_pal_i2c_context_0 = {NULL, NULL, NULL, 0x30};
pal_gpio_t optiga_vdd_0 = {NULL};    // not wired (Adafruit 4351 is always powered)
pal_gpio_t optiga_reset_0 = {NULL};  // not wired: OPTIGA_COMMS_DEFAULT_RESET_TYPE=1 uses I2C soft reset (reg 0x88)

pal_status_t pal_init(void) { return PAL_STATUS_SUCCESS; }
pal_status_t pal_deinit(void) { return PAL_STATUS_SUCCESS; }

pal_status_t pal_gpio_init(const pal_gpio_t *g) { (void)g; return PAL_STATUS_SUCCESS; }
pal_status_t pal_gpio_deinit(const pal_gpio_t *g) { (void)g; return PAL_STATUS_SUCCESS; }
void pal_gpio_set_high(const pal_gpio_t *g) { (void)g; }
void pal_gpio_set_low(const pal_gpio_t *g) { (void)g; }

// ---- I2C ------------------------------------------------------------------------------

static void i2c_event(const pal_i2c_t *c, optiga_lib_status_t ev)
{
    if (c->upper_layer_event_handler)
        ((upper_layer_callback_t)c->upper_layer_event_handler)(c->p_upper_layer_ctx, ev);
}

pal_status_t pal_i2c_init(const pal_i2c_t *c) { (void)c; return PAL_STATUS_SUCCESS; }
pal_status_t pal_i2c_deinit(const pal_i2c_t *c) { (void)c; return PAL_STATUS_SUCCESS; }

// The OPTIGA NACKs while it is busy; the library treats that error event as "retry".
pal_status_t pal_i2c_write(const pal_i2c_t *c, uint8_t *p, uint16_t n)
{
    bool ok = hw_i2c_write(HW_I2C_SE2, c->slave_address, p, n) == 0;
    i2c_event(c, ok ? PAL_I2C_EVENT_SUCCESS : PAL_I2C_EVENT_ERROR);
    return ok ? PAL_STATUS_SUCCESS : PAL_STATUS_FAILURE;
}

pal_status_t pal_i2c_read(const pal_i2c_t *c, uint8_t *p, uint16_t n)
{
    bool ok = hw_i2c_read(HW_I2C_SE2, c->slave_address, p, n) == 0;
    i2c_event(c, ok ? PAL_I2C_EVENT_SUCCESS : PAL_I2C_EVENT_ERROR);
    return ok ? PAL_STATUS_SUCCESS : PAL_STATUS_FAILURE;
}

// The bus speed is fixed by the port (400 kHz max for both SEs on it).
pal_status_t pal_i2c_set_bitrate(const pal_i2c_t *c, uint16_t kbps)
{
    (void)kbps;
    i2c_event(c, PAL_I2C_EVENT_SUCCESS);
    return PAL_STATUS_SUCCESS;
}

// ---- time and events ------------------------------------------------------------------

pal_status_t pal_timer_init(void) { return PAL_STATUS_SUCCESS; }
pal_status_t pal_timer_deinit(void) { return PAL_STATUS_SUCCESS; }
uint32_t pal_os_timer_get_time_in_milliseconds(void) { return hw_millis(); }
uint32_t pal_os_timer_get_time_in_microseconds(void) { return hw_millis() * 1000u; }
void pal_os_timer_delay_in_milliseconds(uint16_t ms) { hw_delay_ms(ms); }

static pal_os_event_t event0;
static bool event_armed;
static uint32_t event_due_ms;

void pal_os_event_register_callback_oneshot(pal_os_event_t *e, register_callback cb, void *ctx, uint32_t time_us)
{
    e->callback_registered = cb;
    e->callback_ctx = ctx;
    event_due_ms = hw_millis() + (time_us + 999u) / 1000u;
    event_armed = true;
}

void pal_os_event_start(pal_os_event_t *e, register_callback cb, void *ctx)
{
    if (!e->is_event_triggered) {
        e->is_event_triggered = TRUE;
        pal_os_event_register_callback_oneshot(e, cb, ctx, 1000);
    }
}

void pal_os_event_stop(pal_os_event_t *e) { e->is_event_triggered = FALSE; }

pal_os_event_t *pal_os_event_create(register_callback cb, void *ctx)
{
    if (cb && ctx)
        pal_os_event_start(&event0, cb, ctx);
    return &event0;
}

void pal_os_event_trigger_registered_callback(void)
{
    if (!event_armed)
        return;
    event_armed = false;
    if (event0.callback_registered)
        event0.callback_registered(event0.callback_ctx);
}

void pal_os_event_destroy(pal_os_event_t *e)
{
    e->callback_registered = NULL;
    e->callback_ctx = NULL;
    e->is_event_triggered = FALSE;
    event_armed = false;
}

void optiga_pal_poll(void)
{
    if (event_armed && (int32_t)(hw_millis() - event_due_ms) >= 0)
        pal_os_event_trigger_registered_callback();
    else
        hw_delay_ms(1);
}

void optiga_pal_cancel(void)
{
    pal_os_event_destroy(&event0);
}

// ---- locks (one thread: a flag is enough) ----------------------------------------------

void pal_os_lock_create(pal_os_lock_t *l, uint8_t type) { l->type = type; l->lock = 0; }
void pal_os_lock_destroy(pal_os_lock_t *l) { l->lock = 0; }
pal_status_t pal_os_lock_acquire(pal_os_lock_t *l)
{
    if (l->lock)
        return PAL_STATUS_FAILURE;
    l->lock = 1;
    return PAL_STATUS_SUCCESS;
}
void pal_os_lock_release(pal_os_lock_t *l) { l->lock = 0; }
void pal_os_lock_enter_critical_section(void) {}
void pal_os_lock_exit_critical_section(void) {}

// ---- memory: a fixed pool instead of the heap ------------------------------------------

#define POOL_SLOTS 4
#define POOL_SLOT_SIZE 1024
static HW_SECRET_BSS union { uint8_t b[POOL_SLOT_SIZE]; uint64_t align; } pool[POOL_SLOTS];
static bool pool_used[POOL_SLOTS];

void *pal_os_malloc(uint32_t n)
{
    if (n > POOL_SLOT_SIZE)
        return NULL;
    for (int i = 0; i < POOL_SLOTS; i++)
        if (!pool_used[i]) {
            pool_used[i] = true;
            return pool[i].b;
        }
    return NULL;
}

void *pal_os_calloc(uint32_t count, uint32_t size)
{
    if (size && count > POOL_SLOT_SIZE / size)
        return NULL;
    void *p = pal_os_malloc(count * size);
    if (p)
        memset(p, 0, count * size);
    return p;
}

void pal_os_free(void *p)
{
    for (int i = 0; i < POOL_SLOTS; i++)
        if (p == pool[i].b) {
            hw_zeroize(pool[i].b, POOL_SLOT_SIZE);
            pool_used[i] = false;
        }
}

void pal_os_memcpy(void *d, const void *s, uint32_t n) { memcpy(d, s, n); }
void pal_os_memset(void *b, uint32_t v, uint32_t n) { memset(b, (int)v, n); }

// ---- datastore ----------------------------------------------------------------------------
// The platform binding secret pairs this MCU with this OPTIGA (it keys the shielded
// connection). It lives in MCU storage; on the U585 that storage is encrypted under
// the DHUK (docs/key-storage.md). The two library contexts are RAM-only.

#define PBS_NAME "optiga_pbs"
static HW_SECRET_BSS uint8_t comms_ctx[64], app_ctx[APP_CONTEXT_SIZE + 64];
static uint16_t comms_ctx_len, app_ctx_len;

extern void __attribute__((weak)) opt_clear_session_ram(void);
extern void __attribute__((weak)) hw_se_clear_ram(void);

void ironbond_se_clear_ram(void);
void ironbond_se_clear_ram(void)
{
    hw_zeroize(comms_ctx, sizeof(comms_ctx));
    hw_zeroize(app_ctx, sizeof(app_ctx));
    comms_ctx_len = 0;
    app_ctx_len = 0;
    for (int i = 0; i < POOL_SLOTS; i++) {
        hw_zeroize(pool[i].b, POOL_SLOT_SIZE);
        pool_used[i] = false;
    }
    if (opt_clear_session_ram)
        opt_clear_session_ram();
    if (hw_se_clear_ram)
        hw_se_clear_ram();
}

static pal_status_t ram_read(const uint8_t *src, uint16_t len, uint8_t *out, uint16_t *out_len)
{
    if (*out_len < len)
        return PAL_STATUS_FAILURE;
    memcpy(out, src, len);
    *out_len = len;
    return PAL_STATUS_SUCCESS;
}

static pal_status_t ram_write(uint8_t *dst, size_t cap, uint16_t *len, const uint8_t *in, uint16_t n)
{
    if (n > cap)
        return PAL_STATUS_FAILURE;
    memcpy(dst, in, n);
    *len = n;
    return PAL_STATUS_SUCCESS;
}

pal_status_t pal_os_datastore_read(uint16_t id, uint8_t *buf, uint16_t *len)
{
    switch (id) {
    case OPTIGA_PLATFORM_BINDING_SHARED_SECRET_ID: {
        uint8_t pbs[OPTIGA_SHARED_SECRET_MAX_LENGTH];
        pal_status_t rc = se_secret_store_read(PBS_NAME, pbs, sizeof(pbs)) == 0
                              ? ram_read(pbs, sizeof(pbs), buf, len)
                              : PAL_STATUS_FAILURE;
        hw_zeroize(pbs, sizeof(pbs));
        return rc;
    }
    case OPTIGA_COMMS_MANAGE_CONTEXT_ID:
        return ram_read(comms_ctx, comms_ctx_len, buf, len);
    case OPTIGA_HIBERNATE_CONTEXT_ID:
        return ram_read(app_ctx, app_ctx_len, buf, len);
    default:
        return PAL_STATUS_FAILURE;
    }
}

pal_status_t pal_os_datastore_write(uint16_t id, const uint8_t *buf, uint16_t len)
{
    switch (id) {
    case OPTIGA_PLATFORM_BINDING_SHARED_SECRET_ID:
        if (len != OPTIGA_SHARED_SECRET_MAX_LENGTH)
            return PAL_STATUS_FAILURE;
        return se_secret_store_write(PBS_NAME, buf, len) == 0 ? PAL_STATUS_SUCCESS : PAL_STATUS_FAILURE;
    case OPTIGA_COMMS_MANAGE_CONTEXT_ID:
        return ram_write(comms_ctx, sizeof(comms_ctx), &comms_ctx_len, buf, len);
    case OPTIGA_HIBERNATE_CONTEXT_ID:
        return ram_write(app_ctx, sizeof(app_ctx), &app_ctx_len, buf, len);
    default:
        return PAL_STATUS_FAILURE;
    }
}

// ---- crypto for the shielded connection --------------------------------------------------

// TLS 1.2 PRF with HMAC-SHA256 (RFC 5246 section 5): P_SHA256(secret, label || seed).
pal_status_t pal_crypt_tls_prf_sha256(pal_crypt_t *ctx, const uint8_t *secret, uint16_t secret_len,
                                      const uint8_t *label, uint16_t label_len, const uint8_t *seed,
                                      uint16_t seed_len, uint8_t *out, uint16_t out_len)
{
    (void)ctx;
    if (!secret || !out || (label_len && !label) || (seed_len && !seed))
        return PAL_STATUS_FAILURE;
    uint8_t a[32], block[32];
    HMAC_SHA256_CTX h;
    hmac_sha256_Init(&h, secret, secret_len);  // A(1) = HMAC(secret, label || seed)
    hmac_sha256_Update(&h, label, label_len);
    hmac_sha256_Update(&h, seed, seed_len);
    hmac_sha256_Final(&h, a);
    for (uint16_t done = 0; done < out_len;) {
        hmac_sha256_Init(&h, secret, secret_len);  // HMAC(secret, A(i) || label || seed)
        hmac_sha256_Update(&h, a, sizeof(a));
        hmac_sha256_Update(&h, label, label_len);
        hmac_sha256_Update(&h, seed, seed_len);
        hmac_sha256_Final(&h, block);
        uint16_t n = (uint16_t)(out_len - done) < 32 ? (uint16_t)(out_len - done) : 32;
        memcpy(out + done, block, n);
        done = (uint16_t)(done + n);
        hmac_sha256(secret, secret_len, a, sizeof(a), a);  // A(i+1) = HMAC(secret, A(i))
    }
    hw_zeroize(a, sizeof(a));
    hw_zeroize(block, sizeof(block));
    hw_zeroize(&h, sizeof(h));
    return PAL_STATUS_SUCCESS;
}

// AES-128-CCM; the ciphertext is followed by the MAC (8 or 16 bytes) and the
// decrypt length includes it, as in Infineon's OpenSSL PAL.
pal_status_t pal_crypt_encrypt_aes128_ccm(pal_crypt_t *ctx, const uint8_t *pt, uint16_t pt_len, const uint8_t *key,
                                          const uint8_t *nonce, uint16_t nonce_len, const uint8_t *ad,
                                          uint16_t ad_len, uint8_t mac_size, uint8_t *ct)
{
    (void)ctx;
    aes_encrypt_ctx aes;
    if (aes_encrypt_key128(key, &aes) != EXIT_SUCCESS)
        return PAL_STATUS_FAILURE;
    AES_RETURN rc = aes_ccm_encrypt(&aes, nonce, nonce_len, ad, ad_len, pt, pt_len, mac_size, ct);
    hw_zeroize(&aes, sizeof(aes));
    return rc == EXIT_SUCCESS ? PAL_STATUS_SUCCESS : PAL_STATUS_FAILURE;
}

pal_status_t pal_crypt_decrypt_aes128_ccm(pal_crypt_t *ctx, const uint8_t *ct, uint16_t ct_len, const uint8_t *key,
                                          const uint8_t *nonce, uint16_t nonce_len, const uint8_t *ad,
                                          uint16_t ad_len, uint8_t mac_size, uint8_t *pt)
{
    (void)ctx;
    aes_encrypt_ctx aes;
    if (ct_len < mac_size || aes_encrypt_key128(key, &aes) != EXIT_SUCCESS)
        return PAL_STATUS_FAILURE;
    AES_RETURN rc = aes_ccm_decrypt(&aes, nonce, nonce_len, ad, ad_len, ct, ct_len, mac_size, pt);
    hw_zeroize(&aes, sizeof(aes));
    return rc == EXIT_SUCCESS ? PAL_STATUS_SUCCESS : PAL_STATUS_FAILURE;
}

pal_status_t pal_crypt_version(uint8_t *info, uint16_t *len)
{
    static const char v[] = "trezor-crypto";
    if (*len < sizeof(v) - 1)
        return PAL_STATUS_FAILURE;
    memcpy(info, v, sizeof(v) - 1);
    *len = sizeof(v) - 1;
    return PAL_STATUS_SUCCESS;
}
