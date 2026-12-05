// Hostile SPI/I2C Bus MITM Fuzzer (Clang libFuzzer + ASan + UBSan)
//
// Threat model: a physical attacker with an interposer/logic probe on SPI2 or
// shared I2C1 injects arbitrary malformed, truncated, oversized, NACKed, or
// valid-CRC-forged frames back into Ironbond's three Secure Element drivers:
//   - ATECC608B   (firmware/se/atecc.c + se_atecc.c)
//   - OPTIGA M    (firmware/se/se_optiga.c + optiga_pal.c + Infineon IFX-I2C/APDU)
//   - TROPIC01    (firmware/se/se_tropic01.c + tr01_port.c + libtropic L1/L2/L3/DER)
//   - SE Store    (firmware/se/se_secret_store.c)
//
// Must NEVER crash, read/write out of bounds, suffer integer overflow/underflow,
// hit UB, or hang under any adversarial bus response stream.
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "atecc.h"
#include "hw/gpio.h"
#include "hw/i2c.h"
#include "hw/rng.h"
#include "hw/spi.h"
#include "hw/storage.h"
#include "hw/time.h"
#include "hw/zeroize.h"
#include "libtropic.h"
#include "libtropic_trezor_crypto.h"
#include "lt_crc16.h"
#include "se_atecc.h"
#include "se_optiga.h"
#include "se_secret_store.h"
#include "se_tropic01.h"

// ---- Hostile bus stream & deterministic virtual hardware ----
static const uint8_t *g_in;
static size_t g_len;
static size_t g_pos;
static uint32_t g_millis;
static int g_bus_ops;
static bool g_auto_crc;
static bool g_atc_pending;
static uint8_t g_atc_frame[35];
static uint8_t g_atc_len;

static uint8_t next_u8(void)
{
    if (g_pos < g_len)
        return g_in[g_pos++];
    return 0;
}

static void fill_from_fuzz(uint8_t *dst, size_t n)
{
    for (size_t i = 0; i < n; i++)
        dst[i] = next_u8();
}

// Tiny RAM flashstore (4 slots: atecc_pair, atecc_init, optiga_pbs, fuzz)
#define MAX_SLOTS 6
static struct {
    char name[20];
    uint8_t data[256];
    int len;
} g_store[MAX_SLOTS];

static void store_reset(void) { memset(g_store, 0, sizeof(g_store)); }

int hw_storage_read(const char *name, uint8_t *buf, size_t cap)
{
    if (!name || !buf)
        return HW_STORAGE_ERROR;
    for (int i = 0; i < MAX_SLOTS; i++) {
        if (g_store[i].len > 0 && strcmp(g_store[i].name, name) == 0) {
            if ((size_t)g_store[i].len > cap)
                return HW_STORAGE_ERROR;
            memcpy(buf, g_store[i].data, (size_t)g_store[i].len);
            return g_store[i].len;
        }
    }
    return HW_STORAGE_NOT_FOUND;
}

int hw_storage_write(const char *name, const uint8_t *buf, size_t len)
{
    if (!name || !buf || len > sizeof(g_store[0].data))
        return HW_STORAGE_ERROR;
    int free_idx = -1;
    for (int i = 0; i < MAX_SLOTS; i++) {
        if (g_store[i].len > 0 && strcmp(g_store[i].name, name) == 0) {
            memcpy(g_store[i].data, buf, len);
            g_store[i].len = (int)len;
            return 0;
        }
        if (g_store[i].len == 0 && free_idx < 0)
            free_idx = i;
    }
    if (free_idx < 0)
        return HW_STORAGE_ERROR;
    size_t nl = strlen(name);
    if (nl >= sizeof(g_store[free_idx].name))
        return HW_STORAGE_ERROR;
    memcpy(g_store[free_idx].name, name, nl + 1);
    memcpy(g_store[free_idx].data, buf, len);
    g_store[free_idx].len = (int)len;
    return 0;
}

int hw_storage_erase(const char *name)
{
    if (!name)
        return HW_STORAGE_ERROR;
    for (int i = 0; i < MAX_SLOTS; i++) {
        if (g_store[i].len > 0 && strcmp(g_store[i].name, name) == 0) {
            g_store[i].len = 0;
            g_store[i].name[0] = 0;
            return 0;
        }
    }
    return 0;
}

uint32_t hw_millis(void) { return g_millis; }
void hw_delay_ms(uint32_t ms) { g_millis += (ms ? ms : 1u); }
void hw_rng_fill(void *b, size_t n)
{
    uint8_t *p = (uint8_t *)b;
    for (size_t i = 0; i < n; i++)
        p[i] = (uint8_t)(0xA5u ^ (uint8_t)i);
}
void hw_gpio_write(hw_pin_t pin, bool level) { (void)pin; (void)level; }
bool hw_gpio_read(hw_pin_t pin) { (void)pin; return true; }
int hw_device_bind(const uint8_t in[32], uint8_t out[32])
{
    for (int i = 0; i < 32; i++)
        out[i] = (uint8_t)(in[i] ^ 0x5Au);
    return 0;
}
bool hw_device_bind_is_hardware(void) { return true; }

// ---- Hostile I2C1 bus responder (ATECC608 0x60 & OPTIGA 0x30) ----
int hw_i2c_write(hw_i2c_t bus, uint8_t addr, const uint8_t *buf, size_t len)
{
    (void)bus;
    (void)addr;
    (void)buf;
    (void)len;
    g_atc_pending = false;
    if (++g_bus_ops > 64 || g_pos >= g_len)
        return -1;
    // Allow occasional NACKs (1-in-16 chance based on fuzz byte)
    if ((next_u8() & 0x0Fu) == 0x0Fu)
        return -1;
    return 0;
}

int hw_i2c_read(hw_i2c_t bus, uint8_t addr, uint8_t *buf, size_t len)
{
    (void)bus;
    if (++g_bus_ops > 64 || !buf || len == 0 || g_pos >= g_len)
        return -1;

    // Auto-CRC ATECC608 MITM mode: crafts valid CRC-16 frames with fuzzed payloads
    // so libFuzzer drills past crc_ok() straight into atecc_command & se_atecc logic.
    if (g_auto_crc && addr == ATECC_ADDR) {
        if (len == 1 && !g_atc_pending) {
            uint8_t raw_cnt = next_u8();
            if (raw_cnt == 0xFFu)
                return -1;  // NACK
            uint8_t cnt = (uint8_t)(4u + (raw_cnt % 32u));  // 4..35
            g_atc_frame[0] = cnt;
            fill_from_fuzz(g_atc_frame + 1, (size_t)(cnt - 3u));
            uint16_t c = atecc_crc(g_atc_frame, (size_t)(cnt - 2u));
            g_atc_frame[cnt - 2u] = (uint8_t)c;
            g_atc_frame[cnt - 1u] = (uint8_t)(c >> 8);
            g_atc_len = cnt;
            g_atc_pending = true;
            buf[0] = cnt;
            return 0;
        }
        if (g_atc_pending && len == (size_t)(g_atc_len - 1u)) {
            memcpy(buf, g_atc_frame + 1, len);
            g_atc_pending = false;
            return 0;
        }
        g_atc_pending = false;
    }

    // Raw hostile bytes (or NACK on exhaustion)
    fill_from_fuzz(buf, len);
    return 0;
}

bool hw_i2c_probe(hw_i2c_t bus, uint8_t addr)
{
    (void)bus;
    (void)addr;
    return g_pos < g_len;
}

// ---- Hostile SPI2 bus responder (TROPIC01) ----
int hw_spi_xfer(hw_spi_t bus, const uint8_t *tx, uint8_t *rx, size_t len)
{
    (void)bus;
    (void)tx;
    if (++g_bus_ops > 64 || g_pos >= g_len)
        return -1;
    if (!rx || len == 0)
        return 0;
    fill_from_fuzz(rx, len);
    // In auto-CRC mode, stamp valid TROPIC01 CRC-16 over L2 response frames so
    // libFuzzer reaches libtropic's L2/L3/X.509 DER parsers.
    if (g_auto_crc && len >= 5) {
        // Common L1 read layouts: [chip_status, status, len, payload..., crc_hi, crc_lo]
        // or [status, len, payload..., crc_hi, crc_lo]
        uint16_t c = crc16(rx, (int16_t)(len - 2));
        rx[len - 2] = (uint8_t)(c >> 8);
        rx[len - 1] = (uint8_t)(c & 0xFFu);
    }
    return 0;
}

// ---- Seed valid pairing secrets when testing SE bus drivers ----
static void seed_pairing_secrets(void)
{
    uint8_t p32[32], p64[64];
    memset(p32, 0x33, sizeof(p32));
    memset(p64, 0x66, sizeof(p64));
    (void)se_secret_store_write("atecc_pair", p32, sizeof(p32));
    (void)se_secret_store_write("optiga_pbs", p64, sizeof(p64));
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 3)
        return 0;

    uint8_t mode = data[0] % 12u;
    g_auto_crc = (data[1] & 1u) != 0;
    bool use_preseeded_store = (data[1] & 2u) != 0;
    g_in = data + 2;
    g_len = size - 2;
    g_pos = 0;
    g_millis = 1000;
    g_bus_ops = 0;
    g_atc_pending = false;

    store_reset();
    if (use_preseeded_store)
        seed_pairing_secrets();

    static const uint8_t proof[32] = {1, 2, 3, 4, 5, 6, 7, 8};
    static const uint8_t rk[32] = {9, 10, 11, 12, 13, 14, 15, 16};
    uint8_t secret[32], out64[64], sn[9];
    uint8_t left = 0;
    char diag[128];

    switch (mode) {
    case 0: {
        // Direct ATECC608 wire command + wake + sn + counter + random
        (void)atecc_wake();
        (void)atecc_read_sn(sn);
        uint32_t ctr = 0;
        (void)atecc_counter(0, 0, &ctr);
        (void)atecc_random(secret);
        uint8_t rlen = (uint8_t)(next_u8() % 33u);
        (void)atecc_command(next_u8(), next_u8(), (uint16_t)next_u8(), proof, 0, secret, &rlen);
        break;
    }
    case 1:
        // ATECC608 encrypted read/write & CheckMac under hostile I2C MITM
        (void)atecc_checkmac(ATC_SLOT_PROOF, proof, sn);
        (void)atecc_read_enc(ATC_SLOT_SECRET, ATC_SLOT_READ, rk, sn, secret);
        (void)atecc_write_enc(ATC_SLOT_SECRET, ATC_SLOT_PAIR, rk, sn, proof);
        break;
    case 2:
        // High-level ATECC608 driver: release / attempts_left / selftest_ro
        (void)atc_selftest_ro(diag, sizeof(diag));
        (void)atc_attempts_left(&left);
        (void)atc_release(proof, secret, &left);
        break;
    case 3:
        // High-level ATECC608 driver: provision / refill / check_reset / repair / wipe
        (void)atc_check_reset(rk);
        (void)atc_provision(proof, 10, rk, secret);
        (void)atc_refill(rk);
        (void)atc_repair(rk, proof);
        (void)atc_wipe();
        break;
    case 4:
        // OPTIGA Trust M: selftest + attempts_left + random under hostile I2C
        (void)opt_selftest_ro(diag, sizeof(diag));
        (void)opt_attempts_left(&left);
        (void)opt_random(secret, sizeof(secret));
        break;
    case 5:
        // OPTIGA Trust M: release + check_reset + wipe under hostile I2C
        (void)opt_release(proof, secret, &left);
        (void)opt_check_reset(rk);
        (void)opt_wipe();
        break;
    case 6:
        // OPTIGA Trust M: pair + provision + refill under hostile I2C
        (void)opt_pair();
        (void)opt_provision(proof, 10, rk, secret);
        (void)opt_refill(rk);
        break;
    case 7: {
        // TROPIC01: probe + selftest_ro + random under hostile SPI2
        static lt_ctx_trezor_crypto_t tr_crypto;
        lt_handle_t h;
        memset(&h, 0, sizeof(h));
        h.l3.crypto_ctx = &tr_crypto;
        if (lt_init(&h) == LT_OK) {
            (void)tr01_probe(&h);
            (void)tr01_selftest_ro(&h, diag, sizeof(diag));
            (void)tr01_random(&h, secret, sizeof(secret));
            (void)lt_deinit(&h);
        }
        break;
    }
    case 8: {
        // TROPIC01: attempts_left + release + wipe under hostile SPI2
        static lt_ctx_trezor_crypto_t tr_crypto;
        lt_handle_t h;
        memset(&h, 0, sizeof(h));
        h.l3.crypto_ctx = &tr_crypto;
        if (lt_init(&h) == LT_OK) {
            (void)tr01_attempts_left(&h, &left);
            (void)tr01_release(&h, proof, secret, &left);
            (void)tr01_wipe(&h);
            (void)lt_deinit(&h);
        }
        break;
    }
    case 9: {
        // TROPIC01: provision under hostile SPI2
        static lt_ctx_trezor_crypto_t tr_crypto;
        lt_handle_t h;
        memset(&h, 0, sizeof(h));
        h.l3.crypto_ctx = &tr_crypto;
        if (lt_init(&h) == LT_OK) {
            (void)tr01_provision(&h, proof, 10, secret);
            (void)lt_deinit(&h);
        }
        break;
    }
    case 10: {
        // Direct IBSE se_secret_store_read with arbitrary fuzzed flashstore record
        size_t blob_len = g_len > 256 ? 256 : g_len;
        (void)hw_storage_write("fuzz_sec", g_in, blob_len);
        size_t want_len = 1u + (size_t)(data[1] % SE_SECRET_STORE_MAX_LEN);
        int rc = se_secret_store_read("fuzz_sec", out64, want_len);
        if (rc != SE_SECRET_OK) {
            // Invariant: on any error, output buffer MUST remain zeroized
            for (size_t i = 0; i < want_len; i++) {
                if (out64[i] != 0)
                    __builtin_trap();
            }
        }
        break;
    }
    case 11: {
        // Round-trip + 1-bit tamper check on se_secret_store
        size_t want_len = 1u + (size_t)(data[1] % SE_SECRET_STORE_MAX_LEN);
        uint8_t pt[SE_SECRET_STORE_MAX_LEN];
        fill_from_fuzz(pt, want_len);
        if (se_secret_store_write("rt_sec", pt, want_len) == 0) {
            // Corrupt 1 bit in stored record and assert refusal + zero output
            uint8_t raw[256];
            int n = hw_storage_read("rt_sec", raw, sizeof(raw));
            if (n > 0) {
                size_t idx = (size_t)next_u8() % (size_t)n;
                raw[idx] ^= (uint8_t)(1u << (next_u8() & 7u));
                (void)hw_storage_write("rt_sec", raw, (size_t)n);
                int rc = se_secret_store_read("rt_sec", out64, want_len);
                if (rc == SE_SECRET_OK)
                    __builtin_trap();
                for (size_t i = 0; i < want_len; i++) {
                    if (out64[i] != 0)
                        __builtin_trap();
                }
            }
        }
        break;
    }
    }
    return 0;
}
