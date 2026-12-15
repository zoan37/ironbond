// ============================================================================
// Ironbond STM32U585 Zero-Heap C11 Driver for IronSE-03 (Rev 3.6 Wave 10C)
// ============================================================================
// Pure C11, zero heap allocation, constant-time MAC verify, volatile zeroize.
// Works identically on:
//   - Bare-metal STM32U585CIU6 Cortex-M33 (via hardware SPI2 HAL callbacks)
//   - Cycle-accurate 5-wire Virtual SPI <-> Verilator IronSE-03 Co-Simulator
// ============================================================================
#ifndef SE_IRONSE03_H
#define SE_IRONSE03_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// IronSE-03 Status Codes (matching ironse03_vault_lockstep.v)
#define SE03_ST_OK         0x00u
#define SE03_ST_BAD_CMD    0x01u
#define SE03_ST_BAD_ARG    0x02u
#define SE03_ST_LOCKED     0x03u
#define SE03_ST_BAD_PIN    0x04u
#define SE03_ST_AUTH_FAIL  0x05u
#define SE03_ST_NO_SESSION 0x06u
#define SE03_ST_PUF_FAIL   0x07u
#define SE03_ST_EFUSE_ERR  0x08u
#define SE03_ST_TRNG_FAIL  0x09u
#define SE03_ST_NOT_READY  0x0Au
#define SE03_ST_TAMPERED   0xFFu

// Driver-level transport / protocol errors (negative)
#define SE03_OK            0
#define SE03_ERR_TIMEOUT  -1
#define SE03_ERR_CRC      -2
#define SE03_ERR_FRAMING  -3
#define SE03_ERR_MAC      -4
#define SE03_ERR_ARG      -5
#define SE03_ERR_STATUS   -6

// Counter modes for se03_pair_once()
#define SE03_MODE_PLFUSE   0x00u
#define SE03_MODE_EEPROM   0x01u
#define SE03_MODE_ANTIFUSE 0x02u

// 5-Wire Physical SPI Mode-0 HAL callbacks (SCK, MOSI, MISO, CS_N, IRQ_RESP_READY)
typedef struct {
    void *ctx;
    void (*cs_set)(void *ctx, bool cs_n_high);
    void (*spi_xfer)(void *ctx, const uint8_t *tx, uint8_t *rx, size_t len);
    bool (*irq_ready)(void *ctx);
    void (*get_random)(void *ctx, uint8_t *out, size_t len);
    uint32_t max_poll_iters;
} se03_hal_t;

typedef struct {
    se03_hal_t hal;
    uint8_t    pair_key[32];
    uint8_t    senc[32];
    uint8_t    smac[32];
    uint32_t   seq;
    bool       session_open;
    uint8_t    last_status;
    uint8_t    last_inner_status;
} se03_ctx_t;

typedef struct {
    char     magic[9];
    uint8_t  rev;
    bool     paired_lock;
    bool     puf_ok;
    bool     provisioned;
    bool     unlocked;
    bool     locked;
    bool     session_active;
    bool     vbat_por;
    bool     mode_eeprom;
    bool     mode_antifuse;
    bool     vbat_dirty;
    uint16_t active_F;
    uint16_t B;
    uint16_t fuses_remaining;
    uint8_t  attempts_left;
    uint8_t  ee_tries_avail;
    uint8_t  total_bch_err;
    uint8_t  helper_hash_prefix[8];
} se03_info_t;

typedef struct {
    uint8_t c0[48];
    uint8_t c1[48];
    uint8_t c2[48];
    uint8_t c3[31];
} se03_helper_t;

typedef struct {
    uint8_t blob0[36];
    uint8_t blob1[32];
    uint8_t blob2[32];
} se03_nvm_blob_t;

void se03_init(se03_ctx_t *se, const se03_hal_t *hal);
void se03_zeroize(se03_ctx_t *se);

int  se03_raw_cmd(se03_ctx_t *se, uint8_t op, const uint8_t *arg, uint8_t arg_len,
                  uint8_t *resp_out, uint8_t *resp_len_out);

int  se03_info(se03_ctx_t *se, se03_info_t *out);
int  se03_random(se03_ctx_t *se, uint8_t out32[32]);
int  se03_factory_puf_enroll(se03_ctx_t *se, uint16_t margin_thresh, se03_helper_t *helper_out);
int  se03_pair_once(se03_ctx_t *se, uint8_t mode, uint8_t pair_key_out[32]);
int  se03_load_helper(se03_ctx_t *se, const se03_helper_t *helper, uint8_t *corrected_flips_out);

int  se03_open_session(se03_ctx_t *se, const uint8_t pair_key[32]);
int  se03_enc_cmd(se03_ctx_t *se, uint8_t inner_op, const uint8_t pt36[36],
                  uint8_t *inner_st_out, uint8_t rpt36[36]);

int  se03_provision(se03_ctx_t *se, const uint8_t pin32[32]);
int  se03_release(se03_ctx_t *se, const uint8_t pin32[32]);
int  se03_hmac_derive(se03_ctx_t *se, const uint8_t chal32[32], uint8_t out32[32]);
int  se03_lock(se03_ctx_t *se);
int  se03_wipe(se03_ctx_t *se);
int  se03_nvm_export(se03_ctx_t *se, se03_nvm_blob_t *blob_out);
int  se03_nvm_import(se03_ctx_t *se, const se03_nvm_blob_t *blob);

// Utility exposed for co-sim cross-checking
void se03_hmac_sha256(const uint8_t key[32], const uint8_t *msg, size_t msg_len, uint8_t out[32]);
uint8_t se03_crc8(const uint8_t *data, size_t len);

#ifdef __cplusplus
}
#endif

#endif // SE_IRONSE03_H
