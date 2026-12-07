#include "se_atecc.h"

#include <stdio.h>
#include <string.h>

#include "atecc.h"
#include "hw/rng.h"
#include "hw/storage.h"
#include "hw/zeroize.h"
#include "hmac.h"
#include "se_secret_store.h"
#include "sha2.h"

#define PAIR_NAME "atecc_pair"
#define INIT_JOURNAL_NAME "atecc_init"

int atc_store_pair(const uint8_t pair[32])
{
    return se_secret_store_write(PAIR_NAME, pair, 32);
}

void atc_read_key(const uint8_t pair[32], uint8_t out[32])
{
    hmac_sha256(pair, 32, (const uint8_t *)"ironbond/atecc-read/v1", 22, out);
}

void atc_bootstrap_key(const uint8_t pair[32], uint8_t out[32])
{
    hmac_sha256(pair, 32, (const uint8_t *)"ironbond/atecc-bootstrap/v1", 27, out);
}

se_rc_t atc_repair(const uint8_t reset_key[32], const uint8_t new_pair[32])
{
    uint8_t sn[9], rk[32];
    se_rc_t rc = SE_ERROR;
    atc_read_key(new_pair, rk);
    if (atecc_wake() == ATECC_OK) {
        if (atecc_read_sn(sn) == ATECC_OK) {
            atecc_rc_t r1 = atecc_write_enc(ATC_SLOT_PAIR, ATC_SLOT_RESET, reset_key, sn, new_pair);
            atecc_rc_t r2 = r1 == ATECC_OK ? atecc_write_enc(ATC_SLOT_READ, ATC_SLOT_RESET, reset_key, sn, rk) : r1;
            if (r2 == ATECC_OK && atc_store_pair(new_pair) == 0)
                rc = SE_OK;
            else if (r1 != ATECC_BUS_ERROR && r2 != ATECC_BUS_ERROR && r2 != ATECC_OK)
                rc = SE_BOUND;
        }
        atecc_sleep();
    }
    hw_zeroize(rk, sizeof(rk));
    return rc;
}

typedef struct {
    uint8_t sn[9];
    uint8_t pair[32];
    uint32_t count, match;  // counter 0 and the counter-match limit
    uint8_t max;            // our attempts budget, kept after the match value in slot 6
} session_t;

static void end(session_t *s)
{
    atecc_sleep();  // also drops the chip's authorization and TempKey
    hw_zeroize(s, sizeof(*s));
}

// Burn any hardware attempt surplus (match - count > max) caused by a power cut mid-refill.
// Uses unauthenticated Counter(Increment) with periodic sleep/wake to satisfy the 0.7 s min
// ATECC608B hardware watchdog, ensuring the chip immediately self-heals fail-closed on wake.
static se_rc_t burn_surplus(session_t *s)
{
    uint8_t steps = 0;
    while (s->max > 0 && s->match > s->max && s->count < s->match - s->max) {
        if (steps && (steps & 7u) == 0) {
            atecc_sleep();
            if (atecc_wake() != ATECC_OK)
                return SE_ERROR;
        }
        if (atecc_counter(1, 0, &s->count) != ATECC_OK)
            return SE_ERROR;
        steps++;
    }
    return SE_OK;
}

// Wake the chip, identify it, and read where the counter stands.
// When allow_torn_match is true (used ONLY by reset/provision recovery paths), a torn
// Slot 6 CountMatch write does not permanently brick recovery: match/max default to 0
// so refill() can rewrite Slot 6 once reset_key is verified.
static se_rc_t begin_ex(session_t *s, bool allow_torn_match)
{
    uint8_t m[32];
    memset(s, 0, sizeof(*s));
    if (se_secret_store_read(PAIR_NAME, s->pair, sizeof(s->pair)) != 0)
        return SE_ERROR;
    if (atecc_wake() != ATECC_OK || atecc_read_sn(s->sn) != ATECC_OK || atecc_counter(0, 0, &s->count) != ATECC_OK ||
        atecc_read32(ATECC_ZONE_DATA, atecc_slot_addr(ATC_SLOT_MATCH, 0), m) != ATECC_OK) {
        end(s);
        return SE_ERROR;
    }
    if (memcmp(m, m + 4, 4) != 0 || m[8] == 0) {
        if (!allow_torn_match) {
            end(s);
            return SE_ERROR;
        }
        s->match = s->count;
        s->max = 0;
        return SE_OK;
    }
    s->match = (uint32_t)m[0] | (uint32_t)m[1] << 8 | (uint32_t)m[2] << 16 | (uint32_t)m[3] << 24;
    s->max = m[8];
    if (!allow_torn_match && burn_surplus(s) != SE_OK) {
        end(s);
        return SE_ERROR;
    }
    return SE_OK;
}

static se_rc_t begin(session_t *s) { return begin_ex(s, false); }
static se_rc_t begin_recovery(session_t *s) { return begin_ex(s, true); }

static uint8_t left_of(const session_t *s)
{
    uint32_t left = s->match > s->count ? s->match - s->count : 0;
    return (uint8_t)(left > s->max ? s->max : left);
}

// Verified on real ATECC608B silicon: CheckMac on a LimitedUse slot (slot 3)
// atomically increments Counter 0 by 1 in hardware on both match and miscompare,
// and refuses once Counter 0 >= CountMatch (slot 6). Do not call atecc_counter(1)
// beforehand (that would double-charge attempts).
static se_rc_t authorize(session_t *s, const uint8_t proof[32])
{
    if (left_of(s) == 0)
        return SE_LOCKED;
    atecc_rc_t rc = atecc_checkmac(ATC_SLOT_PROOF, proof, s->sn);
    if (atecc_counter(0, 0, &s->count) != ATECC_OK) {
        // Conservatively account for the CheckMac increment so callers never skip refill().
        if (s->count < UINT32_MAX)
            s->count++;
    }
    if (rc == ATECC_OK)
        return SE_OK;
    if (rc == ATECC_BUS_ERROR)
        return SE_ERROR;
    return left_of(s) ? SE_WRONG_PIN : SE_LOCKED;  // miscompare, or refused (limit reached)
}

static char atc_diag[20];
const char *atc_last_diag(void);
const char *atc_last_diag(void) { return atc_diag; }

// Raise CountMatch (slot 6) to the next multiple of 32 with room for max tries, then
// advance Counter 0 to (match - max). Writing Slot 6 first authenticates reset_key
// immediately and ensures Counter 0 never hits the existing CountMatch ceiling on real
// ATECC608B silicon; callers that provision a new PIN write Slot 3 (proof) AFTER refill()
// so a power cut mid-refill fails completely closed. Sleep/wake refreshes prevent the
// 1.3 s (0.7 s min) ATECC608B hardware watchdog from firing mid-loop.
static se_rc_t refill(session_t *s, uint8_t max, const uint8_t reset_key[32])
{
    uint32_t match = (s->count + max + 31u) / 32u * 32u;
    uint8_t v[32] = {0};
    snprintf(atc_diag, sizeof(atc_diag), "ref_calc");
    if (!atecc_calc_match(match, v))
        return SE_ERROR;
    v[8] = max;
    atecc_sleep();
    snprintf(atc_diag, sizeof(atc_diag), "ref_wk0");
    if (atecc_wake() != ATECC_OK)
        return SE_ERROR;
    snprintf(atc_diag, sizeof(atc_diag), "ref_wr");
    atecc_rc_t wrc = atecc_write_enc(ATC_SLOT_MATCH, ATC_SLOT_RESET, reset_key, s->sn, v);
    if (wrc != ATECC_OK) {
        snprintf(atc_diag, sizeof(atc_diag), "ref_wr_%d", (int)wrc);
        return wrc == ATECC_BUS_ERROR ? SE_ERROR : SE_BOUND;
    }
    s->match = match;
    s->max = max;
    uint8_t steps = 0;
    while (s->count < match - max) {
        if (steps && (steps & 7u) == 0) {
            atecc_sleep();
            snprintf(atc_diag, sizeof(atc_diag), "ref_wk_%u", (unsigned)steps);
            if (atecc_wake() != ATECC_OK)
                return SE_ERROR;
        }
        atecc_rc_t crc = atecc_counter(1, 0, &s->count);
        if (crc != ATECC_OK) {
            snprintf(atc_diag, sizeof(atc_diag), "ref_c_%u_%d", (unsigned)s->count, (int)crc);
            return SE_ERROR;
        }
        steps++;
    }
    return SE_OK;
}

// One-time factory initialization for an unlocked ATECC608B under real hardware
// device binding (RDP >= 1): writes Ironbond's Config Zone (docs/atecc608-config.md),
// verifies every byte by read-back, locks Config with hardware CRC-16, writes a fresh
// hardware-TRNG pairing key + bootstrap key, initializes Counter 0, and locks Data.
static se_rc_t atc_init_fresh_chip(void)
{
    static const uint8_t slot_cfg[32] = {
        0x80, 0x80,  // slot 0: unused
        0x80, 0x45,  // slot 1: pair_write (WriteKey=5, EncWrite)
        0x80, 0x45,  // slot 2: pair_read  (WriteKey=5, EncWrite)
        0xA0, 0x45,  // slot 3: PIN proof  (LimitedUse, WriteKey=5)
        0xC2, 0x41,  // slot 4: secret     (EncRead ReadKey=2, EncWrite WriteKey=1)
        0x80, 0x45,  // slot 5: reset_key  (WriteKey=5, self-authenticated)
        0x00, 0x45,  // slot 6: match+max  (cleartext read, EncWrite WriteKey=5)
        0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80,
        0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80,  // slots 7..15: unused
    };
    static const uint8_t key_cfg[32] = {
        0x1C, 0x00,  // slot 0
        0x5C, 0x00,  // slot 1: ReqRandom
        0xDC, 0x03,  // slot 2: ReqRandom + ReqAuth(AuthKey=3)
        0x5C, 0x00,  // slot 3
        0x5C, 0x00,  // slot 4
        0x5C, 0x00,  // slot 5
        0x5C, 0x00,  // slot 6
        0x1C, 0x00, 0x1C, 0x00, 0x1C, 0x00, 0x1C, 0x00, 0x1C, 0x00,
        0x1C, 0x00, 0x1C, 0x00, 0x1C, 0x00, 0x1C, 0x00,  // slots 7..15
    };
    static const uint8_t ctr_init[8] = {0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00};

    uint8_t cfg[128], rb[128], sn[9], seed[41], pair[32], rk[32], boot[32], zero[32], mslot[32];
    se_rc_t rc = SE_ERROR;
    memset(zero, 0, sizeof(zero));
    memset(mslot, 0, sizeof(mslot));

    if (atecc_wake() != ATECC_OK)
        return SE_ERROR;
    for (uint8_t blk = 0; blk < 4u; blk++) {
        if (atecc_read32(ATECC_ZONE_CONFIG, (uint16_t)(blk << 3), cfg + blk * 32u) != ATECC_OK)
            goto out;
    }
    bool cfg_locked = (cfg[87] == 0x00u);
    bool data_locked = (cfg[86] == 0x00u);
    if (data_locked)  // Data Zone already locked: handled by caller via journal/repair
        goto out;

    memcpy(sn, cfg, 4);
    memcpy(sn + 4, cfg + 8, 5);

    // Load or durably journal the pairing key BEFORE any irreversible lock command so a
    // power cut after Lock(Config) or Lock(Data) can always resume without losing Slot 5.
    // Fail closed if the journal exists but is corrupt/unreadable (never overwrite it).
    int jr = se_secret_store_read(INIT_JOURNAL_NAME, pair, sizeof(pair));
    if (jr == SE_SECRET_NOT_FOUND) {
        hw_rng_fill(seed, 32);
        memcpy(seed + 32, sn, 9);
        sha256_Raw(seed, sizeof(seed), pair);
        if (se_secret_store_write(INIT_JOURNAL_NAME, pair, sizeof(pair)) != 0 ||
            se_secret_store_read(INIT_JOURNAL_NAME, rk, sizeof(rk)) != 0 ||
            memcmp(pair, rk, sizeof(pair)) != 0)
            goto out;
    } else if (jr != SE_SECRET_OK) {
        goto out;
    }

    if (!cfg_locked) {
        if (cfg[87] != 0x55u || cfg[86] != 0x55u)
            goto out;
        cfg[16] = 0xC0u;
        cfg[17] = 0x00u;
        cfg[18] = 0x61u;  // CountMatchEnable=1, CountMatchKey=6
        cfg[19] = 0x00u;
        memcpy(cfg + 20, slot_cfg, 32);
        memcpy(cfg + 52, ctr_init, 8);
        memcpy(cfg + 60, ctr_init, 8);
        memset(cfg + 68, 0, 16);
        cfg[88] = 0xFFu;
        cfg[89] = 0xFFu;
        memset(cfg + 90, 0, 6);
        memcpy(cfg + 96, key_cfg, 32);

        uint8_t cfg_steps = 0;
        for (uint16_t w = 4u; w < 32u; w++) {
            if (w == 21u)  // bytes 84..87 are read-only lock bytes
                continue;
            if (cfg_steps && (cfg_steps & 7u) == 0) {
                atecc_sleep();
                if (atecc_wake() != ATECC_OK)
                    goto out;
            }
            if (atecc_command(ATECC_OP_WRITE, ATECC_ZONE_CONFIG, w, cfg + w * 4u, 4, NULL, NULL) != ATECC_OK)
                goto out;
            cfg_steps++;
        }
        atecc_sleep();
        if (atecc_wake() != ATECC_OK)
            goto out;
        for (uint8_t blk = 0; blk < 4u; blk++) {
            if (atecc_read32(ATECC_ZONE_CONFIG, (uint16_t)(blk << 3), rb + blk * 32u) != ATECC_OK)
                goto out;
        }
        if (memcmp(rb + 16, cfg + 16, 68) != 0 || memcmp(rb + 88, cfg + 88, 40) != 0)
            goto out;

        // Lock Config Zone with full 128-byte CRC-16 check (0x17 = Lock, p1 = 0x00 = Config + CRC).
        uint16_t crc = atecc_crc(rb, 128);
        if (atecc_command(0x17u, 0x00u, crc, NULL, 0, NULL, NULL) != ATECC_OK)
            goto out;
        atecc_sleep();
        if (atecc_wake() != ATECC_OK)
            goto out;
    } else {
        // Resuming a Config-locked/Data-unlocked chip: verify immutable Config policy matches Ironbond.
        static const uint8_t expected_hdr[4] = {0xC0u, 0x00u, 0x61u, 0x00u};
        static const uint8_t zeros[16] = {0};
        if (memcmp(cfg + 16, expected_hdr, 4) != 0 || memcmp(cfg + 20, slot_cfg, 32) != 0 ||
            memcmp(cfg + 68, zeros, 16) != 0 || cfg[88] != 0xFFu || cfg[89] != 0xFFu ||
            memcmp(cfg + 90, zeros, 6) != 0 || memcmp(cfg + 96, key_cfg, 32) != 0)
            goto out;
    }

    atc_read_key(pair, rk);
    atc_bootstrap_key(pair, boot);
    if (!atecc_calc_match(32u, mslot))
        goto out;
    mslot[8] = 10u;

    if (atecc_command(ATECC_OP_WRITE, ATECC_ZONE_DATA | ATECC_ZONE_32, atecc_slot_addr(ATC_SLOT_PAIR, 0), pair, 32,
                      NULL, NULL) != ATECC_OK ||
        atecc_command(ATECC_OP_WRITE, ATECC_ZONE_DATA | ATECC_ZONE_32, atecc_slot_addr(ATC_SLOT_READ, 0), rk, 32, NULL,
                      NULL) != ATECC_OK ||
        atecc_command(ATECC_OP_WRITE, ATECC_ZONE_DATA | ATECC_ZONE_32, atecc_slot_addr(ATC_SLOT_PROOF, 0), zero, 32,
                      NULL, NULL) != ATECC_OK ||
        atecc_command(ATECC_OP_WRITE, ATECC_ZONE_DATA | ATECC_ZONE_32, atecc_slot_addr(ATC_SLOT_SECRET, 0), zero, 32,
                      NULL, NULL) != ATECC_OK ||
        atecc_command(ATECC_OP_WRITE, ATECC_ZONE_DATA | ATECC_ZONE_32, atecc_slot_addr(ATC_SLOT_RESET, 0), boot, 32,
                      NULL, NULL) != ATECC_OK ||
        atecc_command(ATECC_OP_WRITE, ATECC_ZONE_DATA | ATECC_ZONE_32, atecc_slot_addr(ATC_SLOT_MATCH, 0), mslot, 32,
                      NULL, NULL) != ATECC_OK)
        goto out;

    uint32_t cnt = 0;
    if (atecc_counter(0, 0, &cnt) != ATECC_OK)
        goto out;
    uint8_t init_steps = 0;
    while (cnt < 22u) {
        if ((init_steps & 7u) == 0) {
            atecc_sleep();
            if (atecc_wake() != ATECC_OK)
                goto out;
        }
        if (atecc_counter(1, 0, &cnt) != ATECC_OK)
            goto out;
        init_steps++;
    }

    // Lock Data Zone (0x17 = Lock, p1 = 0x81 = Data, no CRC).
    if (atecc_command(0x17u, 0x81u, 0x0000u, NULL, 0, NULL, NULL) != ATECC_OK)
        goto out;
    if (atecc_read32(ATECC_ZONE_CONFIG, 2u << 3, rb) != ATECC_OK || rb[23] != 0x00u || rb[22] != 0x00u)
        goto out;
    if (atc_store_pair(pair) == 0) {
        hw_storage_erase(INIT_JOURNAL_NAME);
        rc = SE_OK;
    }
out:
    atecc_sleep();
    hw_zeroize(seed, sizeof(seed));
    hw_zeroize(pair, sizeof(pair));
    hw_zeroize(rk, sizeof(rk));
    hw_zeroize(boot, sizeof(boot));
    return rc;
}

// Ensure atecc_pair is present in MCU flashstore under real hardware binding (RDP >= 1):
// - Fails closed if PAIR_NAME or INIT_JOURNAL_NAME is corrupt/unreadable (never treats storage error as fresh).
// - Factory-unlocked or Config-locked/Data-unlocked chip: sets *out_fresh_unlocked = true on preflight (!allow_lock),
//   resumes/completes initialization on provision using the durable INIT_JOURNAL_NAME record.
// - Already-locked chip with a surviving INIT_JOURNAL_NAME (power cut right after Lock(Data)):
//   promotes journaled pair into atecc_pair so Slot 5 bootstrap key is never lost.
// - Already-locked chip after MCU mass-erase/reflash: re-pairs via reset_key (atc_repair).
static se_rc_t atc_ensure_paired(const uint8_t reset_key[32], bool allow_lock, bool *out_fresh_unlocked)
{
    uint8_t pair[32], cfg2[32], mix[64];
    if (out_fresh_unlocked)
        *out_fresh_unlocked = false;
    int sr = se_secret_store_read(PAIR_NAME, pair, sizeof(pair));
    hw_zeroize(pair, sizeof(pair));
    if (sr == SE_SECRET_OK)
        return SE_OK;
    if (sr != SE_SECRET_NOT_FOUND)
        return SE_ERROR;  // corrupt or unreadable pairing record: fail closed
    if (!hw_device_bind_is_hardware())
        return SE_ERROR;

    if (atecc_wake() != ATECC_OK)
        return SE_ERROR;
    atecc_rc_t r = atecc_read32(ATECC_ZONE_CONFIG, 2u << 3, cfg2);
    atecc_sleep();
    if (r != ATECC_OK)
        return SE_ERROR;

    bool cfg_locked = (cfg2[23] == 0x00u);
    bool data_locked = (cfg2[22] == 0x00u);
    if (!data_locked && (cfg2[22] == 0x55u) && (cfg_locked || cfg2[23] == 0x55u)) {
        if (!allow_lock) {
            if (out_fresh_unlocked)
                *out_fresh_unlocked = true;
            return SE_OK;
        }
        return atc_init_fresh_chip();
    }
    if (!cfg_locked || !data_locked)
        return SE_ERROR;

    // Recover if power cut happened right after Lock(Data) before atc_store_pair() ran.
    int jr = se_secret_store_read(INIT_JOURNAL_NAME, pair, sizeof(pair));
    if (jr == SE_SECRET_OK) {
        se_rc_t jrc = atc_store_pair(pair) == 0 ? SE_OK : SE_ERROR;
        if (jrc == SE_OK)
            hw_storage_erase(INIT_JOURNAL_NAME);
        hw_zeroize(pair, sizeof(pair));
        return jrc;
    }
    hw_zeroize(pair, sizeof(pair));
    if (jr != SE_SECRET_NOT_FOUND)
        return SE_ERROR;  // corrupt journal: fail closed

    hw_rng_fill(mix, 32);
    if (atecc_wake() != ATECC_OK) {
        hw_zeroize(mix, sizeof(mix));
        return SE_ERROR;
    }
    atecc_rc_t rr = atecc_random(mix + 32);
    atecc_sleep();
    if (rr != ATECC_OK) {
        hw_zeroize(mix, sizeof(mix));
        return SE_ERROR;
    }
    sha256_Raw(mix, sizeof(mix), pair);
    se_rc_t rc = atc_repair(reset_key, pair);
    hw_zeroize(mix, sizeof(mix));
    hw_zeroize(pair, sizeof(pair));
    return rc;
}

se_rc_t atc_check_reset(const uint8_t reset_key[32])
{
    session_t s;
    uint8_t boot[32];
    bool fresh_unlocked = false;
    se_rc_t prc = atc_ensure_paired(reset_key, false, &fresh_unlocked);
    if (prc != SE_OK)
        return prc;
    // Skip Slot 5 verification ONLY when atc_ensure_paired explicitly confirmed Data Zone is unlocked (0x55).
    if (fresh_unlocked)
        return SE_OK;
    se_rc_t rc = begin_recovery(&s);
    if (rc != SE_OK)
        return rc;
    atc_bootstrap_key(s.pair, boot);
    // Idempotent check: writing the matching key back to slot 5 leaves slot 5,
    // the secret, proof, and counter unchanged, and distinguishes bus errors from SE_BOUND.
    atecc_rc_t r1 = atecc_write_enc(ATC_SLOT_RESET, ATC_SLOT_RESET, reset_key, s.sn, reset_key);
    if (r1 == ATECC_OK) {
        rc = SE_OK;
    } else if (r1 == ATECC_BUS_ERROR) {
        rc = SE_ERROR;
    } else {
        atecc_rc_t r2 = atecc_write_enc(ATC_SLOT_RESET, ATC_SLOT_RESET, boot, s.sn, boot);
        rc = r2 == ATECC_OK ? SE_OK : r2 == ATECC_BUS_ERROR ? SE_ERROR : SE_BOUND;
    }
    hw_zeroize(boot, sizeof(boot));
    end(&s);
    return rc;
}

se_rc_t atc_provision(const uint8_t proof[32], uint8_t max_attempts, const uint8_t reset_key[32], uint8_t secret[32])
{
    session_t s;
    uint8_t mix[64];
    hw_zeroize(secret, 32);
    snprintf(atc_diag, sizeof(atc_diag), "args");
    if (max_attempts == 0 || max_attempts > 100)
        return SE_ERROR;
    snprintf(atc_diag, sizeof(atc_diag), "pair");
    se_rc_t prc = atc_ensure_paired(reset_key, true, NULL);
    if (prc != SE_OK)
        return prc;
    snprintf(atc_diag, sizeof(atc_diag), "begin");
    se_rc_t rc = begin_recovery(&s);
    if (rc != SE_OK)
        return rc;
    // Bind (or confirm) the reset key: slot 5 is written with its current value,
    // which is ours if we set this chip up before, or the per-device bootstrap key
    // written during initial factory setup (must happen in a trusted environment,
    // since factory slot writes before locking are plaintext on I2C). Using a
    // derived bootstrap key instead of zeros prevents a later observer from
    // knowing the slot-5 write key without having captured initial factory setup.
    uint8_t boot[32];
    atc_bootstrap_key(s.pair, boot);
    snprintf(atc_diag, sizeof(atc_diag), "bind");
    atecc_rc_t r1 = atecc_write_enc(ATC_SLOT_RESET, ATC_SLOT_RESET, reset_key, s.sn, reset_key);
    se_rc_t bind_rc;
    if (r1 == ATECC_OK) {
        bind_rc = SE_OK;
    } else if (r1 == ATECC_BUS_ERROR) {
        bind_rc = SE_ERROR;  // transient I2C bus error must never be misclassified as SE_BOUND
    } else {
        atecc_rc_t r2 = atecc_write_enc(ATC_SLOT_RESET, ATC_SLOT_RESET, boot, s.sn, reset_key);
        bind_rc = r2 == ATECC_OK ? SE_OK : r2 == ATECC_BUS_ERROR ? SE_ERROR : SE_BOUND;
    }
    hw_zeroize(boot, sizeof(boot));
    if (bind_rc != SE_OK) {
        rc = bind_rc;
        goto out;
    }
    // Secret: SHA-256(MCU TRNG || chip TRNG); either one being good is enough.
    hw_rng_fill(mix, 32);
    snprintf(atc_diag, sizeof(atc_diag), "rnd");
    if (atecc_random(mix + 32) != ATECC_OK) {
        rc = SE_ERROR;
        goto out;
    }
    sha256_Raw(mix, sizeof(mix), secret);
    snprintf(atc_diag, sizeof(atc_diag), "sec");
    if (atecc_write_enc(ATC_SLOT_SECRET, ATC_SLOT_PAIR, s.pair, s.sn, secret) != ATECC_OK) {
        rc = SE_ERROR;
        goto out;
    }
    // Refill CountMatch + advance Counter 0 BEFORE writing the new PIN proof (Slot 3)
    // so a power cut mid-refill never leaves the new proof active with > max_attempts.
    snprintf(atc_diag, sizeof(atc_diag), "refill");
    rc = refill(&s, max_attempts, reset_key);  // also lifts a lockout
    if (rc != SE_OK)
        goto out;
    atecc_sleep();
    snprintf(atc_diag, sizeof(atc_diag), "prf_wk");
    if (atecc_wake() != ATECC_OK) {
        rc = SE_ERROR;
        goto out;
    }
    snprintf(atc_diag, sizeof(atc_diag), "prf");
    if (atecc_write_enc(ATC_SLOT_PROOF, ATC_SLOT_RESET, reset_key, s.sn, proof) != ATECC_OK) {
        rc = SE_ERROR;
        goto out;
    }
    atc_diag[0] = '\0';
out:
    end(&s);
    hw_zeroize(mix, sizeof(mix));
    if (rc != SE_OK)
        hw_zeroize(secret, 32);
    return rc;
}

se_rc_t atc_release(const uint8_t proof[32], uint8_t secret[32], uint8_t *attempts_left)
{
    session_t s;
    uint8_t left = 0;
    hw_zeroize(secret, 32);
    se_rc_t rc = begin(&s);
    if (rc == SE_OK) {
        rc = authorize(&s, proof);
        if (rc == SE_OK) {
            uint8_t rk[32];
            atc_read_key(s.pair, rk);
            if (atecc_read_enc(ATC_SLOT_SECRET, ATC_SLOT_READ, rk, s.sn, secret) != ATECC_OK)
                rc = SE_ERROR;
            hw_zeroize(rk, sizeof(rk));
        }
        uint8_t any = 0;
        for (int i = 0; i < 32; i++)
            any |= secret[i];
        if (rc == SE_OK && !any)
            rc = SE_LOCKED;  // wiped (atc_wipe zeroes the slot)
        left = left_of(&s);
        end(&s);
    }
    if (rc != SE_OK)
        hw_zeroize(secret, 32);
    if (attempts_left)
        *attempts_left = left;
    return rc;
}

se_rc_t atc_refill(const uint8_t reset_key[32])
{
    session_t s;
    se_rc_t rc = begin(&s);
    if (rc != SE_OK)
        return rc;
    rc = refill(&s, s.max, reset_key);
    end(&s);
    return rc;
}

se_rc_t atc_attempts_left(uint8_t *left)
{
    session_t s;
    se_rc_t rc = begin(&s);
    if (rc == SE_OK) {
        *left = left_of(&s);
        end(&s);
    }
    return rc;
}

se_rc_t atc_wipe(void)
{
    // Overwrite the secret with the pairing key (no PIN needed: it can only destroy).
    // Use begin_recovery() so a torn Slot 6 or Counter 0 never blocks a lockout wipe.
    static const uint8_t zero[32];
    session_t s;
    se_rc_t rc = begin_recovery(&s);
    if (rc != SE_OK)
        return rc;
    rc = atecc_write_enc(ATC_SLOT_SECRET, ATC_SLOT_PAIR, s.pair, s.sn, zero) == ATECC_OK ? SE_OK : SE_ERROR;
    end(&s);
    return rc;
}

se_rc_t atc_rebind(const uint8_t old_reset_key[32], const uint8_t new_reset_key[32])
{
    // Atomically rotate Slot 5 (ATC_SLOT_RESET) directly from old_reset_key to
    // new_reset_key in one encrypted write. Never rests at atc_bootstrap_key(pair),
    // so an SWD mass erase can always recover via either the old or new 24 words.
    session_t s;
    se_rc_t rc = begin_recovery(&s);
    if (rc != SE_OK)
        return rc;
    atecc_rc_t wr = atecc_write_enc(ATC_SLOT_RESET, ATC_SLOT_RESET, old_reset_key, s.sn, new_reset_key);
    if (wr == ATECC_OK)
        rc = SE_OK;
    else if (wr == ATECC_BUS_ERROR)
        rc = SE_ERROR;
    else
        rc = SE_BOUND;
    end(&s);
    return rc;
}

se_bind_state_t atc_bind_state(void)
{
    uint8_t cfg2[32] = {0};
    if (atecc_wake() != ATECC_OK)
        return SE_BIND_UNKNOWN;
    atecc_rc_t r = atecc_read32(ATECC_ZONE_CONFIG, 2u << 3, cfg2);
    atecc_sleep();
    if (r != ATECC_OK)
        return SE_BIND_UNKNOWN;
    if (cfg2[22] == 0x55u)
        return SE_BIND_FRESH;
    if (cfg2[22] != 0x00u)
        return SE_BIND_UNKNOWN;
    // Data Zone is locked (0x00). If atecc_pair is stored on this MCU and Slot 5
    // still holds the unbound per-device bootstrap key (no seed reset_key bound yet),
    // report SE_BIND_FRESH so NEW SEED works cleanly (e.g. after a freshly paired chip
    // or interrupted first setup before Slot 5 was bound).
    uint8_t pair[32], boot[32], sn[9];
    int sr = se_secret_store_read(PAIR_NAME, pair, sizeof(pair));
    if (sr == SE_SECRET_NOT_FOUND)
        sr = se_secret_store_read(INIT_JOURNAL_NAME, pair, sizeof(pair));
    if (sr == SE_SECRET_NOT_FOUND) {
        hw_zeroize(pair, sizeof(pair));
        return SE_BIND_BOUND;
    }
    if (sr != SE_SECRET_OK) {
        hw_zeroize(pair, sizeof(pair));
        return SE_BIND_UNKNOWN;
    }
    atc_bootstrap_key(pair, boot);
    hw_zeroize(pair, sizeof(pair));
    se_bind_state_t st = SE_BIND_UNKNOWN;
    if (atecc_wake() == ATECC_OK) {
        if (atecc_read_sn(sn) == ATECC_OK) {
            atecc_rc_t wr = atecc_write_enc(ATC_SLOT_RESET, ATC_SLOT_RESET, boot, sn, boot);
            st = (wr == ATECC_OK) ? SE_BIND_FRESH : (wr == ATECC_BUS_ERROR ? SE_BIND_UNKNOWN : SE_BIND_BOUND);
        }
        atecc_sleep();
    }
    hw_zeroize(boot, sizeof(boot));
    return st;
}

int atc_selftest_ro(char *out, size_t cap)
{
    if (atecc_wake() != ATECC_OK) {
        snprintf(out, cap, "608B:wake_err");
        return -1;
    }
    uint8_t sn[9] = {0}, cfg2[32] = {0}, rnd[32] = {0};
    atecc_rc_t r1 = atecc_read_sn(sn);
    atecc_rc_t r2 = atecc_read32(ATECC_ZONE_CONFIG, 2u << 3, cfg2);  // bytes 64..95: [22]=LockValue, [23]=LockConfig
    atecc_rc_t r3 = atecc_random(rnd);
    atecc_sleep();
    if (r1 != ATECC_OK || r2 != ATECC_OK || r3 != ATECC_OK) {
        hw_zeroize(rnd, sizeof(rnd));
        snprintf(out, cap, "608B:err(%d,%d,%d)", (int)r1, (int)r2, (int)r3);
        return -1;
    }
    // Unlocked ATECC608 returns 0xFF 0xFF 0x00 0x00... fixed pattern for Random per datasheet.
    bool unlocked_pat = (rnd[0] == 0xFF && rnd[1] == 0xFF && rnd[2] == 0x00 && rnd[3] == 0x00);
    hw_zeroize(rnd, sizeof(rnd));
    snprintf(out, cap, "608B:ok(sn=%02x..%02x,lock=%02x/%02x,rng=%s)", sn[0], sn[8], cfg2[23], cfg2[22],
             unlocked_pat ? "prelock" : "trng");
    return 0;
}

se_rc_t atc_random(uint8_t *out, size_t len)
{
    if (!out || len == 0)
        return SE_ERROR;
    if (atecc_wake() != ATECC_OK)
        return SE_ERROR;
    uint8_t cfg2[32] = {0};
    if (atecc_read32(ATECC_ZONE_CONFIG, 2u << 3, cfg2) != ATECC_OK) {
        atecc_sleep();
        return SE_ERROR;
    }
    // Factory-unlocked ATECC608 (LockConfig != 0x00) outputs a fixed 0xFFFF0000...
    // test pattern from Random instead of real TRNG bytes until first PIN setup locks it.
    if (cfg2[23] != 0x00u) {
        atecc_sleep();
        return SE_NOT_READY;
    }
    se_rc_t rc = SE_OK;
    uint8_t blk[32];
    for (size_t off = 0; off < len;) {
        if (atecc_random(blk) != ATECC_OK) {
            rc = SE_ERROR;
            break;
        }
        size_t chunk = (len - off > sizeof(blk)) ? sizeof(blk) : (len - off);
        memcpy(out + off, blk, chunk);
        off += chunk;
    }
    hw_zeroize(blk, sizeof(blk));
    atecc_sleep();
    if (rc != SE_OK)
        hw_zeroize(out, len);
    return rc;
}
