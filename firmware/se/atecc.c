#include "atecc.h"

#include <string.h>

#include "hw/i2c.h"
#include "hw/rng.h"
#include "hw/time.h"
#include "hw/zeroize.h"
#include "sha2.h"

#define WORD_RESET 0x00
#define WORD_SLEEP 0x01
#define WORD_COMMAND 0x03
#define POLL_MAX_MS 120  // longest 608 command (Write, Counter) is well under this
#define MAX_RESP 35      // count + 32 bytes + CRC

uint16_t atecc_crc(const uint8_t *data, size_t len)
{
    uint16_t crc = 0;
    for (size_t i = 0; i < len; i++)
        for (uint8_t bit = 1; bit; bit = (uint8_t)(bit << 1)) {
            bool in = (data[i] & bit) != 0, top = (crc >> 15) != 0;
            crc = (uint16_t)(crc << 1);
            if (in != top)
                crc ^= 0x8005;
        }
    return crc;
}

static bool crc_ok(const uint8_t *frame, size_t len)
{
    uint16_t c = atecc_crc(frame, len - 2);
    return frame[len - 2] == (uint8_t)c && frame[len - 1] == (uint8_t)(c >> 8);
}

// Response: count byte (count includes itself and the CRC), then the rest. Read the
// count first, then the remainder, as the chip's I/O buffer allows.
static atecc_rc_t receive(uint8_t *frame, uint8_t *len)
{
    uint32_t t0 = hw_millis();
    while (hw_i2c_read(HW_I2C_SE2, ATECC_ADDR, frame, 1) != 0) {  // NACK while executing
        if (hw_millis() - t0 > POLL_MAX_MS)
            return ATECC_BUS_ERROR;
        hw_delay_ms(1);
    }
    if (frame[0] < 4 || frame[0] > MAX_RESP || hw_i2c_read(HW_I2C_SE2, ATECC_ADDR, frame + 1, frame[0] - 1u) != 0 ||
        !crc_ok(frame, frame[0]))
        return ATECC_BUS_ERROR;
    *len = frame[0];
    return ATECC_OK;
}

atecc_rc_t atecc_wake(void)
{
    // SDA low for >60 us: a write to address 0 at 100 kHz (the SE bus runs at 100 kHz).
    // It is not acknowledged; that's expected.
    static const uint8_t zero = 0;
    (void)hw_i2c_write(HW_I2C_SE2, 0x00, &zero, 1);
    hw_delay_ms(2);  // tWHI 1.5 ms
    uint8_t frame[MAX_RESP], len;
    if (receive(frame, &len) != ATECC_OK || len != 4 || frame[1] != 0x11)
        return ATECC_BUS_ERROR;
    return ATECC_OK;
}

void atecc_sleep(void)
{
    static const uint8_t w = WORD_SLEEP;
    (void)hw_i2c_write(HW_I2C_SE2, ATECC_ADDR, &w, 1);
}

atecc_rc_t atecc_command(uint8_t op, uint8_t p1, uint16_t p2, const uint8_t *data, uint8_t data_len, uint8_t *resp,
                         uint8_t *resp_len)
{
    uint8_t pkt[1 + 7 + 96], frame[MAX_RESP], len;
    if (data_len > 96)
        return ATECC_EXEC_ERROR;
    pkt[0] = WORD_COMMAND;
    pkt[1] = (uint8_t)(7 + data_len);
    pkt[2] = op, pkt[3] = p1, pkt[4] = (uint8_t)p2, pkt[5] = (uint8_t)(p2 >> 8);
    if (data_len)
        memcpy(pkt + 6, data, data_len);
    uint16_t c = atecc_crc(pkt + 1, 5u + data_len);
    pkt[6 + data_len] = (uint8_t)c, pkt[7 + data_len] = (uint8_t)(c >> 8);
    atecc_rc_t rc = ATECC_BUS_ERROR;
    if (hw_i2c_write(HW_I2C_SE2, ATECC_ADDR, pkt, 8u + data_len) == 0 && receive(frame, &len) == ATECC_OK) {
        uint8_t n = (uint8_t)(len - 3);
        if (n == 1 && (!resp_len || *resp_len != 1)) {  // a status byte (no data payload)
            if (resp_len)
                *resp_len = 0;  // callers expecting data bytes must not mistake a status 0x00 for data
            rc = frame[1] == 0x00 ? ATECC_OK : frame[1] == 0x01 ? ATECC_MISCOMPARE : ATECC_EXEC_ERROR;
        } else if (resp && resp_len && n <= *resp_len) {
            memcpy(resp, frame + 1, n);
            *resp_len = n;
            rc = ATECC_OK;
        } else
            rc = ATECC_EXEC_ERROR;
    }
    hw_zeroize(pkt, sizeof(pkt));
    hw_zeroize(frame, sizeof(frame));
    return rc;
}

static atecc_rc_t command_n(uint8_t op, uint8_t p1, uint16_t p2, const uint8_t *data, uint8_t data_len, uint8_t *out,
                            uint8_t want)
{
    uint8_t n = want;
    atecc_rc_t rc = atecc_command(op, p1, p2, data, data_len, out, &n);
    return rc == ATECC_OK && n != want ? ATECC_EXEC_ERROR : rc;
}

atecc_rc_t atecc_read32(uint8_t zone, uint16_t addr, uint8_t out[32])
{
    return command_n(ATECC_OP_READ, zone | ATECC_ZONE_32, addr, NULL, 0, out, 32);
}

atecc_rc_t atecc_read_sn(uint8_t sn[9])
{
    uint8_t cfg[32];
    atecc_rc_t rc = atecc_read32(ATECC_ZONE_CONFIG, 0, cfg);  // config block 0: SN[0:3] at 0, SN[4:8] at 8
    if (rc == ATECC_OK) {
        memcpy(sn, cfg, 4);
        memcpy(sn + 4, cfg + 8, 5);
    }
    return rc;
}

atecc_rc_t atecc_random(uint8_t out[32])
{
    return command_n(ATECC_OP_RANDOM, 0, 0, NULL, 0, out, 32);
}

atecc_rc_t atecc_counter(uint8_t mode, uint8_t id, uint32_t *value)
{
    uint8_t v[4];
    atecc_rc_t rc = command_n(ATECC_OP_COUNTER, mode, id, NULL, 0, v, 4);
    if (rc == ATECC_OK)
        *value = (uint32_t)v[0] | (uint32_t)v[1] << 8 | (uint32_t)v[2] << 16 | (uint32_t)v[3] << 24;
    return rc;
}

// ---- host-side arithmetic -------------------------------------------------------------------

void atecc_calc_nonce(const uint8_t rand_out[32], const uint8_t num_in[20], uint8_t tempkey[32])
{
    uint8_t m[32 + 20 + 3];
    memcpy(m, rand_out, 32);
    memcpy(m + 32, num_in, 20);
    m[52] = ATECC_OP_NONCE, m[53] = 0x00, m[54] = 0x00;
    sha256_Raw(m, sizeof(m), tempkey);
}

void atecc_calc_gendig(const uint8_t key[32], uint16_t slot, const uint8_t sn[9], uint8_t tempkey[32])
{
    uint8_t m[32 + 4 + 3 + 25 + 32] = {0};
    memcpy(m, key, 32);
    m[32] = ATECC_OP_GENDIG, m[33] = ATECC_ZONE_DATA, m[34] = (uint8_t)slot, m[35] = (uint8_t)(slot >> 8);
    m[36] = sn[8], m[37] = sn[0], m[38] = sn[1];
    memcpy(m + 64, tempkey, 32);
    sha256_Raw(m, sizeof(m), tempkey);
    hw_zeroize(m, sizeof(m));
}

void atecc_calc_checkmac(const uint8_t key[32], const uint8_t tempkey[32], const uint8_t other[13], const uint8_t sn[9],
                         uint8_t resp[32])
{
    uint8_t m[88] = {0};
    memcpy(m, key, 32);
    memcpy(m + 32, tempkey, 32);
    memcpy(m + 64, other, 4);  // 68..75: 8 bytes of OTP, zero unless mode bit 5
    memcpy(m + 76, other + 4, 3);
    m[79] = sn[8];
    memcpy(m + 80, other + 7, 4);
    m[84] = sn[0], m[85] = sn[1];
    memcpy(m + 86, other + 11, 2);
    sha256_Raw(m, sizeof(m), resp);
    hw_zeroize(m, sizeof(m));
}

void atecc_calc_write(const uint8_t tempkey[32], uint8_t zone, uint16_t addr, const uint8_t sn[9],
                      const uint8_t data[32], uint8_t enc[32], uint8_t mac[32])
{
    uint8_t m[32 + 4 + 3 + 25 + 32] = {0};
    for (int i = 0; i < 32; i++)
        enc[i] = data[i] ^ tempkey[i];
    memcpy(m, tempkey, 32);
    m[32] = ATECC_OP_WRITE, m[33] = zone, m[34] = (uint8_t)addr, m[35] = (uint8_t)(addr >> 8);
    m[36] = sn[8], m[37] = sn[0], m[38] = sn[1];
    memcpy(m + 64, data, 32);
    sha256_Raw(m, sizeof(m), mac);
    hw_zeroize(m, sizeof(m));
}

bool atecc_calc_match(uint32_t limit, uint8_t out[8])
{
    if (limit % 32 || limit > 2097151)
        return false;
    for (int i = 0; i < 4; i++)
        out[i] = out[i + 4] = (uint8_t)(limit >> (8 * i));
    return true;
}

// ---- authenticated operations -----------------------------------------------------------------

// Random nonce: the chip mixes our NumIn with its RNG; both sides derive TempKey.
static atecc_rc_t nonce(uint8_t tempkey[32])
{
    uint8_t num_in[20], rand_out[32];
    hw_rng_fill(num_in, sizeof(num_in));
    atecc_rc_t rc = command_n(ATECC_OP_NONCE, 0x00, 0, num_in, sizeof(num_in), rand_out, 32);
    if (rc == ATECC_OK)
        atecc_calc_nonce(rand_out, num_in, tempkey);
    return rc;
}

static const uint8_t OTHER[13] = {'c', 'l', 'e', 'a', 'r', 's', 'i', 'g', 'n', '/', 'p', 'i', 'n'};  // CheckMac OtherData

atecc_rc_t atecc_checkmac(uint8_t slot, const uint8_t key[32], const uint8_t sn[9])
{
    uint8_t tk[32], data[32 + 32 + 13] = {0};
    atecc_rc_t rc = nonce(tk);
    if (rc == ATECC_OK) {
        atecc_calc_checkmac(key, tk, OTHER, sn, data + 32);  // data: ClientChal (unused in mode 1) || resp || other
        memcpy(data + 64, OTHER, 13);
        rc = atecc_command(ATECC_OP_CHECKMAC, 0x01, slot, data, sizeof(data), NULL, NULL);
    }
    hw_zeroize(tk, sizeof(tk));
    hw_zeroize(data, sizeof(data));
    return rc;
}

static atecc_rc_t gendig(uint8_t key_slot, const uint8_t key[32], const uint8_t sn[9], uint8_t tk[32])
{
    atecc_rc_t rc = nonce(tk);
    if (rc == ATECC_OK)
        rc = atecc_command(ATECC_OP_GENDIG, ATECC_ZONE_DATA, key_slot, NULL, 0, NULL, NULL);
    if (rc == ATECC_OK)
        atecc_calc_gendig(key, key_slot, sn, tk);
    return rc;
}

atecc_rc_t atecc_read_enc(uint8_t slot, uint8_t read_key_slot, const uint8_t read_key[32], const uint8_t sn[9],
                          uint8_t out[32])
{
    uint8_t tk[32];
    atecc_rc_t rc = gendig(read_key_slot, read_key, sn, tk);
    if (rc == ATECC_OK)
        rc = atecc_read32(ATECC_ZONE_DATA, atecc_slot_addr(slot, 0), out);
    if (rc == ATECC_OK)
        for (int i = 0; i < 32; i++)
            out[i] ^= tk[i];
    else
        hw_zeroize(out, 32);
    hw_zeroize(tk, sizeof(tk));
    return rc;
}

atecc_rc_t atecc_write_enc(uint8_t slot, uint8_t write_key_slot, const uint8_t write_key[32], const uint8_t sn[9],
                           const uint8_t data[32])
{
    uint8_t tk[32], msg[64];
    uint16_t addr = atecc_slot_addr(slot, 0);
    atecc_rc_t rc = gendig(write_key_slot, write_key, sn, tk);
    if (rc == ATECC_OK) {
        atecc_calc_write(tk, ATECC_ZONE_DATA | ATECC_ZONE_32, addr, sn, data, msg, msg + 32);
        rc = atecc_command(ATECC_OP_WRITE, ATECC_ZONE_DATA | ATECC_ZONE_32, addr, msg, sizeof(msg), NULL, NULL);
    }
    hw_zeroize(tk, sizeof(tk));
    hw_zeroize(msg, sizeof(msg));
    return rc;
}
