// Minimal ATECC608 command layer (our own, like silent-PRNG; not cryptoauthlib).
//
// Only the commands the PIN scheme needs: Info, Read, Random, Nonce, GenDig,
// CheckMac, Write (encrypted), Counter. There is deliberately no Lock command:
// locking the config and data zones is permanent and is done once, by a separate
// bring-up tool, after the config has been checked on a spare chip.
//
// The atecc_calc_* functions are the host side of the chip's MAC/digest
// arithmetic. They are pure, and tested byte-for-byte against Microchip's
// cryptoauthlib (tools/gen_atecc_vectors.c), which is used only as that oracle.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define ATECC_ADDR 0x60

#define ATECC_OP_COUNTER 0x24
#define ATECC_OP_CHECKMAC 0x28
#define ATECC_OP_GENDIG 0x15
#define ATECC_OP_INFO 0x30
#define ATECC_OP_NONCE 0x16
#define ATECC_OP_RANDOM 0x1B
#define ATECC_OP_READ 0x02
#define ATECC_OP_WRITE 0x12

#define ATECC_ZONE_CONFIG 0x00
#define ATECC_ZONE_DATA 0x02
#define ATECC_ZONE_32 0x80  // 32-byte access

typedef enum {
    ATECC_OK = 0,
    ATECC_MISCOMPARE = 1,   // CheckMac: wrong response (status byte 0x01)
    ATECC_EXEC_ERROR = 2,   // the chip refused (status 0x0F, or a parse/ACL error)
    ATECC_BUS_ERROR = -1,   // no ACK, bad CRC, or timeout
} atecc_rc_t;

uint16_t atecc_crc(const uint8_t *data, size_t len);  // CRC-16 (poly 0x8005, LSB-first), sent little-endian
// Address of a 32-byte block in the data zone (Read/Write param2).
static inline uint16_t atecc_slot_addr(uint8_t slot, uint8_t block) { return (uint16_t)(slot << 3 | block << 8); }

atecc_rc_t atecc_wake(void);
void atecc_sleep(void);  // clears TempKey and any authorization
// Runs one command. resp gets the response payload (no count/CRC); *resp_len is in/out.
// A 1-byte status response is returned as the rc (0x00 OK, 0x01 miscompare, else error).
atecc_rc_t atecc_command(uint8_t op, uint8_t p1, uint16_t p2, const uint8_t *data, uint8_t data_len, uint8_t *resp,
                         uint8_t *resp_len);

atecc_rc_t atecc_read_sn(uint8_t sn[9]);
atecc_rc_t atecc_read32(uint8_t zone, uint16_t addr, uint8_t out[32]);
atecc_rc_t atecc_random(uint8_t out[32]);
atecc_rc_t atecc_counter(uint8_t mode, uint8_t id, uint32_t *value);  // mode 0 read, 1 increment

// ---- host-side arithmetic (pure) ----------------------------------------------------------

// Nonce mode 0 (random, seed update): TempKey = SHA256(RandOut || NumIn || 0x16 || 0x00 || 0x00).
void atecc_calc_nonce(const uint8_t rand_out[32], const uint8_t num_in[20], uint8_t tempkey[32]);
// GenDig over a data slot: TempKey = SHA256(key || 0x15 || 0x02 || slot (LE16) || SN8 || SN0..1 || 0^25 || TempKey).
void atecc_calc_gendig(const uint8_t key[32], uint16_t slot, const uint8_t sn[9], uint8_t tempkey[32]);
// CheckMac mode 0x01 (slot key, then TempKey from a random nonce): the response the chip expects.
void atecc_calc_checkmac(const uint8_t key[32], const uint8_t tempkey[32], const uint8_t other[13], const uint8_t sn[9],
                         uint8_t resp[32]);
// Encrypted Write: ciphertext = data XOR TempKey, and its input MAC.
void atecc_calc_write(const uint8_t tempkey[32], uint8_t zone, uint16_t addr, const uint8_t sn[9],
                      const uint8_t data[32], uint8_t enc[32], uint8_t mac[32]);
// Counter-match slot value: the 32-aligned limit, little-endian, written twice.
bool atecc_calc_match(uint32_t limit, uint8_t out[8]);

// ---- authenticated operations built from the above -------------------------------------

// Random nonce, then CheckMac against `slot` holding `key`. ATECC_OK = authorized.
atecc_rc_t atecc_checkmac(uint8_t slot, const uint8_t key[32], const uint8_t sn[9]);
// Encrypted read of `slot`, whose ReadKey slot holds read_key.
atecc_rc_t atecc_read_enc(uint8_t slot, uint8_t read_key_slot, const uint8_t read_key[32], const uint8_t sn[9],
                          uint8_t out[32]);
// Encrypted, MAC-authenticated write of `slot`, whose WriteKey slot holds write_key.
atecc_rc_t atecc_write_enc(uint8_t slot, uint8_t write_key_slot, const uint8_t write_key[32], const uint8_t sn[9],
                           const uint8_t data[32]);
