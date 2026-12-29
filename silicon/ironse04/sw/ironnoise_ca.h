/*
 * ============================================================================
 * IronNoise-CA: 256-Bit Post-Quantum Duplex-AEAD Encrypted SPI Bus Protocol
 *               Host Driver Library for `IronSE-05N` ("IS5N")
 * ============================================================================
 * Drop-in C99 host protocol for Ironbond's STM32U585 (`firmware/se/`):
 *   - Uses 16-round `IronCA-640 v3` Duplex-AEAD Sponge (`ironca640_v3.h`).
 *   - Guarantees ZERO plaintext `proof`, `secret`, or `K_pair` EVER appears
 *     on the PCB SPI bus (matching TROPIC01 Noise & OPTIGA Shielded I2C!).
 *   - Single-use 128-bit chip TRNG `R_chip` + 64-bit host TRNG `R_host`
 *     + ReRAM monotonic `wipe_epoch` + command-opcode binding.
 * ============================================================================
 */
#ifndef IRONNOISE_CA_H
#define IRONNOISE_CA_H

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "ironca640_v3.h"

#ifdef __cplusplus
extern "C" {
#endif

#define IRONSE05N_CMD_INFO          0x01u
#define IRONSE05N_CMD_ENROLL_PUF    0x02u
#define IRONSE05N_CMD_LOAD_HELPER   0x03u
#define IRONSE05N_CMD_LOAD_BLOB     0x05u
#define IRONSE05N_CMD_ZEROIZE       0x07u
#define IRONSE05N_CMD_BIRTH_INIT    0x08u
#define IRONSE05N_CMD_GET_TRNG      0x09u
#define IRONSE05N_CMD_PAIR_INIT     0x0Au
#define IRONSE05N_CMD_CHALLENGE     0x0Bu
#define IRONSE05N_CMD_UNLOCK_ENC    0x0Cu
#define IRONSE05N_CMD_PROVISION_ENC 0x0Du
#define IRONSE05N_CMD_LOAD_PAIR     0x0Eu
#define IRONSE05N_CMD_SET_RESET_ENC 0x0Fu
#define IRONSE05N_CMD_LOAD_RESET    0x10u
#define IRONSE05N_CMD_AUTH_RESET_ENC 0x11u

#define IRONSE05N_ST_OK             0x00u
#define IRONSE05N_ST_ERR_STATE      0xE0u
#define IRONSE05N_ST_ERR_LOCKED     0xE1u
#define IRONSE05N_ST_ERR_BAD_PIN    0xE2u
#define IRONSE05N_ST_ERR_BCH        0xE3u
#define IRONSE05N_ST_ERR_TAMPER     0xE4u
#define IRONSE05N_ST_ERR_BAD_CMD    0xE5u
#define IRONSE05N_ST_ERR_BAD_MAC    0xE6u

/* CWE-14-safe guaranteed zeroization (cannot be dead-store eliminated at -O2/-O3) */
static inline void ironnoise_memzero(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) *p++ = 0u;
}

static inline void in_absorb128_be(ironca640_v2_state_t *st, const uint8_t blk[16]) {
    /* Verilog big-endian wire mapping: bit k of V[127:0] = (blk[15 - (k>>3)] >> (k&7)) & 1 */
    for (unsigned r = 0; r < 8u; r++) {
        for (unsigned c = 0; c < 16u; c++) {
            unsigned k = r * 16u + c;
            uint8_t bit = (uint8_t)((blk[15u - (k >> 3)] >> (k & 7u)) & 1u);
            st->cell[r][c] ^= bit;
        }
    }
    ironca640_v3_permute(st, 16u);
}

/* Branch-free constant-time 128-bit rate extraction */
static inline void in_squeeze128_be(const ironca640_v2_state_t *st, uint8_t out[16]) {
    memset(out, 0, 16u);
    for (unsigned r = 0; r < 8u; r++) {
        for (unsigned c = 0; c < 16u; c++) {
            unsigned k = r * 16u + c;
            uint8_t bit = (uint8_t)(st->cell[r][c] & 1u);
            out[15u - (k >> 3)] |= (uint8_t)(bit << (k & 7u));
        }
    }
}

static inline void in_build_iv_req(uint8_t iv[16], uint8_t wipe_epoch) {
    static const uint8_t base[16] = {
        0x49,0x52,0x4F,0x4E, 0x35,0x4E,0x56,0x33,
        0x42,0x52,0x45,0x51, 0x00,0x05,0x00,0x05
    };
    memcpy(iv, base, 16u);
    iv[15] ^= (uint8_t)(wipe_epoch & 0x1Fu);
}

static inline void in_build_iv_resp(uint8_t iv[16], uint8_t wipe_epoch) {
    static const uint8_t base[16] = {
        0x49,0x52,0x4F,0x4E, 0x35,0x4E,0x56,0x33,
        0x42,0x52,0x53,0x50, 0x00,0x06,0x00,0x06
    };
    memcpy(iv, base, 16u);
    iv[15] ^= (uint8_t)(wipe_epoch & 0x1Fu);
}

/* Encrypt & authenticate a 32-byte proof into 56-byte SPI payload {R_host(8B), ct_proof(32B), mac_req(16B)} */
static inline void ironnoise_encrypt_req(
    const uint8_t k_pair[32], uint8_t wipe_epoch,
    const uint8_t r_chip[16], const uint8_t r_host[8],
    uint8_t cmd_op, const uint8_t proof[32],
    uint8_t out_payload[56]
) {
    ironca640_v2_state_t st;
    memset(&st, 0, sizeof(st));

    uint8_t iv[16], meta[16], ks_hi[16], ks_lo[16], mac[16];
    in_build_iv_req(iv, wipe_epoch);
    memset(meta, 0, 16u);
    memcpy(meta, r_host, 8u);
    meta[15] = cmd_op;

    in_absorb128_be(&st, iv);
    in_absorb128_be(&st, k_pair + 0);
    in_absorb128_be(&st, k_pair + 16);
    in_absorb128_be(&st, r_chip);
    in_absorb128_be(&st, meta);

    in_squeeze128_be(&st, ks_hi);
    ironca640_v3_permute(&st, 16u);
    in_squeeze128_be(&st, ks_lo);

    memcpy(out_payload + 0, r_host, 8u);
    for (int i = 0; i < 16; i++) out_payload[8 + i]  = proof[i]      ^ ks_hi[i];
    for (int i = 0; i < 16; i++) out_payload[24 + i] = proof[16 + i] ^ ks_lo[i];

    in_absorb128_be(&st, out_payload + 8);
    in_absorb128_be(&st, out_payload + 24);
    in_squeeze128_be(&st, mac);
    memcpy(out_payload + 40, mac, 16u);

    ironnoise_memzero(&st, sizeof(st));
    ironnoise_memzero(ks_hi, sizeof(ks_hi));
    ironnoise_memzero(ks_lo, sizeof(ks_lo));
}

/* Constant-time verify & decrypt 49-byte SPI response {ct_secret(32B), mac_resp(16B), tries(1B)}.
 * Returns 0 on valid MAC, -1 on MAC failure (and wipes out_secret!). */
static inline int ironnoise_decrypt_resp(
    const uint8_t k_pair[32], uint8_t wipe_epoch,
    const uint8_t r_chip[16], const uint8_t r_host[8],
    uint8_t cmd_op, const uint8_t in_resp[49],
    uint8_t out_secret[32], uint8_t *out_tries
) {
    ironca640_v2_state_t st;
    memset(&st, 0, sizeof(st));

    uint8_t iv[16], meta[16], ks_hi[16], ks_lo[16], mac_exp[16];
    in_build_iv_resp(iv, wipe_epoch);
    memset(meta, 0, 16u);
    memcpy(meta, r_host, 8u);
    meta[14] = in_resp[48]; /* Bind tries_avail into response transcript & MAC */
    meta[15] = cmd_op;

    in_absorb128_be(&st, iv);
    in_absorb128_be(&st, k_pair + 0);
    in_absorb128_be(&st, k_pair + 16);
    in_absorb128_be(&st, r_chip);
    in_absorb128_be(&st, meta);

    in_squeeze128_be(&st, ks_hi);
    ironca640_v3_permute(&st, 16u);
    in_squeeze128_be(&st, ks_lo);

    in_absorb128_be(&st, in_resp + 0);
    in_absorb128_be(&st, in_resp + 16);
    in_squeeze128_be(&st, mac_exp);

    uint8_t diff = 0u;
    for (int i = 0; i < 16; i++) diff |= (uint8_t)(mac_exp[i] ^ in_resp[32 + i]);
    if (diff != 0u) {
        ironnoise_memzero(out_secret, 32u);
        if (out_tries) *out_tries = 0u;
        ironnoise_memzero(&st, sizeof(st));
        ironnoise_memzero(ks_hi, sizeof(ks_hi));
        ironnoise_memzero(ks_lo, sizeof(ks_lo));
        ironnoise_memzero(mac_exp, sizeof(mac_exp));
        return -1;
    }

    for (int i = 0; i < 16; i++) out_secret[i]      = in_resp[i]      ^ ks_hi[i];
    for (int i = 0; i < 16; i++) out_secret[16 + i] = in_resp[16 + i] ^ ks_lo[i];
    if (out_tries) *out_tries = in_resp[48];

    ironnoise_memzero(&st, sizeof(st));
    ironnoise_memzero(ks_hi, sizeof(ks_hi));
    ironnoise_memzero(ks_lo, sizeof(ks_lo));
    ironnoise_memzero(mac_exp, sizeof(mac_exp));
    return 0;
}

#ifdef __cplusplus
}
#endif

#endif /* IRONNOISE_CA_H */
