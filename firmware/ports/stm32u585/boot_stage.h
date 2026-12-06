// Shared STM32U585 A/B signed firmware update layout & commit record.
// Used identically by ironbond-boot (boot_main.c), ironbond-app (hw_fwupdate.c),
// and CBMC formal verification (proof_lean_fwupdate.c).
//
// Flash Layout (2 MB STM32U585, 8 KB pages):
//   0x08000000..0x0801DFFF  Bank 1, pages 0..14   (120 KB): ironbond-boot (WRP1A in prod)
//   0x0801E000..0x0801FFFF  Bank 1, page 15       (  8 KB): monotonic anti-rollback page
//   0x08020000..0x08023FFF  Bank 1, pages 16..17  ( 16 KB): Slot A IBFW v2 header
//   0x08024000..0x080FDFFF  Bank 1, pages 18..126 (872 KB): Slot A app payload (VTOR=0x08024000)
//   0x080FE000..0x080FFFFF  Bank 1, page 127      (  8 KB): unmapped guard page
//   0x08100000..0x08103FFF  Bank 2, pages 0..1    ( 16 KB): Slot B staged IBFW v2 header
//   0x08104000..0x081DDFFF  Bank 2, pages 2..110  (872 KB): Slot B staged app payload
//   0x081DE000..0x081DFFFF  Bank 2, page 111      (  8 KB): Slot B commit marker (written ONLY after 3s DANGER hold)
//   0x081E0000..0x081EFFFF  Bank 2, pages 112..119( 64 KB): unmapped guard gap
//   0x081F0000..0x081FFFFF  Bank 2, pages 120..127( 64 KB): Bank 2 dual-bank flashstore
#pragma once

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "fwimage.h"

#define FW_PAGE_SIZE       0x2000u       // 8 KB STM32U585 flash page
#define RB_PAGE_ADDR       0x0801E000u   // Bank 1 page 15
#define APP_HDR_ADDR       0x08020000u   // Bank 1 page 16
#define APP_CODE_ADDR      (APP_HDR_ADDR + FW_HEADER_SIZE)   // 0x08024000
#define APP_SLOT_BYTES     0x000DE000u   // 888 KB (111 pages: 16 KB header + 872 KB payload)
#define APP_SLOT_END       (APP_HDR_ADDR + APP_SLOT_BYTES)   // 0x080FE000
#define APP_MAX_PAYLOAD    (APP_SLOT_BYTES - FW_HEADER_SIZE) // 872 KB (0x000DA000)
#define APP_VT_WORDS       142u          // STM32U585 full vector table (568 bytes)
#define APP_VT_BYTES       (APP_VT_WORDS * 4u)

#define STAGE_HDR_ADDR     0x08100000u   // Bank 2 page 0
#define STAGE_CODE_ADDR    (STAGE_HDR_ADDR + FW_HEADER_SIZE) // 0x08104000
#define STAGE_SLOT_BYTES   APP_SLOT_BYTES                    // 888 KB (0x08100000..0x081DDFFF)
#define STAGE_COMMIT_ADDR  0x081DE000u   // Bank 2 page 111 (dedicated 8 KB commit page)
#define STAGE_END_ADDR     0x081E0000u   // End of Slot B + commit page (64 KB before flashstore)

#define FW_STAGE_COMMIT_MAGIC "IBUP"
#define FW_COMMIT_VALID       0x5A6996A5u  // Hamming-distant sentinel for glitch-hardened commit checks

// 48-byte (3 STM32U585 quad-words) commit record written to STAGE_COMMIT_ADDR
// ONLY AFTER the user completes the 3-second DANGER approval hold on screen.
// Without this matching record, ironbond-boot refuses to install Slot B even if
// a valid signed image was streamed over USB before power loss.
typedef struct {
    char magic[4];            // "IBUP"
    uint32_t version;         // LE: must match staged fw_header_t.version
    uint32_t payload_size;    // LE: must match staged fw_header_t.payload_size
    uint32_t reserved;        // must be 0
    uint8_t payload_hash[32]; // full 32-byte SHA-256 of payload (must match staged header)
} fw_stage_commit_t;

_Static_assert(sizeof(fw_stage_commit_t) == 48u, "fw_stage_commit_t must be 3 quad-words");

static inline uint32_t fw_stage_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

// Glitch-hardened commit check returning FW_COMMIT_VALID (0x5A6996A5) iff every
// field of the commit record matches the staged header and payload_size is in bounds.
static inline uint32_t fw_stage_commit_check(const fw_stage_commit_t *c, const fw_header_t *h)
{
    if (!c || !h)
        return 0u;
    if (memcmp(c->magic, FW_STAGE_COMMIT_MAGIC, 4u) != 0)
        return 0u;
    if (fw_stage_le32((const uint8_t *)&c->reserved) != 0u)
        return 0u;
    uint32_t c_ver = fw_stage_le32((const uint8_t *)&c->version);
    uint32_t h_ver = fw_stage_le32((const uint8_t *)&h->version);
    uint32_t c_sz = fw_stage_le32((const uint8_t *)&c->payload_size);
    uint32_t h_sz = fw_stage_le32((const uint8_t *)&h->payload_size);
    if (c_ver != h_ver || c_sz != h_sz)
        return 0u;
    if (h_sz < APP_VT_BYTES || h_sz > APP_MAX_PAYLOAD)
        return 0u;
    uint8_t diff = 0u;
    for (size_t i = 0u; i < 32u; i++)
        diff |= (uint8_t)(c->payload_hash[i] ^ h->payload_hash[i]);
    if (diff != 0u)
        return 0u;
    return FW_COMMIT_VALID;
}

static inline bool fw_stage_commit_matches(const fw_stage_commit_t *c, const fw_header_t *h)
{
    return fw_stage_commit_check(c, h) == FW_COMMIT_VALID;
}

// Pure decision predicate formally bridged to Lean 4 (`bootStageInstallOk`) via CBMC:
// Slot B is installed over Slot A IF AND ONLY IF:
//   - commit marker at STAGE_COMMIT_ADDR matches staged header (physical 3s DANGER hold occurred),
//   - staged Slot B passed 2-of-3 hybrid Schnorr + ML-DSA-65 verification,
//   - staged ARM vector table passed dual bounds verification,
//   - zero flash ECC double errors occurred while reading Slot B or commit page,
//   - anti-rollback page has room if stage_ver > persisted_ver (no bricking on full log), AND
//   - staged version >= monotonic rollback floor `min_ver`.
static inline bool boot_stage_should_install(bool commit_matches, bool stage_fw_valid, bool stage_vec_ok,
                                             bool stage_ecc_err, bool rb_has_room, uint32_t stage_ver,
                                             uint32_t min_ver)
{
    return commit_matches && stage_fw_valid && stage_vec_ok && !stage_ecc_err && rb_has_room && stage_ver >= min_ver;
}
