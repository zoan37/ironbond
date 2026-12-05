// Monotonic append-only anti-rollback version floor stored in a dedicated
// 16-byte-aligned ECC flash page (e.g. STM32U585 page 15: 0x0801E000..0x0801FFFF).
//
// Each 16-byte quad-word slot is programmed once (never erased by the bootloader):
//   [0..3]  RB_MAGIC ("1VBR")
//   [4..7]  version  (uint32_t, strictly increasing, >= 1)
//   [8..11] ~version
//   [12..15] CRC-32 over bytes [0..11]
//
// Any corrupted slot, non-monotonic entry, or non-erased byte after the first
// erased slot fails closed (-1).
#pragma once

#include <stddef.h>
#include <stdint.h>

#define RB_MAGIC 0x52425631u  // "1VBR"

// Scans `page` (size `page_size`, multiple of 16).
// Returns 0 on intact log: *out_version = highest persisted version (0 if virgin),
// *out_next_slot = index of first erased 16-byte slot (page_size/16 if full).
// Returns -1 if any slot or trailing byte is corrupted.
int rb_scan(const uint8_t *page, size_t page_size, uint32_t *out_version, uint32_t *out_next_slot);

// Ensures `new_version >= persisted` and, if `new_version > persisted`, appends
// `new_version` to the next erased slot via `program16(byte_offset, quadword)`
// and verifies readback. Returns 0 on success, -1 on downgrade/corruption/full/write error.
int rb_advance(const uint8_t *page, size_t page_size, uint32_t new_version,
               int (*program16)(uint32_t off, const uint8_t q[16]));
