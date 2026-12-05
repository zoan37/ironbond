// Monotonic append-only anti-rollback version floor stored in a dedicated
// 16-byte-aligned ECC flash page (e.g. STM32U585 page 15: 0x0801E000..0x0801FFFF),
// plus portable ARM Cortex-M vector-table validation.
//
// Each 32-byte rollback pair (two 16-byte quad-words, never erased by the bootloader):
//   Primary (bytes 0..15):  RB_MAGIC  ("1VBR") | version | ~version | CRC32(0..11)
//   Mirror  (bytes 16..31): RB_MAGIC2 ("2VBR") | version | ~version | CRC32(0..11)
//
// Power-cut resilience + fail-closed tamper detection:
//   - Power cut during primary write (mirror still all-0xFF, rest of page all-0xFF):
//     pair is skipped on scan; previous committed floor remains active and next
//     advance uses the next pair.
//   - Power cut during mirror write (primary already valid, rest of page all-0xFF):
//     primary's version is enforced as the floor (cannot be rolled back) and next
//     advance uses the next pair.
//   - Any corrupted non-tail pair, corrupted primary with non-erased mirror,
//     non-monotonic entry, or trailing non-erased byte fails closed (-1).
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define RB_MAGIC  0x52425631u  // "1VBR"
#define RB_MAGIC2 0x52425632u  // "2VBR"
#define RB_PAIR_SIZE 32u

// Optional callback returning true (and clearing its latch) if an ECC double-error
// NMI fired while reading the rollback flash page since the previous call.
typedef bool (*rb_ecc_fault_fn)(void);

// Scans `page` (size `page_size`, multiple of 32).
// Returns 0 on intact (or cleanly torn-tail) log:
//   *out_version = highest committed version (0 if virgin),
//   *out_next_pair = index of next writable 32-byte pair (page_size/32 if full).
// Returns -1 if any committed slot or trailing byte is corrupted.
int rb_scan_ex(const uint8_t *page, size_t page_size, rb_ecc_fault_fn take_ecc_fault,
               uint32_t *out_version, uint32_t *out_next_pair);
int rb_scan(const uint8_t *page, size_t page_size, uint32_t *out_version, uint32_t *out_next_pair);

// Ensures `new_version >= persisted` and, if `new_version > persisted`, appends
// a primary+mirror pair at `next_pair` via `program16(byte_offset, quadword)`
// and verifies readback. Returns 0 on success, -1 on downgrade/corruption/full/write error.
int rb_advance_ex(const uint8_t *page, size_t page_size, uint32_t new_version,
                  int (*program16)(uint32_t off, const uint8_t q[16]), rb_ecc_fault_fn take_ecc_fault);
int rb_advance(const uint8_t *page, size_t page_size, uint32_t new_version,
               int (*program16)(uint32_t off, const uint8_t q[16]));

// Validates a Cortex-M vector table at the start of an authenticated payload:
//   - payload_size >= vt_words * 4
//   - vt[0] (MSP) in (ram_base, ram_end], 8-byte aligned
//   - vt[1] (Reset_Handler) and every non-zero handler vt[2..vt_words-1] has
//     Thumb bit set and cleared address strictly inside [code_base + vt_bytes,
//     code_base + payload_size) with at least 2 bytes remaining (no uint32 wrap).
int fw_check_arm_vectors(const uint8_t *payload, size_t payload_size, uint32_t code_base,
                         uint32_t vt_words, uint32_t ram_base, uint32_t ram_end,
                         uint32_t *out_msp, uint32_t *out_entry, const char **why);
