// CBMC formal proof [28/28]: STM32U585 A/B Signed Firmware Update (`boot_stage.h`) <-> Lean 4.
//
// Proves directly on the shipping `firmware/ports/stm32u585/boot_stage.h`:
//   1. Total symbolic equivalence over ALL (commit_matches, stage_fw_valid,
//      stage_vec_ok, stage_ecc_err, stage_ver, min_ver):
//        `boot_stage_should_install(...) == lean_spec_boot_stage_install_ok(...)`
//   2. `fw_stage_commit_matches()` fail-closed integrity:
//      - accepts a matching commit record with valid payload_size,
//      - rejects ANY single-byte mutation in magic, reserved, version,
//        payload_size, or any of the 32 bytes of payload_hash,
//      - rejects out-of-range payload_size (< APP_VT_BYTES or > APP_MAX_PAYLOAD).
//   3. Flash partition disjointness & alignment invariants:
//      - Slot A (0x08020000..0x080FDFFF) never overlaps Bootloader (0x08000000..0x0801DFFF),
//        Rollback page (0x0801E000..0x0801FFFF), Slot B (0x08100000..0x081DDFFF),
//        Commit page (0x081DE000..0x081DFFFF), or Bank 2 Flashstore (0x081F0000..0x081FFFFF).
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "boot_stage.h"
#include "lean_spec_gen.h"

extern bool nondet_bool(void);
extern uint32_t nondet_uint32_t(void);
extern uint8_t nondet_uint8_t(void);

static void prove_flash_layout_disjoint(void)
{
    const uint32_t BOOT_START = 0x08000000u;
    const uint32_t BOOT_END = 0x0801E000u;
    const uint32_t RB_END = RB_PAGE_ADDR + FW_PAGE_SIZE;
    const uint32_t BANK1_END = 0x08100000u;
    const uint32_t STORE_START = 0x081F0000u;

    assert(BOOT_START < BOOT_END);
    assert(BOOT_END == RB_PAGE_ADDR);
    assert(RB_END == APP_HDR_ADDR);
    assert(APP_HDR_ADDR < APP_CODE_ADDR);
    assert(APP_SLOT_END <= BANK1_END);
    assert(BANK1_END == STAGE_HDR_ADDR);
    assert(STAGE_HDR_ADDR + STAGE_SLOT_BYTES == STAGE_COMMIT_ADDR);
    assert(STAGE_COMMIT_ADDR + FW_PAGE_SIZE == STAGE_END_ADDR);
    assert(STAGE_END_ADDR + 0x10000u == STORE_START);  // 64 KB unmapped guard gap before flashstore
    assert((APP_HDR_ADDR & (FW_PAGE_SIZE - 1u)) == 0u);
    assert((STAGE_HDR_ADDR & (FW_PAGE_SIZE - 1u)) == 0u);
    assert((STAGE_COMMIT_ADDR & (FW_PAGE_SIZE - 1u)) == 0u);
}

static void prove_install_gate_lean_equivalence(void)
{
    bool cm = nondet_bool();
    bool fw = nondet_bool();
    bool vec = nondet_bool();
    bool ecc = nondet_bool();
    bool rb = nondet_bool();
    uint32_t sv = nondet_uint32_t();
    uint32_t mv = nondet_uint32_t();

    bool c_ok = boot_stage_should_install(cm, fw, vec, ecc, rb, sv, mv);
    bool lean_ok = lean_spec_boot_stage_install_ok(cm, fw, vec, ecc, rb, sv, mv);
    assert(c_ok == lean_ok);

    // Explicit fail-closed assertions
    if (!cm || !fw || !vec || ecc || !rb || sv < mv)
        assert(!c_ok);
}

static void prove_commit_record_tamper_refused(void)
{
    fw_stage_commit_t c;
    fw_header_t h;
    memset(&c, 0, sizeof(c));
    memset(&h, 0, sizeof(h));

    uint32_t ver = nondet_uint32_t();
    uint32_t sz = nondet_uint32_t();
    __CPROVER_assume(sz >= APP_VT_BYTES && sz <= APP_MAX_PAYLOAD);

    memcpy(c.magic, FW_STAGE_COMMIT_MAGIC, 4u);
    c.version = ver;
    c.payload_size = sz;
    c.reserved = 0u;
    h.version = ver;
    h.payload_size = sz;
    for (int i = 0; i < 32; i++) {
        uint8_t b = nondet_uint8_t();
        c.payload_hash[i] = b;
        h.payload_hash[i] = b;
    }

    // Valid commit matches cleanly and returns Hamming-distant FW_COMMIT_VALID sentinel.
    assert(fw_stage_commit_check(&c, &h) == FW_COMMIT_VALID);
    assert(fw_stage_commit_matches(&c, &h));

    // Mutate ANY single byte of the 48-byte commit record -> MUST be refused!
    uint32_t pos = nondet_uint32_t();
    uint8_t mask = nondet_uint8_t();
    __CPROVER_assume(pos < sizeof(c) && mask != 0u);
    uint8_t *raw = (uint8_t *)&c;
    raw[pos] ^= mask;
    assert(fw_stage_commit_check(&c, &h) == 0u);
    assert(!fw_stage_commit_matches(&c, &h));

    // Restore and test out-of-range payload_size -> MUST be refused!
    raw[pos] ^= mask;
    uint32_t bad_sz = nondet_uint32_t();
    __CPROVER_assume(bad_sz < APP_VT_BYTES || bad_sz > APP_MAX_PAYLOAD);
    c.payload_size = bad_sz;
    h.payload_size = bad_sz;
    assert(!fw_stage_commit_matches(&c, &h));
}

int main(void)
{
    prove_flash_layout_disjoint();
    prove_install_gate_lean_equivalence();
    prove_commit_record_tamper_refused();
    return 0;
}
