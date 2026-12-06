// Portable signed firmware update staging interface.
//
// Weak default stubs in firmware/hw/fwupdate_stub.c return unsupported so host,
// test, and non-bootloader builds stay self-contained. On STM32U585 signed-app
// builds (`ironbond-app.elf`), firmware/ports/stm32u585/hw_fwupdate.c overrides
// these strongly to stage into Bank 2 Slot B (0x08100000..0x081DDFFF), verify
// the 2-of-3 hybrid Schnorr + ML-DSA-65 image, and commit to 0x081DE000 only
// after physical user DANGER approval on screen.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint32_t version;          // verified staged IBFW v2 version
    uint32_t current_version;  // active Slot A version (0 if unknown)
    uint32_t payload_size;     // verified payload size in bytes
    uint8_t sig_mask;          // bitmask of valid 2-of-3 signers (bits 0..2)
    uint8_t payload_hash[32];  // SHA-256 of payload (from verified header)
    uint8_t build_id[20];      // git commit hash (from verified header)
} hw_fw_info_t;

bool hw_fw_update_supported(void);
int hw_fw_stage_begin(void);
int hw_fw_stage_write(uint32_t offset, const uint8_t *data, size_t len);
int hw_fw_stage_verify(uint32_t total_len, const uint8_t expected_img_sha256[32], hw_fw_info_t *info,
                       const char **why);
int hw_fw_stage_commit(const hw_fw_info_t *info);
void hw_fw_stage_abort(void);
void hw_fw_reboot(void);
