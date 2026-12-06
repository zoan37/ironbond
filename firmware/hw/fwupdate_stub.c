// Weak default stubs for platforms without an A/B signed bootloader (host sim,
// standalone dev builds, unit tests). Overridden strongly by
// firmware/ports/stm32u585/hw_fwupdate.c in `ironbond-app.elf`.
#include "hw/fwupdate.h"

__attribute__((weak)) bool hw_fw_update_supported(void) { return false; }

__attribute__((weak)) int hw_fw_stage_begin(void) { return -1; }

__attribute__((weak)) int hw_fw_stage_write(uint32_t offset, const uint8_t *data, size_t len)
{
    (void)offset;
    (void)data;
    (void)len;
    return -1;
}

__attribute__((weak)) int hw_fw_stage_verify(uint32_t total_len, const uint8_t expected_img_sha256[32],
                                             hw_fw_info_t *info, const char **why)
{
    (void)total_len;
    (void)expected_img_sha256;
    (void)info;
    if (why)
        *why = "Firmware updates require the signed bootloader";
    return -1;
}

__attribute__((weak)) int hw_fw_stage_commit(const hw_fw_info_t *info)
{
    (void)info;
    return -1;
}

__attribute__((weak)) void hw_fw_stage_abort(void) {}

__attribute__((weak)) void hw_fw_reboot(void) {}
