// STM32U585 A/B Signed Firmware Update staging driver (linked ONLY into ironbond-app.elf).
//
// Streams an IBFW v2 signed image into Bank 2 Staging Slot B (0x08100000..0x081DDFFF)
// while executing from Bank 1 Slot A (0x08024000..0x080FDFFF), verifies the 2-of-3
// hybrid BIP340 Schnorr + NIST FIPS 204 ML-DSA-65 signatures & ARM vector table against
// the exact same compiled-in `boot_keys` used by `ironbond-boot`, and writes the
// 48-byte commit marker at `STAGE_COMMIT_ADDR` (0x081DE000) ONLY after physical
// 3-second DANGER approval on screen.
#include "hw/fwupdate.h"

#include <string.h>

#include "boot_keys.h"
#include "boot_stage.h"
#include "consteq.h"
#include "fwimage.h"
#include "hw/time.h"
#include "hw/zeroize.h"
#include "rollback.h"
#include "sha2.h"
#include "stm32u585xx.h"

extern bool hw_stm32_take_stage_ecc_fault(void);
extern uint8_t _ssecret_bss[];
extern uint8_t _esecret_bss[];
extern void ironbond_emergency_scrub(void) __attribute__((weak));

#define STAGE_FLASH_ERR (FLASH_NSSR_OPERR | FLASH_NSSR_PROGERR | FLASH_NSSR_WRPERR | FLASH_NSSR_PGAERR | \
                         FLASH_NSSR_SIZERR | FLASH_NSSR_PGSERR)
#define FW_STAGE_MAX_ATTEMPTS 3u  // cap flash-erase update attempts per boot against silent wear DoS

static bool stage_active;
static bool stage_verified;
static bool stage_dirty;           // true only once hw_fw_stage_begin() has touched staging flash
static uint32_t stage_attempts;
static uint32_t stage_pos;         // total bytes accepted (including tail[])
static uint32_t stage_erased_end;  // exclusive logical address erased so far in Slot B
static uint8_t stage_tail[16];
static uint32_t stage_tail_len;

static void stage_cache_invalidate(void)
{
    if (ICACHE->CR & ICACHE_CR_EN) {
        ICACHE->CR |= ICACHE_CR_CACHEINV;
        while (ICACHE->SR & ICACHE_SR_BUSYF) {
        }
    }
    if ((RCC->AHB1ENR & RCC_AHB1ENR_DCACHE1EN) && (DCACHE1->CR & DCACHE_CR_EN)) {
        DCACHE1->CR |= DCACHE_CR_CACHEINV;
        while (DCACHE1->SR & DCACHE_SR_BUSYF) {
        }
    }
}

static int stage_flash_wait(void)
{
    uint32_t start = hw_millis();
    while (FLASH->NSSR & (FLASH_NSSR_WDW | FLASH_NSSR_BSY)) {
        if (hw_millis() - start > 200u)
            return -1;
    }
    uint32_t err = FLASH->NSSR & STAGE_FLASH_ERR;
    FLASH->NSSR = err | FLASH_NSSR_EOP;
    return err ? -1 : 0;
}

static int stage_flash_begin(void)
{
    if (FLASH->NSCR & FLASH_NSCR_LOCK) {
        FLASH->NSKEYR = 0x45670123u;
        FLASH->NSKEYR = 0xCDEF89ABu;
    }
    if (stage_flash_wait() != 0) {
        FLASH->NSCR |= FLASH_NSCR_LOCK;
        return -1;
    }
    return 0;
}

static void stage_flash_end(void)
{
    FLASH->NSCR &= ~(FLASH_NSCR_PG | FLASH_NSCR_PER | FLASH_NSCR_BKER | FLASH_NSCR_PNB_Msk);
    FLASH->NSCR |= FLASH_NSCR_LOCK;
    stage_cache_invalidate();
}

static int stage_erase_page(uint32_t logical_addr)
{
    // Strict address fence: ONLY Bank 2 Staging Slot B + commit page (0x08100000..0x081DFFFF).
    // Never Slot A, never bootloader, never rollback page, never Bank 2 flashstore (0x081F0000..).
    // Always execute FLASH_NSCR_PER explicitly: on STM32U585 ECC flash, a quad-word programmed
    // with 0xFF..FF reads back 0xFFFFFFFF without an ECC fault yet triggers FLASH_NSSR_PROGERR
    // on any subsequent write until erased.
    if ((logical_addr & (FW_PAGE_SIZE - 1u)) != 0u || logical_addr < STAGE_HDR_ADDR || logical_addr >= STAGE_END_ADDR)
        return -1;
    if (stage_flash_begin() != 0)
        return -1;
    bool swap = (FLASH->OPTR & FLASH_OPTR_SWAP_BANK) != 0u;
    bool phys_bank2 = !swap;  // logical 0x08100000 is physical Bank 2 when SWAP_BANK=0
    uint32_t page = (logical_addr & 0xFFFFFu) / FW_PAGE_SIZE;
    uint32_t bker = phys_bank2 ? FLASH_NSCR_BKER : 0u;
    FLASH->NSCR = (FLASH->NSCR & ~(FLASH_NSCR_PNB_Msk | FLASH_NSCR_BKER | FLASH_NSCR_PG)) | FLASH_NSCR_PER | bker |
                  (page << FLASH_NSCR_PNB_Pos);
    FLASH->NSCR |= FLASH_NSCR_STRT;
    int rc = stage_flash_wait();
    stage_flash_end();
    return rc;
}

static int stage_program16(uint32_t logical_addr, const uint8_t data[16])
{
    if ((logical_addr & 15u) != 0u || logical_addr < STAGE_HDR_ADDR || logical_addr + 16u > STAGE_END_ADDR)
        return -1;
    if (stage_flash_begin() != 0)
        return -1;
    uint32_t w[4];
    memcpy(w, data, 16u);
    volatile uint32_t *dst = (volatile uint32_t *)(uintptr_t)logical_addr;
    FLASH->NSCR |= FLASH_NSCR_PG;
    uint32_t primask = __get_PRIMASK();
    __disable_irq();
    for (int i = 0; i < 4; i++)
        dst[i] = w[i];
    __DSB();
    __set_PRIMASK(primask);
    int rc = stage_flash_wait();
    stage_flash_end();
    return rc;
}

bool hw_fw_update_supported(void) { return true; }

int hw_fw_stage_begin(void)
{
    if (stage_attempts >= FW_STAGE_MAX_ATTEMPTS)
        return -2;
    stage_attempts++;
    stage_active = false;
    stage_verified = false;
    stage_pos = 0u;
    stage_erased_end = STAGE_HDR_ADDR;
    stage_tail_len = 0u;
    memset(stage_tail, 0xFF, sizeof(stage_tail));

    // Always clear any stale commit marker FIRST so an interrupted upload can never trigger install.
    stage_dirty = true;
    if (stage_erase_page(STAGE_COMMIT_ADDR) != 0)
        return -1;
    stage_active = true;
    return 0;
}

int hw_fw_stage_write(uint32_t offset, const uint8_t *data, size_t len)
{
    if (!stage_active || !data || len == 0u)
        return -1;
    stage_verified = false;
    if (offset != stage_pos || len > STAGE_SLOT_BYTES || offset > STAGE_SLOT_BYTES - (uint32_t)len)
        return -1;

    // Ensure every 8 KB page touched by [offset, offset + len) is erased first.
    uint32_t target_end = STAGE_HDR_ADDR + offset + (uint32_t)len;
    while (stage_erased_end < target_end) {
        if (stage_erased_end >= STAGE_COMMIT_ADDR)
            return -1;
        if (stage_erase_page(stage_erased_end) != 0) {
            stage_active = false;
            return -1;
        }
        stage_erased_end += FW_PAGE_SIZE;
    }

    // Stream into 16-byte aligned quad-words.
    size_t i = 0u;
    while (i < len) {
        size_t need = 16u - stage_tail_len;
        size_t take = (len - i < need) ? (len - i) : need;
        memcpy(stage_tail + stage_tail_len, data + i, take);
        stage_tail_len += (uint32_t)take;
        i += take;
        if (stage_tail_len == 16u) {
            uint32_t qaddr = STAGE_HDR_ADDR + ((stage_pos + (uint32_t)i) - 16u);
            if (stage_program16(qaddr, stage_tail) != 0) {
                stage_active = false;
                return -1;
            }
            stage_tail_len = 0u;
            memset(stage_tail, 0xFF, sizeof(stage_tail));
        }
    }
    stage_pos += (uint32_t)len;
    return 0;
}

static uint32_t active_slot_version(void)
{
    const fw_header_t *cur = (const fw_header_t *)(uintptr_t)APP_HDR_ADDR;
    if (memcmp(cur->magic, FW_MAGIC, 4u) == 0 && cur->format == FW_FORMAT)
        return fw_stage_le32((const uint8_t *)&cur->version);
    return 0u;
}

int hw_fw_stage_verify(uint32_t total_len, const uint8_t expected_img_sha256[32], hw_fw_info_t *info,
                       const char **why)
{
    static const char *fallback = "Firmware verification failed";
    if (!why)
        why = &fallback;
    if (!stage_active || !expected_img_sha256 || !info) {
        *why = "No staged firmware";
        return -1;
    }
    if (total_len != stage_pos || total_len < FW_HEADER_SIZE + APP_VT_BYTES || total_len > STAGE_SLOT_BYTES) {
        *why = "Invalid firmware image length";
        return -1;
    }

    // Flush any trailing partial quad-word (padded with 0xFF).
    if (stage_tail_len > 0u) {
        uint32_t qaddr = STAGE_HDR_ADDR + (stage_pos - stage_tail_len);
        if (stage_program16(qaddr, stage_tail) != 0) {
            stage_active = false;
            *why = "Flash write failed";
            return -1;
        }
        stage_tail_len = 0u;
        memset(stage_tail, 0xFF, sizeof(stage_tail));
    }

    (void)hw_stm32_take_stage_ecc_fault();
    const uint8_t *img = (const uint8_t *)(uintptr_t)STAGE_HDR_ADDR;
    const fw_header_t *hdr = (const fw_header_t *)img;

    // 1. Verify full image SHA-256 matches the host-committed T_HASH.
    uint8_t digest[32];
    sha256_Raw(img, total_len, digest);
    bool hash_ok = consteq(digest, expected_img_sha256, 32u);
    hw_zeroize(digest, sizeof(digest));
    if (hw_stm32_take_stage_ecc_fault() || !hash_ok) {
        stage_active = false;
        *why = "Staged image hash mismatch";
        return -1;
    }

    // 2. Verify payload_size matches exact uploaded total_len (no trailing unsigned bytes).
    uint32_t payload_sz = fw_stage_le32((const uint8_t *)&hdr->payload_size);
    if (payload_sz < APP_VT_BYTES || payload_sz > APP_MAX_PAYLOAD || (uint32_t)FW_HEADER_SIZE + payload_sz != total_len) {
        stage_active = false;
        *why = "Payload size mismatch";
        return -1;
    }

static volatile const uint32_t k_stage_valid = FW_VALID, k_stage_valid_inv = ~FW_VALID;

    // 3. Full 2-of-3 hybrid BIP340 Schnorr + NIST FIPS 204 ML-DSA-65 verification against compiled-in boot_keys.
    uint32_t cur_ver = active_slot_version();
    uint32_t new_ver = 0u;
    volatile uint32_t r = fw_verify(img, total_len, boot_keys, cur_ver, &new_ver, why);
    if (hw_stm32_take_stage_ecc_fault() || r != k_stage_valid) {
        stage_active = false;
        return -1;
    }
    if (~r != k_stage_valid_inv) {
        stage_active = false;
        return -1;
    }

    // 4. Verify STM32U585 142-word vector table bounds for Slot A execution (0x08024000).
    uint32_t msp = 0u, entry = 0u;
    if (fw_check_arm_vectors((const uint8_t *)(uintptr_t)STAGE_CODE_ADDR, payload_sz, APP_CODE_ADDR, APP_VT_WORDS,
                             0x20000000u, 0x200C0000u, &msp, &entry, why) != 0) {
        stage_active = false;
        return -1;
    }
    if (hw_stm32_take_stage_ecc_fault()) {
        stage_active = false;
        *why = "Flash ECC error reading staged image";
        return -1;
    }

    memset(info, 0, sizeof(*info));
    info->version = new_ver;
    info->current_version = cur_ver;
    info->payload_size = payload_sz;
    info->sig_mask = hdr->sig_mask;
    memcpy(info->payload_hash, hdr->payload_hash, 32u);
    memcpy(info->build_id, hdr->build_id, 20u);
    stage_verified = true;
    return 0;
}

int hw_fw_stage_commit(const hw_fw_info_t *info)
{
    if (!stage_active || !stage_verified || !info)
        return -1;
    (void)hw_stm32_take_stage_ecc_fault();
    const fw_header_t *hdr = (const fw_header_t *)(uintptr_t)STAGE_HDR_ADDR;
    if (fw_stage_le32((const uint8_t *)&hdr->version) != info->version ||
        fw_stage_le32((const uint8_t *)&hdr->payload_size) != info->payload_size ||
        memcmp(hdr->payload_hash, info->payload_hash, 32u) != 0 || hw_stm32_take_stage_ecc_fault())
        return -1;

    fw_stage_commit_t c;
    memset(&c, 0, sizeof(c));
    memcpy(c.magic, FW_STAGE_COMMIT_MAGIC, 4u);
    c.version = info->version;
    c.payload_size = info->payload_size;
    c.reserved = 0u;
    memcpy(c.payload_hash, info->payload_hash, 32u);

    if (stage_erase_page(STAGE_COMMIT_ADDR) != 0) {
        stage_active = false;
        stage_verified = false;
        return -1;
    }
    const uint8_t *raw = (const uint8_t *)&c;
    for (uint32_t off = 0u; off < sizeof(c); off += 16u) {
        if (stage_program16(STAGE_COMMIT_ADDR + off, raw + off) != 0) {
            stage_active = false;
            stage_verified = false;
            return -1;
        }
    }
    (void)hw_stm32_take_stage_ecc_fault();
    if (memcmp((const void *)(uintptr_t)STAGE_COMMIT_ADDR, raw, sizeof(c)) != 0 || hw_stm32_take_stage_ecc_fault()) {
        stage_active = false;
        stage_verified = false;
        return -1;
    }
    stage_active = false;
    stage_verified = false;
    stage_dirty = false;
    return 0;
}

void hw_fw_stage_abort(void)
{
    bool need_erase = stage_dirty;
    stage_active = false;
    stage_verified = false;
    stage_dirty = false;
    stage_pos = 0u;
    stage_erased_end = STAGE_HDR_ADDR;
    stage_tail_len = 0u;
    memset(stage_tail, 0xFF, sizeof(stage_tail));
    // Only touch flash when hw_fw_stage_begin() actually opened a staging session;
    // prevents unauthenticated repeat aborts from wearing out staging flash pages.
    if (need_erase) {
        (void)stage_erase_page(STAGE_COMMIT_ADDR);
        (void)stage_erase_page(STAGE_HDR_ADDR);
    }
}

extern void __attribute__((noreturn)) hw_fatal_scrub_and_reset(void);

void hw_fw_reboot(void)
{
    // Allow final USB-C ST_OK packet to flush before scrubbing ALL SRAM + turning off backlight + resetting.
    hw_delay_ms(150u);
    hw_fatal_scrub_and_reset();
}
