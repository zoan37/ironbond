// STM32U585 Hybrid Post-Quantum Bootloader (IBFW v2).
//
// Lives at 0x08000000..0x0801FFFF (128 KB). Before jumping to the application
// at 0x08024000, verifies the 16 KB IBFW v2 header at 0x08020000 using the
// glitch-hardened fw_verify() (2-of-3 hybrid BIP340 Schnorr + NIST FIPS 204
// ML-DSA-65 signatures, checked twice). Zero heap, strict W^X MPU + MSPLIM.
#include <stdint.h>
#include <string.h>

#include "boot_gates.h"
#include "boot_keys.h"
#include "boot_stage.h"
#include "fwimage.h"
#include "mpu.h"
#include "rollback.h"
#include "stm32u585xx.h"

#define RB_PAGE_SIZE   FLASH_PAGE_SIZE
#define APP_MAX_SIZE   APP_MAX_PAYLOAD
#define BOOT_FLASH_ERR (FLASH_NSSR_OPERR | FLASH_NSSR_PROGERR | FLASH_NSSR_WRPERR | FLASH_NSSR_PGAERR | \
                        FLASH_NSSR_SIZERR | FLASH_NSSR_PGSERR)

#ifndef BOOT_MIN_VERSION
#define BOOT_MIN_VERSION 0u
#endif

// Diagnostic status buffer in SRAM (inspectable via SWD on dev boards if boot halts).
volatile char boot_status[96] = "BOOT:init";

static uint32_t le32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static void boot_set_status(const char *prefix, const char *detail)
{
    size_t i = 0;
    while (prefix && *prefix && i + 1 < sizeof(boot_status))
        boot_status[i++] = *prefix++;
    while (detail && *detail && i + 1 < sizeof(boot_status))
        boot_status[i++] = *detail++;
    boot_status[i] = '\0';
}

static void boot_clock_160mhz(void)
{
    RCC->AHB3ENR |= RCC_AHB3ENR_PWREN;
    (void)RCC->AHB3ENR;
    PWR->VOSR = (PWR->VOSR & ~PWR_VOSR_VOS_Msk) | (3u << PWR_VOSR_VOS_Pos);
    while (!(PWR->VOSR & PWR_VOSR_VOSRDY)) {
    }
    RCC->PLL1CFGR = (1u << RCC_PLL1CFGR_PLL1SRC_Pos) | (0u << RCC_PLL1CFGR_PLL1RGE_Pos) |
                    (0u << RCC_PLL1CFGR_PLL1M_Pos) | (0u << RCC_PLL1CFGR_PLL1MBOOST_Pos);
    PWR->VOSR |= PWR_VOSR_BOOSTEN;
    while (!(PWR->VOSR & PWR_VOSR_BOOSTRDY)) {
    }
    RCC->PLL1DIVR = (79u << RCC_PLL1DIVR_PLL1N_Pos) | (1u << RCC_PLL1DIVR_PLL1P_Pos) |
                    (1u << RCC_PLL1DIVR_PLL1Q_Pos) | (1u << RCC_PLL1DIVR_PLL1R_Pos);
    RCC->PLL1CFGR |= RCC_PLL1CFGR_PLL1REN;
    RCC->CR |= RCC_CR_PLL1ON;
    while (!(RCC->CR & RCC_CR_PLL1RDY)) {
    }
    FLASH->ACR = (FLASH->ACR & ~FLASH_ACR_LATENCY_Msk) | FLASH_ACR_LATENCY_4WS;
    while ((FLASH->ACR & FLASH_ACR_LATENCY_Msk) != FLASH_ACR_LATENCY_4WS) {
    }
    RCC->CFGR1 = (RCC->CFGR1 & ~RCC_CFGR1_SW_Msk) | (3u << RCC_CFGR1_SW_Pos);
    while ((RCC->CFGR1 & RCC_CFGR1_SWS_Msk) != (3u << RCC_CFGR1_SWS_Pos)) {
    }
    SystemCoreClock = 160000000u;

    ICACHE->CR &= ~ICACHE_CR_EN;
    while (ICACHE->SR & ICACHE_SR_BUSYF) {
    }
    ICACHE->CR |= ICACHE_CR_CACHEINV;
    while (ICACHE->SR & ICACHE_SR_BUSYF) {
    }
    ICACHE->CR |= ICACHE_CR_EN;
}

__attribute__((noreturn)) static void boot_halt(const char *why)
{
    boot_set_status("BOOT_FAIL:", why ? why : "unknown");
    // Blink WeAct STM32U585 onboard blue LED (PC13) forever; never jump to unverified code.
    RCC->AHB2ENR1 |= RCC_AHB2ENR1_GPIOCEN;
    (void)RCC->AHB2ENR1;
    GPIOC->MODER = (GPIOC->MODER & ~(3u << (2 * 13))) | (1u << (2 * 13));
    for (;;) {
        GPIOC->ODR ^= (1u << 13);
        for (volatile uint32_t d = 0; d < 4000000u; d++) {
        }
    }
}

__attribute__((noreturn)) static void boot_jump(uint32_t app_msp, uint32_t app_entry)
{
    __disable_irq();
    SysTick->CTRL = 0;
    SysTick->LOAD = 0;
    SysTick->VAL = 0;
    for (uint32_t i = 0; i < 8u; i++) {
        NVIC->ICER[i] = 0xFFFFFFFFu;
        NVIC->ICPR[i] = 0xFFFFFFFFu;
    }
    ARM_MPU_Disable();
    __set_MSPLIM(0u);
    // Return ICACHE, SYSCLK (PLL1 -> MSIS), EPOD booster, and flash latency cleanly to reset
    // state before app Reset_Handler runs CMSIS SystemInit() (RM0456 §10.5.4).
    ICACHE->CR &= ~ICACHE_CR_EN;
    while (ICACHE->SR & ICACHE_SR_BUSYF) {
    }
    ICACHE->CR |= ICACHE_CR_CACHEINV;
    while (ICACHE->SR & ICACHE_SR_BUSYF) {
    }
    RCC->CFGR1 &= ~RCC_CFGR1_SW_Msk;
    while ((RCC->CFGR1 & RCC_CFGR1_SWS_Msk) != 0u) {
    }
    RCC->CR &= ~RCC_CR_PLL1ON;
    while (RCC->CR & RCC_CR_PLL1RDY) {
    }
    PWR->VOSR &= ~PWR_VOSR_BOOSTEN;
    while (PWR->VOSR & PWR_VOSR_BOOSTRDY) {
    }
    FLASH->ACR = (FLASH->ACR & ~FLASH_ACR_LATENCY_Msk) | FLASH_ACR_LATENCY_0WS;
    while ((FLASH->ACR & FLASH_ACR_LATENCY_Msk) != FLASH_ACR_LATENCY_0WS) {
    }
    SCB->VTOR = APP_CODE_ADDR;
    __DSB();
    __ISB();
    // Switch MSP, enable interrupts, and branch to app entry in a single inline-asm
    // sequence so the compiler cannot access the old stack frame after MSR msp.
    __asm volatile(
        "msr msp, %0\n"
        "dsb\n"
        "isb\n"
        "cpsie i\n"
        "bx %1\n"
        :
        : "r"(app_msp), "r"(app_entry)
        : "memory");
    for (;;) {
    }
}

static int boot_flash_wait(void)
{
    for (volatile uint32_t t = 0; t < 5000000u; t++) {
        if (!(FLASH->NSSR & (FLASH_NSSR_WDW | FLASH_NSSR_BSY))) {
            uint32_t err = FLASH->NSSR & BOOT_FLASH_ERR;
            FLASH->NSSR = err | FLASH_NSSR_EOP;
            return err ? -1 : 0;
        }
    }
    return -1;
}

static int boot_rb_program16(uint32_t off, const uint8_t data[16])
{
    if ((off & 15u) != 0u || off + 16u > RB_PAGE_SIZE)
        return -1;
    if (FLASH->NSCR & FLASH_NSCR_LOCK) {
        FLASH->NSKEYR = 0x45670123u;
        FLASH->NSKEYR = 0xCDEF89ABu;
    }
    if (boot_flash_wait() != 0) {
        FLASH->NSCR |= FLASH_NSCR_LOCK;
        return -1;
    }
    uint32_t w[4];
    memcpy(w, data, 16u);
    volatile uint32_t *dst = (volatile uint32_t *)(uintptr_t)(RB_PAGE_ADDR + off);
    FLASH->NSCR |= FLASH_NSCR_PG;
    __disable_irq();
    for (int i = 0; i < 4; i++)
        dst[i] = w[i];
    __DSB();
    __enable_irq();
    int rc = boot_flash_wait();
    FLASH->NSCR &= ~FLASH_NSCR_PG;
    FLASH->NSCR |= FLASH_NSCR_LOCK;
    if (ICACHE->CR & ICACHE_CR_EN) {
        ICACHE->CR |= ICACHE_CR_CACHEINV;
        while (ICACHE->SR & ICACHE_SR_BUSYF) {
        }
    }
    return rc;
}

static volatile uint32_t boot_rb_ecc_faults;
static volatile uint32_t boot_app_ecc_faults;
static volatile uint32_t boot_stage_ecc_faults;

static void boot_cache_invalidate(void)
{
    if (ICACHE->CR & ICACHE_CR_EN) {
        ICACHE->CR |= ICACHE_CR_CACHEINV;
        while (ICACHE->SR & ICACHE_SR_BUSYF) {
        }
    }
}

static int boot_flash_erase_page(uint32_t logical_addr)
{
    if ((logical_addr & (FW_PAGE_SIZE - 1u)) != 0u)
        return -1;
    // Strict address fence: ONLY Slot A (0x08020000..0x080FDFFF) or Slot B/commit (0x08100000..0x081DFFFF).
    // Never bootloader pages 0..14, never rollback page 15, never Bank 2 flashstore 0x081F0000..0x081FFFFF.
    bool in_slot_a = (logical_addr >= APP_HDR_ADDR && logical_addr < APP_SLOT_END);
    bool in_slot_b = (logical_addr >= STAGE_HDR_ADDR && logical_addr < STAGE_END_ADDR);
    if (!in_slot_a && !in_slot_b)
        return -1;

    if (FLASH->NSCR & FLASH_NSCR_LOCK) {
        FLASH->NSKEYR = 0x45670123u;
        FLASH->NSKEYR = 0xCDEF89ABu;
    }
    if (boot_flash_wait() != 0) {
        FLASH->NSCR |= FLASH_NSCR_LOCK;
        return -1;
    }
    bool swap = (FLASH->OPTR & FLASH_OPTR_SWAP_BANK) != 0u;
    bool phys_bank2 = in_slot_b != swap;
    uint32_t page = (logical_addr & 0xFFFFFu) / FW_PAGE_SIZE;
    uint32_t bker = phys_bank2 ? FLASH_NSCR_BKER : 0u;
    FLASH->NSCR = (FLASH->NSCR & ~(FLASH_NSCR_PNB_Msk | FLASH_NSCR_BKER | FLASH_NSCR_PG)) | FLASH_NSCR_PER | bker |
                  (page << FLASH_NSCR_PNB_Pos);
    FLASH->NSCR |= FLASH_NSCR_STRT;
    int rc = boot_flash_wait();
    FLASH->NSCR &= ~(FLASH_NSCR_PER | FLASH_NSCR_BKER | FLASH_NSCR_PNB_Msk);
    FLASH->NSCR |= FLASH_NSCR_LOCK;
    boot_cache_invalidate();
    return rc;
}

static int boot_slot_a_program16(uint32_t logical_addr, const uint8_t data[16])
{
    if ((logical_addr & 15u) != 0u || logical_addr < APP_HDR_ADDR || logical_addr + 16u > APP_SLOT_END)
        return -1;
    if (FLASH->NSCR & FLASH_NSCR_LOCK) {
        FLASH->NSKEYR = 0x45670123u;
        FLASH->NSKEYR = 0xCDEF89ABu;
    }
    if (boot_flash_wait() != 0) {
        FLASH->NSCR |= FLASH_NSCR_LOCK;
        return -1;
    }
    uint32_t w[4];
    memcpy(w, data, 16u);
    volatile uint32_t *dst = (volatile uint32_t *)(uintptr_t)logical_addr;
    FLASH->NSCR |= FLASH_NSCR_PG;
    __disable_irq();
    for (int i = 0; i < 4; i++)
        dst[i] = w[i];
    __DSB();
    __enable_irq();
    int rc = boot_flash_wait();
    FLASH->NSCR &= ~FLASH_NSCR_PG;
    FLASH->NSCR |= FLASH_NSCR_LOCK;
    return rc;
}

static bool boot_take_rb_ecc_fault(void)
{
    uint32_t primask = __get_PRIMASK();
    __disable_irq();
    bool hit = boot_rb_ecc_faults != 0u;
    boot_rb_ecc_faults = 0u;
    // Clear any single-bit ECCC while preserving ECCIE so FLASH_IRQHandler stays active.
    if (FLASH->ECCR & FLASH_ECCR_ECCC)
        FLASH->ECCR = FLASH_ECCR_ECCIE | FLASH_ECCR_ECCC;
    __set_PRIMASK(primask);
    return hit;
}

// Promptly clear single-bit ECC corrections so subsequent ECCD NMIs always capture
// the faulting address rather than freezing on a stale ECCC (RM0456 sec 7.3.2).
void FLASH_IRQHandler(void)
{
    if (FLASH->ECCR & FLASH_ECCR_ECCC)
        FLASH->ECCR = FLASH_ECCR_ECCIE | FLASH_ECCR_ECCC;
}

// Handle flash ECC double errors (NMI) on the anti-rollback page, Slot A, or Slot B so a
// power-cut torn quad-word during rb_advance(), staging, or A/B copy never hangs the bootloader.
void NMI_Handler(void)
{
    uint32_t e = FLASH->ECCR;
    if ((e & FLASH_ECCR_ECCD) && !(e & FLASH_ECCR_SYSF_ECC)) {
        uint32_t off = e & FLASH_ECCR_ADDR_ECC_Msk;
        bool swap = (FLASH->OPTR & FLASH_OPTR_SWAP_BANK) != 0u;
        bool phys_bank2 = (e & FLASH_ECCR_BK_ECC) != 0u;
        bool in_logical_bank1 = (phys_bank2 == swap);
        uint32_t logical_addr = (in_logical_bank1 ? 0x08000000u : 0x08100000u) + off;
        if (logical_addr >= RB_PAGE_ADDR && logical_addr < RB_PAGE_ADDR + RB_PAGE_SIZE) {
            boot_rb_ecc_faults++;
            boot_cache_invalidate();
            FLASH->ECCR = (e & FLASH_ECCR_ECCIE) | FLASH_ECCR_ECCD | (e & FLASH_ECCR_ECCC);
            return;
        }
        if (logical_addr >= APP_HDR_ADDR && logical_addr < APP_SLOT_END) {
            boot_app_ecc_faults++;
            boot_cache_invalidate();
            FLASH->ECCR = (e & FLASH_ECCR_ECCIE) | FLASH_ECCR_ECCD | (e & FLASH_ECCR_ECCC);
            return;
        }
        if (logical_addr >= STAGE_HDR_ADDR && logical_addr < STAGE_END_ADDR) {
            boot_stage_ecc_faults++;
            boot_cache_invalidate();
            FLASH->ECCR = (e & FLASH_ECCR_ECCIE) | FLASH_ECCR_ECCD | (e & FLASH_ECCR_ECCC);
            return;
        }
    }
    boot_halt("flash ECC/NMI fault");
}

static volatile const uint32_t k_boot_valid = FW_VALID;
static volatile const uint32_t k_boot_valid_inv = ~FW_VALID;
static volatile const uint32_t k_commit_valid = FW_COMMIT_VALID;
static volatile const uint32_t k_commit_valid_inv = ~FW_COMMIT_VALID;

// Power-cut-safe A/B update installer: if Bank 2 Slot B has a matching user-approved
// commit record at STAGE_COMMIT_ADDR (dual-checked against Hamming-distant sentinels),
// passes full glitch-hardened 2-of-3 hybrid Schnorr + ML-DSA-65 + ARM vector verification
// with version >= min_ver, AND the anti-rollback page has room if version advances,
// copy Slot B -> Slot A, re-verify Slot A, advance rollback floor, and ONLY THEN clear
// Slot B's commit marker & header.
static void boot_try_install_stage(const uint8_t *rb_page, uint32_t persisted_ver, uint32_t next_slot, uint32_t min_ver)
{
    FLASH->ECCR = FLASH_ECCR_ECCIE | FLASH_ECCR_ECCC;
    boot_stage_ecc_faults = 0u;
    const fw_stage_commit_t *commit = (const fw_stage_commit_t *)(uintptr_t)STAGE_COMMIT_ADDR;
    const uint8_t *stage_img = (const uint8_t *)(uintptr_t)STAGE_HDR_ADDR;
    const fw_header_t *stage_hdr = (const fw_header_t *)stage_img;

    // First independent glitch-hardened commit check (prevents unapproved USB upload from installing).
    volatile uint32_t c1 = fw_stage_commit_check(commit, stage_hdr);
    if (boot_stage_ecc_faults != 0u || c1 != k_commit_valid || ~c1 != k_commit_valid_inv)
        return;

    uint32_t stage_payload_sz = le32((const uint8_t *)&stage_hdr->payload_size);
    if (boot_stage_ecc_faults != 0u || stage_payload_sz < APP_VT_BYTES || stage_payload_sz > APP_MAX_SIZE)
        return;

    uint32_t stage_ver = 0u;
    const char *why = "stage verify failed";
    volatile uint32_t r = fw_verify(stage_img, (size_t)FW_HEADER_SIZE + stage_payload_sz, boot_keys, min_ver,
                                    &stage_ver, &why);
    if (boot_stage_ecc_faults != 0u || r != k_boot_valid || ~r != k_boot_valid_inv)
        return;
    if (stage_ver < min_ver)
        return;

    uint32_t smsp1 = 0u, sentry1 = 0u, smsp2 = 0u, sentry2 = 0u;
    const char *vwhy = "stage vectors invalid";
    volatile int vrc1 = fw_check_arm_vectors((const uint8_t *)(uintptr_t)STAGE_CODE_ADDR, stage_payload_sz,
                                             APP_CODE_ADDR, APP_VT_WORDS, 0x20000000u, 0x200C0000u, &smsp1, &sentry1,
                                             &vwhy);
    volatile int vrc2 = fw_check_arm_vectors((const uint8_t *)(uintptr_t)STAGE_CODE_ADDR, stage_payload_sz,
                                             APP_CODE_ADDR, APP_VT_WORDS, 0x20000000u, 0x200C0000u, &smsp2, &sentry2,
                                             &vwhy);
    if (boot_stage_ecc_faults != 0u || vrc1 != 0 || vrc2 != 0 || smsp1 != smsp2 || sentry1 != sentry2)
        return;

    // Pre-erase rollback capacity check: if the append-only rollback log does not have at
    // least 2 slots remaining (current + 1 power-cut recovery slot) when version advances,
    // retire the un-installable commit BEFORE touching Slot A.
    bool rb_has_room = (stage_ver <= persisted_ver) || (next_slot + 1u < (RB_PAGE_SIZE / RB_PAIR_SIZE));
    if (!rb_has_room) {
        (void)boot_flash_erase_page(STAGE_COMMIT_ADDR);
        return;
    }

    // Second independent glitch-hardened commit check right before erasing Slot A!
    volatile uint32_t c2 = fw_stage_commit_check(commit, stage_hdr);
    if (boot_stage_ecc_faults != 0u || c2 != k_commit_valid || ~c2 != k_commit_valid_inv)
        return;
    if (!boot_stage_should_install(c2 == k_commit_valid, r == k_boot_valid, vrc1 == 0 && vrc2 == 0,
                                   boot_stage_ecc_faults != 0u, rb_has_room, stage_ver, min_ver))
        return;

    uint32_t total = (uint32_t)FW_HEADER_SIZE + stage_payload_sz;
    const uint8_t *dst_img = (const uint8_t *)(uintptr_t)APP_HDR_ADDR;

    // If Slot A already holds the exact Slot B image (e.g. commit page failed to erase on a
    // previous boot), skip redundant Slot A erase/re-copy to avoid wearing out Slot A flash.
    FLASH->ECCR = FLASH_ECCR_ECCIE | FLASH_ECCR_ECCC;
    boot_app_ecc_faults = 0u;
    bool already_copied = (memcmp(dst_img, stage_img, total) == 0) &&
                          (boot_app_ecc_faults == 0u) && (boot_stage_ecc_faults == 0u);
    if (!already_copied) {
        boot_set_status("BOOT_UPD:", "copying slot B->A");
        uint32_t pages = (total + FW_PAGE_SIZE - 1u) / FW_PAGE_SIZE;
        for (uint32_t p = 0u; p < pages; p++) {
            if (boot_flash_erase_page(APP_HDR_ADDR + p * FW_PAGE_SIZE) != 0)
                boot_halt("update erase failed");
        }
        for (uint32_t off = 0u; off < total; off += 16u) {
            uint8_t qword[16];
            memset(qword, 0xFF, sizeof(qword));
            uint32_t chunk = (total - off >= 16u) ? 16u : (total - off);
            memcpy(qword, stage_img + off, chunk);
            if (boot_stage_ecc_faults != 0u)
                boot_halt("stage read ECC during copy");
            if (boot_slot_a_program16(APP_HDR_ADDR + off, qword) != 0)
                boot_halt("update program failed");
        }
        boot_cache_invalidate();
    }

    // Verify Slot A matches Slot B byte-for-byte and passes full cryptographic verification
    // BEFORE advancing rollback or clearing Slot B's commit marker!
    FLASH->ECCR = FLASH_ECCR_ECCIE | FLASH_ECCR_ECCC;
    boot_app_ecc_faults = 0u;
    if (memcmp(dst_img, stage_img, total) != 0 || boot_app_ecc_faults != 0u || boot_stage_ecc_faults != 0u)
        boot_halt("update verify mismatch");

    uint32_t installed_ver = 0u;
    volatile uint32_t r2 = fw_verify(dst_img, total, boot_keys, min_ver, &installed_ver, &why);
    if (boot_app_ecc_faults != 0u || r2 != k_boot_valid || ~r2 != k_boot_valid_inv || installed_ver != stage_ver)
        boot_halt("installed app verify failed");

    if (rb_advance_ex(rb_page, RB_PAGE_SIZE, installed_ver, boot_rb_program16, boot_take_rb_ecc_fault) != 0)
        boot_halt("update rollback advance failed");

    // Slot A is now verified and rollback has advanced: retire Slot B commit marker and header.
    // Retry once, but do not brick a verified Slot A boot if the staging page won't erase.
    if (boot_flash_erase_page(STAGE_COMMIT_ADDR) != 0)
        (void)boot_flash_erase_page(STAGE_COMMIT_ADDR);
    (void)boot_flash_erase_page(STAGE_HDR_ADDR);
    boot_set_status("BOOT_UPD:", "complete");
}

int main(void)
{
    stm32_boot_mpu_init();
    boot_clock_160mhz();
    // Clear any latched ECCC and enable FLASH_IRQn so ECCC never freezes ECCD address capture.
    FLASH->ECCR = FLASH_ECCR_ECCIE | FLASH_ECCR_ECCC;
    NVIC_EnableIRQ(FLASH_IRQn);
    __enable_irq();

#ifdef BOOT_REQUIRE_WRP
    // Production PCB check: require hardware write-protection (WRP1A, UNLOCK=0)
    // across bootloader pages 0..14 and automatic SRAM erase on reset (SRAM_RST=0, SRAM2_RST=0).
    // Checked twice against distinct volatile Hamming-distant sentinels against glitch bypass.
    static volatile const uint32_t k_wrp_ok = BOOT_WRP_OK;
    static volatile const uint32_t k_wrp_ok_inv = ~BOOT_WRP_OK;
    volatile uint32_t wrp_ok1 = boot_wrp_provisioned_checked(FLASH->WRP1AR, FLASH->OPTR);
    volatile uint32_t wrp_ok2 = boot_wrp_provisioned_checked(FLASH->WRP1AR, FLASH->OPTR);
    if (wrp_ok1 != k_wrp_ok)
        boot_halt("WRP or SRAM_RST not provisioned");
    if (~wrp_ok2 != k_wrp_ok_inv)
        boot_halt("WRP or SRAM_RST not provisioned");
#endif

    // Read persistent monotonic anti-rollback floor twice (fail closed with UINT32_MAX).
    const uint8_t *rb_page = (const uint8_t *)(uintptr_t)RB_PAGE_ADDR;
    uint32_t persisted_ver = UINT32_MAX, persisted_ver2 = UINT32_MAX, next_slot = 0u, next_slot2 = 0u;
    volatile int rb_rc1 = rb_scan_ex(rb_page, RB_PAGE_SIZE, boot_take_rb_ecc_fault, &persisted_ver, &next_slot);
    volatile int rb_rc2 = rb_scan_ex(rb_page, RB_PAGE_SIZE, boot_take_rb_ecc_fault, &persisted_ver2, &next_slot2);
    if (rb_rc1 != 0 || rb_rc2 != 0 || persisted_ver != persisted_ver2 || next_slot != next_slot2 ||
        persisted_ver == UINT32_MAX)
        boot_halt("rollback state corrupt");
    uint32_t min_ver = persisted_ver > BOOT_MIN_VERSION ? persisted_ver : BOOT_MIN_VERSION;

    // Check Bank 2 Staging Slot B for a user-approved, 2-of-3 signed A/B firmware update.
    boot_try_install_stage(rb_page, persisted_ver, next_slot, min_ver);

    // Re-read rollback floor twice in case an update just raised it.
    persisted_ver = UINT32_MAX;
    persisted_ver2 = UINT32_MAX;
    rb_rc1 = rb_scan_ex(rb_page, RB_PAGE_SIZE, boot_take_rb_ecc_fault, &persisted_ver, &next_slot);
    rb_rc2 = rb_scan_ex(rb_page, RB_PAGE_SIZE, boot_take_rb_ecc_fault, &persisted_ver2, &next_slot2);
    if (rb_rc1 != 0 || rb_rc2 != 0 || persisted_ver != persisted_ver2 || next_slot != next_slot2 ||
        persisted_ver == UINT32_MAX)
        boot_halt("rollback state corrupt");
    if (persisted_ver > min_ver)
        min_ver = persisted_ver;

    FLASH->ECCR = FLASH_ECCR_ECCIE | FLASH_ECCR_ECCC;
    boot_app_ecc_faults = 0u;
    const uint8_t *img = (const uint8_t *)(uintptr_t)APP_HDR_ADDR;
    const fw_header_t *hdr = (const fw_header_t *)img;
    uint32_t payload_size = le32((const uint8_t *)&hdr->payload_size);
    if (boot_app_ecc_faults != 0u)
        boot_halt("app header ECC error");
    if (payload_size < APP_VT_BYTES || payload_size > APP_MAX_SIZE)
        boot_halt("invalid payload size");

    uint32_t ver = 0;
    const char *why = "verify failed";
    volatile uint32_t r = fw_verify(img, (size_t)FW_HEADER_SIZE + payload_size, boot_keys, min_ver, &ver, &why);
    if (boot_app_ecc_faults != 0u)
        boot_halt("app flash ECC error");
    if (r != k_boot_valid)
        boot_halt(why);
    if (~r != k_boot_valid_inv)
        boot_halt("fault check");

    // Validate full 142-word STM32U585 vector table strictly inside the authenticated payload (checked twice).
    uint32_t app_msp = 0u, app_entry = 0u, app_msp2 = 0u, app_entry2 = 0u;
    const char *vwhy = "invalid vectors";
    volatile int vrc1 = fw_check_arm_vectors((const uint8_t *)(uintptr_t)APP_CODE_ADDR, payload_size, APP_CODE_ADDR,
                                             APP_VT_WORDS, 0x20000000u, 0x200C0000u, &app_msp, &app_entry, &vwhy);
    volatile int vrc2 = fw_check_arm_vectors((const uint8_t *)(uintptr_t)APP_CODE_ADDR, payload_size, APP_CODE_ADDR,
                                             APP_VT_WORDS, 0x20000000u, 0x200C0000u, &app_msp2, &app_entry2, &vwhy);
    if (vrc1 != 0 || vrc2 != 0 || app_msp != app_msp2 || app_entry != app_entry2)
        boot_halt(vwhy);
    if (boot_app_ecc_faults != 0u)
        boot_halt("app vector ECC error");

    // Persist monotonic version floor and dual-rescan before handing control to the verified image.
    volatile int adv_rc = rb_advance_ex(rb_page, RB_PAGE_SIZE, ver, boot_rb_program16, boot_take_rb_ecc_fault);
    if (adv_rc != 0)
        boot_halt("rollback advance failed");
    persisted_ver = UINT32_MAX;
    persisted_ver2 = UINT32_MAX;
    rb_rc1 = rb_scan_ex(rb_page, RB_PAGE_SIZE, boot_take_rb_ecc_fault, &persisted_ver, &next_slot);
    rb_rc2 = rb_scan_ex(rb_page, RB_PAGE_SIZE, boot_take_rb_ecc_fault, &persisted_ver2, &next_slot2);
    if (rb_rc1 != 0 || rb_rc2 != 0 || persisted_ver != persisted_ver2 || persisted_ver < ver)
        boot_halt("rollback verify failed");

    boot_set_status("BOOT_OK:", "jumping");
    boot_jump(app_msp, app_entry);
}
