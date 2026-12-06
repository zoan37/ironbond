// STM32U585 Hybrid Post-Quantum Bootloader (IBFW v2).
//
// Lives at 0x08000000..0x0801FFFF (128 KB). Before jumping to the application
// at 0x08024000, verifies the 16 KB IBFW v2 header at 0x08020000 using the
// glitch-hardened fw_verify() (2-of-3 hybrid BIP340 Schnorr + NIST FIPS 204
// ML-DSA-65 signatures, checked twice). Zero heap, strict W^X MPU + MSPLIM.
#include <stdint.h>
#include <string.h>

#include "boot_keys.h"
#include "fwimage.h"
#include "mpu.h"
#include "rollback.h"
#include "stm32u585xx.h"

#define RB_PAGE_ADDR   0x0801E000u  // Dedicated 8 KB monotonic anti-rollback page (page 15)
#define RB_PAGE_SIZE   FLASH_PAGE_SIZE
#define APP_HDR_ADDR   0x08020000u
#define APP_CODE_ADDR  (APP_HDR_ADDR + FW_HEADER_SIZE)  // 0x08024000
#define APP_END_ADDR   0x081F0000u                      // Bank 2 flashstore starts at 0x081F0000
#define APP_MAX_SIZE   (APP_END_ADDR - APP_CODE_ADDR)
#define APP_VT_WORDS   142u                             // STM32U585 full vector table (568 bytes; verified in stm32u585_app.ld)
#define APP_VT_BYTES   (APP_VT_WORDS * 4u)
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
    SCB->VTOR = APP_CODE_ADDR;
    __DSB();
    __ISB();
    __set_MSP(app_msp);
    __DSB();
    __ISB();
    __enable_irq();
    ((void (*)(void))(uintptr_t)app_entry)();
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

static void boot_cache_invalidate(void)
{
    if (ICACHE->CR & ICACHE_CR_EN) {
        ICACHE->CR |= ICACHE_CR_CACHEINV;
        while (ICACHE->SR & ICACHE_SR_BUSYF) {
        }
    }
}

static bool boot_take_rb_ecc_fault(void)
{
    uint32_t primask = __get_PRIMASK();
    __disable_irq();
    bool hit = boot_rb_ecc_faults != 0u;
    boot_rb_ecc_faults = 0u;
    // Clear any single-bit ECCC so future ECCD address capture/NMI is never masked.
    if (FLASH->ECCR & FLASH_ECCR_ECCC)
        FLASH->ECCR = FLASH_ECCR_ECCC;
    __set_PRIMASK(primask);
    return hit;
}

// Handle flash ECC double errors (NMI) on the anti-rollback page or app slot so a
// power-cut torn quad-word during rb_advance() or flashing never hangs the bootloader.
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
            FLASH->ECCR = FLASH_ECCR_ECCD | (e & FLASH_ECCR_ECCC);
            return;
        }
        if (logical_addr >= APP_HDR_ADDR && logical_addr < APP_END_ADDR) {
            boot_app_ecc_faults++;
            boot_cache_invalidate();
            FLASH->ECCR = FLASH_ECCR_ECCD | (e & FLASH_ECCR_ECCC);
            return;
        }
    }
    boot_halt("flash ECC/NMI fault");
}

static volatile const uint32_t k_boot_valid = FW_VALID;
static volatile const uint32_t k_boot_valid_inv = ~FW_VALID;

int main(void)
{
    stm32_boot_mpu_init();
    boot_clock_160mhz();
    // Clear any latched ECCC so double-error NMI address capture is armed from boot.
    FLASH->ECCR = FLASH_ECCR_ECCC;

#ifdef BOOT_REQUIRE_WRP
    // Production PCB check: require hardware write-protection (WRP1A, UNLOCK=0)
    // across bootloader pages 0..14 and automatic SRAM erase on reset (SRAM_RST=0, SRAM2_RST=0).
    uint32_t wrp = FLASH->WRP1AR;
    uint32_t wrp_start = (wrp & FLASH_WRP1AR_WRP1A_PSTRT_Msk) >> FLASH_WRP1AR_WRP1A_PSTRT_Pos;
    uint32_t wrp_end = (wrp & FLASH_WRP1AR_WRP1A_PEND_Msk) >> FLASH_WRP1AR_WRP1A_PEND_Pos;
    uint32_t optr = FLASH->OPTR;
    if ((wrp & FLASH_WRP1AR_UNLOCK) || wrp_start != 0u || wrp_end < 14u ||
        (optr & (FLASH_OPTR_SRAM_RST | FLASH_OPTR_SRAM2_RST)) != 0u)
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

    // Persist monotonic version floor before handing control to the verified image.
    if (rb_advance_ex(rb_page, RB_PAGE_SIZE, ver, boot_rb_program16, boot_take_rb_ecc_fault) != 0)
        boot_halt("rollback advance failed");

    boot_set_status("BOOT_OK:", "jumping");
    boot_jump(app_msp, app_entry);
}
