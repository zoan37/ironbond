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
#define APP_VT_WORDS   147u                             // STM32U585 full vector table (588 bytes)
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

static volatile const uint32_t k_boot_valid = FW_VALID;
static volatile const uint32_t k_boot_valid_inv = ~FW_VALID;

int main(void)
{
    stm32_boot_mpu_init();
    boot_clock_160mhz();

    // Read persistent monotonic anti-rollback floor; fail closed if rollback page is corrupted.
    const uint8_t *rb_page = (const uint8_t *)(uintptr_t)RB_PAGE_ADDR;
    uint32_t persisted_ver = 0u, next_slot = 0u;
    if (rb_scan(rb_page, RB_PAGE_SIZE, &persisted_ver, &next_slot) != 0)
        boot_halt("rollback state corrupt");
    uint32_t min_ver = persisted_ver > BOOT_MIN_VERSION ? persisted_ver : BOOT_MIN_VERSION;

    const uint8_t *img = (const uint8_t *)(uintptr_t)APP_HDR_ADDR;
    const fw_header_t *hdr = (const fw_header_t *)img;
    uint32_t payload_size = le32((const uint8_t *)&hdr->payload_size);
    if (payload_size < APP_VT_BYTES || payload_size > APP_MAX_SIZE)
        boot_halt("invalid payload size");

    uint32_t ver = 0;
    const char *why = "verify failed";
    volatile uint32_t r = fw_verify(img, (size_t)FW_HEADER_SIZE + payload_size, boot_keys, min_ver, &ver, &why);
    if (r != k_boot_valid)
        boot_halt(why);
    if (~r != k_boot_valid_inv)
        boot_halt("fault check");

    // Validate full vector table strictly inside the authenticated payload [APP_CODE_ADDR + VT, APP_CODE_ADDR + payload_size).
    const uint32_t *vt = (const uint32_t *)(uintptr_t)APP_CODE_ADDR;
    uint32_t app_limit = APP_CODE_ADDR + payload_size;
    uint32_t app_msp = vt[0];
    uint32_t app_entry = vt[1];
    if (app_msp <= 0x20000000u || app_msp > 0x200C0000u || (app_msp & 7u) != 0u)
        boot_halt("invalid app MSP");
    if ((app_entry & 1u) == 0u)
        boot_halt("invalid app entry");
    uint32_t entry_addr = app_entry & ~1u;
    if (entry_addr < APP_CODE_ADDR + APP_VT_BYTES || entry_addr + 2u > app_limit)
        boot_halt("app entry out of payload");
    for (uint32_t i = 2u; i < APP_VT_WORDS; i++) {
        uint32_t v = vt[i];
        if (v == 0u)
            continue;
        if ((v & 1u) == 0u)
            boot_halt("invalid app vector");
        uint32_t addr = v & ~1u;
        if (addr < APP_CODE_ADDR + APP_VT_BYTES || addr + 2u > app_limit)
            boot_halt("app vector out of payload");
    }

    // Persist monotonic version floor before handing control to the verified image.
    if (rb_advance(rb_page, RB_PAGE_SIZE, ver, boot_rb_program16) != 0)
        boot_halt("rollback advance failed");

    boot_set_status("BOOT_OK:", "jumping");
    boot_jump(app_msp, app_entry);
}
