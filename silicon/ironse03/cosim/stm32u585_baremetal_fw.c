// ============================================================================
// Bare-Metal STM32U585CIU6 Cortex-M33 Firmware (Real SPI2 + GPIOB + RNG MMIO)
// ============================================================================
// Compiled with arm-none-eabi-gcc -mcpu=cortex-m33 -mthumb -Os into a real
// STM32U585 ARMv8-M binary executed by Unicorn Cortex-M33 and bridged over
// 5 virtual SPI wires (SCK/MOSI/MISO/CS_N/IRQ) into Verilator IronSE-03 RTL!
// ============================================================================
#include "se_ironse03.h"
#include <stdint.h>
#include <string.h>

void *memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0; i < n; i++) d[i] = s[i];
    return dst;
}

void *memset(void *dst, int v, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    for (size_t i = 0; i < n; i++) d[i] = (uint8_t)v;
    return dst;
}

// Real STM32U585 Hardware Peripheral MMIO Addresses (RM0456)
#define SPI2_BASE   0x40003800u
#define SPI2_CR1    (*(volatile uint32_t *)(SPI2_BASE + 0x00u))
#define SPI2_CR2    (*(volatile uint32_t *)(SPI2_BASE + 0x04u))
#define SPI2_CFG1   (*(volatile uint32_t *)(SPI2_BASE + 0x08u))
#define SPI2_CFG2   (*(volatile uint32_t *)(SPI2_BASE + 0x0Cu))
#define SPI2_SR     (*(volatile uint32_t *)(SPI2_BASE + 0x14u))
#define SPI2_IFCR   (*(volatile uint32_t *)(SPI2_BASE + 0x18u))
#define SPI2_TXDR8  (*(volatile uint8_t  *)(SPI2_BASE + 0x20u))
#define SPI2_RXDR8  (*(volatile uint8_t  *)(SPI2_BASE + 0x30u))

#define GPIOB_BASE  0x42020400u
#define GPIOB_IDR   (*(volatile uint32_t *)(GPIOB_BASE + 0x10u))
#define GPIOB_BSRR  (*(volatile uint32_t *)(GPIOB_BASE + 0x18u))

#define RNG_BASE    0x420C0800u
#define RNG_CR      (*(volatile uint32_t *)(RNG_BASE + 0x00u))
#define RNG_SR      (*(volatile uint32_t *)(RNG_BASE + 0x04u))
#define RNG_DR      (*(volatile uint32_t *)(RNG_BASE + 0x08u))

// Testbench result mailbox in SRAM1
typedef struct {
    uint32_t magic;       // 0x53453033 ("SE03") on success, 0xDEADxxxx on fail
    uint32_t stage_mask;  // Bitmask of passed stages
    uint32_t fail_code;
    uint32_t fuses_F;
    uint32_t attempts_after_bad;
    uint8_t  pair_key[32];
    uint8_t  derived_key[32];
} cosim_mailbox_t;

#define MAILBOX ((volatile cosim_mailbox_t *)0x2000FF00u)

static void stm32_spi2_init(void) {
    SPI2_CR1  = 0u;
    SPI2_CFG1 = (7u << 0) | (2u << 28); // DSIZE=8-bit, MBR=/8 (Mode-0 safe <= clk/6!)
    SPI2_CFG2 = (1u << 22) | (1u << 26); // MASTER=1, SSM=1, CPOL=0, CPHA=0
    SPI2_CR1  = (1u << 12) | (1u << 0);  // SSI=1, SPE=1
    RNG_CR    = (1u << 2);               // RNGEN=1
    GPIOB_BSRR = (1u << 12);             // PB12 (CS_N) = HIGH
}

static void stm32_cs_set(void *ctx, bool cs_n_high) {
    (void)ctx;
    if (cs_n_high) GPIOB_BSRR = (1u << 12);       // Set PB12 = 1
    else           GPIOB_BSRR = (1u << (12 + 16)); // Reset PB12 = 0
}

static void stm32_spi_xfer(void *ctx, const uint8_t *tx, uint8_t *rx, size_t len) {
    (void)ctx;
    for (size_t i = 0; i < len; i++) {
        while ((SPI2_SR & (1u << 1)) == 0u) {} // Wait TXP
        SPI2_TXDR8 = tx ? tx[i] : 0u;
        while ((SPI2_SR & (1u << 0)) == 0u) {} // Wait RXP
        uint8_t b = SPI2_RXDR8;
        if (rx) rx[i] = b;
    }
}

static bool stm32_irq_ready(void *ctx) {
    (void)ctx;
    return (GPIOB_IDR & (1u << 10)) != 0u; // PB10 = IRQ_RESP_READY
}

static void stm32_get_random(void *ctx, uint8_t *out, size_t len) {
    (void)ctx;
    size_t pos = 0;
    while (pos < len) {
        while ((RNG_SR & 1u) == 0u) {} // Wait DRDY
        uint32_t r = RNG_DR;
        for (int k = 0; k < 4 && pos < len; k++) {
            out[pos++] = (uint8_t)(r >> (k * 8));
        }
    }
}

static void fail_halt(uint32_t code) {
    MAILBOX->magic     = 0xDEAD0000u | (code & 0xFFFFu);
    MAILBOX->fail_code = code;
    __asm__ volatile("bkpt #0");
    for (;;) {}
}

void Reset_Handler(void) {
    stm32_spi2_init();
    MAILBOX->magic      = 0u;
    MAILBOX->stage_mask = 0u;
    MAILBOX->fail_code  = 0u;

    se03_hal_t hal;
    hal.ctx            = NULL;
    hal.cs_set         = stm32_cs_set;
    hal.spi_xfer       = stm32_spi_xfer;
    hal.irq_ready      = stm32_irq_ready;
    hal.get_random     = stm32_get_random;
    hal.max_poll_iters = 500000u;

    se03_ctx_t se;
    se03_init(&se, &hal);

    // Stage 1: CMD_INFO over real STM32U585 SPI2 MMIO
    se03_info_t info;
    if (se03_info(&se, &info) != SE03_OK || info.rev != 0x35u || info.paired_lock)
        fail_halt(1);
    MAILBOX->stage_mask |= (1u << 0);

    // Stage 2: 1,024-pair PUF enroll + BCH(255,131,18) helper + Pair Once
    se03_helper_t helper;
    uint8_t pair_key[32];
    if (se03_factory_puf_enroll(&se, 64u, &helper) != SE03_OK)
        fail_halt(2);
    if (se03_pair_once(&se, SE03_MODE_PLFUSE, pair_key) != SE03_OK)
        fail_halt(3);
    for (int i = 0; i < 32; i++) MAILBOX->pair_key[i] = pair_key[i];
    MAILBOX->stage_mask |= (1u << 1);

    // Stage 3: Mutual-Auth PQ Session + Provision + d=2 3-share DOM HMAC Derive
    if (se03_open_session(&se, pair_key) != SE03_OK)
        fail_halt(4);
    uint8_t pin_ok[32], pin_bad[32], chal[32], sig1[32], sig2[32];
    for (int i = 0; i < 32; i++) {
        pin_ok[i]  = (uint8_t)(0x41u + (uint8_t)i);
        pin_bad[i] = (uint8_t)(0xAAu ^ (uint8_t)i);
        chal[i]    = (uint8_t)(0x10u + (uint8_t)i);
    }
    if (se03_provision(&se, pin_ok) != SE03_OK)
        fail_halt(5);
    if (se03_hmac_derive(&se, chal, sig1) != SE03_OK)
        fail_halt(6);
    for (int i = 0; i < 32; i++) MAILBOX->derived_key[i] = sig1[i];
    MAILBOX->stage_mask |= (1u << 2);

    // Stage 4: Lock -> Wrong PIN (ST_BAD_PIN, 9/10) -> Right PIN -> Exact HMAC Match
    if (se03_lock(&se) != SE03_OK)
        fail_halt(7);
    if (se03_release(&se, pin_bad) != SE03_ERR_STATUS || se.last_inner_status != SE03_ST_BAD_PIN)
        fail_halt(8);
    if (se03_info(&se, &info) != SE03_OK || info.attempts_left != 9u)
        fail_halt(9);
    MAILBOX->attempts_after_bad = info.attempts_left;
    MAILBOX->fuses_F            = info.active_F;
    if (se03_release(&se, pin_ok) != SE03_OK)
        fail_halt(10);
    if (se03_hmac_derive(&se, chal, sig2) != SE03_OK)
        fail_halt(11);
    for (int i = 0; i < 32; i++) {
        if (sig1[i] != sig2[i]) fail_halt(12);
    }
    MAILBOX->stage_mask |= (1u << 3);

    // Stage 5: NVM Export over AEAD SPI
    se03_nvm_blob_t blob;
    if (se03_nvm_export(&se, &blob) != SE03_OK)
        fail_halt(13);
    MAILBOX->stage_mask |= (1u << 4);

    se03_zeroize(&se);
    MAILBOX->magic = 0x53453033u; // "SE03" PASS!
    __asm__ volatile("bkpt #0");
    for (;;) {}
}

static void Default_Handler(void) {
    for (;;) {}
}

__attribute__((section(".isr_vector"), used))
const uint32_t g_vectors[142] = {
    0x2000FE00u,               // [0] Initial SP in SRAM1
    (uint32_t)Reset_Handler,   // [1] Reset_Handler
    (uint32_t)Default_Handler, // [2] NMI
    (uint32_t)Default_Handler, // [3] HardFault
    (uint32_t)Default_Handler, // [4] MemManage
    (uint32_t)Default_Handler, // [5] BusFault
    (uint32_t)Default_Handler, // [6] UsageFault
    0u, 0u, 0u, 0u,            // [7..10] Reserved
    (uint32_t)Default_Handler, // [11] SVCall
    (uint32_t)Default_Handler, // [12] DebugMon
    0u,                        // [13] Reserved
    (uint32_t)Default_Handler, // [14] PendSV
    (uint32_t)Default_Handler  // [15] SysTick (remaining [16..141] = 0 -> valid per fw_check_arm_vectors!)
};
