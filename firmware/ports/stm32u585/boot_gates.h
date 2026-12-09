// Hardware option-byte safety gates for the STM32U585 bootloader.
// Extracted so both boot_main.c and CBMC (proof_lean_stm32_gates.c) check the
// exact same bitfield predicate against Lean 4's bootWrpProvisioned spec.
#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "stm32u585xx.h"

#define BOOT_WRP_OK 0x5A3C96C3u

static inline bool boot_wrp_provisioned(uint32_t wrp, uint32_t optr)
{
    uint32_t wrp_start = (wrp & FLASH_WRP1AR_WRP1A_PSTRT_Msk) >> FLASH_WRP1AR_WRP1A_PSTRT_Pos;
    uint32_t wrp_end = (wrp & FLASH_WRP1AR_WRP1A_PEND_Msk) >> FLASH_WRP1AR_WRP1A_PEND_Pos;
    // Require WRP1A locked across exact bootloader pages 0..14 (leaving page 15
    // writable for monotonic rollback updates), SWAP_BANK=0 so physical Bank 1
    // maps to 0x08000000, and hardware SRAM/SRAM2 erase on reset.
    if ((wrp & FLASH_WRP1AR_UNLOCK) || wrp_start != 0u || wrp_end != 14u ||
        (optr & (FLASH_OPTR_SRAM_RST | FLASH_OPTR_SRAM2_RST | FLASH_OPTR_SWAP_BANK)) != 0u)
        return false;
    return true;
}

static inline uint32_t boot_wrp_provisioned_checked(uint32_t wrp, uint32_t optr)
{
    return boot_wrp_provisioned(wrp, optr) ? BOOT_WRP_OK : 0xA5C3693Cu;
}
