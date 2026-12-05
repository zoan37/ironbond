#pragma once

#include <stdint.h>

#include "stm32u585xx.h"

extern uint32_t _sflash;
extern uint32_t _eflash;
extern uint32_t _stack_limit;

// Enable ARMv8-M MPU (strict W^X, deny-by-default) and Cortex-M33 MSPLIM stack guard.
// Application regions:
//   Region 0: [_sflash, _eflash)      Authenticated Code Flash RO + Exec (Normal WT-RA)
//   Region 1: 0x081F0000..0x081FFFFF  Bank 2 Flashstore        RW + XN   (Device-nGnRnE)
//   Region 2: 0x20000000..0x200BFFFF  SRAM1+2+3 (768KB)        RW + XN   (Normal WB-RWA)
//   Region 3: 0x40000000..0x5FFFFFFF  Peripherals              RW + XN   (Device-nGnRnE)
// Bootloader (`is_boot = 1`) maps:
//   Region 0: [_sflash, _eflash)      Bootloader Code Flash    RO + Exec (Normal WT-RA)
//   Region 1: 0x0801E000..0x0801FFFF  Anti-rollback page       RW + XN   (Device-nGnRnE)
//   Region 2: 0x20000000..0x200BFFFF  SRAM1+2+3 (768KB)        RW + XN   (Normal WB-RWA)
//   Region 3: 0x40000000..0x5FFFFFFF  Peripherals              RW + XN   (Device-nGnRnE)
//   Region 4: 0x08020000..0x081EFFFF  App header + payload     RO + XN   (Normal WT-RA)
// PPB (0xE0000000..0xE00FFFFF) remains accessible to privileged code per ARMv8-M.
// Everything else (including unsigned trailing flash) faults (PRIVDEFENA = 0).
static inline void stm32_mpu_init_ex(int is_boot)
{
    ARM_MPU_Disable();

    // Attr 0: Normal, Outer/Inner Write-Through, Read-Allocate (Flash)
    ARM_MPU_SetMemAttr(0u, ARM_MPU_ATTR(ARM_MPU_ATTR_MEMORY_(0u, 0u, 1u, 0u), ARM_MPU_ATTR_MEMORY_(0u, 0u, 1u, 0u)));
    // Attr 1: Normal, Outer/Inner Write-Back, Read/Write-Allocate (SRAM)
    ARM_MPU_SetMemAttr(1u, ARM_MPU_ATTR(ARM_MPU_ATTR_MEMORY_(0u, 1u, 1u, 1u), ARM_MPU_ATTR_MEMORY_(0u, 1u, 1u, 1u)));
    // Attr 2: Device-nGnRnE (Peripherals & Flash quad-word writes)
    ARM_MPU_SetMemAttr(2u, ARM_MPU_ATTR(ARM_MPU_ATTR_DEVICE, ARM_MPU_ATTR_DEVICE_nGnRnE));

    // Region 0: Bound executable flash strictly to [_sflash, _eflash) (32-byte aligned by linker).
    uint32_t code_start = (uint32_t)(uintptr_t)&_sflash;
    uint32_t code_end = (uint32_t)(uintptr_t)&_eflash;
    uint32_t code_rlar = code_end > code_start + 32u ? (code_end - 32u) : code_start;
    ARM_MPU_SetRegion(0u, ARM_MPU_RBAR(code_start, ARM_MPU_SH_NON, 1u, 0u, 0u), ARM_MPU_RLAR(code_rlar, 0u));

    if (is_boot) {
        // Region 1: Bootloader monotonic anti-rollback page (RW, execute-never)
        ARM_MPU_SetRegion(1u, ARM_MPU_RBAR(0x0801E000u, ARM_MPU_SH_NON, 0u, 0u, 1u), ARM_MPU_RLAR(0x0801FFE0u, 2u));
    } else {
        // Region 1: Bank 2 flashstore (RW, execute-never)
        ARM_MPU_SetRegion(1u, ARM_MPU_RBAR(0x081F0000u, ARM_MPU_SH_NON, 0u, 0u, 1u), ARM_MPU_RLAR(0x081FFFE0u, 2u));
    }
    // Region 2: All 768 KB SRAM (RW, execute-never)
    ARM_MPU_SetRegion(2u, ARM_MPU_RBAR(0x20000000u, ARM_MPU_SH_NON, 0u, 0u, 1u), ARM_MPU_RLAR(0x200BFFE0u, 1u));
    // Region 3: Peripherals (RW, execute-never)
    ARM_MPU_SetRegion(3u, ARM_MPU_RBAR(0x40000000u, ARM_MPU_SH_NON, 0u, 0u, 1u), ARM_MPU_RLAR(0x5FFFFFE0u, 2u));

    uint32_t first_unused = 4u;
    if (is_boot) {
        // Region 4: Application header + slot (RO, execute-never during verification)
        ARM_MPU_SetRegion(4u, ARM_MPU_RBAR(0x08020000u, ARM_MPU_SH_NON, 1u, 0u, 1u), ARM_MPU_RLAR(0x081EFFE0u, 0u));
        first_unused = 5u;
    }
    for (uint32_t r = first_unused; r < 8u; r++)
        ARM_MPU_ClrRegion(r);

    // Enable MemManage, BusFault, and UsageFault handlers (for XN and STKOF traps).
    SCB->SHCSR |= SCB_SHCSR_MEMFAULTENA_Msk | SCB_SHCSR_BUSFAULTENA_Msk | SCB_SHCSR_USGFAULTENA_Msk;

    // Hardware stack-overflow limit: uses the exact same _stack_limit == _heap_end boundary as _sbrk().
    uint32_t limit = ((uint32_t)(uintptr_t)&_stack_limit + 7u) & ~7u;
    if (limit < __get_MSP())
        __set_MSPLIM(limit);

    // Enable MPU (strict deny-by-default: PRIVDEFENA = 0, active in HardFault/NMI too).
    ARM_MPU_Enable(MPU_CTRL_HFNMIENA_Msk);
}

static inline void stm32_mpu_init(void) { stm32_mpu_init_ex(0); }
static inline void stm32_boot_mpu_init(void) { stm32_mpu_init_ex(1); }
