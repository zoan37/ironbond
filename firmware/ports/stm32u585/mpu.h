#pragma once

#include <stdint.h>

#include "stm32u585xx.h"

extern uint32_t _ebss;

// Enable ARMv8-M MPU (strict W^X, deny-by-default) and Cortex-M33 MSPLIM stack guard.
//   Region 0: 0x08000000..0x081EFFFF  Code Flash        RO + Exec  (Normal WT-RA)
//   Region 1: 0x081F0000..0x081FFFFF  Bank 2 Flashstore RW + XN    (Device-nGnRnE)
//   Region 2: 0x20000000..0x200BFFFF  SRAM1+2+3 (768KB) RW + XN    (Normal WB-RWA)
//   Region 3: 0x40000000..0x5FFFFFFF  Peripherals       RW + XN    (Device-nGnRnE)
// PPB (0xE0000000..0xE00FFFFF) remains accessible to privileged code per ARMv8-M.
// Everything else faults (PRIVDEFENA = 0).
static inline void stm32_mpu_init(uint32_t heap_reserve_bytes)
{
    ARM_MPU_Disable();

    // Attr 0: Normal, Outer/Inner Write-Through, Read-Allocate (Flash)
    ARM_MPU_SetMemAttr(0u, ARM_MPU_ATTR(ARM_MPU_ATTR_MEMORY_(0u, 0u, 1u, 0u), ARM_MPU_ATTR_MEMORY_(0u, 0u, 1u, 0u)));
    // Attr 1: Normal, Outer/Inner Write-Back, Read/Write-Allocate (SRAM)
    ARM_MPU_SetMemAttr(1u, ARM_MPU_ATTR(ARM_MPU_ATTR_MEMORY_(0u, 1u, 1u, 1u), ARM_MPU_ATTR_MEMORY_(0u, 1u, 1u, 1u)));
    // Attr 2: Device-nGnRnE (Peripherals & Flashstore quad-word writes)
    ARM_MPU_SetMemAttr(2u, ARM_MPU_ATTR(ARM_MPU_ATTR_DEVICE, ARM_MPU_ATTR_DEVICE_nGnRnE));

    // Region 0: Code flash (RO, executable)
    ARM_MPU_SetRegion(0u, ARM_MPU_RBAR(0x08000000u, ARM_MPU_SH_NON, 1u, 0u, 0u), ARM_MPU_RLAR(0x081EFFE0u, 0u));
    // Region 1: Bank 2 flashstore (RW, execute-never)
    ARM_MPU_SetRegion(1u, ARM_MPU_RBAR(0x081F0000u, ARM_MPU_SH_NON, 0u, 0u, 1u), ARM_MPU_RLAR(0x081FFFE0u, 2u));
    // Region 2: All 768 KB SRAM (RW, execute-never)
    ARM_MPU_SetRegion(2u, ARM_MPU_RBAR(0x20000000u, ARM_MPU_SH_NON, 0u, 0u, 1u), ARM_MPU_RLAR(0x200BFFE0u, 1u));
    // Region 3: Peripherals (RW, execute-never)
    ARM_MPU_SetRegion(3u, ARM_MPU_RBAR(0x40000000u, ARM_MPU_SH_NON, 0u, 0u, 1u), ARM_MPU_RLAR(0x5FFFFFE0u, 2u));

    // Clear any unused regions (STM32U585 has 8 MPU regions).
    for (uint32_t r = 4u; r < 8u; r++)
        ARM_MPU_ClrRegion(r);

    // Enable MemManage, BusFault, and UsageFault handlers (for XN and STKOF traps).
    SCB->SHCSR |= SCB_SHCSR_MEMFAULTENA_Msk | SCB_SHCSR_BUSFAULTENA_Msk | SCB_SHCSR_USGFAULTENA_Msk;

    // Hardware stack-overflow limit: trap before MSP can reach .bss / heap.
    uint32_t limit = ((uint32_t)(uintptr_t)&_ebss + heap_reserve_bytes + 7u) & ~7u;
    if (limit < __get_MSP())
        __set_MSPLIM(limit);

    // Enable MPU (strict deny-by-default: PRIVDEFENA = 0, active in HardFault/NMI too).
    ARM_MPU_Enable(MPU_CTRL_HFNMIENA_Msk);
}
