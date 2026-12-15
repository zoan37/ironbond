#!/usr/bin/env python3
"""FULL BOOT-TO-ASIC CO-SIMULATION:
  Real ironbond-boot.bin (IBFW v2: 2-of-3 BIP340 Schnorr + NIST FIPS 204 ML-DSA-65)
    --> Verified Jump to 0x08024000 (stm32u585_baremetal_fw + se_ironse03.c)
    --> Real STM32U585 SPI2/GPIOB/RNG MMIO over 5 Virtual SPI Wires
    --> Live Verilator IronSE-03 Wave 10C ASIC RTL!
"""
import ctypes
import struct
import sys
import time

from unicorn import (
    UC_ARCH_ARM,
    UC_HOOK_INTR,
    UC_HOOK_MEM_READ,
    UC_HOOK_MEM_WRITE,
    UC_MODE_MCLASS,
    UC_MODE_THUMB,
    Uc,
)
from unicorn.arm_const import UC_ARM_REG_PC, UC_ARM_REG_SP

FLASH_BASE = 0x08000000
FLASH_SIZE = 0x00200000  # 2 MB STM32U585 Flash
SRAM_BASE  = 0x20000000
SRAM_SIZE  = 0x000C0000  # 768 KB SRAM
MAILBOX    = 0x2000FF00

SPI2_BASE   = 0x40003800
FLASH_REG   = 0x40022000
ICACHE_BASE = 0x40030400
GPIOB_BASE  = 0x42020400
GPIOC_BASE  = 0x42020800
RNG_BASE    = 0x420C0800
PWR_BASE    = 0x46020800
RCC_BASE    = 0x46020C00
SCB_BASE    = 0xE000E000


def main():
    boot_path, app_img_path, so_path = sys.argv[1], sys.argv[2], sys.argv[3]
    boot_bin = open(boot_path, "rb").read()
    app_img  = open(app_img_path, "rb").read()

    lib = ctypes.CDLL(so_path)
    lib.vsim_create.restype = ctypes.c_void_p
    lib.vsim_destroy.argtypes = [ctypes.c_void_p]
    lib.vsim_cs_set.argtypes = [ctypes.c_void_p, ctypes.c_int]
    lib.vsim_spi_byte.argtypes = [ctypes.c_void_p, ctypes.c_uint8]
    lib.vsim_spi_byte.restype = ctypes.c_uint8
    lib.vsim_irq_ready.argtypes = [ctypes.c_void_p]
    lib.vsim_irq_ready.restype = ctypes.c_int
    lib.vsim_stats.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_uint64),
        ctypes.POINTER(ctypes.c_uint64),
        ctypes.POINTER(ctypes.c_uint64),
        ctypes.POINTER(ctypes.c_uint64),
    ]

    vsim = lib.vsim_create()
    mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)

    # Map erased Flash (all 0xFF like real STM32U585 Flash!), SRAM, and full MMIO spaces
    mu.mem_map(FLASH_BASE, FLASH_SIZE)
    mu.mem_write(FLASH_BASE, b"\xFF" * FLASH_SIZE)
    mu.mem_write(FLASH_BASE, boot_bin)
    mu.mem_write(0x08020000, app_img)

    mu.mem_map(SRAM_BASE, SRAM_SIZE)
    mu.mem_map(0x40000000, 0x00100000)  # APB/AHB1 (SPI2, FLASH_REG, ICACHE)
    mu.mem_map(0x42000000, 0x00100000)  # AHB2 (GPIOB, GPIOC, RNG)
    mu.mem_map(0x46000000, 0x00100000)  # AHB3 (PWR, RCC)
    mu.mem_map(0xE0000000, 0x00100000)  # SCS / SCB / NVIC / MPU / SysTick

    init_sp, reset_vec = struct.unpack("<II", boot_bin[:8])
    mu.reg_write(UC_ARM_REG_SP, init_sp)

    st = {
        "rx_byte": 0, "rx_valid": 0, "mmio_ops": 0,
        "rng": 0xCAFEBABE12345678,
        "rcc_cfgr1": 0, "rcc_cr": 0, "pwr_vosr": 0, "flash_acr": 0,
        "vtor": 0x08000000, "jumped_to_app": False, "boot_done_t": 0.0,
    }
    t0 = time.perf_counter()

    def on_mmio_write(uc, access, addr, size, value, _):
        st["mmio_ops"] += 1
        if addr == GPIOB_BASE + 0x18:  # GPIOB_BSRR (PB12 = CS_N)
            if value & (1 << 12):
                lib.vsim_cs_set(vsim, 1)
            elif value & (1 << (12 + 16)):
                lib.vsim_cs_set(vsim, 0)
        elif addr == SPI2_BASE + 0x20:  # SPI2_TXDR
            st["rx_byte"] = lib.vsim_spi_byte(vsim, value & 0xFF)
            st["rx_valid"] = 1
        elif addr == PWR_BASE + 0x0C:  # PWR_VOSR -> VOSRDY(15)=1, BOOSTRDY(14) mirrors BOOSTEN(18)
            boost_on = 1 if (value & (1 << 18)) else 0
            v = (value & ~(1 << 14)) | (1 << 15) | (boost_on << 14)
            st["pwr_vosr"] = v
            uc.mem_write(addr, struct.pack("<I", v))
        elif addr == RCC_BASE + 0x00:  # RCC_CR -> PLL1RDY(25) mirrors PLL1ON(24)
            pll_on = 1 if (value & (1 << 24)) else 0
            v = (value & ~(1 << 25)) | (pll_on << 25) | (1 << 10) | (1 << 2)
            st["rcc_cr"] = v
            uc.mem_write(addr, struct.pack("<I", v))
        elif addr == RCC_BASE + 0x1C:  # RCC_CFGR1 -> mirror SW[1:0] into SWS[3:2]
            v = (value & ~0xC) | ((value & 0x3) << 2)
            st["rcc_cfgr1"] = v
            uc.mem_write(addr, struct.pack("<I", v))
        elif addr == FLASH_REG + 0x00:  # FLASH_ACR
            st["flash_acr"] = value
            uc.mem_write(addr, struct.pack("<I", value))
        elif addr == SCB_BASE + 0xD08:  # SCB->VTOR!
            st["vtor"] = value
            if value == 0x08024000:
                st["jumped_to_app"] = True
                st["boot_done_t"] = time.perf_counter() - t0
                print(f"[BOOT->APP HANDOFF!] ironbond-boot verified 2-of-3 BIP340+ML-DSA-65 -> VTOR=0x{value:08x} in {st['boot_done_t']:.2f}s!")

    def on_mmio_read(uc, access, addr, size, value, _):
        st["mmio_ops"] += 1
        if addr == SPI2_BASE + 0x14:
            sr = (1 << 1) | (st["rx_valid"] & 1)
            uc.mem_write(addr, struct.pack("<I", sr))
        elif addr == SPI2_BASE + 0x30:
            uc.mem_write(addr, bytes([st["rx_byte"]]))
            st["rx_valid"] = 0
        elif addr == GPIOB_BASE + 0x10:
            irq = lib.vsim_irq_ready(vsim)
            uc.mem_write(addr, struct.pack("<I", (irq & 1) << 10))
        elif addr == RNG_BASE + 0x04:
            uc.mem_write(addr, struct.pack("<I", 1))
        elif addr == RNG_BASE + 0x08:
            x = st["rng"]
            x ^= (x << 13) & 0xFFFFFFFFFFFFFFFF
            x ^= (x >> 7)
            x ^= (x << 17) & 0xFFFFFFFFFFFFFFFF
            st["rng"] = x
            uc.mem_write(addr, struct.pack("<I", x & 0xFFFFFFFF))
        elif addr == PWR_BASE + 0x0C:
            uc.mem_write(addr, struct.pack("<I", st["pwr_vosr"]))
        elif addr == RCC_BASE + 0x00:
            uc.mem_write(addr, struct.pack("<I", st["rcc_cr"]))
        elif addr == RCC_BASE + 0x1C:
            uc.mem_write(addr, struct.pack("<I", st["rcc_cfgr1"]))
        elif addr == FLASH_REG + 0x00:
            uc.mem_write(addr, struct.pack("<I", st["flash_acr"]))
        elif addr == FLASH_REG + 0x20:  # FLASH_NSSR (BSY=0, EOP=1)
            uc.mem_write(addr, struct.pack("<I", 1))
        elif addr == ICACHE_BASE + 0x04:  # ICACHE_SR (BUSYF=0, BSYENDF=1)
            uc.mem_write(addr, struct.pack("<I", 2))

    def on_intr(uc, intno, _):
        uc.emu_stop()

    mu.hook_add(UC_HOOK_MEM_WRITE, on_mmio_write, begin=0x40000000, end=0x47000000)
    mu.hook_add(UC_HOOK_MEM_READ,  on_mmio_read,  begin=0x40000000, end=0x47000000)
    mu.hook_add(UC_HOOK_MEM_WRITE, on_mmio_write, begin=0xE0000000, end=0xE0010000)
    mu.hook_add(UC_HOOK_INTR, on_intr)

    print("=== FULL BOOT-TO-ASIC CO-SIM: IBFW v2 PQ BOOTLOADER -> APP -> 5-WIRE SPI -> IRONSE-03 WAVE 10C ===")
    print(f"Booting real ironbond-boot.bin ({len(boot_bin)} B) @ 0x08000000 + PQ-signed app ({len(app_img)} B) @ 0x08020000...")
    mu.emu_start(reset_vec, FLASH_BASE + FLASH_SIZE, timeout=0, count=200000000)
    elapsed = time.perf_counter() - t0

    mb = bytes(mu.mem_read(MAILBOX, 84))
    magic, stage_mask, fail_code, fuses_F, att_bad = struct.unpack("<5I", mb[:20])
    pair_key = mb[20:52]
    derived_key = mb[52:84]
    pc = mu.reg_read(UC_ARM_REG_PC)

    cyc, btx, hchk, hvio = ctypes.c_uint64(), ctypes.c_uint64(), ctypes.c_uint64(), ctypes.c_uint64()
    lib.vsim_stats(vsim, ctypes.byref(cyc), ctypes.byref(btx), ctypes.byref(hchk), ctypes.byref(hvio))
    lib.vsim_destroy(vsim)

    print(f"Final PC=0x{pc:08x} | VTOR=0x{st['vtor']:08x} | Jumped={st['jumped_to_app']}")
    print(f"Mailbox: magic=0x{magic:08x} stages=0x{stage_mask:02x} fail={fail_code} fuses_F={fuses_F} att_bad={att_bad}")
    print(f"K_pair      (from PUF+PLFUSE): {pair_key.hex()}")
    print(f"Derived Key (d=2 3-share DOM): {derived_key.hex()}")
    print(f"Stats: {elapsed:.2f}s wall | {st['mmio_ops']:,} STM32 MMIO ops | {btx.value:,} SPI2 bytes | {cyc.value:,} ASIC cycles | {hchk.value:,} MISO checks ({hvio.value} vios)")
    assert st["jumped_to_app"] and magic == 0x53453033 and stage_mask == 0x1F and hvio.value == 0
    print("=== FULL BOOT-TO-ASIC (IBFW v2 SCHNORR+ML-DSA-65 -> STM32U585 SPI2 -> IRONSE-03 WAVE 10C) PASSED! ===")


if __name__ == "__main__":
    main()
