#!/usr/bin/env python3
"""Full-System ARM Cortex-M33 STM32U585 ELF <-> 5 Virtual SPI Wires <-> Verilator IronSE-03 Co-Sim!

Executes ACTUAL arm-none-eabi-gcc compiled STM32U585 Cortex-M33 machine code on Unicorn ARMv8-M,
intercepting real STM32U585 peripheral MMIO (SPI2 @ 0x40003800, GPIOB @ 0x42020400, RNG @ 0x420C0800)
and clocking every single bit over 5 virtual SPI wires into live Verilator IronSE-03 Wave 10C RTL!
"""
import ctypes
import os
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
SRAM_SIZE  = 0x000C0000  # 768 KB STM32U585 SRAM1+2+3
MAILBOX    = 0x2000FF00

SPI2_BASE  = 0x40003800
GPIOB_BASE = 0x42020400
RNG_BASE   = 0x420C0800


def main():
    if len(sys.argv) < 3:
        print("Usage: run_stm32u585_full_cosim.py <stm32_fw.bin> <libironse03_vsim.so>")
        sys.exit(2)

    fw_path, so_path = sys.argv[1], sys.argv[2]
    fw = open(fw_path, "rb").read()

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

    mu.mem_map(FLASH_BASE, FLASH_SIZE)
    mu.mem_map(SRAM_BASE, SRAM_SIZE)
    # Map STM32U585 peripheral regions (SPI2, GPIOB, RNG)
    mu.mem_map(0x40003000, 0x2000)
    mu.mem_map(0x42020000, 0x2000)
    mu.mem_map(0x420C0000, 0x2000)

    mu.mem_write(FLASH_BASE, fw)
    init_sp, reset_vec = struct.unpack("<II", fw[:8])
    mu.reg_write(UC_ARM_REG_SP, init_sp)

    state = {
        "rx_byte": 0,
        "rx_valid": 0,
        "mmio_ops": 0,
        "rng": 0x123456789ABCDEF0,
        "halted": False,
    }

    def hook_mmio_write(uc, access, addr, size, value, user_data):
        state["mmio_ops"] += 1
        if addr == GPIOB_BASE + 0x18:  # GPIOB_BSRR (PB12 = CS_N)
            if value & (1 << 12):
                lib.vsim_cs_set(vsim, 1)
            elif value & (1 << (12 + 16)):
                lib.vsim_cs_set(vsim, 0)
        elif addr == SPI2_BASE + 0x20:  # SPI2_TXDR -> clock 8 bits over 5 virtual SPI wires!
            rx = lib.vsim_spi_byte(vsim, value & 0xFF)
            state["rx_byte"] = rx
            state["rx_valid"] = 1

    def hook_mmio_read(uc, access, addr, size, value, user_data):
        state["mmio_ops"] += 1
        if addr == SPI2_BASE + 0x14:  # SPI2_SR: bit1=TXP(1), bit0=RXP(rx_valid)
            sr = (1 << 1) | (state["rx_valid"] & 1)
            uc.mem_write(addr, struct.pack("<I", sr))
        elif addr == SPI2_BASE + 0x30:  # SPI2_RXDR
            uc.mem_write(addr, bytes([state["rx_byte"]]))
            state["rx_valid"] = 0
        elif addr == GPIOB_BASE + 0x10:  # GPIOB_IDR: PB10 = IRQ_RESP_READY
            irq = lib.vsim_irq_ready(vsim)
            uc.mem_write(addr, struct.pack("<I", (irq & 1) << 10))
        elif addr == RNG_BASE + 0x04:  # RNG_SR: bit0=DRDY
            uc.mem_write(addr, struct.pack("<I", 1))
        elif addr == RNG_BASE + 0x08:  # RNG_DR
            x = state["rng"]
            x ^= (x << 13) & 0xFFFFFFFFFFFFFFFF
            x ^= (x >> 7)
            x ^= (x << 17) & 0xFFFFFFFFFFFFFFFF
            state["rng"] = x
            uc.mem_write(addr, struct.pack("<I", x & 0xFFFFFFFF))

    def hook_intr(uc, intno, user_data):
        # BKPT #0 signals firmware completion
        state["halted"] = True
        uc.emu_stop()

    mu.hook_add(UC_HOOK_MEM_WRITE, hook_mmio_write, begin=0x40000000, end=0x42100000)
    mu.hook_add(UC_HOOK_MEM_READ, hook_mmio_read, begin=0x40000000, end=0x42100000)
    mu.hook_add(UC_HOOK_INTR, hook_intr)

    t0 = time.perf_counter()
    print(f"=== FULL STM32U585 ARM CORTEX-M33 ELF <-> 5-WIRE VIRTUAL SPI <-> IRONSE-03 WAVE 10C CO-SIM ===")
    print(f"Booting real Cortex-M33 binary ({len(fw)} B) at SP=0x{init_sp:08x}, PC=0x{reset_vec:08x}...")
    mu.emu_start(reset_vec, FLASH_BASE + len(fw), timeout=0, count=50000000)
    elapsed = time.perf_counter() - t0

    mb = bytes(mu.mem_read(MAILBOX, 84))
    magic, stage_mask, fail_code, fuses_F, att_bad = struct.unpack("<5I", mb[:20])
    pair_key = mb[20:52]
    derived_key = mb[52:84]

    cyc = ctypes.c_uint64()
    btx = ctypes.c_uint64()
    hchk = ctypes.c_uint64()
    hvio = ctypes.c_uint64()
    lib.vsim_stats(vsim, ctypes.byref(cyc), ctypes.byref(btx), ctypes.byref(hchk), ctypes.byref(hvio))
    lib.vsim_destroy(vsim)

    print(f"Mailbox: magic=0x{magic:08x} stages=0x{stage_mask:02x} fail={fail_code} fuses_F={fuses_F} attempts_after_bad={att_bad}")
    print(f"K_pair      (from PUF+PLFUSE over SPI2): {pair_key.hex()}")
    print(f"Derived Key (d=2 3-share DOM over SPI2): {derived_key.hex()}")
    print(
        f"Stats: {elapsed:.2f} s wall | {state['mmio_ops']:,} STM32U585 MMIO ops | "
        f"{btx.value:,} SPI2 bytes | {cyc.value:,} IronSE-03 ASIC cycles | "
        f"{hchk.value:,} MISO High-Z checks ({hvio.value} violations)"
    )

    assert magic == 0x53453033 and stage_mask == 0x1F and hvio.value == 0, "FULL STM32U585 CO-SIM FAILED!"
    print("=== ALL 5 FULL-SYSTEM ARM CORTEX-M33 STM32U585 <-> IRONSE-03 WAVE 10C STAGES PASSED! ===")


if __name__ == "__main__":
    main()
