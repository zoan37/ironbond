# 5-Wire Physical SPI Bring-Up Guide: `STM32U585` ↔ `Tang Nano 20K` (`IronSE-03` Wave 14)

Connect your **STM32U585** Cortex-M33 MCU directly to the **Sipeed Tang Nano 20K (`GW2AR-18C`)** running `IronSE-03` Wave 14 compiled with `-DUSE_SPI_HOST` (`SPI Mode-0: CPOL=0, CPHA=0`, `3.3 V LVCMOS`):

## 1. Exact 5-Wire + GND Jumper Pinout

| Wire | Signal | STM32U585 Pin (SPI2) | Tang Nano 20K Pin (`tangnano20k.cst`) | Direction |
| :---: | :--- | :---: | :---: | :---: |
| **1** | `SPI_CS_N` | `PB12` (GPIO output, active-low) | **Pin 28** (`spi_cs_n`, internal PU) | MCU → FPGA |
| **2** | `SPI_SCK` | `PB13` (`SPI2_SCK`, Mode-0) | **Pin 25** (`spi_sck`, internal PD) | MCU → FPGA |
| **3** | `SPI_MISO` | `PB14` (`SPI2_MISO`) | **Pin 27** (`spi_miso`, Hi-Z when CS#=1) | FPGA → MCU |
| **4** | `SPI_MOSI` | `PB15` (`SPI2_MOSI`) | **Pin 26** (`spi_mosi`, internal PD) | MCU → FPGA |
| **5** | `IRQ_RESP_READY` | `PB10` (GPIO input) | **Pin 29** (`spi_irq`, active-high) | FPGA → MCU |
| **6** | `GND` | `GND` | `GND` | Common reference |

> **Voltage Safety:** Both `STM32U585` (`VDD = 3.3 V`) and `Tang Nano 20K` (`LVCMOS33`) operate natively at `3.3 V` — do **not** connect `5 V`. Keep jumper wires `<= 15 cm` for clean `1–4 MHz` SPI edges.

---

## 2. Build & Flash the Tang Nano 20K SPI-Host Bitstream

1. Synthesize Wave 14 `IronSE-03` with `-DUSE_SPI_HOST` (Gowin `GW2AR-18C`), place & route on GPU (`IronGPU-FPGA`), certify with zero-axiom Lean 4 (`fpga-route-cert-chk`), and pack with `gowin_pack`.
2. Flash into Tang Nano 20K volatile SRAM (~1.5 s):
   ```bash
   openFPGALoader -b tangnano20k ironse03_w14_spi_gpu.fs
   ```
   *(Or flash persistently with `-f`.)*

---

## 3. Build & Run the Bare-Metal `STM32U585` SPI2 Bring-Up Test (Non-Destructive SRAM or Flash)

Build the zero-heap bare-metal Cortex-M33 driver (`se_ironse03.c` + `stm32u585_baremetal_fw.c`, `5,276 B` text, `0 B` RAM static overhead):
```bash
arm-none-eabi-gcc -mcpu=cortex-m33 -mthumb -Os -ffreestanding -nostdlib \
  -I silicon/ironse03/cosim \
  -T silicon/ironse03/cosim/stm32u585_cosim.ld \
  silicon/ironse03/cosim/stm32u585_baremetal_fw.c \
  silicon/ironse03/cosim/se_ironse03.c \
  -lgcc -o ironse03_stm32u585_spi2.elf
```

The bare-metal firmware executes all 5 hardware stages directly over real `STM32U585` `SPI2` MMIO (`0x40003800`) + hardware `RNG` (`0x420C0800`) and writes `0x53453033` (`"SE03"`) + `stage_mask = 0x1F` into the SRAM mailbox upon pass:
1. `CMD_INFO` (`magic = "IRONSE03"`, `rev = 0x35`)
2. 64× physical Tang Nano 20K RO-PUF enroll + `BCH(255,131,18)` helper + `PAIR_ONCE` (`PLFUSE`)
3. Mutual-auth post-quantum HMAC session + AEAD provision + 3-share `d = 2` DOM HMAC-SHA256 derive
4. Lock → wrong PIN (`ST_BAD_PIN`, `9/10` left) → right PIN → exact 256-bit HMAC match
5. Encrypted AEAD NVM export + volatile zeroization
