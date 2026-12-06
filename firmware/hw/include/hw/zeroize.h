#pragma once

#include <stddef.h>

// Place persistent in-RAM secret buffers (seed, mnemonic, passphrase, PIN) in STM32U585
// SRAM2 (0x20030000..0x2003FFFF), which is hardware-blocked from SWD at RDP1 and
// auto-erased on reset when SRAM2_RST=0.
#ifdef STM32U585xx
#define HW_SECRET_BSS __attribute__((section(".secret_bss")))
#else
#define HW_SECRET_BSS
#endif

// Wipe a secret. Unlike memset, the compiler can't drop this as a dead store.
void hw_zeroize(void *buf, size_t len);
