// A small power-cut-safe record store on raw flash, behind hw_storage_* on
// devices without a filesystem (STM32U585). Portable: the port supplies the flash
// operations; everything else is tested on the host against simulated flash
// (firmware/tests/test_flashstore.c), including a power cut at every write.
//
// Layout: two banks. A bank is valid once its 16-byte header (magic, generation,
// CRC) is written, and the header is always written last. Records are appended:
// a 16-byte record header (length, flags, CRC over name and data), then the name
// and data, padded to 16 bytes. The newest record for a name wins. When a bank is
// full, the newest record of each name is copied into the other bank, whose
// header (generation + 1) then makes it current.
// Flash rules modelled: erase per page to 0xFF; program 16-byte words, each only
// once after an erase (the U585's ECC flash).
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    const uint8_t *base;     // memory-mapped start of the store: bank 0, then bank 1
    uint32_t bank_size;      // bytes per bank, a multiple of page_size
    uint32_t page_size;
    int (*erase_page)(uint32_t offset);                     // offset from base; 0 = ok
    int (*program)(uint32_t offset, const uint8_t data[16]);  // 16-byte aligned; 0 = ok
    bool (*take_ecc_fault)(void);  // optional: returns true and clears latched ECC fault in store
} flashstore_dev_t;

#define FS_NAME_MAX 24
#define FS_DATA_MAX 2048

int fs_init(const flashstore_dev_t *dev);    // finds current bank; formats ONLY virgin all-0xFF flash
int fs_format(const flashstore_dev_t *dev);  // explicit recovery: erases and formats bank 0
int fs_read(const char *name, uint8_t *buf, size_t cap);  // length, -2 if absent, -1 on error/corruption
int fs_write(const char *name, const uint8_t *buf, size_t len);
int fs_erase(const char *name);
