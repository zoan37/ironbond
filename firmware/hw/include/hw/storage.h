#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    HW_STORAGE_ERROR = -1,
    HW_STORAGE_NOT_FOUND = -2,
};

// Small named records in persistent storage (flash). Nothing stored here is a
// plaintext secret: the seed blob is encrypted, SE models hold only what a
// real secure element would keep inside itself.
int hw_storage_read(const char *name, uint8_t *buf, size_t cap);  // length >= 0, HW_STORAGE_NOT_FOUND, or HW_STORAGE_ERROR
int hw_storage_write(const char *name, const uint8_t *buf, size_t len);
int hw_storage_erase(const char *name);

// out = F(in) with a key that never leaves this chip (STM32U585: SAES with the
// hardware-unique key), so stored data only decrypts on this exact device.
int hw_device_bind(const uint8_t in[32], uint8_t out[32]);
// False on the dev stand-ins (simulator, ESP32), where binding is simulated.
bool hw_device_bind_is_hardware(void);
