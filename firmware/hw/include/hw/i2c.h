#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum {
    HW_I2C_SE2,  // SE bus, 100 kHz: ATECC608 at 0x60 (Adafruit 4314), OPTIGA Trust M at 0x30 (Adafruit 4351)
} hw_i2c_t;

// addr is the 7-bit address. Return 0 on ACK/success, negative on error.
int hw_i2c_write(hw_i2c_t bus, uint8_t addr, const uint8_t *buf, size_t len);
int hw_i2c_read(hw_i2c_t bus, uint8_t addr, uint8_t *buf, size_t len);
bool hw_i2c_probe(hw_i2c_t bus, uint8_t addr);
