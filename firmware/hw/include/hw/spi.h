#pragma once

#include <stddef.h>
#include <stdint.h>

typedef enum {
    HW_SPI_LCD,  // display (write-mostly, fast)
    HW_SPI_SE1,  // TROPIC01 secure element
} hw_spi_t;

// Full-duplex transfer. tx or rx may be NULL. Chip select is NOT handled here:
// drive the bus's CS pin with hw_gpio_write (libtropic and the LCD both need that).
int hw_spi_xfer(hw_spi_t bus, const uint8_t *tx, uint8_t *rx, size_t len);
