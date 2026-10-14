#pragma once

#include <stddef.h>
#include <stdint.h>

// Byte channel to the host. On the ESP32-S3 dev board this is the built-in
// USB Serial/JTAG (so JTAG debugging keeps working); the final device uses
// USB HID for WebHID. Framing lives above this layer.
int hw_transport_write(const uint8_t *buf, size_t len);
// Returns bytes read (0 on timeout) or negative on error.
int hw_transport_read(uint8_t *buf, size_t max, uint32_t timeout_ms);
