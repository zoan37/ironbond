#ifndef IRONBOND_STM32_USB_CDC_H
#define IRONBOND_STM32_USB_CDC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// Minimal register-level USB Full-Speed CDC-ACM transport on STM32U585 USB_OTG_FS
// (PA11 DM, PA12 DP, AF10). Zero heap, interrupt-driven RX with NAK backpressure.
void usb_cdc_init(void);
bool usb_cdc_is_configured(void);
uint32_t usb_cdc_session_id(void);
int usb_cdc_write(const uint8_t *buf, size_t len);
int usb_cdc_write_session(const uint8_t *buf, size_t len, uint32_t expected_session);
int usb_cdc_read(uint8_t *buf, size_t max, uint32_t timeout_ms);
void usb_cdc_flush_rx(void);

#endif
