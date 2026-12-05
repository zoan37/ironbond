// Authenticated, device-bound storage for secure-element pairing secrets
// (e.g. OPTIGA platform binding secret, ATECC608 pairing key).
//
// Each record is encrypted with ChaCha20-Poly1305 under a domain-separated key
// derived from hw_device_bind() (SAES DHUK on STM32U585), authenticating the
// record magic, format version, nonce, and record name as AAD. Fails closed if
// hw_device_bind() fails or the stored record is missing, plaintext, truncated,
// swapped across names, or tampered.
#pragma once

#include <stddef.h>
#include <stdint.h>

#define SE_SECRET_STORE_MAX_LEN 64

#define SE_SECRET_OK        0
#define SE_SECRET_ERROR     (-1)
#define SE_SECRET_NOT_FOUND (-2)

int se_secret_store_write(const char *name, const uint8_t *pt, size_t len);
// Returns SE_SECRET_OK (0), SE_SECRET_NOT_FOUND (-2) if absent, or SE_SECRET_ERROR (-1) on corruption/error.
int se_secret_store_read(const char *name, uint8_t *pt, size_t len);
