// HKDF-SHA256 (RFC 5869).
#pragma once

#include <stddef.h>
#include <stdint.h>

void hkdf_sha256(const uint8_t *salt, size_t salt_len, const uint8_t *ikm, size_t ikm_len, const uint8_t *info,
                 size_t info_len, uint8_t *out, size_t out_len);
