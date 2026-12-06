#include "base58.h"

#include <string.h>

#include "sha2.h"

static const char ALPHABET[] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

int base58check_encode(const uint8_t *data, size_t len, char *out, size_t cap)
{
    uint8_t buf[96], h[32];
    if (!out || (!data && len > 0) || len > sizeof(buf) - 4u)
        return -1;
    if (len)
        memcpy(buf, data, len);
    sha256_Raw(data, len, h);
    sha256_Raw(h, 32, h);
    memcpy(buf + len, h, 4);
    return base58_encode(buf, len + 4, out, cap);
}

int base58_encode(const uint8_t *buf, size_t len, char *out, size_t cap)
{
    uint8_t digits[140];
    if (!out || (!buf && len > 0) || len > 100)
        return -1;

    size_t zeros = 0, n = 0;
    while (zeros < len && buf[zeros] == 0)
        zeros++;
    for (size_t i = zeros; i < len; i++) {  // base-256 -> base-58, little-endian digits
        uint32_t carry = buf[i];
        for (size_t j = 0; j < n; j++) {
            carry += (uint32_t)digits[j] << 8;
            digits[j] = (uint8_t)(carry % 58);
            carry /= 58;
        }
        while (carry) {
            digits[n++] = (uint8_t)(carry % 58);
            carry /= 58;
        }
    }
    if (zeros + n + 1 > cap)
        return -1;
    size_t o = 0;
    for (size_t i = 0; i < zeros; i++)
        out[o++] = '1';
    while (n)
        out[o++] = ALPHABET[digits[--n]];
    out[o] = 0;
    return 0;
}
