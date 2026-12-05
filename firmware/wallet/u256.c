#include "u256.h"

#include <string.h>

int u256_from_be(u256_t *out, const uint8_t *be, size_t len)
{
    if (len > 32)
        return -1;
    memset(out->b, 0, 32);
    memcpy(out->b + 32 - len, be, len);
    return 0;
}

void u256_from_u64(u256_t *out, uint64_t v)
{
    memset(out->b, 0, 32);
    for (int i = 0; i < 8; i++)
        out->b[31 - i] = (uint8_t)(v >> (8 * i));
}

bool u256_is_zero(const u256_t *a)
{
    for (int i = 0; i < 32; i++)
        if (a->b[i])
            return false;
    return true;
}

bool u256_is_effectively_unlimited(const u256_t *a)
{
    for (int i = 0; i < 16; i++)
        if (a->b[i])
            return true;
    return false;
}

bool u256_is_effectively_unlimited_dec(const u256_t *a, unsigned decimals)
{
    if (u256_is_effectively_unlimited(a))
        return true;
    if (decimals > 24)
        return true;  // fail closed for unusual high-decimal tokens
    u256_t lim;
    u256_from_u64(&lim, 1000000000ULL);  // 10^9 whole tokens (1 billion)
    for (unsigned i = 0; i < decimals; i++) {
        if (u256_mul_u64(&lim, &lim, 10) != 0)
            return true;
    }
    return memcmp(a->b, lim.b, 32) >= 0;
}

bool u256_gte_u64(const u256_t *a, uint64_t v)
{
    for (int i = 0; i < 24; i++)
        if (a->b[i])
            return true;
    uint64_t lo = 0;
    for (int i = 24; i < 32; i++)
        lo = (lo << 8) | a->b[i];
    return lo >= v;
}

int u256_mul_u64(u256_t *out, const u256_t *a, uint64_t m)
{
    // Schoolbook multiply, 32-bit limbs so products fit in 64 bits.
    uint32_t limbs[8], res[8] = {0};
    for (int i = 0; i < 8; i++)
        limbs[i] = (uint32_t)a->b[31 - 4 * i] | (uint32_t)a->b[30 - 4 * i] << 8 |
                   (uint32_t)a->b[29 - 4 * i] << 16 | (uint32_t)a->b[28 - 4 * i] << 24;
    uint32_t mm[2] = {(uint32_t)m, (uint32_t)(m >> 32)};
    for (int j = 0; j < 2; j++) {
        uint64_t carry = 0;
        for (int i = 0; i < 8; i++) {
            if (i + j >= 8) {
                if (limbs[i] && mm[j])
                    return -1;
                continue;
            }
            uint64_t t = (uint64_t)limbs[i] * mm[j] + res[i + j] + carry;
            res[i + j] = (uint32_t)t;
            carry = t >> 32;
        }
        if (carry)
            return -1;
    }
    for (int i = 0; i < 8; i++) {
        out->b[31 - 4 * i] = (uint8_t)res[i];
        out->b[30 - 4 * i] = (uint8_t)(res[i] >> 8);
        out->b[29 - 4 * i] = (uint8_t)(res[i] >> 16);
        out->b[28 - 4 * i] = (uint8_t)(res[i] >> 24);
    }
    return 0;
}

int u256_to_decimal(const u256_t *a, unsigned decimals, char *out, size_t cap)
{
    char rev[80];
    size_t nd = 0;
    if (decimals > 36)
        return -1;
    uint8_t n[32];
    memcpy(n, a->b, 32);
    // Repeated division by 10 of the big-endian number.
    do {
        unsigned rem = 0;
        int nonzero = 0;
        for (int i = 0; i < 32; i++) {
            unsigned cur = (rem << 8) | n[i];
            n[i] = (uint8_t)(cur / 10);
            rem = cur % 10;
            nonzero |= n[i];
        }
        rev[nd++] = (char)('0' + rem);
        if (!nonzero)
            break;
    } while (nd < sizeof(rev));
    while (nd <= decimals)
        rev[nd++] = '0';  // pad so there is at least one integer digit

    // rev holds digits least-significant first.
    char tmp[120];
    size_t o = 0, int_digits = nd - decimals;
    for (size_t i = 0; i < int_digits; i++) {
        if (i && (int_digits - i) % 3 == 0)
            tmp[o++] = ',';
        tmp[o++] = rev[nd - 1 - i];
    }
    size_t frac_end = decimals;  // trim trailing zeros
    while (frac_end && rev[decimals - frac_end] == '0')
        frac_end--;
    if (frac_end) {
        tmp[o++] = '.';
        for (size_t i = 0; i < frac_end; i++)
            tmp[o++] = rev[decimals - 1 - i];
    }
    if (o + 1 > cap)
        return -1;
    memcpy(out, tmp, o);
    out[o] = 0;
    return 0;
}
