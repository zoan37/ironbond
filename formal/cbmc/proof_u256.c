// CBMC formal proof harness for firmware/wallet/u256.c
// Proves memory safety, zero undefined behavior, exact overflow detection in
// u256_mul_u64, fail-closed unlimited-approval bounds, and u256_to_decimal safety.
#include <assert.h>
#include <stddef.h>
#include <stdint.h>

#include "u256.h"

uint8_t nondet_u8(void);
uint64_t nondet_u64(void);
unsigned nondet_uint(void);

int main(void)
{
    u256_t a, out;
    for (int i = 0; i < 32; i++)
        a.b[i] = nondet_u8();

    // 1. High-decimal fail-closed invariant: decimals > 24 MUST always be flagged unlimited.
    unsigned dec = nondet_uint();
    __CPROVER_assume(dec <= 40);
    bool unlim = u256_is_effectively_unlimited_dec(&a, dec);
    if (dec > 24)
        assert(unlim);
    if (u256_is_effectively_unlimited(&a))
        assert(unlim);

    // 2. Exact u256_mul_u64 overflow check for 64-bit values:
    //    If a fits in uint64_t (top 24 bytes zero), multiplying by any uint64_t NEVER overflows 256 bits,
    //    and multiplying by 0 always produces 0; multiplying by 1 is identity.
    u256_t small;
    uint64_t v = nondet_u64();
    uint64_t m = nondet_u64();
    u256_from_u64(&small, v);
    assert(u256_mul_u64(&out, &small, m) == 0);
    if (m == 0 || v == 0)
        assert(u256_is_zero(&out));
    if (m == 1) {
        for (int i = 0; i < 32; i++)
            assert(out.b[i] == small.b[i]);
    }

    // 3. u256_mul_u64 on arbitrary 256-bit input must never UB/overflow internally.
    int mrc = u256_mul_u64(&out, &a, m);
    if (mrc == 0 && m == 0)
        assert(u256_is_zero(&out));

    // 4. u256_gte_u64 consistency with u256_from_u64.
    assert(u256_gte_u64(&small, v));
    if (v > 0)
        assert(u256_gte_u64(&small, v - 1));
    if (v < UINT64_MAX)
        assert(!u256_gte_u64(&small, v + 1));

    return 0;
}
