// Constant-time testing hooks. The ctime test (firmware/tests/test_ctime.c) runs
// the wallet under valgrind with secrets marked "uninitialized": any branch or
// memory address that depends on a secret is reported. Values that are public by
// design (a finished signature, a public key) are declassified here, at the exact
// point they become public. In normal builds these are no-ops.
#pragma once

#ifdef CLEARSIGN_CTIME_TEST
#include <valgrind/memcheck.h>
#define ct_declassify(p, n) VALGRIND_MAKE_MEM_DEFINED((p), (n))
#else
#define ct_declassify(p, n) ((void)(p), (void)(n))
#endif

#include <stddef.h>
#include <stdint.h>

// Length of a string whose length is public but whose contents are secret (a PIN:
// the screen shows one dot per digit; a mnemonic: BIP39 hashes it whole anyway).
static inline size_t ct_strlen_public(const char *s)
{
    size_t n = 0;
    for (;; n++) {
        unsigned char end = s[n] == 0;
        ct_declassify(&end, 1);
        if (end)
            return n;
    }
}

// 1 if x == 0, else 0, without a branch.
static inline uint32_t ct_is_zero8(uint8_t x)
{
    return ((uint32_t)x - 1) >> 31;
}
