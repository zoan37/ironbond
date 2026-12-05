// CBMC formal proof harness for firmware/wallet/keystore.c (keystore_pin_valid)
// Proves over ALL symbolic strings of length 0..20:
//  1. Zero out-of-bounds reads, pointer errors, or undefined shifts/overflows.
//  2. keystore_pin_valid(pin) == true IF AND ONLY IF:
//       KS_PIN_MIN (6) <= strlen(pin) <= KS_PIN_MAX (16) AND every byte is '0'..'9'.
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "keystore.h"

uint8_t nondet_u8(void);
size_t nondet_size(void);

int main(void)
{
    char pin[21];
    size_t len = nondet_size();
    __CPROVER_assume(len <= 20);
    for (size_t i = 0; i < len; i++) {
        pin[i] = (char)nondet_u8();
        __CPROVER_assume(pin[i] != 0);
    }
    pin[len] = 0;

    bool got = keystore_pin_valid(pin);

    bool expected = (len >= KS_PIN_MIN && len <= KS_PIN_MAX);
    for (size_t i = 0; i < len; i++) {
        if (pin[i] < '0' || pin[i] > '9')
            expected = false;
    }
    assert(got == expected);
    return 0;
}
