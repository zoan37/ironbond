#pragma once

#include <stdbool.h>
#include <stddef.h>

// Hardware TRNG output. This is ONE entropy source: seed generation must mix it
// with the secure elements' RNGs and dice rolls, never use it alone.
void hw_rng_fill(void *buf, size_t len);

// True only when hw_rng_fill is a real hardware RNG. The simulator returns
// false, and seed creation must refuse (or loudly mark the seed fake) then.
bool hw_rng_is_hardware(void);
