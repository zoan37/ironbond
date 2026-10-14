#pragma once

#include <stddef.h>

// Hardware TRNG output. This is ONE entropy source: seed generation must mix it
// with the secure elements' RNGs and dice rolls, never use it alone.
void hw_rng_fill(void *buf, size_t len);
