#pragma once

#include <stddef.h>

// Wipe a secret. Unlike memset, the compiler can't drop this as a dead store.
void hw_zeroize(void *buf, size_t len);
