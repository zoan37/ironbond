// Glitch hardening. A voltage or clock glitch can skip one instruction or corrupt
// one register. So a decision that leads to signing is (1) made twice, through
// volatile reads the compiler can't merge into one check, and (2) encoded as a
// value far (in bits) from every other outcome. When two copies disagree,
// something glitched: stop. tools/faultsim.py checks this works, one skipped
// instruction at a time, on the compiled code.
#pragma once

#include <stdint.h>

static inline uint32_t fh(uint32_t x)
{
    volatile uint32_t v = x;
    return v;
}

// A check failed that can only fail under a glitch: halt, sign nothing.
void fault_detected(void) __attribute__((noreturn));
