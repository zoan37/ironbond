// Fee guard: no chain may burn a fortune in fees by mistake (people have paid
// tens of BTC in a single fee). Every signing path checks its network fee,
// in the chain's smallest unit, against three limits:
//   above warn   -> amber warning screen, hold to approve
//   above danger -> red warning screen, 3 s hold
//   above refuse -> the device will not sign it, whatever the host says
// and against the amount sent: more than 10% warns, more than the amount itself
// is DANGER. Limits are compiled in, never taken from the host.
#pragma once

#include <stdint.h>

#include "intent.h"

typedef struct {
    uint64_t warn, danger, refuse;  // 0 = no limit at that level (e.g. testnets never refuse)
} fee_limits_t;

// fee_text: the fee as shown (e.g. "0.02000000 BTC"). sent: amount leaving the
// wallet in the same unit, 0 if not comparable. Raises in->risk (never lowers it).
// Returns -1 with *why set if the fee is above the refuse limit.
int fee_guard(intent_t *in, uint64_t fee, uint64_t sent, const fee_limits_t *lim, const char *fee_text, const char **why);

// Per-chain limits (smallest units). Rough values: warn ~$20-50, danger ~$100-200,
// refuse ~$300-1000 at late-2026 prices; testnets only warn.
extern const fee_limits_t FEE_BTC, FEE_BTC_TEST, FEE_DOGE, FEE_SOL, FEE_XMR;
