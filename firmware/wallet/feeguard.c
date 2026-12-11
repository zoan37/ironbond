#include "feeguard.h"

#include <stdio.h>
#include <string.h>

const fee_limits_t FEE_BTC = {50000, 200000, 1000000};                    // 0.0005 / 0.002 / 0.01 BTC
const fee_limits_t FEE_BTC_TEST = {50000, 200000, 0};
const fee_limits_t FEE_DOGE = {200000000ULL, 2000000000ULL, 20000000000ULL};  // 2 / 20 / 200 DOGE
const fee_limits_t FEE_SOL = {5000000, 50000000, 500000000};              // 0.005 / 0.05 / 0.5 SOL
const fee_limits_t FEE_XMR = {1000000000ULL, 10000000000ULL, 100000000000ULL};  // 0.001 / 0.01 / 0.1 XMR (a normal fee is ~0.00006)

static void raise_to(intent_t *in, risk_t r, const char *msg, const char *fee_text)
{
    if (in->risk > r)
        return;  // a stronger warning (e.g. an unlimited approval) stays
    char fee_msg[sizeof(in->warning)] = {0};
    snprintf(fee_msg, sizeof(fee_msg), msg, fee_text);
    in->risk = r;
    if (in->warning[0]) {
        // Preserve any independent lower-severity warning (e.g. unverified Solana owner) when escalating.
        char prev[sizeof(in->warning)];
        memcpy(prev, in->warning, sizeof(prev));
        size_t cap = sizeof(in->warning);
        size_t flen = strlen(fee_msg);
        if (flen >= cap)
            flen = cap - 1;
        memcpy(in->warning, fee_msg, flen);
        size_t pos = flen;
        static const char sep[] = " Also: ";
        if (pos + sizeof(sep) < cap) {
            memcpy(in->warning + pos, sep, sizeof(sep) - 1);
            pos += sizeof(sep) - 1;
            size_t rem = cap - 1 - pos;
            size_t plen = strlen(prev);
            if (plen > rem)
                plen = rem;
            memcpy(in->warning + pos, prev, plen);
            pos += plen;
        }
        in->warning[pos] = '\0';
    } else {
        memcpy(in->warning, fee_msg, sizeof(in->warning));
    }
}

#define FEE_REFUSE_OK  0x5A3C6996u
#define FEE_REFUSE_BAD 0xA5C39669u

// Place `fee` in the exact same ARM EABI register pair (r2:r3) as fee_guard()
// so the first call reads r2:r3 directly while the second reads the callee-saved
// copy — defeating even a single prologue `mov rX, r2` register-save skip!
#if defined(__GNUC__) && !defined(__clang__)
#define FEE_NOIPA __attribute__((noinline, noipa))
#else
#define FEE_NOIPA __attribute__((noinline))
#endif

FEE_NOIPA static uint32_t fee_under_limit(const fee_limits_t *lim, uint32_t pad, uint64_t fee)
{
    (void)pad;
    if (!lim || (lim->refuse && fee > lim->refuse))
        return FEE_REFUSE_BAD;
    return FEE_REFUSE_OK;
}

int fee_guard(intent_t *in, uint64_t fee, uint64_t sent, const fee_limits_t *lim, const char *fee_text, const char **why)
{
    volatile uint32_t ok1 = fee_under_limit(lim, 0u, fee);
    volatile int rc = -1;
    volatile uint32_t ok2 = FEE_REFUSE_BAD;
    ok2 = fee_under_limit(lim, 0u, fee);
    if (ok1 != FEE_REFUSE_OK || ok2 != FEE_REFUSE_OK) {
        *why = "The network fee is far above normal: this device refuses to sign it (a fee this high is almost "
               "always a mistake). Lower the fee and try again.";
        rc = -1;
    } else if (ok1 == FEE_REFUSE_OK && ok2 == FEE_REFUSE_OK) {
        if ((lim->danger && fee > lim->danger) || (sent && fee > sent))
            raise_to(in, RISK_DANGER,
                     sent && fee > sent ? "The network fee (%s) is MORE than the amount you are sending."
                                        : "Very high network fee: %s. Fees this high are usually a mistake.",
                     fee_text);
        else if ((lim->warn && fee > lim->warn) || (sent && fee > sent / 10))
            raise_to(in, RISK_WARN,
                     sent && fee > sent / 10 ? "The network fee (%s) is more than 10%% of the amount you are sending."
                                             : "High network fee: %s. Check it before you sign.",
                     fee_text);
        if (ok1 == FEE_REFUSE_OK && ok2 == FEE_REFUSE_OK)
            rc = 0;
    }
    int final_rc = rc;
    if (final_rc == 0 && (ok1 != FEE_REFUSE_OK || ok2 != FEE_REFUSE_OK || (lim && lim->refuse && fee > lim->refuse))) {
        *why = "The network fee is far above normal: this device refuses to sign it (a fee this high is almost "
               "always a mistake). Lower the fee and try again.";
        final_rc = -1;
    }
    return final_rc;
}
