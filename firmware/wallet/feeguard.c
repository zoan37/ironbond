#include "feeguard.h"

#include <stdio.h>

const fee_limits_t FEE_BTC = {50000, 200000, 1000000};                    // 0.0005 / 0.002 / 0.01 BTC
const fee_limits_t FEE_BTC_TEST = {50000, 200000, 0};
const fee_limits_t FEE_DOGE = {200000000ULL, 2000000000ULL, 20000000000ULL};  // 2 / 20 / 200 DOGE
const fee_limits_t FEE_SOL = {5000000, 50000000, 500000000};              // 0.005 / 0.05 / 0.5 SOL
const fee_limits_t FEE_XMR = {1000000000ULL, 10000000000ULL, 100000000000ULL};  // 0.001 / 0.01 / 0.1 XMR (a normal fee is ~0.00006)

static void raise_to(intent_t *in, risk_t r, const char *msg, const char *fee_text)
{
    if (in->risk > r)
        return;  // a stronger warning (e.g. an unlimited approval) stays
    if (in->risk == r && in->warning[0])
        return;
    in->risk = r;
    snprintf(in->warning, sizeof(in->warning), msg, fee_text);
}

int fee_guard(intent_t *in, uint64_t fee, uint64_t sent, const fee_limits_t *lim, const char *fee_text, const char **why)
{
    if (lim->refuse && fee > lim->refuse) {
        *why = "The network fee is far above normal: this device refuses to sign it (a fee this high is almost "
               "always a mistake). Lower the fee and try again.";
        return -1;
    }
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
    return 0;
}
