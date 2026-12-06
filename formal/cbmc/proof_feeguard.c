// CBMC formal proof harness for firmware/wallet/feeguard.c
// Proves over ALL symbolic uint64_t fee (0..UINT64_MAX) and all 5 chain limit structs:
//  1. Zero integer overflows, buffer overflows, or pointer/UB errors.
//  2. Extreme fees (> lim->refuse) ALWAYS return -1 (refused).
//  3. Danger fees (> lim->danger or > sent) ALWAYS escalate to RISK_DANGER with warning.
//  4. Risk escalation is strictly monotonic (never lowers an existing higher risk).
//  5. Warning text is ALWAYS NUL-terminated inside sizeof(in.warning).
#include <assert.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "feeguard.h"
#include "lean_spec_gen.h"

int cbmc_snprintf(char *dst, size_t cap, const char *fmt, ...)
{
    (void)fmt;
    if (cap == 0)
        return 0;
    static const char s[] = "High fee";
    size_t n = sizeof(s) - 1;
    if (n >= cap)
        n = cap - 1;
    memcpy(dst, s, n);
    dst[n] = '\0';
    return (int)n;
}

uint64_t nondet_u64(void);
int nondet_int(void);

static void check_case(const fee_limits_t *lim, uint64_t sent)
{
    intent_t in;
    memset(&in, 0, sizeof(in));
    int init_risk = nondet_int();
    __CPROVER_assume(init_risk == RISK_NONE || init_risk == RISK_WARN || init_risk == RISK_DANGER);
    in.risk = (risk_t)init_risk;
    if (init_risk != RISK_NONE)
        memcpy(in.warning, "Prior warn", 11);

    uint64_t fee = nondet_u64();  // completely unconstrained 0..UINT64_MAX
    const char *why = NULL;

    int rc = fee_guard(&in, fee, sent, lim, "1.23 COIN", &why);

    if (lim->refuse > 0 && fee > lim->refuse) {
        assert(rc == -1);
        assert(why != NULL);
    } else {
        assert(rc == 0);
        assert(in.risk >= (risk_t)init_risk);
        if ((lim->danger > 0 && fee > lim->danger) || (sent > 0 && fee > sent)) {
            assert(in.risk == RISK_DANGER);
            assert(in.warning[0] != '\0');
        } else if ((lim->warn > 0 && fee > lim->warn) || (sent > 0 && fee > sent / 10u)) {
            assert(in.risk >= RISK_WARN);
            assert(in.warning[0] != '\0');
        }
        assert(in.warning[sizeof(in.warning) - 1] == '\0');
    }

    // Machine-checked Lean 4 <-> Real C symbolic equivalence:
    // assert(shipping fee_guard == Lean-emitted lean_spec_fee_guard)
    uint64_t c_res = (rc != 0) ? 0ULL : ((uint64_t)in.risk + 1ULL);
    uint64_t lean_res = lean_spec_fee_guard((uint64_t)init_risk, fee, sent, lim->warn, lim->danger, lim->refuse);
    assert(c_res == lean_res);
}

static void prove_lean_total_equivalence(void)
{
    // Unconstrained symbolic 64-bit fee, sent, warn, danger, refuse & initial risk:
    // proves ∀ (cur, fee, sent, warn, danger, refuse) ∈ {0,1,2} × uint64^5,
    // shipping fee_guard() is identically equal to Lean-proved lean_spec_fee_guard().
    fee_limits_t sym_lim = {
        .warn = nondet_u64(),
        .danger = nondet_u64(),
        .refuse = nondet_u64(),
    };
    uint64_t sym_sent = nondet_u64();
    check_case(&sym_lim, sym_sent);
}

int main(void)
{
    static const fee_limits_t *const all_lims[] = {
        &FEE_BTC, &FEE_BTC_TEST, &FEE_DOGE, &FEE_SOL, &FEE_XMR,
    };
    int idx = nondet_int();
    __CPROVER_assume(idx >= 0 && idx < 5);
    const fee_limits_t *lim = all_lims[idx];

    check_case(lim, 0ULL);
    check_case(lim, 1000ULL);
    check_case(lim, 100000000ULL);
    check_case(lim, UINT64_MAX);
    prove_lean_total_equivalence();
    return 0;
}
