#include "fault.h"

#include <stdlib.h>

#include "app.h"
#include "host.h"
#include "passflow.h"
#include "pinflow.h"
#include "policy.h"
#include "restoreflow.h"
#include "security.h"
#include "seedflow.h"
#include "signflow.h"
#include "wallet.h"

__attribute__((weak)) void ironbond_se_clear_ram(void) {}

void ironbond_emergency_scrub(void);
void ironbond_emergency_scrub(void)
{
    security_clear_ram();
    app_clear_ram();
    host_clear_ram();
    signflow_clear_approval();
    passflow_clear_ram();
    pinflow_wipe();
    restore_clear_ram();
    seedflow_clear_ram();
    policy_clear_ram();
    wallet_clear();
    ironbond_se_clear_ram();
}

void fault_detected(void)
{
    ironbond_emergency_scrub();
    abort();
}
