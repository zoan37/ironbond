#include "fault.h"

#include <stdlib.h>

#include "app.h"
#include "host.h"
#include "passflow.h"
#include "pinflow.h"
#include "policy.h"
#include "restoreflow.h"
#include "seedflow.h"
#include "wallet.h"

void fault_detected(void)
{
    app_clear_ram();
    host_clear_ram();
    passflow_clear_ram();
    pinflow_wipe();
    restore_clear_ram();
    seedflow_clear_ram();
    policy_clear_ram();
    wallet_clear();
    abort();
}
