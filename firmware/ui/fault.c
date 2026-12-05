#include "fault.h"

#include <stdlib.h>

#include "app.h"
#include "host.h"
#include "passflow.h"
#include "policy.h"
#include "wallet.h"

void fault_detected(void)
{
    app_clear_ram();
    host_clear_ram();
    passflow_clear_ram();
    policy_clear_ram();
    wallet_clear();
    abort();
}
