#include "fault.h"

#include <stdlib.h>

#include "host.h"
#include "passflow.h"
#include "policy.h"
#include "wallet.h"

void fault_detected(void)
{
    host_clear_ram();
    passflow_clear_ram();
    policy_clear_ram();
    wallet_clear();
    abort();
}
