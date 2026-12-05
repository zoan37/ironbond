#include "fault.h"

#include <stdlib.h>

#include "policy.h"
#include "wallet.h"

void fault_detected(void)
{
    policy_clear_ram();
    wallet_clear();
    abort();
}
