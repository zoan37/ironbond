#include "fault.h"

#include <stdlib.h>

#include "wallet.h"

void fault_detected(void)
{
    wallet_clear();
    abort();
}
