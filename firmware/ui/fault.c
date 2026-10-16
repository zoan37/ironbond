#include "fault.h"

#include <stdlib.h>

void fault_detected(void)
{
    abort();  // ESP32: panic + reboot. U585: TODO wipe RAM secrets, then reset.
}
