#include "hw/zeroize.h"

#include <string.h>

void hw_zeroize(void *buf, size_t len)
{
    memset(buf, 0, len);
    // Tell the compiler the zeroed memory is read, so the memset stays.
    __asm__ __volatile__("" : : "r"(buf) : "memory");
}
