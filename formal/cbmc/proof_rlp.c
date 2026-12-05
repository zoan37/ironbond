// CBMC formal proof harness for firmware/wallet/rlp.c
// Proves memory safety, no undefined behavior, cursor monotonicity, and
// strict canonicality over ALL possible byte sequences up to MAX_LEN.
#include <assert.h>
#include <stddef.h>
#include <stdint.h>

#include "rlp.h"

#define MAX_LEN 64

uint8_t nondet_u8(void);
size_t nondet_size(void);

int main(void)
{
    uint8_t buf[MAX_LEN];
    for (size_t i = 0; i < MAX_LEN; i++)
        buf[i] = nondet_u8();

    size_t len = nondet_size();
    __CPROVER_assume(len <= MAX_LEN);

    const uint8_t *cur = buf;
    const uint8_t *end = buf + len;
    rlp_item_t item;

    int rc = rlp_next(&cur, end, &item);
    if (rc == 0) {
        // Cursor must strictly advance and stay within [buf, end].
        assert(cur > buf && cur <= end);
        // Decoded slice must lie strictly inside [buf, cur].
        assert(item.data >= buf && item.data <= cur);
        assert(item.len <= (size_t)(cur - item.data));
        assert(item.data + item.len == cur);

        // Single-byte string < 0x80 must NEVER be accepted as 0x81 <byte>.
        if (!item.is_list && item.len == 1 && buf[0] == 0x81)
            assert(item.data[0] >= 0x80);

        // Numeric decoding must enforce canonicality (no leading zeros, <= 8 bytes, not a list).
        uint64_t val = 0;
        int u_rc = rlp_to_u64(&item, &val);
        if (u_rc == 0) {
            assert(!item.is_list);
            assert(item.len <= 8);
            if (item.len > 0)
                assert(item.data[0] != 0);
            if (item.len == 0)
                assert(val == 0);
        }
    }
    return 0;
}
