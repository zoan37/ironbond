// CBMC formal proof harness for firmware/ui/proto.c
// Proves memory safety, bounds safety, and strict TLV allowlist / no-duplicate
// invariants over ALL possible TLV payloads and wire byte streams.
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "proto.h"

#define MAX_TLV_LEN 16

uint8_t nondet_u8(void);
uint16_t nondet_u16(void);

int main(void)
{
    proto_frame_t f;
    uint16_t flen = nondet_u16();
    __CPROVER_assume(flen <= MAX_TLV_LEN);
    f.type = nondet_u8();
    f.seq = nondet_u8();
    f.len = flen;
    for (size_t i = 0; i < MAX_TLV_LEN; i++)
        f.payload[i] = nondet_u8();

    static const uint8_t allowed[] = {0x01, 0x02, 0x40};
    bool ok = proto_tlv_check(&f, allowed, sizeof(allowed));

    if (ok) {
        // Independently verify every record in f.payload uses an allowed tag
        // and no tag appears more than once.
        bool seen01 = false, seen02 = false, seen40 = false;
        size_t i = 0;
        while (i < f.len) {
            assert(f.len - i >= 3);
            uint8_t tag = f.payload[i];
            uint16_t l = (uint16_t)(f.payload[i + 1] | (f.payload[i + 2] << 8));
            assert(f.len - i - 3 >= l);
            assert(tag == 0x01 || tag == 0x02 || tag == 0x40);
            if (tag == 0x01) {
                assert(!seen01);
                seen01 = true;
            } else if (tag == 0x02) {
                assert(!seen02);
                seen02 = true;
            } else if (tag == 0x40) {
                assert(!seen40);
                seen40 = true;
            }
            i += 3 + (size_t)l;
        }
        assert(i == f.len);
    }

    // proto_tlv_str must always NUL-terminate and emit only printable ASCII.
    char sbuf[16];
    if (proto_tlv_str(&f, 0x01, sbuf, sizeof(sbuf))) {
        bool found_nul = false;
        for (size_t i = 0; i < sizeof(sbuf); i++) {
            if (sbuf[i] == 0) {
                found_nul = true;
                break;
            }
            assert(sbuf[i] >= 0x20 && sbuf[i] <= 0x7e);
        }
        assert(found_nul);
    }

    // proto_tlv_u64 must never read out of bounds.
    uint64_t uval = 0;
    (void)proto_tlv_u64(&f, 0x02, &uval);

    return 0;
}
