// Fuzzes the raw receive path: arbitrary bytes (log noise, bad CRCs, truncated
// or oversized frames) into the frame reader, then strict TLV checks on what comes out.
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "proto.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static proto_rx_t rx;
    proto_rx_init(&rx);
    static const uint8_t allowed[] = {0x01, 0x02, 0x10, 0x11, 0x13, 0x18, 0x25, 0x30, 0x36, 0x40, 0x41};
    for (size_t i = 0; i < size; i++) {
        proto_frame_t f;
        if (!proto_rx_byte(&rx, data[i], &f))
            continue;
        if (f.len > PROTO_MAX_PAYLOAD)
            abort();
        if (proto_tlv_check(&f, allowed, sizeof(allowed))) {
            char s[64];
            uint64_t u;
            uint16_t l;
            proto_tlv_str(&f, 0x01, s, sizeof(s));
            proto_tlv_u64(&f, 0x18, &u);
            const uint8_t *v = proto_tlv_get(&f, 0x02, &l);
            if (v && (v < f.payload || v + l > f.payload + f.len))
                abort();  // a TLV value outside the payload
        }
        // Re-encoding a received frame must round-trip.
        uint8_t enc[16 + PROTO_MAX_PAYLOAD];
        size_t n = proto_encode(&f, enc, sizeof(enc));
        proto_rx_t rx2;
        proto_frame_t g;
        proto_rx_init(&rx2);
        bool got = false;
        for (size_t k = 0; k < n; k++)
            got |= proto_rx_byte(&rx2, enc[k], &g);
        if (!got || g.len != f.len || memcmp(g.payload, f.payload, f.len))
            abort();
    }
    return 0;
}
