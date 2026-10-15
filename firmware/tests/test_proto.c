// Protocol framing: frames survive log noise, corruption and split delivery.
#include <stdio.h>
#include <string.h>

#include "proto.h"

static int failures, checks;
#define CHECK(c, m)                                    \
    do {                                               \
        checks++;                                      \
        if (!(c)) {                                    \
            failures++;                                \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, m); \
        }                                              \
    } while (0)

int main(void)
{
    proto_frame_t f = {.type = 0x10, .seq = 7}, out;
    uint8_t enc[64], stream[256];
    proto_tlv_add_str(&f, 0x01, "m/44'/60'/0'/0/0");
    proto_tlv_add_u8(&f, 0x25, 0);
    size_t n = proto_encode(&f, enc, sizeof(enc));
    CHECK(n == 7 + (size_t)f.len + 4, "encoded length");

    // Log noise (including a fake "CS" header), a corrupted copy, then the real frame.
    size_t m = 0;
    const char *noise = "I (123) clearsign: CS hello\n";
    memcpy(stream + m, noise, strlen(noise)), m += strlen(noise);
    memcpy(stream + m, enc, n), stream[m + 9] ^= 0x40, m += n;  // bad CRC
    memcpy(stream + m, enc, n), m += n;

    proto_rx_t rx;
    proto_rx_init(&rx);
    int got = 0;
    for (size_t i = 0; i < m; i++)
        if (proto_rx_byte(&rx, stream[i], &out))
            got++;
    CHECK(got == 1, "exactly one valid frame decoded");
    CHECK(out.type == 0x10 && out.seq == 7 && out.len == f.len && !memcmp(out.payload, f.payload, f.len),
          "decoded frame matches");

    char path[48];
    CHECK(proto_tlv_str(&out, 0x01, path, sizeof(path)) && !strcmp(path, "m/44'/60'/0'/0/0"), "string TLV");
    const uint8_t allowed[] = {0x01, 0x25};
    CHECK(proto_tlv_check(&out, allowed, 2), "allowed tags pass");
    CHECK(!proto_tlv_check(&out, allowed, 1), "unexpected tag rejected");
    proto_tlv_add_u8(&out, 0x25, 1);
    CHECK(!proto_tlv_check(&out, allowed, 2), "duplicate tag rejected");
    out.len -= 1;  // truncate the last record
    CHECK(!proto_tlv_check(&out, allowed, 2), "truncated TLV rejected");

    proto_frame_t hi = {.len = 0};  // tags above 63 are tracked too
    const uint8_t allowed_hi[] = {0x40, 0xF0};
    proto_tlv_add_u8(&hi, 0x40, 1);
    proto_tlv_add_u8(&hi, 0xF0, 1);
    CHECK(proto_tlv_check(&hi, allowed_hi, 2), "high tags pass");
    proto_tlv_add_u8(&hi, 0xF0, 2);
    CHECK(!proto_tlv_check(&hi, allowed_hi, 2), "duplicate high tag rejected");

    // Oversized length field must not wedge the receiver.
    proto_rx_init(&rx);
    const uint8_t huge[] = {'C', 'S', 1, 0x10, 1, 0xff, 0xff};
    for (size_t i = 0; i < sizeof(huge); i++)
        proto_rx_byte(&rx, huge[i], &out);
    got = 0;
    for (size_t i = 0; i < n; i++)
        if (proto_rx_byte(&rx, enc[i], &out))
            got++;
    CHECK(got == 1, "recovers after an oversized length");

    printf("%d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
