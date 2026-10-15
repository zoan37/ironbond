// Fuzzes the whole device request path as the firmware runs it: frame receive,
// strict TLV parsing, every decoder (EVM, Hyperliquid, permits, anti-exfil),
// policy, the review screens and signing, with button presses in between.
//
// Input: a sequence of ops.
//   0x00-0x7F  frame: type (u8), len (u16 LE, clamped), payload. The harness
//              adds the header and CRC, so mutations reach the parsers.
//   0x80-0xFF  button: bits 0-1 = button, bits 2-6 = hold length (40 ms .. 3.9 s).
//
// Invariants, checked on every input (abort = finding):
//   - the device never sends more signatures than there were approve presses;
//   - every byte it sends parses as valid frames with walkable TLVs.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "app.h"
#include "buttons.h"
#include "hw/hw.h"
#include "proto.h"
#include "sim.h"

void sim_storage_reset(void);

static uint32_t now;
uint32_t sim_now(void) { return now; }
void sim_sleep(uint32_t ms) { now += ms; }

static uint8_t inbuf[1 << 16];
static size_t in_len, in_pos;
static proto_rx_t out_rx;
static int signatures;
static bool psbt_signed;

int hw_transport_read(uint8_t *buf, size_t max, uint32_t timeout_ms)
{
    size_t n = in_len - in_pos < max ? in_len - in_pos : max;
    memcpy(buf, inbuf + in_pos, n);
    in_pos += n;
    return (int)n;
}

int hw_transport_write(const uint8_t *buf, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        proto_frame_t f;
        if (!proto_rx_byte(&out_rx, buf[i], &f))
            continue;
        static const uint8_t any[] = {T_R, T_S, T_V, T_ADDRESS, T_TEXT, T_STATUS, T_PUBKEY, T_AE_R0, T_XPUB, T_FINGERPRINT, T_SIG};
        if (!proto_tlv_check(&f, any, sizeof(any)))
            abort();  // the device sent a frame with bad or duplicate TLVs
        uint16_t l;
        const uint8_t *status = proto_tlv_get(&f, T_STATUS, &l);
        bool ok = status && *status == ST_OK;
        // A signing session ends in a signature (single), or for a PSBT in an OK to
        // MSG_SIGN_PSBT without anti-exfil / to MSG_AE_REVEAL, after which the
        // per-input signatures are fetched with MSG_PSBT_SIG (not counted again).
        if (f.type == (MSG_PSBT_SIG | MSG_RESPONSE)) {
            if (ok && !psbt_signed)
                abort();  // PSBT signatures without an approved PSBT
        } else if (proto_tlv_get(&f, T_R, &l) || proto_tlv_get(&f, T_SIG, &l)) {
            signatures++;
        } else if (ok && (f.type == (MSG_SIGN_PSBT | MSG_RESPONSE) || f.type == (MSG_AE_REVEAL | MSG_RESPONSE)) &&
                   !proto_tlv_get(&f, T_AE_R0, &l)) {
            signatures++;
            psbt_signed = true;
        }
        char text[128] = "";
        const uint8_t *st = proto_tlv_get(&f, T_STATUS, &l);
        if (getenv("FUZZ_VERBOSE")) {
            proto_tlv_str(&f, T_TEXT, text, sizeof(text));
            fprintf(stderr, "device: type 0x%02x status %d %s\n", f.type, st ? *st : -1, text);
        }
    }
    return (int)len;
}

static int budget;  // device ticks left for this input, so no input runs for minutes

static void ticks(int n)
{
    while (n-- && budget-- > 0) {
        app_tick();
        now += 5;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static bool booted;
    if (!booted) {
        hw_init();
        booted = true;
    }
    sim_storage_reset();
    proto_rx_init(&out_rx);
    in_len = in_pos = 0;
    signatures = 0;
    psbt_signed = false;
    sim_buttons = 0;
    budget = 20000;  // 100 s of device time
    app_init();

    int approvals = 0;
    size_t i = 0;
    uint8_t seq = 0;
    while (i < size && budget > 0) {
        uint8_t op = data[i++];
        if (op & 0x80) {
            int hold = 8 + ((op >> 2) & 0x1f) * 25;  // 40 ms (past the 25 ms debounce) to ~3.9 s
            uint8_t b = op & 3;
            if (b == BTN_APPROVE)
                approvals++;
            sim_buttons = BTN_MASK(b);
            ticks(hold);
            sim_buttons = 0;
            ticks(8);  // release must also outlast the debounce
            continue;
        }
        if (i + 3 > size)
            break;
        proto_frame_t f = {.type = data[i], .seq = seq++};
        size_t len = data[i + 1] | data[i + 2] << 8;
        i += 3;
        if (len > size - i)
            len = size - i;
        if (len > PROTO_MAX_PAYLOAD)
            len = PROTO_MAX_PAYLOAD;
        f.len = (uint16_t)len;
        memcpy(f.payload, data + i, len);
        i += len;
        in_len = in_pos = 0;
        size_t n = proto_encode(&f, inbuf, sizeof(inbuf));
        in_len = n;
        for (int t = 0; t < 64 && in_pos < in_len; t++)  // the device reads 64 bytes per tick
            ticks(1);
        ticks(4);
        if (getenv("FUZZ_VERBOSE"))
            fprintf(stderr, "frame type 0x%02x len %zu: device read %zu of %zu bytes\n", f.type, len, in_pos, in_len);
    }
    budget += 10;
    ticks(10);
    if (getenv("FUZZ_VERBOSE"))  // replaying one input: what did it reach?
        fprintf(stderr, "signatures=%d approvals=%d\n", signatures, approvals);
    if (signatures > approvals)
        abort();  // signed without a button press
    return 0;
}
