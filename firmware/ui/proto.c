#include "proto.h"

#include <string.h>

uint32_t proto_crc32(const uint8_t *p, size_t n)
{
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; i++) {
        c ^= p[i];
        for (int k = 0; k < 8; k++)
            c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1)));
    }
    return ~c;
}

void proto_rx_init(proto_rx_t *rx)
{
    rx->n = 0;
}

static void drop(proto_rx_t *rx, size_t k)
{
    // Discard k bytes and rescan from the next possible magic.
    memmove(rx->buf, rx->buf + k, rx->n - k);
    rx->n -= k;
}

bool proto_rx_byte(proto_rx_t *rx, uint8_t b, proto_frame_t *out)
{
    if (rx->n >= sizeof(rx->buf))
        rx->n = 0;
    rx->buf[rx->n++] = b;
    for (;;) {
        if (rx->n >= 1 && rx->buf[0] != 'C') {
            drop(rx, 1);
            continue;
        }
        if (rx->n >= 2 && rx->buf[1] != 'S') {
            drop(rx, 1);
            continue;
        }
        if (rx->n >= 3 && rx->buf[2] != PROTO_VERSION) {
            drop(rx, 1);
            continue;
        }
        if (rx->n < 7)
            return false;
        uint16_t len = (uint16_t)(rx->buf[5] | rx->buf[6] << 8);
        if (len > PROTO_MAX_PAYLOAD) {
            drop(rx, 1);
            continue;
        }
        size_t total = 7 + (size_t)len + 4;
        if (rx->n < total)
            return false;
        uint32_t crc = (uint32_t)rx->buf[7 + len] | (uint32_t)rx->buf[8 + len] << 8 |
                       (uint32_t)rx->buf[9 + len] << 16 | (uint32_t)rx->buf[10 + len] << 24;
        if (crc != proto_crc32(rx->buf, 7 + len)) {
            drop(rx, 1);
            continue;
        }
        out->type = rx->buf[3];
        out->seq = rx->buf[4];
        out->len = len;
        memcpy(out->payload, rx->buf + 7, len);
        drop(rx, total);
        return true;
    }
}

size_t proto_encode(const proto_frame_t *f, uint8_t *out, size_t cap)
{
    size_t total = 7 + (size_t)f->len + 4;
    if (f->len > PROTO_MAX_PAYLOAD || cap < total)
        return 0;
    out[0] = 'C', out[1] = 'S', out[2] = PROTO_VERSION, out[3] = f->type, out[4] = f->seq;
    out[5] = (uint8_t)f->len, out[6] = (uint8_t)(f->len >> 8);
    memcpy(out + 7, f->payload, f->len);
    uint32_t crc = proto_crc32(out, 7 + f->len);
    for (int i = 0; i < 4; i++)
        out[7 + f->len + i] = (uint8_t)(crc >> (8 * i));
    return total;
}

bool proto_tlv_add(proto_frame_t *f, uint8_t tag, const void *v, uint16_t len)
{
    if ((size_t)f->len + 3 + len > PROTO_MAX_PAYLOAD)
        return false;
    f->payload[f->len++] = tag;
    f->payload[f->len++] = (uint8_t)len;
    f->payload[f->len++] = (uint8_t)(len >> 8);
    memcpy(f->payload + f->len, v, len);
    f->len += len;
    return true;
}

bool proto_tlv_add_u8(proto_frame_t *f, uint8_t tag, uint8_t v)
{
    return proto_tlv_add(f, tag, &v, 1);
}

bool proto_tlv_add_str(proto_frame_t *f, uint8_t tag, const char *s)
{
    return proto_tlv_add(f, tag, s, (uint16_t)strlen(s));
}

// Visit every TLV record; false if the payload isn't exactly a sequence of records.
static bool walk(const proto_frame_t *f, uint8_t want, const uint8_t **val, uint16_t *len)
{
    size_t i = 0;
    *val = NULL;
    while (i < f->len) {
        if (f->len - i < 3)
            return false;
        uint8_t tag = f->payload[i];
        uint16_t l = (uint16_t)(f->payload[i + 1] | f->payload[i + 2] << 8);
        if (f->len - i - 3 < l)
            return false;
        if (tag == want && !*val) {
            *val = f->payload + i + 3;
            *len = l;
        }
        i += 3 + (size_t)l;
    }
    return true;
}

const uint8_t *proto_tlv_get(const proto_frame_t *f, uint8_t tag, uint16_t *len)
{
    const uint8_t *v;
    uint16_t l = 0;
    if (!walk(f, tag, &v, &l))
        return NULL;
    *len = l;
    return v;
}

bool proto_tlv_check(const proto_frame_t *f, const uint8_t *allowed, size_t n)
{
    const uint8_t *v;
    uint16_t l;
    uint64_t seen[4] = {0};  // one bit per tag value
    if (!walk(f, 0xFF, &v, &l))
        return false;
    for (size_t i = 0; i < f->len;) {
        uint8_t tag = f->payload[i];
        bool ok = false;
        for (size_t k = 0; k < n; k++)
            ok |= allowed[k] == tag;
        if (!ok || (seen[tag >> 6] & (1ull << (tag & 63))))
            return false;  // unexpected or duplicated tag
        seen[tag >> 6] |= 1ull << (tag & 63);
        i += 3 + (size_t)(f->payload[i + 1] | f->payload[i + 2] << 8);
    }
    return true;
}

bool proto_tlv_str(const proto_frame_t *f, uint8_t tag, char *out, size_t cap)
{
    uint16_t len;
    const uint8_t *v = proto_tlv_get(f, tag, &len);
    if (!v || (size_t)len + 1 > cap)
        return false;
    for (uint16_t i = 0; i < len; i++)
        if (v[i] < 0x20 || v[i] > 0x7e)
            return false;
    memcpy(out, v, len);
    out[len] = 0;
    return true;
}

bool proto_tlv_u64(const proto_frame_t *f, uint8_t tag, uint64_t *out)
{
    uint16_t len;
    const uint8_t *v = proto_tlv_get(f, tag, &len);
    if (!v || len != 8)
        return false;
    uint64_t x = 0;
    for (int i = 7; i >= 0; i--)
        x = (x << 8) | v[i];
    *out = x;
    return true;
}
