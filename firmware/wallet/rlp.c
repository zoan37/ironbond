#include "rlp.h"

static int read_len(const uint8_t *p, size_t n, size_t *out)
{
    if (n == 0 || n > 4 || p[0] == 0)  // no leading zeros; we never need > 4 GB
        return -1;
    size_t v = 0;
    for (size_t i = 0; i < n; i++)
        v = (v << 8) | p[i];
    *out = v;
    return 0;
}

int rlp_next(const uint8_t **cur, const uint8_t *end, rlp_item_t *item)
{
    const uint8_t *p = *cur;
    if (p >= end)
        return -1;
    uint8_t b = *p++;
    size_t len;
    if (b < 0x80) {
        item->data = p - 1, item->len = 1, item->is_list = false;
        *cur = p;
        return 0;
    }
    if (b <= 0xb7) {
        len = b - 0x80;
        item->is_list = false;
        if (len == 1 && p < end && *p < 0x80)
            return -1;  // must have been encoded as a single byte
    } else if (b <= 0xbf) {
        size_t ll = b - 0xb7;
        if ((size_t)(end - p) < ll || read_len(p, ll, &len) || len <= 55)
            return -1;
        p += ll;
        item->is_list = false;
    } else if (b <= 0xf7) {
        len = b - 0xc0;
        item->is_list = true;
    } else {
        size_t ll = b - 0xf7;
        if ((size_t)(end - p) < ll || read_len(p, ll, &len) || len <= 55)
            return -1;
        p += ll;
        item->is_list = true;
    }
    if ((size_t)(end - p) < len)
        return -1;
    item->data = p, item->len = len;
    *cur = p + len;
    return 0;
}

int rlp_to_u64(const rlp_item_t *item, uint64_t *out)
{
    if (item->is_list || item->len > 8 || (item->len && item->data[0] == 0))
        return -1;
    uint64_t v = 0;
    for (size_t i = 0; i < item->len; i++)
        v = (v << 8) | item->data[i];
    *out = v;
    return 0;
}
