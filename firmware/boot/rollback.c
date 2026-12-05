#include "rollback.h"

#include <stdbool.h>
#include <string.h>

static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void wr32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static uint32_t rb_crc32(const uint8_t *p, size_t n)
{
    uint32_t c = 0xFFFFFFFFu;
    while (n--) {
        c ^= *p++;
        for (int k = 0; k < 8; k++)
            c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1u)));
    }
    return ~c;
}

static bool is_erased(const uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; i++)
        if (p[i] != 0xFFu)
            return false;
    return true;
}

int rb_scan(const uint8_t *page, size_t page_size, uint32_t *out_version, uint32_t *out_next_slot)
{
    if (!page || page_size < 16u || (page_size & 15u) != 0u || !out_version || !out_next_slot)
        return -1;
    uint32_t slots = (uint32_t)(page_size / 16u);
    uint32_t prev = 0u;
    for (uint32_t i = 0; i < slots; i++) {
        const uint8_t *s = page + (size_t)i * 16u;
        if (is_erased(s, 16u)) {
            if (!is_erased(s + 16u, page_size - (size_t)(i + 1u) * 16u))
                return -1;  // non-erased bytes after log end: corrupted page
            *out_version = prev;
            *out_next_slot = i;
            return 0;
        }
        uint32_t magic = rd32(s);
        uint32_t ver = rd32(s + 4);
        uint32_t ver_inv = rd32(s + 8);
        uint32_t crc = rd32(s + 12);
        if (magic != RB_MAGIC || ver_inv != ~ver || ver <= prev || crc != rb_crc32(s, 12u))
            return -1;
        prev = ver;
    }
    *out_version = prev;
    *out_next_slot = slots;
    return 0;
}

int rb_advance(const uint8_t *page, size_t page_size, uint32_t new_version,
               int (*program16)(uint32_t off, const uint8_t q[16]))
{
    uint32_t cur = 0u, next_slot = 0u;
    if (rb_scan(page, page_size, &cur, &next_slot) != 0)
        return -1;
    if (new_version < cur)
        return -1;
    if (new_version == cur)
        return 0;
    if (!program16 || next_slot >= (uint32_t)(page_size / 16u))
        return -1;

    uint8_t q[16];
    wr32(q, RB_MAGIC);
    wr32(q + 4, new_version);
    wr32(q + 8, ~new_version);
    wr32(q + 12, rb_crc32(q, 12u));
    uint32_t off = next_slot * 16u;
    if (program16(off, q) != 0)
        return -1;
    if (memcmp(page + off, q, 16u) != 0)
        return -1;
    uint32_t check_ver = 0u, check_slot = 0u;
    if (rb_scan(page, page_size, &check_ver, &check_slot) != 0 || check_ver != new_version)
        return -1;
    return 0;
}
