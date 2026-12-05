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

static bool slot_valid(const uint8_t s[16], uint32_t want_magic, uint32_t prev_ver, uint32_t *out_ver)
{
    uint32_t magic = rd32(s);
    uint32_t ver = rd32(s + 4);
    uint32_t ver_inv = rd32(s + 8);
    uint32_t crc = rd32(s + 12);
    if (magic != want_magic || ver_inv != ~ver || ver <= prev_ver || crc != rb_crc32(s, 12u))
        return false;
    *out_ver = ver;
    return true;
}

static void encode_slot(uint8_t q[16], uint32_t magic, uint32_t ver)
{
    wr32(q, magic);
    wr32(q + 4, ver);
    wr32(q + 8, ~ver);
    wr32(q + 12, rb_crc32(q, 12u));
}

static bool rb_take_ecc(rb_ecc_fault_fn fn)
{
    return fn ? fn() : false;
}

int rb_scan_ex(const uint8_t *page, size_t page_size, rb_ecc_fault_fn take_ecc_fault,
               uint32_t *out_version, uint32_t *out_next_pair)
{
    if (!page || page_size < RB_PAIR_SIZE || (page_size % RB_PAIR_SIZE) != 0u || !out_version || !out_next_pair)
        return -1;
    uint32_t pairs = (uint32_t)(page_size / RB_PAIR_SIZE);
    uint32_t prev = 0u;
    (void)rb_take_ecc(take_ecc_fault);
    for (uint32_t i = 0; i < pairs; i++) {
        const uint8_t *s0 = page + (size_t)i * RB_PAIR_SIZE;
        const uint8_t *s1 = s0 + 16u;
        bool e0 = is_erased(s0, 16u);
        bool ecc0 = rb_take_ecc(take_ecc_fault);
        if (ecc0)
            e0 = false;
        bool e1 = is_erased(s1, 16u);
        bool ecc1 = rb_take_ecc(take_ecc_fault);
        if (ecc1)
            e1 = false;
        if (e0 && e1) {
            bool rest_erased = is_erased(s1 + 16u, page_size - (size_t)(i + 1u) * RB_PAIR_SIZE);
            if (!rest_erased || rb_take_ecc(take_ecc_fault))
                return -1;  // non-erased bytes or ECC fault after log end
            *out_version = prev;
            *out_next_pair = i;
            return 0;
        }
        uint32_t v0 = 0u, v1 = 0u;
        bool ok0 = !e0 && !ecc0 && slot_valid(s0, RB_MAGIC, prev, &v0) && !rb_take_ecc(take_ecc_fault);
        bool ok1 = !e1 && !ecc1 && slot_valid(s1, RB_MAGIC2, prev, &v1) && !rb_take_ecc(take_ecc_fault);
        if (ok0 && ok1) {
            if (v0 != v1)
                return -1;
            prev = v0;
            continue;
        }
        if (ok0) {
            // Primary landed validly with monotonic v0; mirror was interrupted (including ECC fault) or damaged.
            // Enforce v0 (never allow downgrade) and allow subsequent pairs to advance.
            prev = v0;
            continue;
        }
        if (!e0 && e1 && !ecc1) {
            // Power cut during primary quad-word write (which may read back with an ECC double error)
            // before mirror was ever programmed (s1 cleanly all-0xFF): skip this uncommitted pair.
            continue;
        }
        // Primary invalid while mirror is non-erased or ECC-faulted: tampered committed pair -> fail closed.
        return -1;
    }
    *out_version = prev;
    *out_next_pair = pairs;
    return 0;
}

int rb_scan(const uint8_t *page, size_t page_size, uint32_t *out_version, uint32_t *out_next_pair)
{
    return rb_scan_ex(page, page_size, NULL, out_version, out_next_pair);
}

int rb_advance_ex(const uint8_t *page, size_t page_size, uint32_t new_version,
                  int (*program16)(uint32_t off, const uint8_t q[16]), rb_ecc_fault_fn take_ecc_fault)
{
    uint32_t cur = 0u, next_pair = 0u;
    if (rb_scan_ex(page, page_size, take_ecc_fault, &cur, &next_pair) != 0)
        return -1;
    if (new_version < cur)
        return -1;
    if (new_version == cur)
        return 0;
    if (!program16 || next_pair >= (uint32_t)(page_size / RB_PAIR_SIZE))
        return -1;

    uint8_t q0[16], q1[16];
    encode_slot(q0, RB_MAGIC, new_version);
    encode_slot(q1, RB_MAGIC2, new_version);
    uint32_t off = next_pair * RB_PAIR_SIZE;
    (void)rb_take_ecc(take_ecc_fault);
    if (program16(off, q0) != 0 || memcmp(page + off, q0, 16u) != 0 || rb_take_ecc(take_ecc_fault))
        return -1;
    if (program16(off + 16u, q1) != 0 || memcmp(page + off + 16u, q1, 16u) != 0 || rb_take_ecc(take_ecc_fault))
        return -1;
    uint32_t check_ver = 0u, check_pair = 0u;
    if (rb_scan_ex(page, page_size, take_ecc_fault, &check_ver, &check_pair) != 0 || check_ver != new_version)
        return -1;
    return 0;
}

int rb_advance(const uint8_t *page, size_t page_size, uint32_t new_version,
               int (*program16)(uint32_t off, const uint8_t q[16]))
{
    return rb_advance_ex(page, page_size, new_version, program16, NULL);
}

int fw_check_arm_vectors(const uint8_t *payload, size_t payload_size, uint32_t code_base,
                         uint32_t vt_words, uint32_t ram_base, uint32_t ram_end,
                         uint32_t *out_msp, uint32_t *out_entry, const char **why)
{
    if (why)
        *why = "invalid vectors";
    if (!payload || vt_words < 16u || vt_words > 256u)
        return -1;
    uint32_t vt_bytes = vt_words * 4u;
    if (payload_size < vt_bytes || payload_size > (size_t)(UINT32_MAX - code_base)) {
        if (why)
            *why = "invalid payload size";
        return -1;
    }
    uint32_t app_limit = code_base + (uint32_t)payload_size;
    uint32_t code_min = code_base + vt_bytes;

    uint32_t app_msp = rd32(payload);
    uint32_t app_entry = rd32(payload + 4u);
    if (app_msp <= ram_base || app_msp > ram_end || (app_msp & 7u) != 0u) {
        if (why)
            *why = "invalid app MSP";
        return -1;
    }
    if ((app_entry & 1u) == 0u) {
        if (why)
            *why = "invalid app entry";
        return -1;
    }
    uint32_t entry_addr = app_entry & ~1u;
    if (entry_addr < code_min || entry_addr >= app_limit || (app_limit - entry_addr) < 2u) {
        if (why)
            *why = "app entry out of payload";
        return -1;
    }
    for (uint32_t i = 2u; i < vt_words; i++) {
        uint32_t v = rd32(payload + (size_t)i * 4u);
        if (v == 0u)
            continue;
        if ((v & 1u) == 0u) {
            if (why)
                *why = "invalid app vector";
            return -1;
        }
        uint32_t addr = v & ~1u;
        if (addr < code_min || addr >= app_limit || (app_limit - addr) < 2u) {
            if (why)
                *why = "app vector out of payload";
            return -1;
        }
    }
    if (out_msp)
        *out_msp = app_msp;
    if (out_entry)
        *out_entry = app_entry;
    if (why)
        *why = NULL;
    return 0;
}
