#include "hw/flashstore.h"

#include <stdbool.h>
#include <string.h>

#define BANK_MAGIC       0x53465343u  // "CSFS" (primary bank header)
#define BANK_MAGIC2      0x32465343u  // "CSF2" (mirror bank header)
#define BANK_HDR_SIZE    32u
#define REC_MAGIC        0x5243u      // "CR"
#define REC_COMMIT_MAGIC 0x434D5431u  // "1TMC"
#define FLAG_DELETED     1

static const flashstore_dev_t *dev;
static int cur = -1;            // current bank (-1 = uninitialized or damaged)
static uint32_t gen;            // its generation
static uint32_t tail;           // next free offset in it (bank_size = force compaction)

static bool take_ecc_fault(void)
{
    return dev && dev->take_ecc_fault ? dev->take_ecc_fault() : false;
}

static uint32_t crc32(uint32_t c, const uint8_t *p, size_t n)
{
    c = ~c;
    while (n--) {
        c ^= *p++;
        for (int k = 0; k < 8; k++)
            c = c >> 1 ^ (0xEDB88320u & (0u - (c & 1)));
    }
    return ~c;
}

static uint32_t rd32(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static void wr32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v, p[1] = (uint8_t)(v >> 8), p[2] = (uint8_t)(v >> 16), p[3] = (uint8_t)(v >> 24); }
static const uint8_t *bank(int b) { return dev->base + (uint32_t)b * dev->bank_size; }
static uint32_t pad16(uint32_t n) { return (n + 15u) & ~15u; }

enum { BANK_NONE = 0, BANK_PARTIAL_P = 1, BANK_VALID = 2, BANK_DAMAGED_M = -1 };

static bool bank_hdr_ok(const uint8_t *h, uint32_t want_magic, uint32_t *g)
{
    (void)take_ecc_fault();
    uint32_t magic = rd32(h), bg = rd32(h + 4), bg_inv = rd32(h + 8), crc = rd32(h + 12);
    uint32_t calc = crc32(0, h, 12);
    if (take_ecc_fault() || magic != want_magic || bg_inv != ~bg || crc != calc)
        return false;
    *g = bg;
    return true;
}

static int bank_status(int b, uint32_t *g)
{
    const uint8_t *h = bank(b);
    uint32_t pg = 0, mg = 0;
    bool p_ok = bank_hdr_ok(h, BANK_MAGIC, &pg);
    bool m_ok = bank_hdr_ok(h + 16, BANK_MAGIC2, &mg);
    if (p_ok && m_ok) {
        if (pg != mg) {
            *g = ((int32_t)(pg - mg) > 0) ? pg : mg;
            return BANK_DAMAGED_M;
        }
        *g = pg;
        return BANK_VALID;
    }
    if (p_ok) {
        *g = pg;
        return BANK_PARTIAL_P;
    }
    if (m_ok) {
        *g = mg;
        return BANK_DAMAGED_M;
    }
    return BANK_NONE;
}

// Record layout (all 16-byte aligned for STM32U585 ECC quad-word programming):
//   Header (16 B): magic u16 | name_len u8 | flags u8 | data_len u32 | crc u32 | ~crc u32
//   Body   (pad16(name_len + data_len)): name || data || 0xFF...
//   Commit (16 B): REC_COMMIT_MAGIC u32 | crc u32 | ~crc u32 | 0xFFFFFFFF
typedef struct {
    uint32_t off, data_len;
    uint8_t name_len, flags;
    bool valid;
} rec_t;

static bool is_erased(const uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; i++)
        if (p[i] != 0xFF)
            return false;
    return true;
}

// Walks bank b from offset BANK_HDR_SIZE. Distinguishes a power-cut torn write at the very tail
// (where all flash bytes after the torn record are erased 0xFF and no commit word
// landed before body corruption) from actual corruption of committed records or
// non-tail bytes. Returns end offset (>= 0) if the log is intact, or -1 if damaged.
typedef void (*rec_fn)(const rec_t *r, void *ctx);
static int64_t walk(int b, rec_fn fn, void *ctx, bool *torn_tail)
{
    if (torn_tail)
        *torn_tail = false;
    const uint8_t *p = bank(b);
    uint32_t off = BANK_HDR_SIZE;
    (void)take_ecc_fault();
    while (off + 16 <= dev->bank_size) {
        const uint8_t *h = p + off;
        bool h_erased = is_erased(h, 16);
        bool h_ecc = take_ecc_fault();
        if (h_erased && !h_ecc) {
            bool rest_erased = is_erased(p + off + 16, dev->bank_size - (off + 16));
            if (!rest_erased || take_ecc_fault())
                return -1;
            return off;  // clean end of log
        }
        if (h_ecc) {
            // Torn header quad-word: do NOT re-read h[2..15] (would fire a second ECC NMI
            // and poison the rest_erased ECC check below!).
            bool rest_erased = is_erased(p + off + 16, dev->bank_size - (off + 16));
            if (rest_erased && !take_ecc_fault()) {
                if (torn_tail)
                    *torn_tail = true;
                return off;
            }
            return -1;
        }
        rec_t r = {.off = off, .name_len = h[2], .flags = h[3], .data_len = rd32(h + 4)};
        uint32_t h_crc = rd32(h + 8);
        uint32_t h_crc_inv = rd32(h + 12);
        bool hdr_ok = !take_ecc_fault() && (uint16_t)(h[0] | h[1] << 8) == REC_MAGIC && r.name_len > 0 &&
                      r.name_len <= FS_NAME_MAX && r.data_len <= FS_DATA_MAX && h_crc_inv == ~h_crc;
        uint32_t body_pad = hdr_ok ? pad16((uint32_t)r.name_len + r.data_len) : 0u;
        uint32_t span = 16u + body_pad + 16u;
        if (!hdr_ok || off + span > dev->bank_size) {
            // Torn header from a power cut leaves every byte after this quad-word erased.
            bool rest_erased = is_erased(p + off + 16, dev->bank_size - (off + 16));
            if (rest_erased && !take_ecc_fault()) {
                if (torn_tail)
                    *torn_tail = true;
                return off;
            }
            return -1;
        }
        uint32_t c = crc32(0, h, 8);
        c = crc32(c, h + 16, (size_t)r.name_len + r.data_len);
        bool body_ok = !take_ecc_fault() && (c == h_crc);

        const uint8_t *cm = h + 16 + body_pad;
        bool cm_erased = is_erased(cm, 16);
        bool cm_ok = (rd32(cm) == REC_COMMIT_MAGIC && rd32(cm + 4) == h_crc &&
                      rd32(cm + 8) == ~h_crc && rd32(cm + 12) == 0xFFFFFFFFu);
        if (take_ecc_fault()) {
            cm_erased = false;
            cm_ok = false;
        }
        if (body_ok && cm_ok) {
            r.valid = true;
            if (fn)
                fn(&r, ctx);
            off += span;
            continue;
        }
        // Any non-committed record can ONLY be a power-cut torn tail if everything after it is erased.
        bool at_tail = is_erased(p + off + span, dev->bank_size - (off + span)) && !take_ecc_fault();
        if (!at_tail)
            return -1;
        if (!body_ok && cm_erased) {
            // Power cut during body write (never reached commit word): discard uncommitted tail.
            if (torn_tail)
                *torn_tail = true;
            return off;
        }
        if (body_ok && !cm_ok) {
            // Power cut during commit word (entire header + body already landed with valid CRC).
            r.valid = true;
            if (fn)
                fn(&r, ctx);
            if (torn_tail)
                *torn_tail = true;
            return off + span;
        }
        // Committed record with corrupted body (or non-erased garbage): fail closed.
        return -1;
    }
    return off;
}

typedef struct {
    const char *name;
    size_t nlen;
    rec_t last;
    bool found;
} find_t;

// Explicit byte-wise flash reads avoid ARMv8-M unaligned UsageFaults on Device-nGnRnE regions.
static bool fs_eq_flash(const uint8_t *flash_p, const char *mem_p, size_t n)
{
    for (size_t i = 0; i < n; i++)
        if (flash_p[i] != (uint8_t)mem_p[i])
            return false;
    return true;
}

static void fs_copy_from_flash(uint8_t *dst, const uint8_t *flash_p, size_t n)
{
    for (size_t i = 0; i < n; i++)
        dst[i] = flash_p[i];
}

static void find_fn(const rec_t *r, void *ctx)
{
    find_t *f = ctx;
    if (r->valid && r->name_len == f->nlen && fs_eq_flash(bank(cur) + r->off + 16, f->name, f->nlen)) {
        f->last = *r;
        f->found = true;
    }
}

static int program_bytes(uint32_t off, const uint8_t *data, size_t len)  // off 16-aligned; pads with 0xFF
{
    uint8_t q[16];
    for (size_t i = 0; i < len; i += 16) {
        size_t n = len - i < 16 ? len - i : 16;
        memset(q, 0xFF, 16);
        memcpy(q, data + i, n);
        if (dev->program(off + (uint32_t)i, q))
            return -1;
    }
    return 0;
}

static int erase_bank(int b)
{
    // Erase pages in REVERSE order (last page -> page 0 header LAST!) so a power cut midway through
    // retiring a superseded bank still leaves its page-0 header visible for fs_init() to finish erasing.
    for (uint32_t o = dev->bank_size; o > 0; o -= dev->page_size)
        if (dev->erase_page((uint32_t)b * dev->bank_size + (o - dev->page_size)))
            return -1;
    return 0;
}

static void wipe_buf(uint8_t *p, size_t n)
{
    volatile uint8_t *vp = p;
    while (n--)
        *vp++ = 0;
}

// Appends one record to bank b at *at in 3 ordered stages: header, padded body,
// then commit quad-word.
static int append(int b, uint32_t *at, const char *name, size_t nlen, uint8_t flags, const uint8_t *data, size_t len)
{
    static uint8_t body[FS_NAME_MAX + FS_DATA_MAX];
    uint8_t h[16], cm[16];
    uint32_t body_pad = pad16((uint32_t)(nlen + len));
    uint32_t span = 16u + body_pad + 16u;
    if (*at + span > dev->bank_size)
        return -1;
    fs_copy_from_flash(body, (const uint8_t *)name, nlen);
    if (len)
        fs_copy_from_flash(body + nlen, data, len);
    memset(h, 0xFF, 16);
    h[0] = (uint8_t)REC_MAGIC, h[1] = (uint8_t)(REC_MAGIC >> 8), h[2] = (uint8_t)nlen, h[3] = flags;
    wr32(h + 4, (uint32_t)len);
    uint32_t crc = crc32(crc32(0, h, 8), body, nlen + len);
    wr32(h + 8, crc);
    wr32(h + 12, ~crc);
    memset(cm, 0xFF, 16);
    wr32(cm, REC_COMMIT_MAGIC);
    wr32(cm + 4, crc);
    wr32(cm + 8, ~crc);
    uint32_t base = (uint32_t)b * dev->bank_size;
    int rc = (dev->program(base + *at, h) || program_bytes(base + *at + 16, body, nlen + len) ||
              dev->program(base + *at + 16 + body_pad, cm))
                 ? -1
                 : 0;
    wipe_buf(body, nlen + len);
    if (rc != 0)
        return -1;
    *at += span;
    return 0;
}

static int write_header_slot(int b, uint32_t slot_off, uint32_t magic, uint32_t g)
{
    uint8_t h[16];
    wr32(h, magic);
    wr32(h + 4, g);
    wr32(h + 8, ~g);
    wr32(h + 12, crc32(0, h, 12));
    return dev->program((uint32_t)b * dev->bank_size + slot_off, h);
}

static int write_header(int b, uint32_t g)
{
    if (write_header_slot(b, 0u, BANK_MAGIC, g) != 0)
        return -1;
    return write_header_slot(b, 16u, BANK_MAGIC2, g);
}

typedef struct {
    int to;
    uint32_t at;
    const char *skip;  // the name being rewritten (copied fresh, not from the old bank)
    size_t skip_len;
    int err;
} copy_t;

static void copy_fn(const rec_t *r, void *ctx)
{
    copy_t *c = ctx;
    const uint8_t *name = bank(cur) + r->off + 16;
    if (!r->valid || c->err || (c->skip && r->name_len == c->skip_len && fs_eq_flash(name, c->skip, c->skip_len)))
        return;
    find_t f = {.name = (const char *)name, .nlen = r->name_len};
    if (walk(cur, find_fn, &f, NULL) < 0) {
        c->err = -1;
        return;
    }
    if (!f.found || f.last.off != r->off || (r->flags & FLAG_DELETED))
        return;
    c->err = append(c->to, &c->at, (const char *)name, r->name_len, 0, name + r->name_len, r->data_len);
}

// Moves the live records (and the new one) into the other bank; its redundant header makes
// it current, then the superseded bank is erased so corrupting the active bank header in
// steady state can never resurrect older data.
static int compact(const char *name, size_t nlen, uint8_t flags, const uint8_t *data, size_t len)
{
    if (cur < 0)
        return -1;
    int old = cur, to = 1 - cur;
    copy_t c = {.to = to, .at = BANK_HDR_SIZE, .skip = name, .skip_len = nlen};
    if (walk(cur, NULL, NULL, NULL) < 0)
        return -1;
    if (erase_bank(to))
        return -1;
    if (walk(cur, copy_fn, &c, NULL) < 0)
        return -1;
    if (c.err || (!(flags & FLAG_DELETED) && append(to, &c.at, name, nlen, flags, data, len)) || write_header(to, gen + 1))
        return -1;
    cur = to, gen++, tail = c.at;
    return erase_bank(old);
}

int fs_format(const flashstore_dev_t *d)
{
    dev = d;
    cur = -1, gen = 0, tail = 0;
    if (erase_bank(0) || erase_bank(1) || write_header(0, 1))
        return -1;
    cur = 0, gen = 1, tail = BANK_HDR_SIZE;
    return 0;
}

int fs_init(const flashstore_dev_t *d)
{
    uint32_t g0 = 0, g1 = 0;
    dev = d;
    cur = -1, gen = 0, tail = 0;
    bool retire_other = false;
    int s0 = bank_status(0, &g0), s1 = bank_status(1, &g1);
    if (s0 == BANK_VALID && s1 == BANK_VALID) {
        if (g0 == g1)
            return -1;  // impossible in normal operation: ambiguous equal generations fail closed
        cur = (int32_t)(g0 - g1) > 0 ? 0 : 1;
        retire_other = true;  // finish retiring superseded bank before accepting any further writes
    } else if (s0 == BANK_VALID) {
        if (s1 == BANK_DAMAGED_M && (int32_t)(g1 - g0) > 0)
            return -1;  // newer bank's primary header was corrupted: refuse rollback to bank 0
        cur = 0;
        (void)take_ecc_fault();
        if (!is_erased(bank(1), dev->bank_size) || take_ecc_fault())
            retire_other = true;  // finish erasing any residual non-0xFF pages in inactive bank
    } else if (s1 == BANK_VALID) {
        if (s0 == BANK_DAMAGED_M && (int32_t)(g0 - g1) > 0)
            return -1;  // newer bank's primary header was corrupted: refuse rollback to bank 1
        cur = 1;
        (void)take_ecc_fault();
        if (!is_erased(bank(0), dev->bank_size) || take_ecc_fault())
            retire_other = true;  // finish erasing any residual non-0xFF pages in inactive bank
    } else {
        // Auto-format ONLY demonstrably virgin (all-0xFF) flash or an interrupted
        // first-ever format (bank 0 primary header only or torn header, with the
        // rest of bank 0 and all of bank 1 cleanly erased). Never auto-format if
        // a mirror header existed or any payload byte is non-erased.
        (void)take_ecc_fault();
        bool b1_erased = is_erased(bank(1), dev->bank_size) && !take_ecc_fault();
        bool virgin = b1_erased && is_erased(bank(0), dev->bank_size) && !take_ecc_fault();
        // Drain any ECC fault tripped while scanning bank(0)[0..15] in `virgin` above
        // (short-circuit on a torn quad-word leaves the fault latched).
        (void)take_ecc_fault();
        bool torn_first_fmt =
            !virgin && b1_erased && s1 == BANK_NONE && s0 != BANK_DAMAGED_M &&
            ((s0 == BANK_PARTIAL_P && g0 == 1u &&
              is_erased(bank(0) + BANK_HDR_SIZE, dev->bank_size - BANK_HDR_SIZE) && !take_ecc_fault()) ||
             (s0 == BANK_NONE && is_erased(bank(0) + 16u, dev->bank_size - 16u) && !take_ecc_fault()));
        if (!virgin && !torn_first_fmt)
            return -1;
        if ((torn_first_fmt && erase_bank(0)) || write_header(0, 1))
            return -1;
        cur = 0, gen = 1, tail = BANK_HDR_SIZE;
        return 0;
    }
    gen = cur ? g1 : g0;
    bool torn_tail = false;
    int64_t end = walk(cur, NULL, NULL, &torn_tail);
    if (end < 0) {
        cur = -1;  // damaged bank: fail closed rather than silently rolling back or truncating
        return -1;
    }
    if (retire_other && erase_bank(1 - cur) != 0) {
        cur = -1;
        return -1;
    }
    tail = torn_tail ? dev->bank_size : (uint32_t)end;  // torn tail: next write compacts cleanly
    return 0;
}

int fs_read(const char *name, uint8_t *buf, size_t cap)
{
    find_t f = {.name = name, .nlen = strlen(name)};
    if (cur < 0 || f.nlen == 0 || f.nlen > FS_NAME_MAX)
        return -1;
    if (walk(cur, find_fn, &f, NULL) < 0)
        return -1;  // HW_STORAGE_ERROR: damaged log
    if (!f.found || (f.last.flags & FLAG_DELETED))
        return -2;  // HW_STORAGE_NOT_FOUND
    if (f.last.data_len > cap)
        return -1;  // HW_STORAGE_ERROR
    (void)take_ecc_fault();
    fs_copy_from_flash(buf, bank(cur) + f.last.off + 16 + f.last.name_len, f.last.data_len);
    if (take_ecc_fault()) {
        memset(buf, 0, cap);
        return -1;
    }
    return (int)f.last.data_len;
}

static int put(const char *name, uint8_t flags, const uint8_t *data, size_t len)
{
    size_t nlen = strlen(name);
    if (cur < 0 || nlen == 0 || nlen > FS_NAME_MAX || len > FS_DATA_MAX)
        return -1;
    uint32_t at = tail;
    if (append(cur, &at, name, nlen, flags, data, len) == 0) {
        tail = at;
        return 0;
    }
    tail = dev->bank_size;  // a failed program may have left words dirty: never append here again
    return compact(name, nlen, flags, data, len);  // full (or torn tail): move to the other bank
}

int fs_write(const char *name, const uint8_t *buf, size_t len)
{
    return put(name, 0, buf, len);
}

int fs_erase(const char *name)
{
    find_t f = {.name = name, .nlen = strlen(name)};
    if (cur < 0 || f.nlen == 0 || f.nlen > FS_NAME_MAX)
        return -1;
    if (walk(cur, find_fn, &f, NULL) < 0)
        return -1;
    if (!f.found || (f.last.flags & FLAG_DELETED))
        return 0;
    return compact(name, f.nlen, FLAG_DELETED, NULL, 0);
}
