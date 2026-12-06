#include "policy.h"

#include <stddef.h>
#include <stdio.h>
#include <string.h>

#include "chacha20poly1305/rfc7539.h"
#include "consteq.h"
#include "eth.h"
#include "hw/rng.h"
#include "hw/storage.h"
#include "hw/zeroize.h"
#include "wallet.h"

#define MAX_ENTRIES 64

typedef struct {
    uint8_t addr[20];
    uint16_t uses;
} entry_t;

#define BLOOM_BITS 4096
#define BLOOM_K 7

typedef struct {
    uint8_t magic[4];  // "CSAB"
    uint8_t version, kind, count, pad;
    entry_t e[MAX_ENTRIES];
    // Agents: every address ever approved, also after it leaves e[] (full lists
    // drop their least-used entry). No false negatives; a false positive only
    // asks for a fresh agent (~2% after 500 agents).
    uint8_t bloom[BLOOM_BITS / 8];
} book_t;

// Sealed AEAD record on flash:
//   magic "CSAE" (4) | ver=3 (1) | kind (1) | nonce (12) | ciphertext (sizeof(book_t)) | tag (16)
#define SEAL_HDR_LEN (4u + 1u + 1u + 12u)
#define SEAL_LEN     (SEAL_HDR_LEN + sizeof(book_t) + 16u)
_Static_assert(SEAL_LEN <= 2048u, "policy book must fit inside FS_DATA_MAX (2048 B)");

// Passphrase (25th-word) wallets keep policy books strictly in RAM so signing
// from a hidden wallet leaves zero flashstore fingerprint or record (plausible
// deniability + prevents typo'd passphrases from exhausting flashstore).
static HW_SECRET_BSS _Alignas(4) book_t ram_recip, ram_agent, work_book;
static bool ram_recip_set, ram_agent_set;
static HW_SECRET_BSS uint32_t ram_fp;

static int save(book_t *b);

void policy_clear_ram(void)
{
    hw_zeroize(&ram_recip, sizeof(ram_recip));
    hw_zeroize(&ram_agent, sizeof(ram_agent));
    hw_zeroize(&work_book, sizeof(work_book));
    ram_recip_set = false;
    ram_agent_set = false;
    ram_fp = 0;
}

static uint32_t bloom_bit(const uint8_t a[20], int k)  // addresses are hashes: their bits are uniform
{
    return (uint32_t)(a[2 * k] | a[2 * k + 1] << 8) % BLOOM_BITS;
}

static bool bloom_has(const book_t *b, const uint8_t a[20])
{
    for (int k = 0; k < BLOOM_K; k++) {
        uint32_t i = bloom_bit(a, k);
        if (!(b->bloom[i / 8] >> (i % 8) & 1))
            return false;
    }
    return true;
}

enum { BOOK_RECIPIENTS = 1, BOOK_AGENTS = 2 };
// Hamming-distant status codes (never 0/1/2 so skipping `bl load_status` with
// `r0 = BOOK_RECIPIENTS/BOOK_AGENTS` cannot spoof a valid or empty book).
enum {
    LOAD_ERR = -1,
    LOAD_EMPTY = 0x3C5A9669,
    LOAD_OK = 0x5A3C6996,
};

static int book_name(int kind, char out[16])
{
    uint32_t fp;
    if (wallet_fingerprint(&fp))
        return -1;
    snprintf(out, 16, "%s%08lx", kind == BOOK_RECIPIENTS ? "kn" : "ag", (unsigned long)fp);
    return 0;
}

static void init_empty_book(book_t *b, int kind)
{
    memset(b, 0, sizeof(*b));
    memcpy(b->magic, "CSAB", 4);
    b->version = 3;
    b->kind = (uint8_t)kind;
}

static void ram_sync_fp(uint32_t fp)
{
    if (ram_fp != fp) {
        policy_clear_ram();
        ram_fp = fp;
    }
}

// Returns: LOAD_OK = loaded valid book, LOAD_EMPTY = no book stored yet (fresh), LOAD_ERR = corrupt/unreadable.
// Always leaves *b in a sanitized empty state on error; never publishes unvalidated bytes.
static int load_status(int kind, book_t *b)
{
    static HW_SECRET_BSS _Alignas(4) uint8_t sealed[SEAL_LEN];
    static HW_SECRET_BSS _Alignas(4) book_t plain;
    char name[16];
    uint8_t key[32], tag[16];
    chacha20poly1305_ctx c;
    init_empty_book(b, kind);

    if (wallet_has_passphrase()) {
        uint32_t fp = 0;
        if (wallet_fingerprint(&fp) != 0)
            return LOAD_ERR;
        ram_sync_fp(fp);
        init_empty_book(b, kind);  // ram_sync_fp() may call policy_clear_ram(), which wipes work_book
        bool set = (kind == BOOK_RECIPIENTS) ? ram_recip_set : ram_agent_set;
        if (!set) {
            // Logically delete any legacy plaintext v2 book left by earlier firmware
            // (superseded flashstore bytes are reclaimed on next sector compaction).
            if (book_name(kind, name) == 0) {
                memset(sealed, 0, sizeof(sealed));
                int legacy = hw_storage_read(name, sealed, sizeof(sealed));
                if (legacy == (int)sizeof(book_t) && !memcmp(sealed, "CSAB", 4) && sealed[4] == 2 &&
                    sealed[5] == (uint8_t)kind) {
                    if (hw_storage_erase(name) != 0) {
                        hw_zeroize(sealed, sizeof(sealed));
                        return LOAD_ERR;
                    }
                }
                hw_zeroize(sealed, sizeof(sealed));
            }
            return LOAD_EMPTY;
        }
        *b = (kind == BOOK_RECIPIENTS) ? ram_recip : ram_agent;
        return LOAD_OK;
    }

    if (book_name(kind, name) != 0 || wallet_aux_key("ironbond/policy-aead/v3", key) != 0)
        return LOAD_ERR;
    memset(sealed, 0, sizeof(sealed));
    int got = hw_storage_read(name, sealed, sizeof(sealed));
    if (got == HW_STORAGE_NOT_FOUND) {
        hw_zeroize(key, sizeof(key));
        return LOAD_EMPTY;
    }
    volatile int rc = LOAD_ERR;
    volatile int tag_ok1 = 0;
    volatile int tag_ok2 = 0;
    if (got == (int)sizeof(sealed) && !memcmp(sealed, "CSAE", 4) && sealed[4] == 3 && sealed[5] == (uint8_t)kind) {
        static _Alignas(4) uint8_t ct[sizeof(book_t)];
        _Alignas(4) uint8_t akey[32];
        _Alignas(4) uint8_t nonce[12];
        uint8_t aad[SEAL_HDR_LEN + 16];
        size_t nlen = strlen(name);
        memcpy(akey, key, sizeof(akey));
        memcpy(nonce, sealed + 6, sizeof(nonce));
        memcpy(ct, sealed + SEAL_HDR_LEN, sizeof(ct));
        memcpy(aad, sealed, SEAL_HDR_LEN);
        memcpy(aad + SEAL_HDR_LEN, name, nlen);
        rfc7539_init(&c, akey, nonce);
        // RFC 7539 requires a single rfc7539_auth() call over the full AAD.
        rfc7539_auth(&c, aad, SEAL_HDR_LEN + nlen);
        chacha20poly1305_decrypt(&c, ct, (uint8_t *)&plain, sizeof(plain));
        rfc7539_finish(&c, (int64_t)(SEAL_HDR_LEN + nlen), (int64_t)sizeof(plain), tag);
        hw_zeroize(ct, sizeof(ct));
        hw_zeroize(akey, sizeof(akey));
        hw_zeroize(nonce, sizeof(nonce));
        hw_zeroize(aad, sizeof(aad));
        // Independent dual AEAD tag check against glitch bypass.
        tag_ok1 = consteq(tag, sealed + SEAL_HDR_LEN + sizeof(plain), 16);
        tag_ok2 = consteq(tag, sealed + SEAL_HDR_LEN + sizeof(plain), 16);
        if (tag_ok1 == 1 && tag_ok2 == 1 && !memcmp(plain.magic, "CSAB", 4) &&
            plain.version == 3 && plain.kind == (uint8_t)kind && plain.count <= MAX_ENTRIES) {
            *b = plain;
            if (tag_ok1 == 1 && tag_ok2 == 1)
                rc = LOAD_OK;
        }
    }
    hw_zeroize(sealed, sizeof(sealed));
    hw_zeroize(&plain, sizeof(plain));
    hw_zeroize(key, sizeof(key));
    hw_zeroize(tag, sizeof(tag));
    hw_zeroize(&c, sizeof(c));
    int final_rc = rc;
    if (final_rc == LOAD_OK && (tag_ok1 != 1 || tag_ok2 != 1)) {
        init_empty_book(b, kind);
        final_rc = LOAD_ERR;
    }
    return final_rc;
}

static int save(book_t *b)
{
    if (wallet_has_passphrase()) {
        uint32_t fp = 0;
        if (wallet_fingerprint(&fp) != 0)
            return -1;
        ram_sync_fp(fp);
        if (b->kind == BOOK_RECIPIENTS) {
            ram_recip = *b;
            ram_recip_set = true;
        } else {
            ram_agent = *b;
            ram_agent_set = true;
        }
        return 0;
    }

    static uint8_t sealed[SEAL_LEN];
    char name[16];
    uint8_t key[32];
    chacha20poly1305_ctx c;
    if (book_name(b->kind, name) != 0 || wallet_aux_key("ironbond/policy-aead/v3", key) != 0)
        return -1;
    static _Alignas(4) uint8_t ct[sizeof(book_t)];
    _Alignas(4) uint8_t akey[32];
    _Alignas(4) uint8_t nonce[12];
    uint8_t aad[SEAL_HDR_LEN + 16];
    memcpy(sealed, "CSAE", 4);
    sealed[4] = 3;
    sealed[5] = b->kind;
    hw_rng_fill(nonce, sizeof(nonce));
    memcpy(sealed + 6, nonce, sizeof(nonce));
    memcpy(akey, key, sizeof(akey));
    size_t nlen = strlen(name);
    memcpy(aad, sealed, SEAL_HDR_LEN);
    memcpy(aad + SEAL_HDR_LEN, name, nlen);
    rfc7539_init(&c, akey, nonce);
    rfc7539_auth(&c, aad, SEAL_HDR_LEN + nlen);
    chacha20poly1305_encrypt(&c, (const uint8_t *)b, ct, sizeof(*b));
    rfc7539_finish(&c, (int64_t)(SEAL_HDR_LEN + nlen), (int64_t)sizeof(*b), sealed + SEAL_HDR_LEN + sizeof(*b));
    memcpy(sealed + SEAL_HDR_LEN, ct, sizeof(ct));
    int rc = hw_storage_write(name, sealed, sizeof(sealed)) == 0 ? 0 : -1;
    hw_zeroize(ct, sizeof(ct));
    hw_zeroize(akey, sizeof(akey));
    hw_zeroize(nonce, sizeof(nonce));
    hw_zeroize(aad, sizeof(aad));
    hw_zeroize(sealed, sizeof(sealed));
    hw_zeroize(key, sizeof(key));
    hw_zeroize(&c, sizeof(c));
    return rc;
}

static int find(const book_t *b, const uint8_t a[20])
{
    for (int i = 0; i < b->count; i++)
        if (!memcmp(b->e[i].addr, a, 20))
            return i;
    return -1;
}

// Same first 3 and last 3 hex characters, but a different address: what
// address-poisoning tools generate (vanity prefixes/suffixes).
static int lookalike(const uint8_t a[20], const uint8_t b[20])
{
    bool head = a[0] == b[0] && (a[1] >> 4) == (b[1] >> 4);
    bool tail = a[19] == b[19] && (a[18] & 0x0f) == (b[18] & 0x0f);
    return head && tail && memcmp(a, b, 20) != 0;
}

recipient_t policy_recipient(const uint8_t addr[20], int *uses, uint8_t similar[20])
{
    volatile recipient_t res = RECIPIENT_ERROR;  // fail closed until authenticated load succeeds
    *uses = 0;
    volatile int st = load_status(BOOK_RECIPIENTS, &work_book);
    if (st == LOAD_EMPTY || st == LOAD_OK) {
        if (st == LOAD_EMPTY || st == LOAD_OK) {
            int i = find(&work_book, addr);
            *uses = i >= 0 ? work_book.e[i].uses : 0;
            if (i >= 0) {
                res = RECIPIENT_KNOWN;
            } else {
                res = RECIPIENT_NEW;
                for (int k = 0; k < work_book.count; k++)
                    if (lookalike(addr, work_book.e[k].addr)) {
                        memcpy(similar, work_book.e[k].addr, 20);
                        res = RECIPIENT_LOOKALIKE;
                        break;
                    }
            }
        }
    }
    hw_zeroize(&work_book, sizeof(work_book));
    recipient_t final_res = res;
    if (st != LOAD_EMPTY && st != LOAD_OK)
        final_res = RECIPIENT_ERROR;
    return final_res;
}

int policy_apply(intent_t *in, const char **why)
{
    *why = NULL;
    if (in->has_agent) {
        volatile int st = load_status(BOOK_AGENTS, &work_book);
        if (st != LOAD_EMPTY && st != LOAD_OK) {
            hw_zeroize(&work_book, sizeof(work_book));
            *why = "Agent approval history is unreadable";
            return -1;
        }
        bool seen = find(&work_book, in->agent) >= 0 || bloom_has(&work_book, in->agent);
        hw_zeroize(&work_book, sizeof(work_book));
        if ((st != LOAD_EMPTY && st != LOAD_OK) || seen) {
            *why = seen
                       ? "This agent was approved before. Re-approving an old agent can replay old orders: create a new one."
                       : "Agent approval history is unreadable";
            return -1;
        }
        if (wallet_has_passphrase())
            intent_add(in, "Agent history", "Passphrase wallet (RAM-only, resets on lock, reboot, or passphrase change)", 0);
    }
    if (in->has_recipient) {
        int uses = 0;
        uint8_t similar[20];
        char s[100], addr[ETH_ADDR_STR];
        switch (policy_recipient(in->recipient, &uses, similar)) {
        case RECIPIENT_ERROR:
            *why = "Recipient history is unreadable";
            return -1;
        case RECIPIENT_KNOWN:
            snprintf(s, sizeof(s), "sent here %d time%s before", uses, uses == 1 ? "" : "s");
            intent_add(in, "Recipient", s, 0);
            break;
        case RECIPIENT_LOOKALIKE: {
            eth_checksum_address(similar, addr);
            in->risk = RISK_DANGER;
            if (in->warning[0]) {
                char prev[sizeof(in->warning)];
                memcpy(prev, in->warning, sizeof(prev));
                int n = snprintf(in->warning, sizeof(in->warning),
                                 "LOOKALIKE of %.6s...%s (address-poisoning scam)! Also: ", addr, addr + 38);
                if (n > 0 && (size_t)n < sizeof(in->warning) - 1) {
                    size_t avail = sizeof(in->warning) - 1 - (size_t)n;
                    snprintf(in->warning + n, avail + 1, "%.*s", (int)avail, prev);
                }
            } else {
                snprintf(in->warning, sizeof(in->warning),
                         "This address LOOKS LIKE one you used (%.6s...%s) but is DIFFERENT. Likely an "
                         "address-poisoning scam.", addr, addr + 38);
            }
            intent_add(in, "Recipient", "LOOKALIKE of a known address", 0);
            break;
        }
        case RECIPIENT_NEW:
            if (in->risk < RISK_WARN) {
                in->risk = RISK_WARN;
                snprintf(in->warning, sizeof(in->warning),
                         "First time sending to this address. Check every character with the person you're "
                         "paying, not from your transaction history.");
            }
            intent_add(in, "Recipient", "NEW: never sent here before", 0);
            break;
        }
    }
    return 0;
}

static int remember(int kind, const uint8_t a[20])
{
    int st = load_status(kind, &work_book);
    if (st != LOAD_EMPTY && st != LOAD_OK) {
        hw_zeroize(&work_book, sizeof(work_book));
        return -1;  // never silently overwrite a corrupt/unreadable policy book
    }
    int i = find(&work_book, a);
    if (i >= 0) {
        if (work_book.e[i].uses < 0xffff)
            work_book.e[i].uses++;
    } else {
        if (work_book.count == MAX_ENTRIES) {  // full: drop the least-used entry
            int lo = 0;
            for (int k = 1; k < work_book.count; k++)
                if (work_book.e[k].uses < work_book.e[lo].uses)
                    lo = k;
            work_book.e[lo] = work_book.e[--work_book.count];
        }
        memcpy(work_book.e[work_book.count].addr, a, 20);
        work_book.e[work_book.count].uses = 1;
        work_book.count++;
    }
    if (kind == BOOK_AGENTS)
        for (int k = 0; k < BLOOM_K; k++) {
            uint32_t bit = bloom_bit(a, k);
            work_book.bloom[bit / 8] |= (uint8_t)(1u << (bit % 8));
        }
    int rc = save(&work_book);
    hw_zeroize(&work_book, sizeof(work_book));
    return rc;
}

int policy_record(const intent_t *in)
{
    if (in->has_recipient)
        (void)remember(BOOK_RECIPIENTS, in->recipient);
    if (in->has_agent)
        return remember(BOOK_AGENTS, in->agent);
    return 0;
}
