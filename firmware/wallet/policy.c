#include "policy.h"

#include <stddef.h>
#include <stdio.h>
#include <string.h>

#include "consteq.h"
#include "eth.h"
#include "hmac.h"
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
    uint8_t mac[32];
} book_t;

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

static int book_name(int kind, char out[16])
{
    uint32_t fp;
    if (wallet_fingerprint(&fp))
        return -1;
    snprintf(out, 16, "%s%08lx", kind == BOOK_RECIPIENTS ? "kn" : "ag", (unsigned long)fp);
    return 0;
}

static void book_mac(const book_t *b, uint8_t out[32])
{
    uint8_t key[32];
    wallet_aux_key("ironbond/policy-book/v1", key);
    hmac_sha256(key, sizeof(key), (const uint8_t *)b, (uint32_t)offsetof(book_t, mac), out);
    hw_zeroize(key, sizeof(key));
}

static void init_empty_book(book_t *b, int kind)
{
    memset(b, 0, sizeof(*b));
    memcpy(b->magic, "CSAB", 4);
    b->version = 2;
    b->kind = (uint8_t)kind;
}

// Returns: 1 = loaded valid book, 0 = no book stored yet (fresh), -1 = corrupt/unreadable.
// Always leaves *b in a sanitized empty state on error; never publishes unvalidated bytes.
static int load_status(int kind, book_t *b)
{
    static book_t raw;
    char name[16];
    uint8_t mac[32];
    init_empty_book(b, kind);
    if (book_name(kind, name) != 0)
        return -1;
    memset(&raw, 0, sizeof(raw));
    int got = hw_storage_read(name, (uint8_t *)&raw, sizeof(raw));
    if (got == HW_STORAGE_NOT_FOUND)
        return 0;
    if (got == (int)sizeof(raw) && !memcmp(raw.magic, "CSAB", 4) && raw.version == 2 && raw.kind == kind &&
        raw.count <= MAX_ENTRIES) {
        book_mac(&raw, mac);
        if (consteq(mac, raw.mac, 32)) {
            *b = raw;
            hw_zeroize(&raw, sizeof(raw));
            hw_zeroize(mac, sizeof(mac));
            return 1;
        }
    }
    hw_zeroize(&raw, sizeof(raw));
    hw_zeroize(mac, sizeof(mac));
    return -1;
}

static int save(book_t *b)
{
    char name[16];
    if (book_name(b->kind, name))
        return -1;
    book_mac(b, b->mac);
    return hw_storage_write(name, (const uint8_t *)b, sizeof(*b)) == 0 ? 0 : -1;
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
    static book_t b;
    *uses = 0;
    if (load_status(BOOK_RECIPIENTS, &b) < 0)
        return RECIPIENT_ERROR;
    int i = find(&b, addr);
    *uses = i >= 0 ? b.e[i].uses : 0;
    if (i >= 0)
        return RECIPIENT_KNOWN;
    for (int k = 0; k < b.count; k++)
        if (lookalike(addr, b.e[k].addr)) {
            memcpy(similar, b.e[k].addr, 20);
            return RECIPIENT_LOOKALIKE;
        }
    return RECIPIENT_NEW;
}

int policy_apply(intent_t *in, const char **why)
{
    *why = NULL;
    if (in->has_agent) {
        static book_t ag;
        if (load_status(BOOK_AGENTS, &ag) < 0) {
            *why = "Agent approval history is unreadable";
            return -1;
        }
        if (find(&ag, in->agent) >= 0 || bloom_has(&ag, in->agent)) {
            *why = "This agent was approved before. Re-approving an old agent can replay old orders: create a new one.";
            return -1;
        }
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
        case RECIPIENT_LOOKALIKE:
            eth_checksum_address(similar, addr);
            in->risk = RISK_DANGER;
            snprintf(in->warning, sizeof(in->warning),
                     "This address LOOKS LIKE one you used (%.6s...%s) but is DIFFERENT. Likely an "
                     "address-poisoning scam.", addr, addr + 38);
            intent_add(in, "Recipient", "LOOKALIKE of a known address", 0);
            break;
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
    static book_t b;
    int st = load_status(kind, &b);
    if (st < 0)
        return -1;  // never silently overwrite a corrupt/unreadable policy book
    int i = find(&b, a);
    if (i >= 0) {
        if (b.e[i].uses < 0xffff)
            b.e[i].uses++;
    } else {
        if (b.count == MAX_ENTRIES) {  // full: drop the least-used entry
            int lo = 0;
            for (int k = 1; k < b.count; k++)
                if (b.e[k].uses < b.e[lo].uses)
                    lo = k;
            b.e[lo] = b.e[--b.count];
        }
        memcpy(b.e[b.count].addr, a, 20);
        b.e[b.count].uses = 1;
        b.count++;
    }
    if (kind == BOOK_AGENTS)
        for (int k = 0; k < BLOOM_K; k++) {
            uint32_t bit = bloom_bit(a, k);
            b.bloom[bit / 8] |= (uint8_t)(1u << (bit % 8));
        }
    return save(&b);
}

int policy_record(const intent_t *in)
{
    if (in->has_recipient)
        (void)remember(BOOK_RECIPIENTS, in->recipient);
    if (in->has_agent)
        return remember(BOOK_AGENTS, in->agent);
    return 0;
}
