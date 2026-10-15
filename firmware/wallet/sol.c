#include "sol.h"

#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "base58.h"

static const uint8_t SYSTEM_PROGRAM[32] = {0};
static const uint8_t COMPUTE_BUDGET[32] = {0x03, 0x06, 0x46, 0x6f, 0xe5, 0x21, 0x17, 0x32, 0xff, 0xec, 0xad,
                                           0xba, 0x72, 0xc3, 0x9b, 0xe7, 0xbc, 0x8c, 0xe5, 0xbb, 0xc5, 0xf7,
                                           0x12, 0x6b, 0x2c, 0x43, 0x9b, 0x3a, 0x40, 0x00, 0x00, 0x00};

typedef struct {
    const uint8_t *p, *end;
    bool err;
} rd_t;

static const uint8_t *take(rd_t *r, size_t n)
{
    if (r->err || (size_t)(r->end - r->p) < n) {
        r->err = true;
        return NULL;
    }
    const uint8_t *v = r->p;
    r->p += n;
    return v;
}

static uint8_t u8(rd_t *r)
{
    const uint8_t *b = take(r, 1);
    return b ? *b : 0;
}

// compact-u16 ("shortvec"), canonical encodings only.
static uint16_t shortvec(rd_t *r)
{
    uint32_t v = 0;
    for (int i = 0; i < 3; i++) {
        uint8_t b = u8(r);
        v |= (uint32_t)(b & 0x7f) << (7 * i);
        if (!(b & 0x80)) {
            if ((i > 0 && b == 0) || v > 0xffff)  // non-minimal or too big
                r->err = true;
            return (uint16_t)v;
        }
    }
    r->err = true;
    return 0;
}

static uint64_t le(const uint8_t *p, int n)
{
    uint64_t v = 0;
    for (int i = n - 1; i >= 0; i--)
        v = v << 8 | p[i];
    return v;
}

void sol_format_lamports(uint64_t l, char *out, size_t cap)
{
    snprintf(out, cap, "%llu.%09llu SOL", (unsigned long long)(l / 1000000000ULL), (unsigned long long)(l % 1000000000ULL));
}

int sol_message_intent(const uint8_t *msg, size_t len, const uint8_t signer[32], intent_t *in, const char **why)
{
    rd_t r = {msg, msg + len, false};
    bool v0 = len && (msg[0] & 0x80);
    if (v0 && (u8(&r) & 0x7f) != 0) {
        *why = "Unknown Solana message version";
        return -1;
    }
    uint8_t nsig = u8(&r), ro_signed = u8(&r), ro_unsigned = u8(&r);
    uint16_t nkeys = shortvec(&r);
    const uint8_t *keys = take(&r, (size_t)nkeys * 32);
    take(&r, 32);  // recent blockhash
    uint16_t ninstr = shortvec(&r);
    if (r.err || nkeys == 0 || nsig == 0 || nsig + ro_unsigned > nkeys || ro_signed >= nsig) {
        *why = "Malformed Solana message";
        return -1;
    }
    if (nsig != 1 || memcmp(keys, signer, 32)) {
        *why = nsig != 1 ? "Multi-signer Solana transactions are not supported yet"
                         : "This transaction is for a different account";
        return -1;
    }
    intent_init(in, "SOLANA", 0x9945FF, "Send");
    uint64_t total = 0, cu_limit = 0, cu_price = 0;
    int transfers = 0, non_budget = 0;  // instructions other than Compute Budget ones
    bool have_limit = false, have_price = false;
    char amt[24], label[sizeof(in->fields[0].label)], addr[64];
    for (uint16_t i = 0; i < ninstr; i++) {
        uint8_t prog = u8(&r);
        uint16_t nacc = shortvec(&r);
        const uint8_t *acc = take(&r, nacc);
        uint16_t dlen = shortvec(&r);
        const uint8_t *data = take(&r, dlen);
        if (r.err || prog >= nkeys) {
            *why = "Malformed Solana message";
            return -1;
        }
        for (uint16_t k = 0; k < nacc; k++)
            if (acc[k] >= nkeys) {  // in v0, an index past the static keys points into a lookup table
                *why = v0 ? "Address lookup tables are not supported yet (the device can't see those accounts)"
                          : "Malformed Solana message";
                return -1;
            }
        const uint8_t *pid = keys + 32 * prog;
        if (!memcmp(pid, SYSTEM_PROGRAM, 32) && dlen == 12 && le(data, 4) == 2 && nacc == 2) {
            // SystemInstruction::Transfer { lamports }: [from (signer, writable), to (writable)]
            if (acc[0] != 0) {
                *why = "A transfer is not from this wallet";
                return -1;
            }
            if (acc[1] >= nkeys - ro_unsigned || acc[1] == 0) {
                *why = "A transfer goes to a read-only account or back to the sender";
                return -1;
            }
            uint64_t lamports = le(data + 4, 8);
            if (in->nfields + 2 > INTENT_MAX_FIELDS || transfers == SOL_MAX_TRANSFERS) {
                *why = "Too many transfers to show in full";
                return -1;
            }
            sol_format_lamports(lamports, amt, sizeof(amt));
            snprintf(label, sizeof(label), "%.23s to", amt);
            base58_encode(keys + 32 * acc[1], 32, addr, sizeof(addr));
            intent_add(in, label, addr, 1);
            total += lamports;
            transfers++;
            non_budget++;
        } else if (!memcmp(pid, COMPUTE_BUDGET, 32) && dlen == 5 && data[0] == 2 && !have_limit) {
            cu_limit = le(data + 1, 4);  // SetComputeUnitLimit
            have_limit = true;
        } else if (!memcmp(pid, COMPUTE_BUDGET, 32) && dlen == 9 && data[0] == 3 && !have_price) {
            cu_price = le(data + 1, 8);  // SetComputeUnitPrice, micro-lamports per unit
            have_price = true;
        } else {
            *why = !memcmp(pid, SYSTEM_PROGRAM, 32) && dlen >= 4 && le(data, 4) == 4
                       ? "Durable-nonce transactions are not supported yet"
                       : "This transaction calls a program the device can't decode yet";
            return -1;
        }
    }
    if (v0 && shortvec(&r) != 0) {
        *why = "Address lookup tables are not supported yet (the device can't see those accounts)";
        return -1;
    }
    if (r.err || r.p != r.end) {
        *why = "Malformed Solana message";
        return -1;
    }
    if (!transfers) {
        *why = "Nothing to sign: no transfer";
        return -1;
    }
    // Fee: 5000 lamports per signature, plus priority: units x price (micro-lamports).
    if (!have_limit)
        cu_limit = 200000ULL * (uint64_t)non_budget;  // Solana's default per instruction
    if (cu_limit > 1400000)
        cu_limit = 1400000;
    uint64_t priority = (cu_limit * cu_price + 999999) / 1000000, fee = 5000 * (uint64_t)nsig + priority;
    sol_format_lamports(fee, amt, sizeof(amt));
    intent_add(in, priority ? "Network fee (max, incl. priority)" : "Network fee", amt, 0);
    if (priority > 10000000) {  // 0.01 SOL
        in->risk = RISK_WARN;
        snprintf(in->warning, sizeof(in->warning), "Unusually high priority fee: check the fee before you sign.");
    }
    if (total == 0) {
        *why = "Nothing to sign: transfers of 0 SOL";
        return -1;
    }
    return 0;
}
