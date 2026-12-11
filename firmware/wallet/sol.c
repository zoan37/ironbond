#include "sol.h"

#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "base58.h"
#include "ed25519.h"
#include "ed25519-donna.h"
#include "feeguard.h"
#include "sha2.h"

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

static const uint8_t TOKEN_PROGRAM[32] = {0x06, 0xdd, 0xf6, 0xe1, 0xd7, 0x65, 0xa1, 0x93, 0xd9, 0xcb, 0xe1,
                                          0x46, 0xce, 0xeb, 0x79, 0xac, 0x1c, 0xb4, 0x85, 0xed, 0x5f, 0x5b,
                                          0x37, 0x91, 0x3a, 0x8c, 0xf5, 0x85, 0x7e, 0xff, 0x00, 0xa9};
static const uint8_t TOKEN_2022_PROGRAM[32] = {0x06, 0xdd, 0xf6, 0xe1, 0xee, 0x75, 0x8f, 0xde, 0x18, 0x42, 0x5d,
                                               0xbc, 0xe4, 0x6c, 0xcd, 0xda, 0xb6, 0x1a, 0xfc, 0x4d, 0x83, 0xb9,
                                               0x0d, 0x27, 0xfe, 0xbd, 0xf9, 0x28, 0xd8, 0xa1, 0x8b, 0xfc};
static const uint8_t ATA_PROGRAM[32] = {0x8c, 0x97, 0x25, 0x8f, 0x4e, 0x24, 0x89, 0xf1, 0xbb, 0x3d, 0x10,
                                        0x29, 0x14, 0x8e, 0x0d, 0x83, 0x0b, 0x5a, 0x13, 0x99, 0xda, 0xff,
                                        0x10, 0x84, 0x04, 0x8e, 0x7b, 0xd8, 0xdb, 0xe9, 0xf8, 0x59};

// Token metadata is compiled in, never taken from the host (as for EVM tokens).
typedef struct {
    uint8_t mint[32];
    const char *symbol;
    uint8_t decimals;
} sol_token_t;
static const sol_token_t SOL_TOKENS[] = {
    {{0xc6, 0xfa, 0x7a, 0xf3, 0xbe, 0xdb, 0xad, 0x3a, 0x3d, 0x65, 0xf3, 0x6a, 0xab, 0xc9, 0x74, 0x31,
      0xb1, 0xbb, 0xe4, 0xc2, 0xd2, 0xf6, 0xe0, 0xe4, 0x7c, 0xa6, 0x02, 0x03, 0x45, 0x2f, 0x5d, 0x61},
     "USDC", 6},  // EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v
    {{0xce, 0x01, 0x0e, 0x60, 0xaf, 0xed, 0xb2, 0x27, 0x17, 0xbd, 0x63, 0x19, 0x2f, 0x54, 0x14, 0x5a,
      0x3f, 0x96, 0x5a, 0x33, 0xbb, 0x82, 0xd2, 0xc7, 0x02, 0x9e, 0xb2, 0xce, 0x1e, 0x20, 0x82, 0x64},
     "USDT", 6},  // Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB
    {{0x06, 0x9b, 0x88, 0x57, 0xfe, 0xab, 0x81, 0x84, 0xfb, 0x68, 0x7f, 0x63, 0x46, 0x18, 0xc0, 0x35,
      0xda, 0xc4, 0x39, 0xdc, 0x1a, 0xeb, 0x3b, 0x55, 0x98, 0xa0, 0xf0, 0x00, 0x00, 0x00, 0x00, 0x01},
     "wSOL", 9},  // So11111111111111111111111111111111111111112
};

// A point that decompresses on Ed25519 is a real key, so it can't be a PDA.
static bool on_curve(const uint8_t p[32])
{
    ge25519 ALIGN(16) r;
    return ge25519_unpack_vartime(&r, p) != 0;
}

int sol_ata(const uint8_t owner[32], const uint8_t token_program[32], const uint8_t mint[32], uint8_t out[32])
{
    // find_program_address([owner, token_program, mint], ATA_PROGRAM): the first bump,
    // from 255 down, whose hash is NOT a curve point.
    static const char marker[] = "ProgramDerivedAddress";
    for (int bump = 255; bump >= 0; bump--) {
        SHA256_CTX c;
        uint8_t b = (uint8_t)bump;
        sha256_Init(&c);
        sha256_Update(&c, owner, 32);
        sha256_Update(&c, token_program, 32);
        sha256_Update(&c, mint, 32);
        sha256_Update(&c, &b, 1);
        sha256_Update(&c, ATA_PROGRAM, 32);
        sha256_Update(&c, (const uint8_t *)marker, sizeof(marker) - 1);
        sha256_Final(&c, out);
        if (!on_curve(out))
            return 0;
    }
    return -1;
}

static void fmt_units(uint64_t v, uint8_t decimals, const char *symbol, char *out, size_t cap)
{
    char frac[20];
    uint64_t p = 1;
    if (decimals > 18)
        decimals = 18;
    for (int i = 0; i < decimals; i++)
        p *= 10;
    uint64_t f = v % p;
    for (int i = decimals - 1; i >= 0; i--, f /= 10)  // exact, zero-padded fraction
        frac[i] = (char)('0' + f % 10);
    frac[decimals] = 0;
    snprintf(out, cap, "%llu.%s %s", (unsigned long long)(v / p), frac, symbol);
}

typedef struct {
    uint8_t prog;
    const uint8_t *acc, *data;
    uint16_t nacc, dlen;
} sol_ix_t;

#define SOL_MAX_IX 12

int sol_message_intent(const uint8_t *msg, size_t len, const uint8_t signer[32], const uint8_t *owners, size_t n_owners,
                       intent_t *in, const char **why)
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
    if (ninstr > SOL_MAX_IX) {
        *why = "Too many instructions to show in full";
        return -1;
    }
    // Pass 1: parse every instruction (indices checked).
    sol_ix_t ix[SOL_MAX_IX];
    for (uint16_t i = 0; i < ninstr; i++) {
        ix[i].prog = u8(&r);
        ix[i].nacc = shortvec(&r);
        ix[i].acc = take(&r, ix[i].nacc);
        ix[i].dlen = shortvec(&r);
        ix[i].data = take(&r, ix[i].dlen);
        if (r.err || ix[i].prog >= nkeys) {
            *why = "Malformed Solana message";
            return -1;
        }
        for (uint16_t k = 0; k < ix[i].nacc; k++)
            if (ix[i].acc[k] >= nkeys) {  // in v0, an index past the static keys points into a lookup table
                *why = v0 ? "Address lookup tables are not supported yet (the device can't see those accounts)"
                          : "Malformed Solana message";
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
#define KEY(i) (keys + 32 * (i))
#define WRITABLE(i) ((i) < nsig - ro_signed || ((i) >= nsig && (i) < nkeys - ro_unsigned))

    // Pass 2: decode. Token accounts created in this transaction prove their owner.
    intent_init(in, "SOLANA", 0x9945FF, "Send");
    uint64_t cu_limit = 0, cu_price = 0, rent = 0, sol_total = 0, default_cu = 0;  // sol_total: SOL leaving (for the fee guard)
    int transfers = 0, created = 0;
    const char *created_sym[SOL_MAX_TRANSFERS];
    const uint8_t *created_owner[SOL_MAX_TRANSFERS];
    bool have_limit = false, have_price = false, unverified = false, hinted_owner = false;
    // Amount in the label, so it's never on a different page than its address.
    // Built full size: a label that doesn't fit makes intent_add refuse, never cut.
    char amt[40], label[64], addr[64];
    for (uint16_t i = 0; i < ninstr; i++) {
        const sol_ix_t *x = &ix[i];
        const uint8_t *pid = KEY(x->prog);
        if (!memcmp(pid, COMPUTE_BUDGET, 32) && x->dlen == 5 && x->data[0] == 2 && !have_limit) {
            cu_limit = le(x->data + 1, 4);  // SetComputeUnitLimit
            have_limit = true;
            default_cu += 3000ULL;
            continue;
        }
        if (!memcmp(pid, COMPUTE_BUDGET, 32) && x->dlen == 9 && x->data[0] == 3 && !have_price) {
            cu_price = le(x->data + 1, 8);  // SetComputeUnitPrice, micro-lamports per unit
            have_price = true;
            default_cu += 3000ULL;
            continue;
        }
        if (in->nfields + 3 > INTENT_MAX_FIELDS || transfers == SOL_MAX_TRANSFERS) {
            *why = "Too many transfers to show in full";
            return -1;
        }
        if (!memcmp(pid, SYSTEM_PROGRAM, 32) && x->dlen == 12 && le(x->data, 4) == 2 && x->nacc == 2) {
            default_cu += 3000ULL;  // System Program builtin default = 3,000 CU
            // SystemInstruction::Transfer { lamports }: [from (signer, writable), to (writable)]
            if (x->acc[0] != 0) {
                *why = "A transfer is not from this wallet";
                return -1;
            }
            if (!WRITABLE(x->acc[1]) || x->acc[1] == 0) {
                *why = "A transfer goes to a read-only account or back to the sender";
                return -1;
            }
            uint64_t lamports = le(x->data + 4, 8);
            if (!lamports) {
                *why = "Nothing to sign: transfers of 0 SOL";
                return -1;
            }
            sol_format_lamports(lamports, amt, sizeof(amt));
            snprintf(label, sizeof(label), "%s to", amt);
            base58_encode(KEY(x->acc[1]), 32, addr, sizeof(addr));
            intent_add(in, label, addr, 1);
            if (__builtin_add_overflow(sol_total, lamports, &sol_total)) {
                *why = "Transfer total overflows";
                return -1;
            }
            transfers++;
        } else if (!memcmp(pid, ATA_PROGRAM, 32) && (x->dlen == 0 || (x->dlen == 1 && x->data[0] <= 1)) && x->nacc == 6) {
            default_cu += 200000ULL;
            // Create / CreateIdempotent: [payer, ata, owner, mint, system, token program]
            const uint8_t *tp = KEY(x->acc[5]), *owner = KEY(x->acc[2]), *mint = KEY(x->acc[3]);
            const sol_token_t *ctok = NULL;
            for (size_t t = 0; t < sizeof(SOL_TOKENS) / sizeof(SOL_TOKENS[0]); t++)
                if (!memcmp(SOL_TOKENS[t].mint, mint, 32))
                    ctok = &SOL_TOKENS[t];
            uint8_t want[32];
            if (x->acc[0] != 0 || memcmp(KEY(x->acc[4]), SYSTEM_PROGRAM, 32) ||
                memcmp(tp, TOKEN_PROGRAM, 32) || !ctok || sol_ata(owner, tp, mint, want) ||
                memcmp(want, KEY(x->acc[1]), 32)) {
                *why = !ctok || memcmp(tp, TOKEN_PROGRAM, 32)
                           ? "Only classic SPL token accounts for known tokens can be created"
                           : "A token-account creation doesn't match its owner and token";
                return -1;
            }
            if (created == SOL_MAX_TRANSFERS) {
                *why = "Too many token-account creations to show in full";
                return -1;
            }
            created_sym[created] = ctok->symbol;
            created_owner[created] = owner;
            // Do NOT add conditional CreateIdempotent rent to sol_total (relative-fee denominator):
            // if the ATA already exists, CreateIdempotent charges 0 rent.
            if (__builtin_add_overflow(rent, 2039280ULL, &rent)) {
                *why = "Transfer total overflows";
                return -1;
            }
            created++;
        } else if ((!memcmp(pid, TOKEN_PROGRAM, 32) || !memcmp(pid, TOKEN_2022_PROGRAM, 32)) && x->dlen == 10 &&
                   x->data[0] == 12 && x->nacc == 4) {
            default_cu += 200000ULL;
            // TransferChecked { amount, decimals }: [source, mint, destination, owner (signer)]
            const uint8_t *mint = KEY(x->acc[1]), *dest = KEY(x->acc[2]);
            const sol_token_t *tok = NULL;
            for (size_t t = 0; t < sizeof(SOL_TOKENS) / sizeof(SOL_TOKENS[0]); t++)
                if (!memcmp(SOL_TOKENS[t].mint, mint, 32))
                    tok = &SOL_TOKENS[t];
            uint8_t mine[32], dest_owner_ata[32];
            if (!tok || x->data[9] != tok->decimals) {
                *why = tok ? "Token decimals don't match" : "Unknown token: only tokens this device knows can be sent";
                return -1;
            }
            if (x->acc[3] != 0 || sol_ata(signer, pid, mint, mine) || memcmp(mine, KEY(x->acc[0]), 32)) {
                *why = "A token transfer is not from this wallet's token account";
                return -1;
            }
            if (!WRITABLE(x->acc[2]) || x->acc[2] == x->acc[0]) {
                *why = "A token transfer goes to a read-only account or back to the sender";
                return -1;
            }
            // Who owns the destination? On-chain Create/CreateIdempotent proves current owner;
            // a host-supplied owner hint proves ATA derivation only (legacy SPL authority can be reassigned).
            const uint8_t *owner = NULL;
            bool owner_proven = false;
            for (uint16_t j = 0; j < ninstr && !owner; j++)
                if (!memcmp(KEY(ix[j].prog), ATA_PROGRAM, 32) && ix[j].nacc == 6 && ix[j].acc[1] == x->acc[2]) {
                    owner = KEY(ix[j].acc[2]);  // verified when that instruction is decoded
                    owner_proven = true;
                }
            for (size_t h = 0; h < n_owners && !owner; h++)
                if (sol_ata(owners + 32 * h, pid, mint, dest_owner_ata) == 0 && !memcmp(dest_owner_ata, dest, 32))
                    owner = owners + 32 * h;
            uint64_t amount = le(x->data + 1, 8);
            if (!amount) {
                *why = "Nothing to sign: a token transfer of 0";
                return -1;
            }
            fmt_units(amount, tok->decimals, tok->symbol, amt, sizeof(amt));
            snprintf(label, sizeof(label), owner ? "%s to" : "%s to acct", amt);  // acct: unproven owner, warned below
            base58_encode(owner ? owner : dest, 32, addr, sizeof(addr));
            intent_add(in, label, addr, 1);
            if (!owner) {
                unverified = true;
                intent_add(in, "Owner", "UNVERIFIED token account", 0);
            } else if (!owner_proven) {
                hinted_owner = true;
                base58_encode(dest, 32, addr, sizeof(addr));
                intent_add(in, "Token acct (hinted)", addr, 1);
            }
            transfers++;
        } else {
            *why = !memcmp(pid, SYSTEM_PROGRAM, 32) && x->dlen >= 4 && le(x->data, 4) == 4
                       ? "Durable-nonce transactions are not supported yet"
                       : "This transaction calls a program the device can't decode yet";
            return -1;
        }
    }
#undef KEY
#undef WRITABLE
    if (!transfers) {
        *why = "Nothing to sign: no transfer";
        return -1;
    }
    if (created) {
        if (in->nfields + created + 2 > INTENT_MAX_FIELDS) {
            *why = "Too many transfers to show in full";
            return -1;
        }
        for (int c = 0; c < created; c++) {
            snprintf(label, sizeof(label), "Create %s acct for", created_sym[c]);
            base58_encode(created_owner[c], 32, addr, sizeof(addr));
            intent_add(in, label, addr, 1);
        }
        sol_format_lamports(rent, amt, sizeof(amt));
        snprintf(label, sizeof(label), "Creates %u token account%s", (unsigned)created % 100u, created > 1 ? "s" : "");
        intent_add(in, label, amt, 0);  // rent paid by this wallet (refundable if closed)
    }
    // Fee: 5000 lamports per signature, plus priority: units x price (micro-lamports).
    // Default CU: 3,000 per builtin (System/ComputeBudget), 200,000 per SPL/ATA instruction.
    if (!have_limit)
        cu_limit = default_cu > 1400000ULL ? 1400000u : (uint32_t)default_cu;
    if (cu_limit > 1400000)
        cu_limit = 1400000;
    // units x price can overflow 64 bits for an absurd price; wrapping would make the
    // fee look tiny, so treat that as over every limit.
    if (cu_limit && cu_price > (UINT64_MAX - 999999) / cu_limit) {
        *why = "The priority fee is absurdly high: this device refuses to sign it.";
        return -1;
    }
    uint64_t priority = (cu_limit * cu_price + 999999) / 1000000, fee = 5000 * (uint64_t)nsig + priority;
    sol_format_lamports(fee, amt, sizeof(amt));
    intent_add(in, priority ? "Network fee (max, priority)" : "Network fee", amt, 0);
    if (unverified) {
        in->risk = RISK_WARN;
        snprintf(in->warning, sizeof(in->warning),
                 "The recipient is shown as a token account: the device couldn't confirm which wallet owns it.");
    } else if (hinted_owner) {
        in->risk = RISK_WARN;
        snprintf(in->warning, sizeof(in->warning),
                 "Recipient wallet was derived from a host hint (not CreateIdempotent): legacy SPL token accounts can be reassigned.");
    }
    // Fee guard (feeguard.h): compute-unit prices can make the fee absurd; those are refused.
    if (fee_guard(in, fee, sol_total, &FEE_SOL, amt, why))
        return -1;
    return 0;
}

__attribute__((noinline)) static uint32_t sol_verify_once(const uint8_t *msg, size_t len, const uint8_t pub[32],
                                                          const uint8_t sig[64])
{
    return ed25519_sign_open(msg, len, pub, sig) == 0 ? SOL_CHECK_OK : SOL_CHECK_BAD;
}

uint32_t sol_verify_checked(const uint8_t *msg, size_t len, const uint8_t pub[32], const uint8_t sig[64])
{
    volatile uint32_t r1 = sol_verify_once(msg, len, pub, sig);
    volatile uint32_t rc = SOL_CHECK_BAD;
    volatile uint32_t r2 = SOL_CHECK_BAD;
    r2 = sol_verify_once(msg, len, pub, sig);
    if (r1 == SOL_CHECK_OK && r2 == SOL_CHECK_OK) {
        if (r1 == SOL_CHECK_OK && r2 == SOL_CHECK_OK)
            rc = SOL_CHECK_OK;
    }
    uint32_t out = rc;
    if (out == SOL_CHECK_OK && (r1 != SOL_CHECK_OK || r2 != SOL_CHECK_OK))
        out = SOL_CHECK_BAD;
    return out;
}
