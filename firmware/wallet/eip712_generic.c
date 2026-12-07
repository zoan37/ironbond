#include "eip712_generic.h"

#include <stdio.h>
#include <string.h>

#include "eip712.h"
#include "eth.h"
#include "sha3.h"

static char lower_ascii(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : c;
}

static bool ascii_ieq(const char *a, const char *b)
{
    while (*a && *b) {
        if (lower_ascii(*a) != lower_ascii(*b))
            return false;
        a++;
        b++;
    }
    return *a == 0 && *b == 0;
}

static bool ascii_istarts_with(const char *s, const char *prefix)
{
    while (*prefix) {
        if (!*s || lower_ascii(*s) != lower_ascii(*prefix))
            return false;
        s++;
        prefix++;
    }
    return true;
}

static bool is_printable_ascii(const uint8_t *p, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        if (p[i] < 0x20u || p[i] > 0x7Eu)
            return false;
    }
    return true;
}

static bool is_valid_ident(const uint8_t *p, size_t len)
{
    if (len == 0 || len > EIP712_GEN_MAX_IDENT)
        return false;
    for (size_t i = 0; i < len; i++) {
        uint8_t c = p[i];
        bool alpha = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_';
        bool digit = (c >= '0' && c <= '9');
        if (i == 0 ? !alpha : !(alpha || digit))
            return false;
    }
    return true;
}

static bool is_hex_char(uint8_t c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

// Refuse bare hex hashes (>= 40 hex chars, optional 0x prefix) inside string fields
// so a hostile dApp cannot smuggle an opaque transaction or call hash as a "string".
static bool looks_like_hex_hash(const uint8_t *p, size_t len)
{
    size_t i = 0;
    if (len >= 2 && p[0] == '0' && (p[1] == 'x' || p[1] == 'X'))
        i = 2;
    size_t hex_len = len - i;
    if (hex_len < 40)
        return false;
    for (; i < len; i++) {
        if (!is_hex_char(p[i]))
            return false;
    }
    return true;
}

// Dedicated decoders (Hyperliquid, Permit, Permit2, Seaport, Safe, AA/meta-tx) MUST
// NEVER fall back to the generic clear-signer.
static bool is_denylisted_type(const char *t)
{
    static const char *const exact[] = {
        "EIP712Domain",
        "Permit",
        "PermitSingle",
        "PermitBatch",
        "PermitDetails",
        "PermitTransferFrom",
        "PermitBatchTransferFrom",
        "PermitWitnessTransferFrom",
        "TokenPermissions",
        "OrderComponents",
        "Order",
        "BulkOrder",
        "Seaport",
        "Exchange",
        "Agent",
        "SafeTx",
        "SafeMessage",
        "SafeOp",
        "ForwardRequest",
        "MetaTransaction",
        "UserOperation",
        "PackedUserOperation",
        "Delegation",
        "BatchDelegation",
    };
    for (size_t i = 0; i < sizeof(exact) / sizeof(exact[0]); i++) {
        if (ascii_ieq(t, exact[i]))
            return true;
    }
    if (ascii_istarts_with(t, "Hyperliquid") || ascii_istarts_with(t, "Seaport") ||
        ascii_istarts_with(t, "Permit"))
        return true;
    return false;
}

static bool is_denylisted_domain(const char *name)
{
    static const char *const exact[] = {
        "HyperliquidSignTransaction",
        "Hyperliquid",
        "Exchange",
        "Seaport",
        "Permit2",
        "Safe",
        "Gnosis Safe",
    };
    for (size_t i = 0; i < sizeof(exact) / sizeof(exact[0]); i++) {
        if (ascii_ieq(name, exact[i]))
            return true;
    }
    if (ascii_istarts_with(name, "Hyperliquid"))
        return true;
    return false;
}

static uint16_t rd16_le(const uint8_t *p)
{
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint64_t rd64_le(const uint8_t *p)
{
    uint64_t v = 0;
    for (int i = 0; i < 8; i++)
        v |= (uint64_t)p[i] << (8 * i);
    return v;
}

int eip712_gen_parse(const uint8_t *raw, size_t len, eip712_generic_t *out, const char **why)
{
    const char *dummy = NULL;
    if (!why)
        why = &dummy;
    *why = NULL;
    if (!raw || !out || len < 4) {
        *why = "Truncated generic EIP-712 payload";
        return -1;
    }
    memset(out, 0, sizeof(*out));
    size_t pos = 0;
    if (raw[pos++] != EIP712_GEN_VERSION) {
        *why = "Unsupported generic EIP-712 version";
        return -1;
    }
    uint8_t dmask = raw[pos++];
    if ((dmask & (uint8_t)~EIP712_DOM_ALLOWED) != 0) {
        *why = "Unsupported EIP-712 domain field (salt/bytes32 refused)";
        return -1;
    }
    if ((dmask & EIP712_DOM_NAME) == 0) {
        *why = "EIP-712 domain name is required";
        return -1;
    }
    out->domain_mask = dmask;

    // Domain name (required)
    if (pos >= len) {
        *why = "Truncated EIP-712 domain name";
        return -1;
    }
    uint8_t dn_len = raw[pos++];
    if (dn_len == 0 || dn_len > EIP712_GEN_MAX_DOMAIN_NAME || pos + dn_len > len) {
        *why = "Invalid EIP-712 domain name length";
        return -1;
    }
    if (!is_printable_ascii(raw + pos, dn_len)) {
        *why = "Non-printable EIP-712 domain name";
        return -1;
    }
    memcpy(out->domain_name, raw + pos, dn_len);
    out->domain_name[dn_len] = 0;
    pos += dn_len;
    if (is_denylisted_domain(out->domain_name)) {
        *why = "High-risk domain requires its dedicated decoder";
        return -1;
    }

    // Optional domain version
    if (dmask & EIP712_DOM_VERSION) {
        if (pos >= len) {
            *why = "Truncated EIP-712 domain version";
            return -1;
        }
        uint8_t dv_len = raw[pos++];
        if (dv_len == 0 || dv_len > EIP712_GEN_MAX_DOMAIN_VER || pos + dv_len > len) {
            *why = "Invalid EIP-712 domain version length";
            return -1;
        }
        if (!is_printable_ascii(raw + pos, dv_len)) {
            *why = "Non-printable EIP-712 domain version";
            return -1;
        }
        memcpy(out->domain_version, raw + pos, dv_len);
        out->domain_version[dv_len] = 0;
        pos += dv_len;
    }

    // Optional domain chainId (u64 LE)
    if (dmask & EIP712_DOM_CHAIN_ID) {
        if (pos + 8 > len) {
            *why = "Truncated EIP-712 chainId";
            return -1;
        }
        out->chain_id = rd64_le(raw + pos);
        pos += 8;
        if (out->chain_id == 0) {
            *why = "Invalid EIP-712 chainId (zero)";
            return -1;
        }
    }

    // Optional verifyingContract (20 bytes)
    if (dmask & EIP712_DOM_CONTRACT) {
        if (pos + 20 > len) {
            *why = "Truncated EIP-712 verifyingContract";
            return -1;
        }
        memcpy(out->verifying_contract, raw + pos, 20);
        pos += 20;
    }

    // Primary type identifier
    if (pos >= len) {
        *why = "Truncated EIP-712 primaryType";
        return -1;
    }
    uint8_t pt_len = raw[pos++];
    if (pt_len == 0 || pt_len > EIP712_GEN_MAX_IDENT || pos + pt_len > len) {
        *why = "Invalid EIP-712 primaryType length";
        return -1;
    }
    if (!is_valid_ident(raw + pos, pt_len)) {
        *why = "Invalid EIP-712 primaryType identifier";
        return -1;
    }
    memcpy(out->primary_type, raw + pos, pt_len);
    out->primary_type[pt_len] = 0;
    pos += pt_len;
    if (is_denylisted_type(out->primary_type)) {
        *why = "High-risk EIP-712 type requires its dedicated decoder";
        return -1;
    }

    // Scalar fields
    if (pos >= len) {
        *why = "Truncated EIP-712 field count";
        return -1;
    }
    uint8_t nfields = raw[pos++];
    if (nfields == 0 || nfields > EIP712_GEN_MAX_FIELDS) {
        *why = "Invalid EIP-712 field count (must be 1..10)";
        return -1;
    }
    out->nfields = nfields;

    for (uint8_t i = 0; i < nfields; i++) {
        if (pos + 3 > len) {
            *why = "Truncated EIP-712 field header";
            return -1;
        }
        uint8_t kind = raw[pos++];
        uint8_t bits_div8 = raw[pos++];
        uint8_t nlen = raw[pos++];
        if (nlen == 0 || nlen > EIP712_GEN_MAX_IDENT || pos + nlen + 2 > len) {
            *why = "Invalid EIP-712 field name";
            return -1;
        }
        if (!is_valid_ident(raw + pos, nlen)) {
            *why = "Invalid EIP-712 field identifier";
            return -1;
        }
        eip712_gen_field_t *f = &out->fields[i];
        memcpy(f->name, raw + pos, nlen);
        f->name[nlen] = 0;
        pos += nlen;

        for (uint8_t j = 0; j < i; j++) {
            if (strcmp(out->fields[j].name, f->name) == 0) {
                *why = "Duplicate EIP-712 field name";
                return -1;
            }
        }

        uint16_t vlen = rd16_le(raw + pos);
        pos += 2;
        if (pos + vlen > len) {
            *why = "Truncated EIP-712 field value";
            return -1;
        }

        switch (kind) {
        case EIP712_GEN_STRING:
            if (bits_div8 != 0 || vlen > EIP712_GEN_MAX_STR) {
                *why = "Invalid EIP-712 string field";
                return -1;
            }
            if (!is_printable_ascii(raw + pos, vlen)) {
                *why = "Non-printable characters in EIP-712 string";
                return -1;
            }
            if (looks_like_hex_hash(raw + pos, vlen)) {
                *why = "Opaque hex hash in EIP-712 string (blind signing refused)";
                return -1;
            }
            f->kind = EIP712_GEN_STRING;
            f->bits_div8 = 0;
            if (vlen > 0)
                memcpy(f->str, raw + pos, vlen);
            f->str[vlen] = 0;
            break;

        case EIP712_GEN_ADDRESS:
            if (bits_div8 != 0 || vlen != 20) {
                *why = "Invalid EIP-712 address field";
                return -1;
            }
            f->kind = EIP712_GEN_ADDRESS;
            f->bits_div8 = 0;
            memcpy(f->word, raw + pos, 20);
            break;

        case EIP712_GEN_BOOL:
            if (bits_div8 != 0 || vlen != 1 || raw[pos] > 1u) {
                *why = "Invalid EIP-712 bool field";
                return -1;
            }
            f->kind = EIP712_GEN_BOOL;
            f->bits_div8 = 0;
            f->word[0] = raw[pos];
            break;

        case EIP712_GEN_UINT:
            if (bits_div8 < 1u || bits_div8 > 32u || vlen != 32) {
                *why = "Invalid EIP-712 uint field";
                return -1;
            }
            for (size_t k = 0; k < 32u - (size_t)bits_div8; k++) {
                if (raw[pos + k] != 0) {
                    *why = "EIP-712 uint value exceeds declared bit width";
                    return -1;
                }
            }
            f->kind = EIP712_GEN_UINT;
            f->bits_div8 = bits_div8;
            memcpy(f->word, raw + pos, 32);
            break;

        case EIP712_GEN_INT: {
            if (bits_div8 < 1u || bits_div8 > 32u || vlen != 32) {
                *why = "Invalid EIP-712 int field";
                return -1;
            }
            uint8_t sign_byte = (raw[pos + (32u - (size_t)bits_div8)] & 0x80u) ? 0xFFu : 0x00u;
            for (size_t k = 0; k < 32u - (size_t)bits_div8; k++) {
                if (raw[pos + k] != sign_byte) {
                    *why = "EIP-712 int value exceeds declared bit width";
                    return -1;
                }
            }
            f->kind = EIP712_GEN_INT;
            f->bits_div8 = bits_div8;
            memcpy(f->word, raw + pos, 32);
            break;
        }

        default:
            *why = "Unsupported EIP-712 field type (opaque bytes/arrays/structs refused)";
            return -1;
        }
        pos += vlen;
    }

    if (pos != len) {
        *why = "Trailing bytes in generic EIP-712 payload";
        return -1;
    }
    return 0;
}

// Exact full-precision decimal formatter for any 256-bit big-endian unsigned integer
// (up to 78 digits; never truncates or overflows).
static void u256_be_to_dec(const uint8_t be[32], char *out, size_t cap)
{
    uint32_t limbs[8];
    for (int i = 0; i < 8; i++) {
        int o = i * 4;
        limbs[i] = ((uint32_t)be[o] << 24) | ((uint32_t)be[o + 1] << 16) | ((uint32_t)be[o + 2] << 8) |
                   (uint32_t)be[o + 3];
    }
    char rev[80];
    size_t n = 0;
    for (int step = 0; step < 79; step++) {
        uint64_t rem = 0;
        uint32_t any = 0;
        for (int i = 0; i < 8; i++) {
            uint64_t cur = (rem << 32) | limbs[i];
            limbs[i] = (uint32_t)(cur / 10u);
            rem = cur % 10u;
            any |= limbs[i];
        }
        rev[n++] = (char)('0' + rem);
        if (!any)
            break;
    }
    size_t pos = 0;
    for (size_t i = n; i > 0 && pos + 1 < cap; i--)
        out[pos++] = rev[i - 1];
    out[pos] = 0;
}

static void i256_be_to_dec(const uint8_t be[32], char *out, size_t cap)
{
    if ((be[0] & 0x80u) == 0) {
        u256_be_to_dec(be, out, cap);
        return;
    }
    uint8_t mag[32];
    uint16_t carry = 1;
    for (int i = 31; i >= 0; i--) {
        uint16_t v = (uint16_t)((uint8_t)~be[i]) + carry;
        mag[i] = (uint8_t)(v & 0xFFu);
        carry = v >> 8;
    }
    if (cap < 3) {
        if (cap > 0)
            out[0] = 0;
        return;
    }
    out[0] = '-';
    u256_be_to_dec(mag, out + 1, cap - 1);
}

static const char *chain_label(uint64_t id)
{
    switch (id) {
    case 1: return "Ethereum";
    case 10: return "Optimism";
    case 56: return "BNB Chain";
    case 137: return "Polygon";
    case 8453: return "Base";
    case 42161: return "Arbitrum";
    case 999: return "HyperEVM";
    case 11155111: return "Sepolia";
    default: return NULL;
    }
}

int eip712_gen_intent(const eip712_generic_t *g, intent_t *in, const char **why)
{
    const char *dummy = NULL;
    if (!why)
        why = &dummy;
    *why = NULL;
    if (!g || !in || g->nfields == 0 || g->nfields > EIP712_GEN_MAX_FIELDS) {
        *why = "Invalid generic EIP-712 state";
        return -1;
    }

    intent_init(in, "TYPED DATA", 0xF0AA00, g->primary_type);
    intent_add(in, "Domain", g->domain_name, 0);
    if (g->domain_mask & EIP712_DOM_VERSION)
        intent_add(in, "Version", g->domain_version, 0);
    if (g->domain_mask & EIP712_DOM_CHAIN_ID) {
        char ch[48];
        const char *cname = chain_label(g->chain_id);
        if (cname)
            snprintf(ch, sizeof(ch), "%llu (%s)", (unsigned long long)g->chain_id, cname);
        else
            snprintf(ch, sizeof(ch), "%llu", (unsigned long long)g->chain_id);
        intent_add(in, "Chain", ch, 0);
    }
    if (g->domain_mask & EIP712_DOM_CONTRACT) {
        char addr[ETH_ADDR_STR];
        eth_checksum_address(g->verifying_contract, addr);
        intent_add(in, "Contract", addr, 1);
    }

    for (uint8_t i = 0; i < g->nfields; i++) {
        const eip712_gen_field_t *f = &g->fields[i];
        char val[104];
        switch (f->kind) {
        case EIP712_GEN_STRING:
            intent_add(in, f->name, f->str[0] ? f->str : "(empty)", 0);
            break;
        case EIP712_GEN_ADDRESS:
            eth_checksum_address(f->word, val);
            intent_add(in, f->name, val, 1);
            break;
        case EIP712_GEN_BOOL:
            intent_add(in, f->name, f->word[0] ? "true" : "false", 0);
            break;
        case EIP712_GEN_UINT:
            u256_be_to_dec(f->word, val, sizeof(val));
            intent_add(in, f->name, val, 0);
            break;
        case EIP712_GEN_INT:
            i256_be_to_dec(f->word, val, sizeof(val));
            intent_add(in, f->name, val, 0);
            break;
        default:
            *why = "Unsupported generic EIP-712 field kind";
            return -1;
        }
    }

    in->risk = RISK_WARN;
    snprintf(in->warning, sizeof(in->warning),
             "Generic typed data (unrecognized schema). Verify domain and every field before signing.");
    if (in->overflow) {
        *why = "Generic EIP-712 fields too large to display safely";
        return -1;
    }
    return 0;
}

static void domain_separator(const eip712_generic_t *g, uint8_t out[32])
{
    eip712_field_t d[4];
    size_t n = 0;
    if (g->domain_mask & EIP712_DOM_NAME)
        d[n++] = (eip712_field_t){.name = "name", .type = EIP712_STRING, .str = g->domain_name};
    if (g->domain_mask & EIP712_DOM_VERSION)
        d[n++] = (eip712_field_t){.name = "version", .type = EIP712_STRING, .str = g->domain_version};
    if (g->domain_mask & EIP712_DOM_CHAIN_ID)
        d[n++] = (eip712_field_t){.name = "chainId", .type = EIP712_UINT256, .u64 = g->chain_id};
    if (g->domain_mask & EIP712_DOM_CONTRACT)
        d[n++] = (eip712_field_t){.name = "verifyingContract", .type = EIP712_ADDRESS, .addr = g->verifying_contract};
    eip712_hash_struct("EIP712Domain", d, n, out);
}

void eip712_gen_digest(const eip712_generic_t *g, uint8_t out[32])
{
    uint8_t dom[32], type_hash[32], struct_hash[32], w[32];
    SHA3_CTX c;

    domain_separator(g, dom);

    // typeHash = keccak256("<primaryType>(<type1> <name1>,...)")
    keccak_256_Init(&c);
    keccak_Update(&c, (const uint8_t *)g->primary_type, strlen(g->primary_type));
    keccak_Update(&c, (const uint8_t *)"(", 1);
    for (uint8_t i = 0; i < g->nfields; i++) {
        const eip712_gen_field_t *f = &g->fields[i];
        char tbuf[16];
        const char *ts;
        switch (f->kind) {
        case EIP712_GEN_STRING: ts = "string"; break;
        case EIP712_GEN_ADDRESS: ts = "address"; break;
        case EIP712_GEN_BOOL: ts = "bool"; break;
        case EIP712_GEN_UINT:
            snprintf(tbuf, sizeof(tbuf), "uint%u", (unsigned)f->bits_div8 * 8u);
            ts = tbuf;
            break;
        case EIP712_GEN_INT:
            snprintf(tbuf, sizeof(tbuf), "int%u", (unsigned)f->bits_div8 * 8u);
            ts = tbuf;
            break;
        default:
            ts = "";
            break;
        }
        if (i)
            keccak_Update(&c, (const uint8_t *)",", 1);
        keccak_Update(&c, (const uint8_t *)ts, strlen(ts));
        keccak_Update(&c, (const uint8_t *)" ", 1);
        keccak_Update(&c, (const uint8_t *)f->name, strlen(f->name));
    }
    keccak_Update(&c, (const uint8_t *)")", 1);
    keccak_Final(&c, type_hash);

    // structHash = keccak256(typeHash || encodeData(fields...))
    keccak_256_Init(&c);
    keccak_Update(&c, type_hash, 32);
    for (uint8_t i = 0; i < g->nfields; i++) {
        const eip712_gen_field_t *f = &g->fields[i];
        switch (f->kind) {
        case EIP712_GEN_STRING:
            keccak_256((const uint8_t *)f->str, strlen(f->str), w);
            break;
        case EIP712_GEN_ADDRESS:
            memset(w, 0, 12);
            memcpy(w + 12, f->word, 20);
            break;
        case EIP712_GEN_BOOL:
            memset(w, 0, 31);
            w[31] = f->word[0] ? 1u : 0u;
            break;
        case EIP712_GEN_UINT:
        case EIP712_GEN_INT:
            memcpy(w, f->word, 32);
            break;
        }
        keccak_Update(&c, w, 32);
    }
    keccak_Final(&c, struct_hash);

    eip712_digest(dom, struct_hash, out);
}
