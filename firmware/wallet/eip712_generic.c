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

static bool ascii_icontains(const char *hay, const char *needle)
{
    if (!*needle)
        return true;
    for (size_t i = 0; hay[i]; i++) {
        size_t j = 0;
        while (needle[j] && hay[i + j] && lower_ascii(hay[i + j]) == lower_ascii(needle[j]))
            j++;
        if (!needle[j])
            return true;
    }
    return false;
}

static bool is_printable_ascii(const uint8_t *p, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        if (p[i] < 0x20u || p[i] > 0x7Eu)
            return false;
    }
    return true;
}

static bool is_nonblank_printable_ascii(const uint8_t *p, size_t len)
{
    bool non_space = false;
    for (size_t i = 0; i < len; i++) {
        if (p[i] < 0x20u || p[i] > 0x7Eu)
            return false;
        if (p[i] != ' ')
            non_space = true;
    }
    return non_space;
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

// Refuse any contiguous run of >= 32 hex characters anywhere inside a string field
// (blocks leading-space/decorated hex hashes like " 0x..." or "hash: 0x...").
static bool looks_like_hex_hash(const uint8_t *p, size_t len)
{
    size_t run = 0;
    for (size_t i = 0; i < len; i++) {
        if (is_hex_char(p[i])) {
            run++;
            if (run >= 32u)
                return true;
        } else {
            run = 0;
        }
    }
    return false;
}

static bool is_primitive_name(const char *t)
{
    return ascii_ieq(t, "string") || ascii_ieq(t, "address") || ascii_ieq(t, "bool") ||
           ascii_istarts_with(t, "bytes") || ascii_istarts_with(t, "uint") || ascii_istarts_with(t, "int");
}

// Dedicated decoders (Hyperliquid, Permit, Permit2, Seaport, Safe, Aave, Compound,
// 0x, 1inch, AA/meta-tx, key-derivation schemas) MUST NEVER fall back to generic EIP-712.
static bool is_denylisted_type(const char *t)
{
    if (is_primitive_name(t))
        return true;
    static const char *const exact[] = {
        "EIP712Domain",
        "Exchange",
        "Agent",
    };
    for (size_t i = 0; i < sizeof(exact) / sizeof(exact[0]); i++) {
        if (ascii_ieq(t, exact[i]))
            return true;
    }
    static const char *const stems[] = {
        "permit",
        "order",
        "delegat",
        "authorization",
        "approve",
        "approval",
        "withsig",
        "operator",
        "withdraw",
        "transfer",
        "swap",
        "execute",
        "safe",
        "seaport",
        "hyperliquid",
        "metatx",
        "metatransaction",
        "forward",
        "userop",
        "dydx",
        "derive",
        "onboarding",
    };
    for (size_t i = 0; i < sizeof(stems) / sizeof(stems[0]); i++) {
        if (ascii_icontains(t, stems[i]))
            return true;
    }
    return false;
}

static bool is_denylisted_domain(const char *name)
{
    static const char *const stems[] = {
        "hyperliquid",
        "seaport",
        "permit2",
        "safe",
        "exchange",
        "zeroex",
        "comet",
        "aave",
        "1inch",
        "cow",
        "blur",
        "dydx",
    };
    for (size_t i = 0; i < sizeof(stems) / sizeof(stems[0]); i++) {
        if (ascii_icontains(name, stems[i]))
            return true;
    }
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

int eip712_gen_parse(const uint8_t *raw, size_t len, const uint8_t signer_addr[20], eip712_generic_t *out,
                     const char **why)
{
    const char *dummy = NULL;
    if (!why)
        why = &dummy;
    *why = NULL;
    if (!raw || !signer_addr || !out || len < 4) {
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
    if (!is_nonblank_printable_ascii(raw + pos, dn_len)) {
        *why = "Blank or non-printable EIP-712 domain name";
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
            // Refuse any third-party address (blocks delegatee/manager/spender/taker drain schemas).
            if (memcmp(raw + pos, signer_addr, 20) != 0) {
                *why = "Third-party address refused in generic EIP-712 (dedicated decoder required)";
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

        case EIP712_GEN_UINT: {
            if (bits_div8 < 1u || bits_div8 > 32u || vlen != 32) {
                *why = "Invalid EIP-712 uint field";
                return -1;
            }
            // Enforce BOTH declared bit width AND 64-bit safe value bound (blocks opaque 256-bit
            // call hashes and 2^256-1 unlimited approvals while allowing uint256 nonces/timestamps).
            size_t eff_bytes = bits_div8 < 8u ? (size_t)bits_div8 : 8u;
            for (size_t k = 0; k < 32u - eff_bytes; k++) {
                if (raw[pos + k] != 0) {
                    *why = "EIP-712 uint exceeds safe 64-bit / declared bound (opaque hash refused)";
                    return -1;
                }
            }
            f->kind = EIP712_GEN_UINT;
            f->bits_div8 = bits_div8;
            memcpy(f->word, raw + pos, 32);
            break;
        }

        case EIP712_GEN_INT: {
            if (bits_div8 < 1u || bits_div8 > 32u || vlen != 32) {
                *why = "Invalid EIP-712 int field";
                return -1;
            }
            size_t eff_bytes = bits_div8 < 8u ? (size_t)bits_div8 : 8u;
            uint8_t sign_byte = (raw[pos + (32u - eff_bytes)] & 0x80u) ? 0xFFu : 0x00u;
            for (size_t k = 0; k < 32u - eff_bytes; k++) {
                if (raw[pos + k] != sign_byte) {
                    *why = "EIP-712 int exceeds safe 64-bit / declared bound (opaque hash refused)";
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

static uint64_t rd64_be(const uint8_t p[8])
{
    uint64_t v = 0;
    for (int i = 0; i < 8; i++)
        v = (v << 8) | (uint64_t)p[i];
    return v;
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

    intent_init(in, "TYPED DATA", 0xE43444, g->primary_type);
    // Domain labels include spaces, which are forbidden in Solidity identifiers
    // (is_valid_ident), making domain-label spoofing by message fields impossible.
    // Domain name/version and string values use is_address=2 (lay_exact) so spaces
    // are rendered byte-for-byte and never collapsed.
    {
        char qdom[EIP712_GEN_MAX_DOMAIN_NAME + 4];
        snprintf(qdom, sizeof(qdom), "\"%s\"", g->domain_name);
        intent_add(in, "Domain name", qdom, 2);
    }
    if (g->domain_mask & EIP712_DOM_VERSION) {
        char qver[EIP712_GEN_MAX_DOMAIN_VER + 4];
        snprintf(qver, sizeof(qver), "\"%s\"", g->domain_version);
        intent_add(in, "Domain version", qver, 2);
    }
    if (g->domain_mask & EIP712_DOM_CHAIN_ID) {
        char ch[48];
        const char *cname = chain_label(g->chain_id);
        if (cname)
            snprintf(ch, sizeof(ch), "%llu (%s)", (unsigned long long)g->chain_id, cname);
        else
            snprintf(ch, sizeof(ch), "%llu", (unsigned long long)g->chain_id);
        intent_add(in, "Domain chain", ch, 0);
    }
    if (g->domain_mask & EIP712_DOM_CONTRACT) {
        char addr[ETH_ADDR_STR];
        eth_checksum_address(g->verifying_contract, addr);
        intent_add(in, "Domain contract", addr, 1);
    }

    for (uint8_t i = 0; i < g->nfields; i++) {
        const eip712_gen_field_t *f = &g->fields[i];
        char val[112];
        switch (f->kind) {
        case EIP712_GEN_STRING:
            // Quote string values explicitly with lay_exact so "" vs "(empty)" and
            // "1" vs integer 1 are always unambiguously distinct on screen.
            snprintf(val, sizeof(val), "[string] \"%s\"", f->str);
            intent_add(in, f->name, val, 2);
            break;
        case EIP712_GEN_ADDRESS: {
            char addr[ETH_ADDR_STR];
            eth_checksum_address(f->word, addr);
            intent_add(in, f->name, addr, 1);
            break;
        }
        case EIP712_GEN_BOOL:
            snprintf(val, sizeof(val), "[bool] %s", f->word[0] ? "true" : "false");
            intent_add(in, f->name, val, 0);
            break;
        case EIP712_GEN_UINT: {
            uint64_t u = rd64_be(f->word + 24);
            snprintf(val, sizeof(val), "[uint%u] %llu", (unsigned)f->bits_div8 * 8u, (unsigned long long)u);
            intent_add(in, f->name, val, 0);
            break;
        }
        case EIP712_GEN_INT: {
            int64_t sv = (int64_t)rd64_be(f->word + 24);
            snprintf(val, sizeof(val), "[int%u] %lld", (unsigned)f->bits_div8 * 8u, (long long)sv);
            intent_add(in, f->name, val, 0);
            break;
        }
        default:
            *why = "Unsupported generic EIP-712 field kind";
            return -1;
        }
    }

    // Enforce full 3-second DANGER hold-to-confirm on all unrecognized generic schemas.
    in->risk = RISK_DANGER;
    snprintf(in->warning, sizeof(in->warning),
             "Generic typed data (unrecognized schema). Verify domain and every field before holding OK for 3s.");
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
