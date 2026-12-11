#include "hyperliquid.h"

#include <stdio.h>
#include <string.h>

#include "eip712.h"
#include "eth.h"
#include "u256.h"

#define HL_TEAL 0x50E6C8
#define HL_TESTNET_AMBER 0xF0AA00

static const char *primary_type(hl_kind_t k)
{
    switch (k) {
    case HL_WITHDRAW: return "HyperliquidTransaction:Withdraw";
    case HL_USD_SEND: return "HyperliquidTransaction:UsdSend";
    case HL_SPOT_SEND: return "HyperliquidTransaction:SpotSend";
    case HL_APPROVE_AGENT: return "HyperliquidTransaction:ApproveAgent";
    case HL_C_DEPOSIT: return "HyperliquidTransaction:CDeposit";
    case HL_C_WITHDRAW: return "HyperliquidTransaction:CWithdraw";
    case HL_TOKEN_DELEGATE: return "HyperliquidTransaction:TokenDelegate";
    case HL_USD_CLASS_TRANSFER: return "HyperliquidTransaction:UsdClassTransfer";
    case HL_APPROVE_BUILDER_FEE: return "HyperliquidTransaction:ApproveBuilderFee";
    case HL_ACCEPT_TERMS: return "Hyperliquid:AcceptTerms";
    case HL_SEND_ASSET: return "HyperliquidTransaction:SendAsset";
    }
    return "";
}

static bool is_lower_address(const char *s)
{
    uint8_t a[20];
    if (eth_parse_address(s, a))
        return false;
    for (int i = 2; i < 42; i++)
        if (s[i] >= 'A' && s[i] <= 'F')
            return false;
    return true;
}

static bool is_decimal(const char *s)
{
    int digits = 0, dots = 0;
    for (; *s; s++) {
        if (*s == '.')
            dots++;
        else if (*s >= '0' && *s <= '9')
            digits++;
        else
            return false;
    }
    return digits > 0 && dots <= 1;
}

static bool is_lower_hex(const char *s, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            return false;
    }
    return s[n] == '\0';
}

typedef struct {
    const char *id;
    const char *name;
} hl_spot_token_t;

// Canonical Hyperliquid Mainnet L1 spot token IDs (compiled in so a hostile host
// cannot pair a known token ID like USDC/HYPE/PURR with a spoofed display name).
static const hl_spot_token_t hl_mainnet_tokens[] = {
    {"0x6d1e7cde53ba9467b783cb7c530ce054", "USDC"},
    {"0x0d01dc56dcaaca66ad901c959b4011ec", "HYPE"},
    {"0xc1fb593aeffbeb02f85e0308e9956a90", "PURR"},
    {"0x8f254b963e8468305d409b33aa137c67", "UBTC"},
    {"0xe1edd30daaf5caac3fe63569e24748da", "UETH"},
    {"0x49b67c39f5566535de22b29b0e51e685", "USOL"},
    {"0x54e00a5988577cb0b0c9ab0cb6ef7f4b", "USDH"},
};

static const hl_spot_token_t *hl_find_known_token(bool mainnet, const char *id)
{
    if (!mainnet)
        return NULL;
    for (size_t i = 0; i < sizeof(hl_mainnet_tokens) / sizeof(hl_mainnet_tokens[0]); i++)
        if (strcmp(hl_mainnet_tokens[i].id, id) == 0)
            return &hl_mainnet_tokens[i];
    return NULL;
}

static bool ascii_ieq_n(const char *a, const char *b, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        char ca = a[i], cb = b[i];
        if (!cb)
            return false;
        if (ca >= 'A' && ca <= 'Z')
            ca = (char)(ca + ('a' - 'A'));
        if (cb >= 'A' && cb <= 'Z')
            cb = (char)(cb + ('a' - 'A'));
        if (ca != cb)
            return false;
    }
    return b[n] == '\0';
}

static const hl_spot_token_t *hl_find_known_token_by_name(bool mainnet, const char *name, size_t nlen)
{
    if (!mainnet)
        return NULL;
    for (size_t i = 0; i < sizeof(hl_mainnet_tokens) / sizeof(hl_mainnet_tokens[0]); i++)
        if (ascii_ieq_n(name, hl_mainnet_tokens[i].name, nlen))
            return &hl_mainnet_tokens[i];
    return NULL;
}

// Validate Hyperliquid SendAsset DEX identifier: empty (Perps), "spot" (Spot),
// or a strict HIP-3 DEX identifier ([a-z0-9_-], no spaces / "->" / reserved-label aliasing).
static bool is_valid_hl_dex(const char *s)
{
    if (!s[0] || !strcmp(s, "spot"))
        return true;
    // Reject case-insensitive aliases of built-in display labels ("Perps", "Spot").
    if ((s[0] == 'p' || s[0] == 'P') && (s[1] == 'e' || s[1] == 'E') && (s[2] == 'r' || s[2] == 'R') &&
        (s[3] == 'p' || s[3] == 'P') && (s[4] == 's' || s[4] == 'S') && s[5] == '\0')
        return false;
    if ((s[0] == 's' || s[0] == 'S') && (s[1] == 'p' || s[1] == 'P') && (s[2] == 'o' || s[2] == 'O') &&
        (s[3] == 't' || s[3] == 'T') && s[4] == '\0')
        return false;
    for (const char *p = s; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-'))
            return false;
    }
    return true;
}

static bool is_printable(const char *s)
{
    for (; *s; s++)
        if (*s < 0x20 || *s > 0x7e)
            return false;
    return true;
}

static bool is_fee_rate(const char *s)
{
    size_t n = strlen(s);
    if (n < 2 || n > 16 || s[n - 1] != '%')
        return false;
    char tmp[16];
    memcpy(tmp, s, n - 1);
    tmp[n - 1] = 0;
    return is_decimal(tmp);
}

static void fmt_hype_wei(uint64_t wei, char *out, size_t cap)
{
    uint8_t be[32] = {0};
    for (int i = 0; i < 8; i++)
        be[31 - i] = (uint8_t)(wei >> (8 * i));
    u256_t v;
    u256_from_be(&v, be, 32);
    char dec[48];
    if (u256_to_decimal(&v, 8, dec, sizeof(dec)) != 0)
        snprintf(out, cap, "(overflow)");
    else
        snprintf(out, cap, "%s HYPE", dec);
}

int hl_validate(const hl_action_t *a, const char **why)
{
    uint8_t addr[20];
    *why = NULL;
    switch (a->kind) {
    case HL_APPROVE_AGENT:
        // agentAddress is an EIP-712 address type (case-insensitive): accept lowercase or valid EIP-55 checksum.
        if (eth_parse_address(a->agent_address, addr))
            *why = "Bad agent address";
        else if (!is_printable(a->agent_name))
            *why = "Agent name has unprintable characters";
        break;
    case HL_C_DEPOSIT:
    case HL_C_WITHDRAW:
        if (a->wei == 0)
            *why = "Amount must be non-zero";
        break;
    case HL_TOKEN_DELEGATE:
        if (eth_parse_address(a->destination, addr))
            *why = "Bad validator address";
        else if (a->wei == 0)
            *why = "Amount must be non-zero";
        break;
    case HL_USD_CLASS_TRANSFER:
        if (!is_decimal(a->amount))
            *why = "Bad amount";
        break;
    case HL_APPROVE_BUILDER_FEE:
        if (eth_parse_address(a->destination, addr))
            *why = "Bad builder address";
        else if (!is_fee_rate(a->amount))
            *why = "Bad max fee rate (expected e.g. 0.01%)";
        break;
    case HL_ACCEPT_TERMS:
        break;
    case HL_SEND_ASSET:
        if (!is_lower_address(a->destination))
            *why = "Destination must be a lowercase 0x address";
        else if (!is_decimal(a->amount))
            *why = "Bad amount";
        else if (!is_valid_hl_dex(a->source_dex) || !is_valid_hl_dex(a->destination_dex))
            *why = "Bad DEX name (expected empty, spot, or lowercase identifier)";
        else if (a->from_sub_account[0] && !is_lower_address(a->from_sub_account))
            *why = "Subaccount must be a lowercase 0x address";
        else {
            const char *colon = strchr(a->token, ':');
            if (colon) {
                bool name_ok = colon > a->token;
                for (const char *p = a->token; name_ok && p < colon; p++) {
                    unsigned char c = (unsigned char)*p;
                    if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' ||
                          c == '_' || c == '-'))
                        name_ok = false;
                }
                if (!name_ok || strncmp(colon + 1, "0x", 2) || !is_lower_hex(colon + 3, 32)) {
                    *why = "Bad token (expected NAME:0x<32 lowercase hex>)";
                } else {
                    const hl_spot_token_t *known = hl_find_known_token(a->mainnet, colon + 1);
                    size_t nlen = (size_t)(colon - a->token);
                    const hl_spot_token_t *by_name = hl_find_known_token_by_name(a->mainnet, a->token, nlen);
                    if (known && (strlen(known->name) != nlen || strncmp(a->token, known->name, nlen) != 0))
                        *why = "Token name does not match known Hyperliquid token ID";
                    else if (by_name && strcmp(by_name->id, colon + 1) != 0)
                        *why = "Token ID does not match known Hyperliquid token name";
                }
            } else {
                bool sym_ok = a->token[0] != '\0';
                for (const char *p = a->token; sym_ok && *p; p++) {
                    unsigned char c = (unsigned char)*p;
                    if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' ||
                          c == '_' || c == '-'))
                        sym_ok = false;
                }
                if (!sym_ok)
                    *why = "Bad token symbol";
            }
        }
        break;
    case HL_WITHDRAW:
    case HL_USD_SEND:
    case HL_SPOT_SEND:
        // The destination is signed as a *string*, so it must be one exact, canonical form.
        if (!is_lower_address(a->destination))
            *why = "Destination must be a lowercase 0x address";
        else if (!is_decimal(a->amount))
            *why = "Bad amount";
        else if (a->kind == HL_SPOT_SEND) {
            const char *colon = strchr(a->token, ':');
            bool name_ok = colon && colon > a->token;
            for (const char *p = a->token; name_ok && p < colon; p++) {
                unsigned char c = (unsigned char)*p;
                if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' ||
                      c == '_' || c == '-'))
                    name_ok = false;
            }
            if (!name_ok || strncmp(colon + 1, "0x", 2) || !is_lower_hex(colon + 3, 32)) {
                *why = "Bad token (expected NAME:0x<32 lowercase hex>)";
            } else {
                const hl_spot_token_t *known = hl_find_known_token(a->mainnet, colon + 1);
                size_t nlen = (size_t)(colon - a->token);
                const hl_spot_token_t *by_name = hl_find_known_token_by_name(a->mainnet, a->token, nlen);
                if (known && (strlen(known->name) != nlen || strncmp(a->token, known->name, nlen) != 0))
                    *why = "Token name does not match known Hyperliquid token ID";
                else if (by_name && strcmp(by_name->id, colon + 1) != 0)
                    *why = "Token ID does not match known Hyperliquid token name";
            }
        }
        break;
    default:
        *why = "Unknown Hyperliquid action";
        break;
    }
    return *why ? -1 : 0;
}

static void domain_separator(uint64_t chain_id, uint8_t out[32])
{
    static const uint8_t zero_addr[20] = {0};
    eip712_field_t d[] = {
        {.name = "name", .type = EIP712_STRING, .str = "HyperliquidSignTransaction"},
        {.name = "version", .type = EIP712_STRING, .str = "1"},
        {.name = "chainId", .type = EIP712_UINT256, .u64 = chain_id},
        {.name = "verifyingContract", .type = EIP712_ADDRESS, .addr = zero_addr},
    };
    eip712_hash_struct("EIP712Domain", d, 4, out);
}

void hl_digest(const hl_action_t *a, uint8_t digest[32])
{
    const char *chain = a->mainnet ? "Mainnet" : "Testnet";
    eip712_field_t f[8];
    size_t n = 0;
    uint8_t agent[20];
    f[n++] = (eip712_field_t){.name = "hyperliquidChain", .type = EIP712_STRING, .str = chain};
    switch (a->kind) {
    case HL_WITHDRAW:
    case HL_USD_SEND:
        f[n++] = (eip712_field_t){.name = "destination", .type = EIP712_STRING, .str = a->destination};
        f[n++] = (eip712_field_t){.name = "amount", .type = EIP712_STRING, .str = a->amount};
        f[n++] = (eip712_field_t){.name = "time", .type = EIP712_UINT64, .u64 = a->time_or_nonce};
        break;
    case HL_SPOT_SEND:
        f[n++] = (eip712_field_t){.name = "destination", .type = EIP712_STRING, .str = a->destination};
        f[n++] = (eip712_field_t){.name = "token", .type = EIP712_STRING, .str = a->token};
        f[n++] = (eip712_field_t){.name = "amount", .type = EIP712_STRING, .str = a->amount};
        f[n++] = (eip712_field_t){.name = "time", .type = EIP712_UINT64, .u64 = a->time_or_nonce};
        break;
    case HL_APPROVE_AGENT:
        eth_parse_address(a->agent_address, agent);
        f[n++] = (eip712_field_t){.name = "agentAddress", .type = EIP712_ADDRESS, .addr = agent};
        f[n++] = (eip712_field_t){.name = "agentName", .type = EIP712_STRING, .str = a->agent_name};
        f[n++] = (eip712_field_t){.name = "nonce", .type = EIP712_UINT64, .u64 = a->time_or_nonce};
        break;
    case HL_C_DEPOSIT:
    case HL_C_WITHDRAW:
        f[n++] = (eip712_field_t){.name = "wei", .type = EIP712_UINT64, .u64 = a->wei};
        f[n++] = (eip712_field_t){.name = "nonce", .type = EIP712_UINT64, .u64 = a->time_or_nonce};
        break;
    case HL_TOKEN_DELEGATE:
        eth_parse_address(a->destination, agent);
        f[n++] = (eip712_field_t){.name = "validator", .type = EIP712_ADDRESS, .addr = agent};
        f[n++] = (eip712_field_t){.name = "wei", .type = EIP712_UINT64, .u64 = a->wei};
        f[n++] = (eip712_field_t){.name = "isUndelegate", .type = EIP712_BOOL, .b = a->flag};
        f[n++] = (eip712_field_t){.name = "nonce", .type = EIP712_UINT64, .u64 = a->time_or_nonce};
        break;
    case HL_USD_CLASS_TRANSFER:
        f[n++] = (eip712_field_t){.name = "amount", .type = EIP712_STRING, .str = a->amount};
        f[n++] = (eip712_field_t){.name = "toPerp", .type = EIP712_BOOL, .b = a->flag};
        f[n++] = (eip712_field_t){.name = "nonce", .type = EIP712_UINT64, .u64 = a->time_or_nonce};
        break;
    case HL_APPROVE_BUILDER_FEE:
        eth_parse_address(a->destination, agent);
        f[n++] = (eip712_field_t){.name = "maxFeeRate", .type = EIP712_STRING, .str = a->amount};
        f[n++] = (eip712_field_t){.name = "builder", .type = EIP712_ADDRESS, .addr = agent};
        f[n++] = (eip712_field_t){.name = "nonce", .type = EIP712_UINT64, .u64 = a->time_or_nonce};
        break;
    case HL_ACCEPT_TERMS:
        f[n++] = (eip712_field_t){.name = "time", .type = EIP712_UINT64, .u64 = a->time_or_nonce};
        break;
    case HL_SEND_ASSET:
        f[n++] = (eip712_field_t){.name = "destination", .type = EIP712_STRING, .str = a->destination};
        f[n++] = (eip712_field_t){.name = "sourceDex", .type = EIP712_STRING, .str = a->source_dex};
        f[n++] = (eip712_field_t){.name = "destinationDex", .type = EIP712_STRING, .str = a->destination_dex};
        f[n++] = (eip712_field_t){.name = "token", .type = EIP712_STRING, .str = a->token};
        f[n++] = (eip712_field_t){.name = "amount", .type = EIP712_STRING, .str = a->amount};
        f[n++] = (eip712_field_t){.name = "fromSubAccount", .type = EIP712_STRING, .str = a->from_sub_account};
        f[n++] = (eip712_field_t){.name = "nonce", .type = EIP712_UINT64, .u64 = a->time_or_nonce};
        break;
    }
    uint8_t dom[32], sh[32];
    domain_separator(a->signature_chain_id, dom);
    eip712_hash_struct(primary_type(a->kind), f, n, sh);
    eip712_digest(dom, sh, digest);
}

void hl_format_time(uint64_t ms, char *out, int cap)
{
    format_utc(ms / 1000, out, cap);
}

void format_utc(uint64_t secs, char *out, int cap)
{
    if (secs > 253402300799ULL) {  // 9999-12-31 23:59:59
        snprintf(out, cap, "never (year > 9999)");
        return;
    }
    // Days-from-civil inverse (H. Hinnant), valid for any date after 1970.
    int64_t z = (int64_t)(secs / 86400) + 719468;
    unsigned sod = (unsigned)(secs % 86400);
    int64_t era = z / 146097;
    unsigned doe = (unsigned)(z - era * 146097);
    unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    int64_t y = (int64_t)yoe + era * 400;
    unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    unsigned mp = (5 * doy + 2) / 153;
    unsigned d = doy - (153 * mp + 2) / 5 + 1;
    unsigned m = mp < 10 ? mp + 3 : mp - 9;
    if (m <= 2)
        y++;
    snprintf(out, cap, "%04d-%02u-%02u %02u:%02u:%02u UTC", (int)y, m, d, sod / 3600, sod / 60 % 60, sod % 60);
}

static void add_dest(intent_t *in, const char *label, const char *lower)
{
    uint8_t a[20];
    char s[ETH_ADDR_STR];
    eth_parse_address(lower, a);
    eth_checksum_address(a, s);  // display form; the signed string is the lowercase one
    intent_add(in, label, s, 1);
}

int hl_intent(const hl_action_t *a, intent_t *in, const char **why)
{
    if (hl_validate(a, why))
        return -1;
    uint8_t who[20];
    char s[100], t[40];
    const char *net = a->mainnet ? "HYPERLIQUID" : "HL TESTNET";
    uint32_t rgb = a->mainnet ? HL_TEAL : HL_TESTNET_AMBER;
    hl_format_time(a->time_or_nonce, t, sizeof(t));

    switch (a->kind) {
    case HL_WITHDRAW:
        intent_init(in, net, rgb, "Withdraw");
        snprintf(s, sizeof(s), "%s USDC", a->amount);
        intent_add(in, "Amount", s, 0);
        add_dest(in, "To (on Arbitrum)", a->destination);
        intent_add(in, "Request time", t, 0);
        break;
    case HL_USD_SEND:
        intent_init(in, net, rgb, "Send USDC");
        snprintf(s, sizeof(s), "%s USDC", a->amount);
        intent_add(in, "Amount", s, 0);
        add_dest(in, "To (Hyperliquid account)", a->destination);
        intent_add(in, "Request time", t, 0);
        break;
    case HL_SPOT_SEND: {
        const char *colon = strchr(a->token, ':');
        int name_len = (int)(colon - a->token);
        const hl_spot_token_t *known = hl_find_known_token(a->mainnet, colon + 1);
        snprintf(s, sizeof(s), "Send %.*s", name_len > 20 ? 20 : name_len, a->token);
        intent_init(in, net, rgb, s);
        snprintf(s, sizeof(s), "%s %.*s", a->amount, name_len, a->token);
        intent_add(in, "Amount", s, 0);
        add_dest(in, "To (Hyperliquid account)", a->destination);
        intent_add(in, "Token ID", colon + 1, 1);
        intent_add(in, "Request time", t, 0);
        if (!known) {
            in->risk = RISK_WARN;
            snprintf(in->warning, sizeof(in->warning),
                     "Unverified Hyperliquid spot token: verify the Token ID matches the asset you expect "
                     "(the token name came from the host).");
        }
        break;
    }
    case HL_APPROVE_AGENT:
        intent_init(in, net, rgb, "Approve agent");
        add_dest(in, "Agent", a->agent_address);
        in->has_agent = 1;
        eth_parse_address(a->agent_address, in->agent);
        if (a->agent_name[0]) {
            char qname[sizeof(a->agent_name) + 4];
            snprintf(qname, sizeof(qname), "\"%s\"", a->agent_name);
            intent_add(in, "Agent name", qname, 2);
        } else {
            intent_add(in, "Agent name", "(unnamed)", 0);
        }
        intent_add(in, "Request time", t, 0);
        in->risk = RISK_WARN;
        snprintf(in->warning, sizeof(in->warning),
                 "This agent key will be able to place trades on your Hyperliquid account. "
                 "Only approve agents you created yourself.");
        break;
    case HL_C_DEPOSIT:
        intent_init(in, net, rgb, "Stake deposit");
        fmt_hype_wei(a->wei, s, sizeof(s));
        intent_add(in, "Amount", s, 0);
        intent_add(in, "Move", "Spot -> Staking balance", 0);
        intent_add(in, "Request time", t, 0);
        break;
    case HL_C_WITHDRAW:
        intent_init(in, net, rgb, "Stake withdraw");
        fmt_hype_wei(a->wei, s, sizeof(s));
        intent_add(in, "Amount", s, 0);
        intent_add(in, "Move", "Staking -> Spot (7d queue)", 0);
        intent_add(in, "Request time", t, 0);
        break;
    case HL_TOKEN_DELEGATE:
        intent_init(in, net, rgb, a->flag ? "Undelegate HYPE" : "Delegate HYPE");
        fmt_hype_wei(a->wei, s, sizeof(s));
        intent_add(in, "Amount", s, 0);
        add_dest(in, "Validator", a->destination);
        intent_add(in, "Direction", a->flag ? "Undelegate to staking" : "Delegate (1d lockup)", 0);
        intent_add(in, "Request time", t, 0);
        break;
    case HL_USD_CLASS_TRANSFER:
        intent_init(in, net, rgb, a->flag ? "Spot -> Perp" : "Perp -> Spot");
        snprintf(s, sizeof(s), "%s USDC", a->amount);
        intent_add(in, "Amount", s, 0);
        intent_add(in, "Move", a->flag ? "Spot account -> Perp" : "Perp account -> Spot", 0);
        intent_add(in, "Request time", t, 0);
        break;
    case HL_APPROVE_BUILDER_FEE:
        intent_init(in, net, rgb, "Approve builder fee");
        intent_add(in, "Max fee rate", a->amount, 0);
        add_dest(in, "Builder", a->destination);
        intent_add(in, "Request time", t, 0);
        in->risk = RISK_WARN;
        snprintf(in->warning, sizeof(in->warning),
                 "This builder may charge up to %s extra fee on trades routed through them.", a->amount);
        break;
    case HL_ACCEPT_TERMS:
        intent_init(in, net, rgb, "Accept Terms");
        intent_add(in, "Action", "Accept Hyperliquid Terms of Use & Privacy Policy", 0);
        intent_add(in, "Request time", t, 0);
        break;
    case HL_SEND_ASSET: {
        const char *colon = strchr(a->token, ':');
        int name_len = colon ? (int)(colon - a->token) : (int)strlen(a->token);
        const hl_spot_token_t *known = colon ? hl_find_known_token(a->mainnet, colon + 1) : NULL;
        bool bare_unverified = !colon && strcmp(a->token, "USDC") != 0;
        bool custom_dex = (a->source_dex[0] && strcmp(a->source_dex, "spot") != 0) ||
                          (a->destination_dex[0] && strcmp(a->destination_dex, "spot") != 0);
        char src_lbl[48], dst_lbl[48];
        if (!a->source_dex[0])
            snprintf(src_lbl, sizeof(src_lbl), "Perps");
        else if (!strcmp(a->source_dex, "spot"))
            snprintf(src_lbl, sizeof(src_lbl), "Spot");
        else
            snprintf(src_lbl, sizeof(src_lbl), "DEX:%s", a->source_dex);
        if (!a->destination_dex[0])
            snprintf(dst_lbl, sizeof(dst_lbl), "Perps");
        else if (!strcmp(a->destination_dex, "spot"))
            snprintf(dst_lbl, sizeof(dst_lbl), "Spot");
        else
            snprintf(dst_lbl, sizeof(dst_lbl), "DEX:%s", a->destination_dex);
        snprintf(s, sizeof(s), "Send %.*s", name_len > 20 ? 20 : name_len, a->token);
        intent_init(in, net, rgb, s);
        int amtn = snprintf(s, sizeof(s), "%s %.*s", a->amount, name_len, a->token);
        if (amtn < 0 || (size_t)amtn >= sizeof(s)) {
            in->overflow = 1;
            *why = "SendAsset amount and token too long to display safely";
            return -1;
        }
        intent_add(in, "Amount", s, 0);
        add_dest(in, "To", a->destination);
        intent_add(in, "From DEX", src_lbl, 0);
        intent_add(in, "To DEX", dst_lbl, 0);
        if (a->from_sub_account[0])
            add_dest(in, "From subaccount", a->from_sub_account);
        if (colon)
            intent_add(in, "Token ID", colon + 1, 1);
        intent_add(in, "Request time", t, 0);
        if (colon && !known) {
            in->risk = RISK_WARN;
            snprintf(in->warning, sizeof(in->warning),
                     "Unverified Hyperliquid spot token: verify the Token ID matches the asset you expect "
                     "(the token name came from the host).");
        } else if (bare_unverified) {
            in->risk = RISK_WARN;
            snprintf(in->warning, sizeof(in->warning),
                     "Unverified Hyperliquid bare token symbol (no token ID): verify the asset name carefully.");
        } else if (custom_dex) {
            in->risk = RISK_WARN;
            snprintf(in->warning, sizeof(in->warning),
                     "Custom HIP-3 DEX transfer: verify From DEX and To DEX match the venue you intend.");
        }
        break;
    }
    }
    snprintf(s, sizeof(s), "%llu (ms: %llu)", (unsigned long long)a->signature_chain_id,
             (unsigned long long)a->time_or_nonce);
    intent_add(in, "Sig chain / nonce", s, 0);
    if (a->mainnet &&
        (a->kind == HL_WITHDRAW || a->kind == HL_USD_SEND || a->kind == HL_SPOT_SEND || a->kind == HL_SEND_ASSET) &&
        eth_parse_address(a->destination, who) == 0) {
        in->has_recipient = 1;
        memcpy(in->recipient, who, 20);
    }
    return 0;
}
