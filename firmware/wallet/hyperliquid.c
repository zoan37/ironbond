#include "hyperliquid.h"

#include <stdio.h>
#include <string.h>

#include "eip712.h"
#include "eth.h"

#define HL_TEAL 0x50E6C8
#define HL_TESTNET_AMBER 0xF0AA00

static const char *primary_type(hl_kind_t k)
{
    switch (k) {
    case HL_WITHDRAW: return "HyperliquidTransaction:Withdraw";
    case HL_USD_SEND: return "HyperliquidTransaction:UsdSend";
    case HL_SPOT_SEND: return "HyperliquidTransaction:SpotSend";
    case HL_APPROVE_AGENT: return "HyperliquidTransaction:ApproveAgent";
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

static bool is_printable(const char *s)
{
    for (; *s; s++)
        if (*s < 0x20 || *s > 0x7e)
            return false;
    return true;
}

int hl_validate(const hl_action_t *a, const char **why)
{
    *why = NULL;
    if (a->kind == HL_APPROVE_AGENT) {
        if (!is_lower_address(a->agent_address))
            *why = "Bad agent address";
        else if (!is_printable(a->agent_name))
            *why = "Agent name has unprintable characters";
        return *why ? -1 : 0;
    }
    // The destination is signed as a *string*, so it must be one exact, canonical form.
    if (!is_lower_address(a->destination))
        *why = "Destination must be a lowercase 0x address";
    else if (!is_decimal(a->amount))
        *why = "Bad amount";
    else if (a->kind == HL_SPOT_SEND) {
        const char *colon = strchr(a->token, ':');
        if (!colon || colon == a->token || strncmp(colon + 1, "0x", 2) || strlen(colon + 3) != 32 ||
            !is_printable(a->token))
            *why = "Bad token (expected NAME:0x<32 hex>)";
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
    eip712_field_t f[5];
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
        snprintf(s, sizeof(s), "Send %.*s", name_len > 20 ? 20 : name_len, a->token);
        intent_init(in, net, rgb, s);
        snprintf(s, sizeof(s), "%s %.*s", a->amount, name_len, a->token);
        intent_add(in, "Amount", s, 0);
        add_dest(in, "To (Hyperliquid account)", a->destination);
        intent_add(in, "Token ID", colon + 1, 0);
        intent_add(in, "Request time", t, 0);
        break;
    }
    case HL_APPROVE_AGENT:
        intent_init(in, net, rgb, "Approve agent");
        add_dest(in, "Agent", a->agent_address);
        in->has_agent = 1;
        eth_parse_address(a->agent_address, in->agent);
        intent_add(in, "Agent name", a->agent_name[0] ? a->agent_name : "(unnamed)", 0);
        intent_add(in, "Request time", t, 0);
        in->risk = RISK_WARN;
        snprintf(in->warning, sizeof(in->warning),
                 "This agent key will be able to place trades on your Hyperliquid account. "
                 "Only approve agents you created yourself.");
        break;
    }
    if (a->kind != HL_APPROVE_AGENT && eth_parse_address(a->destination, who) == 0) {
        in->has_recipient = 1;
        memcpy(in->recipient, who, 20);
    }
    return 0;
}
