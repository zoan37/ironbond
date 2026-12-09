#include "seaport.h"

#include <stdio.h>
#include <string.h>

#include "eip712.h"
#include "eth.h"
#include "evm.h"
#include "hyperliquid.h"
#include "sha3.h"
#include "u256.h"

// Canonical Seaport 1.6 verifyingContract: 0x0000000000000068F116a894984e2DB1123eB395
const uint8_t SEAPORT_1_6_ADDRESS[20] = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x68, 0xF1, 0x16,
                                         0xa8, 0x94, 0x98, 0x4e, 0x2D, 0xB1, 0x12, 0x3e, 0xB3, 0x95};

// Canonical OpenSea Seaport conduitKey: 0x0000007b02230091a7ed01230072f7006a004d60a8d4e71d599b8104250f0000
static const uint8_t OPENSEA_CONDUIT_KEY[32] = {0x00, 0x00, 0x00, 0x7b, 0x02, 0x23, 0x00, 0x91, 0xa7, 0xed, 0x01,
                                                0x23, 0x00, 0x72, 0xf7, 0x00, 0x6a, 0x00, 0x4d, 0x60, 0xa8, 0xd4,
                                                0xe7, 0x1d, 0x59, 0x9b, 0x81, 0x04, 0x25, 0x0f, 0x00, 0x00};

#define HDR_LEN 175u
#define OFFER_LEN 117u
#define CONSID_LEN 137u
#define NINETY_DAYS_SECS (90ull * 24 * 3600)

static uint64_t le64(const uint8_t *p)
{
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--)
        v = (v << 8) | p[i];
    return v;
}

static bool is_zero(const uint8_t *p, size_t n)
{
    uint8_t a = 0;
    for (size_t i = 0; i < n; i++)
        a |= p[i];
    return a == 0;
}

static bool is_one_u256(const uint8_t p[32])
{
    return is_zero(p, 31) && p[31] == 1;
}

static const evm_token_t *find_token(uint64_t chain, const uint8_t addr[20])
{
    for (size_t i = 0; i < evm_token_count; i++) {
        uint8_t a[20];
        if (evm_tokens[i].chain_id == chain && eth_parse_address(evm_tokens[i].address, a) == 0 &&
            memcmp(a, addr, 20) == 0)
            return &evm_tokens[i];
    }
    return NULL;
}

int seaport_parse_raw(const uint8_t *raw, size_t len, seaport_order_t *o, const char **why)
{
    memset(o, 0, sizeof(*o));
    *why = "Malformed Seaport order";
    if (!raw || len < HDR_LEN)
        return -1;
    o->chain_id = le64(raw + 0);
    memcpy(o->zone, raw + 8, 20);
    o->order_type = raw[28];
    o->start_time = le64(raw + 29);
    o->end_time = le64(raw + 37);
    memcpy(o->zone_hash, raw + 45, 32);
    memcpy(o->salt, raw + 77, 32);
    memcpy(o->conduit_key, raw + 109, 32);
    memcpy(o->counter, raw + 141, 32);
    o->n_offer = raw[173];
    o->n_consid = raw[174];

    if (o->n_offer == 0 || o->n_offer > SEAPORT_MAX_OFFER || o->n_consid > SEAPORT_MAX_CONSID) {
        *why = "Seaport order has too many (or zero) items";
        return -1;
    }
    size_t expected = HDR_LEN + (size_t)o->n_offer * OFFER_LEN + (size_t)o->n_consid * CONSID_LEN;
    if (len != expected)
        return -1;

    const uint8_t *p = raw + HDR_LEN;
    for (uint8_t i = 0; i < o->n_offer; i++) {
        seaport_item_t *it = &o->offer[i];
        it->item_type = p[0];
        memcpy(it->token, p + 1, 20);
        memcpy(it->identifier, p + 21, 32);
        memcpy(it->start_amount, p + 53, 32);
        memcpy(it->end_amount, p + 85, 32);
        p += OFFER_LEN;
    }
    for (uint8_t i = 0; i < o->n_consid; i++) {
        seaport_item_t *it = &o->consideration[i];
        it->item_type = p[0];
        memcpy(it->token, p + 1, 20);
        memcpy(it->identifier, p + 21, 32);
        memcpy(it->start_amount, p + 53, 32);
        memcpy(it->end_amount, p + 85, 32);
        memcpy(it->recipient, p + 117, 20);
        p += CONSID_LEN;
    }
    *why = NULL;
    return 0;
}

static void hash_offer_item(const seaport_item_t *it, uint8_t out[32])
{
    eip712_field_t f[] = {
        {.name = "itemType", .type = EIP712_UINT8, .u64 = it->item_type},
        {.name = "token", .type = EIP712_ADDRESS, .addr = it->token},
        {.name = "identifierOrCriteria", .type = EIP712_UINT256, .u256 = it->identifier},
        {.name = "startAmount", .type = EIP712_UINT256, .u256 = it->start_amount},
        {.name = "endAmount", .type = EIP712_UINT256, .u256 = it->end_amount},
    };
    eip712_hash_struct("OfferItem", f, 5, out);
}

static void hash_consid_item(const seaport_item_t *it, uint8_t out[32])
{
    eip712_field_t f[] = {
        {.name = "itemType", .type = EIP712_UINT8, .u64 = it->item_type},
        {.name = "token", .type = EIP712_ADDRESS, .addr = it->token},
        {.name = "identifierOrCriteria", .type = EIP712_UINT256, .u256 = it->identifier},
        {.name = "startAmount", .type = EIP712_UINT256, .u256 = it->start_amount},
        {.name = "endAmount", .type = EIP712_UINT256, .u256 = it->end_amount},
        {.name = "recipient", .type = EIP712_ADDRESS, .addr = it->recipient},
    };
    eip712_hash_struct("ConsiderationItem", f, 6, out);
}

void seaport_digest(const seaport_order_t *o, uint8_t digest[32])
{
    uint8_t dom[32], offer_arr_hash[32], consid_arr_hash[32], sh[32];
    eip712_field_t d[] = {
        {.name = "name", .type = EIP712_STRING, .str = "Seaport"},
        {.name = "version", .type = EIP712_STRING, .str = "1.6"},
        {.name = "chainId", .type = EIP712_UINT256, .u64 = o->chain_id},
        {.name = "verifyingContract", .type = EIP712_ADDRESS, .addr = SEAPORT_1_6_ADDRESS},
    };
    eip712_hash_struct("EIP712Domain", d, 4, dom);

    // EIP-712 array encoding: keccak256(hash(elem[0]) || hash(elem[1]) || ...).
    SHA3_CTX c;
    uint8_t item_h[32];
    keccak_256_Init(&c);
    for (uint8_t i = 0; i < o->n_offer; i++) {
        hash_offer_item(&o->offer[i], item_h);
        keccak_Update(&c, item_h, 32);
    }
    keccak_Final(&c, offer_arr_hash);

    keccak_256_Init(&c);
    for (uint8_t i = 0; i < o->n_consid; i++) {
        hash_consid_item(&o->consideration[i], item_h);
        keccak_Update(&c, item_h, 32);
    }
    keccak_Final(&c, consid_arr_hash);

    // Referenced types in alphabetical order (EIP-712 encodeType).
    static const char refs[] =
        "ConsiderationItem(uint8 itemType,address token,uint256 identifierOrCriteria,"
        "uint256 startAmount,uint256 endAmount,address recipient)"
        "OfferItem(uint8 itemType,address token,uint256 identifierOrCriteria,"
        "uint256 startAmount,uint256 endAmount)";

    eip712_field_t m[] = {
        {.name = "offerer", .type = EIP712_ADDRESS, .addr = o->offerer},
        {.name = "zone", .type = EIP712_ADDRESS, .addr = o->zone},
        {.name = "offer", .type = EIP712_STRUCT, .u256 = offer_arr_hash, .struct_type = "OfferItem[]"},
        {.name = "consideration", .type = EIP712_STRUCT, .u256 = consid_arr_hash, .struct_type = "ConsiderationItem[]"},
        {.name = "orderType", .type = EIP712_UINT8, .u64 = o->order_type},
        {.name = "startTime", .type = EIP712_UINT256, .u64 = o->start_time},
        {.name = "endTime", .type = EIP712_UINT256, .u64 = o->end_time},
        {.name = "zoneHash", .type = EIP712_BYTES32, .u256 = o->zone_hash},
        {.name = "salt", .type = EIP712_UINT256, .u256 = o->salt},
        {.name = "conduitKey", .type = EIP712_BYTES32, .u256 = o->conduit_key},
        {.name = "counter", .type = EIP712_UINT256, .u256 = o->counter},
    };
    eip712_hash_struct_ex("OrderComponents", m, 11, refs, sh);
    eip712_digest(dom, sh, digest);
}

static int validate_item(uint64_t chain_id, const seaport_item_t *it, const char **why)
{
    if (it->item_type == 4 || it->item_type == 5) {
        *why = "Criteria/wildcard Seaport orders are not supported";
        return -1;
    }
    if (it->item_type > SEAPORT_ERC1155) {
        *why = "Unknown Seaport item type";
        return -1;
    }
    if (is_zero(it->start_amount, 32) && is_zero(it->end_amount, 32)) {
        *why = "Seaport item has zero amount";
        return -1;
    }
    if (it->item_type == SEAPORT_NATIVE) {
        if (!is_zero(it->token, 20) || !is_zero(it->identifier, 32)) {
            *why = "Malformed native Seaport item";
            return -1;
        }
    } else if (it->item_type == SEAPORT_ERC20) {
        if (!is_zero(it->identifier, 32)) {
            *why = "Malformed ERC-20 Seaport item";
            return -1;
        }
        if (!find_token(chain_id, it->token)) {
            *why = "Unknown ERC-20 token in Seaport order: refusing to blind-sign";
            return -1;
        }
    } else if (it->item_type == SEAPORT_ERC721) {
        // Seaport executes ERC721 via transferFrom(from, to, identifier), which shares
        // its selector with ERC-20 transferFrom(from, to, value). Never allow a known
        // ERC-20 token contract to be disguised as an ERC-721 NFT!
        if (find_token(chain_id, it->token)) {
            *why = "ERC-20 token cannot be disguised as an ERC-721 NFT";
            return -1;
        }
        if (!is_one_u256(it->start_amount) || !is_one_u256(it->end_amount)) {
            *why = "Malformed ERC-721 Seaport item (amount must be 1)";
            return -1;
        }
    } else if (it->item_type == SEAPORT_ERC1155) {
        if (find_token(chain_id, it->token)) {
            *why = "ERC-20 token cannot be disguised as an ERC-1155 NFT";
            return -1;
        }
    }
    return 0;
}

static int fmt_range(const uint8_t a[32], const uint8_t b[32], unsigned dec, const char *sym, char *out, size_t cap)
{
    u256_t ua, ub;
    char sa[120], sb[120];
    u256_from_be(&ua, a, 32);
    u256_from_be(&ub, b, 32);
    if (u256_to_decimal(&ua, dec, sa, sizeof(sa)) != 0 || u256_to_decimal(&ub, dec, sb, sizeof(sb)) != 0)
        return -1;
    int n;
    if (memcmp(a, b, 32) == 0) {
        n = (sym && sym[0]) ? snprintf(out, cap, "%s %s", sa, sym) : snprintf(out, cap, "%s", sa);
    } else {
        n = (sym && sym[0]) ? snprintf(out, cap, "start %s -> end %s %s", sa, sb, sym)
                            : snprintf(out, cap, "start %s -> end %s", sa, sb);
    }
    return (n < 0 || (size_t)n >= cap) ? -1 : 0;
}

static void strip_commas(char *s)
{
    char *w = s;
    for (const char *r = s; *r; r++)
        if (*r != ',')
            *w++ = *r;
    *w = 0;
}

static int add_item_fields(intent_t *in, const evm_chain_t *ch, const char *role, const seaport_item_t *it)
{
    char val[420], id_str[120], amt_str[256], addr_str[ETH_ADDR_STR];
    if (it->item_type == SEAPORT_NATIVE) {
        if (fmt_range(it->start_amount, it->end_amount, 18, ch->native, val, sizeof(val)) != 0)
            return -1;
        intent_add(in, role, val, 0);
    } else if (it->item_type == SEAPORT_ERC20) {
        const evm_token_t *tok = find_token(ch->chain_id, it->token);
        if (fmt_range(it->start_amount, it->end_amount, tok->decimals, tok->symbol, val, sizeof(val)) != 0)
            return -1;
        intent_add(in, role, val, 0);
    } else {
        u256_t tid;
        u256_from_be(&tid, it->identifier, 32);
        if (u256_to_decimal(&tid, 0, id_str, sizeof(id_str)) != 0)
            return -1;
        strip_commas(id_str);
        int n;
        if (it->item_type == SEAPORT_ERC721) {
            n = snprintf(val, sizeof(val), "ERC-721 #%s", id_str);
        } else {
            if (fmt_range(it->start_amount, it->end_amount, 0, "", amt_str, sizeof(amt_str)) != 0)
                return -1;
            n = snprintf(val, sizeof(val), "ERC-1155 x(%s) #%s", amt_str, id_str);
        }
        if (n < 0 || (size_t)n >= sizeof(val))
            return -1;
        intent_add(in, role, val, 0);
        eth_checksum_address(it->token, addr_str);
        intent_add(in, "NFT contract", addr_str, 1);
    }
    return in->overflow ? -1 : 0;
}

static const char *order_type_str(uint8_t ot)
{
    switch (ot) {
    case 0: return "Full fill, open";
    case 1: return "Partial fill, open";
    case 2: return "Full fill, restricted";
    case 3: return "Partial fill, restricted";
    default: return "";
    }
}

// Returns true if the lower endpoint of a seller payout is zero or drops below 10%
// of the higher endpoint (catches both 0-payout and 1-wei Dutch-auction drainers).
static int be256_cmp(const uint8_t a[32], const uint8_t b[32])
{
    for (int i = 0; i < 32; i++) {
        if (a[i] != b[i])
            return a[i] < b[i] ? -1 : 1;
    }
    return 0;
}

static bool payout_drops_precipitously(const uint8_t a_be[32], const uint8_t b_be[32])
{
    if (is_zero(a_be, 32) || is_zero(b_be, 32))
        return true;
    int cmp = be256_cmp(a_be, b_be);
    if (cmp == 0)
        return false;
    const uint8_t *lo_be = cmp < 0 ? a_be : b_be;
    const uint8_t *hi_be = cmp < 0 ? b_be : a_be;
    // Compute 10 * lo_be in big-endian; if it overflows 256 bits, 10*lo > hi so NOT < 10%.
    uint8_t ten_lo[32];
    uint32_t carry = 0;
    for (int i = 31; i >= 0; i--) {
        uint32_t v = (uint32_t)lo_be[i] * 10u + carry;
        ten_lo[i] = (uint8_t)(v & 0xFFu);
        carry = v >> 8;
    }
    if (carry != 0)
        return false;
    return be256_cmp(ten_lo, hi_be) < 0;
}

int seaport_intent(const seaport_order_t *o, const uint8_t signer[20], intent_t *in, const char **why)
{
    *why = NULL;
    const evm_chain_t *ch = evm_chain(o->chain_id);
    if (!ch) {
        *why = "Unknown chain ID: refusing to sign";
        return -1;
    }
    if (memcmp(o->offerer, signer, 20) != 0) {
        *why = "This Seaport order is for a different account";
        return -1;
    }
    if (o->order_type > 3) {
        *why = "Unsupported Seaport order type";
        return -1;
    }
    bool restricted = (o->order_type == 2 || o->order_type == 3);
    if (!restricted && (!is_zero(o->zone, 20) || !is_zero(o->zone_hash, 32))) {
        *why = "Open Seaport order has non-zero zone/zoneHash";
        return -1;
    }
    if (restricted && is_zero(o->zone, 20)) {
        *why = "Restricted Seaport order requires a zone address";
        return -1;
    }
    if (!is_zero(o->zone_hash, 32)) {
        *why = "Non-zero Seaport zoneHash semantics are not supported";
        return -1;
    }
    bool direct_conduit = is_zero(o->conduit_key, 32);
    bool opensea_conduit = memcmp(o->conduit_key, OPENSEA_CONDUIT_KEY, 32) == 0;
    if (!direct_conduit && !opensea_conduit) {
        *why = "Unknown Seaport conduit: refusing to blind-sign";
        return -1;
    }
    if (o->n_offer == 0 || o->n_offer > SEAPORT_MAX_OFFER || o->n_consid > SEAPORT_MAX_CONSID) {
        *why = "Unsupported Seaport item count";
        return -1;
    }
    if (o->end_time <= o->start_time) {
        *why = "Seaport order end time must be after start time";
        return -1;
    }
    bool has_variable = false;
    bool has_variable_offer = false;
    bool has_erc721_offer = false;
    bool has_suspicious_erc721_offer = false;
    for (uint8_t i = 0; i < o->n_offer; i++) {
        if (validate_item(o->chain_id, &o->offer[i], why) != 0)
            return -1;
        if (memcmp(o->offer[i].start_amount, o->offer[i].end_amount, 32) != 0) {
            has_variable = true;
            has_variable_offer = true;
        }
        if (o->offer[i].item_type == SEAPORT_ERC721) {
            has_erc721_offer = true;
            u256_t tid;
            u256_from_be(&tid, o->offer[i].identifier, 32);
            if (u256_gte_u64(&tid, 1000000000ULL))
                has_suspicious_erc721_offer = true;
        }
    }
    bool seller_receives = false;
    bool seller_zero_endpoint = false;
    for (uint8_t i = 0; i < o->n_consid; i++) {
        if (validate_item(o->chain_id, &o->consideration[i], why) != 0)
            return -1;
        if (memcmp(o->consideration[i].start_amount, o->consideration[i].end_amount, 32) != 0)
            has_variable = true;
        if (memcmp(o->consideration[i].recipient, o->offerer, 20) == 0) {
            seller_receives = true;
            if (payout_drops_precipitously(o->consideration[i].start_amount, o->consideration[i].end_amount))
                seller_zero_endpoint = true;
        }
    }

    intent_init(in, ch->name, ch->rgb, "Seaport 1.6 order");

    for (uint8_t i = 0; i < o->n_offer; i++) {
        char lbl[24];
        if (o->n_offer == 1)
            snprintf(lbl, sizeof(lbl), "You give");
        else
            snprintf(lbl, sizeof(lbl), "You give #%u", (unsigned)(i + 1));
        if (add_item_fields(in, ch, lbl, &o->offer[i]) != 0) {
            *why = "Seaport offer amount/ID too large to display safely";
            return -1;
        }
    }

    if (o->n_consid == 0) {
        intent_add(in, "You receive", "NOTHING (free giveaway!)", 0);
    } else {
        for (uint8_t i = 0; i < o->n_consid; i++) {
            const seaport_item_t *it = &o->consideration[i];
            bool to_me = memcmp(it->recipient, o->offerer, 20) == 0;
            if (add_item_fields(in, ch, to_me ? "You receive" : "Other gets", it) != 0) {
                *why = "Seaport consideration amount/ID too large to display safely";
                return -1;
            }
            if (!to_me) {
                char addr_str[ETH_ADDR_STR];
                eth_checksum_address(it->recipient, addr_str);
                intent_add(in, "Recipient", addr_str, 1);
            }
        }
    }

    char t[40];
    if (has_variable) {
        format_utc(o->start_time, t, sizeof(t));
        intent_add(in, "Auction starts", t, 0);
    }
    format_utc(o->end_time, t, sizeof(t));
    intent_add(in, "Order expires", t, 0);
    intent_add(in, "Order type", order_type_str(o->order_type), 0);
    intent_add(in, "Conduit", opensea_conduit ? "OpenSea conduit" : "Seaport direct", 0);

    if (restricted) {
        char z[ETH_ADDR_STR];
        eth_checksum_address(o->zone, z);
        intent_add(in, "Zone (enforced)", z, 1);
    }

    bool long_lived = o->end_time > o->start_time + NINETY_DAYS_SECS || o->end_time > 4102444800ull;
    if (!seller_receives) {
        in->risk = RISK_DANGER;
        snprintf(in->warning, sizeof(in->warning),
                 "YOU RECEIVE NOTHING in this Seaport order! Anyone can take your offered asset(s) for free.");
    } else if (seller_zero_endpoint) {
        in->risk = RISK_DANGER;
        snprintf(in->warning, sizeof(in->warning),
                 "DANGER: Your Seaport auction payout drops below 10%% (or to ZERO)! A buyer can take your asset(s) for almost nothing.");
    } else if (has_variable_offer) {
        in->risk = RISK_DANGER;
        snprintf(in->warning, sizeof(in->warning),
                 "DANGER: Your Seaport offered amount changes over time (variable offer)! A buyer can wait to take the maximum offered amount.");
    } else if (has_suspicious_erc721_offer) {
        in->risk = RISK_DANGER;
        snprintf(in->warning, sizeof(in->warning),
                 "Suspiciously large NFT Token ID (>= 10^9) in Seaport offer: this could be an unlisted ERC-20 "
                 "token amount disguised as an ERC-721 NFT!");
    } else if (long_lived) {
        in->risk = RISK_DANGER;
        snprintf(in->warning, sizeof(in->warning),
                 "Long-lived Seaport order (>90 days): a buyer can fill it later at this price with no prompt.");
    } else if (has_erc721_offer) {
        in->risk = RISK_WARN;
        snprintf(in->warning, sizeof(in->warning),
                 "Off-chain Seaport order: verify the NFT contract is not an unverified ERC-20 token (shared transferFrom).");
    } else {
        in->risk = RISK_WARN;
        snprintf(in->warning, sizeof(in->warning),
                 "Off-chain OpenSea Seaport order: a buyer can fill it before expiry without asking again.");
    }

    if (in->overflow) {
        *why = "Seaport order has too many details to display safely";
        return -1;
    }
    return 0;
}
