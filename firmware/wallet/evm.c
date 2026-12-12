#include "evm.h"

#include <stdio.h>
#include <string.h>

#include "eth.h"
#include "rlp.h"
#include "sha3.h"

// Banner colors are light enough for black text.
const evm_chain_t evm_chains[] = {
// Fee limits (wei, on the max fee): warn / danger / refuse. Mainnet ~0.005 / 0.02 /
// 0.1 ETH; L2s are ~5x lower; HyperEVM in HYPE; Sepolia only warns.
#define ETH_(x) ((uint64_t)((x) * 1e18))
    {1, "ETHEREUM", 0x8C96FF, "ETH", {ETH_(0.005), ETH_(0.02), ETH_(0.1)}},
    {42161, "ARBITRUM", 0x6EC3F5, "ETH", {ETH_(0.001), ETH_(0.005), ETH_(0.05)}},
    {8453, "BASE", 0x6E9BFF, "ETH", {ETH_(0.001), ETH_(0.005), ETH_(0.05)}},
    {10, "OPTIMISM", 0xFF7A88, "ETH", {ETH_(0.001), ETH_(0.005), ETH_(0.05)}},
    {999, "HYPEREVM", 0x50E6C8, "HYPE", {ETH_(0.1), ETH_(1), ETH_(10)}},
    {11155111, "SEPOLIA TESTNET", 0xF0AA00, "ETH", {ETH_(0.05), 0, 0}},
#undef ETH_
};
const size_t evm_chain_count = sizeof(evm_chains) / sizeof(evm_chains[0]);

// Token metadata is compiled in, never taken from the host. Each address is
// checked as a valid EIP-55 checksum by the tests.
const evm_token_t evm_tokens[] = {
    {1, "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", "USDC", 6},
    {1, "0xdAC17F958D2ee523a2206206994597C13D831ec7", "USDT", 6},
    {1, "0x6B175474E89094C44Da98b954EedeAC495271d0F", "DAI", 18},
    {1, "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2", "WETH", 18},
    {1, "0x2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599", "WBTC", 8},
    {1, "0x6c3ea9036406852006290770BEdFcAbA0e23A0e8", "PYUSD", 6},
    {42161, "0xaf88d065e77c8cC2239327C5EDb3A432268e5831", "USDC", 6},
    {42161, "0xFF970A61A04b1cA14834A43f5dE4533eBDDB5CC8", "USDC.e", 6},
    {42161, "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9", "USDT", 6},
    {42161, "0x82aF49447D8a07e3bd95BD0d56f35241523fBab1", "WETH", 18},
    {42161, "0x2f2a2543B76A4166549F7aaB2e75Bef0aefC5B0f", "WBTC", 8},
    {8453, "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", "USDC", 6},
    {8453, "0xd9aAEc86B65D86f6A7B5B1b0c42FFA531710b6CA", "USDbC", 6},
    {8453, "0x4200000000000000000000000000000000000006", "WETH", 18},
    {8453, "0xcbB7C0000aB88B473b1f5aFd9ef808440eed33Bf", "cbBTC", 8},
    {10, "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85", "USDC", 6},
    {10, "0x7F5c764cBc14f9669B88837ca1490cCa17c31607", "USDC.e", 6},
    {10, "0x94b008aA00579c1307B0EF2c499aD98a8ce58e58", "USDT", 6},
    {10, "0x4200000000000000000000000000000000000006", "WETH", 18},
    {999, "0x5555555555555555555555555555555555555555", "WHYPE", 18},
    {999, "0xb88339CB7199b77E23DB6E890353E22632Ba630f", "USDC", 6},
    {11155111, "0xfFf9976782d46CC05630D1f6eBAb18b2324d6B14", "WETH", 18},
};
const size_t evm_token_count = sizeof(evm_tokens) / sizeof(evm_tokens[0]);

// Circle's official CoreDepositWallet on HyperEVM (chain 999) for native USDC -> HyperCore deposits.
static const char HL_CORE_DEPOSIT_WALLET[] = "0x6B9E773128f453f5c2C60935Ee2DE2CBc5390A24";

enum {
    SEL_TRANSFER = 0xa9059cbb,
    SEL_APPROVE = 0x095ea7b3,
    SEL_INCREASE_ALLOWANCE = 0x39509351,
    SEL_SET_APPROVAL_FOR_ALL = 0xa22cb465,
    SEL_TRANSFER_FROM = 0x23b872dd,
    SEL_SAFE_TRANSFER_FROM = 0x42842e0e,
    SEL_SAFE_TRANSFER_FROM_DATA = 0xb88d4fde,
    SEL_HL_DEPOSIT = 0x2b2dfd2c,      // deposit(uint256 amount, uint32 destinationDex)
    SEL_HL_DEPOSIT_FOR = 0xc23c545a,  // depositFor(address recipient, uint256 amount, uint32 destinationDex)
};

const evm_chain_t *evm_chain(uint64_t chain_id)
{
    for (size_t i = 0; i < evm_chain_count; i++)
        if (evm_chains[i].chain_id == chain_id)
            return &evm_chains[i];
    return NULL;
}

static const evm_token_t *find_token(uint64_t chain_id, const uint8_t addr[20])
{
    for (size_t i = 0; i < evm_token_count; i++) {
        uint8_t a[20];
        if (evm_tokens[i].chain_id == chain_id && eth_parse_address(evm_tokens[i].address, a) == 0 &&
            memcmp(a, addr, 20) == 0)
            return &evm_tokens[i];
    }
    return NULL;
}

static int field_u256(const rlp_item_t *it, u256_t *out)
{
    if (it->is_list || (it->len && it->data[0] == 0))
        return -1;
    return u256_from_be(out, it->data, it->len);
}

int evm_parse_tx(const uint8_t *raw, size_t len, evm_tx_t *tx, const char **why)
{
    memset(tx, 0, sizeof(*tx));
    *why = "Malformed transaction";
    if (len < 2)
        return -1;
    if (raw[0] == 0x04) {
        *why = "EIP-7702 account delegation is refused by policy";
        return -1;
    }
    if (raw[0] != 0x02) {
        *why = "Only EIP-1559 (type 2) transactions are supported";
        return -1;
    }
    const uint8_t *cur = raw + 1, *end = raw + len;
    rlp_item_t list, f[9];
    if (rlp_next(&cur, end, &list) || !list.is_list || cur != end)
        return -1;
    const uint8_t *p = list.data, *pe = list.data + list.len;
    for (int i = 0; i < 9; i++)
        if (rlp_next(&p, pe, &f[i]))
            return -1;
    if (p != pe)
        return -1;  // extra fields (or a signed transaction)

    if (rlp_to_u64(&f[0], &tx->chain_id) || rlp_to_u64(&f[1], &tx->nonce) ||
        field_u256(&f[2], &tx->max_priority_fee) || field_u256(&f[3], &tx->max_fee) ||
        rlp_to_u64(&f[4], &tx->gas_limit) || field_u256(&f[6], &tx->value))
        return -1;
    if (tx->gas_limit == 0) {
        *why = "Gas limit cannot be zero";
        return -1;
    }
    if (memcmp(tx->max_priority_fee.b, tx->max_fee.b, 32) > 0) {
        *why = "Priority fee exceeds max fee";
        return -1;
    }
    if (f[5].is_list || (f[5].len != 0 && f[5].len != 20))
        return -1;
    tx->has_to = f[5].len == 20;
    if (tx->has_to)
        memcpy(tx->to, f[5].data, 20);
    if (f[7].is_list || !f[8].is_list)
        return -1;
    tx->data = f[7].data, tx->data_len = f[7].len;
    tx->access_list_len = f[8].len;
    *why = NULL;
    return 0;
}

void evm_tx_digest(const uint8_t *raw, size_t len, uint8_t digest[32])
{
    keccak_256(raw, len, digest);
}

static uint32_t be32(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

// ABI word holding an address: 12 zero bytes then 20 address bytes.
static int abi_address(const uint8_t *w, uint8_t out[20])
{
    for (int i = 0; i < 12; i++)
        if (w[i])
            return -1;
    memcpy(out, w + 12, 20);
    return 0;
}

static int fmt_amount(const u256_t *v, unsigned decimals, const char *symbol, char *out, size_t cap)
{
    char num[96];
    if (u256_to_decimal(v, decimals, num, sizeof(num)) != 0)
        return -1;
    // Never show a cut-off or "(too large)" placeholder: refuse if it cannot be displayed in full.
    int n = snprintf(out, cap, "%s %s", num, symbol);
    if (n < 0 || (size_t)n >= cap)
        return -1;
    return 0;
}

static void add_address(intent_t *in, const char *label, const uint8_t a[20])
{
    char s[ETH_ADDR_STR];
    eth_checksum_address(a, s);
    intent_add(in, label, s, 1);
}

static int add_fee(intent_t *in, const evm_tx_t *tx, const evm_chain_t *ch)
{
    u256_t fee;
    char s[sizeof(in->fields[0].value)];
    if (u256_mul_u64(&fee, &tx->max_fee, tx->gas_limit) || fmt_amount(&fee, 18, ch->native, s, sizeof(s)) != 0)
        return -1;
    bool op_stack = (tx->chain_id == 10u || tx->chain_id == 8453u);
    intent_add(in, op_stack ? "Max execution fee" : "Max network fee", s, 0);
    if (op_stack)
        intent_add(in, "L1 data fee", "Extra (OP Stack; total unavailable offline)", 0);
    return 0;
}

static int decode_intent(const evm_tx_t *tx, intent_t *in, const char **why)
{
    char s[sizeof(in->fields[0].value)];
    const evm_chain_t *ch = evm_chain(tx->chain_id);
    if (!ch) {
        *why = "Unknown chain ID: refusing to sign";
        return -1;
    }
    if (!tx->has_to) {
        *why = "Contract deployment is not supported";
        return -1;
    }
    if (tx->access_list_len) {
        *why = "Access lists are not supported";
        return -1;
    }

    if (tx->data_len == 0) {
        intent_init(in, ch->name, ch->rgb, "Send");
        if (fmt_amount(&tx->value, 18, ch->native, s, sizeof(s)) != 0) {
            *why = "Amount too large to display safely";
            return -1;
        }
        intent_add(in, "Amount", s, 0);
        add_address(in, "To", tx->to);
        if (tx->chain_id != 11155111) {  // never let free Sepolia testnet sends pollute Mainnet trusted-recipient book
            in->has_recipient = 1;
            memcpy(in->recipient, tx->to, 20);
        }
        if (add_fee(in, tx, ch) != 0) {
            *why = "Fee too large to display safely";
            return -1;
        }
        return 0;
    }

    if (!u256_is_zero(&tx->value)) {
        *why = "Sends value with a contract call: can't clear-sign";
        return -1;
    }
    if (tx->data_len < 4) {
        *why = "Unknown contract call: refusing to blind-sign";
        return -1;
    }
    uint32_t sel = be32(tx->data);

    // ERC-721 safeTransferFrom(from, to, tokenId) / safeTransferFrom(from, to, tokenId, "")
    // and transferFrom(from, to, tokenId/amount). Works for ANY NFT collection contract.
    if (sel == SEL_TRANSFER_FROM || sel == SEL_SAFE_TRANSFER_FROM || sel == SEL_SAFE_TRANSFER_FROM_DATA) {
        bool ok_len = (sel == SEL_SAFE_TRANSFER_FROM_DATA) ? (tx->data_len == 4 + 160) : (tx->data_len == 4 + 96);
        if (!ok_len) {
            *why = "Unknown or non-empty data in NFT transfer: refusing to blind-sign";
            return -1;
        }
        uint8_t from_addr[20], to_addr[20];
        if (abi_address(tx->data + 4, from_addr) || abi_address(tx->data + 36, to_addr)) {
            *why = "Malformed contract call";
            return -1;
        }
        if (sel == SEL_SAFE_TRANSFER_FROM_DATA) {
            // Require ABI bytes offset == 0x80 and length == 0 (no opaque receiver hook payload).
            const uint8_t *off_w = tx->data + 100, *len_w = tx->data + 132;
            bool bad_bytes = false;
            for (int i = 0; i < 31; i++)
                bad_bytes |= off_w[i] != 0 || len_w[i] != 0;
            bad_bytes |= off_w[31] != 0x80 || len_w[31] != 0;
            if (bad_bytes) {
                *why = "NFT transfer with non-empty hook data: refusing to blind-sign";
                return -1;
            }
        }
        u256_t third;
        u256_from_be(&third, tx->data + 68, 32);
        const evm_token_t *tok = sel == SEL_TRANSFER_FROM ? find_token(tx->chain_id, tx->to) : NULL;
        if (tok) {
            snprintf(s, sizeof(s), "Transfer %s", tok->symbol);
            intent_init(in, ch->name, ch->rgb, s);
            if (fmt_amount(&third, tok->decimals, tok->symbol, s, sizeof(s)) != 0) {
                *why = "Amount too large to display safely";
                return -1;
            }
            intent_add(in, "Amount", s, 0);
            add_address(in, "From (owner)", from_addr);
            add_address(in, "To", to_addr);
            if (add_fee(in, tx, ch) != 0) {
                *why = "Fee too large to display safely";
                return -1;
            }
        } else {
            intent_init(in, ch->name, ch->rgb, "Send NFT");
            char tid[120], tval[128];
            if (u256_to_decimal(&third, 0, tid, sizeof(tid)) != 0) {
                *why = "Token ID too large to display safely";
                return -1;
            }
            char *w = tid;
            for (const char *r = tid; *r; r++)
                if (*r != ',')
                    *w++ = *r;
            *w = 0;
            snprintf(tval, sizeof(tval), "#%s", tid);
            intent_add(in, "Token ID", tval, 0);
            add_address(in, "NFT contract", tx->to);
            add_address(in, "From (owner)", from_addr);
            add_address(in, "To", to_addr);
            if (add_fee(in, tx, ch) != 0) {
                *why = "Fee too large to display safely";
                return -1;
            }
            if (sel == SEL_TRANSFER_FROM) {
                if (u256_gte_u64(&third, 1000000000ULL)) {
                    in->risk = RISK_DANGER;
                    snprintf(in->warning, sizeof(in->warning),
                             "Suspiciously large Token ID (>= 10^9) in transferFrom(): this could be an unlisted "
                             "ERC-20 token amount disguised as an NFT!");
                } else {
                    in->risk = RISK_WARN;
                    snprintf(in->warning, sizeof(in->warning),
                             "transferFrom() is shared by ERC-721 and ERC-20. Verify the contract is the NFT you expect.");
                }
            }
        }
        if (tx->chain_id != 11155111) {
            in->has_recipient = 1;
            memcpy(in->recipient, to_addr, 20);
        }
        return 0;
    }

    // Circle CoreDepositWallet on HyperEVM (chain 999): deposit native USDC into HyperCore.
    if (sel == SEL_HL_DEPOSIT || sel == SEL_HL_DEPOSIT_FOR) {
        uint8_t cdw[20];
        if (tx->chain_id != 999 || eth_parse_address(HL_CORE_DEPOSIT_WALLET, cdw) != 0 ||
            memcmp(tx->to, cdw, 20) != 0) {
            *why = "Unknown contract call: refusing to blind-sign";
            return -1;
        }
        bool has_recip = (sel == SEL_HL_DEPOSIT_FOR);
        size_t need = has_recip ? (4u + 96u) : (4u + 64u);
        if (tx->data_len != need) {
            *why = "Malformed contract call";
            return -1;
        }
        uint8_t recip[20];
        const uint8_t *w_amt = has_recip ? tx->data + 36 : tx->data + 4;
        const uint8_t *w_dex = has_recip ? tx->data + 68 : tx->data + 36;
        if (has_recip && abi_address(tx->data + 4, recip)) {
            *why = "Malformed contract call";
            return -1;
        }
        // Strict uint32 canonical ABI check: top 28 bytes of destinationDex must be zero.
        for (int i = 0; i < 28; i++)
            if (w_dex[i] != 0) {
                *why = "Malformed contract call";
                return -1;
            }
        uint32_t dex = (uint32_t)w_dex[28] << 24 | (uint32_t)w_dex[29] << 16 | (uint32_t)w_dex[30] << 8 | w_dex[31];
        u256_t amount;
        u256_from_be(&amount, w_amt, 32);
        intent_init(in, ch->name, ch->rgb, "Deposit USDC");
        if (fmt_amount(&amount, 6, "USDC", s, sizeof(s)) != 0) {
            *why = "Amount too large to display safely";
            return -1;
        }
        intent_add(in, "Amount", s, 0);
        if (dex == 0u)
            intent_add(in, "Destination", "HyperCore Perps", 0);
        else if (dex == 0xFFFFFFFFu)
            intent_add(in, "Destination", "HyperCore Spot", 0);
        else {
            snprintf(s, sizeof(s), "HyperCore DEX #%lu", (unsigned long)dex);
            intent_add(in, "Destination", s, 0);
        }
        if (has_recip) {
            add_address(in, "Recipient", recip);
            in->has_recipient = 1;
            memcpy(in->recipient, recip, 20);
        }
        add_address(in, "CoreDepositWallet", tx->to);
        if (add_fee(in, tx, ch) != 0) {
            *why = "Fee too large to display safely";
            return -1;
        }
        return 0;
    }

    if (tx->data_len != 4 + 64) {
        *why = "Unknown contract call: refusing to blind-sign";
        return -1;
    }
    const uint8_t *w1 = tx->data + 4, *w2 = tx->data + 36;
    uint8_t who[20];
    if (abi_address(w1, who)) {
        *why = "Malformed contract call";
        return -1;
    }

    if (sel == SEL_SET_APPROVAL_FOR_ALL) {
        for (int i = 0; i < 32; i++)
            if (w2[i] > (i == 31 ? 1 : 0)) {  // ABI bool: exactly 0 or 1
                *why = "Malformed contract call";
                return -1;
            }
        bool on = w2[31] == 1;
        intent_init(in, ch->name, ch->rgb, on ? "Approve ALL NFTs" : "Set operator OFF");
        add_address(in, "Operator", who);
        add_address(in, "Contract (unverified)", tx->to);
        if (add_fee(in, tx, ch) != 0) {
            *why = "Fee too large to display safely";
            return -1;
        }
        if (on) {
            in->risk = RISK_DANGER;
            snprintf(in->warning, sizeof(in->warning),
                     "Gives the operator control of EVERY token you hold in this collection, "
                     "now and later. Drainers ask for exactly this.");
        } else {
            in->risk = RISK_WARN;
            snprintf(in->warning, sizeof(in->warning),
                     "Calls setApprovalForAll(false) on an unverified contract. Verify the "
                     "contract address before signing.");
        }
        return 0;
    }

    if (sel != SEL_TRANSFER && sel != SEL_APPROVE && sel != SEL_INCREASE_ALLOWANCE) {
        *why = "Unknown contract call: refusing to blind-sign";
        return -1;
    }
    const evm_token_t *tok = find_token(tx->chain_id, tx->to);
    if (!tok) {
        *why = "Unknown token contract: refusing to blind-sign";
        return -1;
    }
    u256_t amount;
    u256_from_be(&amount, w2, 32);

    if (sel == SEL_TRANSFER) {
        snprintf(s, sizeof(s), "Send %s", tok->symbol);
        intent_init(in, ch->name, ch->rgb, s);
        if (fmt_amount(&amount, tok->decimals, tok->symbol, s, sizeof(s)) != 0) {
            *why = "Amount too large to display safely";
            return -1;
        }
        intent_add(in, "Amount", s, 0);
        add_address(in, "To", who);
        if (add_fee(in, tx, ch) != 0) {
            *why = "Fee too large to display safely";
            return -1;
        }
        if (tx->chain_id != 11155111) {
            in->has_recipient = 1;
            memcpy(in->recipient, who, 20);
        }
        return 0;
    }

    if (sel == SEL_APPROVE || sel == SEL_INCREASE_ALLOWANCE) {
        bool unlimited = u256_is_effectively_unlimited_dec(&amount, tok->decimals);
        bool revoke = sel == SEL_APPROVE && u256_is_zero(&amount);
        snprintf(s, sizeof(s), "%s %s", revoke ? "Revoke" : "Approve", tok->symbol);
        intent_init(in, ch->name, ch->rgb, s);
        if (unlimited)
            snprintf(s, sizeof(s), "UNLIMITED %s", tok->symbol);
        else if (fmt_amount(&amount, tok->decimals, tok->symbol, s, sizeof(s)) != 0) {
            *why = "Allowance too large to display safely";
            return -1;
        }
        intent_add(in, sel == SEL_INCREASE_ALLOWANCE ? "Increase allowance by" : "Allowance", s, 0);
        add_address(in, "Spender", who);
        if (add_fee(in, tx, ch) != 0) {
            *why = "Fee too large to display safely";
            return -1;
        }
        if (unlimited) {
            in->risk = RISK_DANGER;
            snprintf(in->warning, sizeof(in->warning),
                     "UNLIMITED approval: the spender can take ALL your %s at any time, "
                     "now or later, without asking again.", tok->symbol);
        } else if (!revoke) {
            in->risk = RISK_WARN;
            snprintf(in->warning, sizeof(in->warning),
                     "Approval: the spender can move up to this much of your %s "
                     "later, without asking again.", tok->symbol);
        }
        return 0;
    }

    *why = "Unknown contract call: refusing to blind-sign";
    return -1;
}

// Decode, then check the fee last, so it can only raise the risk a decoder chose.
int evm_tx_intent(const evm_tx_t *tx, intent_t *in, const char **why)
{
    if (decode_intent(tx, in, why))
        return -1;
    const evm_chain_t *ch = evm_chain(tx->chain_id);
    u256_t fee;
    char s[128];
    uint64_t fee64 = 0, sent = 0;
    bool big = u256_mul_u64(&fee, &tx->max_fee, tx->gas_limit) != 0;
    for (int i = 0; i < 24; i++)
        big |= fee.b[i] != 0;  // more than 2^64 wei (18+ ETH): refused below
    for (int i = 24; i < 32; i++)
        fee64 = fee64 << 8 | fee.b[i];
    bool value_fits = true;
    for (int i = 0; i < 24; i++)
        value_fits &= tx->value.b[i] == 0;
    for (int i = 24; value_fits && i < 32; i++)
        sent = sent << 8 | tx->value.b[i];
    if (big) {
        *why = "The network fee is far above normal: this device refuses to sign it.";
        return -1;
    }
    fmt_amount(&fee, 18, ch->native, s, sizeof(s));
    // Only a plain send can compare fee and value (token amounts are in another unit).
    return fee_guard(in, fee64, tx->data_len == 0 && value_fits ? sent : 0, &ch->fee, s, why);
}
