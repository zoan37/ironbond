// Differential-testing C oracle exposing Ironbond's real firmware parsers and
// digest calculators (EVM EIP-1559, Hyperliquid 9 actions, EIP-2612/Permit2,
// OpenSea Seaport 1.6, EIP-191 personal_sign / SIWE) over line-oriented stdio.
//
// Input lines:
//   EVM <raw_hex>
//   HL <tlv_payload_hex>
//   PERMIT <owner20_hex> <tlv_payload_hex>
//   SEAPORT <offerer20_hex> <tlv_payload_hex>
//   MSG <signer_eth_str> <msg_hex>
// Output lines:
//   OK <64-hex-digest>
//   REFUSE <reason>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "btc.h"
#include "evm.h"
#include "hw/rng.h"
#include "hw/storage.h"
#include "hyperliquid.h"
#include "message.h"
#include "permit.h"
#include "proto.h"
#include "seaport.h"
#include "sol.h"
#include "wallet.h"

void hw_rng_fill(void *buf, size_t len) { memset(buf, 0x5A, len); }
bool hw_rng_is_hardware(void) { return false; }
bool hw_test_seed_allowed(void) { return true; }
int hw_storage_read(const char *name, uint8_t *buf, size_t cap) { (void)name; (void)buf; (void)cap; return HW_STORAGE_NOT_FOUND; }
int hw_storage_write(const char *name, const uint8_t *buf, size_t len) { (void)name; (void)buf; (void)len; return 0; }
int hw_storage_erase(const char *name) { (void)name; return 0; }
int hw_device_bind(const uint8_t in[32], uint8_t out[32]) { memcpy(out, in, 32); return 0; }
bool hw_device_bind_is_hardware(void) { return false; }

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static int hex_decode(const char *s, uint8_t *out, size_t cap, size_t *out_len)
{
    if (s[0] == '-' && s[1] == '\0') {
        *out_len = 0;
        return 0;
    }
    size_t n = strlen(s);
    if (n % 2 != 0 || n / 2 > cap)
        return -1;
    for (size_t i = 0; i < n / 2; i++) {
        int hi = hex_nibble(s[2 * i]), lo = hex_nibble(s[2 * i + 1]);
        if (hi < 0 || lo < 0)
            return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    *out_len = n / 2;
    return 0;
}

static void print_ok(const uint8_t digest[32])
{
    printf("OK ");
    for (int i = 0; i < 32; i++)
        printf("%02x", digest[i]);
    putchar('\n');
}

static void print_refuse(const char *why)
{
    printf("REFUSE %s\n", why ? why : "refused");
}

static void handle_evm(const char *raw_hex)
{
    uint8_t raw[4096];
    size_t len = 0;
    if (hex_decode(raw_hex, raw, sizeof(raw), &len) != 0) {
        print_refuse("bad hex");
        return;
    }
    evm_tx_t tx;
    intent_t in;
    const char *why = NULL;
    if (evm_parse_tx(raw, len, &tx, &why) != 0 || evm_tx_intent(&tx, &in, &why) != 0) {
        print_refuse(why);
        return;
    }
    uint8_t digest[32];
    evm_tx_digest(raw, len, digest);
    print_ok(digest);
}

static void handle_hl(const char *tlv_hex)
{
    proto_frame_t f;
    memset(&f, 0, sizeof(f));
    size_t len = 0;
    if (hex_decode(tlv_hex, f.payload, sizeof(f.payload), &len) != 0) {
        print_refuse("bad hex");
        return;
    }
    f.len = (uint16_t)len;

    static const uint8_t allowed[] = {
        T_PATH, T_HL_KIND, T_HL_MAINNET, T_HL_SIG_CHAIN, T_HL_DEST, T_HL_AMOUNT,
        T_HL_TOKEN, T_HL_AGENT, T_HL_AGENT_NAME, T_HL_TIME, T_HL_WEI, T_HL_FLAG, T_AE_COMMIT,
    };
    if (!proto_tlv_check(&f, allowed, sizeof(allowed))) {
        print_refuse("bad tlv");
        return;
    }

    hl_action_t a;
    memset(&a, 0, sizeof(a));
    uint16_t l = 0;
    const uint8_t *v;
    if (!(v = proto_tlv_get(&f, T_HL_KIND, &l)) || l != 1) { print_refuse("missing kind"); return; }
    a.kind = (hl_kind_t)v[0];
    if (!(v = proto_tlv_get(&f, T_HL_MAINNET, &l)) || l != 1 || v[0] > 1) { print_refuse("bad mainnet"); return; }
    a.mainnet = v[0] != 0;
    if (!proto_tlv_u64(&f, T_HL_SIG_CHAIN, &a.signature_chain_id)) { print_refuse("missing sig_chain"); return; }
    if (!proto_tlv_u64(&f, T_HL_TIME, &a.time_or_nonce)) { print_refuse("missing time"); return; }
    (void)proto_tlv_str(&f, T_HL_DEST, a.destination, sizeof(a.destination));
    (void)proto_tlv_str(&f, T_HL_AMOUNT, a.amount, sizeof(a.amount));
    (void)proto_tlv_str(&f, T_HL_TOKEN, a.token, sizeof(a.token));
    (void)proto_tlv_str(&f, T_HL_AGENT, a.agent_address, sizeof(a.agent_address));
    (void)proto_tlv_str(&f, T_HL_AGENT_NAME, a.agent_name, sizeof(a.agent_name));
    (void)proto_tlv_u64(&f, T_HL_WEI, &a.wei);
    if ((v = proto_tlv_get(&f, T_HL_FLAG, &l)) && l == 1)
        a.flag = v[0] != 0;

    intent_t in;
    const char *why = NULL;
    if (hl_intent(&a, &in, &why) != 0) {
        print_refuse(why);
        return;
    }
    uint8_t digest[32];
    hl_digest(&a, digest);
    print_ok(digest);
}

static void handle_permit(const char *owner_hex, const char *tlv_hex)
{
    uint8_t owner[20];
    size_t olen = 0;
    if (hex_decode(owner_hex, owner, sizeof(owner), &olen) != 0 || olen != 20) {
        print_refuse("bad owner");
        return;
    }
    proto_frame_t f;
    memset(&f, 0, sizeof(f));
    size_t len = 0;
    if (hex_decode(tlv_hex, f.payload, sizeof(f.payload), &len) != 0) {
        print_refuse("bad hex");
        return;
    }
    f.len = (uint16_t)len;

    static const uint8_t allowed[] = {
        T_PATH, T_P_KIND, T_P_CHAIN, T_P_TOKEN, T_P_NAME, T_P_VERSION,
        T_P_SPENDER, T_P_VALUE, T_P_NONCE, T_P_DEADLINE, T_P_EXPIRATION, T_AE_COMMIT,
    };
    if (!proto_tlv_check(&f, allowed, sizeof(allowed))) {
        print_refuse("bad tlv");
        return;
    }

    permit_t p;
    memset(&p, 0, sizeof(p));
    memcpy(p.owner, owner, 20);
    uint16_t l = 0;
    const uint8_t *v;
    if (!(v = proto_tlv_get(&f, T_P_KIND, &l)) || l != 1 || v[0] > 1) { print_refuse("bad kind"); return; }
    p.kind = (permit_kind_t)v[0];
    if (!proto_tlv_u64(&f, T_P_CHAIN, &p.chain_id)) { print_refuse("missing chain"); return; }
    if (!(v = proto_tlv_get(&f, T_P_TOKEN, &l)) || l != 20) { print_refuse("bad token"); return; }
    memcpy(p.token, v, 20);
    if (!(v = proto_tlv_get(&f, T_P_SPENDER, &l)) || l != 20) { print_refuse("bad spender"); return; }
    memcpy(p.spender, v, 20);
    if (!(v = proto_tlv_get(&f, T_P_VALUE, &l)) || l != 32) { print_refuse("bad value"); return; }
    memcpy(p.value, v, 32);
    if (!(v = proto_tlv_get(&f, T_P_NONCE, &l)) || l != 32) { print_refuse("bad nonce"); return; }
    memcpy(p.nonce, v, 32);
    if (!proto_tlv_u64(&f, T_P_DEADLINE, &p.deadline)) { print_refuse("missing deadline"); return; }
    if (p.kind == PERMIT_EIP2612) {
        if (!proto_tlv_str(&f, T_P_NAME, p.domain_name, sizeof(p.domain_name))) { print_refuse("missing name"); return; }
        (void)proto_tlv_str(&f, T_P_VERSION, p.domain_version, sizeof(p.domain_version));
    } else {
        if (!proto_tlv_u64(&f, T_P_EXPIRATION, &p.expiration)) { print_refuse("missing expiration"); return; }
    }

    intent_t in;
    const char *why = NULL;
    if (permit_intent(&p, owner, &in, &why) != 0) {
        print_refuse(why);
        return;
    }
    uint8_t digest[32];
    permit_digest(&p, digest);
    print_ok(digest);
}

static void handle_seaport(const char *offerer_hex, const char *tlv_hex)
{
    uint8_t offerer[20];
    size_t olen = 0;
    if (hex_decode(offerer_hex, offerer, sizeof(offerer), &olen) != 0 || olen != 20) {
        print_refuse("bad offerer");
        return;
    }
    proto_frame_t f;
    memset(&f, 0, sizeof(f));
    size_t len = 0;
    if (hex_decode(tlv_hex, f.payload, sizeof(f.payload), &len) != 0) {
        print_refuse("bad hex");
        return;
    }
    f.len = (uint16_t)len;

    uint16_t raw_len = 0;
    const uint8_t *raw = proto_tlv_get(&f, T_RAW, &raw_len);
    if (!raw) {
        print_refuse("missing T_RAW");
        return;
    }

    seaport_order_t ord;
    memset(&ord, 0, sizeof(ord));
    const char *why = NULL;
    if (seaport_parse_raw(raw, raw_len, &ord, &why) != 0) {
        print_refuse(why);
        return;
    }
    memcpy(ord.offerer, offerer, 20);
    intent_t in;
    if (seaport_intent(&ord, offerer, &in, &why) != 0) {
        print_refuse(why);
        return;
    }
    uint8_t digest[32];
    seaport_digest(&ord, digest);
    print_ok(digest);
}

static void handle_msg(const char *signer, const char *msg_hex)
{
    uint8_t msg[2048];
    size_t len = 0;
    if (hex_decode(msg_hex, msg, sizeof(msg), &len) != 0) {
        print_refuse("bad hex");
        return;
    }
    intent_t in;
    const char *why = NULL;
    if (msg_intent(msg, len, signer, &in, &why) != 0) {
        print_refuse(why);
        return;
    }
    uint8_t digest[32];
    msg_digest(msg, len, digest);
    print_ok(digest);
}

static void print_hex(const uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; i++)
        printf("%02x", p[i]);
}

static void handle_btc_pub(const char *args)
{
    unsigned purpose = 0, coin = 0, acct = 0, chg = 0, idx = 0;
    if (sscanf(args, "%u %u %u %u %u", &purpose, &coin, &acct, &chg, &idx) != 5) {
        print_refuse("bad args");
        return;
    }
    uint32_t fp = 0;
    if (wallet_fingerprint(&fp) != 0) {
        print_refuse("no fp");
        return;
    }
    const uint32_t H = 0x80000000u;
    uint32_t path[5] = {purpose | H, coin | H, acct | H, chg, idx};
    uint8_t pub[33], h160[20], tr_int[32], tr_out[32];
    if (wallet_btc_pubkey(path, 5, pub, h160) != 0) {
        print_refuse("bad btc path");
        return;
    }
    memset(tr_int, 0, sizeof(tr_int));
    memset(tr_out, 0, sizeof(tr_out));
    if (purpose == 86)
        (void)wallet_btc_taproot_keys(path, 5, tr_int, tr_out);
    printf("OK %08x ", fp);
    print_hex(pub, 33);
    putchar(' ');
    print_hex(h160, 20);
    putchar(' ');
    print_hex(tr_int, 32);
    putchar(' ');
    print_hex(tr_out, 32);
    putchar('\n');
}

static void handle_psbt(const char *psbt_hex)
{
    static uint8_t psbt[16384];
    size_t len = 0;
    if (hex_decode(psbt_hex, psbt, sizeof(psbt), &len) != 0) {
        print_refuse("bad hex");
        return;
    }
    uint32_t fp = 0;
    if (wallet_fingerprint(&fp) != 0) {
        print_refuse("no fp");
        return;
    }
    static btc_tx_t tx;
    intent_t in;
    const char *why = NULL;
    if (btc_parse_psbt(psbt, len, fp, &tx, &why) != 0 || btc_tx_intent(&tx, &in, &why) != 0) {
        print_refuse(why);
        return;
    }
    printf("OK ");
    for (size_t i = 0; i < tx.nin; i++) {
        uint8_t digest[32];
        btc_sighash(&tx, i, digest);
        if (i > 0)
            putchar(',');
        print_hex(digest, 32);
    }
    putchar('\n');
}

static void handle_sol_pub(void)
{
    uint32_t path[4] = {44u | 0x80000000u, 501u | 0x80000000u, 0x80000000u, 0x80000000u};
    uint8_t pub[32];
    if (wallet_sol_pubkey(path, 4, pub) != 0) {
        print_refuse("no sol key");
        return;
    }
    print_ok(pub);
}

static void handle_sol(const char *msg_hex)
{
    uint8_t msg[2048];
    size_t len = 0;
    if (hex_decode(msg_hex, msg, sizeof(msg), &len) != 0) {
        print_refuse("bad hex");
        return;
    }
    uint32_t path[4] = {44u | 0x80000000u, 501u | 0x80000000u, 0x80000000u, 0x80000000u};
    uint8_t pub[32];
    if (wallet_sol_pubkey(path, 4, pub) != 0) {
        print_refuse("no sol key");
        return;
    }
    intent_t in;
    const char *why = NULL;
    if (sol_message_intent(msg, len, pub, NULL, 0, &in, &why) != 0) {
        print_refuse(why);
        return;
    }
    printf("OK %s\n", in.action);
}

int main(void)
{
    wallet_use_test_seed();
    static char line[36000];
    while (fgets(line, sizeof(line), stdin)) {
        line[strcspn(line, "\r\n")] = '\0';
        if (strcmp(line, "SOL_PUB") == 0) {
            handle_sol_pub();
            fflush(stdout);
            continue;
        }
        char *sp1 = strchr(line, ' ');
        if (!sp1) {
            print_refuse("bad cmd");
            fflush(stdout);
            continue;
        }
        *sp1 = '\0';
        char *arg1 = sp1 + 1;
        if (strcmp(line, "EVM") == 0) {
            handle_evm(arg1);
        } else if (strcmp(line, "HL") == 0) {
            handle_hl(arg1);
        } else if (strcmp(line, "PERMIT") == 0) {
            char *sp2 = strchr(arg1, ' ');
            if (!sp2) { print_refuse("bad args"); continue; }
            *sp2 = '\0';
            handle_permit(arg1, sp2 + 1);
        } else if (strcmp(line, "SEAPORT") == 0) {
            char *sp2 = strchr(arg1, ' ');
            if (!sp2) { print_refuse("bad args"); continue; }
            *sp2 = '\0';
            handle_seaport(arg1, sp2 + 1);
        } else if (strcmp(line, "MSG") == 0) {
            char *sp2 = strchr(arg1, ' ');
            if (!sp2) { print_refuse("bad args"); continue; }
            *sp2 = '\0';
            handle_msg(arg1, sp2 + 1);
        } else if (strcmp(line, "BTC_PUB") == 0) {
            handle_btc_pub(arg1);
        } else if (strcmp(line, "PSBT") == 0) {
            handle_psbt(arg1);
        } else if (strcmp(line, "SOL") == 0) {
            handle_sol(arg1);
        } else {
            print_refuse("unknown cmd");
        }
        fflush(stdout);
    }
    return 0;
}
