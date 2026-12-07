// libFuzzer + ASan/UBSan harness for Ironbond's attack-surface parsers:
//   0: proto.c        (USB frame RX + TLV allowlist/string/u64)
//   1: evm.c + rlp.c  (EIP-1559/legacy tx + ERC-20/721/Permit2 decoding)
//   2: btc.c          (Bitcoin P2WPKH/P2TR + Dogecoin PSBT parser)
//   3: sol.c          (Solana transaction + SPL Token + ComputeBudget parser)
//   4: monero_tx.c    (Monero transfer upload parser)
//   5: seaport.c      (OpenSea Seaport 1.6 raw order parser)
//   6: message.c      (EIP-191 personal_sign + SIWE EIP-4361 parser)
//   7: rollback.c     (Bootloader rollback log scanner + ARM vector table validator)
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "btc.h"
#include "eip712_generic.h"
#include "evm.h"
#include "hw/rng.h"
#include "hw/storage.h"
#include "message.h"
#include "monero_tx.h"
#include "proto.h"
#include "rollback.h"
#include "se.h"
#include "seaport.h"
#include "sol.h"
#include "wallet.h"

// Minimal deterministic HW stubs for pure parser fuzzing (soft_se.c provides se_*).
void hw_rng_fill(void *buf, size_t len) { memset(buf, 0x5A, len); }
bool hw_rng_is_hardware(void) { return false; }
bool hw_test_seed_allowed(void) { return true; }
int hw_storage_read(const char *name, uint8_t *buf, size_t cap) { (void)name; (void)buf; (void)cap; return HW_STORAGE_NOT_FOUND; }
int hw_storage_write(const char *name, const uint8_t *buf, size_t len) { (void)name; (void)buf; (void)len; return 0; }
int hw_storage_erase(const char *name) { (void)name; return 0; }
int hw_device_bind(const uint8_t in[32], uint8_t out[32]) { memcpy(out, in, 32); return 0; }
bool hw_device_bind_is_hardware(void) { return false; }

static int initialized;
static uint32_t test_fp;
static uint8_t test_sol_pub[32];
static uint8_t test_eth_addr[20];
static const char TEST_ETH_STR[] = "0x9858EfFD232B4033E47d90003D41EC34EcaEda94";

static void ensure_init(void)
{
    if (initialized)
        return;
    initialized = 1;
    wallet_use_test_seed();
    (void)wallet_fingerprint(&test_fp);
    static const uint32_t sol_path[4] = {44u | 0x80000000u, 501u | 0x80000000u, 0x80000000u, 0x80000000u};
    (void)wallet_sol_pubkey(sol_path, 4, test_sol_pub);
    static const uint8_t addr20[20] = {
        0x98, 0x58, 0xef, 0xfd, 0x23, 0x2b, 0x40, 0x33, 0xe4, 0x7d,
        0x90, 0x00, 0x3d, 0x41, 0xec, 0x34, 0xec, 0xae, 0xda, 0x94,
    };
    memcpy(test_eth_addr, addr20, 20);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ensure_init();
    if (size < 2)
        return 0;

    uint8_t sel = data[0] % 9u;
    const uint8_t *buf = data + 1;
    size_t len = size - 1;
    const char *why = NULL;
    intent_t in;

    switch (sel) {
    case 0: {
        proto_rx_t rx;
        proto_frame_t frame;
        proto_rx_init(&rx);
        for (size_t i = 0; i < len && i < 2048; i++) {
            if (proto_rx_byte(&rx, buf[i], &frame)) {
                static const uint8_t allowed[] = {0x01, 0x02, 0x40, 0x50, 0x60, 0x61};
                (void)proto_tlv_check(&frame, allowed, sizeof(allowed));
                char str[64];
                (void)proto_tlv_str(&frame, 0x01, str, sizeof(str));
                uint64_t u = 0;
                (void)proto_tlv_u64(&frame, 0x60, &u);
            }
        }
        // Also fuzz TLV parsing directly without needing valid CRC.
        if (len <= PROTO_MAX_PAYLOAD) {
            memset(&frame, 0, sizeof(frame));
            frame.len = (uint16_t)len;
            memcpy(frame.payload, buf, len);
            static const uint8_t allowed[] = {0x01, 0x02, 0x40, 0x50};
            (void)proto_tlv_check(&frame, allowed, sizeof(allowed));
            char str[64];
            (void)proto_tlv_str(&frame, 0x01, str, sizeof(str));
            uint64_t u = 0;
            (void)proto_tlv_u64(&frame, 0x02, &u);
        }
        break;
    }
    case 1: {
        evm_tx_t tx;
        if (evm_parse_tx(buf, len, &tx, &why) == 0) {
            (void)evm_tx_intent(&tx, &in, &why);
            uint8_t d[32];
            evm_tx_digest(buf, len, d);
        }
        break;
    }
    case 2: {
        static btc_tx_t btx;
        if (btc_parse_psbt(buf, len, test_fp, &btx, &why) == 0) {
            (void)btc_tx_intent(&btx, &in, &why);
            uint8_t d[32];
            for (size_t i = 0; i < btx.nin; i++)
                btc_sighash(&btx, i, d);
        }
        break;
    }
    case 3: {
        (void)sol_message_intent(buf, len, test_sol_pub, NULL, 0, &in, &why);
        break;
    }
    case 4: {
        static xmr_tx_t xtx;
        static const uint32_t xmr_path[3] = {44u | 0x80000000u, 128u | 0x80000000u, 0x80000000u};
        if (xmr_tx_parse(buf, len, xmr_path, &xtx, &in, &why) == 0)
            xmr_tx_clear(&xtx);
        break;
    }
    case 5: {
        seaport_order_t order;
        if (seaport_parse_raw(buf, len, &order, &why) == 0) {
            memcpy(order.offerer, test_eth_addr, 20);
            if (seaport_intent(&order, test_eth_addr, &in, &why) == 0) {
                uint8_t d[32];
                seaport_digest(&order, d);
            }
        }
        break;
    }
    case 6: {
        if (msg_intent(buf, len, TEST_ETH_STR, &in, &why) == 0) {
            uint8_t d[32];
            msg_digest(buf, len, d);
        }
        break;
    }
    case 7: {
        size_t page_len = (len / RB_PAIR_SIZE) * RB_PAIR_SIZE;
        uint32_t ver = 0, next_pair = 0;
        if (page_len >= RB_PAIR_SIZE)
            (void)rb_scan(buf, page_len, &ver, &next_pair);
        uint32_t msp = 0, entry = 0;
        (void)fw_check_arm_vectors(buf, len, 0x08024000u, 16u, 0x20000000u, 0x200C0000u, &msp, &entry, &why);
        break;
    }
    case 8: {
        eip712_generic_t g;
        if (eip712_gen_parse(buf, len, test_eth_addr, &g, &why) == 0) {
            if (eip712_gen_intent(&g, &in, &why) == 0) {
                uint8_t d[32];
                eip712_gen_digest(&g, d);
            }
        }
        break;
    }
    }
    return 0;
}
