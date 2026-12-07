// Host <-> device protocol: small, strict, versioned. The host is untrusted;
// the device decodes every request itself and answers only after the user decides.
//
// Frame:  'C' 'S' | ver=1 | type | seq | len (u16 LE) | payload[len] | crc32 (LE, of all prior bytes)
// Payload: TLV records, tag (u8) | len (u16 LE) | value. Unknown tags are rejected.
// Responses use type | 0x80 and echo seq. The CRC catches transport errors only;
// it is not authentication (nothing from the host is trusted anyway).
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define PROTO_VERSION 1
#define PROTO_MAX_PAYLOAD 1024

enum {
    MSG_INFO = 0x01,          // -> T_TEXT (firmware + port), T_STATUS
    MSG_GET_ADDRESS = 0x02,   // T_PATH -> T_ADDRESS, T_PUBKEY
    MSG_SHOW_ADDRESS = 0x03,  // T_PATH -> T_ADDRESS, T_STATUS (user confirmed it on screen?)
    MSG_SIGN_EVM_TX = 0x10,   // T_PATH, T_RAW -> T_R, T_S, T_V (y_parity)
    MSG_SIGN_HL = 0x11,       // T_PATH, T_HL_* -> T_R, T_S, T_V (27/28)
    MSG_SIGN_PERMIT = 0x12,   // T_PATH, T_P_* -> T_R, T_S, T_V (27/28); owner is always this account
    // Anti-exfil: a sign request may carry T_AE_COMMIT. Then approval answers
    // ST_OK with T_AE_R0 only, and the signature comes in reply to MSG_AE_REVEAL.
    // Any other request in between cancels it (nothing is signed).
    MSG_AE_REVEAL = 0x13,     // T_AE_DATA -> T_R, T_S, T_V
    MSG_SIGN_MESSAGE = 0x14,  // T_PATH, T_MSG -> T_R, T_S, T_V (27/28): personal_sign, SIWE or plain text
    MSG_SIGN_SEAPORT = 0x15,  // T_PATH, T_RAW -> T_R, T_S, T_V (27/28): OpenSea Seaport 1.6 OrderComponents
    MSG_SIGN_EIP712 = 0x16,   // T_PATH, T_RAW -> T_R, T_S, T_V (27/28): safe generic scalar-only EIP-712 fallback
    // Bitcoin: PSBTs don't fit one frame, so they are uploaded first (in order,
    // offset 0 restarts), then signed by length + SHA-256. With anti-exfil,
    // T_AE_COMMIT / T_AE_R0 / T_AE_DATA hold one entry per input.
    MSG_UPLOAD = 0x20,        // T_OFFSET (u64), T_DATA -> ok
    MSG_SIGN_PSBT = 0x21,     // T_LEN (u64), T_HASH -> ok (then MSG_PSBT_SIG per input)
    MSG_PSBT_SIG = 0x22,      // T_INDEX (u8) -> T_R, T_S, T_PUBKEY (SIGHASH_ALL, low-S; low-R without anti-exfil)
    MSG_GET_XPUB = 0x23,      // T_PATH m/84'/c'/a' -> T_XPUB, T_FINGERPRINT
    MSG_DOWNLOAD = 0x24,      // T_OFFSET (u64), T_LEN (u64) -> T_DATA (chunks of large PQ pubkeys/sigs)
    // Post-Quantum (NIST FIPS 204 ML-DSA-65 & FIPS 205 SLH-DSA-SHA2-128s):
    // Paths: m/44'/9991'/<1|2>'/<account>'/<index>'
    MSG_PQ_GET_PUBKEY = 0x50,   // T_PATH -> T_ADDRESS, T_HASH, T_LEN, T_PQ_ALG (then MSG_DOWNLOAD for pk)
    MSG_PQ_SHOW_ADDRESS = 0x51, // T_PATH -> confirms on screen, stages pk for MSG_DOWNLOAD
    MSG_PQ_SIGN = 0x52,         // T_PATH, T_PQ_KIND, intent TLVs -> T_LEN, T_HASH, T_ADDRESS, T_PQ_ALG (then MSG_DOWNLOAD for sig)
    // Monero (m/44'/128'/a'): GET/SHOW_ADDRESS take an optional T_XMR_SUB.
    MSG_XMR_WATCH_KEY = 0x41,  // T_PATH -> T_XMR_VIEW, T_ADDRESS, after a hold-to-confirm on the device
    // Key image sync (docs/monero.md 2a): one approval for N outputs, then N requests.
    MSG_XMR_KI_SYNC = 0x42,    // T_PATH, T_LEN (u64, number of outputs) -> ok, after approval on the device
    MSG_XMR_KEY_IMAGE = 0x43,  // T_XMR_TXPUB, T_XMR_INDEX, T_XMR_OUTKEY [, T_XMR_SUB] -> T_XMR_KI, T_SIG (c || r)
    // Monero transfer (docs/monero.md 2b): upload the request (MSG_UPLOAD), then
    MSG_XMR_TX_SIGN = 0x44,    // T_PATH, T_LEN, T_HASH -> ok after review and approval on the device
    MSG_XMR_TX_PART = 0x45,    // T_XMR_PART (0 keys, 1 output, 2 input) [, T_INDEX] -> the part's TLVs
    MSG_XMR_TX_BP = 0x46,      // T_HASH: keccak of the range proof's A, A1, B, r1, s1, d1, L[], R[]
    MSG_XMR_TX_CLSAG = 0x47,   // T_INDEX -> T_DATA (s[16] || c1 || D, 576 bytes), once per input
    // Signed A/B Firmware Update (IBFW v2, 2-of-3 hybrid Schnorr + ML-DSA-65):
    MSG_FW_UPLOAD = 0x60,     // T_OFFSET (u64), T_DATA (<=512B) -> ok (streams into Bank 2 Slot B)
    MSG_FW_COMMIT = 0x61,     // T_LEN (u64), T_HASH (32B SHA-256 of .img) -> ok after 3s DANGER hold, then reboots
    MSG_SIGN_SOL = 0x30,      // T_PATH m/44'/501'/a'/0', T_RAW (message) [, T_SOL_OWNERS] -> T_SIG, T_PUBKEY (32)
    MSG_RESPONSE = 0x80,
};

enum {
    T_PATH = 0x01,
    T_RAW = 0x02,
    T_HL_KIND = 0x10,
    T_HL_MAINNET = 0x11,
    T_HL_SIG_CHAIN = 0x12,  // u64 LE
    T_HL_DEST = 0x13,
    T_HL_AMOUNT = 0x14,
    T_HL_TOKEN = 0x15,
    T_HL_AGENT = 0x16,
    T_HL_AGENT_NAME = 0x17,
    T_HL_TIME = 0x18,       // u64 LE (time or nonce, ms)
    T_HL_WEI = 0x19,        // u64 LE (1e-8 HYPE for CDeposit / CWithdraw / TokenDelegate)
    T_HL_FLAG = 0x1a,       // u8 (0/1: isUndelegate for TokenDelegate, toPerp for UsdClassTransfer)
    T_HL_SRC_DEX = 0x1b,    // string: SendAsset sourceDex ("" = Perps, "spot", ...)
    T_HL_DST_DEX = 0x1c,    // string: SendAsset destinationDex
    T_HL_FROM_SUB = 0x1d,   // string: SendAsset fromSubAccount ("" or lowercase 0x address)
    T_P_KIND = 0x30,        // 0 = EIP-2612 permit, 1 = Permit2 PermitSingle
    T_P_CHAIN = 0x31,       // u64 LE
    T_P_TOKEN = 0x32,       // 20 bytes
    T_P_NAME = 0x33,        // EIP-2612 domain name
    T_P_VERSION = 0x34,     // EIP-2612 domain version
    T_P_SPENDER = 0x35,     // 20 bytes
    T_P_VALUE = 0x36,       // 32 bytes big-endian (value / amount)
    T_P_NONCE = 0x37,       // 32 bytes big-endian
    T_P_DEADLINE = 0x38,    // u64 LE (deadline / sigDeadline)
    T_P_EXPIRATION = 0x39,  // u64 LE (Permit2 only)
    T_R = 0x20,
    T_S = 0x21,
    T_V = 0x22,
    T_ADDRESS = 0x23,
    T_TEXT = 0x24,
    T_STATUS = 0x25,
    T_PUBKEY = 0x26,        // 33 bytes, compressed
    T_AE_COMMIT = 0x40,     // 32 bytes: TaggedHash("s2c/ecdsa/data", host_data)
    T_AE_DATA = 0x41,       // 32 bytes: the host's random data, revealed after T_AE_R0
    T_AE_R0 = 0x42,         // 33 bytes: the device's original nonce point
    T_MSG = 0x50,           // personal_sign message bytes (<= MSG_MAX_LEN)
    T_OFFSET = 0x60,        // u64 LE
    T_DATA = 0x61,
    T_LEN = 0x62,           // u64 LE
    T_HASH = 0x63,          // 32 bytes, SHA-256
    T_INDEX = 0x64,         // u8
    T_XPUB = 0x65,          // string
    T_FINGERPRINT = 0x66,   // 4 bytes, BIP32 master fingerprint (big-endian, as in PSBTs)
    T_SIG = 0x67,           // 64 bytes (Ed25519 / BIP340)
    T_XMR_SUB = 0x69,       // 8 bytes: subaddress major, minor (u32 LE each)
    T_XMR_VIEW = 0x6a,      // 32 bytes: private view key
    T_XMR_TXPUB = 0x6b,     // 32 bytes: transaction public key R the output was paid with
    T_XMR_OUTKEY = 0x6c,    // 32 bytes: the output's one-time public key P
    T_XMR_KI = 0x6d,        // 32 bytes: key image
    T_XMR_INDEX = 0x6e,     // u32 LE: the output's index in its transaction
    T_XMR_PART = 0x6f,      // u8: which part of a built transaction
    T_XMR_COMMIT = 0x70,    // 32 bytes: amount commitment
    T_XMR_ENC = 0x71,       // 8 bytes: encrypted amount (ecdhInfo)
    T_XMR_MASK = 0x72,      // 32 bytes: commitment mask (for the host's range proof)
    T_XMR_PSEUDO = 0x73,    // 32 bytes: pseudo-output commitment
    T_XMR_VIEWTAG = 0x74,   // 1 byte
    T_SOL_OWNERS = 0x68,    // n x 32 bytes: wallets that may own token-transfer destinations (re-derived, hints only)
    // Post-quantum tags
    T_PQ_ALG = 0x80,        // u8: 1 = ML-DSA-65, 2 = SLH-DSA-SHA2-128s
    T_PQ_KIND = 0x81,       // u8: 1 = message, 2 = vault tx, 3 = firmware release (T_RAW = 68B IBFW v2 prefix)
    T_PQ_CHAIN = 0x82,      // string: network name ("Ethereum", "HyperEVM", "Solana", ...)
    T_PQ_TO = 0x83,         // string: recipient address
    T_PQ_ASSET = 0x84,      // string: asset symbol ("ETH", "USDC", ...)
    T_PQ_AMOUNT = 0x85,     // string: decimal amount
    T_PQ_NONCE = 0x86,      // u64 LE: replay-protection nonce
    T_PQ_VAULT = 0x87,      // string: verifying vault/contract address (replay domain)
};

enum {
    ST_OK = 0,
    ST_REJECTED = 1,  // user said no
    ST_REFUSED = 2,   // device can't decode it, so it won't sign (reason in T_TEXT)
    ST_BUSY = 3,
    ST_BAD_REQUEST = 4,
};

typedef struct {
    uint8_t type, seq;
    uint16_t len;
    uint8_t payload[PROTO_MAX_PAYLOAD];
} proto_frame_t;

// Incremental receiver: resyncs on garbage (e.g. log text on a shared serial port).
typedef struct {
    uint8_t buf[8 + PROTO_MAX_PAYLOAD + 4];
    size_t n;
} proto_rx_t;

void proto_rx_init(proto_rx_t *rx);
// Feed one byte; returns true when *out holds a complete, CRC-valid frame.
bool proto_rx_byte(proto_rx_t *rx, uint8_t b, proto_frame_t *out);

// Encode a frame into out (cap >= 12 + len). Returns encoded length or 0.
size_t proto_encode(const proto_frame_t *f, uint8_t *out, size_t cap);

// TLV helpers.
bool proto_tlv_add(proto_frame_t *f, uint8_t tag, const void *v, uint16_t len);
bool proto_tlv_add_u8(proto_frame_t *f, uint8_t tag, uint8_t v);
bool proto_tlv_add_str(proto_frame_t *f, uint8_t tag, const char *s);
// Find a tag; *len gets its length. NULL if absent.
const uint8_t *proto_tlv_get(const proto_frame_t *f, uint8_t tag, uint16_t *len);
// Copy a string tag into out (NUL-terminated); false if absent, too long or not printable.
bool proto_tlv_str(const proto_frame_t *f, uint8_t tag, char *out, size_t cap);
bool proto_tlv_u64(const proto_frame_t *f, uint8_t tag, uint64_t *out);
// Well-formed TLVs using only tags in allowed[] (each at most once).
bool proto_tlv_check(const proto_frame_t *f, const uint8_t *allowed, size_t n);

uint32_t proto_crc32(const uint8_t *p, size_t n);
