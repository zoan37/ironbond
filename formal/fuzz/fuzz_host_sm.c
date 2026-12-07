// Stateful USB host protocol state-machine fuzzer (libFuzzer + ASan/UBSan).
//
// Drives real firmware/ui/host.c + signflow.c + review.c + proto.c + wallet/*.c
// through fuzzer-generated multi-step command/button/clock/block/disconnect
// sequences and asserts live security invariants on EVERY emitted wire frame:
//   1. Wire framing: every device reply is a valid CRC-32 framed TLV response.
//   2. Blocked invariant: while host_set_blocked(true), EVERY reply is ST_BUSY
//      and never leaks a signature, nonce commitment, view key, or key image.
//   3. Physical approval + 500 ms review-guard invariant: NO signature (T_R,
//      T_S, T_SIG, T_AE_R0, PSBT/PQ/XMR sign ST_OK), Monero view key, or key
//      image is EVER emitted unless BTN_APPROVE was touched while waiting for
//      the user after REVIEW_GUARD_MS (500 ms).
//   4. Session-cancel invariant: host_set_blocked(true), host_clear_ram(), and
//      transport disconnects cancel all staged approvals/sessions (AE_WAIT,
//      PSBT sigs, XMR key-image quota, XMR tx, PQ staged buffer).
//   5. Monero key-image quota invariant: MSG_XMR_KEY_IMAGE never returns more
//      key images than the approved MSG_XMR_KI_SYNC count.
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "buttons.h"
#include "host.h"
#include "hw/display.h"
#include "hw/fwupdate.h"
#include "hw/rng.h"
#include "hw/storage.h"
#include "hw/time.h"
#include "hw/transport.h"
#include "policy.h"
#include "proto.h"
#include "wallet.h"

// ---- Deterministic in-memory hardware mocks --------------------------------

static uint32_t g_now_ms = 10000;
uint32_t hw_millis(void) { return g_now_ms; }
void hw_delay_ms(uint32_t ms) { g_now_ms += ms; }

static uint64_t g_rng_state = 0xCAFEBABE12345678ULL;
void hw_rng_fill(void *buf, size_t len)
{
    uint8_t *p = (uint8_t *)buf;
    for (size_t i = 0; i < len; i++) {
        g_rng_state ^= g_rng_state << 13;
        g_rng_state ^= g_rng_state >> 7;
        g_rng_state ^= g_rng_state << 17;
        p[i] = (uint8_t)(g_rng_state >> 24);
    }
}
bool hw_rng_is_hardware(void) { return false; }
bool hw_test_seed_allowed(void) { return true; }
const char *hw_port_name(void) { return "fuzz-sm"; }
void fault_detected(void) { abort(); }

int hw_storage_read(const char *name, uint8_t *buf, size_t cap)
{
    (void)name;
    (void)buf;
    (void)cap;
    return HW_STORAGE_NOT_FOUND;
}
int hw_storage_write(const char *name, const uint8_t *buf, size_t len)
{
    (void)name;
    (void)buf;
    (void)len;
    return 0;
}
int hw_storage_erase(const char *name)
{
    (void)name;
    return 0;
}
int hw_device_bind(const uint8_t in[32], uint8_t out[32])
{
    memcpy(out, in, 32);
    return 0;
}
bool hw_device_bind_is_hardware(void) { return false; }

// Null display (records nothing, zero allocations, 240x320 geometry).
static void null_fill_rect(hw_display_t *d, uint16_t x, uint16_t y, uint16_t w, uint16_t h, hw_color_t c)
{
    (void)d;
    (void)x;
    (void)y;
    (void)w;
    (void)h;
    (void)c;
}
static void null_blit(hw_display_t *d, uint16_t x, uint16_t y, uint16_t w, uint16_t h, const hw_color_t *px)
{
    (void)d;
    (void)x;
    (void)y;
    (void)w;
    (void)h;
    (void)px;
}
static hw_display_t g_disp = {
    .width = 240,
    .height = 320,
    .fill_rect = null_fill_rect,
    .blit = null_blit,
    .ctx = NULL,
};

// In-memory transport FIFOs (host -> device RX, device -> host TX).
#define FIFO_CAP 16384
static uint8_t g_rx_buf[FIFO_CAP];
static size_t g_rx_head, g_rx_tail;
static bool g_inject_disconnect;

static proto_rx_t g_tx_decoder;

// Security invariant oracle state.
static bool g_blocked;
static bool g_was_waiting;
static uint32_t g_wait_start_ms;
static bool g_approved_since_reset;
static uint64_t g_pending_xmr_ki_req;
static uint64_t g_xmr_ki_approved_quota;
static uint64_t g_xmr_ki_emitted;
static bool g_fw_staged;
static bool g_fw_verified;

// Stateful firmware-update staging mocks with live security invariants.
bool hw_fw_update_supported(void) { return true; }
int hw_fw_stage_begin(void)
{
    g_fw_staged = true;
    g_fw_verified = false;
    return 0;
}
int hw_fw_stage_write(uint32_t offset, const uint8_t *data, size_t len)
{
    (void)offset;
    (void)data;
    (void)len;
    if (!g_fw_staged)
        abort();
    return 0;
}
int hw_fw_stage_verify(uint32_t total_len, const uint8_t expected_img_sha256[32], hw_fw_info_t *info,
                       const char **why)
{
    (void)expected_img_sha256;
    if (!g_fw_staged || total_len == 0) {
        if (why)
            *why = "invalid stage";
        return -1;
    }
    memset(info, 0, sizeof(*info));
    info->version = 0x00010203u;
    info->current_version = 0x00010202u;
    info->payload_size = total_len;
    info->sig_mask = 0x03u;
    g_fw_verified = true;
    return 0;
}
int hw_fw_stage_commit(const hw_fw_info_t *info)
{
    (void)info;
    // Invariant: firmware commit MUST require physical approval and never happen while blocked.
    if (g_blocked || !g_approved_since_reset || !g_fw_staged || !g_fw_verified)
        abort();
    g_fw_staged = false;
    g_fw_verified = false;
    return 0;
}
void hw_fw_stage_abort(void)
{
    g_fw_staged = false;
    g_fw_verified = false;
}
void hw_fw_reboot(void)
{
    if (g_blocked || !g_approved_since_reset)
        abort();
}

static void rx_reset(void)
{
    g_rx_head = g_rx_tail = 0;
    g_inject_disconnect = false;
}

static void rx_push(const uint8_t *data, size_t len)
{
    for (size_t i = 0; i < len && g_rx_tail < FIFO_CAP; i++)
        g_rx_buf[g_rx_tail++] = data[i];
}

static void rx_push_frame(uint8_t type, uint8_t seq, const uint8_t *payload, uint16_t len)
{
    proto_frame_t f;
    memset(&f, 0, sizeof(f));
    f.type = type;
    f.seq = seq;
    if (len > PROTO_MAX_PAYLOAD)
        len = PROTO_MAX_PAYLOAD;
    f.len = len;
    if (len)
        memcpy(f.payload, payload, len);
    uint8_t wire[12 + PROTO_MAX_PAYLOAD];
    size_t n = proto_encode(&f, wire, sizeof(wire));
    rx_push(wire, n);
}

int hw_transport_read(uint8_t *buf, size_t cap, uint32_t timeout_ms)
{
    (void)timeout_ms;
    if (g_inject_disconnect) {
        g_inject_disconnect = false;
        g_rx_head = g_rx_tail = 0;
        // Transport discontinuity cancels staged sessions in host.c.
        g_approved_since_reset = false;
        g_xmr_ki_approved_quota = 0;
        g_xmr_ki_emitted = 0;
        return -1;
    }
    size_t avail = g_rx_tail - g_rx_head;
    if (avail == 0)
        return 0;
    if (avail > cap)
        avail = cap;
    memcpy(buf, g_rx_buf + g_rx_head, avail);
    g_rx_head += avail;
    if (g_rx_head == g_rx_tail)
        g_rx_head = g_rx_tail = 0;
    return (int)avail;
}

static bool has_tag(const proto_frame_t *f, uint8_t tag)
{
    uint16_t l = 0;
    return proto_tlv_get(f, tag, &l) != NULL;
}

static void check_response_invariants(const proto_frame_t *r)
{
    // Invariant 1: Every device response sets MSG_RESPONSE bit.
    if ((r->type & MSG_RESPONSE) == 0)
        abort();

    uint8_t base_type = (uint8_t)(r->type & ~MSG_RESPONSE);
    uint16_t st_len = 0;
    const uint8_t *st_val = proto_tlv_get(r, T_STATUS, &st_len);
    bool has_st = (st_val != NULL);
    uint8_t status = (has_st && st_len == 1) ? st_val[0] : 0xFF;

    bool emits_secret_or_sig = has_tag(r, T_R) || has_tag(r, T_S) || has_tag(r, T_SIG) || has_tag(r, T_AE_R0) ||
                               has_tag(r, T_XMR_VIEW) || has_tag(r, T_XMR_KI);

    // Invariant 2: While blocked, EVERY reply must be ST_BUSY and never emit secrets/sigs/data.
    if (g_blocked) {
        if (!has_st || status != ST_BUSY || emits_secret_or_sig || has_tag(r, T_DATA))
            abort();
        return;
    }

    // Track Monero key-image sync approvals and quota.
    if (base_type == MSG_XMR_KI_SYNC && has_st && status == ST_OK) {
        if (!g_approved_since_reset)
            abort();
        g_xmr_ki_approved_quota = g_pending_xmr_ki_req;
        g_xmr_ki_emitted = 0;
    }
    if (base_type == MSG_XMR_KEY_IMAGE && has_st && status == ST_OK) {
        g_xmr_ki_emitted++;
        if (g_xmr_ki_emitted > g_xmr_ki_approved_quota)
            abort();
    }

    // Invariant 3 & 4: No signature, anti-exfil commitment, view key, key image,
    // or signing ST_OK without physical BTN_APPROVE after the 500 ms review guard
    // since the last reset/block/disconnect.
    bool sign_cmd_ok =
        has_st && status == ST_OK &&
        (base_type == MSG_SIGN_EVM_TX || base_type == MSG_SIGN_HL || base_type == MSG_SIGN_PERMIT ||
         base_type == MSG_AE_REVEAL || base_type == MSG_SIGN_MESSAGE || base_type == MSG_SIGN_SEAPORT ||
         base_type == MSG_SIGN_PSBT || base_type == MSG_PSBT_SIG || base_type == MSG_SIGN_SOL ||
         base_type == MSG_PQ_SIGN || base_type == MSG_XMR_WATCH_KEY || base_type == MSG_XMR_KI_SYNC ||
         base_type == MSG_XMR_KEY_IMAGE || base_type == MSG_XMR_TX_SIGN || base_type == MSG_XMR_TX_CLSAG);

    if (!g_approved_since_reset && (emits_secret_or_sig || sign_cmd_ok))
        abort();
}

int hw_transport_write(const uint8_t *buf, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        proto_frame_t r;
        if (proto_rx_byte(&g_tx_decoder, buf[i], &r))
            check_response_invariants(&r);
    }
    return (int)len;
}

// ---- Fuzzer driver ---------------------------------------------------------

static int g_initialized;
static const uint8_t ALL_OPCODES[] = {
    MSG_INFO,          MSG_GET_ADDRESS, MSG_SHOW_ADDRESS, MSG_SIGN_EVM_TX,  MSG_SIGN_HL,      MSG_SIGN_PERMIT,
    MSG_AE_REVEAL,     MSG_SIGN_MESSAGE, MSG_SIGN_SEAPORT, MSG_UPLOAD,      MSG_SIGN_PSBT,    MSG_PSBT_SIG,
    MSG_GET_XPUB,      MSG_DOWNLOAD,    MSG_PQ_GET_PUBKEY, MSG_PQ_SHOW_ADDRESS, MSG_PQ_SIGN,  MSG_XMR_WATCH_KEY,
    MSG_XMR_KI_SYNC,   MSG_XMR_KEY_IMAGE, MSG_XMR_TX_SIGN, MSG_XMR_TX_PART, MSG_XMR_TX_BP,    MSG_XMR_TX_CLSAG,
    MSG_SIGN_SOL,      MSG_SIGN_EIP712, MSG_FW_UPLOAD,   MSG_FW_COMMIT,
};

static void ensure_init(void)
{
    if (g_initialized)
        return;
    g_initialized = 1;
    wallet_use_test_seed();
    policy_clear_ram();
    host_init(&g_disp);
}

static void step_host(uint8_t pressed, uint8_t held)
{
    bool waiting_before = host_waiting_for_user();
    if (waiting_before && ((pressed | held) & BTN_MASK(BTN_APPROVE)) && (g_now_ms - g_wait_start_ms >= 500u))
        g_approved_since_reset = true;

    (void)host_tick(pressed, held);

    bool waiting_after = host_waiting_for_user();
    if (!g_was_waiting && waiting_after)
        g_wait_start_ms = g_now_ms;
    g_was_waiting = waiting_after;
}

static void drain_rx_ticks(void)
{
    // host_tick reads up to 64 bytes per call; pump until RX FIFO is empty.
    int guard = 0;
    while (g_rx_head < g_rx_tail && guard++ < 32)
        step_host(0, 0);
    if (guard == 0)
        step_host(0, 0);
}

static void add_u64_tlv(proto_frame_t *f, uint8_t tag, uint64_t v)
{
    uint8_t b[8];
    for (int i = 0; i < 8; i++)
        b[i] = (uint8_t)(v >> (8 * i));
    proto_tlv_add(f, tag, b, 8);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ensure_init();
    if (size < 3)
        return 0;

    // Clean episode reset.
    g_now_ms = 10000;
    g_rng_state = 0xCAFEBABE12345678ULL ^ (uint64_t)size;
    g_blocked = false;
    host_set_blocked(false);
    host_clear_ram();
    rx_reset();
    proto_rx_init(&g_tx_decoder);
    g_was_waiting = false;
    g_wait_start_ms = g_now_ms;
    g_approved_since_reset = false;
    g_pending_xmr_ki_req = 0;
    g_xmr_ki_approved_quota = 0;
    g_xmr_ki_emitted = 0;
    g_fw_staged = false;
    g_fw_verified = false;

    if (host_waiting_for_user())
        abort();

    size_t pos = 0;
    uint8_t seq = 1;
    int steps = 0;

    while (pos < size && steps++ < 24) {
        uint8_t op = data[pos++];
        switch (op & 7u) {
        case 0: {
            // Valid CRC-framed command with fuzzer-controlled opcode & payload.
            if (pos + 2 > size)
                return 0;
            uint8_t sel = data[pos++];
            uint8_t type = (sel < sizeof(ALL_OPCODES)) ? ALL_OPCODES[sel] : sel;
            uint16_t plen = data[pos++];
            if (plen > size - pos)
                plen = (uint16_t)(size - pos);
            if (plen > PROTO_MAX_PAYLOAD)
                plen = PROTO_MAX_PAYLOAD;
            rx_push_frame(type, seq++, data + pos, plen);
            pos += plen;
            drain_rx_ticks();
            break;
        }
        case 1: {
            // Raw unframed / corrupted bytes on USB wire.
            if (pos >= size)
                return 0;
            size_t n = data[pos++] & 63u;
            if (n > size - pos)
                n = size - pos;
            rx_push(data + pos, n);
            pos += n;
            drain_rx_ticks();
            break;
        }
        case 2: {
            // Structurally valid high-level signing / sync / PQ / address requests
            // so the fuzzer deeply exercises multi-step state transitions.
            if (pos >= size)
                return 0;
            uint8_t kind = data[pos++] & 7u;
            proto_frame_t f;
            memset(&f, 0, sizeof(f));
            if (kind == 0 || kind == 1) {
                // MSG_SIGN_MESSAGE (plain or with anti-exfil T_AE_COMMIT).
                f.type = MSG_SIGN_MESSAGE;
                proto_tlv_add_str(&f, T_PATH, "m/44'/60'/0'/0/0");
                size_t mlen = (pos < size) ? (data[pos++] & 63u) : 4;
                if (mlen > size - pos)
                    mlen = size - pos;
                if (mlen == 0) {
                    static const uint8_t hi[] = "hello ironbond";
                    proto_tlv_add(&f, T_MSG, hi, sizeof(hi) - 1);
                } else {
                    proto_tlv_add(&f, T_MSG, data + pos, (uint16_t)mlen);
                    pos += mlen;
                }
                if (kind == 1) {
                    uint8_t commit[32];
                    memset(commit, 0x33, sizeof(commit));
                    if (size - pos >= 32) {
                        memcpy(commit, data + pos, 32);
                        pos += 32;
                    }
                    proto_tlv_add(&f, T_AE_COMMIT, commit, 32);
                }
            } else if (kind == 2) {
                // MSG_AE_REVEAL with 32-byte host data.
                f.type = MSG_AE_REVEAL;
                uint8_t hdata[32];
                memset(hdata, 0x44, sizeof(hdata));
                if (size - pos >= 32) {
                    memcpy(hdata, data + pos, 32);
                    pos += 32;
                }
                proto_tlv_add(&f, T_AE_DATA, hdata, 32);
            } else if (kind == 3) {
                // MSG_XMR_KI_SYNC with small requested count (1..8).
                f.type = MSG_XMR_KI_SYNC;
                proto_tlv_add_str(&f, T_PATH, "m/44'/128'/0'");
                uint64_t cnt = (pos < size) ? ((data[pos++] & 7u) + 1u) : 2u;
                add_u64_tlv(&f, T_LEN, cnt);
                g_pending_xmr_ki_req = cnt;
            } else if (kind == 4) {
                // MSG_XMR_KEY_IMAGE request (tries to consume quota).
                f.type = MSG_XMR_KEY_IMAGE;
                uint8_t txpub[32], outkey[32];
                memset(txpub, 0x11, 32);
                memset(outkey, 0x22, 32);
                uint8_t idx[4] = {0, 0, 0, 0};
                proto_tlv_add(&f, T_XMR_TXPUB, txpub, 32);
                proto_tlv_add(&f, T_XMR_OUTKEY, outkey, 32);
                proto_tlv_add(&f, T_XMR_INDEX, idx, 4);
            } else if (kind == 5) {
                // MSG_PQ_SIGN (ML-DSA-65 only: fast ~0.3 ms; SLH-DSA is covered by case 0 parser).
                f.type = MSG_PQ_SIGN;
                proto_tlv_add_str(&f, T_PATH, "m/44'/9991'/1'/0'/0'");
                proto_tlv_add_u8(&f, T_PQ_KIND, 1);  // PQ_INTENT_MESSAGE
                proto_tlv_add_str(&f, T_PQ_CHAIN, "Ethereum");
                static const uint8_t msg[] = "PQ state-machine test";
                proto_tlv_add(&f, T_MSG, msg, sizeof(msg) - 1);
            } else if (kind == 6) {
                // MSG_SHOW_ADDRESS (ETH or PQ).
                f.type = (pos < size && (data[pos++] & 1u)) ? MSG_PQ_SHOW_ADDRESS : MSG_SHOW_ADDRESS;
                proto_tlv_add_str(&f, T_PATH,
                                  f.type == MSG_PQ_SHOW_ADDRESS ? "m/44'/9991'/1'/0'/0'" : "m/44'/60'/0'/0/0");
            } else {
                // MSG_XMR_WATCH_KEY (requires hold-to-confirm).
                f.type = MSG_XMR_WATCH_KEY;
                proto_tlv_add_str(&f, T_PATH, "m/44'/128'/0'");
            }
            rx_push_frame(f.type, seq++, f.payload, f.len);
            drain_rx_ticks();
            break;
        }
        case 3:
        case 4: {
            // Advance clock + press/hold buttons.
            if (pos + 2 > size)
                return 0;
            uint8_t dt_sel = data[pos++];
            static const uint32_t DELTAS[] = {0, 50, 250, 500, 600, 1500, 3100, 31000};
            g_now_ms += DELTAS[dt_sel & 7u];
            uint8_t b = data[pos++];
            uint8_t pressed = b & 0x0Fu;
            uint8_t held = (b >> 4) & 0x0Fu;
            step_host(pressed, held);
            break;
        }
        case 5: {
            // Toggle host_set_blocked(true/false).
            if (pos >= size)
                return 0;
            bool nb = (data[pos++] & 1u) != 0;
            g_blocked = nb;
            host_set_blocked(nb);
            if (nb) {
                g_approved_since_reset = false;
                g_xmr_ki_approved_quota = 0;
                g_xmr_ki_emitted = 0;
            }
            break;
        }
        case 6: {
            // Trigger host_clear_ram() mid-session and assert clean reset.
            host_clear_ram();
            rx_reset();
            g_was_waiting = false;
            g_approved_since_reset = false;
            g_xmr_ki_approved_quota = 0;
            g_xmr_ki_emitted = 0;
            if (host_waiting_for_user())
                abort();
            break;
        }
        case 7: {
            // Simulate USB disconnect / reconnect discontinuity (hw_transport_read -> -1).
            g_inject_disconnect = true;
            step_host(0, 0);
            if (host_waiting_for_user())
                abort();
            break;
        }
        }
    }

    return 0;
}
