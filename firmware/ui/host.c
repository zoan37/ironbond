#include "host.h"

#include <stdio.h>
#include <string.h>

#include "buttons.h"
#include "eth.h"
#include "evm.h"
#include "hw/hw.h"
#include "hyperliquid.h"
#include "message.h"
#include "permit.h"
#include "policy.h"
#include "proto.h"
#include "review.h"
#include "secp.h"
#include "signflow.h"
#include "wallet.h"

#define FW_VERSION "clearsign-dev 0.1"

typedef enum { H_IDLE, H_SIGNING, H_SHOW_ADDRESS, H_RESULT, H_AE_WAIT } hstate_t;

static hw_display_t *disp;
static proto_rx_t rx;
static proto_frame_t req, resp;
static hstate_t state;
static intent_t intent;
static uint8_t digest[32];
static int v_offset;              // 0: EIP-1559 y_parity, 27: EIP-712 v
static char path[48], address[ETH_ADDR_STR];
static bool blocked;
static bool ae;                   // this request uses anti-exfil
static uint8_t ae_commit[32];
static uint32_t ae_since;
#define AE_TIMEOUT_MS 30000

void host_set_blocked(bool b)
{
    blocked = b;
}

void host_init(hw_display_t *d)
{
    disp = d;
    proto_rx_init(&rx);
    state = H_IDLE;
}

// A request is pending only while the user hasn't answered it. Result and
// refusal screens are informational: the host already has its answer, so a new
// request may replace them.
static bool pending(void)
{
    return state == H_SHOW_ADDRESS || (state == H_SIGNING && v_offset >= 0);
}

bool host_waiting_for_user(void)
{
    return pending();
}

static void respond(uint8_t status, const char *text)
{
    static uint8_t out[16 + PROTO_MAX_PAYLOAD];
    resp.type = req.type | MSG_RESPONSE;
    resp.seq = req.seq;
    proto_tlv_add_u8(&resp, T_STATUS, status);
    if (text)
        proto_tlv_add_str(&resp, T_TEXT, text);
    size_t n = proto_encode(&resp, out, sizeof(out));
    if (n)
        hw_transport_write(out, n);
}

static void begin_response(void)
{
    resp.len = 0;
}

static void reply_busy(const proto_frame_t *f)
{
    proto_frame_t saved = req;
    req = *f;
    begin_response();
    respond(ST_BUSY, "Device is busy with another request");
    req = saved;
}

static bool get_path(void)
{
    return proto_tlv_str(&req, T_PATH, path, sizeof(path));
}

// Optional anti-exfil commitment: absent is fine, present must be 32 bytes.
static bool get_ae(void)
{
    uint16_t len;
    const uint8_t *v = proto_tlv_get(&req, T_AE_COMMIT, &len);
    ae = v != NULL;
    if (ae && len != sizeof(ae_commit))
        return false;
    if (ae)
        memcpy(ae_commit, v, sizeof(ae_commit));
    return true;
}

static bool derive_address(const char **why)
{
    uint8_t priv[32];
    bool ok = wallet_derive_eth_key(path, priv, why) == 0 && eth_address(priv, address) == 0;
    hw_zeroize(priv, sizeof(priv));
    return ok;
}

// Show why a request is refused, answer the host immediately, and keep the
// screen up until the user dismisses it.
static void refuse(const char *why)
{
    begin_response();
    respond(ST_REFUSED, why);
    signflow_start(disp, NULL, why);
    state = H_SIGNING;  // the flow returns REJECTED when dismissed; no second response
    v_offset = -1;
}

// Every decoded request goes through the on-device policy (address book,
// lookalike detection, agent replay) before the user sees it.
static void review_intent(int voff)
{
    const char *why = NULL;
    if (policy_apply(&intent, &why)) {
        refuse(why);
        return;
    }
    v_offset = voff;
    signflow_start(disp, &intent, NULL);
    state = H_SIGNING;
}

static void handle_sign_evm(void)
{
    static const uint8_t allowed[] = {T_PATH, T_RAW, T_AE_COMMIT};
    const char *why = NULL;
    uint16_t len;
    const uint8_t *raw = proto_tlv_get(&req, T_RAW, &len);
    evm_tx_t tx;
    if (!proto_tlv_check(&req, allowed, sizeof(allowed)) || !get_path() || !raw || !get_ae()) {
        refuse("Malformed request");
        return;
    }
    if (!derive_address(&why)) {
        refuse(why);
        return;
    }
    if (evm_parse_tx(raw, len, &tx, &why) || evm_tx_intent(&tx, &intent, &why)) {
        refuse(why);
        return;
    }
    evm_tx_digest(raw, len, digest);
    review_intent(0);
}

static void handle_sign_hl(void)
{
    static const uint8_t allowed[] = {T_PATH, T_HL_KIND, T_HL_MAINNET, T_HL_SIG_CHAIN, T_HL_DEST,
                                      T_HL_AMOUNT, T_HL_TOKEN, T_HL_AGENT, T_HL_AGENT_NAME, T_HL_TIME,
                                      T_AE_COMMIT};
    const char *why = NULL;
    hl_action_t a;
    uint16_t len;
    memset(&a, 0, sizeof(a));
    const uint8_t *kind = proto_tlv_get(&req, T_HL_KIND, &len);
    const uint8_t *mainnet = proto_tlv_get(&req, T_HL_MAINNET, &len);
    if (!proto_tlv_check(&req, allowed, sizeof(allowed)) || !get_path() || !kind || *kind > HL_APPROVE_AGENT ||
        !mainnet || !proto_tlv_u64(&req, T_HL_SIG_CHAIN, &a.signature_chain_id) ||
        !proto_tlv_u64(&req, T_HL_TIME, &a.time_or_nonce) || !get_ae()) {
        refuse("Malformed request");
        return;
    }
    a.kind = (hl_kind_t)*kind;
    a.mainnet = *mainnet != 0;
    // Optional strings: absent means empty; present but invalid is refused by hl_validate.
    if (proto_tlv_get(&req, T_HL_DEST, &len) && !proto_tlv_str(&req, T_HL_DEST, a.destination, sizeof(a.destination))) {
        refuse("Malformed destination");
        return;
    }
    if (proto_tlv_get(&req, T_HL_AMOUNT, &len) && !proto_tlv_str(&req, T_HL_AMOUNT, a.amount, sizeof(a.amount))) {
        refuse("Malformed amount");
        return;
    }
    if (proto_tlv_get(&req, T_HL_TOKEN, &len) && !proto_tlv_str(&req, T_HL_TOKEN, a.token, sizeof(a.token))) {
        refuse("Malformed token");
        return;
    }
    if (proto_tlv_get(&req, T_HL_AGENT, &len) &&
        !proto_tlv_str(&req, T_HL_AGENT, a.agent_address, sizeof(a.agent_address))) {
        refuse("Malformed agent address");
        return;
    }
    if (proto_tlv_get(&req, T_HL_AGENT_NAME, &len) &&
        !proto_tlv_str(&req, T_HL_AGENT_NAME, a.agent_name, sizeof(a.agent_name))) {
        refuse("Malformed agent name");
        return;
    }
    if (!derive_address(&why)) {
        refuse(why);
        return;
    }
    if (hl_intent(&a, &intent, &why)) {
        refuse(why);
        return;
    }
    hl_digest(&a, digest);
    review_intent(27);
}

static bool tlv_fixed(uint8_t tag, uint8_t *out, uint16_t want)
{
    uint16_t len;
    const uint8_t *v = proto_tlv_get(&req, tag, &len);
    if (!v || len != want)
        return false;
    memcpy(out, v, want);
    return true;
}

static void handle_sign_permit(void)
{
    static const uint8_t allowed[] = {T_PATH, T_P_KIND, T_P_CHAIN, T_P_TOKEN, T_P_NAME, T_P_VERSION,
                                      T_P_SPENDER, T_P_VALUE, T_P_NONCE, T_P_DEADLINE, T_P_EXPIRATION,
                                      T_AE_COMMIT};
    const char *why = NULL;
    permit_t p;
    uint8_t kind = 0xff, me[20];
    uint16_t len;
    memset(&p, 0, sizeof(p));
    if (!proto_tlv_check(&req, allowed, sizeof(allowed)) || !get_path() || !tlv_fixed(T_P_KIND, &kind, 1) ||
        kind > PERMIT2_SINGLE || !proto_tlv_u64(&req, T_P_CHAIN, &p.chain_id) || !tlv_fixed(T_P_TOKEN, p.token, 20) ||
        !tlv_fixed(T_P_SPENDER, p.spender, 20) || !tlv_fixed(T_P_VALUE, p.value, 32) ||
        !tlv_fixed(T_P_NONCE, p.nonce, 32) || !proto_tlv_u64(&req, T_P_DEADLINE, &p.deadline) || !get_ae()) {
        refuse("Malformed request");
        return;
    }
    p.kind = (permit_kind_t)kind;
    if (p.kind == PERMIT_EIP2612 &&
        (!proto_tlv_str(&req, T_P_NAME, p.domain_name, sizeof(p.domain_name)) ||
         (proto_tlv_get(&req, T_P_VERSION, &len) &&
          !proto_tlv_str(&req, T_P_VERSION, p.domain_version, sizeof(p.domain_version))))) {
        refuse("Malformed permit domain");
        return;
    }
    if (p.kind == PERMIT2_SINGLE && !proto_tlv_u64(&req, T_P_EXPIRATION, &p.expiration)) {
        refuse("Malformed Permit2 expiration");
        return;
    }
    if (!derive_address(&why)) {
        refuse(why);
        return;
    }
    eth_parse_address(address, me);
    memcpy(p.owner, me, 20);  // a permit always grants from this account
    if (permit_intent(&p, me, &intent, &why)) {
        refuse(why);
        return;
    }
    permit_digest(&p, digest);
    review_intent(27);
}

static void handle_sign_message(void)
{
    static const uint8_t allowed[] = {T_PATH, T_MSG, T_AE_COMMIT};
    const char *why = NULL;
    uint16_t len;
    const uint8_t *msg = proto_tlv_get(&req, T_MSG, &len);
    if (!proto_tlv_check(&req, allowed, sizeof(allowed)) || !get_path() || !msg || !get_ae()) {
        refuse("Malformed request");
        return;
    }
    if (!derive_address(&why) || msg_intent(msg, len, address, &intent, &why)) {
        refuse(why);
        return;
    }
    msg_digest(msg, len, digest);
    review_intent(27);
}

static void handle_address(bool show)
{
    static const uint8_t allowed[] = {T_PATH};
    const char *why = "Malformed request";
    begin_response();
    if (!proto_tlv_check(&req, allowed, 1) || !get_path() || !derive_address(&why)) {
        respond(ST_BAD_REQUEST, why);
        return;
    }
    if (!show) {
        uint8_t priv[32], pub[33];
        proto_tlv_add_str(&resp, T_ADDRESS, address);
        if (wallet_derive_eth_key(path, priv, &why) == 0 && secp_pubkey33(priv, pub) == 0)
            proto_tlv_add(&resp, T_PUBKEY, pub, sizeof(pub));
        hw_zeroize(priv, sizeof(priv));
        respond(ST_OK, NULL);
        return;
    }
    intent_init(&intent, wallet_is_test_seed() ? "TEST WALLET" : "WALLET", 0xF0AA00, "Verify address");
    intent_add(&intent, "Does your computer show", "exactly this address?", 0);
    intent_add(&intent, "Address", address, 1);
    intent_add(&intent, "Path", path, 0);
    review_draw(disp, &intent, "X no match   OK match");
    state = H_SHOW_ADDRESS;
}

static void handle_ae_reveal(void);

static void handle(void)
{
    switch (req.type) {
    case MSG_INFO: {
        char text[64];
        snprintf(text, sizeof(text), "%s on %s, %s", FW_VERSION, hw_port_name(), wallet_status());
        begin_response();
        respond(ST_OK, text);
        break;
    }
    case MSG_GET_ADDRESS: handle_address(false); break;
    case MSG_SHOW_ADDRESS: handle_address(true); break;
    case MSG_SIGN_EVM_TX: handle_sign_evm(); break;
    case MSG_SIGN_HL: handle_sign_hl(); break;
    case MSG_SIGN_PERMIT: handle_sign_permit(); break;
    case MSG_AE_REVEAL: handle_ae_reveal(); break;
    case MSG_SIGN_MESSAGE: handle_sign_message(); break;
    default:
        begin_response();
        respond(ST_BAD_REQUEST, "Unknown request type");
    }
}

static void send_signature(const uint8_t r[32], const uint8_t s[32], int recid)
{
    uint8_t v = (uint8_t)(recid + v_offset);
    proto_tlv_add(&resp, T_R, r, 32);
    proto_tlv_add(&resp, T_S, s, 32);
    proto_tlv_add(&resp, T_V, &v, 1);
    respond(ST_OK, NULL);
    policy_record(&intent);  // now a known recipient / used agent
}

static void ae_cancel(void)
{
    hw_zeroize(ae_commit, sizeof(ae_commit));
    hw_zeroize(digest, sizeof(digest));
    ae = false;
}

// Anti-exfil step 2: the host reveals its data; it must match the commitment.
static void handle_ae_reveal(void)
{
    static const uint8_t allowed[] = {T_AE_DATA};
    uint8_t data[32], commit[32], priv[32], r[32], s[32];
    int recid = 0;
    const char *why = NULL;
    begin_response();
    if (state != H_AE_WAIT) {
        respond(ST_BAD_REQUEST, "Nothing is waiting to be signed");
        return;
    }
    state = H_IDLE;
    if (!proto_tlv_check(&req, allowed, sizeof(allowed)) || !tlv_fixed(T_AE_DATA, data, 32)) {
        respond(ST_BAD_REQUEST, "Malformed request");
        ae_cancel();
        review_draw_result(disp, false, "Nothing was signed.");
        state = H_RESULT;
        return;
    }
    secp_ae_host_commit(data, commit);
    bool ok = memcmp(commit, ae_commit, 32) == 0;
    if (!ok)
        why = "Host data does not match its commitment";
    else
        ok = wallet_derive_eth_key(path, priv, &why) == 0 && secp_ae_sign(digest, priv, data, r, s, &recid) == 0;
    hw_zeroize(priv, sizeof(priv));
    if (ok)
        send_signature(r, s, recid);
    else
        respond(ST_REFUSED, why ? why : "Signing failed");
    ae_cancel();
    review_draw_result(disp, ok, ok ? "Signature sent to your computer." : "Nothing was signed.");
    state = H_RESULT;
}

static void finish_signing(flow_result_t res)
{
    char detail[96] = "Nothing was signed.";
    if (v_offset < 0) {  // refusal screen dismissed; the host already has its answer
        state = H_IDLE;
        return;
    }
    begin_response();
    if (res == FLOW_APPROVED && ae) {
        // Anti-exfil step 1: commit to our nonce, then wait for the host's data.
        uint8_t priv[32], r0[33];
        const char *why = NULL;
        bool ok = wallet_derive_eth_key(path, priv, &why) == 0 && secp_ae_signer_commit(digest, priv, ae_commit, r0) == 0;
        hw_zeroize(priv, sizeof(priv));
        if (ok) {
            proto_tlv_add(&resp, T_AE_R0, r0, sizeof(r0));
            respond(ST_OK, NULL);
            review_draw_result(disp, true, "Finishing with your computer...");
            ae_since = hw_millis();
            state = H_AE_WAIT;
            return;
        }
        respond(ST_REFUSED, why ? why : "Signing failed");
        res = FLOW_REJECTED;
    } else if (res == FLOW_APPROVED) {
        uint8_t priv[32], r[32], s[32];
        int recid = 0;
        const char *why = NULL;
        if (wallet_derive_eth_key(path, priv, &why) == 0 && secp_sign_recoverable(digest, priv, r, s, &recid) == 0) {
            send_signature(r, s, recid);
            snprintf(detail, sizeof(detail), "Signature sent to your computer.");
        } else {
            respond(ST_REFUSED, why ? why : "Signing failed");
            res = FLOW_REJECTED;
        }
        hw_zeroize(priv, sizeof(priv));
    } else {
        respond(ST_REJECTED, "Rejected on device");
    }
    review_draw_result(disp, res == FLOW_APPROVED, detail);
    state = H_RESULT;
}

bool host_tick(uint8_t pressed, uint8_t held)
{
    uint8_t buf[64];
    int n = hw_transport_read(buf, sizeof(buf), 0);
    for (int i = 0; i < n; i++) {
        proto_frame_t f;
        if (!proto_rx_byte(&rx, buf[i], &f))
            continue;
        if (pending() || blocked) {
            reply_busy(&f);
            continue;
        }
        req = f;
        if (state == H_AE_WAIT && req.type != MSG_AE_REVEAL) {
            ae_cancel();  // abandoned: nothing was signed
            state = H_IDLE;
        }
        handle();
        pressed = 0;  // a button press can't approve the request that just arrived
    }

    switch (state) {
    case H_IDLE:
        return false;
    case H_SIGNING: {
        flow_result_t res = signflow_tick(pressed, held);
        if (res != FLOW_ACTIVE)
            finish_signing(res);
        return state != H_IDLE;
    }
    case H_SHOW_ADDRESS:
        if (pressed & (BTN_MASK(BTN_APPROVE) | BTN_MASK(BTN_REJECT))) {
            bool match = pressed & BTN_MASK(BTN_APPROVE);
            begin_response();
            proto_tlv_add_str(&resp, T_ADDRESS, address);
            respond(match ? ST_OK : ST_REJECTED, match ? "User confirmed the address" : "User saw a different address");
            state = H_IDLE;
        }
        return state != H_IDLE;
    case H_RESULT:
        if (pressed)
            state = H_IDLE;
        return state != H_IDLE;
    case H_AE_WAIT:
        if ((pressed & BTN_MASK(BTN_REJECT)) || hw_millis() - ae_since > AE_TIMEOUT_MS) {
            ae_cancel();
            review_draw_result(disp, false, "Cancelled. Nothing was signed.");
            state = H_RESULT;
        }
        return true;
    }
    return false;
}
