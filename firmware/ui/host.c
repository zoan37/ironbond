#include "host.h"

#include <stdio.h>
#include <string.h>

#include "bech32.h"
#include "bip32.h"
#include "btc.h"
#include "buttons.h"
#include "ed25519.h"
#include "eip712_generic.h"
#include "eth.h"
#include "evm.h"
#include "fault.h"
#include "hw/hw.h"
#include "hyperliquid.h"
#include "message.h"
#include "monero_tx.h"
#include "monero_wallet.h"
#include "permit.h"
#include "policy.h"
#include "pq.h"
#include "proto.h"
#include "review.h"
#include "se.h"
#include "seaport.h"
#include "secp.h"
#include "sha2.h"
#include "signflow.h"
#include "sol.h"
#include "base58.h"
#include "wallet.h"

#define FW_VERSION "ironbond 0.2-pq"

typedef enum { H_IDLE, H_SIGNING, H_SHOW_ADDRESS, H_RESULT, H_AE_WAIT } hstate_t;

static hw_display_t *disp;
static proto_rx_t rx;
static proto_frame_t req, resp;
static hstate_t state;
static intent_t intent;
// One signature per request, or one per input for a PSBT.
#define MAX_SIGS BTC_MAX_INPUTS
static int nsig;
static uint8_t digests[MAX_SIGS][32];
#define digest digests[0]
static bool is_psbt;
static btc_tx_t btx;              // the PSBT under review (points into upload[])
static uint8_t sigs[MAX_SIGS][64];
static bool sigs_ready;           // PSBT signatures, fetched with MSG_PSBT_SIG
static uint8_t upload[65536];     // MSG_UPLOAD buffer (PSBTs with full prev-txs, incl. large exchange batches)
static size_t upload_len;
static uint8_t ae_r0s[MAX_SIGS][33];
static xmr_clsag_t clsag_sig;
static uint8_t clsag_out[16 * 32 + 64];
static bool is_sol;               // Solana: sol_msg is signed with Ed25519
static bool is_pq;                // Post-quantum (ML-DSA-65 / SLH-DSA-128s) signing request
static pq_alg_t pq_alg;
static uint8_t pq_payload[512];
static size_t pq_payload_len;
static char pq_ctx[40];
static char pq_expected_addr[PQ_ADDR_MAX];  // reviewed signing identity; re-checked before signing
static uint8_t pq_out[PQ_MAX_SIG_BYTES];    // staged PQ pubkey or signature for MSG_DOWNLOAD
static HW_SECRET_BSS uint8_t pq_sk[PQ_MAX_SK_BYTES];
static size_t pq_out_len;
static bool pq_show_addr;         // H_SHOW_ADDRESS is for a PQ address (returns T_HASH/T_LEN/T_PQ_ALG too)
static uint8_t pq_show_hash[32];
static bool is_fw_update;         // signed A/B firmware update waiting for 3s DANGER confirmation
static bool fw_staging;           // signed A/B firmware upload currently in progress in Slot B
static hw_fw_info_t fw_info;
static bool is_xmr_watch;         // Monero view-key export (approval, no signature)
static bool is_xmr_ki;            // Monero key image sync (approval opens the session)
static bool is_xmr_tx;            // Monero transfer under review
static bool xmr_tx_ready;         // ...approved and built: parts and CLSAGs can be fetched
static HW_SECRET_BSS xmr_tx_t xtx;  // points into upload[] (holds blinding masks while signing)
static uint64_t xmr_ki_left;      // key images the approved sync may still return (0 = no session)
static uint64_t xmr_ki_asked;     // outputs in the sync waiting for approval
static uint32_t xmr_path[3];
static uint8_t sol_msg[PROTO_MAX_PAYLOAD];
static size_t sol_len;
static uint32_t sol_path[4];
static int v_offset;              // 0: EIP-1559 y_parity, 27: EIP-712 v
static char path[48], address[100];  // ETH (42), bech32 (42-62), Monero (95)
static bool blocked;
static bool ae;                   // this request uses anti-exfil
static volatile uint32_t ae_armed;
#define AE_ARMED 0x6D92B43Cu
static uint8_t ae_commits[MAX_SIGS][32];
static uint32_t ae_since;
static uint32_t session_rx_ms;
static uint32_t session_start_ms;
static uint32_t sigs_fetched_mask;
#define AE_TIMEOUT_MS 30000
#define HOST_SESSION_IDLE_MS 30000u
#define HOST_SESSION_MAX_MS 120000u  // up to 2m active approved multi-packet fetch extension

static void ae_cancel(void);

static void host_reset_session(bool cancel_ui)
{
    xmr_ki_left = 0;
    xmr_tx_ready = false;
    xmr_tx_clear(&xtx);
    if (upload_len) {
        hw_zeroize(upload, sizeof(upload));
        upload_len = 0;
    }
    if (sigs_ready) {
        hw_zeroize(sigs, sizeof(sigs));
        sigs_ready = false;
    }
    sigs_fetched_mask = 0;
    if (pq_out_len) {
        hw_zeroize(pq_out, sizeof(pq_out));
        pq_out_len = 0;
    }
    pq_show_addr = false;
    if (is_fw_update || fw_staging) {
        hw_fw_stage_abort();
        is_fw_update = false;
        fw_staging = false;
    }
    if (state == H_AE_WAIT || (cancel_ui && state != H_IDLE)) {
        ae_cancel();
        state = H_IDLE;
    }
    signflow_clear_approval();
}

// The device is taking the screen (menus, PIN, passphrase): whatever the host had
// pending or approved ends here, so nothing from one session runs on another.
void host_set_blocked(bool b)
{
    if (!b && blocked) {
        // Discard any stale/partial bytes queued while locked or in a modal screen
        // before unblocking so pre-queued frames cannot execute immediately on unlock.
        uint8_t discard[64];
        for (int i = 0; i < 8; i++) {
            if (hw_transport_read(discard, sizeof(discard), 0) <= 0)
                break;
        }
        hw_zeroize(discard, sizeof(discard));
        hw_zeroize(&rx, sizeof(rx));
        proto_rx_init(&rx);
    }
    blocked = b;
    if (!b)
        return;
    host_reset_session(true);
}

void host_clear_ram(void)
{
    host_reset_session(true);
    ae_cancel();
    xmr_tx_clear(&xtx);
    hw_zeroize(&rx, sizeof(rx));
    proto_rx_init(&rx);
    hw_zeroize(sigs, sizeof(sigs));
    sigs_ready = false;
    nsig = 0;
    v_offset = 0;
    hw_zeroize(&intent, sizeof(intent));
    hw_zeroize(digests, sizeof(digests));
    hw_zeroize(ae_commits, sizeof(ae_commits));
    hw_zeroize(ae_r0s, sizeof(ae_r0s));
    hw_zeroize(&clsag_sig, sizeof(clsag_sig));
    hw_zeroize(clsag_out, sizeof(clsag_out));
    hw_zeroize(&btx, sizeof(btx));
    hw_zeroize(upload, sizeof(upload));
    upload_len = 0;
    hw_zeroize(sol_msg, sizeof(sol_msg));
    sol_len = 0;
    hw_zeroize(sol_path, sizeof(sol_path));
    hw_zeroize(xmr_path, sizeof(xmr_path));
    hw_zeroize(pq_out, sizeof(pq_out));
    pq_out_len = 0;
    hw_zeroize(pq_payload, sizeof(pq_payload));
    pq_payload_len = 0;
    hw_zeroize(pq_sk, sizeof(pq_sk));
    hw_zeroize(pq_ctx, sizeof(pq_ctx));
    hw_zeroize(pq_expected_addr, sizeof(pq_expected_addr));
    hw_zeroize(pq_show_hash, sizeof(pq_show_hash));
    hw_zeroize(&fw_info, sizeof(fw_info));
    hw_zeroize(path, sizeof(path));
    hw_zeroize(address, sizeof(address));
    hw_zeroize(&req, sizeof(req));
    hw_zeroize(&resp, sizeof(resp));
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

bool host_session_active(uint32_t now_ms)
{
    // Only ALREADY-APPROVED multi-packet transfers pause idle auto-lock; unauthenticated
    // fw_staging must never suppress idle auto-lock.
    bool approved_transfer = xmr_ki_left > 0 || xmr_tx_ready || sigs_ready;
    return approved_transfer && (now_ms - session_rx_ms < HOST_SESSION_IDLE_MS) &&
           (now_ms - session_start_ms < HOST_SESSION_MAX_MS);
}

static void respond(uint8_t status, const char *text);
static void begin_response(void);

void host_cancel_pending(const char *reason)
{
    if (pending()) {
        begin_response();
        respond(ST_REJECTED, reason ? reason : "Cancelled on device");
    }
    host_reset_session(true);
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
    hw_zeroize(out, n);
    hw_zeroize(resp.payload, resp.len);
    resp.len = 0;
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

static bool xmr_path_from_req(void)
{
    size_t n;
    return get_path() && bip32_parse_path(path, xmr_path, 3, &n) == 0 && wallet_xmr_path_ok(xmr_path, n);
}

static bool sol_path_from_req(void)
{
    size_t n;
    return get_path() && bip32_parse_path(path, sol_path, 4, &n) == 0 && wallet_sol_path_ok(sol_path, n);
}

// Optional anti-exfil commitments, one per signature: absent is fine, present
// must be exactly n * 32 bytes.
static bool get_ae_n(int n)
{
    uint16_t len;
    const uint8_t *v = proto_tlv_get(&req, T_AE_COMMIT, &len);
    ae = v != NULL;
    if (ae && len != n * 32)
        return false;
    if (ae)
        memcpy(ae_commits, v, len);
    return true;
}

static bool get_ae(void)
{
    return get_ae_n(1);
}

// The key for signature i of the current request.
static int sign_key(int i, uint8_t priv[32], const char **why)
{
    return is_psbt ? wallet_derive_btc_key(btx.in[i].path, WALLET_BTC_DEPTH, priv, why)
                   : wallet_derive_eth_key(path, priv, why);
}

static bool derive_address(const char **why)
{
    uint8_t priv[32];
    bool ok = wallet_derive_eth_key(path, priv, why) == 0 && eth_address(priv, address) == 0;
    hw_zeroize(priv, sizeof(priv));
    return ok;
}

// Which of this wallet's accounts pays or signs. The host picks the path, so
// without this it could swap a burner account for the main one unseen.
static void add_from(uint32_t index, const char *addr)
{
    char s[48];
    size_t n = addr ? strlen(addr) : 0;
    if (n > 10)
        snprintf(s, sizeof(s), "Account %lu (%.6s...%s)", (unsigned long)index, addr, addr + n - 4);
    else
        snprintf(s, sizeof(s), "Account %lu", (unsigned long)index);
    intent_add(&intent, "From", s, 0);
}

// Ethereum-style paths are m/44'/60'/0'/0/i: the account is i.
static void add_eth_from(void)
{
    uint32_t p[BIP32_MAX_DEPTH];
    size_t n;
    if (bip32_parse_path(path, p, BIP32_MAX_DEPTH, &n) || n != 5)
        intent.overflow = 1;  // can't say which account: refuse rather than guess
    else
        add_from(p[4], address);
}

static void reset_sign_modes(void)
{
    is_psbt = false;
    is_sol = false;
    is_xmr_watch = false;
    is_xmr_ki = false;
    is_xmr_tx = false;
    is_pq = false;
    is_fw_update = false;
    ae = false;
}

// Show why a request is refused, answer the host immediately, and keep the
// screen up until the user dismisses it.
static void refuse(const char *why)
{
    if (!why)
        why = "Invalid request";
    if (is_fw_update || fw_staging) {
        hw_fw_stage_abort();
        fw_staging = false;
    }
    reset_sign_modes();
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
    if (wallet_is_test_seed()) {  // simulator/QEMU only (hw_test_seed_allowed): say so on every review
        intent.risk = RISK_DANGER;
        snprintf(intent.warning, sizeof(intent.warning),
                 "PUBLIC TEST SEED (abandon x11 about): anyone can spend from this wallet. Never send real funds to it.");
    }
    if (intent.overflow) {  // something would have been cut or left off the screen
        refuse("Too much to show on the screen in full");
        return;
    }
    v_offset = voff;
    if (!is_psbt)
        nsig = 1;
    signflow_start(disp, &intent, NULL);
    state = H_SIGNING;
}

static void handle_sign_evm(void)
{
    reset_sign_modes();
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
    add_eth_from();
    evm_tx_digest(raw, len, digest);
    review_intent(0);
}

static void handle_sign_hl(void)
{
    reset_sign_modes();
    static const uint8_t allowed[] = {T_PATH, T_HL_KIND, T_HL_MAINNET, T_HL_SIG_CHAIN, T_HL_DEST,
                                      T_HL_AMOUNT, T_HL_TOKEN, T_HL_AGENT, T_HL_AGENT_NAME, T_HL_TIME,
                                      T_HL_WEI, T_HL_FLAG, T_HL_SRC_DEX, T_HL_DST_DEX, T_HL_FROM_SUB, T_AE_COMMIT};
    const char *why = NULL;
    hl_action_t a;
    uint16_t len, klen = 0, mlen = 0, flen = 0;
    memset(&a, 0, sizeof(a));
    const uint8_t *kind = proto_tlv_get(&req, T_HL_KIND, &klen);
    const uint8_t *mainnet = proto_tlv_get(&req, T_HL_MAINNET, &mlen);
    if (!proto_tlv_check(&req, allowed, sizeof(allowed)) || !get_path() || !kind || klen != 1 ||
        *kind > HL_SEND_ASSET || !mainnet || mlen != 1 ||
        !proto_tlv_u64(&req, T_HL_SIG_CHAIN, &a.signature_chain_id) ||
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
    if (proto_tlv_get(&req, T_HL_WEI, &len) && !proto_tlv_u64(&req, T_HL_WEI, &a.wei)) {
        refuse("Malformed wei amount");
        return;
    }
    if (proto_tlv_get(&req, T_HL_SRC_DEX, &len) &&
        !proto_tlv_str(&req, T_HL_SRC_DEX, a.source_dex, sizeof(a.source_dex))) {
        refuse("Malformed sourceDex");
        return;
    }
    if (proto_tlv_get(&req, T_HL_DST_DEX, &len) &&
        !proto_tlv_str(&req, T_HL_DST_DEX, a.destination_dex, sizeof(a.destination_dex))) {
        refuse("Malformed destinationDex");
        return;
    }
    if (proto_tlv_get(&req, T_HL_FROM_SUB, &len) &&
        !proto_tlv_str(&req, T_HL_FROM_SUB, a.from_sub_account, sizeof(a.from_sub_account))) {
        refuse("Malformed fromSubAccount");
        return;
    }
    const uint8_t *flag = proto_tlv_get(&req, T_HL_FLAG, &flen);
    if (flag) {
        if (flen != 1 || *flag > 1) {
            refuse("Malformed flag");
            return;
        }
        a.flag = *flag != 0;
    }
    if ((a.kind == HL_TOKEN_DELEGATE || a.kind == HL_USD_CLASS_TRANSFER) && !flag) {
        refuse("Missing required direction flag");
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
    add_eth_from();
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
    reset_sign_modes();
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
    add_eth_from();
    permit_digest(&p, digest);
    review_intent(27);
}

static void handle_sign_message(void)
{
    reset_sign_modes();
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
    add_eth_from();
    msg_digest(msg, len, digest);
    review_intent(27);
}

static void handle_sign_seaport(void)
{
    reset_sign_modes();
    static const uint8_t allowed[] = {T_PATH, T_RAW, T_AE_COMMIT};
    const char *why = NULL;
    uint16_t len;
    const uint8_t *raw = proto_tlv_get(&req, T_RAW, &len);
    seaport_order_t o;
    uint8_t me[20];
    if (!proto_tlv_check(&req, allowed, sizeof(allowed)) || !get_path() || !raw || !get_ae()) {
        refuse("Malformed request");
        return;
    }
    if (!derive_address(&why)) {
        refuse(why);
        return;
    }
    eth_parse_address(address, me);
    if (seaport_parse_raw(raw, len, &o, &why) != 0) {
        refuse(why);
        return;
    }
    memcpy(o.offerer, me, 20);  // Seaport order is always offered by this account
    if (seaport_intent(&o, me, &intent, &why) != 0) {
        refuse(why);
        return;
    }
    add_eth_from();
    seaport_digest(&o, digest);
    review_intent(27);
}

static void handle_sign_eip712(void)
{
    reset_sign_modes();
    static const uint8_t allowed[] = {T_PATH, T_RAW, T_AE_COMMIT};
    static eip712_generic_t gen_td;
    const char *why = NULL;
    uint16_t len;
    const uint8_t *raw = proto_tlv_get(&req, T_RAW, &len);
    if (!proto_tlv_check(&req, allowed, sizeof(allowed)) || !get_path() || !raw || !get_ae()) {
        refuse("Malformed request");
        return;
    }
    if (!derive_address(&why)) {
        refuse(why);
        return;
    }
    uint8_t me[20];
    eth_parse_address(address, me);
    if (eip712_gen_parse(raw, len, me, &gen_td, &why) != 0) {
        hw_zeroize(&gen_td, sizeof(gen_td));
        refuse(why);
        return;
    }
    if (eip712_gen_intent(&gen_td, &intent, &why) != 0) {
        hw_zeroize(&gen_td, sizeof(gen_td));
        refuse(why);
        return;
    }
    add_eth_from();
    eip712_gen_digest(&gen_td, digest);
    hw_zeroize(&gen_td, sizeof(gen_td));
    review_intent(27);
}

// A Bitcoin receive/change address (m/84'/...), shown or returned like an ETH one.
static bool btc_address(const char **why, uint8_t pub_out[33], size_t *pub_len)
{
    uint32_t p[BIP32_MAX_DEPTH];
    size_t n;
    uint8_t pub[33], h160[20], internal[32], output[32];
    if (pub_len)
        *pub_len = 0;
    bool ok = bip32_parse_path(path, p, BIP32_MAX_DEPTH, &n) == 0 && wallet_btc_path_ok(p, n);
    const char *hrp = ok && (p[1] & ~BIP32_HARDENED) ? "tb" : "bc";
    if (ok && p[0] == (44 | BIP32_HARDENED)) {  // Dogecoin: base58check P2PKH, "D..."
        uint8_t payload[21] = {0x1e};
        ok = wallet_btc_pubkey(p, n, pub, h160) == 0;
        memcpy(payload + 1, h160, 20);
        ok = ok && base58check_encode(payload, sizeof(payload), address, sizeof(address)) == 0;
        if (ok && pub_out && pub_len) {
            memcpy(pub_out, pub, 33);
            *pub_len = 33;
        }
    } else if (ok && p[0] == (86 | BIP32_HARDENED)) {  // Taproot: bech32m of the tweaked output key
        ok = wallet_btc_taproot_keys(p, n, internal, output) == 0 &&
             segwit_addr_encode(address, sizeof(address), hrp, 1, output, 32) == 0;
        if (ok && pub_out && pub_len) {
            memcpy(pub_out, output, 32);
            *pub_len = 32;
        }
    } else if (ok) {  // native SegWit: bech32 of HASH160(pubkey)
        ok = wallet_btc_pubkey(p, n, pub, h160) == 0 && segwit_addr_encode(address, sizeof(address), hrp, 0, h160, 20) == 0;
        if (ok && pub_out && pub_len) {
            memcpy(pub_out, pub, 33);
            *pub_len = 33;
        }
    }
    if (!ok)
        *why = "Only m/84'|86'/0'|1'/a'/0|1/i (Bitcoin) or m/44'/3'/a'/0|1/i (Dogecoin) paths";
    return ok;
}

// Address checks for every chain: the public test seed is called out on all of them.
static uint32_t show_addr_since;
static bool show_addr_released;
static int show_addr_page;
static int show_addr_pages;
#define SHOW_ADDR_GUARD_MS 500u

static void draw_show_addr_page(void)
{
    const char *hint = show_addr_pages > 1 ? "< > pages  X no  OK match" : "X no match   OK match";
    show_addr_pages = review_draw_page(disp, &intent, hint, show_addr_page);
    if (show_addr_pages > 1 && show_addr_page == 0)
        review_draw_page(disp, &intent, "< > pages  X no  OK match", show_addr_page);
}

static void show_address_screen(void)
{
    show_addr_since = hw_millis();
    show_addr_released = false;
    show_addr_page = 0;
    show_addr_pages = 1;
    if (wallet_is_test_seed())
        intent_add(&intent, "Seed (PUBLIC test seed)", "anyone can spend from it: never send funds", 0);
    if (intent.overflow) {
        pq_show_addr = false;
        begin_response();
        respond(ST_REFUSED, "Address details did not fit on screen");
        state = H_IDLE;
        return;
    }
    draw_show_addr_page();
    state = H_SHOW_ADDRESS;
}

static void handle_address(bool show)
{
    static const uint8_t allowed[] = {T_PATH};
    const char *why = "Malformed request";
    begin_response();
    uint32_t dp[BIP32_MAX_DEPTH];
    size_t dn = 0;
    bool has_path = get_path() && bip32_parse_path(path, dp, BIP32_MAX_DEPTH, &dn) == 0;
    bool xmr = has_path && dn >= 2 && dp[0] == (44u | BIP32_HARDENED) && dp[1] == (128u | BIP32_HARDENED);
    if (xmr) {
        static const uint8_t allowed_xmr[] = {T_PATH, T_XMR_SUB};
        uint8_t sub[8] = {0};
        uint16_t sl = 0;
        const uint8_t *sv = proto_tlv_get(&req, T_XMR_SUB, &sl);
        if (sv && sl == 8)
            memcpy(sub, sv, 8);
        uint32_t major = (uint32_t)sub[0] | (uint32_t)sub[1] << 8 | (uint32_t)sub[2] << 16 | (uint32_t)sub[3] << 24;
        uint32_t minor = (uint32_t)sub[4] | (uint32_t)sub[5] << 8 | (uint32_t)sub[6] << 16 | (uint32_t)sub[7] << 24;
        if (!proto_tlv_check(&req, allowed_xmr, sizeof(allowed_xmr)) || (sv && sl != 8) || !xmr_path_from_req() ||
            major >= 50u || minor >= 200u ||
            xmr_address(xmr_path, 3, major, minor, address, sizeof(address))) {
            respond(ST_BAD_REQUEST, "Only m/44'/128'/a' Monero accounts (subaddress < 50/200)");
            return;
        }
        if (!show) {
            proto_tlv_add_str(&resp, T_ADDRESS, address);
            respond(ST_OK, NULL);
            return;
        }
        char idx[40];
        snprintf(idx, sizeof(idx), major || minor ? "subaddress %lu/%lu" : "primary address", (unsigned long)major,
                 (unsigned long)minor);
        intent_init(&intent, "MONERO", 0xFF6600, "Verify address");
        intent_add(&intent, "Does your computer show", "exactly this address?", 0);
        intent_add(&intent, "Address", address, 1);
        intent_add(&intent, "Index", idx, 0);
        intent_add(&intent, "Path", path, 0);
        show_address_screen();
        return;
    }
    bool sol = has_path && dn >= 2 && dp[0] == (44u | BIP32_HARDENED) && dp[1] == (501u | BIP32_HARDENED);
    if (sol) {
        uint8_t pub[32];
        if (!proto_tlv_check(&req, allowed, 1) || !sol_path_from_req() || wallet_sol_pubkey(sol_path, 4, pub) ||
            base58_encode(pub, 32, address, sizeof(address))) {
            respond(ST_BAD_REQUEST, "Only m/44'/501'/a'/0' Solana paths");
            return;
        }
        if (!show) {
            proto_tlv_add_str(&resp, T_ADDRESS, address);
            respond(ST_OK, NULL);
            return;
        }
        intent_init(&intent, "SOLANA", 0x9945FF, "Verify address");
        intent_add(&intent, "Does your computer show", "exactly this address?", 0);
        intent_add(&intent, "Address", address, 1);
        intent_add(&intent, "Path", path, 0);
        show_address_screen();
        return;
    }
    bool doge = has_path && dn >= 2 && dp[0] == (44u | BIP32_HARDENED) && dp[1] == (3u | BIP32_HARDENED);
    bool btc = has_path && (doge || (dn >= 1 && (dp[0] == (84u | BIP32_HARDENED) || dp[0] == (86u | BIP32_HARDENED))));
    uint8_t btc_pub[33];
    size_t btc_pub_len = 0;
    if (btc && proto_tlv_check(&req, allowed, 1) && btc_address(&why, btc_pub, &btc_pub_len)) {
        if (!show) {
            proto_tlv_add_str(&resp, T_ADDRESS, address);
            if (btc_pub_len)
                proto_tlv_add(&resp, T_PUBKEY, btc_pub, (uint16_t)btc_pub_len);
            respond(ST_OK, NULL);
            return;
        }
        uint32_t bp[BIP32_MAX_DEPTH];
        size_t bn = 0;
        bool test = !doge && bip32_parse_path(path, bp, BIP32_MAX_DEPTH, &bn) == 0 && bn >= 2 &&
                    bp[1] == (1u | BIP32_HARDENED);
        intent_init(&intent, doge ? "DOGECOIN" : test ? "BITCOIN TESTNET" : "BITCOIN",
                    doge ? 0xC2A633 : test ? 0x9BE1A0 : 0xF7931A, "Verify address");
        intent_add(&intent, "Does your computer show", "exactly this address?", 0);
        intent_add(&intent, "Address", address, 1);
        intent_add(&intent, "Path", path, 0);
        show_address_screen();
        return;
    }
    if (btc || !proto_tlv_check(&req, allowed, 1) || !get_path() || !derive_address(&why)) {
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
    show_address_screen();
}

// ---- Bitcoin ----
static void handle_upload(void)
{
    static const uint8_t allowed[] = {T_OFFSET, T_DATA};
    uint64_t off;
    uint16_t len;
    const uint8_t *data = proto_tlv_get(&req, T_DATA, &len);
    begin_response();
    if (!proto_tlv_check(&req, allowed, sizeof(allowed)) || !proto_tlv_u64(&req, T_OFFSET, &off) || !data) {
        respond(ST_BAD_REQUEST, "Malformed request");
        return;
    }
    if (off == 0)
        upload_len = 0;
    if (off != upload_len || len > sizeof(upload) - upload_len) {
        bool out_of_order = (off != upload_len);
        upload_len = 0;
        respond(ST_BAD_REQUEST, out_of_order ? "Upload out of order" : "Too large for this device (64 KB)");
        return;
    }
    memcpy(upload + upload_len, data, len);
    upload_len += len;
    respond(ST_OK, NULL);
}

static void handle_sign_psbt(void)
{
    static const uint8_t allowed[] = {T_LEN, T_HASH, T_AE_COMMIT};
    uint64_t len;
    uint8_t want[32], got[32];
    uint32_t fp;
    const char *why = NULL;
    reset_sign_modes();
    if (!proto_tlv_check(&req, allowed, sizeof(allowed)) || !proto_tlv_u64(&req, T_LEN, &len) ||
        !tlv_fixed(T_HASH, want, 32) || len != upload_len) {
        refuse("Malformed request");
        return;
    }
    sha256_Raw(upload, upload_len, got);
    if (memcmp(got, want, 32)) {
        refuse("Upload corrupted (hash mismatch)");
        return;
    }
    if (wallet_fingerprint(&fp) || btc_parse_psbt(upload, upload_len, fp, &btx, &why) ||
        btc_tx_intent(&btx, &intent, &why)) {
        refuse(why ? why : "No seed on this device");
        return;
    }
    if (!get_ae_n((int)btx.nin)) {
        refuse("Malformed anti-exfil commitments");
        return;
    }
    for (size_t i = 0; ae && i < btx.nin; i++)
        if (btx.in[i].kind == BTC_P2TR) {  // no vetted Schnorr sign-to-contract scheme yet
            refuse("Anti-exfil is not available for Taproot inputs yet");
            return;
        }
    uint32_t lo = btx.in[0].path[2], hi = lo;
    for (size_t i = 1; i < btx.nin; i++)
        lo = btx.in[i].path[2] < lo ? btx.in[i].path[2] : lo, hi = btx.in[i].path[2] > hi ? btx.in[i].path[2] : hi;
    if (lo == hi) {
        add_from(lo & ~BIP32_HARDENED, NULL);
    } else {
        char s[40];
        snprintf(s, sizeof(s), "Accounts %lu to %lu", (unsigned long)(lo & ~BIP32_HARDENED), (unsigned long)(hi & ~BIP32_HARDENED));
        intent_add(&intent, "From", s, 0);
    }
    is_psbt = true;
    nsig = (int)btx.nin;
    for (int i = 0; i < nsig; i++)
        btc_sighash(&btx, (size_t)i, digests[i]);
    review_intent(0);
}

static void handle_psbt_sig(void)
{
    static const uint8_t allowed[] = {T_INDEX};
    uint8_t idx;
    begin_response();
    if (!proto_tlv_check(&req, allowed, sizeof(allowed)) || !tlv_fixed(T_INDEX, &idx, 1) || !sigs_ready ||
        idx >= nsig || idx >= (sizeof(btx.in) / sizeof(btx.in[0]))) {
        respond(ST_BAD_REQUEST, sigs_ready ? "Malformed request" : "No signed PSBT");
        return;
    }
    if (!(sigs_fetched_mask & (1u << idx))) {
        sigs_fetched_mask |= (1u << idx);
        session_rx_ms = hw_millis();
    }
    if (btx.in[idx].kind == BTC_P2TR) {  // BIP340: 64 bytes + the sighash type (0 = DEFAULT)
        proto_tlv_add(&resp, T_SIG, sigs[idx], 64);
        proto_tlv_add(&resp, T_V, &btx.in[idx].sighash, 1);
        proto_tlv_add(&resp, T_PUBKEY, btx.in[idx].pubkey + 1, 32);
    } else {
        proto_tlv_add(&resp, T_R, sigs[idx], 32);
        proto_tlv_add(&resp, T_S, sigs[idx] + 32, 32);
        proto_tlv_add(&resp, T_PUBKEY, btx.in[idx].pubkey, 33);
    }
    respond(ST_OK, NULL);
}

static void handle_xpub(void)
{
    static const uint8_t allowed[] = {T_PATH};
    uint32_t p[BIP32_MAX_DEPTH], fp;
    size_t n;
    char xpub[120];
    const char *why = "Only m/84'|86'/0'|1'/a' or m/44'/3'/a' accounts";
    begin_response();
    if (!proto_tlv_check(&req, allowed, sizeof(allowed)) || !get_path() || bip32_parse_path(path, p, BIP32_MAX_DEPTH, &n) ||
        n != 3 || p[0] < BIP32_HARDENED || p[1] < BIP32_HARDENED || p[2] < BIP32_HARDENED ||
        wallet_btc_xpub(p[0] & ~BIP32_HARDENED, p[1] & ~BIP32_HARDENED, p[2] & ~BIP32_HARDENED, xpub, sizeof(xpub), &why) || wallet_fingerprint(&fp)) {
        respond(ST_BAD_REQUEST, why);
        return;
    }
    uint8_t fpb[4] = {fp >> 24, fp >> 16, fp >> 8, (uint8_t)fp};
    proto_tlv_add_str(&resp, T_XPUB, xpub);
    proto_tlv_add(&resp, T_FINGERPRINT, fpb, 4);
    respond(ST_OK, NULL);
}

// ---- Monero ----
static void handle_xmr_watch_key(void)
{
    static const uint8_t allowed[] = {T_PATH};
    reset_sign_modes();
    if (!proto_tlv_check(&req, allowed, sizeof(allowed)) || !xmr_path_from_req() ||
        xmr_address(xmr_path, 3, 0, 0, address, sizeof(address))) {
        refuse("Only m/44'/128'/a' Monero accounts");
        return;
    }
    char acct[16];
    snprintf(acct, sizeof(acct), "%lu", (unsigned long)(xmr_path[2] & ~BIP32_HARDENED));
    intent_init(&intent, "MONERO", 0xFF6600, "Export view key");
    intent_add(&intent, "Account", acct, 0);
    intent_add(&intent, "Address", address, 1);
    intent_add(&intent, "It can", "see incoming payments, not spend", 0);
    intent.risk = RISK_WARN;
    snprintf(intent.warning, sizeof(intent.warning),
             "Your computer will see every payment to this account, including all its subaddresses. It can't spend.");
    is_xmr_watch = true;
    review_intent(0);
}

// Key image sync: the user approves once for N outputs of one account; then exactly
// N MSG_XMR_KEY_IMAGE requests are answered. Key images reveal which outputs are
// spent, so the host learns when you spend; they can't move funds.
static void handle_xmr_ki_sync(void)
{
    static const uint8_t allowed[] = {T_PATH, T_LEN};
    uint64_t count = 0;
    reset_sign_modes();
    xmr_ki_left = 0;
    if (!proto_tlv_check(&req, allowed, sizeof(allowed)) || !xmr_path_from_req() ||
        !proto_tlv_u64(&req, T_LEN, &count) || count == 0 || count > 100000 ||
        xmr_address(xmr_path, 3, 0, 0, address, sizeof(address))) {
        refuse("Malformed request (Monero accounts are m/44'/128'/a'; 1-100000 outputs)");
        return;
    }
    char acct[16], n[24];
    snprintf(acct, sizeof(acct), "%lu", (unsigned long)(xmr_path[2] & ~BIP32_HARDENED));
    snprintf(n, sizeof(n), "%llu", (unsigned long long)count);
    intent_init(&intent, "MONERO", 0xFF6600, "Sync key images");
    intent_add(&intent, "Account", acct, 0);
    intent_add(&intent, "Outputs", n, 0);
    intent_add(&intent, "It can", "see which are spent, not spend", 0);
    intent.risk = RISK_WARN;
    snprintf(intent.warning, sizeof(intent.warning),
             "Your computer will see when this account's funds are spent. It can't spend.");
    xmr_ki_asked = count;  // armed only when the user approves (finish_signing)
    is_xmr_ki = true;
    review_intent(0);
}

static void handle_xmr_key_image(void)
{
    static const uint8_t allowed[] = {T_XMR_TXPUB, T_XMR_INDEX, T_XMR_OUTKEY, T_XMR_SUB};
    uint8_t R[32], P[32], ki[32], sig[64], sub[8] = {0}, idx[4];
    uint16_t len;
    begin_response();
    if (xmr_ki_left == 0) {
        respond(ST_BAD_REQUEST, "No key image sync was approved");
        return;
    }
    if (!proto_tlv_check(&req, allowed, sizeof(allowed)) || !tlv_fixed(T_XMR_TXPUB, R, 32) ||
        !tlv_fixed(T_XMR_INDEX, idx, 4) || !tlv_fixed(T_XMR_OUTKEY, P, 32) ||
        (proto_tlv_get(&req, T_XMR_SUB, &len) && !tlv_fixed(T_XMR_SUB, sub, 8))) {
        respond(ST_BAD_REQUEST, "Malformed request");
        return;
    }
    xmr_ki_left--;  // every answered request counts, ours or not
    session_rx_ms = hw_millis();
    uint32_t index = (uint32_t)idx[0] | (uint32_t)idx[1] << 8 | (uint32_t)idx[2] << 16 | (uint32_t)idx[3] << 24;
    uint32_t major = (uint32_t)sub[0] | (uint32_t)sub[1] << 8 | (uint32_t)sub[2] << 16 | (uint32_t)sub[3] << 24;
    uint32_t minor = (uint32_t)sub[4] | (uint32_t)sub[5] << 8 | (uint32_t)sub[6] << 16 | (uint32_t)sub[7] << 24;
    if (xmr_key_image(xmr_path, 3, R, index, major, minor, P, ki, sig)) {
        respond(ST_REFUSED, "Not an output of this account");
    } else {
        // Independent post-sign Bellcore check before releasing key-image proof.
        volatile uint32_t chk = xmr_ring1_verify_checked(ki, ki, P, sig);
        if (chk != XMR_CHECK_OK)
            fault_detected();
        if (chk != XMR_CHECK_OK)
            fault_detected();
        proto_tlv_add(&resp, T_XMR_KI, ki, 32);
        proto_tlv_add(&resp, T_SIG, sig, 64);
        respond(ST_OK, NULL);
    }
    if (xmr_ki_left == 0)
        review_draw_result(disp, true, "Key images sent to your computer.");
}

// Monero transfer: the request was uploaded with MSG_UPLOAD (format: monero_tx.c).
static void handle_xmr_tx_sign(void)
{
    static const uint8_t allowed[] = {T_PATH, T_LEN, T_HASH};
    uint64_t len;
    uint8_t want[32], got[32];
    const char *why = NULL;
    reset_sign_modes();
    if (!proto_tlv_check(&req, allowed, sizeof(allowed)) || !xmr_path_from_req() || !proto_tlv_u64(&req, T_LEN, &len) ||
        !tlv_fixed(T_HASH, want, 32) || len != upload_len) {
        refuse("Malformed request");
        return;
    }
    sha256_Raw(upload, upload_len, got);
    if (memcmp(got, want, 32)) {
        refuse("Upload corrupted (hash mismatch)");
        return;
    }
    // Parse public structure & fee guard ONLY before approval (zero private-key access
    // until user approves in finish_signing -> closes coinbase/subaddress ownership oracle!).
    if (xmr_tx_parse_public(upload, upload_len, xmr_path, &xtx, &intent, &why)) {
        xmr_tx_clear(&xtx);
        refuse(why ? why : "Malformed Monero transaction");
        return;
    }
    add_from(xmr_path[2] & ~BIP32_HARDENED, NULL);
    is_xmr_tx = true;
    review_intent(0);
}

static void handle_xmr_tx_part(void)
{
    static const uint8_t allowed[] = {T_XMR_PART, T_INDEX};
    uint8_t part = 0xff, idx = 0;
    uint16_t len;
    begin_response();
    if (!xmr_tx_ready) {
        respond(ST_BAD_REQUEST, "No approved Monero transaction");
        return;
    }
    if (!proto_tlv_check(&req, allowed, sizeof(allowed)) || !tlv_fixed(T_XMR_PART, &part, 1) ||
        (proto_tlv_get(&req, T_INDEX, &len) && !tlv_fixed(T_INDEX, &idx, 1))) {
        respond(ST_BAD_REQUEST, "Malformed request");
        return;
    }
    if (part == 0) {
        proto_tlv_add(&resp, T_XMR_TXPUB, xtx.R, 32);
        proto_tlv_add(&resp, T_DATA, xtx.extra, (uint16_t)xtx.extra_len);
    } else if (part == 1 && idx < xtx.n_out) {
        const xmr_out_t *o = &xtx.out[idx];
        proto_tlv_add(&resp, T_XMR_OUTKEY, o->key, 32);
        proto_tlv_add(&resp, T_XMR_VIEWTAG, &o->view_tag, 1);
        proto_tlv_add(&resp, T_XMR_COMMIT, o->commitment, 32);
        proto_tlv_add(&resp, T_XMR_ENC, o->enc_amount, 8);
        proto_tlv_add(&resp, T_XMR_MASK, o->mask, 32);  // reveals this amount's blinding to the host, which knows the amount anyway
    } else if (part == 2 && idx < xtx.n_in) {
        proto_tlv_add(&resp, T_XMR_KI, xtx.in[idx].key_image, 32);
        proto_tlv_add(&resp, T_XMR_PSEUDO, xtx.in[idx].pseudo_out, 32);
    } else {
        respond(ST_BAD_REQUEST, "No such part");
        return;
    }
    session_rx_ms = hw_millis();
    respond(ST_OK, NULL);
}

static void handle_xmr_tx_bp(void)
{
    static const uint8_t allowed[] = {T_HASH};
    uint8_t h[32];
    begin_response();
    if (!xmr_tx_ready || xtx.have_bp || !proto_tlv_check(&req, allowed, sizeof(allowed)) || !tlv_fixed(T_HASH, h, 32)) {
        respond(ST_BAD_REQUEST, xmr_tx_ready ? "Malformed or repeated request" : "No approved Monero transaction");
        return;
    }
    xmr_tx_set_bp(&xtx, h);
    session_rx_ms = hw_millis();
    respond(ST_OK, NULL);
}

static void handle_xmr_tx_clsag(void)
{
    static const uint8_t allowed[] = {T_INDEX};
    uint8_t idx;
    begin_response();
    if (!xmr_tx_ready || !proto_tlv_check(&req, allowed, sizeof(allowed)) || !tlv_fixed(T_INDEX, &idx, 1)) {
        respond(ST_BAD_REQUEST, xmr_tx_ready ? "Malformed request" : "No approved Monero transaction");
        return;
    }
    if (xmr_tx_clsag(&xtx, idx, &clsag_sig)) {
        respond(ST_REFUSED, "Can't sign that input (range proof hash missing, or already signed)");
        return;
    }
    // Independent post-sign Bellcore check before releasing CLSAG signature.
    volatile uint32_t chk =
        xmr_clsag_verify_checked(xtx.prehash, XMR_RING, xtx.in[idx].P, xtx.in[idx].C, xtx.in[idx].pseudo_out, &clsag_sig);
    if (chk != XMR_CHECK_OK)
        fault_detected();
    if (chk != XMR_CHECK_OK)
        fault_detected();
    memcpy(clsag_out, clsag_sig.s, 16 * 32);
    memcpy(clsag_out + 512, clsag_sig.c1, 32);
    memcpy(clsag_out + 544, clsag_sig.D, 32);
    proto_tlv_add(&resp, T_DATA, clsag_out, sizeof(clsag_out));
    hw_zeroize(&clsag_sig, sizeof(clsag_sig));
    hw_zeroize(clsag_out, sizeof(clsag_out));
    session_rx_ms = hw_millis();
    respond(ST_OK, NULL);
    bool all = true;
    for (size_t i = 0; i < xtx.n_in; i++)
        all &= xtx.signed_in[i];
    if (all) {
        xmr_tx_ready = false;
        xmr_tx_clear(&xtx);
        review_draw_result(disp, true, "Signed. Your computer broadcasts it.");
    }
}

// ---- Solana ----
static void handle_sign_sol(void)
{
    static const uint8_t allowed[] = {T_PATH, T_RAW, T_SOL_OWNERS};
    uint8_t pub[32];
    uint16_t len, olen = 0;
    const char *why = NULL;
    const uint8_t *raw = proto_tlv_get(&req, T_RAW, &len);
    const uint8_t *owners = proto_tlv_get(&req, T_SOL_OWNERS, &olen);
    reset_sign_modes();
    if (!proto_tlv_check(&req, allowed, sizeof(allowed)) || !raw || !sol_path_from_req() || olen % 32 || olen > 8 * 32) {
        refuse("Malformed request (Solana paths are m/44'/501'/a'/0')");
        return;
    }
    if (wallet_sol_pubkey(sol_path, 4, pub) || sol_message_intent(raw, len, pub, owners, olen / 32, &intent, &why)) {
        refuse(why ? why : "No seed on this device");
        return;
    }
    char me[48];
    base58_encode(pub, 32, me, sizeof(me));
    add_from(sol_path[2] & ~BIP32_HARDENED, me);
    memcpy(sol_msg, raw, len);
    sol_len = len;
    is_sol = true;
    review_intent(0);
}

// ---- Post-Quantum (NIST FIPS 204 ML-DSA-65 & FIPS 205 SLH-DSA-128s) ----

static void add_u64(uint8_t tag, uint64_t v)
{
    uint8_t b[8];
    for (int i = 0; i < 8; i++)
        b[i] = (uint8_t)(v >> (8 * i));
    proto_tlv_add(&resp, tag, b, 8);
}

static void handle_download(void)
{
    static const uint8_t allowed[] = {T_OFFSET, T_LEN};
    uint64_t off = 0, want = 0;
    begin_response();
    if (!proto_tlv_check(&req, allowed, sizeof(allowed)) || !proto_tlv_u64(&req, T_OFFSET, &off) ||
        !proto_tlv_u64(&req, T_LEN, &want)) {
        respond(ST_BAD_REQUEST, "Malformed download request");
        return;
    }
    if (pq_out_len == 0) {
        respond(ST_BAD_REQUEST, "Nothing staged for download");
        return;
    }
    if (off >= pq_out_len || want == 0 || want > 960) {
        respond(ST_BAD_REQUEST, "Download range out of bounds");
        return;
    }
    size_t avail = pq_out_len - (size_t)off;
    size_t n = (size_t)want < avail ? (size_t)want : avail;
    proto_tlv_add(&resp, T_DATA, pq_out + off, (uint16_t)n);
    respond(ST_OK, NULL);
}

static void handle_pq_address(bool show)
{
    static const uint8_t allowed[] = {T_PATH};
    const char *why = NULL;
    size_t pk_len = 0;
    uint8_t khash[32];
    pq_alg_t alg = 0;
    pq_out_len = 0;
    pq_show_addr = false;
    begin_response();
    if (!proto_tlv_check(&req, allowed, sizeof(allowed)) || !get_path()) {
        respond(ST_BAD_REQUEST, "Malformed PQ address request");
        return;
    }
    if (pq_derive_keypair(path, &alg, pq_out, sizeof(pq_out), &pk_len, NULL, 0, NULL, address, sizeof(address), khash,
                          &why) != 0) {
        hw_zeroize(pq_out, sizeof(pq_out));
        respond(ST_REFUSED, why ? why : "PQ key derivation failed");
        return;
    }
    pq_alg = alg;
    pq_out_len = pk_len;
    if (!show) {
        proto_tlv_add_str(&resp, T_ADDRESS, address);
        proto_tlv_add(&resp, T_HASH, khash, 32);
        add_u64(T_LEN, pk_len);
        proto_tlv_add_u8(&resp, T_PQ_ALG, (uint8_t)alg);
        respond(ST_OK, NULL);
        return;
    }
    memcpy(pq_show_hash, khash, 32);
    pq_show_addr = true;
    char badge[32];
    snprintf(badge, sizeof(badge), "PQ %s", pq_alg_name(alg));
    intent_init(&intent, badge, 0x00D4FF, "Verify PQ Address");
    intent_add(&intent, "Address", address, 1);
    intent_add(&intent, "Path", path, 0);
    intent_add(&intent, "Scheme", pq_alg_name(alg), 0);
    show_address_screen();
}

static void handle_pq_sign(void)
{
    static const uint8_t allowed[] = {
        T_PATH, T_PQ_KIND, T_MSG, T_RAW, T_PQ_CHAIN, T_PQ_VAULT, T_PQ_TO, T_PQ_ASSET, T_PQ_AMOUNT,
        T_PQ_NONCE,
    };
    const char *why = NULL;
    pq_out_len = 0;
    pq_expected_addr[0] = 0;
    reset_sign_modes();
    if (!proto_tlv_check(&req, allowed, sizeof(allowed)) || !get_path()) {
        refuse("Malformed PQ sign request");
        return;
    }
    uint16_t klen = 0;
    const uint8_t *kp = proto_tlv_get(&req, T_PQ_KIND, &klen);
    if (!kp || klen != 1) {
        refuse("Missing PQ signing kind");
        return;
    }
    pq_alg_t alg = 0;
    if (!pq_path_parse(path, &alg, NULL, NULL, &why)) {
        refuse(why);
        return;
    }
    if (!wallet_has_seed()) {
        refuse("No seed on this device");
        return;
    }

    // Derive signing PQ address BEFORE review so the user always sees and confirms which key signs.
    if (pq_derive_keypair(path, &alg, NULL, 0, NULL, NULL, 0, NULL, pq_expected_addr, sizeof(pq_expected_addr), NULL,
                          &why) != 0) {
        refuse(why ? why : "PQ key derivation failed");
        return;
    }

    char chain[32] = {0}, vault[96] = {0}, to[96] = {0}, asset[24] = {0}, amount[40] = {0};
    uint64_t nonce = 0;
    uint16_t mlen = 0;
    const uint8_t *msg_ptr = NULL;

    pq_request_t preq;
    memset(&preq, 0, sizeof(preq));
    preq.alg = alg;
    preq.kind = (pq_intent_kind_t)kp[0];
    preq.path = path;
    preq.signer_addr = pq_expected_addr;

    if (preq.kind == PQ_INTENT_MESSAGE) {
        static const uint8_t msg_allowed[] = {T_PATH, T_PQ_KIND, T_MSG};
        if (!proto_tlv_check(&req, msg_allowed, sizeof(msg_allowed))) {
            pq_expected_addr[0] = 0;
            refuse("Unexpected fields in PQ message request");
            return;
        }
        msg_ptr = proto_tlv_get(&req, T_MSG, &mlen);
        preq.msg = msg_ptr;
        preq.msg_len = mlen;
    } else if (preq.kind == PQ_INTENT_VAULT_TX) {
        static const uint8_t vault_allowed[] = {T_PATH, T_PQ_KIND, T_PQ_CHAIN, T_PQ_VAULT,
                                                T_PQ_TO, T_PQ_ASSET, T_PQ_AMOUNT, T_PQ_NONCE};
        if (!proto_tlv_check(&req, vault_allowed, sizeof(vault_allowed)) ||
            !proto_tlv_str(&req, T_PQ_CHAIN, chain, sizeof(chain)) ||
            !proto_tlv_str(&req, T_PQ_VAULT, vault, sizeof(vault)) ||
            !proto_tlv_str(&req, T_PQ_TO, to, sizeof(to)) ||
            !proto_tlv_str(&req, T_PQ_ASSET, asset, sizeof(asset)) ||
            !proto_tlv_str(&req, T_PQ_AMOUNT, amount, sizeof(amount)) ||
            !proto_tlv_u64(&req, T_PQ_NONCE, &nonce)) {
            pq_expected_addr[0] = 0;
            refuse("Missing or unexpected PQ vault transfer fields");
            return;
        }
        preq.chain = chain;
        preq.vault = vault;
        preq.to = to;
        preq.asset = asset;
        preq.amount = amount;
        preq.nonce = nonce;
    } else if (preq.kind == PQ_INTENT_FW_RELEASE) {
        static const uint8_t fw_allowed[] = {T_PATH, T_PQ_KIND, T_RAW};
        if (!proto_tlv_check(&req, fw_allowed, sizeof(fw_allowed))) {
            pq_expected_addr[0] = 0;
            refuse("Unexpected fields in PQ firmware release request");
            return;
        }
        msg_ptr = proto_tlv_get(&req, T_RAW, &mlen);
        preq.msg = msg_ptr;
        preq.msg_len = mlen;
    }

    const char *ctx = NULL;
    if (pq_build_intent(&preq, &intent, pq_payload, sizeof(pq_payload), &pq_payload_len, &ctx, &why) != 0) {
        pq_expected_addr[0] = 0;
        refuse(why ? why : "Refused PQ request");
        return;
    }
    snprintf(pq_ctx, sizeof(pq_ctx), "%s", ctx);
    pq_alg = alg;
    is_pq = true;
    review_intent(0);
}

static void fmt_hex_prefix(const uint8_t *src, size_t nbytes, char *out, size_t cap)
{
    static const char H[] = "0123456789abcdef";
    size_t i = 0;
    for (; i < nbytes && i * 2 + 2 < cap; i++) {
        out[i * 2] = H[src[i] >> 4];
        out[i * 2 + 1] = H[src[i] & 0x0Fu];
    }
    out[i * 2] = '\0';
}

static void handle_fw_upload(void)
{
    static const uint8_t allowed[] = {T_OFFSET, T_DATA};
    uint64_t off = 0;
    uint16_t len = 0;
    const uint8_t *data = proto_tlv_get(&req, T_DATA, &len);
    begin_response();
    if (!hw_fw_update_supported()) {
        respond(ST_REFUSED, "Firmware updates require the signed bootloader");
        return;
    }
    if (!proto_tlv_check(&req, allowed, sizeof(allowed)) || !proto_tlv_u64(&req, T_OFFSET, &off) || !data ||
        len == 0 || off > UINT32_MAX) {
        respond(ST_BAD_REQUEST, "Malformed firmware upload chunk");
        return;
    }
    if (off == 0) {
        int brc = hw_fw_stage_begin();
        if (brc != 0) {
            fw_staging = false;
            respond(ST_REFUSED,
                    brc == -2 ? "Too many update attempts; reboot to retry" : "Could not prepare firmware staging slot");
            return;
        }
        fw_staging = true;
        session_start_ms = session_rx_ms = hw_millis();
    }
    if (!fw_staging) {
        // Reject immediately without touching staging flash (prevents unauthenticated flash-wear DoS).
        respond(ST_BAD_REQUEST, "No firmware upload in progress");
        return;
    }
    if (hw_fw_stage_write((uint32_t)off, data, len) != 0) {
        hw_fw_stage_abort();
        fw_staging = false;
        respond(ST_BAD_REQUEST, "Firmware upload out of order or too large");
        return;
    }
    respond(ST_OK, NULL);
}

static void handle_fw_commit(void)
{
    static const uint8_t allowed[] = {T_LEN, T_HASH};
    uint64_t len = 0;
    uint8_t want[32];
    const char *why = NULL;
    bool was_staging = fw_staging;
    reset_sign_modes();
    if (!hw_fw_update_supported()) {
        refuse("Firmware updates require the signed bootloader");
        return;
    }
    if (!was_staging) {
        refuse("No firmware upload in progress");
        return;
    }
    if (!proto_tlv_check(&req, allowed, sizeof(allowed)) || !proto_tlv_u64(&req, T_LEN, &len) ||
        !tlv_fixed(T_HASH, want, 32) || len > UINT32_MAX) {
        hw_fw_stage_abort();
        fw_staging = false;
        refuse("Malformed firmware commit request");
        return;
    }
    if (hw_fw_stage_verify((uint32_t)len, want, &fw_info, &why) != 0) {
        hw_fw_stage_abort();
        fw_staging = false;
        refuse(why ? why : "Firmware verification failed");
        return;
    }
    char ver_str[44], sz_str[24], commit_str[20], hash_str[20], signers[32];
    unsigned nmaj = (unsigned)(fw_info.version >> 16);
    unsigned nmin = (unsigned)((fw_info.version >> 8) & 0xFFu);
    unsigned npat = (unsigned)(fw_info.version & 0xFFu);
    if (fw_info.current_version > 0) {
        unsigned cmaj = (unsigned)(fw_info.current_version >> 16);
        unsigned cmin = (unsigned)((fw_info.current_version >> 8) & 0xFFu);
        unsigned cpat = (unsigned)(fw_info.current_version & 0xFFu);
        snprintf(ver_str, sizeof(ver_str), "v%u.%u.%u -> v%u.%u.%u", cmaj, cmin, cpat, nmaj, nmin, npat);
    } else {
        snprintf(ver_str, sizeof(ver_str), "v%u.%u.%u", nmaj, nmin, npat);
    }
    snprintf(sz_str, sizeof(sz_str), "%lu KB", (unsigned long)((fw_info.payload_size + 1023u) / 1024u));
    fmt_hex_prefix(fw_info.build_id, 8, commit_str, sizeof(commit_str));
    fmt_hex_prefix(fw_info.payload_hash, 8, hash_str, sizeof(hash_str));
    snprintf(signers, sizeof(signers), "%s%s%s(2-of-3 PQ)",
             (fw_info.sig_mask & 1u) ? "#0 " : "",
             (fw_info.sig_mask & 2u) ? "#1 " : "",
             (fw_info.sig_mask & 4u) ? "#2 " : "");

    intent_init(&intent, "FIRMWARE", 0xFF4040, "Update firmware");
    intent_add(&intent, "Version", ver_str, 0);
    intent_add(&intent, "Size", sz_str, 0);
    intent_add(&intent, "Commit", commit_str, 0);
    intent_add(&intent, "SHA-256", hash_str, 0);
    intent_add(&intent, "Signers", signers, 0);
    intent.risk = RISK_DANGER;
    snprintf(intent.warning, sizeof(intent.warning),
             "Install 2-of-3 PQ-signed firmware and reboot. Hold OK 3s to confirm.");
    is_fw_update = true;
    review_intent(0);
}

static void handle_ae_reveal(void);

static void handle(void)
{
    if (req.type != MSG_DOWNLOAD) {
        is_pq = false;
        pq_show_addr = false;
    }
    if (req.type != MSG_XMR_KEY_IMAGE)
        xmr_ki_left = 0;  // anything else ends a key image sync
    if (req.type != MSG_XMR_TX_PART && req.type != MSG_XMR_TX_BP && req.type != MSG_XMR_TX_CLSAG && xmr_tx_ready) {
        xmr_tx_ready = false;  // anything else (e.g. a new upload) ends a Monero transfer
        xmr_tx_clear(&xtx);
    }
    if (req.type != MSG_FW_UPLOAD && req.type != MSG_FW_COMMIT && fw_staging) {
        hw_fw_stage_abort();
        fw_staging = false;
    }
    switch (req.type) {
    case MSG_INFO: {
        char text[256];
        if (!se_is_simulated(0)) {
            char se_diag[192];
            (void)se_selftest_ro(se_diag, sizeof(se_diag));
            snprintf(text, sizeof(text), "%s on %s, %s [%s]", FW_VERSION, hw_port_name(), wallet_status(), se_diag);
        } else {
            snprintf(text, sizeof(text), "%s on %s, %s", FW_VERSION, hw_port_name(), wallet_status());
        }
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
    case MSG_SIGN_SEAPORT: handle_sign_seaport(); break;
    case MSG_SIGN_EIP712: handle_sign_eip712(); break;
    case MSG_UPLOAD: handle_upload(); break;
    case MSG_SIGN_PSBT: handle_sign_psbt(); break;
    case MSG_PSBT_SIG: handle_psbt_sig(); break;
    case MSG_GET_XPUB: handle_xpub(); break;
    case MSG_DOWNLOAD: handle_download(); break;
    case MSG_PQ_GET_PUBKEY: handle_pq_address(false); break;
    case MSG_PQ_SHOW_ADDRESS: handle_pq_address(true); break;
    case MSG_PQ_SIGN: handle_pq_sign(); break;
    case MSG_SIGN_SOL: handle_sign_sol(); break;
    case MSG_XMR_WATCH_KEY: handle_xmr_watch_key(); break;
    case MSG_XMR_KI_SYNC: handle_xmr_ki_sync(); break;
    case MSG_XMR_KEY_IMAGE: handle_xmr_key_image(); break;
    case MSG_XMR_TX_SIGN: handle_xmr_tx_sign(); break;
    case MSG_XMR_TX_PART: handle_xmr_tx_part(); break;
    case MSG_XMR_TX_BP: handle_xmr_tx_bp(); break;
    case MSG_XMR_TX_CLSAG: handle_xmr_tx_clsag(); break;
    case MSG_FW_UPLOAD: handle_fw_upload(); break;
    case MSG_FW_COMMIT: handle_fw_commit(); break;
    default:
        begin_response();
        respond(ST_BAD_REQUEST, "Unknown request type");
    }
}

// Right before a key is used to sign: approval must be real twice over, the
// returned value and signflow's latch, each re-read. One glitch can't fake both.
#define REQUIRE_APPROVED(res)                                 \
    do {                                                      \
        if (fh(res) != FLOW_APPROVED)                         \
            fault_detected();                                 \
        if (fh(signflow_approval()) != FLOW_APPROVED)         \
            fault_detected();                                 \
    } while (0)

static bool send_signature(const uint8_t r[32], const uint8_t s[32], int recid)
{
    if (policy_record(&intent) != 0) {
        begin_response();
        respond(ST_REFUSED, "Could not save agent approval record");
        return false;
    }
    uint8_t v = (uint8_t)(recid + v_offset);
    proto_tlv_add(&resp, T_R, r, 32);
    proto_tlv_add(&resp, T_S, s, 32);
    proto_tlv_add(&resp, T_V, &v, 1);
    respond(ST_OK, NULL);
    return true;
}

static void ae_cancel(void)
{
    hw_zeroize(ae_commits, sizeof(ae_commits));
    hw_zeroize(digests, sizeof(digests));
    ae = false;
    ae_armed = 0;
    signflow_clear_approval();
}

// Anti-exfil step 2: the host reveals its data (one per signature); each must
// match its commitment. Single signatures come back now; PSBT ones via MSG_PSBT_SIG.
static void handle_ae_reveal(void)
{
    static const uint8_t allowed[] = {T_AE_DATA};
    uint8_t commit[32], priv[32], r[32], s[32];
    int recid = 0;
    uint16_t len;
    const char *why = NULL;
    begin_response();
    if (state != H_AE_WAIT) {
        respond(ST_BAD_REQUEST, "Nothing is waiting to be signed");
        return;
    }
    if (hw_millis() - ae_since > AE_TIMEOUT_MS) {
        respond(ST_REFUSED, "Signing session timed out");
        ae_cancel();
        review_draw_result(disp, false, "Timed out. Nothing was signed.");
        state = H_RESULT;
        return;
    }
    state = H_IDLE;
    const uint8_t *data = proto_tlv_get(&req, T_AE_DATA, &len);
    if (!proto_tlv_check(&req, allowed, sizeof(allowed)) || !data || len != nsig * 32) {
        respond(ST_BAD_REQUEST, "Malformed request");
        ae_cancel();
        review_draw_result(disp, false, "Nothing was signed.");
        state = H_RESULT;
        return;
    }
    if (fh(ae_armed) != AE_ARMED || fh(~ae_armed) != ~AE_ARMED)
        fault_detected();
    REQUIRE_APPROVED(signflow_approval());  // independent latch + ae_armed guard against single-glitch bypass
    bool ok = true;
    for (int i = 0; ok && i < nsig; i++) {
        secp_ae_host_commit(data + 32 * i, commit);
        if (memcmp(commit, ae_commits[i], 32)) {
            why = "Host data does not match its commitment";
            ok = false;
        } else {
            ok = sign_key(i, priv, &why) == 0 && secp_ae_sign(digests[i], priv, data + 32 * i, r, s, &recid) == 0;
            if (ok) {
                memcpy(sigs[i], r, 32);
                memcpy(sigs[i] + 32, s, 32);
            }
        }
    }
    hw_zeroize(priv, sizeof(priv));
    bool released = false;
    if (ok && !is_psbt) {
        ok = send_signature(r, s, recid);
        released = ok;
    } else if (ok) {
        sigs_ready = true;
        sigs_fetched_mask = 0;
        session_start_ms = session_rx_ms = hw_millis();
        respond(ST_OK, NULL);
        released = true;
    } else {
        hw_zeroize(sigs, sizeof(sigs));
        respond(ST_REFUSED, why ? why : "Signing failed");
    }
    ae_cancel();
    reset_sign_modes();
    review_draw_result(disp, released, released ? "Signature sent to your computer." : "Signature was not released.");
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
    if (res != FLOW_APPROVED && is_xmr_tx)
        xmr_tx_clear(&xtx);  // rejected: forget the request
    if (res != FLOW_APPROVED && is_fw_update) {
        hw_fw_stage_abort();
        fw_staging = false;
    }
    if (res == FLOW_APPROVED && is_fw_update) {
        REQUIRE_APPROVED(res);
        fw_staging = false;
        if (hw_fw_stage_commit(&fw_info) == 0) {
            respond(ST_OK, "Update committed; rebooting");
            reset_sign_modes();
            review_draw_result(disp, true, "Installing firmware & rebooting...");
            hw_fw_reboot();
            return;
        }
        hw_fw_stage_abort();
        respond(ST_REFUSED, "Could not commit firmware update");
        res = FLOW_REJECTED;
    } else if (res == FLOW_APPROVED && is_xmr_ki) {
        REQUIRE_APPROVED(res);
        xmr_ki_left = xmr_ki_asked;  // the session opens only here
        session_start_ms = session_rx_ms = hw_millis();
        respond(ST_OK, NULL);
        snprintf(detail, sizeof(detail), "Sending key images...");
    } else if (res == FLOW_APPROVED && is_xmr_tx) {
        REQUIRE_APPROVED(res);
        const char *why = NULL;
        if (xmr_tx_verify_inputs(&xtx, xmr_path, &why) == 0 && xmr_tx_build(&xtx) == 0) {
            xmr_tx_ready = true;
            session_start_ms = session_rx_ms = hw_millis();
            respond(ST_OK, NULL);
            snprintf(detail, sizeof(detail), "Building the transaction with your computer...");
        } else {
            xmr_tx_clear(&xtx);
            respond(ST_REFUSED, why ? why : "Could not build the transaction");
            res = FLOW_REJECTED;
        }
    } else if (res == FLOW_APPROVED && is_xmr_watch) {
        REQUIRE_APPROVED(res);
        uint8_t view[32];
        if (xmr_view_key(xmr_path, 3, view) == 0 && xmr_address(xmr_path, 3, 0, 0, address, sizeof(address)) == 0) {
            proto_tlv_add(&resp, T_XMR_VIEW, view, 32);
            proto_tlv_add_str(&resp, T_ADDRESS, address);
            respond(ST_OK, NULL);
            snprintf(detail, sizeof(detail), "View key sent to your computer.");
        } else {
            respond(ST_REFUSED, "Key derivation failed");
            res = FLOW_REJECTED;
        }
        hw_zeroize(view, sizeof(view));
    } else if (res == FLOW_APPROVED && is_pq) {
        REQUIRE_APPROVED(res);
        static uint8_t pq_pk[PQ_MAX_PK_BYTES];
        size_t pk_len = 0, sk_len = 0, sig_len = 0;
        pq_alg_t alg = 0;
        const char *why = NULL;
        if (pq_derive_keypair(path, &alg, pq_pk, sizeof(pq_pk), &pk_len, pq_sk, sizeof(pq_sk), &sk_len, address,
                              sizeof(address), NULL, &why) == 0 &&
            pq_expected_addr[0] && strcmp(address, pq_expected_addr) == 0 &&
            pq_sign(alg, pq_out, &sig_len, pq_payload, pq_payload_len, (const uint8_t *)pq_ctx, strlen(pq_ctx), pq_sk,
                    NULL) == 0) {
            // Post-sign self-verification (twice, Hamming-distant sentinel): stops Bellcore fault attacks.
            volatile uint32_t pq_chk = pq_verify_checked(alg, pq_out, sig_len, pq_payload, pq_payload_len,
                                                         (const uint8_t *)pq_ctx, strlen(pq_ctx), pq_pk, pk_len);
            if (pq_chk != PQ_CHECK_OK)
                fault_detected();
            if (pq_chk != PQ_CHECK_OK)
                fault_detected();
            uint8_t sig_hash[32];
            sha256_Raw(pq_out, sig_len, sig_hash);
            pq_out_len = sig_len;
            add_u64(T_LEN, sig_len);
            proto_tlv_add(&resp, T_HASH, sig_hash, 32);
            proto_tlv_add_str(&resp, T_ADDRESS, address);
            proto_tlv_add_u8(&resp, T_PQ_ALG, (uint8_t)alg);
            respond(ST_OK, NULL);
            snprintf(detail, sizeof(detail), "%s signature (%zu B) ready.", pq_alg_name(alg), sig_len);
        } else {
            hw_zeroize(pq_out, sizeof(pq_out));
            pq_out_len = 0;
            respond(ST_REFUSED, why ? why : "PQ signing failed");
            res = FLOW_REJECTED;
        }
        hw_zeroize(pq_sk, sizeof(pq_sk));
        hw_zeroize(pq_pk, sizeof(pq_pk));
    } else if (res == FLOW_APPROVED && is_sol) {
        REQUIRE_APPROVED(res);
        uint8_t priv[32], pub[32], sig[64];
        const char *why = NULL;
        if (wallet_derive_sol_key(sol_path, 4, priv, &why) == 0) {
            ed25519_publickey(priv, pub);
            ed25519_sign(sol_msg, sol_len, priv, sig);
            // Verified twice independently against a Hamming-distant sentinel before release:
            // one skipped instruction in signing can make S = h*a, which gives the key away.
            volatile uint32_t sol_chk = sol_verify_checked(sol_msg, sol_len, pub, sig);
            if (sol_chk != SOL_CHECK_OK)
                fault_detected();
            if (sol_chk != SOL_CHECK_OK)
                fault_detected();
            proto_tlv_add(&resp, T_SIG, sig, 64);
            proto_tlv_add(&resp, T_PUBKEY, pub, 32);
            respond(ST_OK, NULL);
            snprintf(detail, sizeof(detail), "Signature sent to your computer.");
        } else {
            respond(ST_REFUSED, why ? why : "Signing failed");
            res = FLOW_REJECTED;
        }
        hw_zeroize(priv, sizeof(priv));
    } else if (res == FLOW_APPROVED && ae) {
        REQUIRE_APPROVED(res);
        // Anti-exfil step 1: commit to our nonces, then wait for the host's data.
        uint8_t priv[32];
        const char *why = NULL;
        bool ok = true;
        for (int i = 0; ok && i < nsig; i++)
            ok = sign_key(i, priv, &why) == 0 && secp_ae_signer_commit(digests[i], priv, ae_commits[i], ae_r0s[i]) == 0;
        hw_zeroize(priv, sizeof(priv));
        if (ok) {
            proto_tlv_add(&resp, T_AE_R0, ae_r0s, (uint16_t)(33 * nsig));
            hw_zeroize(ae_r0s, sizeof(ae_r0s));
            respond(ST_OK, NULL);
            review_draw_result(disp, true, "Finishing with your computer...");
            ae_since = hw_millis();
            ae_armed = AE_ARMED;
            state = H_AE_WAIT;
            return;
        }
        hw_zeroize(ae_r0s, sizeof(ae_r0s));
        respond(ST_REFUSED, why ? why : "Signing failed");
        res = FLOW_REJECTED;
    } else if (res == FLOW_APPROVED && is_psbt) {
        REQUIRE_APPROVED(res);
        uint8_t priv[32];
        const char *why = NULL;
        bool ok = true;
        for (int i = 0; ok && i < nsig; i++) {
            ok = sign_key(i, priv, &why) == 0;
            if (ok && btx.in[i].kind == BTC_P2TR) {
                uint8_t aux[32];
                hw_rng_fill(aux, sizeof(aux));  // BIP340 aux randomness (side-channel hardening)
                ok = secp_taproot_sign(priv, digests[i], aux, sigs[i]) == 0;
                hw_zeroize(aux, sizeof(aux));
            } else if (ok) {
                ok = secp_sign_low_r(digests[i], priv, sigs[i], sigs[i] + 32) == 0;
            }
        }
        hw_zeroize(priv, sizeof(priv));
        if (ok) {
            sigs_ready = true;
            sigs_fetched_mask = 0;
            session_start_ms = session_rx_ms = hw_millis();
            respond(ST_OK, NULL);
            snprintf(detail, sizeof(detail), "Signed %d input%s. Your computer collects the signatures.", nsig,
                     nsig == 1 ? "" : "s");
        } else {
            hw_zeroize(sigs, sizeof(sigs));
            respond(ST_REFUSED, why ? why : "Signing failed");
            res = FLOW_REJECTED;
        }
    } else if (res == FLOW_APPROVED) {
        REQUIRE_APPROVED(res);
        uint8_t priv[32], r[32], s[32];
        int recid = 0;
        const char *why = NULL;
        if (wallet_derive_eth_key(path, priv, &why) == 0 && secp_sign_recoverable(digest, priv, r, s, &recid) == 0) {
            if (send_signature(r, s, recid)) {
                snprintf(detail, sizeof(detail), "Signature sent to your computer.");
            } else {
                res = FLOW_REJECTED;
                snprintf(detail, sizeof(detail), "Signature was not released.");
            }
        } else {
            respond(ST_REFUSED, why ? why : "Signing failed");
            res = FLOW_REJECTED;
        }
        hw_zeroize(priv, sizeof(priv));
    } else {
        respond(ST_REJECTED, "Rejected on device");
    }
    reset_sign_modes();
    signflow_clear_approval();
    review_draw_result(disp, res == FLOW_APPROVED, detail);
    state = H_RESULT;
}

bool host_tick(uint8_t pressed, uint8_t held)
{
    uint8_t buf[64];
    int n = hw_transport_read(buf, sizeof(buf), 0);
    if (n < 0) {
        proto_rx_init(&rx);  // transport/session discontinuity: drop partial frame & cancel pending session state
        host_reset_session(true);
        n = 0;
    }
    for (int i = 0; i < n; i++) {
        proto_frame_t f;
        if (!proto_rx_byte(&rx, buf[i], &f))
            continue;
        if (pending() || blocked) {
            reply_busy(&f);
            continue;
        }
        req = f;
        if (sigs_ready && req.type != MSG_PSBT_SIG) {
            hw_zeroize(sigs, sizeof(sigs));
            sigs_ready = false;
        }
        if (state == H_AE_WAIT && req.type != MSG_AE_REVEAL) {
            ae_cancel();  // abandoned: nothing was signed
            state = H_IDLE;
        }
        handle();
        pressed = 0;  // a button press can't approve the request that just arrived
    }

    if (blocked)
        return false;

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
        if (!(held & BTN_MASK(BTN_APPROVE)))
            show_addr_released = true;
        if (show_addr_pages > 1) {
            if ((pressed & BTN_MASK(BTN_LEFT)) && show_addr_page > 0) {
                show_addr_page--;
                show_addr_since = hw_millis();
                show_addr_released = false;
                draw_show_addr_page();
                return true;
            } else if ((pressed & BTN_MASK(BTN_RIGHT)) && show_addr_page + 1 < show_addr_pages) {
                show_addr_page++;
                show_addr_since = hw_millis();
                show_addr_released = false;
                draw_show_addr_page();
                return true;
            }
        }
        if ((pressed & BTN_MASK(BTN_APPROVE)) && !(pressed & BTN_MASK(BTN_REJECT)) &&
            show_addr_released && show_addr_page + 1 < show_addr_pages &&
            hw_millis() - show_addr_since >= SHOW_ADDR_GUARD_MS) {
            show_addr_page++;
            show_addr_since = hw_millis();
            show_addr_released = false;
            draw_show_addr_page();
            return true;
        }
        if ((pressed & BTN_MASK(BTN_REJECT)) ||
            ((pressed & BTN_MASK(BTN_APPROVE)) && show_addr_released &&
             show_addr_page + 1 >= show_addr_pages &&
             hw_millis() - show_addr_since >= SHOW_ADDR_GUARD_MS)) {
            bool match = (pressed & BTN_MASK(BTN_APPROVE)) && !(pressed & BTN_MASK(BTN_REJECT));
            begin_response();
            proto_tlv_add_str(&resp, T_ADDRESS, address);
            if (pq_show_addr) {
                proto_tlv_add(&resp, T_HASH, pq_show_hash, 32);
                add_u64(T_LEN, pq_out_len);
                proto_tlv_add_u8(&resp, T_PQ_ALG, (uint8_t)pq_alg);
                if (!match) {
                    hw_zeroize(pq_out, sizeof(pq_out));
                    pq_out_len = 0;
                }
                pq_show_addr = false;
            }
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
