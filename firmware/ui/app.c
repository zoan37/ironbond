#include "app.h"

#include <stdio.h>
#include <string.h>

#include "bip32.h"
#include "bip39.h"
#include "buttons.h"
#include "entropy.h"
#include "eth.h"
#include "evm.h"
#include "gfx.h"
#include "hw/hw.h"
#include "host.h"
#include "hyperliquid.h"
#include "review.h"
#include "secp.h"
#include "passflow.h"
#include "policy.h"
#include "pq.h"
#include "restoreflow.h"
#include "keystore.h"
#include "se.h"
#include "security.h"
#include "seedflow.h"
#include "signflow.h"
#include "wallet.h"

static const char ETH_PATH[] = "m/44'/60'/0'/0/0";

// Demo signing requests, decoded and signed for real with the test key. They
// are the same bytes as the reference test vectors (tools/gen_signing_vectors.py).
typedef struct {
    int is_hl;
    const char *evm_hex;  // unsigned type-2 transaction
    hl_action_t hl;
} demo_req_t;

static const demo_req_t demos[] = {
    {1, NULL,
     {.kind = HL_WITHDRAW, .mainnet = true, .signature_chain_id = 0x66eee,
      .destination = "0x7a16ff8270133f063aab6c9977183d9e72835428", .amount = "250.5", .time_or_nonce = 1760536800000ULL}},
    {1, NULL,
     {.kind = HL_APPROVE_AGENT, .mainnet = true, .signature_chain_id = 0x66eee,
      .agent_address = "0xd8da6bf26964af9d7eed9e03e53415d37aa96045", .agent_name = "bot1",
      .time_or_nonce = 1760536800003ULL}},
    {0,
     "02ef01078459682f008506fc23ac0082520894d8da6bf26964af9d7eed9e03e53415d37aa9604587b1a2bc2ec5000080c0",
     {0}},
    // Address poisoning: same first/last characters as the demo recipient above.
    // Approve the ETH send first; then this one is flagged as a lookalike.
    {0, "02ef01088459682f008506fc23ac0082520894d8d000000000000000000000000000000000604587b1a2bc2ec5000080c0", {0}},
    {0,
     "02f86d8221050b830f42408405f5e10082ea6094833589fcd6edb6e08f4c7c32d4f71b54bda0291380b844095ea7b30000000000000000"
     "00000000000000000022d473030f116ddee9f6b43ac78ba3ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
     "ffc0",
     {0}},
    {0,
     "02f86e010a843b9aca008504a817c800830493e0943fc91a3afd70395cd496c647d5a6cc9d4b2b7fad80b8443593564c00000000000000"
     "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
     "0000c0",
     {0}},
};
#define DEMO_COUNT (int)(sizeof(demos) / sizeof(demos[0]))

enum {
    PAGE_STATUS,
    PAGE_ADDRESS,
    PAGE_PQ_ADDRESS,
    PAGE_NEW_SEED,
    PAGE_RESTORE,
    PAGE_PASSPHRASE,
    PAGE_SECURITY,
    PAGE_FIRST_DEMO,
    PAGE__COUNT = PAGE_FIRST_DEMO + DEMO_COUNT
};

static HW_SECRET_BSS char test_address[ETH_ADDR_STR];
static HW_SECRET_BSS char pq_mldsa_addr[PQ_ADDR_MAX];
static HW_SECRET_BSS char pq_slh_addr[PQ_ADDR_MAX];
static char selftest_msg[32];
static int selftest_rc = -1;

static hw_display_t *disp;
static int page;
static uint8_t shown_held = 0xFF;

// Current demo request.
static intent_t demo_intent;
static const char *demo_why;
static uint8_t demo_digest[32];
static int demo_recid_offset;  // 27 for EIP-712 (v), 0 for EIP-1559 (y_parity)
static bool showing_result;    // result stays up until the next button press
static bool host_active;       // a request from the computer owns the screen
static bool seed_active;       // the new-seed flow owns the screen and all buttons
static bool pass_active;       // the passphrase flow owns the screen and all buttons
static bool sec_active;        // PIN screens (unlock, set PIN) own the screen
static bool restore_active;    // the restore flow owns the screen and all buttons
static uint32_t last_activity_ms;
#define IDLE_LOCK_MS 300000u   // auto-lock after 5 minutes idle when a PIN is set

static void clear_cached_addrs(void)
{
    hw_zeroize(test_address, sizeof(test_address));
    hw_zeroize(pq_mldsa_addr, sizeof(pq_mldsa_addr));
    hw_zeroize(pq_slh_addr, sizeof(pq_slh_addr));
}

void app_clear_ram(void)
{
    clear_cached_addrs();
    hw_zeroize(&demo_intent, sizeof(demo_intent));
    hw_zeroize(demo_digest, sizeof(demo_digest));
    demo_why = NULL;
    showing_result = false;
}

static int hexval(char c)
{
    return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}

static size_t unhex(const char *s, uint8_t *out, size_t cap)
{
    size_t n = strlen(s) / 2;
    if (n > cap)
        return 0;
    for (size_t i = 0; i < n; i++)
        out[i] = (uint8_t)(hexval(s[2 * i]) << 4 | hexval(s[2 * i + 1]));
    return n;
}

static int derive_key(uint8_t priv[32])
{
    const char *why;
    return wallet_derive_eth_key(ETH_PATH, priv, &why);
}

static void draw_held(void)
{
    static const char *names[BTN__COUNT] = {"<", ">", "X", "OK"};
    uint8_t held = buttons_held();
    if (held == shown_held)
        return;
    shown_held = held;
    uint16_t w = disp->width / BTN__COUNT, y = disp->height - 36;
    for (int i = 0; i < BTN__COUNT; i++) {
        hw_color_t bg = (held & BTN_MASK(i)) ? C_GREEN : C_DARK;
        disp->fill_rect(disp, i * w + 2, y, w - 4, 34, bg);
        gfx_text(disp, i * w + (w - 8 * 2) / 2, y + 9, names[i], 1, C_WHITE, bg);
    }
}

static void draw_status(void)
{
    char line[48];

    gfx_clear(disp, C_BG);

    // Top Ironbond header bar with crest + PQ badge
    disp->fill_rect(disp, 0, 0, disp->width, 40, C_PANEL);
    disp->fill_rect(disp, 0, 40, disp->width, 2, C_PQ);
    gfx_ironbond_crest(disp, 10, 12, C_PANEL);
    gfx_text(disp, 32, 12, "IRONBOND", 1, C_WHITE, C_PANEL);
    gfx_pill(disp, disp->width - 36, 11, "PQ", C_BLACK, C_PQ);

    int y = 48;
    if (!hw_rng_is_hardware() || wallet_is_test_seed()) {
        gfx_panel(disp, 8, y, disp->width - 16, 22, C_PANEL, C_AMBER);
        gfx_text_centered(disp, y + 3, !hw_rng_is_hardware() ? "DEV SIM | THROWAWAY SEED" : "TEST SEED | NO REAL FUNDS",
                          1, C_AMBER, C_PANEL);
        y += 28;
    }

    // Card 1: Vault & Crypto Engine
    gfx_panel(disp, 8, y, disp->width - 16, 76, C_PANEL, C_BORDER);
    gfx_text(disp, 16, y + 6, "VAULT", 1, C_GOLD, C_PANEL);
    uint32_t fp = 0;
    if (wallet_fingerprint(&fp) == 0) {
        snprintf(line, sizeof(line), "#%08lx", (unsigned long)fp);
        gfx_text(disp, disp->width - 16 - (uint16_t)strlen(line) * 8, y + 6, line, 1, C_GREY, C_PANEL);
    }
    gfx_hline(disp, 14, y + 24, disp->width - 28, C_BORDER);
    snprintf(line, sizeof(line), "Port   %s", hw_port_name());
    gfx_text(disp, 16, y + 30, line, 1, C_WHITE, C_PANEL);
    gfx_text(disp, 16, y + 50, "KAT", 1, C_GREY, C_PANEL);
    int slh_st = pq_slh_selftest_status();
    const char *kat_lbl = selftest_rc != 0 ? selftest_msg
                          : (slh_st < 0)   ? "FAIL (SLH-DSA)"
                          : (slh_st > 0)   ? "PASS (PQ+ECC)"
                                           : "PASS (ML+ECC)";
    gfx_text(disp, 16 + 7 * 8, y + 50, kat_lbl, 1,
             (selftest_rc == 0 && slh_st >= 0) ? C_GREEN : C_RED, C_PANEL);
    y += 82;

    // Card 2: Triple Secure Elements & TRNG
    gfx_panel(disp, 8, y, disp->width - 16, 66, C_PANEL, C_BORDER);
    bool se1 = se_probe(0), se2 = se_probe(1), se3 = se_probe(2);
    gfx_text(disp, 16, y + 6, "SECURE ELEMENTS", 1, C_GREY, C_PANEL);
    gfx_pill(disp, 16, y + 24, "TR01", se1 ? C_BLACK : C_GREY, se1 ? C_GREEN : C_DARK);
    gfx_pill(disp, 68, y + 24, "OPTG", se2 ? C_BLACK : C_GREY, se2 ? C_GREEN : C_DARK);
    gfx_pill(disp, 120, y + 24, "608B", se3 ? C_BLACK : C_GREY, se3 ? C_GREEN : C_DARK);

    static uint8_t sample[ENTROPY_SAMPLE_LEN];
    hw_rng_fill(sample, sizeof(sample));
    entropy_err_t health = entropy_health_check(sample, sizeof(sample));
    hw_zeroize(sample, sizeof(sample));
    gfx_pill(disp, 172, y + 24, !hw_rng_is_hardware() ? "SIM" : health == ENTROPY_OK ? "RNG" : "ERR",
             !hw_rng_is_hardware() ? C_BLACK : C_BLACK,
             !hw_rng_is_hardware() ? C_AMBER : health == ENTROPY_OK ? C_GREEN : C_RED);

    snprintf(line, sizeof(line), "PQ: ML-DSA-65 + SLH-128s");
    gfx_text(disp, 16, y + 46, line, 1, C_PQ, C_PANEL);

    gfx_text_centered(disp, disp->height - 54, "< > pages   OK refresh", 1, C_GREY, C_BG);
    shown_held = 0xFF;
    draw_held();
}

static void derive_pq_addresses(void)
{
    gfx_clear(disp, C_BG);
    gfx_text_centered(disp, disp->height / 2 - 8, "Deriving PQ keys...", 1, C_PQ, C_BG);
    const char *why = NULL;
    if (pq_derive_keypair("m/44'/9991'/1'/0'/0'", NULL, NULL, 0, NULL, NULL, 0, NULL,
                          pq_mldsa_addr, sizeof(pq_mldsa_addr), NULL, &why) != 0)
        pq_mldsa_addr[0] = '\0';
    if (pq_derive_keypair("m/44'/9991'/2'/0'/0'", NULL, NULL, 0, NULL, NULL, 0, NULL,
                          pq_slh_addr, sizeof(pq_slh_addr), NULL, &why) != 0)
        pq_slh_addr[0] = '\0';
}

static void draw_pq_address(void)
{
    if (!wallet_has_seed()) {
        intent_t in;
        intent_init(&in, "PQ VAULT", 0x00D4FF, "No seed");
        intent_add(&in, "Setup", "Create or restore a 24-word seed to derive PQ keys", 0);
        review_draw(disp, &in, "< > pages");
        return;
    }
    intent_t in;
    intent_init(&in, "PQ VAULT", 0x00D4FF, "Post-Quantum IDs");
    if (!pq_mldsa_addr[0] && !pq_slh_addr[0]) {
        intent_add(&in, "ML-DSA-65 (FIPS 204)", "Press OK to derive PQ addresses", 0);
        intent_add(&in, "SLH-DSA-128s (FIPS 205)", "Derived on demand (keeps scroll fast)", 0);
        review_draw(disp, &in, "< > pages   OK derive");
        return;
    }
    intent_add(&in, "ML-DSA-65 (FIPS 204)", pq_mldsa_addr[0] ? pq_mldsa_addr : "derivation failed (OK retry)", 1);
    intent_add(&in, "SLH-DSA-128s (FIPS 205)", pq_slh_addr[0] ? pq_slh_addr : "derivation failed (OK retry)", 1);
    review_draw(disp, &in, (!pq_mldsa_addr[0] || !pq_slh_addr[0]) ? "< > pages   OK retry" : "< > pages");
}

// Derive the test address on first view (PBKDF2 takes a moment on the device).
static const char *derive_test_address(void)
{
    if (test_address[0])
        return test_address;
    uint8_t priv[32];
    if (derive_key(priv) == 0)
        eth_address(priv, test_address);
    else
        snprintf(test_address, sizeof(test_address), "derivation failed");
    hw_zeroize(priv, sizeof(priv));
    return test_address;
}

static void draw_address(void)
{
    if (!wallet_has_seed()) {
        intent_t in;
        intent_init(&in, "WALLET", 0xF0AA00, "No seed");
        intent_add(&in, "Create", "NEW SEED page: dice + device randomness", 0);
        intent_add(&in, "Or restore", "RESTORE page: your 12, 18 or 24 words", 0);
        review_draw(disp, &in, "< > pages");
        return;
    }
    if (!test_address[0]) {
        gfx_clear(disp, C_BLACK);
        gfx_text_centered(disp, disp->height / 2 - 8, "Deriving...", 1, C_GREY, C_BLACK);
    }
    intent_t in;
    intent_init(&in, wallet_is_test_seed() ? "TEST WALLET" : "WALLET", 0xF0AA00, "Receive");
    intent_add(&in, "Address (ETH + Hyperliquid)", derive_test_address(), 1);
    intent_add(&in, "Path", ETH_PATH, 0);
    if (wallet_has_passphrase()) {
        uint32_t fp = 0;
        char fps[40];
        wallet_fingerprint(&fp);
        snprintf(fps, sizeof(fps), "on (fingerprint %08lx)", (unsigned long)fp);
        intent_add(&in, "Passphrase", fps, 0);
    }
    if (wallet_is_test_seed())
        intent_add(&in, "Seed (PUBLIC test seed)", "abandon x11 about: never send funds", 0);
    else if (security_seed_stored() && !security_passphrase_matches_stored())
        intent_add(&in, "Seed",
                   security_passphrase_stored() ? "stored PIN (differs from saved pass!)"
                                                : "stored under PIN (passphrase RAM-only)",
                   0);
    else
        intent_add(&in, "Seed", security_seed_stored() ? "stored under your PIN" : "RAM only: gone at power-off", 0);
    review_draw(disp, &in, "< > pages");
}

static void start_demo(void)
{
    const demo_req_t *d = &demos[page - PAGE_FIRST_DEMO];
    int ok;
    if (d->is_hl) {
        ok = hl_intent(&d->hl, &demo_intent, &demo_why) == 0 && policy_apply(&demo_intent, &demo_why) == 0;
        if (ok)
            hl_digest(&d->hl, demo_digest);
        demo_recid_offset = 27;
    } else {
        static uint8_t raw[256];
        evm_tx_t tx;
        size_t len = unhex(d->evm_hex, raw, sizeof(raw));
        ok = evm_parse_tx(raw, len, &tx, &demo_why) == 0 && evm_tx_intent(&tx, &demo_intent, &demo_why) == 0 &&
             policy_apply(&demo_intent, &demo_why) == 0;
        if (ok)
            evm_tx_digest(raw, len, demo_digest);
        demo_recid_offset = 0;
    }
    signflow_start(disp, ok ? &demo_intent : NULL, demo_why);
}

static void finish_demo(flow_result_t res)
{
    char detail[96] = "Nothing was signed.";
    if (res == FLOW_APPROVED) {
        if (!wallet_is_test_seed()) {
            snprintf(detail, sizeof(detail), "Demo approved (not signed with real key)");
        } else {
            uint8_t priv[32], r[32], s[32];
            int recid;
            if (derive_key(priv) == 0 && secp_sign_recoverable(demo_digest, priv, r, s, &recid) == 0) {
                snprintf(detail, sizeof(detail), "r=0x%02x%02x%02x%02x... v=%d (demo, not sent)", r[0], r[1], r[2], r[3],
                         recid + demo_recid_offset);
                // Demo pages never record into the real wallet's address book / policy state.
            }
            hw_zeroize(priv, sizeof(priv));
        }
    }
    signflow_clear_approval();
    review_draw_result(disp, res == FLOW_APPROVED, detail);
    showing_result = true;
}

static void draw_new_seed_intro(void)
{
    intent_t in;
    intent_init(&in, "NEW SEED", 0x28B45A, "Create a seed");
    if (keystore_storage_error()) {
        intent_add(&in, "STORAGE DAMAGED", "Stored flash could not be read cleanly", 0);
        intent_add(&in, "Recovery", "Repair flash and restore from your 24-word backup", 0);
        review_draw(disp, &in, "< > pages");
        return;
    }
    if (keystore_setup_interrupted()) {
        intent_add(&in, "SETUP INTERRUPTED", "Previous PIN setup did not finish", 0);
        intent_add(&in, "Recovery", "Use RESTORE with your original 24 words, then set PIN", 0);
        review_draw(disp, &in, "< > pages");
        return;
    }
    se_bind_state_t bind = se_bind_state();
    if (keystore_exists() || bind == SE_BIND_BOUND) {
        intent_add(&in, "CHIPS BOUND", "Secure chips stay bound to their first seed's words", 0);
        intent_add(&in, "Recovery", "A new seed cannot be stored here; use RESTORE with the original words", 0);
        review_draw(disp, &in, "< > pages");
        return;
    }
    if (bind == SE_BIND_UNKNOWN) {
        intent_add(&in, "CHIP UNREADABLE", "Could not verify secure chip bind state", 0);
        intent_add(&in, "Retry", "Check chip connection and re-open this page", 0);
        review_draw(disp, &in, "< > pages");
        return;
    }
    if (!se_is_simulated(0) && !hw_device_bind_is_hardware())
        intent_add(&in, "RDP0 WARNING", "Enable STM32 RDP >= 1 first, or PIN storage will fail", 0);
    intent_add(&in, "Step 1", "Roll a die at least 99 times and enter each roll", 0);
    intent_add(&in, "Step 2", "Device mixes in its own randomness (shown as words)", 0);
    intent_add(&in, "Step 3", "Write down 24 words, then verify all 24 words", 0);
    review_draw(disp, &in, "< > pages   OK start");
}

static void draw_restore_intro(void)
{
    intent_t in;
    intent_init(&in, "RESTORE", 0x28B45A, "Restore a seed");
    intent_add(&in, "How", "Enter your 12, 18 or 24 backup words here, one by one", 0);
    intent_add(&in, "Fast", "Only letters that fit a real word are offered; words auto-complete", 0);
    intent_add(&in, "Never", "type your words into a computer or phone", 0);
    review_draw(disp, &in, "< > pages   OK start");
}

static void draw_passphrase_intro(void)
{
    intent_t in;
    uint32_t fp = 0;
    char fps[16];
    intent_init(&in, "PASSPHRASE", 0xF0AA00, wallet_has_passphrase() ? "Passphrase on" : "No passphrase");
    if (!wallet_has_seed()) {
        intent_add(&in, "Not ready", "Create or restore a seed first", 0);
        review_draw(disp, &in, "< > pages");
        return;
    }
    snprintf(fps, sizeof(fps), wallet_fingerprint(&fp) == 0 ? "%08lx" : "?", (unsigned long)fp);
    intent_add(&in, "Wallet fingerprint", fps, 0);
    intent_add(&in, "Strength", "Use a strong secret phrase (not 1 dictionary word); needed with 24 words", 0);
    const char *storage_msg =
        security_passphrase_stored()
            ? (security_passphrase_matches_stored() ? "Remembered under PIN (change/forget on SECURITY)"
                                                    : "Session differs from saved PIN passphrase!")
            : "Session-only (to save or forget, use X on SECURITY)";
    intent_add(&in, "Storage", storage_msg, 0);
    review_draw(disp, &in, "< > pages   OK enter");
}

static void draw_page(void)
{
    if (page == PAGE_STATUS)
        draw_status();
    else if (page == PAGE_PQ_ADDRESS)
        draw_pq_address();
    else if (page == PAGE_ADDRESS)
        draw_address();
    else if (page == PAGE_NEW_SEED)
        draw_new_seed_intro();
    else if (page == PAGE_RESTORE)
        draw_restore_intro();
    else if (page == PAGE_PASSPHRASE)
        draw_passphrase_intro();
    else if (page == PAGE_SECURITY)
        security_draw_page();
    else
        start_demo();
}

int app_selftest_result(void)
{
    return selftest_rc;
}

void app_init(void)
{
    disp = hw_display();
    gfx_clear(disp, C_BG);
    gfx_ironbond_crest(disp, (uint16_t)(disp->width / 2 - 8), (uint16_t)(disp->height / 2 - 44), C_BG);
    gfx_text_centered(disp, (uint16_t)(disp->height / 2 - 18), "IRONBOND", 2, C_GOLD, C_BG);
    gfx_text_centered(disp, (uint16_t)(disp->height / 2 + 22), "PQ + ECC self-test...", 1, C_PQ, C_BG);
    selftest_rc = wallet_selftest(selftest_msg, sizeof(selftest_msg));
    host_init(disp);
    page = PAGE_STATUS;
    if (selftest_rc != 0) {
        // Fail closed: a broken crypto self-test permanently blocks unlock and signing.
        host_set_blocked(true);
        review_draw_refused(disp, "SELFTEST FAIL", selftest_msg);
        return;
    }
    if (security_init(disp)) {  // a PIN is set: start locked
        sec_active = true;
        host_set_blocked(true);
        return;
    }
    if (hw_test_seed_allowed())
        wallet_use_test_seed();  // simulator/QEMU: no stored seed, use the public test seed
    last_activity_ms = hw_millis();
    draw_page();
}

void app_tick(void)
{
    if (selftest_rc != 0) {
        host_set_blocked(true);
        (void)host_tick(0, 0);
        (void)buttons_poll();
        return;
    }
    uint8_t pressed = buttons_poll();
    uint8_t held = buttons_held();
    uint32_t now = hw_millis();
    if (pressed || held)
        last_activity_ms = now;
    // Check elapsed inactivity FIRST (zero flash reads during active use) and BEFORE modal/host
    // dispatch so an open host request, passphrase prompt, or PIN-change screen cannot keep
    // secrets in RAM indefinitely. Pause idle lock only while an already-approved host transfer
    // (Monero sync/tx or PSBT signature collection) is actively exchanging frames.
    if (!security_is_locked() && (now - last_activity_ms >= IDLE_LOCK_MS) && !host_session_active(now) &&
        security_can_lock()) {
        if (security_lock_now()) {
            host_set_blocked(true);
            host_active = false;
            seed_active = false;
            pass_active = false;
            restore_active = false;
            showing_result = false;
            sec_active = true;
            last_activity_ms = now;
            return;
        }
    }
    if (security_tick(pressed, held)) {
        sec_active = true;
        host_set_blocked(true);
        (void)host_tick(0, 0);  // actively reject queued USB frames with ST_BUSY while locked
        return;
    }
    if (sec_active) {  // unlocked, PIN set, or cancelled: back to the app
        sec_active = false;
        host_set_blocked(false);
        last_activity_ms = hw_millis();
        clear_cached_addrs();
        draw_page();
        return;
    }
    if (host_tick(pressed, held)) {
        host_active = true;
        return;
    }
    if (host_active) {  // a host request just finished: back to the page we were on
        host_active = false;
        showing_result = false;
        draw_page();
        return;
    }
    if (seed_active) {
        seedflow_result_t r = seedflow_tick(pressed);
        if (r == SEEDFLOW_ACTIVE)
            return;
        seed_active = false;
        host_set_blocked(false);
        if (r == SEEDFLOW_DONE) {
            host_clear_ram();
            policy_clear_ram();
            security_seed_replaced();
            clear_cached_addrs();  // new seed: re-derive the addresses
            page = PAGE_ADDRESS;
        }
        draw_page();
        return;
    }
    if (pass_active) {
        passflow_result_t r = passflow_tick(pressed, held);
        if (r == PASSFLOW_ACTIVE)
            return;
        pass_active = false;
        host_set_blocked(false);
        if (r == PASSFLOW_DONE) {
            host_clear_ram();
            policy_clear_ram();
            security_passphrase_changed();
        }
        clear_cached_addrs();  // passphrase may have changed the wallet
        page = r == PASSFLOW_DONE ? PAGE_ADDRESS : PAGE_PASSPHRASE;
        draw_page();
        return;
    }
    if (restore_active) {
        restore_result_t r = restore_tick(pressed, held);
        if (r == RESTORE_ACTIVE)
            return;
        restore_active = false;
        host_set_blocked(false);
        clear_cached_addrs();
        if (r == RESTORE_DONE) {
            host_clear_ram();
            policy_clear_ram();
            security_seed_replaced();
        }
        page = r == RESTORE_DONE ? PAGE_ADDRESS : PAGE_RESTORE;
        draw_page();
        return;
    }
    if (page == PAGE_PQ_ADDRESS && (pressed & BTN_MASK(BTN_APPROVE))) {
        if (wallet_has_seed() && (!pq_mldsa_addr[0] || !pq_slh_addr[0])) {
            derive_pq_addresses();
            draw_pq_address();
        }
        return;
    }
    if (page == PAGE_RESTORE && (pressed & BTN_MASK(BTN_APPROVE))) {
        restore_active = true;
        host_set_blocked(true);
        restore_start(disp);
        return;
    }
    if (page == PAGE_SECURITY && (pressed & BTN_MASK(BTN_APPROVE))) {
        if (security_page_ok()) {
            sec_active = true;
            host_set_blocked(true);
        }
        return;
    }
    if (page == PAGE_SECURITY && (pressed & BTN_MASK(BTN_REJECT))) {
        if (security_page_manage()) {
            sec_active = true;
            host_set_blocked(true);
        }
        return;
    }
    if (page == PAGE_PASSPHRASE && (pressed & BTN_MASK(BTN_APPROVE))) {
        if (!wallet_has_seed())
            return;
        pass_active = true;
        host_set_blocked(true);
        passflow_start(disp);
        return;
    }
    if (page == PAGE_NEW_SEED && (pressed & BTN_MASK(BTN_APPROVE))) {
        if (keystore_exists() || keystore_storage_error() || keystore_setup_interrupted() ||
            se_bind_state() != SE_BIND_FRESH)
            return;  // chips are bound, unreadable, setup was interrupted, or flash is damaged
        seed_active = true;
        host_set_blocked(true);
        seedflow_start(disp);
        return;
    }
    if (pressed & (BTN_MASK(BTN_LEFT) | BTN_MASK(BTN_RIGHT))) {
        showing_result = false;
        page = (page + (pressed & BTN_MASK(BTN_LEFT) ? PAGE__COUNT - 1 : 1)) % PAGE__COUNT;
        draw_page();
        return;
    }
    if (page >= PAGE_FIRST_DEMO) {
        if (showing_result) {
            if (pressed) {
                showing_result = false;
                start_demo();
            }
            return;
        }
        flow_result_t res = signflow_tick(pressed, buttons_held());
        if (res != FLOW_ACTIVE)
            finish_demo(res);
        return;
    }
    if (page == PAGE_STATUS) {
        if (pressed & BTN_MASK(BTN_APPROVE))
            draw_status();  // new RNG sample
        else
            draw_held();
    }
}
